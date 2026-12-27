//! Ending the tracked connections a newly published policy no longer admits
//! (#79).
//!
//! A stateful zone admits a connection's opening packet by its rules and every
//! later packet by the connection's `FW_FLOWS` entry. Before this, only
//! `reload-reset` touched those entries — all of them — so a reload that took
//! an address out of an allowed group left that address's established
//! connections running until they went idle.
//!
//! After a policy is published, the agent walks `FW_FLOWS` once and asks of
//! every connection the question its zone's ingress asked when it opened
//! ([`velstra_common::opening_verdict_v4`]), against the tries as they were and
//! as they are now. A connection ends when the old policy admitted its opening
//! packet and the new one refuses it; every other connection stays. The one
//! exception is a connection kept for a blocklist's sake, see below.
//!
//! An entry does not always say which hook opened it: one that a peer sent or an
//! older agent wrote carries no such mark. The same tuple is tracked
//! for a connection that *arrived* on a zone and for one that *left* through it
//! (the egress hook, a masquerade seed), and only the first was the zone's
//! rules' to admit. So a refused connection ends only when the route back to
//! its initiator leaves through an interface of that zone — the reverse-path
//! test source validation uses. An initiator that is this host's own address,
//! sits behind another zone, or has no route is kept and counted.
//!
//! Kept without a verdict: IPv6 connections, and every connection of a zone
//! with MAC rules (a MAC verdict outranks the rules, and an entry records no
//! MAC). Connections through a port-forward or a load-balancer VIP are tracked
//! under the router-NAT identity (policy 0) and are judged as that namespace.
//!
//! Kept as well while its initiator is on a blocklist that is only about what an
//! address opens ([`ConfigFlags::BLOCKLIST_INGRESS_ONLY`]): the datapath refuses
//! each of its packets, and does so because the entry says who opened the
//! connection. Without the entry the next UDP packet from the other side would
//! open it anew, and what the listed address sends would be answers. Once the
//! address is off the list, the rules decide again, also about a connection that
//! the old rules did not admit any more.
//!
//! Not known here: a block at run time. It is not part of the policy and ends
//! without a walk, so its connections are judged by the rules alone.
//!
//! The policy is published first, then the walk runs: a packet that races a
//! deletion meets the new policy. Deletion is the one the expiry collector
//! uses — remove the entry — so state replication sends it to the peer as a
//! deletion, exactly as it does an expired connection's.

use std::collections::{BTreeMap, BTreeSet, HashMap as StdHashMap, HashSet};

use velstra_common::{
    Action, ConfigFlags, Counter, FirewallKey, FirewallState, FlowKey, GlobalConfig, PolicyId,
    PortFwd, Revalidation, RuleTables, ScopedAddr, ScopedDstPortKey, ScopedPortKey,
    ScopedSrcPortKey, Verdict, ip_proto, lpm_key_addr, mask_v4, opening_verdict_v4, revalidate,
};
use velstra_config::PolicyConfig;

use crate::{policy_tries::PolicyTries, route_lookup::Side};

/// `addr` (an [`lpm_key_addr`] value) with all but its first `bits` bits
/// cleared — the form a `/bits` prefix is stored in.
fn masked(addr: u32, bits: u32) -> u32 {
    lpm_key_addr(mask_v4(addr.to_le_bytes(), bits.min(32) as u8))
}

/// Every prefix length a trie holds, longest first: an LPM lookup is the first
/// of them whose masked key is present.
fn prefix_lengths<K>(entries: &crate::policy_tries::Entries<K, impl Sized>) -> Vec<u32> {
    let lengths: BTreeSet<u32> = entries.keys().map(|(prefix, _)| *prefix).collect();
    lengths.into_iter().rev().collect()
}

/// The agent's mirror of the IPv4 tries, answering lookups as the kernel's
/// LPM tries do.
pub(crate) struct Tables<'a> {
    tries: &'a PolicyTries,
    source: Vec<u32>,
    destination: Vec<u32>,
    blocklist: Vec<u32>,
}

impl<'a> Tables<'a> {
    pub(crate) fn new(tries: &'a PolicyTries) -> Self {
        Self {
            tries,
            source: prefix_lengths(&tries.port_rules),
            destination: prefix_lengths(&tries.dst_rules),
            blocklist: prefix_lengths(&tries.blocklist),
        }
    }
}

impl RuleTables for Tables<'_> {
    fn source_rule(&self, key: &ScopedSrcPortKey) -> u64 {
        let fixed = ScopedSrcPortKey::FIXED_BITS;
        self.source
            .iter()
            .filter(|prefix| **prefix >= fixed)
            .find_map(|&prefix| {
                let probe = ScopedSrcPortKey {
                    src: masked(key.src, prefix - fixed),
                    ..*key
                };
                self.tries.port_rules.get(&(prefix, probe)).copied()
            })
            .unwrap_or(0)
    }

    fn destination_rule(&self, key: &ScopedDstPortKey) -> u64 {
        let fixed = ScopedDstPortKey::FIXED_BITS;
        self.destination
            .iter()
            .filter(|prefix| **prefix >= fixed)
            .find_map(|&prefix| {
                let probe = ScopedDstPortKey {
                    dst: masked(key.dst, prefix - fixed),
                    ..*key
                };
                self.tries.dst_rules.get(&(prefix, probe)).copied()
            })
            .unwrap_or(0)
    }

    fn source_blocklisted(&self, key: &ScopedAddr) -> bool {
        let fixed = ScopedAddr::POLICY_BITS;
        self.blocklist
            .iter()
            .filter(|prefix| **prefix >= fixed)
            .any(|&prefix| {
                let probe = ScopedAddr::new(key.policy_id, masked(key.addr, prefix - fixed));
                self.tries.blocklist.contains_key(&(prefix, probe))
            })
    }
}

/// What the walk needs to know about one zone besides its rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Zone {
    global: GlobalConfig,
    /// A MAC verdict outranks every rule and the entry does not record the
    /// sender's MAC, so such a zone's connections cannot be judged.
    mac_rules: bool,
}

impl Zone {
    /// Whether `verdict` is this zone's blocklist refusing what a listed address
    /// opens, while its answers are let in.
    fn lists_opener(&self, verdict: Verdict) -> bool {
        self.global.has_flag(ConfigFlags::BLOCKLIST_INGRESS_ONLY)
            && verdict.counter == Counter::DroppedBlocklist
    }
}

/// One published policy: the tries as written and each zone's settings.
pub(crate) struct Policy<'a> {
    tables: Tables<'a>,
    zones: BTreeMap<PolicyId, Zone>,
    /// Zones with a rule scoped to one of their interfaces: their verdict
    /// depends on which interface the connection arrived on.
    scoped: BTreeSet<PolicyId>,
}

impl<'a> Policy<'a> {
    pub(crate) fn new(policies: &[PolicyConfig], tries: &'a PolicyTries) -> Self {
        let zones = policies
            .iter()
            .map(|p| {
                let zone = Zone {
                    global: p.global,
                    mac_rules: !p.mac_rules.is_empty(),
                };
                (p.id, zone)
            })
            .collect();
        let scoped = tries
            .port_rules
            .keys()
            .map(|(_, k)| (k.policy_id, k.ifindex))
            .chain(
                tries
                    .dst_rules
                    .keys()
                    .map(|(_, k)| (k.policy_id, k.ifindex)),
            )
            .filter(|(_, ifindex)| *ifindex != 0)
            .map(|(policy, _)| policy)
            .collect();
        Self {
            tables: Tables::new(tries),
            zones,
            scoped,
        }
    }

    /// Whether `other` would judge every connection exactly as this does.
    pub(crate) fn same_as(&self, other: &Policy<'_>) -> bool {
        self.zones == other.zones && self.tables.tries == other.tables.tries
    }

    /// Whether any zone tracks connections at all.
    pub(crate) fn tracks_connections(&self) -> bool {
        self.zones
            .values()
            .any(|zone| zone.global.has_flag(ConfigFlags::STATEFUL))
    }
}

/// The port-forwards in force (`PORT_FORWARDS`, configured and run-time): a
/// forwarded port is open whatever the rules say.
pub(crate) struct Forwards(StdHashMap<ScopedPortKey, PortFwd>);

impl Forwards {
    pub(crate) fn new(entries: impl IntoIterator<Item = (ScopedPortKey, PortFwd)>) -> Self {
        Self(entries.into_iter().collect())
    }

    /// Whether a forward opens `flow`'s destination. A forward that also
    /// requires a local destination counts as open: keeping a connection on a
    /// doubt is the safe direction.
    fn open(&self, flow: &FlowKey) -> bool {
        let port = if flow.proto == ip_proto::ICMP {
            0
        } else {
            flow.dst_port
        };
        self.0
            .get(&ScopedPortKey::new(flow.policy, flow.proto, port))
            .is_some_and(|target| target.match_dst == [0; 4] || target.match_dst == flow.dst_ip)
    }
}

/// Where the route to an address leads; see [`crate::route_lookup`].
pub(crate) trait Sources {
    fn side(&mut self, addr: [u8; 4]) -> Side;
}

/// [`Sources`] answered by the kernel, once per address.
pub(crate) struct KernelRoutes {
    lookup: Option<crate::route_lookup::RouteLookup>,
    answers: StdHashMap<[u8; 4], Side>,
    failed: bool,
}

impl KernelRoutes {
    pub(crate) fn new() -> Self {
        let lookup = match crate::route_lookup::RouteLookup::open() {
            Ok(lookup) => Some(lookup),
            Err(error) => {
                log::warn!("revalidation: cannot ask the kernel for routes ({error:#})");
                None
            }
        };
        Self {
            lookup,
            answers: StdHashMap::new(),
            failed: false,
        }
    }
}

impl Sources for KernelRoutes {
    fn side(&mut self, addr: [u8; 4]) -> Side {
        if let Some(side) = self.answers.get(&addr) {
            return *side;
        }
        let Some(lookup) = self.lookup.as_mut() else {
            return Side::Unknown;
        };
        let side = lookup.v4(addr).unwrap_or_else(|error| {
            if !std::mem::replace(&mut self.failed, true) {
                log::warn!("revalidation: route lookup failed ({error:#})");
            }
            Side::Unknown
        });
        self.answers.insert(addr, side);
        side
    }
}

/// What one walk decided.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// Connections looked at (an entry pair counts once).
    pub examined: usize,
    /// The initiator's key of every connection to end.
    pub ended: Vec<FirewallKey>,
    /// Connections the new policy refuses that were kept because the route
    /// back to the initiator does not leave through the zone that tracks them.
    pub unplaced: usize,
}

/// The interface the route back to `flow`'s initiator leaves through, when it
/// is one of `flow`'s own zone's hooked interfaces.
fn zone_ingress(
    sources: &mut impl Sources,
    hooks: &BTreeMap<u32, PolicyId>,
    flow: &FlowKey,
) -> Option<u32> {
    match sources.side(flow.src_ip) {
        Side::Via(ifindex) if hooks.get(&ifindex) == Some(&flow.policy) => Some(ifindex),
        _ => None,
    }
}

/// Judge every tracked connection in `entries` by `old` and `new`.
///
/// `hooks` maps each interface carrying the XDP hook to the zone it enforces
/// (`IFACE_POLICY`, policy 0 when unlisted, as the datapath reads it).
pub(crate) fn judge(
    entries: &[(FirewallKey, FirewallState)],
    old: &Policy<'_>,
    new: &Policy<'_>,
    hooks: &BTreeMap<u32, PolicyId>,
    forwards: &Forwards,
    sources: &mut impl Sources,
) -> Outcome {
    let mut outcome = Outcome::default();
    let mut seen = HashSet::new();
    for (key, state) in entries {
        // One connection, two entries: judge it by its initiator's direction,
        // whichever of the two this is (and when its partner is gone).
        let initiator = if state.reply == 0 {
            *key
        } else {
            key.reverse()
        };
        if !seen.insert(initiator) {
            continue;
        }
        outcome.examined += 1;
        let Some(flow) = initiator.as_ipv4() else {
            continue;
        };
        let (Some(before), Some(after)) =
            (old.zones.get(&flow.policy), new.zones.get(&flow.policy))
        else {
            continue;
        };
        if !after.global.has_flag(ConfigFlags::STATEFUL) || before.mac_rules || after.mac_rules {
            continue;
        }
        let scoped = old.scoped.contains(&flow.policy) || new.scoped.contains(&flow.policy);
        let mut ingress = None;
        let ifindex = if scoped {
            let placed = zone_ingress(sources, hooks, &flow);
            ingress = Some(placed);
            placed.unwrap_or(0)
        } else {
            0
        };
        let then = opening_verdict_v4(&old.tables, &before.global, &flow, ifindex, false);
        let now = opening_verdict_v4(
            &new.tables,
            &after.global,
            &flow,
            ifindex,
            forwards.open(&flow),
        );
        // Kept for the blocklist's sake so far, whatever the rules said.
        let was_listed = before.lists_opener(then) && now.action != Action::Pass;
        if after.lists_opener(now) || !was_listed && revalidate(then, now) == Revalidation::Keep {
            continue;
        }
        let placed = match ingress {
            Some(placed) => placed,
            None => zone_ingress(sources, hooks, &flow),
        };
        if placed.is_some() {
            outcome.ended.push(initiator);
        } else {
            outcome.unplaced += 1;
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap as StdHashMap;

    use velstra_common::{Cidr4, PortKey};
    use velstra_config::ResolvedRule;

    use super::*;

    const ZONE: PolicyId = 2;
    const OTHER_ZONE: PolicyId = 5;
    const VPN: u32 = 11;
    const LAN: u32 = 12;
    const ALICE: [u8; 4] = [10, 8, 0, 7];
    const BOB: [u8; 4] = [10, 8, 0, 9];
    const HOST: [u8; 4] = [10, 8, 0, 1];
    const SERVER: [u8; 4] = [192, 168, 1, 10];

    /// Routes as a fixture: which interface each address lives behind.
    struct Routes(StdHashMap<[u8; 4], Side>, usize);

    impl Sources for Routes {
        fn side(&mut self, addr: [u8; 4]) -> Side {
            self.1 += 1;
            self.0.get(&addr).copied().unwrap_or(Side::Unknown)
        }
    }

    fn routes() -> Routes {
        Routes(
            StdHashMap::from([
                (ALICE, Side::Via(VPN)),
                (BOB, Side::Via(VPN)),
                (SERVER, Side::Via(LAN)),
                (HOST, Side::Local),
            ]),
            0,
        )
    }

    fn hooks() -> BTreeMap<u32, PolicyId> {
        BTreeMap::from([(VPN, ZONE), (LAN, OTHER_ZONE)])
    }

    fn allow_from(member: [u8; 4], port: u16) -> ResolvedRule {
        ResolvedRule {
            name: String::new(),
            key: PortKey::new(ip_proto::TCP, port),
            icmp_type: 0,
            in_interface: String::new(),
            scope: 0,
            src: Some(Cidr4 {
                octets: member,
                prefix: 32,
            }),
            dst: None,
            src6: None,
            dst6: None,
            dst_local: false,
            action: Action::Pass,
            log: false,
            limit: None,
        }
    }

    fn zone(default: Action, rules: Vec<ResolvedRule>) -> PolicyConfig {
        PolicyConfig {
            id: ZONE,
            global: GlobalConfig::new(default, ConfigFlags::STATEFUL),
            blocklist: Vec::new(),
            blocklist6: Vec::new(),
            mac_rules: Vec::new(),
            port_rules: rules,
            portal: None,
        }
    }

    /// The tries the agent would write for `policies`. Interface names are
    /// resolved by a table, not the host.
    fn tries(policies: &[PolicyConfig]) -> PolicyTries {
        crate::policy_tries::desired(policies, &StdHashMap::new(), |name| match name {
            "" => Ok(0),
            "vpn0" => Ok(VPN),
            other => anyhow::bail!("no interface {other}"),
        })
        .unwrap()
    }

    /// A tracked TCP connection as the datapath records it: both directions.
    fn connection(
        policy: PolicyId,
        src: [u8; 4],
        dst: [u8; 4],
        dport: u16,
    ) -> Vec<(FirewallKey, FirewallState)> {
        let key = FirewallKey::ipv4(FlowKey::new(policy, src, dst, 40000, dport, ip_proto::TCP));
        let state = FirewallState {
            phase: FirewallState::ESTABLISHED,
            ..FirewallState::UNTRACKED
        };
        vec![(key, state), (key.reverse(), state.reverse())]
    }

    fn run(
        before: &[PolicyConfig],
        after: &[PolicyConfig],
        entries: &[(FirewallKey, FirewallState)],
        forwards: &Forwards,
    ) -> (Outcome, usize) {
        let (old_tries, new_tries) = (tries(before), tries(after));
        let mut routes = routes();
        let outcome = judge(
            entries,
            &Policy::new(before, &old_tries),
            &Policy::new(after, &new_tries),
            &hooks(),
            forwards,
            &mut routes,
        );
        (outcome, routes.1)
    }

    fn none() -> Forwards {
        Forwards::new([])
    }

    fn ended(outcome: &Outcome) -> Vec<[u8; 4]> {
        outcome
            .ended
            .iter()
            .map(|k| k.as_ipv4().unwrap().src_ip)
            .collect()
    }

    #[test]
    fn an_address_removed_from_the_group_loses_its_connection_and_only_it() {
        let before = [zone(
            Action::Drop,
            vec![allow_from(ALICE, 22), allow_from(BOB, 22)],
        )];
        let after = [zone(Action::Drop, vec![allow_from(BOB, 22)])];
        let mut entries = connection(ZONE, ALICE, SERVER, 22);
        entries.extend(connection(ZONE, BOB, SERVER, 22));
        let (outcome, _) = run(&before, &after, &entries, &none());
        assert_eq!(outcome.examined, 2, "each pair is one connection");
        assert_eq!(ended(&outcome), [ALICE]);
        assert_eq!(outcome.unplaced, 0);
        assert_eq!(
            outcome.ended,
            [entries[0].0],
            "named by the initiator's key"
        );
    }

    #[test]
    fn a_connection_known_only_by_its_reply_entry_is_still_judged() {
        let before = [zone(Action::Drop, vec![allow_from(ALICE, 22)])];
        let after = [zone(Action::Drop, Vec::new())];
        let entries = connection(ZONE, ALICE, SERVER, 22)[1..].to_vec();
        let (outcome, _) = run(&before, &after, &entries, &none());
        assert_eq!(ended(&outcome), [ALICE]);
    }

    #[test]
    fn an_unchanged_verdict_asks_no_route() {
        let rules = vec![allow_from(ALICE, 22), allow_from(BOB, 22)];
        let before = [zone(Action::Drop, rules.clone())];
        let after = [zone(Action::Drop, rules)];
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let (outcome, lookups) = run(&before, &after, &entries, &none());
        assert!(outcome.ended.is_empty());
        assert_eq!(lookups, 0);
    }

    #[test]
    fn a_connection_opened_by_this_host_or_from_another_zone_is_kept() {
        // Tightening the default refuses all three tuples on this zone's
        // ingress, but only ALICE's arrived there: the host's own connection
        // left through the zone, and the server sits behind another zone.
        let before = [zone(Action::Pass, Vec::new())];
        let after = [zone(Action::Drop, Vec::new())];
        let mut entries = connection(ZONE, ALICE, SERVER, 443);
        entries.extend(connection(ZONE, HOST, SERVER, 443));
        entries.extend(connection(ZONE, SERVER, ALICE, 443));
        let (outcome, _) = run(&before, &after, &entries, &none());
        assert_eq!(ended(&outcome), [ALICE]);
        assert_eq!(outcome.unplaced, 2);
    }

    #[test]
    fn a_connection_the_old_policy_did_not_admit_is_not_this_walks_to_end() {
        let before = [zone(Action::Drop, Vec::new())];
        let after = [zone(Action::Drop, Vec::new())];
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let (outcome, _) = run(&before, &after, &entries, &none());
        assert!(outcome.ended.is_empty());
        assert_eq!(outcome.unplaced, 0);
    }

    /// `zone` with ALICE on a blocklist that is about what an address opens.
    fn listing_alice(mut zone: PolicyConfig, flags: u32) -> PolicyConfig {
        zone.global = GlobalConfig::new(Action::Drop, ConfigFlags::STATEFUL | flags);
        zone.blocklist = vec![Cidr4 {
            octets: ALICE,
            prefix: 32,
        }];
        zone
    }

    #[test]
    fn a_listed_address_keeps_the_entry_that_says_it_opened_the_connection() {
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let admitted = zone(Action::Drop, vec![allow_from(ALICE, 22)]);
        let refused = zone(Action::Drop, Vec::new());
        let inbound = ConfigFlags::BLOCKLIST_INGRESS_ONLY;
        // Without the entry the next packet from the inside would open the
        // connection, and what the listed address sends would be answers. Also
        // if its rule goes at the same time.
        for after in [&admitted, &refused] {
            let after = [listing_alice(after.clone(), inbound)];
            let (outcome, _) = run(std::slice::from_ref(&admitted), &after, &entries, &none());
            assert!(outcome.ended.is_empty());
        }
        // A list for both directions refuses the answers as well.
        let both = [listing_alice(admitted.clone(), 0)];
        let (outcome, _) = run(&[admitted], &both, &entries, &none());
        assert_eq!(ended(&outcome), [ALICE]);
    }

    #[test]
    fn an_address_no_longer_listed_keeps_only_what_the_rules_admit() {
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let admitted = zone(Action::Drop, vec![allow_from(ALICE, 22)]);
        let refused = zone(Action::Drop, Vec::new());
        let inbound = ConfigFlags::BLOCKLIST_INGRESS_ONLY;
        for before in [&admitted, &refused] {
            let before = [listing_alice(before.clone(), inbound)];
            let (outcome, _) = run(&before, std::slice::from_ref(&refused), &entries, &none());
            assert_eq!(ended(&outcome), [ALICE]);
            let (outcome, _) = run(&before, std::slice::from_ref(&admitted), &entries, &none());
            assert!(outcome.ended.is_empty());
        }
    }

    #[test]
    fn a_port_forward_still_admits_what_the_rule_no_longer_does() {
        let before = [zone(Action::Drop, vec![allow_from(ALICE, 22)])];
        let after = [zone(Action::Drop, Vec::new())];
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let forward = PortFwd::new(SERVER, 22);
        let forwards = Forwards::new([(ScopedPortKey::new(ZONE, ip_proto::TCP, 22), forward)]);
        let (outcome, _) = run(&before, &after, &entries, &forwards);
        assert!(outcome.ended.is_empty());
        // A forward for another destination does not.
        let elsewhere = PortFwd::new_hairpin(SERVER, 22, [192, 168, 1, 99], [0; 4]);
        let forwards = Forwards::new([(ScopedPortKey::new(ZONE, ip_proto::TCP, 22), elsewhere)]);
        let (outcome, _) = run(&before, &after, &entries, &forwards);
        assert_eq!(ended(&outcome), [ALICE]);
    }

    #[test]
    fn zones_whose_verdict_the_entry_cannot_reproduce_are_left_alone() {
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let before = [zone(Action::Drop, vec![allow_from(ALICE, 22)])];
        // A MAC verdict outranks the rules and the entry records no MAC.
        let mut with_mac = zone(Action::Drop, Vec::new());
        with_mac.mac_rules = vec![([2, 0, 0, 0, 0, 1], Action::Pass)];
        assert!(
            run(&before, &[with_mac], &entries, &none())
                .0
                .ended
                .is_empty()
        );
        // A zone that stopped tracking connections no longer reads them.
        let mut stateless = zone(Action::Drop, Vec::new());
        stateless.global = GlobalConfig::new(Action::Drop, 0);
        assert!(
            run(&before, &[stateless], &entries, &none())
                .0
                .ended
                .is_empty()
        );
        // A zone that is gone is not judged by somebody else's rules.
        assert!(run(&before, &[], &entries, &none()).0.ended.is_empty());
    }

    #[test]
    fn an_interface_scoped_rule_is_judged_on_the_interface_the_route_names() {
        let mut scoped = allow_from(ALICE, 22);
        scoped.in_interface = "vpn0".into();
        let before = [zone(Action::Drop, vec![scoped])];
        let after = [zone(Action::Drop, Vec::new())];
        let entries = connection(ZONE, ALICE, SERVER, 22);
        let (outcome, lookups) = run(&before, &after, &entries, &none());
        assert_eq!(ended(&outcome), [ALICE]);
        assert_eq!(lookups, 1, "the placement is asked once");
    }

    #[test]
    fn the_mirror_answers_longest_prefix_like_the_kernel() {
        let mut wide = allow_from(ALICE, 22);
        wide.src = Some(Cidr4 {
            octets: [10, 8, 0, 0],
            prefix: 16,
        });
        let mut narrow = allow_from(ALICE, 22);
        narrow.action = Action::Drop;
        let policies = [zone(Action::Drop, vec![wide, narrow])];
        let written = tries(&policies);
        let tables = Tables::new(&written);
        let probe = |src: [u8; 4]| {
            tables.source_rule(&ScopedSrcPortKey::with_ifindex(
                ZONE,
                ip_proto::TCP,
                0,
                22,
                0,
                lpm_key_addr(src),
            )) as u32
        };
        assert_eq!(velstra_common::port_rule_action(probe(ALICE)), Action::Drop);
        assert_eq!(velstra_common::port_rule_action(probe(BOB)), Action::Pass);
        assert_eq!(probe([10, 9, 0, 1]), 0);
        assert_eq!(velstra_common::port_rule_bits(probe(BOB)), 16);
    }

    #[test]
    fn an_identical_policy_is_recognised_without_a_walk() {
        let policies = [zone(Action::Drop, vec![allow_from(ALICE, 22)])];
        let (a, b) = (tries(&policies), tries(&policies));
        assert!(Policy::new(&policies, &a).same_as(&Policy::new(&policies, &b)));
        let changed = [zone(Action::Drop, Vec::new())];
        let c = tries(&changed);
        assert!(!Policy::new(&policies, &a).same_as(&Policy::new(&changed, &c)));
    }

    /// The evaluator mirrors the datapath's ingress rule selection; this pins
    /// the parts of `velstra-ebpf` it copies, so a change there fails here.
    #[test]
    fn the_datapath_still_selects_rules_the_way_the_evaluator_mirrors() {
        let source = include_str!("../../velstra-ebpf/src/main.rs");
        let winner = source
            .split("fn rule_winner_v4(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("rule_winner_v4 in the datapath");
        let order: Vec<_> = [
            "if ifindex != 0",
            "if icmp_type != 0",
            "port_rule_excluded(found",
        ]
        .iter()
        .map(|needle| winner.find(needle).expect(needle))
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
        let ingress = source
            .split("fn try_velstra(ctx: &XdpContext)")
            .nth(1)
            .expect("the IPv4 ingress program");
        assert!(ingress.contains("PORT_RULE_OUT_ONLY | PORT_RULE_V6_ONLY,"));
        let state = source
            .split("fn try_velstra_v4_state(")
            .nth(1)
            .expect("the IPv4 state stage");
        assert!(state.contains("let verdict = decide(&meta, &cfg, blocklisted, rule_action);"));
        assert!(state.contains("let final_verdict = stateful_verdict("));
    }
}

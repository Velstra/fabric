//! Would a newly published policy still admit a connection it is already
//! tracking? (#79)
//!
//! The stateful firewall admits a connection's opening packet by rule and then
//! lets every packet of it through as established: [`stateful_verdict`] passes
//! established traffic unless a rule *refuses* it. A reload that narrows the
//! policy — a rule removed, an address taken out of the group a rule names —
//! leaves no refusing rule behind, so an `FW_FLOWS` entry made under the old
//! policy kept its connection running until it went idle.
//!
//! The agent therefore re-asks, after publishing a policy, the question the
//! IPv4 ingress path asked when the connection opened: what verdict would its
//! opening packet get, arriving on its zone as a new flow? This module is that
//! question in pure form. It is generic over where the rule tables live, so the
//! agent asks it of its mirror of the tries and the tests of fixtures.
//!
//! [`rule_winner_v4`] mirrors `rule_winner_v4` in `velstra-ebpf` lookup for
//! lookup, and [`opening_verdict_v4`] runs the shared [`decide`] and
//! [`stateful_verdict`] on the facts that path establishes for a packet that
//! belongs to no connection. Facts a tracked entry does not record are left
//! out on purpose — the sender's MAC, a rate limit's bucket, the captive
//! portal: the caller keeps connections whose verdict depends on them rather
//! than guessing.

use crate::{
    Action, ConfigFlags, FlowKey, GlobalConfig, PORT_RULE_OUT_ONLY, PORT_RULE_V6_ONLY, PacketMeta,
    PolicyId, ScopedAddr, ScopedDstPortKey, ScopedSrcPortKey, StateFacts, Verdict,
    blocklist_refuses_ingress, decide, icmp_type_probe, ip_proto, lpm_key_addr, port_rule_action,
    port_rule_excluded, port_rule_present, stateful_verdict, winning_tagged_rule,
};

/// The IPv4 policy tries, as the ingress path reads them.
///
/// Each lookup is at the full prefix — an exact address — and answers what the
/// kernel's LPM trie would: the value of the longest matching entry, or `0`
/// for a miss. Values are the tagged `u64` the tries hold (the packed rule in
/// the low word, the rule's identity in the high one).
pub trait RuleTables {
    /// `PORT_RULES`: the source-scoped and address-less rules.
    fn source_rule(&self, key: &ScopedSrcPortKey) -> u64;
    /// `DST_RULES`: the destination-scoped rules.
    fn destination_rule(&self, key: &ScopedDstPortKey) -> u64;
    /// `BLOCKLIST`: whether the source is listed.
    fn source_blocklisted(&self, key: &ScopedAddr) -> bool;
}

fn source_lookup<T: RuleTables + ?Sized>(
    tables: &T,
    policy: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    src: u32,
) -> u64 {
    tables.source_rule(&ScopedSrcPortKey::with_ifindex(
        policy,
        proto,
        icmp_type,
        if icmp_type == 0 { dst_port } else { 0 },
        ifindex,
        src,
    ))
}

fn destination_lookup<T: RuleTables + ?Sized>(
    tables: &T,
    policy: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    dst: u32,
) -> u64 {
    tables.destination_rule(&ScopedDstPortKey::with_ifindex(
        policy,
        proto,
        icmp_type,
        if icmp_type == 0 { dst_port } else { 0 },
        ifindex,
        dst,
    ))
}

/// The winning rule for an IPv4 packet, exactly as the datapath's
/// `rule_winner_v4` picks it: a rule scoped to the ingress interface first,
/// then one naming the ICMP type, then the plain `(proto, port)` rule, each
/// ranking its source- and destination-scoped candidates by specificity. A
/// rule `exclude` disqualifies is a miss. `src`/`dst` are [`lpm_key_addr`]
/// values; `0` is "no rule".
#[allow(clippy::too_many_arguments)]
pub fn rule_winner_v4<T: RuleTables + ?Sized>(
    tables: &T,
    policy: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    src: u32,
    dst: u32,
    exclude: u32,
) -> u64 {
    let found = |icmp_type: u8, dst_port: u16, ifindex: u32| {
        winning_tagged_rule(
            source_lookup(tables, policy, proto, icmp_type, dst_port, ifindex, src),
            destination_lookup(tables, policy, proto, icmp_type, dst_port, ifindex, dst),
        )
    };
    if ifindex != 0 {
        let scoped = found(icmp_type, dst_port, ifindex);
        if port_rule_present(scoped as u32) && !port_rule_excluded(scoped as u32, exclude) {
            return scoped;
        }
    }
    if icmp_type != 0 {
        let typed = found(icmp_type, 0, 0);
        if port_rule_present(typed as u32) && !port_rule_excluded(typed as u32, exclude) {
            return typed;
        }
    }
    let plain = found(0, dst_port, 0);
    if port_rule_excluded(plain as u32, exclude) {
        0
    } else {
        plain
    }
}

/// The ingress verdict the opening packet of the connection `key` would get
/// today as a new flow on its policy's interface `ifindex`.
///
/// `key` is the initiator's direction of an `FW_FLOWS` entry, in its shape:
/// for ICMP the source port is the echo identifier and the destination port
/// the raw type. `port_forward` says whether a port-forward opens this
/// destination port. `ifindex` only matters for interface-scoped rules; `0`
/// asks for the rules every interface of the policy shares.
///
/// The IPv4 header is taken to carry no options: a stateful policy tracks
/// nothing else.
pub fn opening_verdict_v4<T: RuleTables + ?Sized>(
    tables: &T,
    cfg: &GlobalConfig,
    key: &FlowKey,
    ifindex: u32,
    port_forward: bool,
) -> Verdict {
    let icmp = key.proto == ip_proto::ICMP;
    // The ingress path reads an ICMP packet's type where a port would sit and
    // leaves the ports at 0; the entry keeps the raw type in its destination
    // port (`ct_key4`).
    let (icmp_type, src_port, dst_port) = if icmp {
        (icmp_type_probe(key.dst_port as u8), 0, 0)
    } else {
        (0, key.src_port, key.dst_port)
    };
    let listed = tables.source_blocklisted(&ScopedAddr::new(key.policy, lpm_key_addr(key.src_ip)));
    // A new flow is never the answer to one, so an ingress-only blocklist
    // refuses it like any other.
    let blocklisted = blocklist_refuses_ingress(cfg, listed, false);
    let rule = rule_winner_v4(
        tables,
        key.policy,
        key.proto,
        icmp_type,
        dst_port,
        ifindex,
        lpm_key_addr(key.src_ip),
        lpm_key_addr(key.dst_ip),
        PORT_RULE_OUT_ONLY | PORT_RULE_V6_ONLY,
    ) as u32;
    let meta = PacketMeta::new(key.src_ip, key.dst_ip, key.proto, src_port, dst_port, 0);
    let action = port_rule_present(rule).then(|| port_rule_action(rule));
    stateful_verdict(
        decide(&meta, cfg, blocklisted, action),
        rule,
        StateFacts {
            blocklisted,
            port_forward,
            icmp_blocked: icmp && cfg.has_flag(ConfigFlags::DROP_ICMP),
            ..StateFacts::default()
        },
    )
}

/// What a policy change means for one tracked connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revalidation {
    /// The connection stays.
    Keep,
    /// The new policy no longer admits it: end it.
    End,
}

/// Judge a connection by the verdict its opening packet got under the
/// previous policy (`old`) and gets under the new one (`new`).
///
/// A connection ends only when the old policy admitted its opening packet and
/// the new one does not. Every other combination keeps it: one the new policy
/// still admits must survive a reload (no blanket reset), and one the old
/// policy did not admit as a new ingress flow was opened some other way — at
/// the egress hook, by a NAT seed, by the SYN proxy — which this question does
/// not describe.
pub fn revalidate(old: Verdict, new: Verdict) -> Revalidation {
    if old.action == Action::Pass && new.action != Action::Pass {
        Revalidation::End
    } else {
        Revalidation::Keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Counter, PORT_RULE_IN_ONLY, mask_v4, port_rule_value, port_rule_with_limit};

    /// A rule-trie entry: the exactly-matched head, an address prefix and the
    /// tagged value.
    #[derive(Clone, Copy)]
    struct Entry {
        policy: PolicyId,
        proto: u8,
        icmp_type: u8,
        port: u16,
        ifindex: u32,
        addr: [u8; 4],
        bits: u8,
        value: u64,
    }

    /// Fixture tries with the kernel's longest-prefix semantics, matched field
    /// by field so the test does not share the agent's masking code.
    #[derive(Default)]
    struct Fixture {
        source: Vec<Entry>,
        destination: Vec<Entry>,
        blocked: Vec<(PolicyId, [u8; 4], u8)>,
    }

    fn longest(entries: &[Entry], head: (PolicyId, u8, u8, u16, u32), addr: u32) -> u64 {
        let octets = addr.to_le_bytes();
        entries
            .iter()
            .filter(|e| (e.policy, e.proto, e.icmp_type, e.port, e.ifindex) == head)
            .filter(|e| mask_v4(octets, e.bits) == e.addr)
            .max_by_key(|e| e.bits)
            .map_or(0, |e| e.value)
    }

    impl RuleTables for Fixture {
        fn source_rule(&self, k: &ScopedSrcPortKey) -> u64 {
            longest(
                &self.source,
                (k.policy_id, k.proto, k.icmp_type, k.port, k.ifindex),
                k.src,
            )
        }
        fn destination_rule(&self, k: &ScopedDstPortKey) -> u64 {
            longest(
                &self.destination,
                (k.policy_id, k.proto, k.icmp_type, k.port, k.ifindex),
                k.dst,
            )
        }
        fn source_blocklisted(&self, k: &ScopedAddr) -> bool {
            let octets = k.addr.to_le_bytes();
            self.blocked
                .iter()
                .any(|&(p, net, bits)| p == k.policy_id && mask_v4(octets, bits) == net)
        }
    }

    const POLICY: PolicyId = 3;
    const CLIENT: [u8; 4] = [10, 8, 0, 7];
    const OTHER: [u8; 4] = [10, 8, 0, 9];
    const SERVER: [u8; 4] = [192, 168, 1, 10];

    fn rule(action: Action, bits: u8, id: u32) -> u64 {
        u64::from(port_rule_value(action, false, bits)) | (u64::from(id) << 32)
    }

    fn src_rule(port: u16, addr: [u8; 4], bits: u8, action: Action, id: u32) -> Entry {
        Entry {
            policy: POLICY,
            proto: ip_proto::TCP,
            icmp_type: 0,
            port,
            ifindex: 0,
            addr: mask_v4(addr, bits),
            bits,
            value: rule(action, bits, id),
        }
    }

    fn tcp(src: [u8; 4], dst: [u8; 4], dport: u16) -> FlowKey {
        FlowKey::new(POLICY, src, dst, 40000, dport, ip_proto::TCP)
    }

    fn deny_stateful() -> GlobalConfig {
        GlobalConfig::new(Action::Drop, ConfigFlags::STATEFUL)
    }

    /// The address group `{CLIENT, OTHER}` may reach the server on 22.
    fn group(members: &[[u8; 4]]) -> Fixture {
        Fixture {
            source: members
                .iter()
                .enumerate()
                .map(|(i, m)| src_rule(22, *m, 32, Action::Pass, i as u32 + 1))
                .collect(),
            ..Fixture::default()
        }
    }

    #[test]
    fn a_member_of_the_allowed_group_is_admitted_by_its_rule() {
        let verdict = opening_verdict_v4(
            &group(&[CLIENT, OTHER]),
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(
            verdict,
            Verdict {
                action: Action::Pass,
                counter: Counter::PassedRule
            }
        );
    }

    #[test]
    fn an_address_removed_from_the_group_falls_to_the_default_drop() {
        let verdict = opening_verdict_v4(
            &group(&[OTHER]),
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(
            verdict,
            Verdict {
                action: Action::Drop,
                counter: Counter::DroppedDefault
            }
        );
    }

    #[test]
    fn removing_one_member_ends_only_that_members_connections() {
        let (before, after) = (group(&[CLIENT, OTHER]), group(&[OTHER]));
        let cfg = deny_stateful();
        let judge = |key: &FlowKey| {
            revalidate(
                opening_verdict_v4(&before, &cfg, key, 0, false),
                opening_verdict_v4(&after, &cfg, key, 0, false),
            )
        };
        assert_eq!(judge(&tcp(CLIENT, SERVER, 22)), Revalidation::End);
        assert_eq!(judge(&tcp(OTHER, SERVER, 22)), Revalidation::Keep);
        // A connection the old policy never admitted as a new ingress flow
        // was opened some other way and is not this question's to end.
        assert_eq!(judge(&tcp(CLIENT, SERVER, 80)), Revalidation::Keep);
    }

    #[test]
    fn a_default_pass_zone_keeps_a_connection_whose_rule_was_removed() {
        let cfg = GlobalConfig::new(Action::Pass, ConfigFlags::STATEFUL);
        let key = tcp(CLIENT, SERVER, 22);
        let old = opening_verdict_v4(&group(&[CLIENT]), &cfg, &key, 0, false);
        let new = opening_verdict_v4(&Fixture::default(), &cfg, &key, 0, false);
        assert_eq!(new.counter, Counter::PassedDefault);
        assert_eq!(revalidate(old, new), Revalidation::Keep);
    }

    #[test]
    fn tightening_the_default_ends_what_only_the_default_admitted() {
        let key = tcp(CLIENT, SERVER, 443);
        let old = opening_verdict_v4(
            &Fixture::default(),
            &GlobalConfig::new(Action::Pass, ConfigFlags::STATEFUL),
            &key,
            0,
            false,
        );
        let new = opening_verdict_v4(&Fixture::default(), &deny_stateful(), &key, 0, false);
        assert_eq!(revalidate(old, new), Revalidation::End);
    }

    #[test]
    fn the_more_specific_rule_wins_across_the_source_and_destination_tries() {
        // `src 10.8.0.0/16 pass` against `dst 192.168.1.10/32 drop`: the /32
        // is more specific, as the datapath ranks it.
        let mut tables = Fixture {
            source: vec![src_rule(22, CLIENT, 16, Action::Pass, 1)],
            ..Fixture::default()
        };
        tables
            .destination
            .push(src_rule(22, SERVER, 32, Action::Drop, 2));
        let v = opening_verdict_v4(
            &tables,
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(v.counter, Counter::DroppedRule);
        // On an equal prefix the stricter action wins regardless of trie.
        tables.source[0] = src_rule(22, CLIENT, 32, Action::Pass, 1);
        let v = opening_verdict_v4(
            &tables,
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(v.action, Action::Drop);
    }

    #[test]
    fn an_interface_scoped_rule_outranks_the_zone_rule_only_on_its_interface() {
        let tables = Fixture {
            source: vec![
                src_rule(22, CLIENT, 32, Action::Pass, 1),
                Entry {
                    ifindex: 7,
                    ..src_rule(22, CLIENT, 0, Action::Drop, 2)
                },
            ],
            ..Fixture::default()
        };
        let key = tcp(CLIENT, SERVER, 22);
        let cfg = deny_stateful();
        assert_eq!(
            opening_verdict_v4(&tables, &cfg, &key, 7, false).action,
            Action::Drop
        );
        assert_eq!(
            opening_verdict_v4(&tables, &cfg, &key, 8, false).action,
            Action::Pass
        );
        assert_eq!(
            opening_verdict_v4(&tables, &cfg, &key, 0, false).action,
            Action::Pass
        );
    }

    #[test]
    fn an_outbound_only_rule_is_not_an_ingress_match() {
        let mut entry = src_rule(22, CLIENT, 32, Action::Pass, 1);
        entry.value |= u64::from(PORT_RULE_OUT_ONLY);
        let tables = Fixture {
            source: vec![entry],
            ..Fixture::default()
        };
        let v = opening_verdict_v4(
            &tables,
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(v.counter, Counter::DroppedDefault);
        // An inbound-only one is.
        let mut entry = src_rule(22, CLIENT, 32, Action::Pass, 1);
        entry.value |= u64::from(PORT_RULE_IN_ONLY);
        let tables = Fixture {
            source: vec![entry],
            ..Fixture::default()
        };
        let v = opening_verdict_v4(
            &tables,
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(v.counter, Counter::PassedRule);
    }

    #[test]
    fn an_echo_request_is_judged_by_its_typed_rule() {
        let echo = Entry {
            proto: ip_proto::ICMP,
            icmp_type: icmp_type_probe(8),
            port: 0,
            ..src_rule(0, CLIENT, 32, Action::Pass, 1)
        };
        let tables = Fixture {
            source: vec![echo],
            ..Fixture::default()
        };
        // ct_key4: identifier in the source port, raw type in the destination.
        let ping = FlowKey::new(POLICY, CLIENT, SERVER, 0x1234, 8, ip_proto::ICMP);
        let cfg = deny_stateful();
        assert_eq!(
            opening_verdict_v4(&tables, &cfg, &ping, 0, false).action,
            Action::Pass
        );
        let timestamp = FlowKey::new(POLICY, CLIENT, SERVER, 0x1234, 13, ip_proto::ICMP);
        assert_eq!(
            opening_verdict_v4(&tables, &cfg, &timestamp, 0, false).action,
            Action::Drop
        );
        // block-icmp refuses a new echo even where a rule passes it.
        let blocking =
            GlobalConfig::new(Action::Drop, ConfigFlags::STATEFUL | ConfigFlags::DROP_ICMP);
        assert_eq!(
            opening_verdict_v4(&tables, &blocking, &ping, 0, false).action,
            Action::Drop
        );
    }

    #[test]
    fn a_blocklisted_source_and_a_port_forward_decide_as_on_the_wire() {
        let tables = Fixture {
            source: vec![src_rule(22, CLIENT, 32, Action::Pass, 1)],
            blocked: vec![(POLICY, mask_v4(CLIENT, 24), 24)],
            ..Fixture::default()
        };
        let cfg = deny_stateful();
        let key = tcp(CLIENT, SERVER, 22);
        assert_eq!(
            opening_verdict_v4(&tables, &cfg, &key, 0, false).counter,
            Counter::DroppedBlocklist
        );
        // An ingress-only blocklist still refuses a NEW flow from the source.
        let ingress_only = GlobalConfig::new(
            Action::Drop,
            ConfigFlags::STATEFUL | ConfigFlags::BLOCKLIST_INGRESS_ONLY,
        );
        assert_eq!(
            opening_verdict_v4(&tables, &ingress_only, &key, 0, false).action,
            Action::Drop
        );
        // A port-forward opens a port the rules do not.
        let open = opening_verdict_v4(
            &Fixture::default(),
            &cfg,
            &tcp(OTHER, SERVER, 8080),
            0,
            true,
        );
        assert_eq!(
            open,
            Verdict {
                action: Action::Pass,
                counter: Counter::PassedRule
            }
        );
    }

    #[test]
    fn a_rate_limited_rule_still_admits_the_connection() {
        let mut entry = src_rule(22, CLIENT, 32, Action::Pass, 1);
        entry.value = u64::from(port_rule_with_limit(entry.value as u32, 3)) | (1 << 32);
        let tables = Fixture {
            source: vec![entry],
            ..Fixture::default()
        };
        let v = opening_verdict_v4(
            &tables,
            &deny_stateful(),
            &tcp(CLIENT, SERVER, 22),
            0,
            false,
        );
        assert_eq!(v.action, Action::Pass);
    }

    #[test]
    fn only_a_pass_that_became_a_refusal_ends_a_connection() {
        let v = |action, counter| Verdict { action, counter };
        let pass = v(Action::Pass, Counter::PassedRule);
        let default_pass = v(Action::Pass, Counter::PassedDefault);
        let drop = v(Action::Drop, Counter::DroppedDefault);
        let reject = v(Action::Reject, Counter::Rejected);
        assert_eq!(revalidate(pass, drop), Revalidation::End);
        assert_eq!(revalidate(pass, reject), Revalidation::End);
        assert_eq!(revalidate(default_pass, drop), Revalidation::End);
        assert_eq!(revalidate(pass, default_pass), Revalidation::Keep);
        assert_eq!(revalidate(drop, drop), Revalidation::Keep);
        assert_eq!(revalidate(drop, pass), Revalidation::Keep);
    }
}

//! EVPN → fabric bridge (controller side, roadmap chunk B4a).
//!
//! The sibling `wren` routing daemon exposes a streaming EVPN feed over its Unix
//! control socket: a client connects, writes `monitor evpn\n`, and reads a
//! line-based stream (like `ip monitor`). This module
//!
//! 1. [`parse_evpn_event`] — a **pure** parser of that wire format,
//! 2. [`EvpnLearned`] — the controller's in-memory view of the remote EVPN
//!    state (type-2 MAC/IP routes + type-3 BUM flood VTEPs), and
//! 3. [`run_evpn_monitor`] — a resilient async client that keeps the learned
//!    state in sync and folds it into the per-host `NodeConfig` the controller
//!    already derives and pushes to agents.
//!
//! Only type-2 MAC/IP routes **with a bound IP** are programmable through the
//! existing datapath (they become an ARP-suppression `Neighbor` + an L3
//! `Tunnel` with `inner_dst = ip/32`, see `topology::derive_configs`). MAC-only
//! entries (no IP) and type-3 flood VTEPs are learned/held but **not** yet
//! programmed — they need the MAC-FDB / BUM datapath work coming in later
//! chunks (B1/B2). Holding them now keeps the wire contract stable so those
//! chunks only add a datapath, not a new feed.
//!
//! **Type-5 IP Prefix routes** (B7 symmetric IRB) become `IrbRoute` entries. A
//! route names its tenant only by L3 VNI, so `topology::derive_configs` joins it
//! against the fabric's IP-VRFs — which supply the L2 segments allowed to reach it
//! and the anycast gateway MAC to route it from — and expands it across those
//! segments. A route whose tenant this fabric does not host, or that arrived
//! without a Router's MAC, is held but not programmed.
//!
//! # Wire format (stable input contract)
//! ```text
//! + evpn vni <vni> mac <mac> ip <ipaddr> vtep <ipaddr>   # remote MAC/IP learned
//! + evpn vni <vni> mac <mac> vtep <ipaddr>               # same, no bound IP
//! - evpn vni <vni> mac <mac>                             # remote MAC withdrawn
//! + evpn vni <vni> flood <ipaddr>                        # BUM flood VTEP added
//! - evpn vni <vni> flood <ipaddr>                        # BUM flood VTEP removed
//! + evpn l3vni <vni> prefix <cidr> vtep <ipaddr> [router-mac <mac>] [gw <ipaddr>] [srv6 <sid>]
//! - evpn l3vni <vni> prefix <cidr>                       # remote subnet withdrawn
//! ± evpn es|df|ad|alias|mac-es ...                       # multihoming, see [`mh`]
//! % end-of-dump                                          # initial snapshot done
//! ```
//!
//! The prefix lines carry `l3vni`, a distinct keyword from the `vni` of the
//! bridging lines, and name the **routed** VNI of a tenant IP-VRF — a different
//! number space from the L2 VNIs above. That distinction is load-bearing: reading
//! a type-5 route as a bridging update would program a routed prefix into an L2
//! table.
//!
//! Every connection starts with a full dump. A withdrawal made while the
//! controller was not connected is never sent as a `-` line; it is just missing
//! from the next dump. So the dump is collected on the side ([`EvpnSync`]) and
//! becomes the learned state at `% end-of-dump`, except that entries it does not
//! name are held stale for [`STALE_HOLD`] (the BGP graceful-restart window)
//! before they are purged: a freshly restarted Wren dumps before BGP has
//! reconverged. A stream that ends before `% end-of-dump` changes nothing.
//!
//! **Multihoming** (RFC 7432 §8): the `es`, `df`, `ad`, `alias` and `mac-es`
//! lines are parsed and held by [`mh`] under the same dump and stale-hold rules
//! as everything else; `topology::derive_configs` turns them into each attached
//! host's designated-forwarder and split-horizon state.

pub mod aliasing;
pub mod mh;

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use log::{info, warn};
use mh::{MhEvent, MhKey, MhLearned};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::Instant,
};

use crate::{Shared, re_derive};

/// Backoff between reconnect attempts when the Wren socket is unavailable or the
/// stream drops. Kept short: the daemon may restart and we want to re-sync fast.
const RECONNECT_BACKOFF: Duration = Duration::from_secs(1);

/// One decoded line of the `monitor evpn` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvpnMonitorEvent {
    /// A remote type-2 MAC (optionally with a bound IP) reachable behind `vtep`.
    MacUpdate {
        vni: u32,
        mac: [u8; 6],
        ip: Option<IpAddr>,
        vtep: IpAddr,
        /// The advertising PE's `End.DT2U` service SID, when it runs an SRv6 data
        /// plane (RFC 9252). `None` on a VXLAN peer. Carried, not dropped: it is
        /// the *only* thing that says where to send an SRv6-encapsulated frame,
        /// and a fabric whose hosts run SRv6 has no VTEP IPv4 to fall back on.
        srv6_sid: Option<Ipv6Addr>,
    },
    /// A remote type-2 MAC was withdrawn.
    MacWithdraw { vni: u32, mac: [u8; 6] },
    /// A type-3 IMET BUM flood VTEP was added.
    FloodUpdate {
        vni: u32,
        vtep: IpAddr,
        /// The advertising PE's `End.DT2M` (flood) service SID on an SRv6 data
        /// plane. Distinct from the `End.DT2U` SID a [`Self::MacUpdate`] carries:
        /// RFC 9252 binds a SID to one behaviour, so a BUM copy sent to the
        /// unicast SID is bridged to a single MAC instead of flooded.
        srv6_sid: Option<Ipv6Addr>,
    },
    /// A type-3 IMET BUM flood VTEP was removed.
    FloodWithdraw { vni: u32, vtep: IpAddr },
    /// A remote tenant subnet (type-5 IP Prefix, RFC 9136) reachable by routing
    /// through `vtep` in the IP-VRF's L3 VNI. `router_mac` is the egress router's
    /// IRB MAC (RFC 9135) — the inner destination MAC symmetric IRB writes when it
    /// encapsulates toward that subnet.
    PrefixUpdate {
        l3_vni: u32,
        prefix: String,
        vtep: IpAddr,
        router_mac: Option<[u8; 6]>,
        gw: Option<IpAddr>,
        /// The advertising PE's service SID for this IP-VRF on an SRv6 data plane.
        srv6_sid: Option<Ipv6Addr>,
    },
    /// A remote tenant subnet was withdrawn.
    PrefixWithdraw { l3_vni: u32, prefix: String },
    /// A multihoming line (Ethernet Segment, DF, A-D, alias or MAC-to-segment).
    Mh(MhEvent),
    /// The initial snapshot is complete; later lines are live updates.
    EndOfDump,
}

/// Parse a lower-case colon-hex MAC (`aa:bb:cc:dd:ee:ff`) into six octets, or
/// `None` on anything malformed.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut octets = [0u8; 6];
    let mut parts = s.split(':');
    for slot in &mut octets {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    // Reject anything with a 7th field.
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// Parse one line of the `monitor evpn` stream. **Pure**: robust to arbitrary
/// whitespace, and returns `None` on anything unrecognized (usage/error lines,
/// partial lines, unknown `%` comments, garbage).
pub fn parse_evpn_event(line: &str) -> Option<EvpnMonitorEvent> {
    let t: Vec<&str> = line.split_whitespace().collect();

    // End-of-dump sentinel — the only recognized `%` line.
    if t.len() == 2 && t[0] == "%" && t[1] == "end-of-dump" {
        return Some(EvpnMonitorEvent::EndOfDump);
    }

    // Every real event is at least `<sign> evpn <vni|l3vni> <n> <kind> ...`.
    if t.len() < 6 {
        return None;
    }
    let sign = t[0];
    if (sign != "+" && sign != "-") || t[1] != "evpn" {
        return None;
    }
    // Multihoming lines name their kind right after `evpn`.
    if matches!(t[2], "es" | "df" | "ad" | "alias" | "mac-es") {
        return mh::parse_mh_event(&t).map(EvpnMonitorEvent::Mh);
    }
    // `l3vni` introduces the routed (type-5) lines; `vni` the bridging ones. Any
    // other keyword is a format we do not know and must skip, not guess at.
    if t[2] == "l3vni" {
        return parse_prefix_event(sign, &t);
    }
    if t[2] != "vni" {
        return None;
    }
    let vni: u32 = t[3].parse().ok()?;

    match t[4] {
        "flood" => {
            // `<sign> evpn vni V flood VT [srv6 SID]`.
            let vtep: IpAddr = t[5].parse().ok()?;
            if sign == "-" {
                // Withdraw names the endpoint, nothing more.
                return (t.len() == 6).then_some(EvpnMonitorEvent::FloodWithdraw { vni, vtep });
            }
            let srv6_sid = parse_tail_srv6(&t[6..])?;
            Some(EvpnMonitorEvent::FloodUpdate {
                vni,
                vtep,
                srv6_sid,
            })
        }
        "mac" => {
            let mac = parse_mac(t[5])?;
            if sign == "-" {
                // Withdraw is exactly `- evpn vni <vni> mac <mac>`.
                return (t.len() == 6).then_some(EvpnMonitorEvent::MacWithdraw { vni, mac });
            }
            // `+ evpn vni V mac M [ip IP] vtep VT [srv6 SID]`.
            //
            // Read as keyword/value pairs, NOT by token count. Counting was the
            // original shape and it failed the moment wren gained an SRv6 locator:
            // `... vtep VT srv6 SID` is ten tokens, the same length as the
            // `... ip IP vtep VT` form, so the `t[6] == "ip"` check rejected it and
            // every type-2 route in an SRv6 fabric was silently discarded. The
            // type-5 lines below already read their tail this way and say why; the
            // bridging lines never got the lesson. An unknown keyword still rejects
            // the whole line — a line we only half understand is one we would
            // program incompletely.
            let mut ip = None;
            let mut vtep = None;
            let mut srv6_sid = None;
            let mut rest = &t[6..];
            while let [key, value, tail @ ..] = rest {
                match *key {
                    "ip" => ip = Some(value.parse::<IpAddr>().ok()?),
                    "vtep" => vtep = Some(value.parse::<IpAddr>().ok()?),
                    "srv6" => srv6_sid = Some(value.parse::<Ipv6Addr>().ok()?),
                    _ => return None,
                }
                rest = tail;
            }
            // An odd trailing token means a key without its value.
            if !rest.is_empty() {
                return None;
            }
            Some(EvpnMonitorEvent::MacUpdate {
                vni,
                mac,
                ip,
                // The endpoint is not optional: a MAC with no way to reach it is
                // not a route.
                vtep: vtep?,
                srv6_sid,
            })
        }
        _ => None,
    }
}

/// Read an optional trailing `srv6 <sid>` pair off a line's tail, rejecting
/// anything else. Shared by the flood lines, whose only extension this is.
fn parse_tail_srv6(tail: &[&str]) -> Option<Option<Ipv6Addr>> {
    match tail {
        [] => Some(None),
        ["srv6", sid] => Some(Some(sid.parse().ok()?)),
        _ => None,
    }
}

/// Parse a type-5 line, already known to start `<sign> evpn l3vni ...`.
///
/// Unlike the bridging lines this cannot be matched on token count: the tail
/// (`router-mac`, `gw`, `srv6`) is optional and, being append-only by contract,
/// will grow. So the head is fixed and the tail is read as keyword/value pairs,
/// with an unknown keyword rejecting the line rather than being skipped — a line
/// we only half understand is one we would program incompletely.
fn parse_prefix_event(sign: &str, t: &[&str]) -> Option<EvpnMonitorEvent> {
    if t[4] != "prefix" {
        return None;
    }
    let l3_vni: u32 = t[3].parse().ok()?;
    let prefix = validated_cidr(t[5])?;

    if sign == "-" {
        // Withdraw is exactly `- evpn l3vni <vni> prefix <cidr>`.
        return (t.len() == 6).then_some(EvpnMonitorEvent::PrefixWithdraw { l3_vni, prefix });
    }
    // `+ evpn l3vni V prefix P vtep VT [router-mac M] [gw G] [srv6 S]`
    if t.len() < 8 || t[6] != "vtep" {
        return None;
    }
    let vtep: IpAddr = t[7].parse().ok()?;
    let mut router_mac = None;
    let mut gw = None;
    let mut srv6_sid = None;
    let mut rest = &t[8..];
    while let [key, value, tail @ ..] = rest {
        match *key {
            "router-mac" => router_mac = Some(parse_mac(value)?),
            "gw" => gw = Some(value.parse().ok()?),
            // The SRv6 service SID is the alternative to VXLAN encapsulation. It
            // used to be validated and thrown away, on the grounds that the
            // datapath was VXLAN-only; it no longer is, and a discarded SID is a
            // routed prefix an SRv6 host cannot reach.
            "srv6" => srv6_sid = Some(value.parse::<Ipv6Addr>().ok()?),
            _ => return None,
        }
        rest = tail;
    }
    // An odd trailing token means a key without its value.
    if !rest.is_empty() {
        return None;
    }
    Some(EvpnMonitorEvent::PrefixUpdate {
        l3_vni,
        prefix,
        vtep,
        router_mac,
        gw,
        srv6_sid,
    })
}

/// Accept `addr/len` only if both halves parse and the length fits the address
/// family. The prefix is the map key a route is later programmed under, so a
/// malformed one must be rejected at the parser rather than stored as a string
/// that fails much later.
fn validated_cidr(s: &str) -> Option<String> {
    let (addr, len) = s.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (len <= max).then(|| s.to_string())
}

/// A single learned type-2 MAC: which `vtep` hosts it and, optionally, the
/// tenant IP bound to it (present ⇒ programmable as ARP suppression + L3 route).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedMac {
    pub vtep: IpAddr,
    pub ip: Option<IpAddr>,
    /// The advertising PE's `End.DT2U` service SID when it runs SRv6. `None` on a
    /// VXLAN peer, which is also how a derive decides which overlay table this
    /// MAC belongs in.
    pub srv6_sid: Option<Ipv6Addr>,
}

/// The controller's in-memory view of the remote EVPN state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EvpnLearned {
    /// `(vni, mac) -> where it lives`. `BTreeMap` for deterministic derive order.
    macs: BTreeMap<(u32, [u8; 6]), LearnedMac>,
    /// `vni -> {flood VTEP -> its End.DT2M SID, if any}` (type-3 IMET). A map
    /// rather than a set because an SRv6 peer's flood target is its `End.DT2M`
    /// SID, and the VTEP address alone cannot reach it; withdrawal still keys on
    /// the VTEP, which is what the withdraw line names.
    floods: BTreeMap<u32, BTreeMap<IpAddr, Option<Ipv6Addr>>>,
    /// `(l3_vni, prefix) -> where to route it`. Keyed on the pair, not the prefix
    /// alone: two tenants routinely use the same RFC 1918 subnet, and collapsing
    /// them onto one key would send one tenant's traffic to the other's VTEP.
    prefixes: BTreeMap<(u32, String), LearnedPrefix>,
    /// Multihoming state: segments, DF results, A-D routes, alias sets and
    /// MAC-to-segment bindings.
    mh: MhLearned,
}

/// A single learned type-5 subnet: which `vtep` routes it and the egress router's
/// IRB MAC to write as the inner destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedPrefix {
    pub vtep: IpAddr,
    /// RFC 9135 Router's MAC. `None` when the advertising PE omitted it — such a
    /// route is held but not programmable over either overlay, since there is no
    /// inner destination MAC to encapsulate toward.
    pub router_mac: Option<[u8; 6]>,
    pub gw: Option<IpAddr>,
    /// The advertising PE's service SID for this IP-VRF when it runs SRv6.
    pub srv6_sid: Option<Ipv6Addr>,
}

impl EvpnLearned {
    /// Fold one event into the learned state, returning whether anything changed
    /// (so the caller can skip a needless re-derive). `EndOfDump` never changes
    /// state and returns `false`.
    pub fn apply(&mut self, ev: &EvpnMonitorEvent) -> bool {
        match ev {
            EvpnMonitorEvent::MacUpdate {
                vni,
                mac,
                ip,
                vtep,
                srv6_sid,
            } => {
                let key = (*vni, *mac);
                let next = LearnedMac {
                    vtep: *vtep,
                    ip: *ip,
                    srv6_sid: *srv6_sid,
                };
                match self.macs.get(&key) {
                    Some(cur) if *cur == next => false,
                    _ => {
                        self.macs.insert(key, next);
                        true
                    }
                }
            }
            EvpnMonitorEvent::MacWithdraw { vni, mac } => self.macs.remove(&(*vni, *mac)).is_some(),
            EvpnMonitorEvent::FloodUpdate {
                vni,
                vtep,
                srv6_sid,
            } => {
                // `insert` on a map returns the *previous* value, so compare rather
                // than trusting its return: re-learning the same endpoint with the
                // same SID must report "unchanged" and skip a needless re-derive.
                let set = self.floods.entry(*vni).or_default();
                match set.get(vtep) {
                    Some(cur) if cur == srv6_sid => false,
                    _ => {
                        set.insert(*vtep, *srv6_sid);
                        true
                    }
                }
            }
            EvpnMonitorEvent::FloodWithdraw { vni, vtep } => {
                let Some(set) = self.floods.get_mut(vni) else {
                    return false;
                };
                let removed = set.remove(vtep).is_some();
                if set.is_empty() {
                    self.floods.remove(vni);
                }
                removed
            }
            EvpnMonitorEvent::PrefixUpdate {
                l3_vni,
                prefix,
                vtep,
                router_mac,
                gw,
                srv6_sid,
            } => {
                let key = (*l3_vni, prefix.clone());
                let next = LearnedPrefix {
                    vtep: *vtep,
                    router_mac: *router_mac,
                    gw: *gw,
                    srv6_sid: *srv6_sid,
                };
                match self.prefixes.get(&key) {
                    Some(cur) if *cur == next => false,
                    _ => {
                        self.prefixes.insert(key, next);
                        true
                    }
                }
            }
            EvpnMonitorEvent::PrefixWithdraw { l3_vni, prefix } => {
                self.prefixes.remove(&(*l3_vni, prefix.clone())).is_some()
            }
            EvpnMonitorEvent::Mh(ev) => self.mh.apply(ev),
            EvpnMonitorEvent::EndOfDump => false,
        }
    }

    /// The learned multihoming state.
    pub fn mh(&self) -> &MhLearned {
        &self.mh
    }

    /// Replace the whole learned state with `next`, returning whether it
    /// differed (so the caller can skip a needless re-derive).
    pub fn replace(&mut self, next: EvpnLearned) -> bool {
        if *self == next {
            return false;
        }
        *self = next;
        true
    }

    /// Iterate learned type-2 MACs as `(vni, mac, &LearnedMac)`, in a
    /// deterministic order (the derive step relies on this for stable output).
    pub fn iter_macs(&self) -> impl Iterator<Item = (u32, [u8; 6], &LearnedMac)> {
        self.macs.iter().map(|((vni, mac), v)| (*vni, *mac, v))
    }

    /// The learned type-3 BUM flood endpoints per VNI, each mapped to the
    /// advertising PE's `End.DT2M` service SID when it runs SRv6 (`None` on a
    /// VXLAN peer).
    pub fn floods(&self) -> &BTreeMap<u32, BTreeMap<IpAddr, Option<Ipv6Addr>>> {
        &self.floods
    }

    /// Iterate learned type-5 subnets as `(l3_vni, prefix, &LearnedPrefix)`, in a
    /// deterministic order.
    ///
    /// Joined against the topology's IP-VRFs to derive symmetric-IRB routes: a
    /// route names its tenant only by L3 VNI, and the IP-VRF supplies the segments
    /// that may reach it plus the gateway MAC to route it from. Without that join
    /// the derive would have to guess the tenant a subnet belongs to — and guessing
    /// wrong routes one tenant's traffic into another's.
    pub fn iter_prefixes(&self) -> impl Iterator<Item = (u32, &str, &LearnedPrefix)> {
        self.prefixes
            .iter()
            .map(|((vni, p), v)| (*vni, p.as_str(), v))
    }
}

/// How long an entry missing from a reconnect's dump stays in effect, stale,
/// before it is purged. Matches the BGP graceful-restart window this stack
/// uses (routes are retained ~120 s across a restart): a Wren that restarts
/// dumps before its sessions have reconverged, so an entry absent from that
/// first dump is as likely late as withdrawn. Withdrawing it at once would
/// pull every remote MAC, flood VTEP and prefix from all node configs until
/// BGP came back.
pub const STALE_HOLD: Duration = Duration::from_secs(120);

/// The identity of one learned entry: what a withdraw line names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum EntryKey {
    Mac(u32, [u8; 6]),
    Flood(u32, IpAddr),
    Prefix(u32, String),
    Mh(MhKey),
}

impl EntryKey {
    /// The entry an event adds or withdraws; `None` for `EndOfDump`.
    fn of(ev: &EvpnMonitorEvent) -> Option<Self> {
        Some(match ev {
            EvpnMonitorEvent::MacUpdate { vni, mac, .. }
            | EvpnMonitorEvent::MacWithdraw { vni, mac } => Self::Mac(*vni, *mac),
            EvpnMonitorEvent::FloodUpdate { vni, vtep, .. }
            | EvpnMonitorEvent::FloodWithdraw { vni, vtep } => Self::Flood(*vni, *vtep),
            EvpnMonitorEvent::PrefixUpdate { l3_vni, prefix, .. }
            | EvpnMonitorEvent::PrefixWithdraw { l3_vni, prefix } => {
                Self::Prefix(*l3_vni, prefix.clone())
            }
            EvpnMonitorEvent::Mh(ev) => Self::Mh(MhKey::of(ev)),
            EvpnMonitorEvent::EndOfDump => return None,
        })
    }

    /// The withdraw line that removes this entry.
    fn withdraw(&self) -> EvpnMonitorEvent {
        match self {
            Self::Mac(vni, mac) => EvpnMonitorEvent::MacWithdraw {
                vni: *vni,
                mac: *mac,
            },
            Self::Flood(vni, vtep) => EvpnMonitorEvent::FloodWithdraw {
                vni: *vni,
                vtep: *vtep,
            },
            Self::Prefix(l3_vni, prefix) => EvpnMonitorEvent::PrefixWithdraw {
                l3_vni: *l3_vni,
                prefix: prefix.clone(),
            },
            Self::Mh(key) => EvpnMonitorEvent::Mh(key.withdraw()),
        }
    }
}

impl EvpnLearned {
    /// Every entry's identity.
    fn keys(&self) -> Vec<EntryKey> {
        let macs = self.macs.keys().map(|&(vni, mac)| EntryKey::Mac(vni, mac));
        let floods = self
            .floods
            .iter()
            .flat_map(|(vni, vteps)| vteps.keys().map(move |vtep| EntryKey::Flood(*vni, *vtep)));
        let prefixes = self
            .prefixes
            .keys()
            .map(|(vni, prefix)| EntryKey::Prefix(*vni, prefix.clone()));
        let mh = self.mh.keys().map(EntryKey::Mh);
        macs.chain(floods).chain(prefixes).chain(mh).collect()
    }

    fn contains(&self, key: &EntryKey) -> bool {
        match key {
            EntryKey::Mac(vni, mac) => self.macs.contains_key(&(*vni, *mac)),
            EntryKey::Flood(vni, vtep) => {
                self.floods.get(vni).is_some_and(|v| v.contains_key(vtep))
            }
            EntryKey::Prefix(vni, prefix) => self.prefixes.contains_key(&(*vni, prefix.clone())),
            EntryKey::Mh(key) => self.mh.contains(key),
        }
    }

    /// Copy the entry `key` names from `from`, if it holds one.
    fn copy_entry(&mut self, from: &EvpnLearned, key: &EntryKey) {
        match key {
            EntryKey::Mac(vni, mac) => {
                if let Some(entry) = from.macs.get(&(*vni, *mac)) {
                    self.macs.insert((*vni, *mac), entry.clone());
                }
            }
            EntryKey::Flood(vni, vtep) => {
                if let Some(sid) = from.floods.get(vni).and_then(|v| v.get(vtep)) {
                    self.floods.entry(*vni).or_default().insert(*vtep, *sid);
                }
            }
            EntryKey::Prefix(vni, prefix) => {
                let k = (*vni, prefix.clone());
                if let Some(entry) = from.prefixes.get(&k) {
                    self.prefixes.insert(k, entry.clone());
                }
            }
            EntryKey::Mh(key) => self.mh.copy_entry(&from.mh, key),
        }
    }
}

/// The Wren-facing half of the `monitor evpn` client, free of I/O and of the
/// clock: time comes in as an explicit `now`. One lives for the whole monitor
/// task, across reconnects.
///
/// Every (re)connect starts with a full dump of Wren's EVPN state. Anything Wren
/// withdrew while we were not connected is simply absent from it — no withdraw
/// line will ever say so — so the dump cannot just be applied on top of what we
/// hold. It is built into a fresh [`EvpnLearned`] and, at `% end-of-dump`,
/// becomes the learned state, except that an entry we held which the dump does
/// not name is kept in effect as **stale** for [`STALE_HOLD`] and only then
/// purged ([`Self::purge_expired`]). A stale entry that is announced again (live,
/// or in a later dump) is fresh again; a live withdraw removes it at once.
///
/// Until `% end-of-dump` the previous state stays in effect untouched, so a
/// stream that ends mid-dump neither wipes nor partially replaces it.
#[derive(Debug, Default)]
pub struct EvpnSync {
    /// The dump being received; `None` outside a dump (live updates).
    dump: Option<EvpnLearned>,
    /// Entries in effect only because they are being held, with the time each
    /// is purged. Every key here is also in the live state.
    stale: BTreeMap<EntryKey, Instant>,
}

impl EvpnSync {
    pub fn new() -> Self {
        Self::default()
    }

    /// A connection was made: the next events are its initial dump. A dump a
    /// previous connection left unfinished is discarded.
    pub fn start_dump(&mut self) {
        self.dump = Some(EvpnLearned::default());
    }

    /// Whether a connection's initial dump is still being received.
    pub fn is_dumping(&self) -> bool {
        self.dump.is_some()
    }

    /// Discard an unfinished dump, returning whether there was one.
    pub fn abandon_dump(&mut self) -> bool {
        self.dump.take().is_some()
    }

    /// How many entries are currently held stale.
    pub fn stale_len(&self) -> usize {
        self.stale.len()
    }

    /// When the next stale entry is due to be purged, if any is held.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.stale.values().min().copied()
    }

    /// Consume one parsed event at time `now`, updating `live` where the event
    /// takes effect. Returns whether `live` changed (so node configs must be
    /// re-derived).
    pub fn feed(&mut self, ev: EvpnMonitorEvent, now: Instant, live: &mut EvpnLearned) -> bool {
        match self.dump.take() {
            Some(snapshot) if ev == EvpnMonitorEvent::EndOfDump => {
                self.finish_dump(snapshot, now, live)
            }
            Some(mut snapshot) => {
                snapshot.apply(&ev);
                self.dump = Some(snapshot);
                false
            }
            None => {
                // A live announcement makes a stale entry fresh; a live
                // withdraw removes it. Either way it is no longer held.
                if let Some(key) = EntryKey::of(&ev) {
                    self.stale.remove(&key);
                }
                live.apply(&ev)
            }
        }
    }

    /// The dump is complete: it becomes the learned state, plus every entry we
    /// held that it does not name, kept stale. An entry already stale keeps its
    /// deadline — a Wren that keeps restarting must not keep it alive forever.
    fn finish_dump(&mut self, snapshot: EvpnLearned, now: Instant, live: &mut EvpnLearned) -> bool {
        let mut next = snapshot;
        let deadline = now + STALE_HOLD;
        for key in live.keys() {
            if next.contains(&key) {
                self.stale.remove(&key);
            } else {
                next.copy_entry(live, &key);
                self.stale.entry(key).or_insert(deadline);
            }
        }
        live.replace(next)
    }

    /// Remove every stale entry whose deadline is at or before `now`. Returns
    /// whether `live` changed.
    pub fn purge_expired(&mut self, now: Instant, live: &mut EvpnLearned) -> bool {
        let mut expired = Vec::new();
        self.stale.retain(|key, deadline| {
            if *deadline <= now {
                expired.push(key.clone());
                false
            } else {
                true
            }
        });
        let mut changed = false;
        for key in expired {
            changed |= live.apply(&key.withdraw());
        }
        changed
    }
}

/// Long-lived task: subscribe to Wren's `monitor evpn` feed and keep the
/// controller's [`EvpnLearned`] in sync, re-deriving (and thus re-pushing) node
/// configs whenever the learned state changes. Never panics the controller: on
/// any I/O error or disconnect it logs and reconnects with a bounded backoff, so
/// a Wren restart (or Wren not being up yet) is transparent. Stale entries keep
/// expiring while it is disconnected: if Wren stays down past [`STALE_HOLD`],
/// purging them is the right outcome.
pub async fn run_evpn_monitor(socket: PathBuf, shared: Arc<Shared>) {
    info!("evpn monitor: watching wren socket {}", socket.display());
    let mut sync = EvpnSync::new();
    loop {
        match monitor_once(&socket, &shared, &mut sync).await {
            Ok(()) => info!("evpn monitor: stream ended; reconnecting"),
            Err(e) => warn!("evpn monitor: {e}; retry in {RECONNECT_BACKOFF:?}"),
        }
        purging(tokio::time::sleep(RECONNECT_BACKOFF), &shared, &mut sync).await;
    }
}

/// One connection lifecycle: connect, request the feed, and apply lines until
/// EOF/error, purging expired stale entries whenever one falls due. The initial
/// dump becomes the learned state at `% end-of-dump` (see [`EvpnSync`]), with
/// one re-derive if that changed anything; live changes after that trigger a
/// re-derive each.
async fn monitor_once(
    socket: &Path,
    shared: &Arc<Shared>,
    sync: &mut EvpnSync,
) -> std::io::Result<()> {
    let mut stream = purging(UnixStream::connect(socket), shared, sync).await?;
    stream.write_all(b"monitor evpn\n").await?;
    let (rd, _wr) = stream.into_split();
    let mut lines = BufReader::new(rd).lines();

    let mut routes_known = false;
    sync.start_dump();
    while let Some(line) = purging(lines.next_line(), shared, sync).await? {
        let Some(ev) = parse_evpn_event(&line) else {
            // Usage and unknown lines are skipped. An `error:` line is Wren
            // explaining why it is about to close the stream (e.g. this client
            // fell behind); the reconnect that follows re-syncs from a dump.
            if line.trim_start().starts_with("error:") {
                warn!("evpn monitor: wren: {}", line.trim());
            }
            continue;
        };
        let ends_dump = sync.is_dumping() && ev == EvpnMonitorEvent::EndOfDump;
        let changed = {
            let mut live = shared.evpn_learned.write().await;
            let changed = sync.feed(ev, Instant::now(), &mut live);
            if ends_dump {
                log_snapshot(&live, sync.stale_len());
            }
            // A Wren that has only just started knows no routes yet.
            routes_known |= ends_dump && !live.keys().is_empty();
            changed
        };
        if changed {
            trigger_rederive(shared).await;
        }
        if routes_known {
            shared.readiness.routes_are_known();
        }
    }
    if sync.abandon_dump() {
        info!("evpn monitor: stream ended before end-of-dump; keeping the previous learned state");
    }
    Ok(())
}

/// Summarise the learned state after a dump. Flood VTEPs are counted but not
/// programmed yet (held for the BUM datapath, B2).
fn log_snapshot(live: &EvpnLearned, stale: usize) {
    let macs = live.iter_macs().count();
    let floods: usize = live.floods().values().map(BTreeMap::len).sum();
    let prefixes = live.iter_prefixes().count();
    let (segments, dfs, mac_es) = live.mh().counts();
    info!(
        "evpn monitor: snapshot complete ({macs} mac(s), {floods} flood vtep(s) held, \
         {prefixes} prefix(es), {segments} ethernet segment(s), {dfs} df result(s), \
         {mac_es} multihomed mac(s)); {stale} entr(y/ies) absent from the dump held \
         stale for up to {STALE_HOLD:?}"
    );
}

/// Drive `fut` to completion, purging expired stale entries (and re-deriving)
/// whenever one falls due in the meantime. `fut` is polled to completion, never
/// dropped half-way, so this is safe around a line reader.
async fn purging<F: Future>(fut: F, shared: &Arc<Shared>, sync: &mut EvpnSync) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    loop {
        let deadline = sync.next_deadline();
        tokio::select! {
            // Purge first when both are ready, so an entry due by the time
            // `fut` completes is gone before the caller goes on.
            biased;
            () = sleep_until_some(deadline) => purge_stale(shared, sync).await,
            out = &mut fut => return out,
        }
    }
}

/// Sleep until `deadline`, or forever if there is none.
async fn sleep_until_some(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn purge_stale(shared: &Arc<Shared>, sync: &mut EvpnSync) {
    let changed = sync.purge_expired(Instant::now(), &mut *shared.evpn_learned.write().await);
    if changed {
        info!("evpn monitor: purged stale entries not re-announced within {STALE_HOLD:?}");
        trigger_rederive(shared).await;
    }
}

/// Re-derive every node config from the topology + learned EVPN state and push
/// any changes. A derive failure is logged, not fatal — the monitor keeps
/// running so the next update can recover.
async fn trigger_rederive(shared: &Arc<Shared>) {
    if let Err(e) = re_derive(shared).await {
        warn!("evpn monitor: re-derive failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> [u8; 6] {
        parse_mac(s).unwrap()
    }

    #[test]
    fn parses_mac_update_with_ip() {
        let ev = parse_evpn_event(
            "+ evpn vni 4200000 mac aa:bb:cc:dd:ee:ff ip 192.168.5.7 vtep 10.0.0.2",
        )
        .unwrap();
        assert_eq!(
            ev,
            EvpnMonitorEvent::MacUpdate {
                vni: 4_200_000,
                mac: mac("aa:bb:cc:dd:ee:ff"),
                ip: Some("192.168.5.7".parse().unwrap()),
                vtep: "10.0.0.2".parse().unwrap(),
                srv6_sid: None,
            }
        );
    }

    #[test]
    fn parses_mac_update_without_ip() {
        let ev = parse_evpn_event("+ evpn vni 100 mac 02:00:00:00:00:11 vtep 10.0.0.9").unwrap();
        assert_eq!(
            ev,
            EvpnMonitorEvent::MacUpdate {
                vni: 100,
                mac: mac("02:00:00:00:00:11"),
                ip: None,
                vtep: "10.0.0.9".parse().unwrap(),
                srv6_sid: None,
            }
        );
    }

    #[test]
    fn parses_v6_vtep_and_ip() {
        let ev =
            parse_evpn_event("+ evpn vni 7 mac aa:bb:cc:dd:ee:ff ip 2001:db8::1 vtep 2001:db8::2")
                .unwrap();
        assert_eq!(
            ev,
            EvpnMonitorEvent::MacUpdate {
                vni: 7,
                mac: mac("aa:bb:cc:dd:ee:ff"),
                ip: Some("2001:db8::1".parse().unwrap()),
                vtep: "2001:db8::2".parse().unwrap(),
                srv6_sid: None,
            }
        );
    }

    #[test]
    fn parses_mac_withdraw() {
        let ev = parse_evpn_event("- evpn vni 100 mac 02:00:00:00:00:11").unwrap();
        assert_eq!(
            ev,
            EvpnMonitorEvent::MacWithdraw {
                vni: 100,
                mac: mac("02:00:00:00:00:11"),
            }
        );
    }

    #[test]
    fn parses_flood_add_and_remove() {
        assert_eq!(
            parse_evpn_event("+ evpn vni 100 flood 10.0.0.2").unwrap(),
            EvpnMonitorEvent::FloodUpdate {
                vni: 100,
                vtep: "10.0.0.2".parse().unwrap(),
                srv6_sid: None,
            }
        );
        assert_eq!(
            parse_evpn_event("- evpn vni 100 flood 10.0.0.2").unwrap(),
            EvpnMonitorEvent::FloodWithdraw {
                vni: 100,
                vtep: "10.0.0.2".parse().unwrap(),
            }
        );
    }

    /// The bridging lines wren actually emits once an `srv6-locator` is
    /// configured — and the regression that made an SRv6 fabric silently
    /// unreachable.
    ///
    /// `... vtep VT srv6 SID` is ten tokens, exactly as many as `... ip IP vtep
    /// VT`, so the old count-based parser matched the ten-token arm, found `t[6]`
    /// was `vtep` rather than `ip`, and returned `None`. Every type-2 MAC route in
    /// the fabric was dropped at the parser, with no log line and no counter: the
    /// MAC-FDB simply never filled. The twelve-token form (ip *and* srv6) fell off
    /// the end of the match entirely.
    #[test]
    fn a_mac_line_carrying_an_srv6_sid_is_not_dropped() {
        let sid: Ipv6Addr = "fc00:0:1:0:2774::".parse().unwrap();

        // Ten tokens, the shape that used to be rejected.
        assert_eq!(
            parse_evpn_event(
                "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep 10.0.0.1 srv6 fc00:0:1:0:2774::"
            )
            .unwrap(),
            EvpnMonitorEvent::MacUpdate {
                vni: 10100,
                mac: [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01],
                ip: None,
                vtep: "10.0.0.1".parse().unwrap(),
                srv6_sid: Some(sid),
            }
        );

        // Twelve tokens: a bound IP *and* a SID.
        assert_eq!(
            parse_evpn_event(
                "+ evpn vni 10100 mac 02:00:5e:00:00:01 ip 10.100.0.5 vtep 10.0.0.1 srv6 fc00:0:1:0:2774::"
            )
            .unwrap(),
            EvpnMonitorEvent::MacUpdate {
                vni: 10100,
                mac: [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01],
                ip: Some("10.100.0.5".parse().unwrap()),
                vtep: "10.0.0.1".parse().unwrap(),
                srv6_sid: Some(sid),
            }
        );

        // A flood line carries the peer's *End.DT2M* SID — a different SID from the
        // unicast one above, and the only thing that can address a BUM copy.
        assert_eq!(
            parse_evpn_event("+ evpn vni 10100 flood 10.0.0.1 srv6 fc00:0:1:1:2774::").unwrap(),
            EvpnMonitorEvent::FloodUpdate {
                vni: 10100,
                vtep: "10.0.0.1".parse().unwrap(),
                srv6_sid: Some("fc00:0:1:1:2774::".parse().unwrap()),
            }
        );
    }

    /// Reading the tail as keyword/value pairs must not become "accept anything":
    /// an unknown keyword, a keyword without its value, or an unparsable SID still
    /// rejects the whole line. A half-understood line is one we would program
    /// incompletely, which is worse than not programming it at all.
    #[test]
    fn a_loosely_read_tail_is_still_a_strict_one() {
        for bad in [
            // unknown keyword
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep 10.0.0.1 label 17",
            // keyword with no value
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep 10.0.0.1 srv6",
            // SID that is not an address
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep 10.0.0.1 srv6 not-a-sid",
            // an SRv6 SID where an IPv4 VTEP belongs
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep fc00::1 srv6 10.0.0.1",
            // no endpoint at all: a MAC with no way to reach it is not a route
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 srv6 fc00:0:1:0:2774::",
            // flood lines take only the srv6 pair
            "+ evpn vni 10100 flood 10.0.0.1 gw 10.0.0.254",
        ] {
            assert_eq!(
                parse_evpn_event(bad),
                None,
                "should have been refused: {bad}"
            );
        }
    }

    /// The full type-5 line, every optional field present. The Router's MAC is the
    /// inner destination symmetric IRB encapsulates toward, and the SRv6 SID is
    /// where an SRv6 host encapsulates *to*; both must survive the parse. The SID
    /// used to be validated and thrown away here, which was defensible only while
    /// the datapath was VXLAN-only.
    #[test]
    fn parses_prefix_update_with_full_tail() {
        let ev = parse_evpn_event(
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1 \
             router-mac 02:00:5e:00:00:aa gw 10.20.0.1 srv6 fc00:0:1:200:c3b4::",
        )
        .unwrap();
        assert_eq!(
            ev,
            EvpnMonitorEvent::PrefixUpdate {
                l3_vni: 50100,
                prefix: "10.20.0.0/24".into(),
                vtep: "10.0.0.1".parse().unwrap(),
                router_mac: Some([0x02, 0x00, 0x5e, 0x00, 0x00, 0xaa]),
                gw: Some("10.20.0.1".parse().unwrap()),
                srv6_sid: Some("fc00:0:1:200:c3b4::".parse().unwrap()),
            }
        );
    }

    /// The tail is optional and order-independent — it is read as keyword/value
    /// pairs precisely so a line carrying only some of it still parses.
    #[test]
    fn parses_prefix_update_with_partial_and_reordered_tail() {
        let bare =
            parse_evpn_event("+ evpn l3vni 7 prefix 2001:db8::/64 vtep 2001:db8::9").unwrap();
        assert_eq!(
            bare,
            EvpnMonitorEvent::PrefixUpdate {
                l3_vni: 7,
                prefix: "2001:db8::/64".into(),
                vtep: "2001:db8::9".parse().unwrap(),
                router_mac: None,
                gw: None,
                srv6_sid: None,
            }
        );
        let a = parse_evpn_event(
            "+ evpn l3vni 7 prefix 10.0.0.0/8 vtep 10.0.0.1 router-mac aa:bb:cc:dd:ee:ff gw 10.0.0.1",
        );
        let b = parse_evpn_event(
            "+ evpn l3vni 7 prefix 10.0.0.0/8 vtep 10.0.0.1 gw 10.0.0.1 router-mac aa:bb:cc:dd:ee:ff",
        );
        assert_eq!(a, b);
        assert!(a.is_some());
    }

    #[test]
    fn parses_prefix_withdraw() {
        assert_eq!(
            parse_evpn_event("- evpn l3vni 50100 prefix 10.20.0.0/24").unwrap(),
            EvpnMonitorEvent::PrefixWithdraw {
                l3_vni: 50100,
                prefix: "10.20.0.0/24".into(),
            }
        );
    }

    /// An unknown tail keyword rejects the whole line. Skipping it instead would
    /// mean programming a route from a line we only half understood — and the
    /// format is append-only exactly so a future field is a reason to upgrade, not
    /// to silently misread.
    #[test]
    fn rejects_malformed_prefix_lines() {
        for bad in [
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1 encap vxlan", // unknown key
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1 router-mac",  // key, no value
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1 router-mac zz:bb:cc:dd:ee:ff",
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep notanip",
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 10.0.0.1", // missing `vtep`
            "+ evpn l3vni 50100 prefix 10.20.0.0 vtep 10.0.0.1", // not a cidr
            "+ evpn l3vni 50100 prefix 10.20.0.0/33 vtep 10.0.0.1", // v4 length overflow
            "+ evpn l3vni notanumber prefix 10.20.0.0/24 vtep 10.0.0.1",
            "- evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1", // withdraw with a tail
            "+ evpn l4vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1", // unknown keyword
        ] {
            assert!(parse_evpn_event(bad).is_none(), "should reject: {bad}");
        }
    }

    /// The routed VNI is a separate number space from the bridged one: the same
    /// number as an L2 VNI must not collide, and the same prefix in two tenants
    /// must stay two routes.
    #[test]
    fn prefixes_are_keyed_per_l3_vni() {
        let mut learned = EvpnLearned::default();
        for (vni, vtep) in [(50100u32, "10.0.0.1"), (50200, "10.0.0.2")] {
            assert!(learned.apply(&EvpnMonitorEvent::PrefixUpdate {
                l3_vni: vni,
                prefix: "10.20.0.0/24".into(),
                vtep: vtep.parse().unwrap(),
                router_mac: None,
                gw: None,
                srv6_sid: None,
            }));
        }
        assert_eq!(learned.iter_prefixes().count(), 2);
        // A bridging entry on a numerically equal VNI is a different table.
        assert!(learned.apply(&EvpnMonitorEvent::MacUpdate {
            vni: 50100,
            mac: mac("aa:bb:cc:dd:ee:ff"),
            ip: None,
            vtep: "10.0.0.1".parse().unwrap(),
            srv6_sid: None,
        }));
        assert_eq!(learned.iter_prefixes().count(), 2);

        // Re-applying the identical route reports no change, so the controller
        // does not re-derive and re-push every host config for nothing.
        assert!(!learned.apply(&EvpnMonitorEvent::PrefixUpdate {
            l3_vni: 50100,
            prefix: "10.20.0.0/24".into(),
            vtep: "10.0.0.1".parse().unwrap(),
            router_mac: None,
            gw: None,
            srv6_sid: None,
        }));
        // A withdraw removes only its own tenant's route.
        assert!(learned.apply(&EvpnMonitorEvent::PrefixWithdraw {
            l3_vni: 50100,
            prefix: "10.20.0.0/24".into(),
        }));
        let rest: Vec<_> = learned.iter_prefixes().map(|(v, p, _)| (v, p)).collect();
        assert_eq!(rest, vec![(50200, "10.20.0.0/24")]);
        assert!(!learned.apply(&EvpnMonitorEvent::PrefixWithdraw {
            l3_vni: 50100,
            prefix: "10.20.0.0/24".into(),
        }));
    }

    #[test]
    fn parses_end_of_dump() {
        assert_eq!(
            parse_evpn_event("% end-of-dump").unwrap(),
            EvpnMonitorEvent::EndOfDump
        );
    }

    #[test]
    fn tolerates_extra_whitespace() {
        let ev = parse_evpn_event("  +   evpn  vni 100   mac aa:bb:cc:dd:ee:ff   vtep  10.0.0.2 ")
            .unwrap();
        assert!(matches!(ev, EvpnMonitorEvent::MacUpdate { vni: 100, .. }));
    }

    #[test]
    fn rejects_garbage_and_partial_lines() {
        for bad in [
            "",
            "   ",
            "% something-else",
            "% end-of-dump extra",
            "garbage line",
            "+ evpn vni", // truncated
            "+ evpn vni notanumber mac aa:bb:cc:dd:ee:ff vtep 10.0.0.2",
            "+ evpn vni 100 mac zz:zz:zz:zz:zz:zz vtep 10.0.0.2", // bad mac
            "+ evpn vni 100 mac aa:bb:cc:dd:ee:ff vtep notanip",
            "+ evpn vni 100 mac aa:bb:cc:dd:ee:ff", // no vtep
            "+ evpn vni 100 mac aa:bb:cc:dd:ee:ff ip 1.2.3.4", // ip but no vtep
            "* evpn vni 100 flood 10.0.0.2",        // bad sign
            "+ bgp vni 100 flood 10.0.0.2",         // wrong keyword
            "- evpn vni 100 mac aa:bb:cc:dd:ee:ff vtep 10.0.0.2", // withdraw w/ trailer
        ] {
            assert!(parse_evpn_event(bad).is_none(), "should reject: {bad:?}");
        }
    }

    #[test]
    fn apply_add_replace_withdraw_change_detection() {
        let mut learned = EvpnLearned::default();
        let add = EvpnMonitorEvent::MacUpdate {
            vni: 100,
            mac: mac("aa:bb:cc:dd:ee:ff"),
            ip: Some("192.168.1.5".parse().unwrap()),
            vtep: "10.0.0.2".parse().unwrap(),
            srv6_sid: None,
        };
        // First apply: state changes.
        assert!(learned.apply(&add));
        // Idempotent re-apply of the identical entry: no change.
        assert!(!learned.apply(&add));
        // Same key, different vtep: a change (replace).
        let moved = EvpnMonitorEvent::MacUpdate {
            vni: 100,
            mac: mac("aa:bb:cc:dd:ee:ff"),
            ip: Some("192.168.1.5".parse().unwrap()),
            vtep: "10.0.0.3".parse().unwrap(),
            srv6_sid: None,
        };
        assert!(learned.apply(&moved));
        assert_eq!(learned.iter_macs().count(), 1);
        let (_, _, lm) = learned.iter_macs().next().unwrap();
        assert_eq!(lm.vtep, "10.0.0.3".parse::<IpAddr>().unwrap());

        // Withdraw removes it (change); a second withdraw is a no-op.
        let wd = EvpnMonitorEvent::MacWithdraw {
            vni: 100,
            mac: mac("aa:bb:cc:dd:ee:ff"),
        };
        assert!(learned.apply(&wd));
        assert!(!learned.apply(&wd));
        assert_eq!(learned.iter_macs().count(), 0);
    }

    #[test]
    fn apply_flood_add_remove_and_end_of_dump() {
        let mut learned = EvpnLearned::default();
        let add = EvpnMonitorEvent::FloodUpdate {
            vni: 100,
            vtep: "10.0.0.2".parse().unwrap(),
            srv6_sid: None,
        };
        assert!(learned.apply(&add));
        assert!(!learned.apply(&add)); // duplicate flood VTEP: no change
        assert_eq!(learned.floods()[&100].len(), 1);

        let rm = EvpnMonitorEvent::FloodWithdraw {
            vni: 100,
            vtep: "10.0.0.2".parse().unwrap(),
        };
        assert!(learned.apply(&rm));
        assert!(!learned.apply(&rm)); // already gone
        assert!(learned.floods().get(&100).is_none()); // empty set pruned

        // EndOfDump is never a state change.
        assert!(!learned.apply(&EvpnMonitorEvent::EndOfDump));
    }

    const LINE_A: &str = "+ evpn vni 100 mac 02:00:00:00:00:0a ip 10.1.0.10 vtep 10.0.0.2";
    const LINE_B: &str = "+ evpn vni 100 mac 02:00:00:00:00:0b ip 10.1.0.11 vtep 10.0.0.3";

    fn learned_from(lines: &[&str]) -> EvpnLearned {
        let mut learned = EvpnLearned::default();
        for line in lines {
            learned.apply(&parse_evpn_event(line).unwrap());
        }
        learned
    }

    const WITHDRAW_A: &str = "- evpn vni 100 mac 02:00:00:00:00:0a";
    const FLOOD_C: &str = "+ evpn vni 100 flood 10.0.0.9";
    const PREFIX_D: &str = "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.9";
    const END: &str = "% end-of-dump";

    /// Feed one connection's `lines` into `sync` and `live` at time `now`, the
    /// way `monitor_once` does, and return how many re-derives it triggers.
    fn connection(
        sync: &mut EvpnSync,
        live: &mut EvpnLearned,
        now: Instant,
        lines: &[&str],
    ) -> usize {
        sync.start_dump();
        let mut rederives = 0;
        for ev in lines.iter().filter_map(|line| parse_evpn_event(line)) {
            if sync.feed(ev, now, live) {
                rederives += 1;
            }
        }
        rederives
    }

    /// A sync and live state that went through one complete dump of `lines`.
    fn synced(now: Instant, lines: &[&str]) -> (EvpnSync, EvpnLearned) {
        let mut sync = EvpnSync::new();
        let mut live = EvpnLearned::default();
        let mut dump = lines.to_vec();
        dump.push(END);
        connection(&mut sync, &mut live, now, &dump);
        (sync, live)
    }

    #[test]
    fn the_dump_is_buffered_until_end_of_dump() {
        let t0 = Instant::now();
        let mut sync = EvpnSync::new();
        let mut live = EvpnLearned::default();
        sync.start_dump();
        assert!(sync.is_dumping());
        assert!(!sync.feed(parse_evpn_event(LINE_A).unwrap(), t0, &mut live));
        assert_eq!(live, EvpnLearned::default(), "nothing applies mid-dump");
        assert!(sync.feed(EvpnMonitorEvent::EndOfDump, t0, &mut live));
        assert!(!sync.is_dumping());
        assert_eq!(live, learned_from(&[LINE_A]));
        // The first dump has nothing to compare with, so nothing is stale.
        assert_eq!(sync.next_deadline(), None);
    }

    /// The core of #77: B was withdrawn while disconnected, so the reconnect's
    /// dump names only A. B must go — but only after the graceful-restart hold,
    /// because a restarted Wren dumps before its BGP sessions have reconverged
    /// and an entry missing from that dump may well come back.
    #[test]
    fn an_entry_missing_from_a_reconnect_dump_is_purged_at_the_deadline() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A, LINE_B]);

        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(connection(&mut sync, &mut live, t1, &[LINE_A, END]), 0);
        assert_eq!(live, learned_from(&[LINE_A, LINE_B]), "B is held, stale");
        assert_eq!(sync.next_deadline(), Some(t1 + STALE_HOLD));

        let just_before = t1 + STALE_HOLD - Duration::from_millis(1);
        assert!(!sync.purge_expired(just_before, &mut live));
        assert_eq!(live, learned_from(&[LINE_A, LINE_B]));

        assert!(sync.purge_expired(t1 + STALE_HOLD, &mut live));
        assert_eq!(live, learned_from(&[LINE_A]));
        assert_eq!(sync.next_deadline(), None);
        assert!(!sync.purge_expired(t1 + STALE_HOLD * 2, &mut live));
    }

    /// Wren restarted and has not reconverged: the dump is empty. Everything
    /// stays in effect for the hold, then goes in one purge (one re-derive).
    #[test]
    fn an_empty_dump_keeps_everything_until_the_hold_expires() {
        let t0 = Instant::now();
        let before = [LINE_A, LINE_B, FLOOD_C, PREFIX_D];
        let (mut sync, mut live) = synced(t0, &before);

        assert_eq!(connection(&mut sync, &mut live, t0, &[END]), 0);
        assert_eq!(live, learned_from(&before));

        assert!(sync.purge_expired(t0 + STALE_HOLD, &mut live));
        assert_eq!(live, EvpnLearned::default());
        assert!(!sync.purge_expired(t0 + STALE_HOLD, &mut live));
    }

    /// A stale entry announced again after the dump is fresh again and
    /// survives the deadline; only the entries never re-announced go.
    #[test]
    fn a_stale_entry_reannounced_live_survives_the_deadline() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A, LINE_B]);
        // Empty dump, then BGP reconverges and A comes back as a live update.
        // A was in effect all along, so re-announcing it changes nothing.
        assert_eq!(connection(&mut sync, &mut live, t0, &[END, LINE_A]), 0);

        assert!(sync.purge_expired(t0 + STALE_HOLD, &mut live));
        assert_eq!(live, learned_from(&[LINE_A]));
    }

    /// The same holds for an entry a later dump names again.
    #[test]
    fn a_stale_entry_in_a_later_dump_survives_the_deadline() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A, LINE_B]);
        connection(&mut sync, &mut live, t0, &[END]);
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(connection(&mut sync, &mut live, t1, &[LINE_A, END]), 0);

        assert!(sync.purge_expired(t0 + STALE_HOLD, &mut live));
        assert_eq!(live, learned_from(&[LINE_A]));
    }

    /// A Wren that keeps restarting must not keep a missing entry alive: a
    /// later dump that still lacks it does not extend its deadline.
    #[test]
    fn a_repeated_dump_does_not_extend_the_hold() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A]);
        connection(&mut sync, &mut live, t0, &[END]);
        let t1 = t0 + Duration::from_secs(60);
        connection(&mut sync, &mut live, t1, &[END]);
        assert_eq!(sync.next_deadline(), Some(t0 + STALE_HOLD));
    }

    /// A live withdraw is authoritative: a stale entry it names goes at once,
    /// with its own re-derive, and is no longer waiting for the deadline.
    #[test]
    fn a_live_withdraw_removes_a_stale_entry_at_once() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A, LINE_B]);
        assert_eq!(connection(&mut sync, &mut live, t0, &[END, WITHDRAW_A]), 1);
        assert_eq!(live, learned_from(&[LINE_B]));

        assert!(sync.purge_expired(t0 + STALE_HOLD, &mut live));
        assert_eq!(live, EvpnLearned::default());
    }

    /// An entry the dump names with a new value takes that value at
    /// end-of-dump; it is fresh, not stale.
    #[test]
    fn a_dump_updates_a_moved_entry_immediately() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A]);
        let moved = "+ evpn vni 100 mac 02:00:00:00:00:0a ip 10.1.0.10 vtep 10.0.0.7";
        assert_eq!(connection(&mut sync, &mut live, t0, &[moved, END]), 1);
        assert_eq!(live, learned_from(&[moved]));
        assert_eq!(sync.next_deadline(), None);
    }

    /// A stream that ends before `% end-of-dump` must leave the live state
    /// exactly as it was — neither wiped nor partially replaced — and must not
    /// start a hold either.
    #[test]
    fn a_stream_ending_mid_dump_leaves_the_live_state_alone() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A, LINE_B]);
        let lines = [LINE_B, WITHDRAW_A, "error: monitor fell behind; reconnect"];
        assert_eq!(connection(&mut sync, &mut live, t0, &lines), 0);
        assert!(sync.abandon_dump());
        assert_eq!(live, learned_from(&[LINE_A, LINE_B]));
        assert_eq!(sync.next_deadline(), None);
    }

    /// Reconnecting to an unchanged Wren must not re-derive and re-push every
    /// host config for nothing.
    #[test]
    fn an_identical_dump_triggers_no_rederive() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[LINE_A, LINE_B]);
        assert_eq!(
            connection(&mut sync, &mut live, t0, &[LINE_B, LINE_A, END]),
            0
        );
        assert_eq!(live, learned_from(&[LINE_A, LINE_B]));
        assert_eq!(sync.next_deadline(), None);
    }

    /// After the dump, live updates apply one by one, each re-deriving only if
    /// it changed something.
    #[test]
    fn live_updates_after_the_dump_apply_incrementally() {
        let t0 = Instant::now();
        let mut sync = EvpnSync::new();
        let mut live = EvpnLearned::default();
        let lines = [
            LINE_A, END,        // A in: 1
            LINE_B,     // new: 2
            LINE_B,     // duplicate: no re-derive
            WITHDRAW_A, // 3
            END,        // a stray second marker changes nothing
        ];
        assert_eq!(connection(&mut sync, &mut live, t0, &lines), 3);
        assert_eq!(live, learned_from(&[LINE_B]));
    }

    /// The multihoming lines dispatch on the keyword after `evpn`; anything
    /// else in that position is still a format this controller does not know,
    /// and is skipped rather than guessed at.
    #[test]
    fn multihoming_lines_dispatch_and_unknown_kinds_are_skipped() {
        let ev = parse_evpn_event("+ evpn es 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2");
        assert!(matches!(
            ev,
            Some(EvpnMonitorEvent::Mh(mh::MhEvent::EsPeerUpdate { .. }))
        ));
        for unknown in [
            "+ evpn esx 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2",
            "+ evpn isid 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2",
            "+ evpn smet 10100 source 10.0.0.2 group 239.1.1.1",
            "- evpn df 03:02:00:5e:00:00:01:00:00:01 vni 10100",
        ] {
            assert_eq!(parse_evpn_event(unknown), None, "{unknown:?}");
        }
    }

    const ES_PEER: &str = "+ evpn es 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2";
    const ES_LOCAL: &str =
        "+ evpn es 03:02:00:5e:00:00:01:00:00:01 local name s mode all-active vnis 100";
    const DF_LOCAL: &str = "+ evpn df 03:02:00:5e:00:00:01:00:00:01 vni 100 pe 10.0.0.1 role df";
    const DF_MOVED: &str =
        "+ evpn df 03:02:00:5e:00:00:01:00:00:01 vni 100 pe 10.0.0.2 role non-df";
    const AD: &str = "+ evpn ad 03:02:00:5e:00:00:01:00:00:01 pe 10.0.0.2 mode all-active label 0";
    const AD_WITHDRAW: &str = "- evpn ad 03:02:00:5e:00:00:01:00:00:01 pe 10.0.0.2";
    const ALIAS: &str =
        "+ evpn alias 03:02:00:5e:00:00:01:00:00:01 vni 100 vteps 10.0.0.2 mode all-active";
    const MAC_ES: &str =
        "+ evpn mac-es vni 100 mac 02:00:00:00:00:0a esi 03:02:00:5e:00:00:01:00:00:01";

    /// A reconnect dump that no longer names a multihoming entry holds it stale
    /// like any other, including the two kinds Wren never withdraws by line (a
    /// local segment and a DF result), and purges it at the deadline.
    #[test]
    fn multihoming_entries_missing_from_a_reconnect_dump_are_held_then_purged() {
        let t0 = Instant::now();
        let all = [ES_LOCAL, ES_PEER, DF_LOCAL, AD, ALIAS, MAC_ES, LINE_A];
        let (mut sync, mut live) = synced(t0, &all);
        assert_eq!(live, learned_from(&all));

        // Wren restarted and has only re-learned the MAC so far.
        assert_eq!(connection(&mut sync, &mut live, t0, &[LINE_A, END]), 0);
        assert_eq!(live, learned_from(&all), "held, stale");
        assert_eq!(sync.stale_len(), all.len() - 1);

        assert!(sync.purge_expired(t0 + STALE_HOLD, &mut live));
        assert_eq!(live, learned_from(&[LINE_A]));
        assert_eq!(live.mh(), &mh::MhLearned::default());
    }

    /// A DF result that changed while disconnected takes effect at the end of
    /// the dump, and a mass withdrawal live removes the A-D entry at once.
    #[test]
    fn multihoming_updates_apply_at_dump_end_and_live() {
        let t0 = Instant::now();
        let (mut sync, mut live) = synced(t0, &[ES_LOCAL, DF_LOCAL, AD]);
        assert_eq!(
            connection(&mut sync, &mut live, t0, &[ES_LOCAL, DF_MOVED, AD, END]),
            1
        );
        assert_eq!(live, learned_from(&[ES_LOCAL, DF_MOVED, AD]));
        assert_eq!(sync.next_deadline(), None);

        assert!(sync.feed(parse_evpn_event(AD_WITHDRAW).unwrap(), t0, &mut live));
        assert_eq!(live, learned_from(&[ES_LOCAL, DF_MOVED]));
    }

    /// A Unix socket path unique to this test process and `name`. Kept under the
    /// system temp dir and short: `sun_path` holds 108 bytes.
    fn socket_path(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("velstra-evpn-{}-{name}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// One step of a fake Wren's script.
    enum Say {
        Line(&'static str),
        /// Keep the connection open, saying nothing, for this long.
        Wait(Duration),
    }

    /// Serve exactly one `monitor evpn` connection: check the request, play
    /// `script`, then close the stream.
    async fn fake_wren_once(listener: &tokio::net::UnixListener, script: &[Say]) {
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = stream.into_split();
        let mut request = String::new();
        BufReader::new(rd).read_line(&mut request).await.unwrap();
        assert_eq!(request, "monitor evpn\n");
        for step in script {
            match step {
                Say::Line(line) => wr.write_all(format!("{line}\n").as_bytes()).await.unwrap(),
                Say::Wait(d) => tokio::time::sleep(*d).await,
            }
        }
        wr.shutdown().await.unwrap();
    }

    /// One client connection against a fake Wren playing `script`.
    async fn connect_once(
        listener: &tokio::net::UnixListener,
        socket: &Path,
        shared: &Arc<Shared>,
        sync: &mut EvpnSync,
        script: &[Say],
    ) {
        let ((), monitored) = tokio::join!(
            fake_wren_once(listener, script),
            monitor_once(socket, shared, sync)
        );
        monitored.unwrap();
    }

    async fn learned(shared: &Shared) -> EvpnLearned {
        shared.evpn_learned.read().await.clone()
    }

    fn lines(lines: &[&'static str]) -> Vec<Say> {
        lines.iter().map(|l| Say::Line(l)).collect()
    }

    /// Issue #77 end to end, against a fake Wren on a real Unix socket, with
    /// tokio's clock paused so the 120 s hold costs no wall time.
    ///
    /// A withdrawal Wren sent while the controller was disconnected used to be
    /// lost for good: the next dump was merged into the old state. Now an entry
    /// missing from a reconnect dump is purged when the hold expires — by the
    /// timer, both while disconnected and while a connection is open.
    #[tokio::test(start_paused = true)]
    async fn reconnect_dumps_resync_the_learned_state() {
        let socket = socket_path("resync");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let shared = Arc::new(Shared::new(None, None));
        let mut sync = EvpnSync::new();

        // First connection: A and B.
        let script = lines(&[LINE_A, LINE_B, END]);
        connect_once(&listener, &socket, &shared, &mut sync, &script).await;
        assert_eq!(learned(&shared).await, learned_from(&[LINE_A, LINE_B]));

        // A connection that dies mid-dump — after an `error:` line, as Wren
        // sends when it drops a client that fell behind. Its half-received
        // snapshot (B only) must neither wipe nor partially replace anything.
        let script = lines(&[LINE_B, "error: monitor fell behind; reconnect"]);
        connect_once(&listener, &socket, &shared, &mut sync, &script).await;
        assert_eq!(learned(&shared).await, learned_from(&[LINE_A, LINE_B]));
        assert_eq!(sync.next_deadline(), None);

        // B was withdrawn while we were away: the dump names only A. B is
        // held, stale, until the hold expires.
        let script = lines(&[LINE_A, END]);
        connect_once(&listener, &socket, &shared, &mut sync, &script).await;
        assert_eq!(learned(&shared).await, learned_from(&[LINE_A, LINE_B]));
        assert!(sync.next_deadline().is_some());

        // Wren stays down: the reconnect backoff still runs the purge timer.
        let backoff = STALE_HOLD + Duration::from_secs(1);
        purging(tokio::time::sleep(backoff), &shared, &mut sync).await;
        assert_eq!(learned(&shared).await, learned_from(&[LINE_A]));

        // Wren restarts empty and keeps the stream open past the hold, then
        // learns B. A is purged by the timer while the stream is open, and the
        // live B that follows applies on top.
        let script = [
            Say::Line(END),
            Say::Wait(STALE_HOLD + Duration::from_secs(1)),
            Say::Line(LINE_B),
        ];
        connect_once(&listener, &socket, &shared, &mut sync, &script).await;
        assert_eq!(learned(&shared).await, learned_from(&[LINE_B]));

        let _ = std::fs::remove_file(&socket);
    }
}

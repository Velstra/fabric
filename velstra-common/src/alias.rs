//! EVPN aliasing: unicast load sharing across the PEs of an all-active
//! Ethernet Segment (RFC 7432 §8.4, RFC 8365 §8.3.2).
//!
//! A MAC behind a multihomed CE is advertised by one PE, but every PE in the
//! segment's alias set reaches it. The `MAC_ALIAS` map holds that set for a
//! `(vni, mac)` the controller found in an all-active alias set, next to the
//! ordinary `MAC_FDB` entry toward the advertising PE. The data plane picks one
//! PE per inner flow with [`alias_pick`]; a miss, or a set the picker refuses,
//! falls back to `MAC_FDB`.
//!
//! The pick is rendezvous (highest random weight) hashing rather than
//! `hash % n`: when a PE leaves the set, only the flows that were on it move,
//! which matters when the PEs are stateful firewalls that each hold their own
//! connections. A PE joining takes about `1/n` of the flows from the others.

use crate::{FragmentPosition, TunnelEndpoint, session_hash};

/// The most PEs one alias set shares unicast across. Wider sets are cut to
/// this many by the controller, always keeping the advertising PE.
pub const MAX_ALIAS_PES: usize = 4;

/// Entries in the `MAC_ALIAS` map: the most multihomed MACs one host can share
/// unicast for. Half of `MAC_FDB`, since only MACs behind all-active segments
/// have one.
pub const MAC_ALIAS_ENTRIES: u32 = 4096;

/// The value of `MAC_ALIAS`: the PEs a multihomed MAC is reachable through.
///
/// Fixed-size so the data plane can walk it without a data-dependent loop.
/// Entries past `count` are zero and never read. `4 + 4 * 16 = 68` bytes,
/// 4-aligned, no implicit padding.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AliasSet {
    /// How many of `eps` are in use; [`alias_pick`] accepts 2 to
    /// [`MAX_ALIAS_PES`].
    pub count: u32,
    /// The PEs, in the order the agent wrote them.
    pub eps: [TunnelEndpoint; MAX_ALIAS_PES],
}

impl AliasSet {
    /// A set over `eps`, or `None` unless it holds 2 to [`MAX_ALIAS_PES`]
    /// endpoints: one PE is not a choice, and the data plane has no room for
    /// more.
    pub fn new(eps: &[TunnelEndpoint]) -> Option<Self> {
        if !(2..=MAX_ALIAS_PES).contains(&eps.len()) {
            return None;
        }
        let mut set = Self {
            count: eps.len() as u32,
            eps: [TunnelEndpoint::new(0, [0; 4], [0; 6]); MAX_ALIAS_PES],
        };
        set.eps[..eps.len()].copy_from_slice(eps);
        Some(set)
    }
}

// SAFETY: `#[repr(C)]`, a `u32` and an array of padding-free `TunnelEndpoint`s.
#[cfg(feature = "user")]
unsafe impl aya::Pod for AliasSet {}

/// The murmur3 32-bit finaliser: every input bit affects every output bit.
#[inline(always)]
pub const fn mix32(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^= x >> 16;
    x
}

/// The weight of `ep` for `flow`. The VTEP is mixed on its own first, so two
/// addresses that differ in one octet still give unrelated weights. Its bytes
/// are read little-endian on every machine, so a pick never depends on where
/// it is computed.
#[inline(always)]
fn weight(ep: &TunnelEndpoint, flow: u32) -> u32 {
    mix32(flow ^ mix32(u32::from_le_bytes(ep.remote_vtep_ip)))
}

/// The flow value [`alias_index`] hashes for an inner IPv4 packet:
/// its addresses, protocol and ports. `fragment_word` is the IPv4 flags and
/// fragment-offset field (host order). A fragment, first or later, is hashed
/// without its ports: only the first one carries them (later ones are read as
/// port 0), and every fragment of a datagram must reach the CE through the
/// same PE. A flow whose datagrams are fragmented only sometimes may then
/// take two PEs; reordering between datagrams is all that costs.
#[inline(always)]
pub fn alias_flow(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    fragment_word: u16,
) -> u32 {
    let (src_port, dst_port) = match FragmentPosition::of(fragment_word) {
        FragmentPosition::Whole => (src_port, dst_port),
        FragmentPosition::First | FragmentPosition::Later => (0, 0),
    };
    session_hash(src, src_port, proto) ^ ((dst_port as u32) << 16) ^ u32::from_le_bytes(dst)
}

/// [`alias_index`] for a set it refuses.
pub const NO_ALIAS: u32 = u32::MAX;

/// The index in `set.eps` of the PE `flow` goes to: the endpoint with the
/// highest weight, the lower index on a tie. [`NO_ALIAS`] when `count` is
/// outside 2 to [`MAX_ALIAS_PES`], so a corrupt or half-written value falls
/// back to `MAC_FDB`.
///
/// Unrolled over the fixed array with constant indices: no loop for the
/// verifier to bound and no bounds check that could panic. The result is one
/// plain word that every path writes, for the data plane to select an
/// endpoint with constant indices; an `Option<TunnelEndpoint>` would leave its
/// payload unwritten on the `None` path, which the verifier refuses to read
/// if the compiler copies it before testing the tag.
#[inline(always)]
pub fn alias_index(set: &AliasSet, flow: u32) -> u32 {
    let count = set.count;
    if !(2..=MAX_ALIAS_PES as u32).contains(&count) {
        return NO_ALIAS;
    }
    let mut best = 0;
    let mut top = weight(&set.eps[0], flow);
    let w = weight(&set.eps[1], flow);
    if w > top {
        best = 1;
        top = w;
    }
    if count > 2 {
        let w = weight(&set.eps[2], flow);
        if w > top {
            best = 2;
            top = w;
        }
    }
    if count > 3 {
        let w = weight(&set.eps[3], flow);
        if w > top {
            best = 3;
        }
    }
    best
}

/// The PE `flow` goes to, or `None` for a set [`alias_index`] refuses.
pub fn alias_pick(set: &AliasSet, flow: u32) -> Option<TunnelEndpoint> {
    match alias_index(set, flow) {
        NO_ALIAS => None,
        i => set.eps.get(i as usize).copied(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_PICKS: [u32; 5] = [3, 2, 2, 0, 1];
    const GOLDEN_FLOW: u32 = 1_861_699_310;

    fn pe(last: u8) -> TunnelEndpoint {
        TunnelEndpoint::new(7, [10, 30, 0, last], [0x02, 0, 0, 0, 0, last])
    }

    fn set(lasts: &[u8]) -> AliasSet {
        AliasSet::new(&lasts.iter().map(|l| pe(*l)).collect::<Vec<_>>()).unwrap()
    }

    /// The flow hashes the data plane feeds in: a mixed 5-tuple, so mixing a
    /// counter models them.
    fn flows() -> impl Iterator<Item = u32> {
        (0..10_000u32).map(|i| mix32(i.wrapping_mul(0x9e37_79b9) ^ 0x5bd1_e995))
    }

    fn vtep(ep: TunnelEndpoint) -> u8 {
        ep.remote_vtep_ip[3]
    }

    const UDP: u8 = 17;
    const SRC: [u8; 4] = [192, 168, 60, 30];
    const DST: [u8; 4] = [192, 168, 60, 12];

    #[test]
    fn every_fragment_of_a_datagram_goes_to_one_pe() {
        // The first fragment carries the ports, later ones read as port 0;
        // both must hash alike or the CE gets halves from two PEs.
        let s = set(&[1, 2, 3, 4]);
        for sport in 40_000..40_200u16 {
            let first = alias_flow(SRC, DST, sport, 9000, UDP, 0x2000);
            let later = alias_flow(SRC, DST, 0, 0, UDP, 0x00b9);
            let last = alias_flow(SRC, DST, 0, 0, UDP, 0x0172);
            assert_eq!(first, later, "sport {sport}");
            assert_eq!(later, last);
            assert_eq!(alias_index(&s, first), alias_index(&s, later));
        }
    }

    #[test]
    fn whole_packets_hash_their_ports() {
        // The DF bit alone is no fragment.
        let flows: std::collections::HashSet<u32> = (40_000..40_064u16)
            .map(|sport| alias_flow(SRC, DST, sport, 9000, UDP, 0x4000))
            .collect();
        assert_eq!(flows.len(), 64);
        assert_ne!(
            alias_flow(SRC, DST, 40_000, 9000, UDP, 0),
            alias_flow(SRC, DST, 40_000, 9001, UDP, 0)
        );
        assert_ne!(
            alias_flow(SRC, DST, 40_000, 9000, UDP, 0),
            alias_flow(SRC, [192, 168, 60, 13], 40_000, 9000, UDP, 0)
        );
    }

    #[test]
    fn the_pick_does_not_depend_on_the_host_byte_order() {
        // Golden values: the data plane (BPF, little-endian) and any host
        // that checks a pick must agree, so the weights read the VTEP's
        // bytes in a fixed order, not the machine's.
        let s = set(&[1, 2, 3, 4]);
        let picks: Vec<u32> = [0u32, 1, 0xdead_beef, 0x1234_5678, u32::MAX]
            .iter()
            .map(|f| alias_index(&s, *f))
            .collect();
        assert_eq!(picks, GOLDEN_PICKS);
        assert_eq!(alias_flow(SRC, DST, 40_000, 9000, UDP, 0), GOLDEN_FLOW);
    }

    #[test]
    fn the_index_names_the_picked_endpoint_or_no_alias() {
        for lasts in [&[1u8, 2][..], &[1, 2, 3], &[1, 2, 3, 4]] {
            let s = set(lasts);
            for flow in flows().take(500) {
                let i = alias_index(&s, flow);
                assert!(i < s.count, "{i}");
                assert_eq!(alias_pick(&s, flow), Some(s.eps[i as usize]));
            }
        }
        let mut bad = set(&[1, 2]);
        for count in [0, 1, 5, u32::MAX] {
            bad.count = count;
            assert_eq!(alias_index(&bad, 7), NO_ALIAS, "count {count}");
        }
    }

    #[test]
    fn layout_is_fixed_and_padding_free() {
        assert_eq!(core::mem::size_of::<AliasSet>(), 68);
        assert_eq!(core::mem::align_of::<AliasSet>(), 4);
    }

    #[test]
    fn a_set_holds_two_to_four_pes() {
        assert!(AliasSet::new(&[]).is_none());
        assert!(AliasSet::new(&[pe(1)]).is_none());
        assert!(AliasSet::new(&[pe(1), pe(2), pe(3), pe(4), pe(5)]).is_none());
        let s = set(&[1, 2, 3]);
        assert_eq!(s.count, 3);
        assert_eq!(s.eps[3], TunnelEndpoint::new(0, [0; 4], [0; 6]));
    }

    #[test]
    fn a_count_outside_two_to_four_picks_nothing() {
        let mut s = set(&[1, 2, 3, 4]);
        for count in [0, 1, 5, u32::MAX] {
            s.count = count;
            assert_eq!(alias_pick(&s, 12345), None, "count {count}");
        }
    }

    #[test]
    fn the_pick_is_deterministic_and_within_the_set() {
        let s = set(&[1, 2, 3]);
        for f in flows() {
            let a = alias_pick(&s, f).unwrap();
            assert_eq!(Some(a), alias_pick(&s, f));
            assert!([1, 2, 3].contains(&vtep(a)));
        }
    }

    #[test]
    fn the_order_of_the_set_does_not_change_the_pick() {
        let a = set(&[1, 2, 3, 4]);
        let b = set(&[4, 2, 1, 3]);
        for f in flows() {
            assert_eq!(alias_pick(&a, f), alias_pick(&b, f));
        }
    }

    #[test]
    fn flows_spread_evenly_over_two_to_four_pes() {
        for lasts in [&[1u8, 2][..], &[1, 2, 3], &[1, 2, 3, 4], &[7, 8], &[1, 129]] {
            let s = set(lasts);
            let mut hits = [0usize; 256];
            for f in flows() {
                hits[vtep(alias_pick(&s, f).unwrap()) as usize] += 1;
            }
            let fair = 10_000 / lasts.len();
            for l in lasts {
                let got = hits[*l as usize];
                assert!(
                    got.abs_diff(fair) * 10 <= fair,
                    "set {lasts:?}: PE {l} got {got} of 10000, fair share {fair}"
                );
            }
        }
    }

    #[test]
    fn withdrawing_a_pe_moves_only_its_own_flows() {
        let before = set(&[1, 2, 3, 4]);
        let after = set(&[1, 2, 4]);
        for f in flows() {
            let was = alias_pick(&before, f).unwrap();
            let now = alias_pick(&after, f).unwrap();
            if vtep(was) != 3 {
                assert_eq!(was, now, "flow {f:#x} moved although its PE stayed");
            }
        }
    }

    #[test]
    fn adding_a_pe_moves_about_a_share_of_the_flows() {
        let before = set(&[1, 2, 3]);
        let after = set(&[1, 2, 3, 4]);
        let mut moved = 0usize;
        for f in flows() {
            let was = alias_pick(&before, f).unwrap();
            let now = alias_pick(&after, f).unwrap();
            if was != now {
                // A flow only ever moves to the new PE.
                assert_eq!(vtep(now), 4);
                moved += 1;
            }
        }
        // About 1/4 of 10000.
        assert!((2_250..=2_750).contains(&moved), "{moved} flows moved");
    }
}

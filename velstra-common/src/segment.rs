//! EVPN multihoming (RFC 7432 §8) as the datapath enforces it: designated
//! forwarder filtering and VXLAN split horizon ("local bias", RFC 8365 §8.3.1)
//! on the local attachments of an Ethernet Segment.

/// The most other VTEPs one Ethernet Segment can share with this host. A
/// segment is a host or appliance bonded to a handful of leaves; four is the
/// common ceiling in practice, and this leaves room.
pub const MAX_ES_PEERS: usize = 8;

/// What XDP decapsulation leaves in front of a frame (`bpf_xdp_adjust_meta`)
/// for the underlay's TC ingress hook: the outer source VTEP. That hook copies
/// it into `skb->mark`, which survives the kernel bridge, and the egress hook
/// on a segment attachment reads it there. The frame itself has lost its outer
/// headers by then, so nothing else can say which VTEP sent it.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EsMeta {
    /// [`EsMeta::MAGIC`]: XDP metadata is free-form, and anything else that
    /// left some must not be read as a VTEP.
    pub magic: u32,
    /// The outer IPv4 source of the decapsulated frame, network order.
    pub src_vtep: [u8; 4],
}

impl EsMeta {
    /// Marks the metadata as this datapath's ("VSES").
    pub const MAGIC: u32 = 0x5345_5356;
    /// Its size, the `bpf_xdp_adjust_meta` delta (a multiple of four, as the
    /// helper requires).
    pub const LEN: usize = 8;
}

/// One Ethernet Segment attachment: the value of `ES_PORTS`, keyed by the
/// attached interface's ifindex. An attachment carries exactly one VNI, so the
/// ifindex is the `(ES, VNI)` pair RFC 7432's per-VNI DF election is about.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EsPort {
    /// The other VTEPs on the segment as `u32::from_ne_bytes` of their
    /// network-order octets (the form `skb->mark` carries them in); the first
    /// `count` are valid. Overlay BUM traffic from one of them is not delivered
    /// here.
    pub peers: [u32; MAX_ES_PEERS],
    /// How many of `peers` are set.
    pub count: u8,
    /// [`EsPort::NON_DF`] when another PE is the designated forwarder.
    pub flags: u8,
    pub _pad: [u8; 2],
}

impl EsPort {
    /// Another PE is the designated forwarder for this attachment's VNI.
    pub const NON_DF: u8 = 1;

    /// Build an entry from at most [`MAX_ES_PEERS`] peers (the rest are
    /// ignored; configuration refuses more).
    pub fn new(peers: &[[u8; 4]], non_df: bool) -> Self {
        let mut out = Self {
            peers: [0; MAX_ES_PEERS],
            count: 0,
            flags: if non_df { Self::NON_DF } else { 0 },
            _pad: [0; 2],
        };
        for (slot, peer) in out.peers.iter_mut().zip(peers) {
            *slot = u32::from_ne_bytes(*peer);
            out.count += 1;
        }
        out
    }

    /// Whether `vtep` (`u32::from_ne_bytes` of the octets) is another PE on
    /// this segment.
    #[inline(always)]
    pub fn has_peer(&self, vtep: u32) -> bool {
        let mut i = 0;
        while i < MAX_ES_PEERS {
            if i >= self.count as usize {
                return false;
            }
            if self.peers[i] == vtep {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Whether another PE is the designated forwarder.
    #[inline(always)]
    pub const fn is_non_df(&self) -> bool {
        self.flags & Self::NON_DF != 0
    }
}

// SAFETY: `#[repr(C)]`, byte-array and integer fields, padding explicit.
#[cfg(feature = "user")]
unsafe impl aya::Pod for EsPort {}

/// What the segment filter does with one frame about to leave on a segment
/// attachment. The same decision the eBPF hook makes, as a pure function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EsVerdict {
    /// Not overlay BUM traffic, or not an attachment: leave it alone.
    Pass,
    /// Overlay BUM traffic this PE delivers as the DF.
    Deliver,
    /// From a PE on the same segment, which delivered it there already.
    SplitHorizon,
    /// Another PE is the DF for this VNI.
    NotDf,
}

/// Decide a frame leaving on an attachment.
///
/// `src_vtep` is the overlay sender carried in `skb->mark` (`None` when the
/// frame did not come out of a tunnel, i.e. a local port sent it), and
/// `known_vtep` whether that sender is a configured VTEP peer at all — a mark
/// set by something else on the box must not make a local frame look like
/// tunnel traffic. Only group-addressed frames (broadcast and multicast) are
/// filtered: a unicast frame the bridge flooded and one it knew the port for
/// look the same here, and dropping the second would lose traffic, where
/// passing the first only duplicates it.
#[inline(always)]
pub fn es_verdict(
    port: Option<&EsPort>,
    dst_mac0: u8,
    src_vtep: Option<[u8; 4]>,
    known_vtep: impl FnOnce([u8; 4]) -> bool,
) -> EsVerdict {
    let (Some(port), Some(vtep)) = (port, src_vtep) else {
        return EsVerdict::Pass;
    };
    if dst_mac0 & 1 == 0 {
        return EsVerdict::Pass;
    }
    if port.has_peer(u32::from_ne_bytes(vtep)) {
        return EsVerdict::SplitHorizon;
    }
    if !port.is_non_df() {
        return EsVerdict::Deliver;
    }
    // Only a drop needs to be sure the mark is a VTEP; asked last, so the DF
    // path costs no lookup.
    if known_vtep(vtep) {
        EsVerdict::NotDf
    } else {
        EsVerdict::Pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PE2: [u8; 4] = [10, 0, 0, 2];
    const REMOTE: [u8; 4] = [10, 0, 0, 9];
    const BCAST: u8 = 0xff;
    const UNICAST: u8 = 0x02;

    fn known(v: [u8; 4]) -> bool {
        v == PE2 || v == REMOTE
    }

    #[test]
    fn layouts_are_what_the_datapath_reads() {
        assert_eq!(core::mem::size_of::<EsMeta>(), EsMeta::LEN);
        assert_eq!(EsMeta::LEN % 4, 0);
        assert_eq!(core::mem::size_of::<EsPort>(), 4 * MAX_ES_PEERS + 4);
    }

    #[test]
    fn an_entry_holds_at_most_max_peers() {
        let many: Vec<[u8; 4]> = (0..20).map(|i| [10, 0, 1, i]).collect();
        let port = EsPort::new(&many, false);
        assert_eq!(port.count as usize, MAX_ES_PEERS);
        assert!(port.has_peer(u32::from_ne_bytes([10, 0, 1, 7])));
        assert!(!port.has_peer(u32::from_ne_bytes([10, 0, 1, 8])));
        // An unused slot is zero, and zero is not a peer.
        assert!(!EsPort::new(&[PE2], false).has_peer(0));
    }

    #[test]
    fn local_traffic_and_unicast_are_never_filtered() {
        let port = EsPort::new(&[PE2], true);
        assert_eq!(es_verdict(Some(&port), BCAST, None, known), EsVerdict::Pass);
        assert_eq!(
            es_verdict(Some(&port), UNICAST, Some(PE2), known),
            EsVerdict::Pass
        );
        assert_eq!(es_verdict(None, BCAST, Some(PE2), known), EsVerdict::Pass);
    }

    #[test]
    fn bum_from_a_segment_peer_is_split_horizon_even_on_the_df() {
        for non_df in [false, true] {
            let port = EsPort::new(&[PE2], non_df);
            assert_eq!(
                es_verdict(Some(&port), BCAST, Some(PE2), known),
                EsVerdict::SplitHorizon
            );
        }
    }

    #[test]
    fn bum_from_elsewhere_is_delivered_by_the_df_only() {
        assert_eq!(
            es_verdict(Some(&EsPort::new(&[PE2], false)), 0x01, Some(REMOTE), known),
            EsVerdict::Deliver
        );
        assert_eq!(
            es_verdict(Some(&EsPort::new(&[PE2], true)), BCAST, Some(REMOTE), known),
            EsVerdict::NotDf
        );
    }

    #[test]
    fn a_mark_that_is_no_vtep_is_left_alone() {
        let port = EsPort::new(&[PE2], true);
        assert_eq!(
            es_verdict(Some(&port), BCAST, Some([0, 0, 0, 7]), known),
            EsVerdict::Pass
        );
    }
}

//! Shortest Path Bridging (IEEE 802.1aq, RFC 6329) — the data-plane half.
//!
//! Wren computes the SPB forwarding database and streams it (`monitor spb`);
//! the agent programs it into the maps below and the TC programs in
//! `velstra-ebpf/src/spb.rs` forward by it. Two variants share the maps:
//!
//! * **SPBM** (MAC-in-MAC, IEEE 802.1ah): a customer frame entering a service
//!   attachment is wrapped in a backbone header — B-DA, B-SA, a B-TAG
//!   (`0x88a8`, the B-VID) and an I-TAG (`0x88e7`, the 24-bit I-SID) — and
//!   forwarded on backbone MACs. [`build_pbb_header`] is that header.
//! * **SPBV** (Q-in-Q, IEEE 802.1ad): a customer frame keeps its addresses and
//!   is tagged with the ingress bridge's SPVID; every bridge forwards it on
//!   that SPVID's shortest-path tree and edge ports translate the SPVID back
//!   to the Base VID.
//!
//! # The 802.1ah header on the wire
//!
//! ```text
//!  0      6      12     14     16     18     22                 34
//!  | B-DA | B-SA | 88a8 | B-TCI| 88e7 |I-TCI | C-DA | C-SA | type ...
//!                 \___ B-TAG ___/\__ I-TAG (type + TCI + C-DA + C-SA) __/
//! ```
//!
//! The I-TAG TCI is `I-PCP(3) I-DEI(1) UCA(1) Res1(1) Res2(2) I-SID(24)`. The
//! customer frame's own destination and source MAC addresses are the C-DA and
//! C-SA of the I-TAG, so encapsulation prepends exactly [`PBB_HDR_LEN`] bytes
//! in front of an unchanged customer frame.
//!
//! At TC ingress the kernel has already moved the outermost VLAN tag out of
//! the packet into `skb->vlan_*` (`skb_vlan_untag`), and it re-inserts such a
//! tag at offset 12 when the frame leaves. So the datapath never writes the
//! B-TAG into the packet: it pushes it as that out-of-band tag and prepends
//! only the [`PBB_ITAG_HDR_LEN`] bytes of [`build_pbb_itag_header`]. Inserting
//! the tag at offset 12 of that 18-byte form gives byte for byte the 22-byte
//! form ([`insert_vlan_tag`]; the unit tests hold the two to each other).
//!
//! Everything here is `no_std`, allocation-free and unit tested; the eBPF
//! program does only what needs the kernel (tags, head room, redirects).

/// Ethertype of an IEEE 802.1ad service tag: the SPBM B-TAG, the SPBV SPVID tag.
pub const ETHERTYPE_8021AD: u16 = 0x88a8;
/// Ethertype of an IEEE 802.1Q customer tag.
pub const ETHERTYPE_8021Q: u16 = 0x8100;
/// Ethertype of the IEEE 802.1ah I-TAG (Provider Backbone Bridging).
pub const ETHERTYPE_PBB_ITAG: u16 = 0x88e7;

/// The backbone header with the B-TAG in the packet: B-DA, B-SA, B-TAG, the
/// I-TAG's type and TCI. The customer frame follows unchanged.
pub const PBB_HDR_LEN: usize = 22;
/// The backbone header without the B-TAG (B-DA, B-SA, I-TAG type and TCI): what
/// the datapath prepends while it carries the B-TAG out of band.
pub const PBB_ITAG_HDR_LEN: usize = 18;

/// Largest valid I-SID (24 bits).
pub const ISID_MAX: u32 = 0x00ff_ffff;
/// The I-SID RFC 6329 erratum 3503 reserves (`0x0000ff`); wren refuses it.
pub const ISID_RESERVED: u32 = 0x0000_00ff;
/// Largest SPSourceID (20 bits).
pub const SP_SOURCE_ID_MAX: u32 = 0x000f_ffff;
/// Largest valid VLAN ID (`0xfff` is reserved).
pub const VID_MAX: u16 = 4094;

/// Ports one tree can replicate to. A bridge with more NNI ports on one tree
/// than this is refused by the agent, by name, rather than silently truncated.
pub const SPB_MAX_OUT: usize = 16;
/// Customer attachments one I-SID (SPBM) or Base VID (SPBV) can have on one
/// bridge.
pub const SPB_MAX_LOCAL: usize = 8;

/// Sizes of the maps this bridge's own `[spb]` fills: its ports, its
/// attachments, and the I-SIDs they join. The configuration is refused when
/// it needs more.
pub const SPB_PORTS_ENTRIES: u32 = 512;
pub const SPB_UNI_ENTRIES: u32 = 4096;
pub const SPBM_LOCAL_ENTRIES: u32 = 4096;
/// Size of the maps keyed by a VID (`SPBV_SPVID`, `SPBV_OWN`, `SPBV_LOCAL`):
/// every VID fits.
pub const SPB_VID_ENTRIES: u32 = 4096;
/// Defaults of the sizes `[spb]` sets: the unicast FDBs (`SPBM_UCAST`,
/// `SPBV_UCAST`), the multicast FDBs (`SPBM_MCAST`, `SPBV_MCAST`) and the
/// learned customer MACs (`SPB_CMAC`). The agent sets them when it loads the
/// object; these are also what the object declares.
pub const SPB_UNICAST_ENTRIES: u32 = 16384;
pub const SPB_MULTICAST_ENTRIES: u32 = 16384;
pub const SPB_LEARNED_MACS: u32 = 8192;

/// The SPBM group address of the source-specific tree for (`sp_source_id`,
/// `isid`), RFC 6329 §4.4 Figure 1: `SPSourceID[19:16] << 4 | L(1) << 1 | M(1)`,
/// then `SPSourceID[15:0]`, then the I-SID. Wren computes the same function
/// (`wren_spb::spbm_multicast_da`); RFC 6329 §5 gives `73:00:01:00:00:01` for
/// SPSourceID `0x70001` and I-SID 1.
#[inline(always)]
pub const fn spbm_multicast_da(sp_source_id: u32, isid: u32) -> [u8; 6] {
    let src = sp_source_id & SP_SOURCE_ID_MAX;
    let isid = isid & ISID_MAX;
    [
        (((src >> 16) as u8) << 4) | 0x03,
        (src >> 8) as u8,
        src as u8,
        (isid >> 16) as u8,
        (isid >> 8) as u8,
        isid as u8,
    ]
}

/// Whether `mac` is a group (multicast or broadcast) address: the I/G bit.
#[inline(always)]
pub const fn is_group_mac(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 != 0
}

/// The I-TAG TCI for `isid`: priority 0, DEI 0, UCA 0, reserved bits 0.
#[inline(always)]
pub const fn itag_tci(isid: u32) -> u32 {
    isid & ISID_MAX
}

/// The 18-byte backbone header the datapath prepends: B-DA, B-SA, the I-TAG
/// ethertype and TCI. The B-TAG travels out of band (see the module docs).
#[inline(always)]
pub const fn build_pbb_itag_header(bda: [u8; 6], bsa: [u8; 6], isid: u32) -> [u8; 18] {
    let tci = itag_tci(isid).to_be_bytes();
    let ty = ETHERTYPE_PBB_ITAG.to_be_bytes();
    [
        bda[0], bda[1], bda[2], bda[3], bda[4], bda[5], bsa[0], bsa[1], bsa[2], bsa[3], bsa[4],
        bsa[5], ty[0], ty[1], tci[0], tci[1], tci[2], tci[3],
    ]
}

/// The complete 22-byte backbone header as it appears on the wire: B-DA, B-SA,
/// the B-TAG (`0x88a8`, PCP 0, DEI 0, `bvid`) and the I-TAG type and TCI.
#[inline(always)]
pub const fn build_pbb_header(bda: [u8; 6], bsa: [u8; 6], bvid: u16, isid: u32) -> [u8; 22] {
    let h = build_pbb_itag_header(bda, bsa, isid);
    let tpid = ETHERTYPE_8021AD.to_be_bytes();
    let tci = (bvid & 0x0fff).to_be_bytes();
    [
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], tpid[0], tpid[1],
        tci[0], tci[1], h[12], h[13], h[14], h[15], h[16], h[17],
    ]
}

/// What [`parse_pbb`] reads out of an 802.1ah frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PbbHeader {
    pub bda: [u8; 6],
    pub bsa: [u8; 6],
    /// The B-VID, when the B-TAG is in the packet.
    pub bvid: Option<u16>,
    pub isid: u32,
    /// Where the customer frame (its C-DA) starts.
    pub inner_offset: usize,
}

/// Read the backbone header of `frame`, with or without the B-TAG in the
/// packet. `None` for anything that is not an 802.1ah frame.
pub fn parse_pbb(frame: &[u8]) -> Option<PbbHeader> {
    let ty = |at: usize| Some(u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]));
    let mac = |at: usize| -> Option<[u8; 6]> { frame.get(at..at + 6)?.try_into().ok() };
    let (bvid, itag) = match ty(12)? {
        ETHERTYPE_8021AD => (Some(ty(14)? & 0x0fff), 16),
        _ => (None, 12),
    };
    if ty(itag)? != ETHERTYPE_PBB_ITAG {
        return None;
    }
    let tci = frame.get(itag + 2..itag + 6)?;
    let isid = u32::from_be_bytes([tci[0], tci[1], tci[2], tci[3]]) & ISID_MAX;
    let inner_offset = itag + 6;
    // The I-TAG carries the customer's C-DA and C-SA.
    frame.get(inner_offset..inner_offset + 12)?;
    Some(PbbHeader {
        bda: mac(0)?,
        bsa: mac(6)?,
        bvid,
        isid,
        inner_offset,
    })
}

/// Bytes [`decap_chain`] has prepended before it rewrites the header: with
/// the 4 the B-TAG takes when it is pushed into the packet, the 18-byte
/// header becomes six 4-byte tags.
pub const DECAP_HEAD_PAD: u32 = 2;
/// The tags a decapsulation pops: the B-TAG, then the chain's five.
pub const DECAP_POPS: usize = 6;
/// The length of [`decap_chain`]'s output.
pub const DECAP_CHAIN_LEN: usize = 32;

/// The first 32 bytes of an 802.1ah frame (the B-TAG out of band) after
/// [`DECAP_HEAD_PAD`] zero bytes were prepended, rewritten so that VLAN pops
/// leave the customer frame:
///
/// ```text
/// before: 00 00 | B-DA B-SA | 88e7 I-TCI | C-DA C-SA | C-type ...
/// after:  C-DA C-SA | 8100 x | 8100 x | 8100 x | 8100 x | 8100 x | C-type ...
/// ```
///
/// Pushing the out-of-band B-TAG into the packet (at offset 12) makes the
/// kernel take what follows the MACs as a tag stack; each pop then removes the
/// 4 bytes after the MACs and pulls the head, and reads the next ethertype
/// from the tag it removed. After the B-TAG and five 0x8100 tags the next
/// ethertype is the customer's. Pops keep every offset the kernel holds
/// against the head (the checksum start of a frame whose checksum is still
/// to be filled in, a GSO frame's headers), which moving the frame would not.
#[inline(always)]
pub const fn decap_chain(cda: [u8; 6], csa: [u8; 6]) -> [u8; DECAP_CHAIN_LEN] {
    let t = ETHERTYPE_8021Q.to_be_bytes();
    [
        cda[0], cda[1], cda[2], cda[3], cda[4], cda[5], csa[0], csa[1], csa[2], csa[3], csa[4],
        csa[5], t[0], t[1], 0, 0, t[0], t[1], 0, 0, t[0], t[1], 0, 0, t[0], t[1], 0, 0, t[0], t[1],
        0, 0,
    ]
}

/// Insert a VLAN tag at offset 12 of `frame` into `out`, the way the kernel
/// inserts an out-of-band tag when the frame leaves. Returns the length
/// written, or `None` when `frame` is shorter than two MACs or `out` too small.
pub fn insert_vlan_tag(frame: &[u8], tpid: u16, tci: u16, out: &mut [u8]) -> Option<usize> {
    let len = frame.len().checked_add(4)?;
    if frame.len() < 12 || out.len() < len {
        return None;
    }
    out[..12].copy_from_slice(&frame[..12]);
    out[12..14].copy_from_slice(&tpid.to_be_bytes());
    out[14..16].copy_from_slice(&tci.to_be_bytes());
    out[16..len].copy_from_slice(&frame[12..]);
    Some(len)
}

/// `SPB_CONFIG[0]`: who this bridge is. Written by the agent from the
/// `+ spb local` line of the feed; until then `enabled` is `0` and the
/// datapath drops SPB data frames rather than forwarding with no identity.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SpbConfig {
    /// The nodal B-MAC (the IS-IS System ID), the B-SA of every frame this
    /// bridge encapsulates.
    pub local_bmac: [u8; 6],
    /// `1` once the identity is known.
    pub enabled: u8,
    pub _pad: u8,
    /// This bridge's SPSourceID: with the I-SID it names the multicast tree
    /// this bridge roots ([`spbm_multicast_da`]).
    pub sp_source_id: u32,
}

impl SpbConfig {
    pub const fn new(local_bmac: [u8; 6], sp_source_id: u32) -> Self {
        Self {
            local_bmac,
            enabled: 1,
            _pad: 0,
            sp_source_id,
        }
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled != 0
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbConfig {}

/// `SPB_PORTS` values: what an interface the SPB classifier is attached to is.
pub mod port_role {
    /// A backbone (NNI) port: carries B-tagged SPBM and SPVID-tagged SPBV frames.
    pub const NNI: u8 = 1;
    /// A customer (UNI) port: carries the attachments of `SPB_UNI`.
    pub const UNI: u8 = 2;
}

/// `SpbUni::kind`.
pub mod uni_kind {
    /// An SPBM service attachment: frames are encapsulated into an I-SID.
    pub const SPBM: u8 = 1;
    /// An SPBV edge attachment: frames are tagged with this bridge's SPVID.
    pub const SPBV: u8 = 2;
}

/// A key of `SPBM_UCAST`, `SPBM_MCAST`, `SPBV_UCAST` and `SPBV_MCAST`: a VID
/// (B-VID, Base VID or SPVID, as the map says) and a MAC.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct SpbMacKey {
    pub vid: u16,
    pub mac: [u8; 6],
}

impl SpbMacKey {
    pub const fn new(vid: u16, mac: [u8; 6]) -> Self {
        Self { vid, mac }
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbMacKey {}

/// A tree at this bridge (`SPBM_MCAST`, `SPBV_SPVID`, `SPBV_MCAST`): the one
/// port frames of it may arrive on, the ports they are copied to, and whether a
/// copy is delivered to this bridge's own attachments.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpbTree {
    /// The ingress port (RFC 6329 §4.2 ingress check); `0` when this bridge is
    /// the tree's source, so a frame of it arriving on any port is dropped.
    pub in_ifindex: u32,
    /// The Base VID (SPBV entries) or B-VID (SPBM entries) the tree belongs to.
    pub vid: u16,
    /// `1`: deliver a copy to this bridge's attachments.
    pub local: u8,
    /// How many of `out` are in use.
    pub count: u8,
    /// The bridge the tree is rooted at: the B-SA of every SPBM frame of it.
    pub source: [u8; 6],
    pub _pad: [u8; 2],
    pub out: [u32; SPB_MAX_OUT],
}

impl SpbTree {
    pub const EMPTY: Self = Self {
        in_ifindex: 0,
        vid: 0,
        local: 0,
        count: 0,
        source: [0; 6],
        _pad: [0; 2],
        out: [0; SPB_MAX_OUT],
    };

    /// A tree rooted at `source` with the given ports; `None` when there are
    /// more than [`SPB_MAX_OUT`].
    pub fn new(
        in_ifindex: u32,
        source: [u8; 6],
        vid: u16,
        local: bool,
        out: &[u32],
    ) -> Option<Self> {
        if out.len() > SPB_MAX_OUT {
            return None;
        }
        let mut tree = Self {
            in_ifindex,
            vid,
            local: local as u8,
            count: out.len() as u8,
            source,
            _pad: [0; 2],
            out: [0; SPB_MAX_OUT],
        };
        tree.out[..out.len()].copy_from_slice(out);
        Some(tree)
    }

    /// The RFC 6329 §4.2 ingress check of an SPBM group frame from `bsa`
    /// arriving on `port`: it must come from the tree's source, on the tree's
    /// ingress port. Nothing else is consulted, so the check holds whatever
    /// order the FDB was written in and whichever other entries are missing.
    #[inline(always)]
    pub fn admits(&self, port: u32, bsa: &[u8; 6]) -> bool {
        self.in_ifindex != 0
            && self.in_ifindex == port
            && self.source[0] == bsa[0]
            && self.source[1] == bsa[1]
            && self.source[2] == bsa[2]
            && self.source[3] == bsa[3]
            && self.source[4] == bsa[4]
            && self.source[5] == bsa[5]
    }

    /// The ports in use.
    pub fn outs(&self) -> &[u32] {
        &self.out[..(self.count as usize).min(SPB_MAX_OUT)]
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbTree {}

/// `SPB_UNI` key: a customer port and the C-VID on it; `vid == 0` is the
/// port-based attachment (untagged frames, and tagged ones no VLAN-based
/// attachment of the port claims).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct SpbUniKey {
    pub ifindex: u32,
    pub vid: u16,
    pub _pad: u16,
}

impl SpbUniKey {
    pub const fn new(ifindex: u32, vid: u16) -> Self {
        Self {
            ifindex,
            vid,
            _pad: 0,
        }
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbUniKey {}

/// `SPB_UNI` value: what one customer attachment is.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SpbUni {
    /// [`uni_kind`].
    pub kind: u8,
    pub _pad: u8,
    /// SPBM: the B-VID the I-SID rides on. SPBV: the Base VID.
    pub vid: u16,
    /// SPBM: the I-SID. SPBV: unused, `0`.
    pub isid: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbUni {}

/// One customer attachment a frame can be delivered to: the port, and the
/// C-VID to tag it with (`0`: as it is).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct SpbEgress {
    pub ifindex: u32,
    pub vid: u16,
    pub _pad: u16,
}

impl SpbEgress {
    pub const fn new(ifindex: u32, vid: u16) -> Self {
        Self {
            ifindex,
            vid,
            _pad: 0,
        }
    }
}

/// `SPBM_LOCAL` / `SPBV_LOCAL` value: this bridge's attachments of one I-SID
/// or Base VID, the set a flooded frame is delivered to.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpbLocalSet {
    pub count: u32,
    pub ports: [SpbEgress; SPB_MAX_LOCAL],
}

impl SpbLocalSet {
    /// `None` when there are more than [`SPB_MAX_LOCAL`] attachments.
    pub fn new(ports: &[SpbEgress]) -> Option<Self> {
        if ports.len() > SPB_MAX_LOCAL {
            return None;
        }
        let mut set = Self {
            count: ports.len() as u32,
            ports: [SpbEgress::default(); SPB_MAX_LOCAL],
        };
        set.ports[..ports.len()].copy_from_slice(ports);
        Some(set)
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbLocalSet {}

/// The `SPB_CMAC` scope of an SPBV Base VID: bit 24 set, so it never equals an
/// I-SID (24 bits), which is the scope of an SPBM customer MAC.
#[inline(always)]
pub const fn spbv_scope(base_vid: u16) -> u32 {
    0x0100_0000 | base_vid as u32
}

/// `SPB_CMAC` key: a customer MAC within an I-SID (SPBM) or Base VID (SPBV,
/// [`spbv_scope`]).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct SpbCmacKey {
    pub scope: u32,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
}

impl SpbCmacKey {
    pub const fn new(scope: u32, mac: [u8; 6]) -> Self {
        Self {
            scope,
            mac,
            _pad: [0; 2],
        }
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbCmacKey {}

/// `SpbCmac::flags`: the MAC was learned on one of this bridge's attachments.
pub const CMAC_LOCAL: u32 = 1;

/// `SPB_CMAC` value: where a customer MAC was last seen. Learned by the
/// datapath (an LRU map, so the table is bounded and ages by use).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SpbCmac {
    /// SPBM, learned from a backbone frame: the B-SA it came from, the B-DA
    /// to send to it.
    pub bmac: [u8; 6],
    /// Local attachments: the C-VID of the attachment.
    pub vid: u16,
    /// Local attachments: the customer port. SPBV backbone: the NNI port.
    pub ifindex: u32,
    /// [`CMAC_LOCAL`].
    pub flags: u32,
}

impl SpbCmac {
    pub const fn local(ifindex: u32, vid: u16) -> Self {
        Self {
            bmac: [0; 6],
            vid,
            ifindex,
            flags: CMAC_LOCAL,
        }
    }

    pub const fn remote_bmac(bmac: [u8; 6]) -> Self {
        Self {
            bmac,
            vid: 0,
            ifindex: 0,
            flags: 0,
        }
    }

    pub const fn remote_port(ifindex: u32) -> Self {
        Self {
            bmac: [0; 6],
            vid: 0,
            ifindex,
            flags: 0,
        }
    }

    pub const fn is_local(&self) -> bool {
        self.flags & CMAC_LOCAL != 0
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpbCmac {}

/// Indices into the `SPB_STATS` per-CPU array.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpbCounter {
    /// Customer frames taken in on an attachment.
    UniFrames = 0,
    /// Frames encapsulated (SPBM) or SPVID-tagged (SPBV) and sent to one port.
    Encapsulated = 1,
    /// Copies of an encapsulated or tagged frame flooded on this bridge's tree.
    EncapFlooded = 2,
    /// Frames switched between two attachments of this bridge.
    LocalSwitched = 3,
    /// Backbone frames forwarded to one port.
    TransitUnicast = 4,
    /// Copies of a backbone frame replicated on a tree.
    TransitFlooded = 5,
    /// Backbone frames decapsulated (SPBM) or untagged (SPBV) for delivery.
    Decapsulated = 6,
    /// Copies delivered to this bridge's attachments.
    Delivered = 7,
    /// Backbone frames dropped by the RFC 6329 §4.2 ingress check.
    IngressCheckDrop = 8,
    /// Frames dropped for want of an FDB entry or tree.
    NoPath = 9,
    /// SPB data frames dropped before the feed named this bridge.
    NotReady = 10,
    /// Frames dropped as unreadable, or because a helper refused them.
    Malformed = 11,
    /// Customer MACs (re)learned.
    Learned = 12,
    /// Encapsulated or tagged frames larger than a backbone port's MTU.
    TooBig = 13,
}

impl SpbCounter {
    /// Number of counters (the `SPB_STATS` size).
    pub const COUNT: u32 = 14;

    /// Every counter, in index order, with the name the agent reports it under.
    pub const ALL: [(SpbCounter, &'static str); Self::COUNT as usize] = [
        (SpbCounter::UniFrames, "uni_frames"),
        (SpbCounter::Encapsulated, "encapsulated"),
        (SpbCounter::EncapFlooded, "encap_flooded"),
        (SpbCounter::LocalSwitched, "local_switched"),
        (SpbCounter::TransitUnicast, "transit_unicast"),
        (SpbCounter::TransitFlooded, "transit_flooded"),
        (SpbCounter::Decapsulated, "decapsulated"),
        (SpbCounter::Delivered, "delivered"),
        (SpbCounter::IngressCheckDrop, "ingress_check_drop"),
        (SpbCounter::NoPath, "no_path"),
        (SpbCounter::NotReady, "not_ready"),
        (SpbCounter::Malformed, "malformed"),
        (SpbCounter::Learned, "learned"),
        (SpbCounter::TooBig, "too_big"),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    const BDA: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x03];
    const BSA: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01];

    /// The kernel's side of a decapsulation, on a byte vector: what
    /// `bpf_skb_change_head`, `bpf_skb_vlan_push` with a tag out of band, and
    /// `bpf_skb_vlan_pop` do to the packet and to `skb->protocol`.
    struct Skb {
        data: Vec<u8>,
        protocol: u16,
        tag: Option<(u16, u16)>,
    }

    impl Skb {
        fn ty(&self, at: usize) -> u16 {
            u16::from_be_bytes([self.data[at], self.data[at + 1]])
        }
        fn is_vlan(ty: u16) -> bool {
            ty == ETHERTYPE_8021Q || ty == ETHERTYPE_8021AD
        }
        fn change_head(&mut self, n: usize) {
            self.data.splice(0..0, core::iter::repeat_n(0, n));
        }
        fn vlan_push(&mut self, tpid: u16, vid: u16) {
            if let Some((p, v)) = self.tag {
                let mut tag = p.to_be_bytes().to_vec();
                tag.extend(v.to_be_bytes());
                self.data.splice(12..12, tag);
                self.protocol = p;
            }
            self.tag = Some((tpid, vid));
        }
        /// One in-band tag off (`__skb_vlan_pop`).
        fn pop_inband(&mut self) -> (u16, u16) {
            let tci = self.ty(14);
            self.protocol = self.ty(16);
            let proto = u16::from_be_bytes([self.data[12], self.data[13]]);
            self.data.drain(12..16);
            (proto, tci)
        }
        fn vlan_pop(&mut self) {
            if self.tag.take().is_none() {
                if !Self::is_vlan(self.protocol) {
                    return;
                }
                self.pop_inband();
            }
            if Self::is_vlan(self.protocol) {
                let tpid = self.protocol;
                let (_, tci) = self.pop_inband();
                self.tag = Some((tpid, tci));
            }
        }
        /// The frame as it leaves: the out-of-band tag inserted at 12.
        fn wire(&self) -> Vec<u8> {
            let mut out = self.data.clone();
            if let Some((p, v)) = self.tag {
                let mut tag = p.to_be_bytes().to_vec();
                tag.extend(v.to_be_bytes());
                out.splice(12..12, tag);
            }
            out
        }
    }

    /// What `strip_head` in the datapath does, step by step.
    fn decapsulate(skb: &mut Skb) {
        let cda: [u8; 6] = skb.data[18..24].try_into().unwrap();
        let csa: [u8; 6] = skb.data[24..30].try_into().unwrap();
        skb.change_head(DECAP_HEAD_PAD as usize);
        skb.data[..DECAP_CHAIN_LEN].copy_from_slice(&decap_chain(cda, csa));
        skb.vlan_push(ETHERTYPE_8021Q, 0);
        for _ in 0..=DECAP_POPS {
            skb.vlan_pop();
        }
    }

    fn backbone(inner: &[u8]) -> Skb {
        let mut data = build_pbb_itag_header(BDA, BSA, 10000).to_vec();
        data.extend_from_slice(inner);
        Skb {
            data,
            protocol: ETHERTYPE_PBB_ITAG,
            tag: Some((ETHERTYPE_8021AD, 4051)),
        }
    }

    #[test]
    fn the_pop_chain_leaves_exactly_the_customer_frame() {
        let mut inner = vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x03];
        inner.extend([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x08, 0x00]);
        inner.extend((0..1500u32).map(|i| i as u8));
        let mut skb = backbone(&inner);
        decapsulate(&mut skb);
        assert_eq!(skb.data, inner);
        assert_eq!(skb.protocol, 0x0800);
        assert_eq!(skb.tag, None);
        // The head moved by exactly the 18 header bytes.
        assert_eq!(
            PBB_ITAG_HDR_LEN as u32 + DECAP_HEAD_PAD + 4,
            DECAP_POPS as u32 * 4
        );
    }

    #[test]
    fn a_tagged_customer_frame_keeps_its_tag_on_the_wire() {
        // A port-based attachment carries the customer's own VLAN tag inside.
        let mut inner = vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x03];
        inner.extend([
            0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x81, 0x00, 0x00, 0x1e, 0x08, 0x00,
        ]);
        inner.extend([0xab; 64]);
        let mut skb = backbone(&inner);
        decapsulate(&mut skb);
        // The stack would have moved it out of band too; it leaves as it came.
        assert_eq!(skb.tag, Some((ETHERTYPE_8021Q, 0x1e)));
        assert_eq!(skb.wire(), inner);
    }

    #[test]
    fn an_802_3_customer_frame_stops_the_chain() {
        // A length field, not an ethertype (an STP BPDU, say).
        let mut inner = vec![0x01, 0x80, 0xc2, 0x00, 0x00, 0x00];
        inner.extend([
            0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x00, 0x26, 0x42, 0x42, 0x03,
        ]);
        inner.extend([0u8; 35]);
        let mut skb = backbone(&inner);
        decapsulate(&mut skb);
        assert_eq!((skb.data.as_slice(), skb.tag), (&inner[..], None));
    }

    #[test]
    fn the_group_address_matches_rfc_6329_section_5() {
        // RFC 6329 §5: SPSourceID 0x70001, I-SID 1 → 7300-0100-0001.
        assert_eq!(
            spbm_multicast_da(0x70001, 1),
            [0x73, 0x00, 0x01, 0x00, 0x00, 0x01]
        );
        // The wren smoke expectation: SPSourceID 1, I-SID 10000 (0x2710).
        assert_eq!(
            spbm_multicast_da(1, 10000),
            [0x03, 0x00, 0x01, 0x00, 0x27, 0x10]
        );
        assert!(is_group_mac(&spbm_multicast_da(1, 10000)));
        // Out-of-range bits never leak into the neighbouring field.
        assert_eq!(spbm_multicast_da(0xfff_ffff, 0xffff_ffff)[0], 0xf3);
        assert_eq!(spbm_multicast_da(0xfff_ffff, 0xffff_ffff)[3], 0xff);
    }

    #[test]
    fn the_backbone_header_is_laid_out_byte_for_byte() {
        let h = build_pbb_header(BDA, BSA, 4051, 10000);
        let want: [u8; 22] = [
            0x02, 0x00, 0x5e, 0x00, 0x00, 0x03, // B-DA
            0x02, 0x00, 0x5e, 0x00, 0x00, 0x01, // B-SA
            0x88, 0xa8, 0x0f, 0xd3, // B-TAG: 802.1ad, PCP 0, DEI 0, VID 4051
            0x88, 0xe7, // I-TAG ethertype
            0x00, 0x00, 0x27, 0x10, // I-PCP 0, I-DEI 0, UCA 0, res 0, I-SID 10000
        ];
        assert_eq!(h, want);
        // The B-VID is masked to 12 bits; the PCP/DEI bits stay clear.
        assert_eq!(
            &build_pbb_header(BDA, BSA, 0xffff, 1)[14..16],
            &[0x0f, 0xff]
        );
        // The I-SID is masked to 24 bits; the flags byte stays clear.
        assert_eq!(
            &build_pbb_header(BDA, BSA, 1, u32::MAX)[18..22],
            &[0, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn the_out_of_band_form_plus_the_kernel_tag_insert_is_the_wire_form() {
        // The datapath prepends 18 bytes and leaves the B-TAG to the kernel,
        // which inserts it at offset 12 on transmit.
        let customer = [
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x01, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0x02, 0x08, 0x00,
            0x45,
        ];
        let mut prepended = [0u8; 18 + 15];
        prepended[..18].copy_from_slice(&build_pbb_itag_header(BDA, BSA, 20000));
        prepended[18..].copy_from_slice(&customer);
        let mut on_wire = [0u8; 64];
        let n = insert_vlan_tag(&prepended, ETHERTYPE_8021AD, 4052, &mut on_wire).unwrap();
        assert_eq!(n, 22 + customer.len());
        assert_eq!(&on_wire[..22], &build_pbb_header(BDA, BSA, 4052, 20000));
        assert_eq!(&on_wire[22..n], &customer);
    }

    #[test]
    fn parse_reads_both_forms_and_refuses_anything_else() {
        let mut frame = [0u8; 22 + 14];
        frame[..22].copy_from_slice(&build_pbb_header(BDA, BSA, 4051, 0xabcdef));
        let p = parse_pbb(&frame).unwrap();
        assert_eq!(
            p,
            PbbHeader {
                bda: BDA,
                bsa: BSA,
                bvid: Some(4051),
                isid: 0xabcdef,
                inner_offset: 22
            }
        );
        let mut untagged = [0u8; 18 + 14];
        untagged[..18].copy_from_slice(&build_pbb_itag_header(BDA, BSA, 7));
        let p = parse_pbb(&untagged).unwrap();
        assert_eq!((p.bvid, p.isid, p.inner_offset), (None, 7, 18));
        // Not an I-TAG, truncated, or without the customer addresses.
        let mut ipv4 = frame;
        ipv4[16..18].copy_from_slice(&[0x08, 0x00]);
        assert!(parse_pbb(&ipv4).is_none());
        assert!(parse_pbb(&frame[..21]).is_none());
        assert!(parse_pbb(&frame[..22 + 11]).is_none());
        assert!(parse_pbb(&[]).is_none());
    }

    #[test]
    fn insert_vlan_tag_refuses_short_input_and_output() {
        let mut out = [0u8; 20];
        assert_eq!(insert_vlan_tag(&[0; 11], 0x8100, 1, &mut out), None);
        assert_eq!(insert_vlan_tag(&[0; 17], 0x8100, 1, &mut out), None);
        assert_eq!(
            insert_vlan_tag(&[0; 16], 0x8100, 0x0123, &mut out),
            Some(20)
        );
        assert_eq!(&out[12..16], &[0x81, 0x00, 0x01, 0x23]);
    }

    #[test]
    fn trees_and_sets_refuse_more_ports_than_the_map_holds() {
        let ports: [u32; SPB_MAX_OUT + 1] = core::array::from_fn(|i| i as u32 + 1);
        assert!(SpbTree::new(1, BSA, 4051, true, &ports).is_none());
        let t = SpbTree::new(1, BSA, 4051, true, &ports[..SPB_MAX_OUT]).unwrap();
        assert_eq!(t.outs(), &ports[..SPB_MAX_OUT]);
        assert_eq!(
            SpbTree::new(0, BSA, 1, false, &[]).unwrap().outs(),
            &[] as &[u32]
        );
        let egress = [SpbEgress::new(3, 0); SPB_MAX_LOCAL + 1];
        assert!(SpbLocalSet::new(&egress).is_none());
        assert_eq!(SpbLocalSet::new(&egress[..2]).unwrap().count, 2);
    }

    #[test]
    fn map_types_have_the_padding_free_sizes_the_datapath_reads() {
        use core::mem::size_of;
        assert_eq!(size_of::<SpbConfig>(), 12);
        assert_eq!(size_of::<SpbMacKey>(), 8);
        assert_eq!(size_of::<SpbTree>(), 16 + 4 * SPB_MAX_OUT);
        assert_eq!(size_of::<SpbUniKey>(), 8);
        assert_eq!(size_of::<SpbUni>(), 8);
        assert_eq!(size_of::<SpbEgress>(), 8);
        assert_eq!(size_of::<SpbLocalSet>(), 4 + 8 * SPB_MAX_LOCAL);
        assert_eq!(size_of::<SpbCmacKey>(), 12);
        assert_eq!(size_of::<SpbCmac>(), 16);
    }

    #[test]
    fn scopes_of_the_two_variants_never_collide() {
        assert!(spbv_scope(100) > ISID_MAX);
        assert_ne!(spbv_scope(100), 100);
        assert!(SpbCmac::local(3, 10).is_local());
        assert!(!SpbCmac::remote_bmac(BSA).is_local());
        assert!(!SpbCmac::remote_port(4).is_local());
    }

    #[test]
    fn a_group_frame_is_admitted_from_its_source_on_its_port_only() {
        let tree = SpbTree::new(11, BSA, 4051, true, &[12]).unwrap();
        assert!(tree.admits(11, &BSA));
        // Another bridge behind the same port, or the source on another port.
        assert!(!tree.admits(11, &BDA));
        assert!(!tree.admits(12, &BSA));
        // A tree this bridge roots admits nothing from the backbone.
        let own = SpbTree::new(0, BSA, 4051, false, &[11]).unwrap();
        assert!(!own.admits(0, &BSA));
        assert!(!own.admits(11, &BSA));
    }

    #[test]
    fn every_counter_is_named_once_in_index_order() {
        for (i, (c, _)) in SpbCounter::ALL.iter().enumerate() {
            assert_eq!(*c as u32, i as u32);
        }
    }
}

//! Shortest Path Bridging data plane (IEEE 802.1aq, RFC 6329): SPBM 802.1ah
//! encapsulation, backbone forwarding and decapsulation, and SPBV SPVID
//! tagging and translation. Wren computes the forwarding database and the agent
//! programs it into the maps below (`velstra-app/src/spb`).
//!
//! # Why TC, and why separate programs
//!
//! Replication is the reason for TC: a flooded frame leaves on every port of a
//! tree, and XDP is one packet in, one action out. `bpf_clone_redirect` is what
//! the VXLAN/SRv6 BUM path uses for the same need, so SPB does the same.
//!
//! Every program here is new and attached only to the interfaces the `[spb]`
//! section names; nothing in the firewall's XDP or TC programs calls into this
//! file or reads these maps. A host without `[spb]` loads none of them, and the
//! verifier sees the existing programs exactly as before. The entry program
//! ([`velstra_spb`]) only classifies; each of the four cases is its own tail
//! call target with its own verifier budget.
//!
//! # Tags
//!
//! At TC ingress the kernel has already moved the outermost VLAN tag out of
//! the packet into `skb->vlan_*`, and it inserts such a tag back at offset 12
//! when the frame is transmitted. So on a backbone port the B-TAG (SPBM) or the
//! SPVID tag (SPBV) is never in the packet data here, and the datapath sets it
//! with `bpf_skb_vlan_push` rather than writing it. A push while a tag is
//! already out of band moves that tag into the packet first: that is how a
//! port-based attachment's customer tag ends up inside the 802.1ah frame, at
//! offset 12 of the customer frame, where it belongs.
//!
//! # Unparsed and foreign frames
//!
//! A frame that is not SPB data — an IS-IS PDU on a backbone port, an
//! untagged frame on one, a VLAN no attachment claims — is handed on
//! untouched (`TC_ACT_UNSPEC`), so wren's adjacencies keep working on the same
//! ports. SPB data that cannot be forwarded is dropped and counted; it is never
//! handed to the host stack.

use aya_ebpf::{
    bindings::{__sk_buff, BPF_F_RECOMPUTE_CSUM, TC_ACT_SHOT},
    helpers::{
        bpf_check_mtu, bpf_redirect, bpf_skb_change_head, bpf_skb_vlan_pop, bpf_skb_vlan_push,
    },
    macros::{classifier, map},
    maps::{Array, HashMap, LruHashMap, PerCpuArray, ProgramArray},
    programs::TcContext,
};
use velstra_common::spb::{
    DECAP_CHAIN_LEN, DECAP_HEAD_PAD, DECAP_POPS, ETHERTYPE_8021AD, ETHERTYPE_8021Q,
    ETHERTYPE_PBB_ITAG, ISID_MAX, PBB_ITAG_HDR_LEN, SPB_LEARNED_MACS, SPB_MAX_LOCAL, SPB_MAX_OUT,
    SPB_MULTICAST_ENTRIES, SPB_PORTS_ENTRIES, SPB_UNI_ENTRIES, SPB_UNICAST_ENTRIES,
    SPB_VID_ENTRIES, SPBM_LOCAL_ENTRIES, SpbCmac, SpbCmacKey, SpbConfig, SpbCounter, SpbLocalSet,
    SpbMacKey, SpbTree, SpbUni, SpbUniKey, build_pbb_itag_header, decap_chain, is_group_mac,
    port_role, spbm_multicast_da, spbv_scope, uni_kind,
};

/// `TC_ACT_UNSPEC`: not ours, let the next hook (or the stack) decide.
const TC_NEXT: i32 = -1;
const TC_DROP: i32 = TC_ACT_SHOT as i32;

/// `BPF_MTU_CHK_RET_FRAG_NEEDED`: `bpf_check_mtu`'s answer for a frame larger
/// than the port's MTU.
const MTU_FRAG_NEEDED: i64 = 1;

/// Hash map elements the agent writes are allocated as they arrive. The
/// kernel still allocates each map's bucket array when it creates the map, so
/// the agent sizes them from `[spb]` when it loads the object, and to one entry
/// on a host without it.
const NO_PREALLOC: u32 = 1; // BPF_F_NO_PREALLOC

/// [`SPB_PROGS`] slots.
const SLOT_SPBM_UNI: u32 = 0;
const SLOT_SPBM_NNI: u32 = 1;
const SLOT_SPBV_UNI: u32 = 2;
const SLOT_SPBV_NNI: u32 = 3;

/// Who this bridge is (`[0]`); see [`SpbConfig`].
#[map]
static SPB_CONFIG: Array<SpbConfig> = Array::with_max_entries(1, 0);
/// ifindex → [`port_role`] of every port the classifier is attached to.
#[map]
static SPB_PORTS: HashMap<u32, u8> = HashMap::with_max_entries(SPB_PORTS_ENTRIES, NO_PREALLOC);
/// Customer attachments: (port, C-VID) → I-SID or Base VID.
#[map]
static SPB_UNI: HashMap<SpbUniKey, SpbUni> =
    HashMap::with_max_entries(SPB_UNI_ENTRIES, NO_PREALLOC);
/// SPBM unicast FDB: (B-VID, B-MAC) → port.
#[map]
static SPBM_UCAST: HashMap<SpbMacKey, u32> =
    HashMap::with_max_entries(SPB_UNICAST_ENTRIES, NO_PREALLOC);
/// SPBM multicast FDB: (B-VID, group B-DA) → tree.
#[map]
static SPBM_MCAST: HashMap<SpbMacKey, SpbTree> =
    HashMap::with_max_entries(SPB_MULTICAST_ENTRIES, NO_PREALLOC);
/// I-SID → this bridge's attachments of it.
#[map]
static SPBM_LOCAL: HashMap<u32, SpbLocalSet> =
    HashMap::with_max_entries(SPBM_LOCAL_ENTRIES, NO_PREALLOC);
/// SPVID → its tree at this bridge.
#[map]
static SPBV_SPVID: HashMap<u32, SpbTree> = HashMap::with_max_entries(SPB_VID_ENTRIES, NO_PREALLOC);
/// SPBV group FDB: (SPVID, group MAC) → tree.
#[map]
static SPBV_MCAST: HashMap<SpbMacKey, SpbTree> =
    HashMap::with_max_entries(SPB_MULTICAST_ENTRIES, NO_PREALLOC);
/// SPBV unicast FDB: (Base VID, MAC) → port.
#[map]
static SPBV_UCAST: HashMap<SpbMacKey, u32> =
    HashMap::with_max_entries(SPB_UNICAST_ENTRIES, NO_PREALLOC);
/// Base VID → this bridge's own SPVID for it.
#[map]
static SPBV_OWN: HashMap<u32, u32> = HashMap::with_max_entries(SPB_VID_ENTRIES, NO_PREALLOC);
/// Base VID → this bridge's attachments of it.
#[map]
static SPBV_LOCAL: HashMap<u32, SpbLocalSet> =
    HashMap::with_max_entries(SPB_VID_ENTRIES, NO_PREALLOC);
/// Learned customer MACs. LRU: bounded, and a MAC nobody sends to ages out.
#[map]
static SPB_CMAC: LruHashMap<SpbCmacKey, SpbCmac> =
    LruHashMap::with_max_entries(SPB_LEARNED_MACS, 0);
/// Per-CPU counters indexed by [`SpbCounter`].
#[map]
static SPB_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(SpbCounter::COUNT, 0);
/// Tail-call targets of [`velstra_spb`].
#[map]
static SPB_PROGS: ProgramArray = ProgramArray::with_max_entries(4, 0);

#[inline(always)]
fn count(counter: SpbCounter) {
    if let Some(v) = SPB_STATS.get_ptr_mut(counter as u32) {
        // SAFETY: this CPU's slot of a per-CPU array.
        unsafe { *v += 1 };
    }
}

#[inline(always)]
fn config() -> Option<SpbConfig> {
    let cfg = SPB_CONFIG.get(0).copied()?;
    cfg.is_enabled().then_some(cfg)
}

#[inline(always)]
fn ifindex(skb: *mut __sk_buff) -> u32 {
    // SAFETY: a context field the verifier lets every TC program read.
    unsafe { (*skb).ifindex }
}

/// Whether the outermost tag is held out of band and has ethertype `tpid`.
#[inline(always)]
fn outer_tag_is(skb: *mut __sk_buff, tpid: u16) -> bool {
    // SAFETY: context field reads.
    unsafe { (*skb).vlan_present != 0 && u16::from_be((*skb).vlan_proto as u16) == tpid }
}

/// The VID of the out-of-band tag.
#[inline(always)]
fn outer_vid(skb: *mut __sk_buff) -> u16 {
    // SAFETY: context field read.
    (unsafe { (*skb).vlan_tci } & 0x0fff) as u16
}

/// The ethertype after the out-of-band tag.
#[inline(always)]
fn ethertype(skb: *mut __sk_buff) -> u16 {
    // SAFETY: context field read.
    u16::from_be(unsafe { (*skb).protocol } as u16)
}

/// Set the out-of-band tag. A tag already out of band moves into the packet.
#[inline(always)]
fn push_tag(skb: *mut __sk_buff, tpid: u16, vid: u16) -> bool {
    // SAFETY: helper on the live skb.
    unsafe { bpf_skb_vlan_push(skb, tpid.to_be(), vid) == 0 }
}

/// Clear the out-of-band tag, if there is one. Never touches the packet: the
/// helper would pop an in-packet tag when there is no out-of-band one.
#[inline(always)]
fn clear_tag(skb: *mut __sk_buff) -> bool {
    // SAFETY: context field read, then a helper on the live skb.
    unsafe { (*skb).vlan_present == 0 || bpf_skb_vlan_pop(skb) == 0 }
}

/// Whether the frame, as it is now, fits `port`'s MTU. The out-of-band tag is
/// not counted, as the kernel's own forwarding check allows one. A GSO frame
/// is left to the transmit path's segmentation.
#[inline(always)]
fn fits(ctx: &TcContext, port: u32) -> bool {
    let mut mtu: u32 = 0;
    // SAFETY: helper on the live skb, writing the local `mtu`.
    let ret = unsafe { bpf_check_mtu(ctx.skb.skb.cast(), port, &mut mtu, 0, 0) };
    ret != MTU_FRAG_NEEDED
}

/// Redirect a frame this bridge encapsulated or tagged to a backbone port,
/// or drop and count it when the port's MTU is too small for it.
#[inline(always)]
fn redirect_to_backbone(ctx: &TcContext, port: u32) -> i32 {
    if !fits(ctx, port) {
        count(SpbCounter::TooBig);
        return TC_DROP;
    }
    redirect(port)
}

#[inline(always)]
fn redirect(port: u32) -> i32 {
    // SAFETY: helper; the redirect happens when the program returns.
    unsafe { bpf_redirect(port, 0) as i32 }
}

/// The attachment a customer frame on `port` belongs to, and the C-VID that
/// selected it (`0`: the port-based one).
#[inline(always)]
fn attachment(skb: *mut __sk_buff, port: u32) -> Option<(SpbUni, u16)> {
    if outer_tag_is(skb, ETHERTYPE_8021Q) {
        let vid = outer_vid(skb);
        // SAFETY: map lookups; the values are copied out.
        if let Some(uni) = unsafe { SPB_UNI.get(&SpbUniKey::new(port, vid)) } {
            return Some((*uni, vid));
        }
    }
    unsafe { SPB_UNI.get(&SpbUniKey::new(port, 0)) }.map(|uni| (*uni, 0))
}

/// Record where `key` was seen, writing only when it moved.
#[inline(always)]
fn learn(key: &SpbCmacKey, seen: &SpbCmac) {
    // SAFETY: LRU map lookup; the value is compared, not kept.
    if let Some(known) = unsafe { SPB_CMAC.get(key) }
        && *known == *seen
    {
        return;
    }
    if SPB_CMAC.insert(key, seen, 0).is_ok() {
        count(SpbCounter::Learned);
    }
}

/// Where a learned customer MAC is.
#[inline(always)]
fn learned(scope: u32, mac: [u8; 6]) -> Option<SpbCmac> {
    // SAFETY: LRU map lookup; the value is copied out.
    unsafe { SPB_CMAC.get(&SpbCmacKey::new(scope, mac)) }.copied()
}

/// Copy the frame to every port of `tree` but `except`. The frame is not
/// changed, so each copy is the same. `check_mtu`: this bridge made the frame
/// bigger, so a port whose MTU it exceeds gets no copy (counted `too_big`).
#[inline(always)]
fn flood_tree(ctx: &TcContext, tree: &SpbTree, except: u32, counter: SpbCounter, check_mtu: bool) {
    let n = tree.count as usize;
    let mut i = 0;
    while i < SPB_MAX_OUT {
        if i >= n {
            break;
        }
        let port = match tree.out.get(i) {
            Some(p) => *p,
            None => break,
        };
        i += 1;
        if port == 0 || port == except {
            continue;
        }
        if check_mtu && !fits(ctx, port) {
            count(SpbCounter::TooBig);
            continue;
        }
        if ctx.clone_redirect(port, 0).is_ok() {
            count(counter);
        }
    }
}

/// Copy the customer frame to every attachment in `set` but (`except_port`,
/// `except_vid`), tagging each copy with its attachment's C-VID.
#[inline(always)]
fn deliver_all(ctx: &TcContext, set: &SpbLocalSet, except_port: u32, except_vid: u16) {
    let skb = ctx.skb.skb;
    let n = set.count as usize;
    let mut i = 0;
    while i < SPB_MAX_LOCAL {
        if i >= n {
            break;
        }
        let p = match set.ports.get(i) {
            Some(p) => *p,
            None => break,
        };
        i += 1;
        if p.ifindex == 0 || (p.ifindex == except_port && p.vid == except_vid) {
            continue;
        }
        if p.vid != 0 && !push_tag(skb, ETHERTYPE_8021Q, p.vid) {
            continue;
        }
        if ctx.clone_redirect(p.ifindex, 0).is_ok() {
            count(SpbCounter::Delivered);
        }
        if p.vid != 0 {
            clear_tag(skb);
        }
    }
}

/// Send the customer frame to the one attachment `seen` names.
#[inline(always)]
fn deliver_one(ctx: &TcContext, seen: &SpbCmac, from_port: u32, from_vid: u16) -> i32 {
    if seen.ifindex == from_port && seen.vid == from_vid {
        // It came from where it is going.
        return TC_DROP;
    }
    if seen.vid != 0 && !push_tag(ctx.skb.skb, ETHERTYPE_8021Q, seen.vid) {
        count(SpbCounter::Malformed);
        return TC_DROP;
    }
    redirect(seen.ifindex)
}

/// Wrap the customer frame in an 802.1ah header: the B-TAG out of band, B-DA,
/// B-SA and the I-TAG prepended.
#[inline(always)]
fn encapsulate(ctx: &TcContext, bda: [u8; 6], cfg: &SpbConfig, bvid: u16, isid: u32) -> bool {
    let skb = ctx.skb.skb;
    if !push_tag(skb, ETHERTYPE_8021AD, bvid) {
        return false;
    }
    // SAFETY: helper on the live skb; the new head is zeroed by the kernel.
    if unsafe { bpf_skb_change_head(skb, PBB_ITAG_HDR_LEN as u32, 0) } != 0 {
        return false;
    }
    let hdr = build_pbb_itag_header(bda, cfg.local_bmac, isid);
    ctx.store(0, &hdr, 0).is_ok()
}

/// Remove the 802.1ah header (B-DA, B-SA, I-TAG) from the head of the frame;
/// the B-TAG must still be out of band.
///
/// By pulling the head, never by moving the frame: the kernel holds offsets
/// against the head that must keep pointing where they did — the checksum
/// start of a frame whose checksum is still to be filled in (any TCP a local
/// stack sent over veth, virtio or tap with checksum offload) and the headers
/// of a GSO frame. No helper pulls the head of a frame that is not IP
/// (`bpf_skb_adjust_room` refuses), but a VLAN pop does, 4 bytes at a time,
/// keeping the MACs: so the header is rewritten into a tag chain that pops
/// leave as the customer frame ([`decap_chain`] lays it out and its tests
/// replay the kernel's side). Pops keep a complete receive checksum in step
/// themselves; the rewrite does for the bytes it covers (from offset
/// `mac_len`, 16 after the prepend).
#[inline(always)]
fn strip_head(ctx: &TcContext) -> bool {
    const COVERED: usize = 16;
    let skb = ctx.skb.skb;
    // SAFETY: context field read.
    if unsafe { (*skb).vlan_present } == 0 {
        return false;
    }
    let Ok(cda) = ctx.load::<[u8; 6]>(PBB_ITAG_HDR_LEN) else {
        return false;
    };
    let Ok(csa) = ctx.load::<[u8; 6]>(PBB_ITAG_HDR_LEN + 6) else {
        return false;
    };
    // SAFETY: helper on the live skb; the new head is zeroed by the kernel.
    if unsafe { bpf_skb_change_head(skb, DECAP_HEAD_PAD, 0) } != 0 {
        return false;
    }
    let chain = decap_chain(cda, csa);
    let mut head = [0u8; COVERED];
    let mut rest = [0u8; DECAP_CHAIN_LEN - COVERED];
    head.copy_from_slice(&chain[..COVERED]);
    rest.copy_from_slice(&chain[COVERED..]);
    if ctx.store(0, &head, 0).is_err()
        || ctx
            .store(COVERED, &rest, BPF_F_RECOMPUTE_CSUM as u64)
            .is_err()
    {
        return false;
    }
    // The B-TAG goes into the packet, which makes the chain a tag stack.
    if !push_tag(skb, ETHERTYPE_8021Q, 0) {
        return false;
    }
    // The B-TAG and the chain, then the tag left out of band.
    let mut i = 0;
    while i <= DECAP_POPS {
        // SAFETY: helper on the live skb.
        if unsafe { bpf_skb_vlan_pop(skb) } != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// TC ingress on every `[spb]` port: classify, then tail-call the case.
#[classifier]
pub fn velstra_spb(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    let port = ifindex(skb);
    // SAFETY: map lookup; the value is copied out.
    let Some(role) = (unsafe { SPB_PORTS.get(&port) }).copied() else {
        return TC_NEXT;
    };
    if role == port_role::NNI {
        // Only B-tagged / SPVID-tagged frames are SPB data; IS-IS is not.
        if !outer_tag_is(skb, ETHERTYPE_8021AD) {
            return TC_NEXT;
        }
        if config().is_none() {
            count(SpbCounter::NotReady);
            return TC_DROP;
        }
        // An SPVID is SPBV whatever it carries (a customer's own 802.1ah
        // frames included); other B-tagged I-TAG frames are SPBM.
        // SAFETY: map lookup; only its presence is read.
        let spvid = unsafe { SPBV_SPVID.get(&(outer_vid(skb) as u32)) }.is_some();
        if spvid {
            // SAFETY: does not return on success.
            unsafe { SPB_PROGS.tail_call(&ctx, SLOT_SPBV_NNI) };
        } else if ethertype(skb) == ETHERTYPE_PBB_ITAG {
            unsafe { SPB_PROGS.tail_call(&ctx, SLOT_SPBM_NNI) };
        } else {
            // Somebody else's S-tagged traffic.
            return TC_NEXT;
        }
    } else if role == port_role::UNI {
        let Some((uni, _)) = attachment(skb, port) else {
            return TC_NEXT;
        };
        if config().is_none() {
            count(SpbCounter::NotReady);
            return TC_DROP;
        }
        if uni.kind == uni_kind::SPBM {
            unsafe { SPB_PROGS.tail_call(&ctx, SLOT_SPBM_UNI) };
        } else if uni.kind == uni_kind::SPBV {
            unsafe { SPB_PROGS.tail_call(&ctx, SLOT_SPBV_UNI) };
        } else {
            return TC_NEXT;
        }
    } else {
        return TC_NEXT;
    }
    // Reached only if the agent did not fill the jump table.
    count(SpbCounter::Malformed);
    TC_DROP
}

/// The result of one case: an error is a frame the datapath could not handle,
/// dropped and counted.
#[inline(always)]
fn verdict(result: Result<i32, ()>) -> i32 {
    match result {
        Ok(action) => action,
        Err(()) => {
            count(SpbCounter::Malformed);
            TC_DROP
        }
    }
}

/// SPBM, customer port: encapsulate into the attachment's I-SID.
#[classifier]
pub fn velstra_spbm_uni(ctx: TcContext) -> i32 {
    verdict(spbm_uni(&ctx))
}

#[inline(always)]
fn spbm_uni(ctx: &TcContext) -> Result<i32, ()> {
    let skb = ctx.skb.skb;
    let port = ifindex(skb);
    let cfg = config().ok_or(())?;
    let (uni, vid) = attachment(skb, port).ok_or(())?;
    if uni.kind != uni_kind::SPBM {
        return Ok(TC_NEXT);
    }
    count(SpbCounter::UniFrames);
    // A VLAN-based attachment's tag delimits the service: it is not carried.
    if vid != 0 && !clear_tag(skb) {
        return Err(());
    }
    let cda: [u8; 6] = ctx.load(0).map_err(|_| ())?;
    let csa: [u8; 6] = ctx.load(6).map_err(|_| ())?;
    if is_group_mac(&csa) {
        return Err(());
    }
    let isid = uni.isid & ISID_MAX;
    learn(&SpbCmacKey::new(isid, csa), &SpbCmac::local(port, vid));

    if !is_group_mac(&cda)
        && let Some(seen) = learned(isid, cda)
    {
        if seen.is_local() {
            count(SpbCounter::LocalSwitched);
            return Ok(deliver_one(ctx, &seen, port, vid));
        }
        // SAFETY: map lookup; the value is copied out.
        if let Some(out) = unsafe { SPBM_UCAST.get(&SpbMacKey::new(uni.vid, seen.bmac)) }.copied() {
            if !encapsulate(ctx, seen.bmac, &cfg, uni.vid, isid) {
                return Err(());
            }
            count(SpbCounter::Encapsulated);
            return Ok(redirect_to_backbone(ctx, out));
        }
    }

    // Broadcast, multicast or unknown: this bridge's other attachments, then
    // the tree this bridge roots for the I-SID.
    // SAFETY: map lookups; the values are read in place.
    if let Some(set) = unsafe { SPBM_LOCAL.get(&isid) } {
        deliver_all(ctx, set, port, vid);
    }
    let da = spbm_multicast_da(cfg.sp_source_id, isid);
    let Some(tree) = (unsafe { SPBM_MCAST.get(&SpbMacKey::new(uni.vid, da)) }) else {
        return Ok(TC_DROP);
    };
    if tree.count == 0 {
        return Ok(TC_DROP);
    }
    if !encapsulate(ctx, da, &cfg, uni.vid, isid) {
        return Err(());
    }
    flood_tree(ctx, tree, 0, SpbCounter::EncapFlooded, true);
    Ok(TC_DROP)
}

/// SPBM, backbone port: forward on B-MACs, or decapsulate for this bridge's
/// attachments.
#[classifier]
pub fn velstra_spbm_nni(ctx: TcContext) -> i32 {
    verdict(spbm_nni(&ctx))
}

#[inline(always)]
fn spbm_nni(ctx: &TcContext) -> Result<i32, ()> {
    let skb = ctx.skb.skb;
    let port = ifindex(skb);
    let cfg = config().ok_or(())?;
    let bvid = outer_vid(skb);
    // B-DA, B-SA, I-TAG type and TCI; the B-TAG is out of band.
    let hdr: [u8; PBB_ITAG_HDR_LEN] = ctx.load(0).map_err(|_| ())?;
    let bda = [hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]];
    let bsa = [hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11]];
    let isid = u32::from_be_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]) & ISID_MAX;
    if is_group_mac(&bsa) {
        return Err(());
    }

    if is_group_mac(&bda) {
        // A group address names its I-SID in its low 24 bits (RFC 6329 §4.4):
        // a frame whose I-TAG says otherwise would be delivered into the
        // wrong service.
        if isid != u32::from_be_bytes([0, bda[3], bda[4], bda[5]]) {
            return Err(());
        }
        // SAFETY: map lookup; the value is read in place.
        let Some(tree) = (unsafe { SPBM_MCAST.get(&SpbMacKey::new(bvid, bda)) }) else {
            count(SpbCounter::NoPath);
            return Ok(TC_DROP);
        };
        // The ingress check (RFC 6329 §4.2): from the tree's source, on the
        // tree's one ingress port.
        if !tree.admits(port, &bsa) {
            count(SpbCounter::IngressCheckDrop);
            return Ok(TC_DROP);
        }
        flood_tree(ctx, tree, port, SpbCounter::TransitFlooded, false);
        if tree.local == 0 {
            return Ok(TC_DROP);
        }
        return decapsulate(ctx, isid, bsa);
    }

    // Unicast: the ingress check is the path back to the B-SA.
    // SAFETY: map lookup; the value is copied out.
    let back = unsafe { SPBM_UCAST.get(&SpbMacKey::new(bvid, bsa)) }.copied();
    if back != Some(port) {
        count(SpbCounter::IngressCheckDrop);
        return Ok(TC_DROP);
    }
    if bda == cfg.local_bmac {
        return decapsulate(ctx, isid, bsa);
    }
    match unsafe { SPBM_UCAST.get(&SpbMacKey::new(bvid, bda)) }.copied() {
        Some(out) if out != port => {
            count(SpbCounter::TransitUnicast);
            Ok(redirect(out))
        }
        _ => {
            count(SpbCounter::NoPath);
            Ok(TC_DROP)
        }
    }
}

/// Take the customer frame out of an 802.1ah frame from `bsa` and deliver it
/// to this bridge's attachments of `isid`.
///
/// An I-SID this bridge has no attachment of is dropped before anything is
/// learned from it: the C-MAC table is shared by every I-SID, and a peer must
/// not be able to fill it with services that end nowhere here.
#[inline(always)]
fn decapsulate(ctx: &TcContext, isid: u32, bsa: [u8; 6]) -> Result<i32, ()> {
    // SAFETY: map lookup; the value is read in place.
    let Some(set) = (unsafe { SPBM_LOCAL.get(&isid) }) else {
        count(SpbCounter::NoPath);
        return Ok(TC_DROP);
    };
    let base = PBB_ITAG_HDR_LEN;
    let cda: [u8; 6] = ctx.load(base).map_err(|_| ())?;
    let csa: [u8; 6] = ctx.load(base + 6).map_err(|_| ())?;
    if is_group_mac(&csa) {
        return Err(());
    }
    if !strip_head(ctx) {
        return Err(());
    }
    // Only a frame that is delivered moves a C-MAC.
    learn(&SpbCmacKey::new(isid, csa), &SpbCmac::remote_bmac(bsa));
    count(SpbCounter::Decapsulated);
    if !is_group_mac(&cda)
        && let Some(seen) = learned(isid, cda)
        && seen.is_local()
    {
        count(SpbCounter::Delivered);
        return Ok(deliver_one(ctx, &seen, 0, 0));
    }
    deliver_all(ctx, set, 0, 0);
    Ok(TC_DROP)
}

/// SPBV, customer port: tag with this bridge's SPVID for the Base VID.
#[classifier]
pub fn velstra_spbv_uni(ctx: TcContext) -> i32 {
    verdict(spbv_uni(&ctx))
}

#[inline(always)]
fn spbv_uni(ctx: &TcContext) -> Result<i32, ()> {
    let skb = ctx.skb.skb;
    let port = ifindex(skb);
    let (uni, vid) = attachment(skb, port).ok_or(())?;
    if uni.kind != uni_kind::SPBV {
        return Ok(TC_NEXT);
    }
    count(SpbCounter::UniFrames);
    if vid != 0 && !clear_tag(skb) {
        return Err(());
    }
    let cda: [u8; 6] = ctx.load(0).map_err(|_| ())?;
    let csa: [u8; 6] = ctx.load(6).map_err(|_| ())?;
    if is_group_mac(&csa) {
        return Err(());
    }
    let base = uni.vid;
    let scope = spbv_scope(base);
    learn(&SpbCmacKey::new(scope, csa), &SpbCmac::local(port, vid));
    // SAFETY: map lookup; the value is copied out.
    let own = unsafe { SPBV_OWN.get(&(base as u32)) }
        .copied()
        .unwrap_or(0) as u16;

    if !is_group_mac(&cda) {
        let out = match learned(scope, cda) {
            Some(seen) if seen.is_local() => {
                count(SpbCounter::LocalSwitched);
                return Ok(deliver_one(ctx, &seen, port, vid));
            }
            Some(seen) => Some(seen.ifindex),
            None => unsafe { SPBV_UCAST.get(&SpbMacKey::new(base, cda)) }.copied(),
        };
        if let Some(out) = out
            && own != 0
        {
            if !push_tag(skb, ETHERTYPE_8021AD, own) {
                return Err(());
            }
            count(SpbCounter::Encapsulated);
            return Ok(redirect_to_backbone(ctx, out));
        }
    }

    // SAFETY: map lookups; the values are read in place.
    if let Some(set) = unsafe { SPBV_LOCAL.get(&(base as u32)) } {
        deliver_all(ctx, set, port, vid);
    }
    if own == 0 {
        count(SpbCounter::NoPath);
        return Ok(TC_DROP);
    }
    // A group with its own tree uses it; anything else floods on the SPVID's.
    if is_group_mac(&cda)
        && let Some(tree) = unsafe { SPBV_MCAST.get(&SpbMacKey::new(own, cda)) }
    {
        if !push_tag(skb, ETHERTYPE_8021AD, own) {
            return Err(());
        }
        flood_tree(ctx, tree, 0, SpbCounter::EncapFlooded, true);
        return Ok(TC_DROP);
    }
    if let Some(tree) = unsafe { SPBV_SPVID.get(&(own as u32)) } {
        if !push_tag(skb, ETHERTYPE_8021AD, own) {
            return Err(());
        }
        flood_tree(ctx, tree, 0, SpbCounter::EncapFlooded, true);
    }
    Ok(TC_DROP)
}

/// SPBV, backbone port: forward on the SPVID's tree, and translate the SPVID
/// back to the Base VID for this bridge's attachments.
#[classifier]
pub fn velstra_spbv_nni(ctx: TcContext) -> i32 {
    verdict(spbv_nni(&ctx))
}

#[inline(always)]
fn spbv_nni(ctx: &TcContext) -> Result<i32, ()> {
    let skb = ctx.skb.skb;
    let port = ifindex(skb);
    let spvid = outer_vid(skb);
    // SAFETY: map lookup; the value is read in place.
    let Some(tree) = (unsafe { SPBV_SPVID.get(&(spvid as u32)) }) else {
        // Not an SPVID of this region: somebody else's S-tagged traffic.
        return Ok(TC_NEXT);
    };
    if tree.in_ifindex != port {
        count(SpbCounter::IngressCheckDrop);
        return Ok(TC_DROP);
    }
    let base = tree.vid;
    let scope = spbv_scope(base);
    let cda: [u8; 6] = ctx.load(0).map_err(|_| ())?;
    let csa: [u8; 6] = ctx.load(6).map_err(|_| ())?;
    if is_group_mac(&csa) {
        return Err(());
    }
    learn(&SpbCmacKey::new(scope, csa), &SpbCmac::remote_port(port));

    if !is_group_mac(&cda) {
        let out = match learned(scope, cda) {
            Some(seen) if seen.is_local() => {
                if !clear_tag(skb) {
                    return Err(());
                }
                count(SpbCounter::Decapsulated);
                count(SpbCounter::Delivered);
                return Ok(deliver_one(ctx, &seen, 0, 0));
            }
            Some(seen) => Some(seen.ifindex),
            None => unsafe { SPBV_UCAST.get(&SpbMacKey::new(base, cda)) }.copied(),
        };
        if let Some(out) = out
            && out != port
        {
            count(SpbCounter::TransitUnicast);
            return Ok(redirect(out));
        }
    }

    let mut local = true;
    if is_group_mac(&cda)
        && let Some(group) = unsafe { SPBV_MCAST.get(&SpbMacKey::new(spvid, cda)) }
    {
        flood_tree(ctx, group, port, SpbCounter::TransitFlooded, false);
        local = group.local != 0;
    } else {
        flood_tree(ctx, tree, port, SpbCounter::TransitFlooded, false);
    }
    if !local {
        return Ok(TC_DROP);
    }
    if !clear_tag(skb) {
        return Err(());
    }
    count(SpbCounter::Decapsulated);
    // SAFETY: map lookup; the value is read in place.
    if let Some(set) = unsafe { SPBV_LOCAL.get(&(base as u32)) } {
        deliver_all(ctx, set, 0, 0);
    }
    Ok(TC_DROP)
}

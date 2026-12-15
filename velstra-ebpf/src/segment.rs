//! EVPN multihoming on the receive side: designated-forwarder filtering and
//! split horizon (RFC 7432 §8.5, RFC 8365 §8.3.1) for overlay BUM traffic
//! leaving on an Ethernet Segment attachment.
//!
//! The decision needs the frame's outer source VTEP, which XDP strips at
//! decap. It travels in three hops, each one constant-offset access:
//!
//! 1. XDP decap ([`tag_source`]) writes an [`EsMeta`] in front of the inner
//!    frame with `bpf_xdp_adjust_meta`, only on a host with segments
//!    ([`OverlayConfig::tags_es`](velstra_common::OverlayConfig::tags_es)) and
//!    only for frames it leaves to the kernel bridge;
//! 2. [`velstra_es_mark`], TC ingress on the underlay, copies it into
//!    `skb->mark`, which the bridge keeps on every copy it floods;
//! 3. [`velstra_es_egress`], TC egress on each attachment, looks the port up in
//!    [`ES_PORTS`] and decides with [`es_verdict`].
//!
//! Every miss passes: a frame without a tag, an interface without an entry,
//! a driver without XDP metadata. The failure mode is a duplicate on the
//! segment, never a lost frame.

use aya_ebpf::{
    bindings::TC_ACT_SHOT,
    helpers::bpf_xdp_adjust_meta,
    macros::{classifier, map},
    maps::HashMap,
    programs::{TcContext, XdpContext},
};
use velstra_common::{Counter, EsMeta, EsPort, EsVerdict, es_verdict};

use crate::{O_ETH_DST, VTEP_PEERS, bump, ptr_at_tc};

/// TCX_NEXT / TC_ACT_UNSPEC: let the next program on the hook decide. These
/// hooks share an interface with the firewall's, and an accept here would end
/// the chain before it ran.
const TC_NEXT: i32 = -1;

/// Ethernet Segment attachments by ifindex. See [`EsPort`].
#[map]
pub(crate) static ES_PORTS: HashMap<u32, EsPort> = HashMap::with_max_entries(1024, 0);

/// Leave the outer source VTEP in front of a decapsulated frame. Best effort:
/// a driver without metadata support refuses the grow, and the frame then
/// reaches the segment untagged — delivered, never dropped.
#[inline(always)]
pub(crate) fn tag_source(ctx: &XdpContext, src_vtep: [u8; 4]) {
    // SAFETY: `ctx.ctx` is the live `xdp_md`; a negative delta only claims
    // headroom in front of the frame for metadata.
    if unsafe { bpf_xdp_adjust_meta(ctx.ctx, -(EsMeta::LEN as i32)) } != 0 {
        return;
    }
    let meta = ctx.metadata();
    if meta + EsMeta::LEN > ctx.data() {
        return;
    }
    // SAFETY: bounds-checked against `data` just above.
    unsafe {
        *(meta as *mut EsMeta) = EsMeta {
            magic: EsMeta::MAGIC,
            src_vtep,
        };
    }
}

/// TC ingress on the underlay: move the source VTEP XDP left in the metadata
/// into `skb->mark`.
#[classifier]
pub fn velstra_es_mark(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: reading the context fields the verifier types as packet pointers.
    let (meta, data) = unsafe { ((*skb).data_meta as usize, (*skb).data as usize) };
    if meta + EsMeta::LEN > data {
        return TC_NEXT;
    }
    // SAFETY: bounds-checked against `data` just above.
    let tag = unsafe { *(meta as *const EsMeta) };
    if tag.magic == EsMeta::MAGIC {
        ctx.set_mark(u32::from_ne_bytes(tag.src_vtep));
    }
    TC_NEXT
}

/// TC egress on an Ethernet Segment attachment: keep overlay BUM traffic off
/// the segment when a segment peer sent it or another PE is the DF.
#[classifier]
pub fn velstra_es_egress(ctx: TcContext) -> i32 {
    // SAFETY: plain context reads.
    let (mark, ifindex) = unsafe { ((*ctx.skb.skb).mark, (*ctx.skb.skb).ifindex) };
    if mark == 0 {
        return TC_NEXT;
    }
    // SAFETY: bounds-checked by `ptr_at_tc`.
    let Ok(dst) = (unsafe { ptr_at_tc::<[u8; 6]>(&ctx, O_ETH_DST) }) else {
        return TC_NEXT;
    };
    let dst0 = unsafe { *dst }[0];
    // Unicast is never filtered (see `es_verdict`); asked before the lookup
    // so a unicast frame costs none.
    if dst0 & 1 == 0 {
        return TC_NEXT;
    }
    let port = unsafe { ES_PORTS.get(&ifindex) };
    let vtep = mark.to_ne_bytes();
    match es_verdict(port, dst0, Some(vtep), |v| {
        unsafe { VTEP_PEERS.get(&v) }.is_some()
    }) {
        EsVerdict::Pass => TC_NEXT,
        EsVerdict::Deliver => {
            bump(Counter::EsBumDelivered);
            TC_NEXT
        }
        EsVerdict::SplitHorizon => {
            bump(Counter::EsSplitHorizon);
            TC_ACT_SHOT as i32
        }
        EsVerdict::NotDf => {
            bump(Counter::EsDfFiltered);
            TC_ACT_SHOT as i32
        }
    }
}

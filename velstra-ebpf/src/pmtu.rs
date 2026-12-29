//! Overlay path MTU: answer a too-big IPv4 packet with ICMP Fragmentation
//! Needed instead of only dropping it. Which packets are answered, the header
//! bytes and the rate are decided in `velstra_common::pmtu`; this writes those
//! bytes over the frame at constant offsets and bounces it out the port it came
//! in on. The frame keeps its length, see [`answer`].
use aya_ebpf::{
    bindings::xdp_action,
    helpers::{bpf_csum_diff, bpf_ktime_get_ns},
    macros::map,
    maps::Array,
    programs::XdpContext,
};
use velstra_common::{
    Counter, ICMP_FRAG_NEEDED_FRAME, ICMP_FRAG_NEEDED_QUOTE, PMTU_ICMP_BURST, PMTU_ICMP_RATE,
    RateBucket, icmp_frag_needed_allowed, icmp_frag_needed_header, icmp_frag_needed_ip_header,
};

use super::{answer, bump, ptr_at};

/// The one token bucket every overlay PMTU answer spends from, shared by all
/// CPUs (a per-CPU bucket would multiply the bound by the core count). Nothing
/// programs it: an all-zero slot is initialised on first use, so the agent
/// needs no knowledge of it. Two CPUs racing may both spend one token, a small
/// overshoot of a bound that exists to keep a flood of oversized frames from
/// becoming a flood of ICMP; it never lets the rate run away.
#[map]
static PMTU_ICMP_BUCKET: Array<RateBucket> = Array::with_max_entries(1, 0);

#[inline(always)]
fn budget_allows() -> bool {
    let Some(ptr) = PMTU_ICMP_BUCKET.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: a valid pointer to the map's only slot for this program run.
    let bucket = unsafe { &mut *ptr };
    if bucket.rate == 0 {
        *bucket = RateBucket::new(PMTU_ICMP_RATE, PMTU_ICMP_BURST);
    }
    bucket.take(unsafe { bpf_ktime_get_ns() })
}

/// The encapsulation guard refused this IPv4 frame: answer it with ICMP
/// Fragmentation Needed announcing `mtu` when `icmp_frag_needed_allowed` says
/// it may be answered and the rate allows, and drop it either way. Returns
/// `XDP_TX` with the answer in the frame, or `XDP_DROP`.
///
/// Out of line, and called from `velstra_forward` rather than from
/// `encap_phase`: its frame then stacks on one caller's, not two.
#[inline(never)]
pub(super) fn frag_needed(ctx: &XdpContext, mtu: u16) -> u32 {
    try_frag_needed(ctx, mtu).unwrap_or(xdp_action::XDP_DROP)
}

#[inline(always)]
fn try_frag_needed(ctx: &XdpContext, mtu: u16) -> Result<u32, ()> {
    const IP: usize = 14;
    let ip = unsafe { *ptr_at::<[u8; 20]>(ctx, IP)? };
    // The 8 payload bytes the quote carries; reading them also proves the
    // whole quote is in the frame.
    let l4 = unsafe { *ptr_at::<[u8; 8]>(ctx, IP + 20)? };
    let eth_dst0 = unsafe { *ptr_at::<u8>(ctx, 0)? };
    // The caller is the IPv4 forward path, but say so here rather than trust
    // that: a version byte of 0x45 alone does not make a frame IPv4.
    let ethertype = unsafe { *ptr_at::<[u8; 2]>(ctx, 12)? };
    if ethertype != [0x08, 0x00] || !icmp_frag_needed_allowed(&ip, l4[0], eth_dst0, mtu) {
        return Ok(xdp_action::XDP_DROP);
    }
    if answer::is_merged(ctx) || !budget_allows() {
        return Ok(xdp_action::XDP_DROP);
    }
    let reply_ip = icmp_frag_needed_ip_header(&ip);
    let header = icmp_frag_needed_header(mtu);

    // A frame that is too big for the tunnel is longer than the answer.
    let data = ctx.data();
    if data + ICMP_FRAG_NEEDED_FRAME > ctx.data_end() {
        return Err(());
    }
    const ICMP: usize = IP + 20;
    const QUOTE: usize = ICMP + 8;
    unsafe {
        let old_dst = *(data as *const [u8; 6]);
        let old_src = *((data + 6) as *const [u8; 6]);
        *(data as *mut [u8; 6]) = old_src;
        *((data + 6) as *mut [u8; 6]) = old_dst;
        *((data + IP) as *mut [u8; 20]) = reply_ip;
        *((data + ICMP) as *mut [u8; 8]) = header;
        *((data + QUOTE) as *mut [u8; 20]) = ip;
        *((data + QUOTE + 20) as *mut [u8; 8]) = l4;
    }
    // The ICMP checksum over its header and the quote, summed in the frame by
    // `bpf_csum_diff` rather than copied onto the stack (see `reject_v6::udp`
    // for what an unrolled word loop costs in frame size). The sum is in memory
    // byte order, which one's-complement arithmetic does not mind as long as
    // the result is written back the same way.
    let sum = unsafe {
        bpf_csum_diff(
            core::ptr::null_mut(),
            0,
            (data + ICMP) as *mut u32,
            (8 + ICMP_FRAG_NEEDED_QUOTE) as u32,
            0,
        )
    };
    if sum < 0 {
        return Err(());
    }
    let mut folded = sum as u64;
    folded = (folded & 0xffff) + (folded >> 16);
    folded = (folded & 0xffff) + (folded >> 16);
    let checksum = (!(folded as u16)).to_ne_bytes();
    if data + ICMP_FRAG_NEEDED_FRAME > ctx.data_end() {
        return Err(());
    }
    unsafe {
        *((data + ICMP + 2) as *mut [u8; 2]) = checksum;
    }
    bump(Counter::OverlayPmtuIcmp);
    Ok(xdp_action::XDP_TX)
}

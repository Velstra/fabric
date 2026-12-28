//! Answers that are written over the frame they answer.
//!
//! Such an answer is never shorter than that frame. In generic mode the kernel
//! keeps a note with the frame that says where a checksum is still to be filled
//! in, and a program can neither read nor change it. It has to stay inside the
//! frame. What follows the length in the IP header is padding for the receiver.
use aya_ebpf::{
    helpers::{bpf_xdp_adjust_head, generated::bpf_check_mtu},
    programs::XdpContext,
};
use velstra_common::Counter;

use super::bump;

/// What fits this needs no question: IPv6 allows no smaller MTU.
const SMALL_FRAME: usize = 14 + 1280;

/// Whether this is more than one packet of the interface it came in by. The kernel
/// merges packets before a program in generic mode sees them, and would cut the
/// answer up again as if it were the data. Such a frame is refused without an
/// answer. What the sender sends again comes as one packet.
#[inline(always)]
pub(super) fn is_merged(ctx: &XdpContext) -> bool {
    const VLAN_TAG: i32 = 4;
    const TOO_BIG: i64 = 1; // BPF_MTU_CHK_RET_FRAG_NEEDED
    if ctx.data() + SMALL_FRAME >= ctx.data_end() {
        return false;
    }
    let mut mtu = 0;
    // SAFETY: the context is that of the running program, and `mtu` is writable.
    // Interface 0 is the one the frame came in by.
    unsafe { bpf_check_mtu(ctx.ctx.cast(), 0, &mut mtu, -VLAN_TAG, 0) == TOO_BIG }
}

/// The same for a frame that a reject rule matched, which is counted.
#[inline(always)]
pub(super) fn is_refused_merged(ctx: &XdpContext) -> bool {
    let merged = is_merged(ctx);
    if merged {
        bump(Counter::RejectUnanswered);
    }
    merged
}

/// Whether an ICMP answer of `answer` bytes fits the frame, which moves the quoted
/// packet back by `headers`. If not, the frame has grown at its front by `headers`, so
/// that the quote is where it belongs already. At the end there may be no room. The
/// pointers into the frame have to be checked again.
#[inline(always)]
pub(super) fn fits(ctx: &XdpContext, answer: usize, headers: usize) -> Result<bool, ()> {
    if ctx.data_end() - ctx.data() >= answer {
        return Ok(true);
    }
    // SAFETY: the context is that of the running program.
    match unsafe { bpf_xdp_adjust_head(ctx.ctx, -(headers as i32)) } {
        0 => Ok(false),
        _ => Err(()),
    }
}

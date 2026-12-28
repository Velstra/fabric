//! VLAN tags with the id 0. They carry a priority and name no VLAN, so the kernel
//! takes them off by itself, however many there are, and gives what is behind them
//! to the same interface. It has to be judged there like a frame without a tag.

use aya_ebpf::{helpers::bpf_xdp_adjust_head, programs::XdpContext};
use network_types::eth::EthHdr;
use velstra_common::{MAX_PRIORITY_TAGS, VLAN_TAG_LEN, is_priority_tag};

/// Both MAC addresses.
const ADDRESSES: usize = 12;

/// Takes these tags off, before anything looks at the frame. False if the frame is
/// to be dropped, because it still has one then.
///
/// A tag with another id stays: the kernel gives such a frame to the interface of
/// that VLAN or, without one, to nobody. The program on that interface comes here
/// again.
#[inline(never)]
pub fn take_off(ctx: &XdpContext) -> bool {
    for _ in 0..MAX_PRIORITY_TAGS {
        if !is_next(ctx) {
            return true;
        }
        let (data, end) = (ctx.data(), ctx.data_end());
        if data + ADDRESSES > end {
            return false;
        }
        // SAFETY: the bytes lie within the packet.
        let addresses = unsafe { core::ptr::read_unaligned(data as *const [u8; ADDRESSES]) };
        if unsafe { bpf_xdp_adjust_head(ctx.ctx, VLAN_TAG_LEN as i32) } != 0 {
            return false;
        }
        let (data, end) = (ctx.data(), ctx.data_end());
        if data + ADDRESSES > end {
            return false;
        }
        // SAFETY: the bytes lie within the packet, which is ours to write.
        unsafe { core::ptr::write_unaligned(data as *mut [u8; ADDRESSES], addresses) };
    }
    !is_next(ctx)
}

/// Whether the outermost tag of the frame is one. A frame that ends within the tag
/// or right after it is none: the kernel drops it.
#[inline(always)]
fn is_next(ctx: &XdpContext) -> bool {
    let data = ctx.data();
    if data + EthHdr::LEN + VLAN_TAG_LEN > ctx.data_end() {
        return false;
    }
    // SAFETY: the bytes lie within the packet.
    let [a, b, c, d] = unsafe { core::ptr::read_unaligned((data + ADDRESSES) as *const [u8; 4]) };
    is_priority_tag(u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]))
}

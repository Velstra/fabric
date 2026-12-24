//! Which interface a packet counts as having entered by.
//!
//! Native XDP on a bond runs on the members of the bond, and what the kernel
//! calls the incoming interface is then the member. Zones, rules, networks, HA
//! and everything else are configured for the bond. So the first program looks
//! up once which interface the receiving device stands for, and every later
//! stage takes the answer from here instead of the context.

use aya_ebpf::{
    macros::map,
    maps::{HashMap, PerCpuArray},
    programs::XdpContext,
};

/// Receiving device to the interface it stands for: itself, or the bond above.
/// The agent writes it before it attaches a program and follows the members.
#[map]
static XDP_DEVICES: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

/// The answer for the packet at hand. Tail calls stay on the CPU.
#[map]
static XDP_INGRESS: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

/// Once per packet, before anything asks for [`ifindex`]. False for a device the
/// agent has not named: the kernel puts the program on a new member of a bond by
/// itself, and until the agent has seen it nobody can say whose rules hold.
#[inline(always)]
pub fn enter(ctx: &XdpContext) -> bool {
    let Some(slot) = XDP_INGRESS.get_ptr_mut(0) else {
        return false;
    };
    let device = ctx.ingress_ifindex() as u32;
    let Some(interface) = (unsafe { XDP_DEVICES.get(&device) }).copied() else {
        return false;
    };
    unsafe { *slot = interface };
    true
}

/// The interface the packet at hand came in by.
#[inline(always)]
pub fn ifindex() -> u32 {
    XDP_INGRESS.get(0).copied().unwrap_or(0)
}

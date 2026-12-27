//! What leaves over a VLAN passes the TC egress hook of the VLAN and then that
//! of the interface below it, as the same packet with a tag. If the first one has
//! judged it, the second must not judge, track or translate it once more.
//!
//! So every hook leaves the index of its interface in the packet. The kernel
//! keeps `tc_index` on the way down to the device below, so it says that the hook
//! did run, whatever happens to a VLAN or to the agent.
//!
//! The kernel also keeps it when a packet is received, routed or handed to another
//! namespace. So the index counts only on a packet whose outermost tag is that of
//! the VLAN: what leaves with this tag has passed the hook of this VLAN last.

use aya_ebpf::{macros::map, maps::HashMap, programs::TcContext};
use velstra_common::{is_vlan_tag, vlan_tag};

const PACKET_HOST: u32 = 0;

/// The tag of a VLAN with a hook, by the interface directly below and the index of
/// the VLAN, and by the index of the VLAN and zero. See
/// `velstra-app/src/egress_vlans.rs`.
#[map]
static EGRESS_VLANS: HashMap<[u32; 2], u32> = HashMap::with_max_entries(8192, 0);

/// Whether the hook of a VLAN above has judged this packet.
///
/// A bridge passes on what a neighbour made up, `tc_index` and tag included if
/// that is a container. Such a packet is not of type `PACKET_HOST`, unlike what the
/// host sends or routes, and what a VLAN passes on for a bridge gets that type here.
/// Who may configure a macvlan or ipvlan on the interface can still pretend it.
#[inline(always)]
pub fn judged(ctx: &TcContext) -> bool {
    let skb = ctx.skb.skb;
    let (index, by, host) = unsafe {
        (
            (*skb).ifindex,
            (*skb).tc_index,
            (*skb).pkt_type == PACKET_HOST,
        )
    };
    // An index that does not fit must not name another interface.
    let mark = if index > u16::MAX as u32 { 0 } else { index };
    unsafe {
        // The kernel copies the class to `tc_index` when a packet passes.
        (*skb).tc_index = mark;
        (*skb).tc_classid = mark;
    }
    if !host {
        if unsafe { EGRESS_VLANS.get(&[index, 0]) }.is_some() {
            let _ = ctx.change_type(PACKET_HOST);
        }
        return false;
    }
    if by == 0 {
        return false;
    }
    match unsafe { EGRESS_VLANS.get(&[index, by]) } {
        Some(tag) => outermost_tag(ctx) == Some(*tag),
        None => false,
    }
}

/// Beside the frame, for the hardware to insert, or in it.
#[inline(always)]
fn outermost_tag(ctx: &TcContext) -> Option<u32> {
    let skb = ctx.skb.skb;
    if unsafe { (*skb).vlan_present } != 0 {
        let (protocol, control) = unsafe { ((*skb).vlan_proto, (*skb).vlan_tci) };
        return Some(vlan_tag(u16::from_be(protocol as u16), control as u16));
    }
    let [a, b, c, d] = ctx.load::<[u8; 4]>(12).ok()?;
    let ethertype = u16::from_be_bytes([a, b]);
    is_vlan_tag(ethertype).then(|| vlan_tag(ethertype, u16::from_be_bytes([c, d])))
}

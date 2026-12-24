//! What leaves over a VLAN passes the TC egress hook of the VLAN and then that
//! of the interface below it, as the same packet with a tag. If the first one has
//! judged it, the second must not judge, track or translate it once more.
//!
//! So every hook leaves the index of its interface in the packet. The kernel
//! keeps `tc_index` on the way down to the device below, so it says that the hook
//! did run, whatever happens to a VLAN or to the agent.

use aya_ebpf::{macros::map, maps::HashMap, programs::TcContext};
use velstra_common::is_vlan_tag;

const PACKET_HOST: u32 = 0;

/// An interface and the low half of the index of a VLAN above it, or a VLAN and
/// zero. See `velstra-app/src/egress_vlans.rs`.
#[map]
static EGRESS_VLANS: HashMap<[u32; 2], u32> = HashMap::with_max_entries(8192, 0);

/// Whether the hook of a VLAN above has judged this packet.
///
/// A bridge passes on what a neighbour made up, `tc_index` included if that is a
/// container. Such a packet is not of type `PACKET_HOST`, unlike what the host
/// sends or routes, and what a VLAN passes on for a bridge gets that type here.
#[inline(always)]
pub fn judged(ctx: &TcContext) -> bool {
    let skb = ctx.skb.skb;
    let (index, by, host, tagged) = unsafe {
        (
            (*skb).ifindex,
            (*skb).tc_index,
            (*skb).pkt_type == PACKET_HOST,
            (*skb).vlan_present != 0 || is_vlan_tag(u16::from_be((*skb).protocol as u16)),
        )
    };
    unsafe {
        // The kernel copies the class to `tc_index` when a packet passes.
        (*skb).tc_index = index & 0xffff;
        (*skb).tc_classid = index & 0xffff;
    }
    if !host && unsafe { EGRESS_VLANS.get(&[index, 0]) }.is_some() {
        let _ = ctx.change_type(PACKET_HOST);
    }
    by != 0 && host && tagged && unsafe { EGRESS_VLANS.get(&[index, by]) }.is_some()
}

//! What a tenant sends is never a packet of the underlay, whatever its outer
//! addresses say. It may be a tunnel of the tenant's own, between guests that are
//! nodes of a cluster for example. Inside a segment that is ordinary UDP.

use velstra_common::{PORT_GUEST, ip_proto, is_overlay_dport};

use crate::{IFACE_VNI, SCRATCH, ingress, overlay_config, port_flags};

/// Whether a tenant sends what comes in on `ifindex`: the port is on a segment, or
/// has a guest behind it. A guest's port need not be on a segment.
#[inline(never)]
pub fn is_port(ifindex: u32) -> bool {
    unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0) != 0
        || port_flags(ifindex) & PORT_GUEST != 0
}

/// Whether the IPv4 packet in [`SCRATCH`], which goes neither to a local port of its
/// segment nor through a tunnel, may go on to the host.
///
/// Not if it is a tenant's and for the port of the tunnels. The host could route it
/// to another node, which trusts what its peers send. A tenant may have the address
/// of one, claim it, or get this node's own from a masquerade.
#[inline(never)]
pub fn may_leave_segment() -> bool {
    let Some(s) = SCRATCH.get_ptr(0) else {
        return false;
    };
    let (proto, port) = unsafe { ((*s).proto, (*s).dst_port) };
    proto != ip_proto::UDP
        || !is_overlay_dport(&overlay_config(), port)
        || !is_port(ingress::ifindex())
}

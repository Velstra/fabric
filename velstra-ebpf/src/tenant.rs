//! What a tenant sends is never a packet of the underlay, whatever its outer
//! addresses say. It may be a tunnel of the tenant's own, between guests that are
//! nodes of a cluster for example. Inside a segment that is ordinary UDP.

use velstra_common::{PORT_GUEST, ip_proto, is_overlay_dport};

use crate::{IFACE_VNI, OVERLAY_CONFIG, port_flags};

/// Whether a tenant sends what comes in on `ifindex`: the port is on a segment, or
/// has a guest behind it. A guest's port need not be on a segment.
#[inline(never)]
pub fn is_port(ifindex: u32) -> bool {
    unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0) != 0
        || port_flags(ifindex) & PORT_GUEST != 0
}

/// Whether an IPv4 packet that `velstra_forward` got is a tunnel packet of a tenant.
/// On this port only a tenant's come so far: `try_velstra` unwraps or drops the others.
///
/// Such a packet must not go on to the host if neither a local port of its segment
/// nor a tunnel takes it. The host could route it to another node, which trusts what
/// its peers send. A tenant may have the address of one, claim it, or get this node's
/// own from a masquerade.
#[inline(always)]
pub fn is_own_tunnel(proto: u8, dst_port: u16) -> bool {
    proto == ip_proto::UDP
        && OVERLAY_CONFIG
            .get(0)
            .is_some_and(|overlay| is_overlay_dport(overlay, dst_port))
}

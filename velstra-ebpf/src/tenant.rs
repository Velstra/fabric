//! What a tenant sends is never a packet of the underlay, whatever its outer
//! addresses say. It may be a tunnel of the tenant's own, between guests that are
//! nodes of a cluster for example. Inside a segment that is ordinary UDP.

use aya_ebpf::{macros::map, maps::HashMap};
use velstra_common::{
    LocalMacKey, PORT_GUEST, UNDERLAY_LISTED, UNDERLAYS_ARE_LISTED, ip_proto, is_overlay_dport,
};

use crate::{IFACE_VNI, LOCAL_PORTS, OVERLAY_CONFIG, SRV6_CONFIG, port_flags};

/// What the configuration or the name of an interface says about tunnel packets
/// that arrive there, see [`UNDERLAY_LISTED`].
#[map]
static UNDERLAYS: HashMap<u32, u8> = HashMap::with_max_entries(4096, 0);

/// The interfaces on which a tunnel packet of a peer was dropped as a tenant's. The
/// agent takes them out and says so.
#[map]
static REFUSED_TUNNELS: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);

/// Whether a tenant sends what comes in on `ifindex`. With a list of underlays that
/// is every interface that is not on it. Without one the port is on a segment, or
/// has a guest behind it. A guest's port need not be on a segment.
#[inline(never)]
pub fn is_port(ifindex: u32) -> bool {
    if let Some(known) = unsafe { UNDERLAYS.get(&ifindex) } {
        return *known != UNDERLAY_LISTED;
    }
    unsafe { UNDERLAYS.get(&UNDERLAYS_ARE_LISTED) }.is_some()
        || unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0) != 0
        || port_flags(ifindex) & PORT_GUEST != 0
}

/// Note that a packet which would have been unwrapped on an underlay was not on
/// `ifindex`.
#[inline(never)]
pub fn note_refused(ifindex: u32) {
    if unsafe { REFUSED_TUNNELS.get(&ifindex) }.is_none() {
        let _ = REFUSED_TUNNELS.insert(&ifindex, &1, 0);
    }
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

/// Whether an SRv6 packet that came in on `ifindex` for the MAC address `to` is a
/// tenant's and for no bound port of its segment. As with [`is_own_tunnel`] the host
/// could route it to another node. The kernel's bridge takes the others where they
/// belong. An address that was learned, here or on another node, does not count: it
/// may be the host's own, which a tenant has used as its source.
///
/// `to` has the address in its low six bytes, in the order of the frame. It comes by
/// value, because this has a frame of its own.
#[inline(never)]
pub fn srv6_leaves(ifindex: u32, to: u64) -> bool {
    if !SRV6_CONFIG.get(0).is_some_and(|srv6| srv6.is_enabled()) || !is_port(ifindex) {
        return false;
    }
    let vni = unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0);
    if vni == 0 {
        return true;
    }
    let to = to.to_le_bytes();
    let mac = [to[0], to[1], to[2], to[3], to[4], to[5]];
    unsafe { LOCAL_PORTS.get(&LocalMacKey::new(vni, mac)) }.is_none()
}

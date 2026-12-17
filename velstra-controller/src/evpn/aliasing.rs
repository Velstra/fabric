//! EVPN aliasing (RFC 7432 §8.4) as each host's config carries it.
//!
//! Wren reports a MAC behind a multihomed CE with the VTEP of the PE that
//! advertised it, plus the segment it sits behind (`mac-es`) and the PEs that
//! reach that segment in the MAC's VNI (`alias`). From those:
//!
//! - a host that is itself one of an all-active set's PEs, with the MAC's VNI
//!   on its own attachment to the segment, delivers the MAC to that attachment
//!   (an `[[ethernet_segment.mac]]` pin) instead of tunnelling it to the
//!   advertising PE ([`pinned_here`], [`segment_pins`]);
//! - any other host shares the MAC's unicast across the set's PEs per flow
//!   (a `[[mac_alias]]` next to the `[[mac_route]]`, see [`alias_for`]).
//!
//! Everything here comes from the feed, and a derived config that fails to
//! resolve fails every host's derive, so each entry is only emitted in the
//! shape the agent accepts.

use std::net::{IpAddr, Ipv4Addr};

use velstra_common::MAX_ALIAS_PES;
use velstra_config::{AliasPeerCfg, EsMacCfg, MacAliasCfg};
use velstra_orchestrator::{Host, Topology};

use super::mh::{Esi, MhLearned};

fn fmt_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn is_unicast_mac(mac: [u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac != [0; 6]
}

fn is_unicast_vtep(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

/// How many of `host`'s ports attach to `esi` in `vni`.
fn attachments(host: &Host, topo: &Topology, esi: &Esi, vni: u32) -> usize {
    topo.ports()
        .iter()
        .filter(|p| p.host == host.id && p.esi == Some(*esi) && p.vni == vni)
        .count()
}

/// Whether `host` delivers `(vni, mac)` to its own attachment rather than
/// tunnelling it: the MAC is behind a segment whose all-active alias set in
/// `vni` includes `host`, and exactly one of `host`'s ports attaches to that
/// segment in `vni` (the pin needs one interface to name). An SRv6 host never
/// pins: it cannot run a segment at all, so it is no PE here.
pub(crate) fn pinned_here(
    host: &Host,
    topo: &Topology,
    mh: &MhLearned,
    vni: u32,
    mac: [u8; 6],
) -> bool {
    let Some((esi, alias)) = mh.mac_alias(vni, mac) else {
        return false;
    };
    !host.encap.is_srv6()
        && (1..=0xFF_FFFF).contains(&vni)
        && is_unicast_mac(mac)
        && !alias.single_active
        && alias.vteps.contains(&IpAddr::V4(host.vtep_ip))
        && attachments(host, topo, &esi, vni) == 1
}

/// The `[[ethernet_segment.mac]]` pins `host` declares on `esi`.
pub(crate) fn segment_pins(
    host: &Host,
    topo: &Topology,
    mh: &MhLearned,
    esi: &Esi,
) -> Vec<EsMacCfg> {
    mh.mac_segments()
        .filter(|(_, _, e)| e == esi)
        .filter(|(vni, mac, _)| pinned_here(host, topo, mh, *vni, *mac))
        .map(|(vni, mac, _)| EsMacCfg {
            vni,
            mac: fmt_mac(mac),
        })
        .collect()
}

/// The `[[mac_alias]]` `host` gets for `(vni, mac)`, whose `[[mac_route]]`
/// points at `routed`, or `None` to keep that single PE.
///
/// The PEs are the all-active set's IPv4 VXLAN/Geneve fabric hosts other than
/// `host` itself (a next hop needs a known underlay MAC) that pin the MAC to
/// their attachment ([`pinned_here`]). A PE that cannot pin would hand an
/// aliased frame to its bridge, which may have learned the MAC on the
/// underlay port; only `routed`, which gets the MAC's traffic without
/// aliasing anyway, is kept regardless. `routed` must be among them, or the
/// feed is between updates and the route alone is used.
/// Fewer than two leave nothing to share. More than [`MAX_ALIAS_PES`] are cut
/// to the lowest addresses, always keeping `routed`.
pub(crate) fn alias_for(
    host: &Host,
    topo: &Topology,
    mh: &MhLearned,
    vni: u32,
    mac: [u8; 6],
    routed: Ipv4Addr,
) -> Option<MacAliasCfg> {
    let (_, alias) = mh.mac_alias(vni, mac)?;
    if alias.single_active || !is_unicast_mac(mac) || !(1..=0xFF_FFFF).contains(&vni) {
        return None;
    }
    // `alias.vteps` is ascending and without duplicates.
    let pes: Vec<&Host> = alias
        .vteps
        .iter()
        .filter_map(|vtep| match vtep {
            IpAddr::V4(v4) if *v4 != host.vtep_ip && is_unicast_vtep(*v4) => {
                topo.hosts().find(|h| h.vtep_ip == *v4)
            }
            _ => None,
        })
        .filter(|h| !h.encap.is_srv6())
        .filter(|h| h.vtep_ip == routed || pinned_here(h, topo, mh, vni, mac))
        .collect();
    let routed_pe = *pes.iter().find(|h| h.vtep_ip == routed)?;
    let mut kept: Vec<&Host> = pes
        .iter()
        .copied()
        .filter(|h| h.vtep_ip != routed)
        .take(MAX_ALIAS_PES - 1)
        .collect();
    kept.push(routed_pe);
    kept.sort_by_key(|h| h.vtep_ip);
    if kept.len() < 2 {
        return None;
    }
    Some(MacAliasCfg {
        vni,
        mac: fmt_mac(mac),
        out_iface: host.underlay_iface.clone(),
        peers: kept
            .iter()
            .map(|h| AliasPeerCfg {
                remote_vtep: h.vtep_ip.to_string(),
                via_mac: fmt_mac(h.underlay_mac),
            })
            .collect(),
    })
}

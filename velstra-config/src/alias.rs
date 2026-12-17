//! EVPN aliasing (RFC 7432 §8.4): unicast toward a MAC behind an all-active
//! Ethernet Segment, shared across every PE that reaches the segment.
//!
//! ```toml
//! [[mac_route]]                 # the advertising PE, and the fallback
//! vni = 5000
//! mac = "02:00:00:00:00:0c"
//! remote_vtep = "10.30.0.1"
//! via_mac = "02:00:00:00:01:01"
//! out_iface = "uplink0"
//!
//! [[mac_alias]]                 # every PE of the segment, the advertiser too
//! vni = 5000
//! mac = "02:00:00:00:00:0c"
//! out_iface = "uplink0"
//! peers = [
//!   { remote_vtep = "10.30.0.1", via_mac = "02:00:00:00:01:01" },
//!   { remote_vtep = "10.30.0.2", via_mac = "02:00:00:00:01:02" },
//! ]
//! ```
//!
//! The data plane picks one peer per inner IPv4 flow; anything it does not
//! share keeps going to the `[[mac_route]]`. The controller derives both from
//! Wren's `alias` and `mac-es` lines.

use std::{collections::HashSet, net::Ipv4Addr};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use velstra_common::{MAC_ALIAS_ENTRIES, MAX_ALIAS_PES, parse_mac};

use crate::ResolvedMacRoute;

/// One aliased MAC (`[[mac_alias]]`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MacAliasCfg {
    /// Tenant VNI (24-bit), as on the MAC's `[[mac_route]]`.
    pub vni: u32,
    /// The multihomed destination MAC.
    pub mac: String,
    /// Underlay egress interface toward all of the peers.
    pub out_iface: String,
    /// The PEs of the segment: 2 to [`MAX_ALIAS_PES`], the `[[mac_route]]`'s
    /// `remote_vtep` among them.
    pub peers: Vec<AliasPeerCfg>,
}

/// One PE of a [`MacAliasCfg`].
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliasPeerCfg {
    /// The PE's VTEP (IPv4).
    pub remote_vtep: String,
    /// Next-hop MAC on the underlay toward it.
    pub via_mac: String,
}

/// A validated [`MacAliasCfg`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMacAlias {
    pub vni: u32,
    pub mac: [u8; 6],
    /// Underlay egress interface name (resolved to an ifindex at load time).
    pub out_iface: String,
    /// In declaration order.
    pub peers: Vec<ResolvedAliasPeer>,
}

/// A validated [`AliasPeerCfg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedAliasPeer {
    pub remote_vtep_ip: [u8; 4],
    pub outer_dst_mac: [u8; 6],
}

/// Validate `[[mac_alias]]` against this host's overlay and its resolved
/// `[[mac_route]]`s. `local_vtep` is `None` without a VXLAN/Geneve `[overlay]`.
pub(crate) fn resolve_mac_aliases(
    aliases: &[MacAliasCfg],
    mac_routes: &[ResolvedMacRoute],
    local_vtep: Option<[u8; 4]>,
) -> Result<Vec<ResolvedMacAlias>> {
    if aliases.is_empty() {
        return Ok(Vec::new());
    }
    let Some(local_vtep) = local_vtep else {
        bail!("`[[mac_alias]]` entries require a VXLAN or Geneve `[overlay]` section");
    };
    ensure!(
        aliases.len() <= MAC_ALIAS_ENTRIES as usize,
        "{} mac_alias entries, at most {MAC_ALIAS_ENTRIES} fit",
        aliases.len()
    );
    let mut seen = HashSet::new();
    let mut resolved = Vec::with_capacity(aliases.len());
    for alias in aliases {
        let entry = resolve_one(alias, mac_routes, local_vtep)
            .with_context(|| format!("mac_alias vni {} mac {}", alias.vni, alias.mac))?;
        ensure!(
            seen.insert((entry.vni, entry.mac)),
            "mac_alias vni {} mac {} is declared twice",
            alias.vni,
            alias.mac
        );
        resolved.push(entry);
    }
    Ok(resolved)
}

fn resolve_one(
    alias: &MacAliasCfg,
    mac_routes: &[ResolvedMacRoute],
    local_vtep: [u8; 4],
) -> Result<ResolvedMacAlias> {
    ensure!(
        (1..=0xFF_FFFF).contains(&alias.vni),
        "vni {} is not a 24-bit tenant VNI",
        alias.vni
    );
    let mac = parse_mac(&alias.mac).map_err(|e| anyhow::anyhow!("mac {:?}: {e}", alias.mac))?;
    ensure!(
        mac[0] & 1 == 0 && mac != [0; 6],
        "mac {} is not a unicast address",
        alias.mac
    );
    ensure!(
        (2..=MAX_ALIAS_PES).contains(&alias.peers.len()),
        "{} peers; an alias set shares unicast across 2 to {MAX_ALIAS_PES}",
        alias.peers.len()
    );
    let mut peers: Vec<ResolvedAliasPeer> = Vec::with_capacity(alias.peers.len());
    for peer in &alias.peers {
        let ip: Ipv4Addr = peer
            .remote_vtep
            .parse()
            .with_context(|| format!("peer {:?} is not an IPv4 VTEP", peer.remote_vtep))?;
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            "peer {ip} is not a unicast VTEP"
        );
        ensure!(
            ip.octets() != local_vtep,
            "peer {ip} is this host's own VTEP"
        );
        ensure!(
            !peers.iter().any(|p| p.remote_vtep_ip == ip.octets()),
            "peer {ip} is listed twice"
        );
        let outer_dst_mac = parse_mac(&peer.via_mac)
            .map_err(|e| anyhow::anyhow!("peer {ip}: via_mac {:?}: {e}", peer.via_mac))?;
        peers.push(ResolvedAliasPeer {
            remote_vtep_ip: ip.octets(),
            outer_dst_mac,
        });
    }
    let Some(route) = mac_routes
        .iter()
        .find(|r| r.vni == alias.vni && r.mac == mac)
    else {
        bail!("no [[mac_route]] for this MAC; it is what traffic falls back to");
    };
    ensure!(
        peers
            .iter()
            .any(|p| p.remote_vtep_ip == route.remote_vtep_ip),
        "the [[mac_route]]'s remote_vtep {} is not one of the peers",
        Ipv4Addr::from(route.remote_vtep_ip)
    );
    // The set replaces the route's endpoint per flow, so the route's PE must
    // be reached the same way through either: one underlay interface for the
    // whole set (the agent registers only it) and the same next-hop MAC.
    ensure!(
        !alias.out_iface.is_empty(),
        "out_iface names no underlay interface"
    );
    ensure!(
        alias.out_iface == route.out_iface,
        "out_iface {:?} differs from the [[mac_route]]'s {:?}",
        alias.out_iface,
        route.out_iface
    );
    if let Some(peer) = peers
        .iter()
        .find(|p| p.remote_vtep_ip == route.remote_vtep_ip)
    {
        ensure!(
            peer.outer_dst_mac == route.outer_dst_mac,
            "peer {}: via_mac differs from the [[mac_route]]'s",
            Ipv4Addr::from(route.remote_vtep_ip)
        );
    }
    Ok(ResolvedMacAlias {
        vni: alias.vni,
        mac,
        out_iface: alias.out_iface.clone(),
        peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: [u8; 4] = [10, 30, 0, 8];
    const MAC: &str = "02:00:00:00:00:0c";

    fn route(remote: [u8; 4]) -> ResolvedMacRoute {
        ResolvedMacRoute {
            vni: 5000,
            mac: parse_mac(MAC).unwrap(),
            remote_vtep_ip: remote,
            outer_dst_mac: [2, 0, 0, 0, 1, 1],
            out_iface: "uplink0".into(),
        }
    }

    fn alias(vni: u32, mac: &str, vteps: &[&str]) -> MacAliasCfg {
        MacAliasCfg {
            vni,
            mac: mac.into(),
            out_iface: "uplink0".into(),
            peers: vteps
                .iter()
                .map(|v| AliasPeerCfg {
                    remote_vtep: v.to_string(),
                    via_mac: "02:00:00:00:01:01".into(),
                })
                .collect(),
        }
    }

    fn refused(aliases: &[MacAliasCfg], local: Option<[u8; 4]>) -> String {
        format!(
            "{:#}",
            resolve_mac_aliases(aliases, &[route([10, 30, 0, 1])], local)
                .expect_err("should be refused")
        )
    }

    #[test]
    fn resolves_a_set_that_includes_the_routed_pe() {
        let got = resolve_mac_aliases(
            &[alias(5000, MAC, &["10.30.0.1", "10.30.0.2"])],
            &[route([10, 30, 0, 1])],
            Some(LOCAL),
        )
        .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].mac, [2, 0, 0, 0, 0, 0x0c]);
        assert_eq!(
            got[0]
                .peers
                .iter()
                .map(|p| p.remote_vtep_ip)
                .collect::<Vec<_>>(),
            vec![[10, 30, 0, 1], [10, 30, 0, 2]]
        );
    }

    #[test]
    fn no_aliases_need_no_overlay() {
        assert!(resolve_mac_aliases(&[], &[], None).unwrap().is_empty());
    }

    #[test]
    fn refuses_every_inconsistent_alias() {
        let two = ["10.30.0.1", "10.30.0.2"];
        type Case = (Vec<MacAliasCfg>, Option<[u8; 4]>, &'static str);
        let cases: Vec<Case> = vec![
            (vec![alias(5000, MAC, &two)], None, "[overlay]"),
            (vec![alias(0, MAC, &two)], Some(LOCAL), "24-bit"),
            (vec![alias(0x100_0000, MAC, &two)], Some(LOCAL), "24-bit"),
            (vec![alias(5000, "zz", &two)], Some(LOCAL), "mac"),
            (
                vec![alias(5000, "01:00:5e:00:00:01", &two)],
                Some(LOCAL),
                "unicast",
            ),
            (
                vec![alias(5000, "00:00:00:00:00:00", &two)],
                Some(LOCAL),
                "unicast",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.1"])],
                Some(LOCAL),
                "2 to 4",
            ),
            (
                vec![alias(
                    5000,
                    MAC,
                    &[
                        "10.30.0.1",
                        "10.30.0.2",
                        "10.30.0.3",
                        "10.30.0.4",
                        "10.30.0.5",
                    ],
                )],
                Some(LOCAL),
                "2 to 4",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.1", "fd00::1"])],
                Some(LOCAL),
                "IPv4",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.1", "224.0.0.1"])],
                Some(LOCAL),
                "unicast",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.1", "0.0.0.0"])],
                Some(LOCAL),
                "unicast",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.1", "10.30.0.8"])],
                Some(LOCAL),
                "own VTEP",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.1", "10.30.0.1"])],
                Some(LOCAL),
                "twice",
            ),
            (
                vec![alias(5000, "02:00:00:00:00:0d", &two)],
                Some(LOCAL),
                "no [[mac_route]]",
            ),
            (
                vec![alias(5001, MAC, &two)],
                Some(LOCAL),
                "no [[mac_route]]",
            ),
            (
                vec![alias(5000, MAC, &["10.30.0.2", "10.30.0.3"])],
                Some(LOCAL),
                "not one of the peers",
            ),
            (
                vec![alias(5000, MAC, &two), alias(5000, MAC, &two)],
                Some(LOCAL),
                "declared twice",
            ),
        ];
        for (aliases, local, want) in cases {
            let e = refused(&aliases, local);
            assert!(e.contains(want), "{aliases:?}: {e}");
        }
    }

    #[test]
    fn refuses_an_alias_that_disagrees_with_its_route() {
        let two = ["10.30.0.1", "10.30.0.2"];
        let mut no_iface = alias(5000, MAC, &two);
        no_iface.out_iface = String::new();
        assert!(refused(&[no_iface], Some(LOCAL)).contains("out_iface"));
        let mut other_iface = alias(5000, MAC, &two);
        other_iface.out_iface = "uplink1".into();
        let e = refused(&[other_iface], Some(LOCAL));
        assert!(e.contains("out_iface") && e.contains("uplink0"), "{e}");
        let mut other_mac = alias(5000, MAC, &two);
        other_mac.peers[0].via_mac = "02:00:00:00:01:09".into();
        let e = refused(&[other_mac], Some(LOCAL));
        assert!(e.contains("via_mac") && e.contains("10.30.0.1"), "{e}");
    }

    #[test]
    fn refuses_a_bad_via_mac() {
        let mut a = alias(5000, MAC, &["10.30.0.1", "10.30.0.2"]);
        a.peers[1].via_mac = "nope".into();
        assert!(refused(&[a], Some(LOCAL)).contains("via_mac"));
    }
}

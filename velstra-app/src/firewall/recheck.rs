//! Whether the host is still the one that the maps were written for.
//!
//! A rewrite takes a while, and links come and go meanwhile. The maps are written
//! with the numbers of one moment ([`LinkNumbers`](crate::link_index::LinkNumbers)),
//! so a link that only appeared is in none of them. It gets its rules by a rewrite of
//! its own, and its hook with them. Anything else that changed makes the maps wrong.
//!
//! This is about the links that the configuration names. No map depends on another
//! one that appears, except through an address or a route, and those are compared.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt,
};

use anyhow::{Context, Result, ensure};
use velstra_config::RuntimeConfig;

use super::{PreparedHostConfig, host_view, route_interface_indices, timing};
use crate::host_inventory::{self, Interface};

/// In the context of an error: the maps are complete, but not known to fit the host.
#[derive(Debug)]
pub(super) struct HostUnsettled;

impl fmt::Display for HostUnsettled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("host inventory changed or became unreadable during policy update")
    }
}

/// Fails with [`HostUnsettled`] unless the maps written from `prepared` still fit.
/// `filtered` are the interfaces with an XDP hook.
pub(super) fn recheck(
    cfg: &RuntimeConfig,
    prepared: &PreparedHostConfig,
    filtered: &BTreeSet<u32>,
) -> Result<()> {
    let _timing = timing::Span::start(timing::Phase::HostRevalidate);
    host_inventory::read()
        .and_then(|links| still_fits(cfg, prepared, filtered, links))
        .context(HostUnsettled)
}

fn still_fits(
    cfg: &RuntimeConfig,
    prepared: &PreparedHostConfig,
    filtered: &BTreeSet<u32>,
    links: Vec<Interface>,
) -> Result<()> {
    let below: BTreeMap<u32, Vec<u32>> = (links.iter())
        .map(|link| (link.index, link.below.clone()))
        .collect();
    let addresses: BTreeMap<u32, BTreeSet<_>> = (links.iter())
        .map(|link| {
            let own = crate::local_destination::observed(std::slice::from_ref(link));
            (link.index, own)
        })
        .collect();
    let (ipv4, local, numbers) = host_view(cfg, links)?;

    for (name, port) in &prepared.ipv4 {
        ensure!(
            ipv4.get(name) == Some(port),
            "interface {name} is gone or has changed"
        );
    }
    let added: BTreeMap<&str, u32> = (ipv4.iter())
        .filter(|(name, _)| !prepared.ipv4.contains_key(*name))
        .map(|(name, port)| (name.as_str(), port.ifindex))
        .collect();
    for (name, index) in &added {
        // It was there before under another name, or has the number of one that was.
        ensure!(
            !prepared.links.has_index(*index),
            "interface {name} is not new"
        );
    }
    for name in prepared.links.asked() {
        ensure!(
            added.contains_key(name.as_str()) || prepared.links.peek(&name) == numbers.peek(&name),
            "interface {name} is not the same any more"
        );
    }

    // A configured VLAN on a filtered interface, or a bond that got a configured one as
    // its member, changes what that interface receives.
    let new: BTreeSet<u32> = added.values().copied().collect();
    let filtered: BTreeSet<u32> = (prepared.ipv4.values().map(|port| port.ifindex))
        .chain(filtered.iter().copied())
        .collect();
    ensure!(
        !rests_on(&below, &new, &filtered) && !rests_on(&below, &filtered, &new),
        "a new interface belongs to a filtered one"
    );

    ensure!(
        route_interface_indices(&cfg.routes, &numbers) == prepared.route_ifindices,
        "a route has another interface"
    );
    let of_new: BTreeSet<_> = (new.iter())
        .filter_map(|index| addresses.get(index))
        .flatten()
        .copied()
        .collect();
    ensure!(
        prepared.local.is_subset(&local)
            && local
                .difference(&prepared.local)
                .all(|a| of_new.contains(a)),
        "the addresses of the host have changed"
    );
    Ok(())
}

/// Whether one of `upper` is on top of one of `lower`, directly or not.
fn rests_on(below: &BTreeMap<u32, Vec<u32>>, upper: &BTreeSet<u32>, lower: &BTreeSet<u32>) -> bool {
    let mut seen = HashSet::new();
    let mut open: Vec<u32> = upper.iter().copied().collect();
    while let Some(index) = open.pop() {
        for next in below.get(&index).into_iter().flatten() {
            if lower.contains(next) {
                return true;
            }
            if seen.insert(*next) {
                open.push(*next);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::firewall::{OverlayConfig, Srv6Config};

    fn config() -> RuntimeConfig {
        serde_json::from_value::<velstra_config::FileConfig>(serde_json::json!({
            "default_action": "drop",
            "policy": [{"id": 1, "port_rule": [
                {"name": "ssh", "proto": "tcp", "port": 22, "action": "pass", "dst-local": true}
            ]}],
            "interface": [
                {"name": "lan0", "policy": 1},
                {"name": "vpn0", "policy": 1},
                {"name": "vpn1", "policy": 1}
            ],
            "route": [{"dest": "10.50.0.0/16", "out_iface": "wan0", "via_mac": "02:00:00:00:00:09",
                       "src_mac": "02:00:00:00:00:08"}]
        }))
        .unwrap()
        .resolve()
        .unwrap()
    }

    fn link(name: &str, index: u32, last: u8) -> Interface {
        Interface {
            name: name.into(),
            index,
            addresses: vec![([192, 0, 2, last], [255, 255, 255, 0])],
            ..Interface::default()
        }
    }

    fn host() -> Vec<Interface> {
        vec![link("lan0", 2, 1), link("wan0", 3, 2), link("other0", 4, 3)]
    }

    fn prepared(cfg: &RuntimeConfig) -> PreparedHostConfig {
        let (ipv4, local, links) = host_view(cfg, host()).unwrap();
        PreparedHostConfig {
            overlay: OverlayConfig::DISABLED,
            srv6: Srv6Config::DISABLED,
            route_ifindices: route_interface_indices(&cfg.routes, &links),
            links,
            ipv4,
            local,
        }
    }

    /// The host after `change`, against the maps written before.
    fn after(change: impl FnOnce(&mut Vec<Interface>)) -> Result<()> {
        let cfg = config();
        let mut links = host();
        change(&mut links);
        still_fits(&cfg, &prepared(&cfg), &BTreeSet::from([3]), links)
    }

    #[test]
    fn a_link_that_only_appeared_leaves_the_maps_right() {
        after(|_| {}).unwrap();
        after(|links| links.push(link("vpn0", 7, 9))).unwrap();
        after(|links| links.extend([link("vpn0", 7, 9), link("vpn1", 8, 9)])).unwrap();
        // One that nothing is configured for, without an address of its own.
        after(|links| links.push(link("docker0", 7, 1))).unwrap();
        // Not even on top of a filtered interface: no map would be another one.
        after(|links| {
            links.push(Interface {
                below: vec![2],
                ..link("docker0", 7, 1)
            })
        })
        .unwrap();
        // One on top of an interface that nothing filters.
        after(|links| {
            links.push(Interface {
                below: vec![4],
                ..link("vpn0", 7, 9)
            })
        })
        .unwrap();
    }

    #[test]
    fn a_link_that_went_or_came_back_does_not() {
        after(|links| links.retain(|link| link.name != "lan0")).unwrap_err();
        after(|links| links[0].index = 7).unwrap_err();
        // Another one has its number.
        after(|links| {
            links.remove(0);
            links.push(link("vpn0", 2, 9));
        })
        .unwrap_err();
        // It was there under a name that nothing is configured for.
        after(|links| links[2].name = "vpn0".into()).unwrap_err();
    }

    #[test]
    fn neither_does_one_that_belongs_to_a_filtered_interface() {
        for (index, below) in [(7, 2), (7, 3)] {
            after(|links| {
                links.push(Interface {
                    below: vec![below],
                    ..link("vpn0", index, 9)
                })
            })
            .unwrap_err();
        }
        // Through an interface that nothing filters.
        after(|links| {
            links[2].below = vec![3];
            links.push(Interface {
                below: vec![4],
                ..link("vpn0", 7, 9)
            });
        })
        .unwrap_err();
        // A filtered one became its member.
        after(|links| {
            links[1].below = vec![7];
            links.push(link("vpn0", 7, 9));
        })
        .unwrap_err();
    }

    #[test]
    fn neither_does_an_address_elsewhere_or_another_route() {
        after(|links| links[0].addresses.push(([192, 0, 2, 50], [255; 4]))).unwrap_err();
        // Of a link that nothing is configured for, but the host holds it.
        after(|links| links[2].addresses.push(([192, 0, 2, 50], [255; 4]))).unwrap_err();
        after(|links| links.push(link("docker0", 7, 50))).unwrap_err();
        after(|links| links[2].addresses.clear()).unwrap_err();
        after(|links| links[1].index = 7).unwrap_err();
        after(|links| {
            links.remove(1);
        })
        .unwrap_err();
    }

    #[test]
    fn an_interface_that_a_writer_asked_for_has_to_stay_the_same() {
        let cfg = config();
        let asked = prepared(&cfg);
        assert_eq!(asked.links.number("other0").unwrap(), 4);
        asked.links.number("tun9").unwrap_err();
        let check = |links| still_fits(&cfg, &asked, &BTreeSet::new(), links);
        check(host()).unwrap();
        let mut again = host();
        again[2].index = 7;
        check(again).unwrap_err();
        let mut appeared = host();
        appeared.push(link("tun9", 7, 1));
        check(appeared).unwrap_err();
    }

    #[test]
    fn the_reason_is_told_from_other_failures() {
        let error = after(|links| links.clear())
            .context(HostUnsettled)
            .context("more")
            .unwrap_err();
        assert!(error.downcast_ref::<HostUnsettled>().is_some());
        assert!(
            anyhow::anyhow!("a map is full")
                .downcast_ref::<HostUnsettled>()
                .is_none()
        );
        // The addresses of the fixture count for the rule.
        let own: std::net::IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        assert!(prepared(&config()).local.contains(&own));
    }
}

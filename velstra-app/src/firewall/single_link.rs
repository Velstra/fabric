//! A link that comes or goes without closing the packet gate for the others.
//!
//! The session of a VPN or PPP server has a link of its own. If nothing but an
//! `[[interface]]` names it, no map entry of another link depends on it, and its own
//! can be written while traffic flows:
//!
//! - One that appears runs programs that drop everything ([`super::closed`]). It gets
//!   its entries, the host is looked at again, and only then its hooks are switched
//!   over to the programs that apply the rules.
//! - One that goes takes its entries along, so that none is there for the next link
//!   with its number.
//!
//! An address is another matter: rules for the host itself (`dst-local`) have one
//! entry per address, and the zone of a reply follows from the networks of all links.
//! Unless both stay as they are, the change goes the way of every other one, behind
//! the closed gate ([`changes`] decides that).
//!
//! What fails on the way keeps this one link closed.

use std::{
    borrow::BorrowMut,
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use aya::{
    Pod,
    maps::{DevMapHash, HashMap, MapData, MapError},
    programs::XdpMode,
};
use log::{info, warn};
use velstra_common::{PolicyId, RateBucket};
use velstra_config::{HaConfig, ResolvedInterface, RuntimeConfig};

use super::{
    AttachMode, Ebpf, Firewall, InterfaceIpv4, PreparedHostConfig, attach_egress, closed::lock,
    egress_interfaces, local_egress_address_key, port_rate_bucket, prepare_host_config,
    program_link_layer, register_redirect, resolve_reply_policy,
};
use crate::link_index::is_gone;

/// How many links get their rules in one go. The firewall is locked meanwhile, and in
/// an HA pair the other member takes a node for dead that is silent for 100 ms.
const AT_ONCE: usize = 8;

/// After this long the rest waits for the next go. While many links come, the kernel
/// lets each change of a hook wait.
const HOLD: Duration = Duration::from_millis(30);

/// What a look at the interfaces has left to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Rest {
    /// Nothing, until the next look.
    None,
    /// More links wait. Look again, but let others have the firewall in between.
    More,
}

/// The interfaces that nothing but one `[[interface]]` with a policy names.
fn alone(cfg: &RuntimeConfig) -> BTreeSet<&str> {
    // Every field is here, so that a new one that names an interface is not missed.
    let RuntimeConfig {
        ha,
        policies,
        interfaces,
        routes,
        overlay,
        tunnels,
        mac_routes,
        irb_routes,
        flood_vteps,
        es_ports,
        es_pins,
        mac_aliases,
        npt66,
        srv6,
        srv6_routes,
        srv6_floods,
        srv6_irb_routes,
        spb,
        virtual_addresses: _,
        conntrack: _,
        services: _,
        port_forwards: _,
        synproxy: _,
        neighbors: _,
        nd_neighbors: _,
        conntrack_sync: _,
        flow_export: _,
        srv6_local_sids: _,
        fail_closed: _,
        state: _,
    } = cfg;
    let mut seen = BTreeSet::new();
    let twice = (interfaces.iter()).filter(|i| !seen.insert(i.name.as_str()));
    let mut elsewhere: BTreeSet<&str> = twice.map(|i| i.name.as_str()).collect();
    elsewhere.extend(ha.iter().flat_map(named_by_ha));
    elsewhere.extend(
        (policies.iter())
            .flat_map(|policy| &policy.port_rules)
            .map(|rule| rule.in_interface.as_str()),
    );
    elsewhere.extend(routes.iter().map(|r| r.out_iface.as_str()));
    elsewhere.extend(overlay.iter().map(|o| o.underlay_iface.as_str()));
    elsewhere.extend(tunnels.iter().map(|t| t.out_iface.as_str()));
    elsewhere.extend(mac_routes.iter().map(|r| r.out_iface.as_str()));
    elsewhere.extend(irb_routes.iter().map(|r| r.out_iface.as_str()));
    elsewhere.extend(flood_vteps.iter().map(|v| v.out_iface.as_str()));
    elsewhere.extend(es_ports.iter().map(|p| p.iface.as_str()));
    elsewhere.extend(es_pins.iter().map(|p| p.iface.as_str()));
    elsewhere.extend(mac_aliases.iter().map(|a| a.out_iface.as_str()));
    elsewhere.extend(npt66.iter().map(|n| n.interface.as_str()));
    elsewhere.extend(srv6.iter().map(|s| s.underlay_iface.as_str()));
    elsewhere.extend(srv6_routes.iter().map(|r| r.out_iface.as_str()));
    elsewhere.extend(srv6_floods.iter().map(|f| f.out_iface.as_str()));
    elsewhere.extend(srv6_irb_routes.iter().map(|r| r.out_iface.as_str()));
    elsewhere.extend(spb.iter().flat_map(|spb| spb.all_interfaces()));
    // Without either, nobody asks which segment an interface is on.
    let has_segments = overlay.is_some() || srv6.is_some();
    (interfaces.iter())
        .filter(|i| has_only_a_policy(i) && !elsewhere.contains(i.name.as_str()))
        .filter(|i| i.vni == 0 || !has_segments)
        .map(|i| i.name.as_str())
        .collect()
}

fn named_by_ha(ha: &HaConfig) -> impl Iterator<Item = &str> {
    (ha.interfaces.iter())
        .chain(&ha.control_interfaces)
        .chain(&ha.disabled)
        .chain(&ha.wireguard)
        .map(String::as_str)
}

/// A policy, and what [`write_entries`] can write beside it.
fn has_only_a_policy(interface: &ResolvedInterface) -> bool {
    let ResolvedInterface {
        name: _,
        policy: _,
        mss: _,
        rate_limit_mbit: _,
        activate: _,
        vni: _,
        dhcp_client,
        masquerade,
        snat_address,
        binding,
        guest,
        cgnat,
    } = interface;
    !dhcp_client
        && !masquerade
        && snat_address.is_none()
        && binding.is_none()
        && *guest == 0
        && cgnat.blocks == 0
}

/// What is different on the host, by name, as far as the maps are concerned.
#[derive(Debug, Default, PartialEq, Eq)]
struct Changes {
    /// With the number that its entries have.
    gone: BTreeMap<String, u32>,
    new: BTreeSet<String>,
    readdressed: BTreeSet<String>,
}

impl Changes {
    fn is_empty(&self) -> bool {
        self.gone.is_empty() && self.new.is_empty() && self.readdressed.is_empty()
    }

    fn touch(&self, name: &str) -> bool {
        self.gone.contains_key(name) || self.new.contains(name) || self.readdressed.contains(name)
    }
}

/// What the maps are for, and what they are to be for.
struct Look<'a> {
    cfg: &'a RuntimeConfig,
    /// The links that may change with the gate open.
    alone: &'a BTreeSet<String>,
    before: &'a PreparedHostConfig,
    now: &'a PreparedHostConfig,
    /// The numbers of the interfaces with an XDP hook.
    filtered: &'a BTreeSet<u32>,
    /// The hosts that packets are sent on to with another address: their answers come
    /// in under the policy of the link they are on.
    targets: &'a BTreeSet<[u8; 4]>,
}

/// The changes that need no closed gate, or `None` if there is another one.
fn changes(look: &Look, is_hooked: impl Fn(&str) -> bool) -> Option<Changes> {
    let (before, now) = (look.before, look.now);
    if before.overlay != now.overlay
        || before.srv6 != now.srv6
        || before.route_ifindices != now.route_ifindices
        || before.local != now.local
    {
        return None;
    }
    let mut changes = Changes::default();
    let names: BTreeSet<&String> = before.ipv4.keys().chain(now.ipv4.keys()).collect();
    for name in names {
        let (was, is) = (before.ipv4.get(name), now.ipv4.get(name));
        let is_alone = look.alone.contains(name);
        // A device can be made again with the number of the one before. Then only the
        // hook tells.
        let lost_its_hook = is_alone && is.is_some() && !is_hooked(name);
        if was == is && !lost_its_hook {
            continue;
        }
        if !is_alone {
            return None;
        }
        let number = |port: Option<&InterfaceIpv4>| port.map(|port| port.ifindex);
        if number(was) == number(is) && !lost_its_hook {
            changes.readdressed.insert(name.clone());
            continue;
        }
        if let Some(was) = was {
            // The same device under another name has its hooks still, and they would
            // go by the default policy.
            if number(is) != Some(was.ifindex) && now.links.has_index(was.ifindex) {
                return None;
            }
            changes.gone.insert(name.clone(), was.ifindex);
        }
        if is.is_some() {
            changes.new.insert(name.clone());
        }
    }
    if changes.is_empty() {
        return Some(changes);
    }
    let numbers = |host: &PreparedHostConfig, names: &mut dyn Iterator<Item = &String>| {
        names
            .filter_map(|name| host.ipv4.get(name))
            .map(|port| port.ifindex)
            .collect::<BTreeSet<u32>>()
    };
    let new = numbers(now, &mut changes.new.iter());
    let gone = numbers(before, &mut changes.gone.keys());
    let is_apart = !belongs(now, &new, look.filtered) && !belongs(before, &gone, look.filtered);
    let interfaces = &look.cfg.interfaces;
    let keeps_replies = (look.targets.iter()).all(|target| {
        resolve_reply_policy(*target, interfaces, &before.ipv4)
            == resolve_reply_policy(*target, interfaces, &now.ipv4)
    });
    (is_apart && keeps_replies).then_some(changes)
}

/// Whether one of `links` is above or below a filtered interface, as a VLAN or a
/// member is: it changes what that interface receives.
fn belongs(host: &PreparedHostConfig, links: &BTreeSet<u32>, filtered: &BTreeSet<u32>) -> bool {
    let all: BTreeSet<u32> = (host.ipv4.values().map(|port| port.ifindex))
        .chain(filtered.iter().copied())
        .collect();
    host.links.rests_on(links, &all) || host.links.rests_on(&all, links)
}

fn targets(cfg: &RuntimeConfig, mapped: impl Iterator<Item = [u8; 4]>) -> BTreeSet<[u8; 4]> {
    let forwards = cfg.port_forwards.iter().map(|forward| forward.dst_ip);
    let backends = (cfg.services.iter()).flat_map(|s| s.backends.iter().map(|b| b.ip));
    forwards.chain(backends).chain(mapped).collect()
}

/// Remove `key`, if it is there.
pub(crate) fn remove_entry<T, K, V>(map: &mut HashMap<T, K, V>, key: &K) -> Result<()>
where
    T: BorrowMut<MapData>,
    K: Pod,
    V: Pod,
{
    // `remove` does not say of a missing entry that it is missing.
    let Err(error) = map.remove(key) else {
        return Ok(());
    };
    match map.get(key, 0) {
        Err(MapError::KeyNotFound) => Ok(()),
        _ => Err(error.into()),
    }
}

fn table<'a, K: Pod, V: Pod>(
    ebpf: &'a mut Ebpf,
    name: &str,
) -> Result<HashMap<&'a mut MapData, K, V>> {
    let map = ebpf
        .map_mut(name)
        .with_context(|| format!("{name} map missing"))?;
    HashMap::try_from(map).with_context(|| format!("opening {name}"))
}

/// Remove the entry of `index` in the map `name`, if there is one.
fn clear<V: Pod>(ebpf: &mut Ebpf, name: &str, index: u32) -> Result<()> {
    remove_entry(&mut table::<u32, V>(ebpf, name)?, &index)
        .with_context(|| format!("removing {index} from {name}"))
}

fn redirects(ebpf: &mut Ebpf) -> Result<DevMapHash<&mut MapData>> {
    let map = ebpf.map_mut("TX_PORTS").context("TX_PORTS map missing")?;
    Ok(DevMapHash::try_from(map)?)
}

/// Remove what the maps have for the link with this number. The policy goes before
/// the rest, but not before the last way to send to the link.
fn remove_entries(ebpf: &mut Ebpf, index: u32) -> Result<()> {
    let mut redirects = redirects(ebpf)?;
    if redirects.remove(index).is_err()
        && !matches!(redirects.get(index, 0), Err(MapError::KeyNotFound))
    {
        anyhow::bail!("{index} stays in TX_PORTS");
    }
    clear::<PolicyId>(ebpf, "IFACE_POLICY", index)?;
    clear::<u32>(ebpf, "IFACE_VNI", index)?;
    clear::<u32>(ebpf, "IFACE_L3", index)?;
    clear::<u16>(ebpf, "MSS_CLAMP", index)?;
    clear::<RateBucket>(ebpf, "PORT_LIMITS", index)?;
    write_addresses(ebpf, index, &BTreeSet::new())
}

/// The host's own addresses on the link with this number are `wanted`, and no others.
fn write_addresses(ebpf: &mut Ebpf, index: u32, wanted: &BTreeSet<[u8; 8]>) -> Result<()> {
    let mut map: HashMap<_, [u8; 8], u8> = table(ebpf, "LOCAL_EGRESS_ADDRS")?;
    let written: Vec<[u8; 8]> = map.keys().collect::<Result<_, _>>()?;
    let of_link = local_egress_address_key(index, [0; 4]);
    for key in written {
        if key[..4] == of_link[..4] && !wanted.contains(&key) {
            map.remove(&key).context("removing a local address")?;
        }
    }
    for key in wanted {
        map.insert(key, 1, 0).context("adding a local address")?;
    }
    Ok(())
}

fn addresses(port: &InterfaceIpv4) -> BTreeSet<[u8; 8]> {
    (port.prefixes.iter())
        .map(|(address, _)| local_egress_address_key(port.ifindex, *address))
        .collect()
}

/// Write what the maps are to have for `interface`. Its policy is there before
/// anything can be sent to it.
fn write_entries(
    ebpf: &mut Ebpf,
    interface: &ResolvedInterface,
    port: &InterfaceIpv4,
) -> Result<()> {
    let index = port.ifindex;
    let is_raw = program_link_layer(ebpf, &interface.name, index)?;
    if interface.mss != 0 {
        table::<u32, u16>(ebpf, "MSS_CLAMP")?
            .insert(index, interface.mss, 0)
            .context("writing the MSS clamp")?;
    }
    if let Some(mbit) = interface.rate_limit_mbit {
        table::<u32, RateBucket>(ebpf, "PORT_LIMITS")?
            .insert(index, port_rate_bucket(mbit), 0)
            .context("writing the rate limit")?;
    }
    write_addresses(ebpf, index, &addresses(port))?;
    table::<u32, u32>(ebpf, "IFACE_VNI")?
        .insert(index, if is_raw { 0 } else { interface.vni }, 0)
        .context("writing the segment")?;
    table::<u32, PolicyId>(ebpf, "IFACE_POLICY")?
        .insert(index, interface.policy, 0)
        .context("writing the policy")?;
    register_redirect(&mut redirects(ebpf)?, index)
}

impl Firewall {
    /// The interfaces that may come and go with the gate open. The ports of guests,
    /// if a controller names them, are not among them.
    pub(super) fn single_links(&self) -> BTreeSet<String> {
        if self.guests.close {
            return BTreeSet::new();
        }
        (alone(&self.applied).into_iter())
            .filter(|name| !self.guests.attaches(name))
            .filter(|name| !self.primary.iter().any(|primary| primary == name))
            .map(String::from)
            .collect()
    }

    /// The single links that wait for their hooks and have not failed to get them. That
    /// is nothing to report.
    pub(super) fn coming_links(&self) -> BTreeSet<String> {
        let mut coming = self.single_links();
        coming.retain(|name| {
            !(self.xdp_links.contains_key(name)
                || self.failed_links.contains(name)
                || self.unhooked.contains(name)
                || self.unclosed.contains(name))
        });
        coming
    }

    /// Follow the links that came, went or got other addresses, if nothing else on the
    /// host has changed. `None` if it has, or if nothing has: then nothing was done.
    pub(super) fn follow_single_links(
        &mut self,
        cfg: &RuntimeConfig,
        now: &PreparedHostConfig,
        mode: AttachMode,
    ) -> Option<Result<Rest>> {
        self.failed_links.retain(|name| now.ipv4.contains_key(name));
        let alone = self.single_links();
        let changes = self.changes(cfg, &alone, &self.applied_host, now)?;
        let is_explained = (self.config_attached.keys())
            .filter(|name| !self.xdp_links.contains_key(*name))
            .all(|name| changes.gone.contains_key(name));
        if changes.is_empty() || !is_explained || self.lacks_an_egress_hook(cfg, &changes) {
            return None;
        }
        if !changes.new.is_empty()
            && let Err(error) = self.prepare_egress(cfg)
        {
            warn!("loading the egress hook: {error:#}");
            return None;
        }
        Some(self.apply_single_links(cfg, &alone, changes, now, mode))
    }

    fn changes(
        &self,
        cfg: &RuntimeConfig,
        alone: &BTreeSet<String>,
        before: &PreparedHostConfig,
        now: &PreparedHostConfig,
    ) -> Option<Changes> {
        let targets = targets(cfg, self.runtime_mappings.values().map(|value| value.0));
        let look = Look {
            cfg,
            alone,
            before,
            now,
            filtered: &self.filtered(),
            targets: &targets,
        };
        changes(&look, |name| self.xdp_links.contains_key(name))
    }

    /// Whether an interface is filtered in one direction only, and not because it is
    /// new.
    fn lacks_an_egress_hook(&self, cfg: &RuntimeConfig, changes: &Changes) -> bool {
        (egress_interfaces(cfg, &self.egress_candidates(cfg), true).iter())
            .filter(|name| self.xdp_links.contains_key(*name) && !changes.touch(name))
            .any(|name| !self.egress_attached.contains_key(name))
    }

    /// Fails if the maps may have entries that belong to no link.
    fn apply_single_links(
        &mut self,
        cfg: &RuntimeConfig,
        alone: &BTreeSet<String>,
        changes: Changes,
        now: &PreparedHostConfig,
        mode: AttachMode,
    ) -> Result<Rest> {
        let started = Instant::now();
        self.with_hooks(|fw| fw.drop_hooks_of(changes.gone.keys()));
        for (name, index) in &changes.gone {
            self.remove_entries_of(name, *index)?;
            if !changes.new.contains(name) {
                info!("{name} is gone, and its entries with it");
            }
        }
        for name in &changes.readdressed {
            let port = &now.ipv4[name];
            write_addresses(&mut self.ebpf, port.ifindex, &addresses(port))?;
            self.applied_host.ipv4.insert(name.clone(), port.clone());
        }
        if changes.new.is_empty() {
            return Ok(Rest::None);
        }

        // Those that failed the last time wait until all others had their turn.
        let is_fresh = |fw: &Self, name: &String| !fw.failed_links.contains(name);
        let mut known = BTreeSet::new();
        if !changes.new.iter().any(|name| is_fresh(self, name)) {
            known = std::mem::take(&mut self.failed_links);
        }
        let mut waiting: Vec<&String> = (changes.new.iter())
            .filter(|name| is_fresh(self, name))
            .collect();
        let mut later = waiting.split_off(waiting.len().min(AT_ONCE));

        // Most are closed since they appeared.
        let mut failed = Vec::new();
        for (at, name) in waiting.iter().enumerate() {
            if at > 0 && started.elapsed() > HOLD {
                later.extend(waiting.split_off(at));
                break;
            }
            if let Err(error) = lock(&self.guard).close(name)
                && !known.contains(*name)
            {
                warn!("closing a new link: {error:#}");
            }
        }
        self.with_hooks(|_| ());
        let mut written = BTreeSet::new();
        for name in waiting {
            match self.write_entries_of(cfg, name, now)? {
                None => _ = written.insert(name.clone()),
                Some(error) => failed.push((name.clone(), error)),
            }
        }
        // They were written for the host as it was a moment ago.
        let seen = prepare_host_config(cfg);
        let settled = self.settled(cfg, alone, &written, &seen);
        for name in written.difference(&settled) {
            info!("{name} stays closed until the next look: the host has changed");
            self.remove_entries_of(name, now.ipv4[name].ifindex)?;
        }
        failed.extend(self.with_hooks(|fw| fw.open_single_links(cfg, &settled, mode, started)));
        for (name, error) in failed {
            // Once is enough, it is tried again all the time.
            if !known.contains(&name) {
                warn!("{name} stays closed: {error:#}");
            }
            self.failed_links.insert(name);
        }
        let has_waiting = (settled.iter())
            .any(|name| !self.xdp_links.contains_key(name) && !self.failed_links.contains(name));
        let is_left = !later.is_empty() || settled.len() < written.len() || has_waiting;
        Ok(if is_left { Rest::More } else { Rest::None })
    }

    /// Those of `written` that the host has as the maps have them, if nothing on it
    /// has changed that needs the closed gate.
    fn settled(
        &self,
        cfg: &RuntimeConfig,
        alone: &BTreeSet<String>,
        written: &BTreeSet<String>,
        seen: &Result<PreparedHostConfig>,
    ) -> BTreeSet<String> {
        let seen = match seen {
            Ok(seen) => seen,
            Err(error) => {
                info!("looking at new links again: {error:#}");
                return BTreeSet::new();
            }
        };
        // They have no hook yet, and that is no change.
        let before = &self.applied_host;
        let is_as_written = |name: &str| before.ipv4.get(name) == seen.ipv4.get(name);
        let targets = targets(cfg, self.runtime_mappings.values().map(|value| value.0));
        let look = Look {
            cfg,
            alone,
            before,
            now: seen,
            filtered: &self.filtered(),
            targets: &targets,
        };
        let is_hooked = |name: &str| self.xdp_links.contains_key(name) || written.contains(name);
        if changes(&look, is_hooked).is_none() {
            return BTreeSet::new();
        }
        let filtered = self.filtered();
        (written.iter())
            .filter(|name| is_as_written(name))
            .filter(|name| {
                let index = BTreeSet::from([seen.ipv4[*name].ifindex]);
                !belongs(seen, &index, &filtered)
            })
            .cloned()
            .collect()
    }

    /// Give each of `names`, whose entries are written, its hooks: the one at the
    /// egress first, so that a link with an XDP hook is ready. Those that are left
    /// after [`HOLD`] stay closed until the next go. Returns those that failed.
    fn open_single_links(
        &mut self,
        cfg: &RuntimeConfig,
        names: &BTreeSet<String>,
        mode: AttachMode,
        started: Instant,
    ) -> Vec<(String, anyhow::Error)> {
        let mut failed = Vec::new();
        for (at, name) in names.iter().enumerate() {
            if at > 0 && started.elapsed() > HOLD {
                break;
            }
            match self.open_single_link(cfg, name, mode) {
                Ok(chosen) => {
                    let port = cfg.interfaces.iter().find(|port| port.name == *name);
                    let (policy, vni) = port.map_or((0, 0), |port| (port.policy, port.vni));
                    info!(
                        "attached config interface {name} -> policy {policy} vni {vni} ({chosen:?}); \
                         the other interfaces went on"
                    );
                }
                Err(_) if is_gone(name) => {}
                Err(error) => {
                    let error = match self.close_port(name) {
                        Ok(()) => error,
                        Err(open) => error.context(format!("closing it failed too ({open:#})")),
                    };
                    failed.push((name.clone(), error));
                }
            }
        }
        if names.is_empty() {
            return failed;
        }
        self.retire_egress_attachments(cfg);
        let judged: Vec<String> = self.egress_attached.keys().cloned().collect();
        if let Err(error) = crate::egress_vlans::write(&mut self.ebpf, &judged, &self.xdp_devices) {
            warn!("writing down which VLANs have a hook: {error:#}");
        }
        failed
    }

    fn open_single_link(
        &mut self,
        cfg: &RuntimeConfig,
        name: &str,
        mode: AttachMode,
    ) -> Result<XdpMode> {
        let judged = egress_interfaces(cfg, &self.egress_candidates(cfg), true);
        if judged.iter().any(|judged| judged == name) && !self.egress_attached.contains_key(name) {
            let failed = attach_egress(
                &mut self.ebpf,
                &[name.to_owned()],
                self.persist.as_ref(),
                &mut self.closed_egress,
                &mut self.egress_attached,
            )?;
            if let Some((_, error)) = failed.into_iter().next() {
                return Err(error);
            }
        }
        let chosen = self.attach_xdp(name, mode)?;
        let index = self.xdp_links[name].ifindex;
        self.config_attached.insert(name.to_owned(), index);
        Ok(chosen)
    }

    /// Why `name` cannot have its entries, if it cannot. Then none of them stays.
    fn write_entries_of(
        &mut self,
        cfg: &RuntimeConfig,
        name: &str,
        now: &PreparedHostConfig,
    ) -> Result<Option<anyhow::Error>> {
        let port = &now.ipv4[name];
        let interface = (cfg.interfaces.iter())
            .find(|interface| interface.name == name)
            .with_context(|| format!("{name} is not configured"))?;
        // Of an earlier link with this number.
        remove_entries(&mut self.ebpf, port.ifindex)?;
        crate::xdp_devices::lock(&self.xdp_devices).forget(port.ifindex)?;
        if let Err(error) = write_entries(&mut self.ebpf, interface, port) {
            self.remove_entries_of(name, port.ifindex)?;
            return Ok(Some(error));
        }
        (self.applied_host.ipv4).insert(name.to_owned(), port.clone());
        self.applied_host.links.follow(name, &now.links);
        Ok(None)
    }

    fn remove_entries_of(&mut self, name: &str, index: u32) -> Result<()> {
        remove_entries(&mut self.ebpf, index)
            .and_then(|()| crate::xdp_devices::lock(&self.xdp_devices).forget(index))
            .with_context(|| format!("removing the entries of {name}"))?;
        self.applied_host.ipv4.remove(name);
        self.applied_host.links.forget(name);
        Ok(())
    }

    fn drop_hooks_of<'a>(&mut self, names: impl Iterator<Item = &'a String>) {
        for name in names {
            self.xdp_links.remove(name);
            self.egress_attached.remove(name);
            self.forget_attachment(name);
            if let Err(error) = crate::xdp_devices::lock(&self.xdp_devices).detached(name) {
                warn!("{name}: {error:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use velstra_common::{OverlayConfig, Srv6Config};

    use super::*;
    use crate::{
        firewall::{host_view, route_interface_indices},
        host_inventory::Interface,
    };

    fn config(more: serde_json::Value) -> RuntimeConfig {
        let mut file = serde_json::json!({
            "default_action": "drop",
            "virtual_addresses": ["10.9.0.1"],
            "policy": [
                {"id": 1, "port_rule": [
                    {"name": "ssh", "proto": "tcp", "port": 22, "action": "pass", "dst-local": true}
                ]},
                {"id": 2}
            ],
            "interface": [
                {"name": "lan0", "policy": 1},
                {"name": "wan0", "policy": 1},
                {"name": "vpn0", "policy": 2, "mss": 1360, "rate-limit-mbit": 10},
                {"name": "vpn1", "policy": 2},
                {"name": "vpn2", "policy": 2}
            ],
            "route": [{"dest": "10.50.0.0/16", "out_iface": "wan0", "via_mac": "02:00:00:00:00:09",
                       "src_mac": "02:00:00:00:00:08"}]
        });
        let more = more.as_object().unwrap().clone();
        file.as_object_mut().unwrap().extend(more);
        serde_json::from_value::<velstra_config::FileConfig>(file)
            .unwrap()
            .resolve()
            .unwrap()
    }

    fn link(name: &str, index: u32, address: [u8; 4]) -> Interface {
        Interface {
            name: name.into(),
            index,
            addresses: vec![(address, [255; 4])],
            ..Interface::default()
        }
    }

    fn session(name: &str, index: u32) -> Interface {
        link(name, index, [10, 9, 0, 1])
    }

    fn host() -> Vec<Interface> {
        vec![
            link("lan0", 2, [192, 0, 2, 1]),
            link("wan0", 3, [198, 51, 100, 1]),
            link("other0", 4, [203, 0, 113, 1]),
            session("vpn0", 7),
        ]
    }

    fn prepared(cfg: &RuntimeConfig, links: Vec<Interface>) -> PreparedHostConfig {
        let (ipv4, local, links) = host_view(cfg, links).unwrap();
        PreparedHostConfig {
            overlay: OverlayConfig::DISABLED,
            srv6: Srv6Config::DISABLED,
            route_ifindices: route_interface_indices(&cfg.routes, &links),
            links,
            ipv4,
            local,
        }
    }

    /// What `change` makes of the host, if all but `without_hook` have their hooks.
    fn after(
        cfg: &RuntimeConfig,
        without_hook: &[&str],
        change: impl FnOnce(&mut Vec<Interface>),
    ) -> Option<Changes> {
        let mut links = host();
        change(&mut links);
        let look = Look {
            cfg,
            alone: &alone(cfg).into_iter().map(String::from).collect(),
            before: &prepared(cfg, host()),
            now: &prepared(cfg, links),
            filtered: &[2, 3, 7].into(),
            targets: &targets(cfg, std::iter::empty()),
        };
        changes(&look, |name| !without_hook.contains(&name))
    }

    fn plain() -> RuntimeConfig {
        config(serde_json::json!({}))
    }

    fn names(of: &BTreeSet<String>) -> Vec<&str> {
        of.iter().map(String::as_str).collect()
    }

    #[test]
    fn only_an_interface_that_nothing_else_names_is_alone() {
        // `wan0` has a route.
        let cfg = plain();
        assert_eq!(
            Vec::from_iter(alone(&cfg)),
            ["lan0", "vpn0", "vpn1", "vpn2"]
        );
        let more = [
            serde_json::json!({"policy": [{"id": 1}, {"id": 2, "port_rule": [
                {"name": "a", "proto": "tcp", "port": 22, "action": "pass", "in-interface": "vpn1"}
            ]}]}),
            serde_json::json!({"interface": [
                {"name": "vpn1", "policy": 2, "masquerade": true}, {"name": "vpn2", "policy": 2}
            ]}),
            serde_json::json!({"interface": [
                {"name": "vpn1", "policy": 2, "dhcp_client": true}, {"name": "vpn2", "policy": 2}
            ]}),
            serde_json::json!({"interface": [
                {"name": "vpn1", "policy": 2, "guest": true}, {"name": "vpn2", "policy": 2}
            ]}),
            serde_json::json!({
                "overlay": {"local_vtep": "192.0.2.1", "underlay_iface": "wan0"},
                "interface": [
                    {"name": "vpn1", "policy": 2, "vni": 5100},
                    {"name": "vpn2", "policy": 2, "vni": 0}
                ]
            }),
        ];
        for more in more {
            let cfg = config(more.clone());
            let alone = alone(&cfg);
            assert!(!alone.contains("vpn1"), "{more}");
            assert!(alone.contains("vpn2"), "{more}");
        }
    }

    #[test]
    fn links_that_only_come_and_go_need_no_closed_gate() {
        let cfg = plain();
        assert!(after(&cfg, &[], |_| {}).unwrap().is_empty());
        let come = after(&cfg, &["vpn1"], |links| links.push(session("vpn1", 8))).unwrap();
        assert_eq!(names(&come.new), ["vpn1"]);
        assert!(come.gone.is_empty() && come.readdressed.is_empty());
        let gone = after(&cfg, &[], |links| drop(links.pop())).unwrap();
        assert_eq!(gone.gone, BTreeMap::from([("vpn0".into(), 7)]));
        assert!(gone.new.is_empty() && gone.readdressed.is_empty());
        // One without an address yet, and one of the host that no rule is about.
        let bare = after(&cfg, &["vpn1"], |links| {
            links.push(Interface {
                addresses: vec![],
                ..session("vpn1", 8)
            });
            links.push(session("ppp0", 9));
        });
        assert_eq!(names(&bare.unwrap().new), ["vpn1"]);
    }

    #[test]
    fn a_link_that_came_back_is_a_new_one() {
        let cfg = plain();
        let again = after(&cfg, &["vpn0"], |links| links[3].index = 8).unwrap();
        assert_eq!(again.gone["vpn0"], 7);
        assert_eq!(names(&again.new), ["vpn0"]);
        // With the same number only the missing hook tells.
        let same = after(&cfg, &["vpn0"], |_| {}).unwrap();
        assert_eq!(same.gone["vpn0"], 7);
        assert_eq!(names(&same.new), ["vpn0"]);
    }

    #[test]
    fn a_device_that_is_only_called_otherwise_needs_the_closed_gate() {
        let cfg = plain();
        // Its hooks are still on it, whether the configuration has the new name or not.
        assert_eq!(after(&cfg, &[], |l| l[3].name = "vpn1".into()), None);
        assert_eq!(after(&cfg, &[], |l| l[3].name = "ppp0".into()), None);
        // One without hooks, which had a name that no rule is about, is new: a PPP
        // daemon creates its device before it gives it the name.
        let named = after(&cfg, &["vpn1"], |l| l[2].name = "vpn1".into());
        assert_eq!(names(&named.unwrap().new), ["vpn1"]);
    }

    #[test]
    fn an_address_that_was_not_there_needs_the_closed_gate() {
        let cfg = plain();
        let new = link("vpn1", 8, [10, 9, 0, 2]);
        assert_eq!(after(&cfg, &["vpn1"], |links| links.push(new)), None);
        // One of IPv6 as well.
        let six = Interface {
            addresses6: vec![[0xfe; 16]],
            ..session("vpn1", 8)
        };
        assert_eq!(after(&cfg, &["vpn1"], |links| links.push(six)), None);
        // One that another link holds already, and one that is configured.
        for address in [[192, 0, 2, 1], [10, 9, 0, 1]] {
            let known = |links: &mut Vec<_>| links.push(link("vpn1", 8, address));
            assert!(after(&cfg, &["vpn1"], known).is_some());
        }
        // The same on a link that is open.
        let more = |address| {
            after(&cfg, &[], |links| {
                links[3].addresses.push((address, [255; 4]));
            })
        };
        assert_eq!(names(&more([192, 0, 2, 1]).unwrap().readdressed), ["vpn0"]);
        assert_eq!(more([10, 9, 0, 2]), None);
        let less = after(&cfg, &[], |links| links[3].addresses.clear()).unwrap();
        assert_eq!(names(&less.readdressed), ["vpn0"]);
        // The last one with an address takes it along.
        assert_eq!(after(&cfg, &[], |links| drop(links.remove(0))), None);
        // Nobody asks what the host's addresses are.
        let cfg = config(serde_json::json!({"policy": [{"id": 1}, {"id": 2}]}));
        let new = link("vpn1", 8, [10, 9, 0, 2]);
        assert!(after(&cfg, &["vpn1"], |links| links.push(new)).is_some());
    }

    #[test]
    fn a_link_that_changes_the_zone_of_a_reply_needs_the_closed_gate() {
        let come = |mask: [u8; 4]| {
            move |links: &mut Vec<Interface>| {
                links.push(Interface {
                    addresses: vec![([10, 9, 0, 1], mask)],
                    ..session("vpn1", 8)
                });
            }
        };
        let forward = serde_json::json!({"port_forward": [
            {"policy": 1, "proto": "tcp", "port": 80, "dst_ip": "10.9.0.7"}
        ]});
        let cfg = config(forward);
        assert_eq!(cfg.port_forwards.len(), 1);
        assert!(after(&cfg, &["vpn1"], come([255; 4])).is_some());
        assert_eq!(after(&cfg, &["vpn1"], come([255, 255, 255, 0])), None);
        assert!(after(&plain(), &["vpn1"], come([255, 255, 255, 0])).is_some());
    }

    #[test]
    fn a_link_on_a_filtered_one_needs_the_closed_gate() {
        let cfg = plain();
        let above = |below| {
            after(&cfg, &["vpn1"], move |links| {
                links.push(Interface {
                    below: vec![below],
                    ..session("vpn1", 8)
                });
            })
        };
        assert_eq!(above(2), None);
        assert!(above(4).is_some());
        // It became a member of a filtered one.
        let member = after(&cfg, &["vpn1"], |links| {
            links.push(session("vpn1", 8));
            links[0].below = vec![8];
        });
        assert_eq!(member, None);
    }

    #[test]
    fn whatever_else_changes_needs_the_closed_gate() {
        let cfg = plain();
        let with = |change: fn(&mut Vec<Interface>)| {
            after(&cfg, &["vpn1"], |links| {
                links.push(session("vpn1", 8));
                change(links);
            })
        };
        assert!(with(|_| {}).is_some());
        assert_eq!(with(|links| links[1].index = 9), None);
        assert_eq!(with(|links| links[1].addresses.clear()), None);
        assert_eq!(with(|links| drop(links.remove(1))), None);
        // One that has rules but gets no hook does not keep the others waiting.
        let stuck = after(&cfg, &["vpn1", "wan0"], |links| {
            links.push(session("vpn1", 8))
        });
        assert_eq!(names(&stuck.unwrap().new), ["vpn1"]);
    }
}

//! Ports without a policy.
//!
//! A guest's port that no configuration names is closed, whatever the reason: a
//! fabric that is only half rebuilt, a file that was lost, or a guest that was
//! started before its port was created. Its hooks then run programs that drop
//! everything and depend on no map (velstra-ebpf `closed`).
//!
//! What counts as a guest's port is decided here, because the opposite mistake
//! cuts the host off: an uplink, and an interface that this agent was never asked
//! to filter, are never closed.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use aya::{
    Ebpf,
    maps::lpm_trie::{Key, LpmTrie},
    programs::{
        LinkOrder, SchedClassifier, Xdp,
        tc::{NlOptions, SchedClassifierLink, TcAttachOptions, TcAttachType},
        xdp::{XdpLink, XdpMode},
    },
};
use log::{error, info, warn};
use velstra_common::{CLOSED_PROGRAM, PolicyId};
use velstra_config::RuntimeConfig;

use super::{
    AttachMode, Firewall, InterfaceLink, attach_tc, attach_with_fallback, if_nametoindex,
    kernel_interfaces, link_is_down, load_programs, program_link_layer, retain_current, set_link,
    set_link_up, swap_pinned,
};
use crate::{
    hook_order,
    link_index::{is_gone, says_gone},
    persist::{LinkRole, Persist, PinnedHook, XdpModeName},
    recovery::{self, Allowed},
};

pub(super) const TC_PROGRAM: &str = "velstra_closed_tc";
pub(super) const RECOVERY_PROGRAM: &str = "velstra_recovery";
const RECOVERY_SOURCES: &str = "RECOVERY_SOURCES";
/// All maps of the recovery filter.
const RECOVERY_MAPS: [&str; 2] = [RECOVERY_SOURCES, "IFACE_L3"];

/// Ahead of the filters others may have added, on kernels without TCX.
const NETLINK_PRIORITY: u16 = 1;

/// How long the guard is free between two ports.
const TURN: Duration = Duration::from_millis(1);

/// Bounds the names kept of ports whose device is gone.
const MAX_KNOWN: usize = 8192;

/// Which interfaces are guests' ports, and what applies to one that the
/// configuration does not name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestPorts {
    /// Every interface whose name starts with this is one (`--auto-attach`).
    pub prefix: Option<String>,
    /// The policy of such an interface (`--auto-policy`).
    pub policy: Option<PolicyId>,
    /// Every interface whose name starts with this is one, and only the
    /// configuration can give it a policy (`--guest-prefix`).
    pub reserved: Option<String>,
    /// Close a guest's port that has no policy. Without a controller the
    /// configuration is the operator's own, and policy 0 applies.
    pub close: bool,
    /// Ports that were a guest's before, by name. A guest that starts again
    /// creates its device again, so a name stays when the device goes.
    pub known: BTreeSet<String>,
}

impl GuestPorts {
    /// Whether `name` is attached without being in the configuration.
    pub(super) fn attaches(&self, name: &str) -> bool {
        has_prefix(name, &self.prefix)
    }

    fn contains(&self, name: &str) -> bool {
        self.names(name) || self.known.contains(name)
    }

    /// Whether the operator said that interfaces with such a name are guests' ports.
    pub(super) fn names(&self, name: &str) -> bool {
        self.attaches(name) || has_prefix(name, &self.reserved)
    }

    /// The policy of a port that only [`Self::prefix`] names; `None` closes it.
    pub(super) fn policy_of_unnamed(&self, cfg: &RuntimeConfig) -> Option<PolicyId> {
        if self.close {
            self.policy
                .filter(|id| cfg.policies.iter().any(|policy| policy.id == *id))
        } else {
            Some(self.policy.unwrap_or(0))
        }
    }

    /// The `present` interfaces that are guests' ports and have no policy in
    /// `cfg`. `hooked` says which of them this agent or the one before filters.
    fn without_policy(
        &self,
        cfg: &RuntimeConfig,
        primary: &[String],
        present: &[String],
        hooked: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        if !self.close {
            return Vec::new();
        }
        let of_the_host = host_interfaces(cfg, primary);
        let attached_have_policy = self.policy_of_unnamed(cfg).is_some();
        (present.iter())
            .filter(|name| !of_the_host.contains(name.as_str()))
            .filter(|name| !cfg.interfaces.iter().any(|i| i.name == **name))
            .filter(|name| !(attached_have_policy && self.attaches(name)))
            .filter(|name| self.contains(name) || (hooked(name) && connects_a_guest(name)))
            .cloned()
            .collect()
    }

    fn remember(&mut self, names: impl IntoIterator<Item = String>) {
        self.known.extend(names);
        if self.known.len() > MAX_KNOWN {
            self.known.retain(|name| !is_gone(name));
        }
    }
}

fn has_prefix(name: &str, prefix: &Option<String>) -> bool {
    (prefix.as_deref()).is_some_and(|prefix| name.starts_with(prefix))
}

/// The interfaces the host itself needs.
fn host_interfaces<'a>(cfg: &'a RuntimeConfig, primary: &'a [String]) -> HashSet<&'a str> {
    let overlay = cfg.overlay.iter().map(|o| o.underlay_iface.as_str());
    let srv6 = cfg.srv6.iter().map(|s| s.underlay_iface.as_str());
    let listed = cfg.underlay_ifaces.iter().flatten().map(String::as_str);
    (primary.iter().map(String::as_str))
        .chain(overlay)
        .chain(srv6)
        .chain(listed)
        .chain(["lo"])
        .collect()
}

/// Whether `name` is a tap or one end of a veth pair. A physical card, a bond, a
/// bridge or a VLAN belongs to the host, even if it was filtered.
fn connects_a_guest(name: &str) -> bool {
    kind_connects_a_guest(&Path::new("/sys/class/net").join(name))
}

fn kind_connects_a_guest(device: &Path) -> bool {
    if device.join("tun_flags").exists() {
        return true;
    }
    let read = |file: &str| std::fs::read_to_string(device.join(file)).unwrap_or_default();
    // A veth is the only device that points to another one and has no type.
    let peer = read("iflink");
    !peer.is_empty() && peer != read("ifindex") && !read("uevent").contains("DEVTYPE=")
}

/// Whether `name` is there and its hook has to wait for those of others.
pub(super) fn needs_an_order(name: &str) -> bool {
    !stands_alone(&Path::new("/sys/class/net").join(name)) && !is_gone(name)
}

/// Whether the device can get its hook before others are looked at, as the link of a
/// session can. A card, a bond and what is above or below another device cannot: a
/// program on one of them decides which the kernel accepts on the others, so the order
/// matters ([`hook_order`]). A bond with a program refuses some members, and filters
/// those it has.
fn stands_alone(device: &Path) -> bool {
    let Ok(uevent) = std::fs::read_to_string(device.join("uevent")) else {
        return false;
    };
    let kind = (uevent.lines()).find_map(|line| line.strip_prefix("DEVTYPE="));
    matches!(kind, None | Some("ppp" | "wireguard"))
        && !device.join("device").exists()
        && ["lower_", "upper_"]
            .iter()
            .all(|side| hook_order::linked_at(device, side).is_ok_and(|other| other.is_empty()))
}

type Ingress = (XdpMode, InterfaceLink<XdpLink>);
type Egress = InterfaceLink<SchedClassifierLink>;

pub(super) fn retain_current_ingress(hooks: &mut BTreeMap<String, Ingress>) {
    let stale: Vec<String> = (hooks.iter())
        .filter(|(name, (_, link))| !link.is_current(name))
        .map(|(name, _)| name.clone())
        .collect();
    for (_, link) in stale.iter().filter_map(|name| hooks.remove(name)) {
        link.retire();
    }
}

/// The hooks on a port that is being closed.
#[derive(Default)]
struct Hooks {
    ingress: Option<Ingress>,
    egress: Option<Egress>,
    /// Whether `ingress` runs the closed program already.
    is_ingress_closed: bool,
    /// Whether `egress` does.
    is_egress_closed: bool,
}

/// Close `iface`. Hooks that are on it already are switched over, so nothing
/// passes in between. One in a mode that is not to be used on `iface` comes off
/// first, and a filter at the TC ingress hook stands in for it. If the ingress cannot
/// be closed, the port of a guest is taken down, and the egress of another one is
/// closed `anyway`. After an error `hooks` has what is still on the port. That is all
/// of them if the programs could not be loaded, but a hook that could not be switched
/// over is gone.
fn close(
    ebpf: &mut Ebpf,
    iface: &str,
    mode: AttachMode,
    persist: Option<&Persist>,
    hooks: &mut Hooks,
    anyway: bool,
) -> Result<()> {
    load(ebpf, &[CLOSED_PROGRAM, TC_PROGRAM])?;
    if_nametoindex(iface)?;
    let ingress = close_ingress(ebpf, iface, mode, persist, hooks);
    if ingress.is_err() && !anyway {
        return ingress;
    }
    let egress = close_egress(ebpf, iface, persist, hooks);
    ingress.and(egress)
}

fn close_ingress(
    ebpf: &mut Ebpf,
    iface: &str,
    mode: AttachMode,
    persist: Option<&Persist>,
    hooks: &mut Hooks,
) -> Result<()> {
    let modes = mode.candidates_on(iface)?;
    let before = hooks.ingress.as_ref().map(|(mode, _)| *mode);
    let is_held = hook_order::has_other_mode(iface, before, modes, persist)?;
    if is_held {
        hook_order::hold(ebpf, iface)?;
        hook_order::detach_pins(iface, persist)?;
        hooks.ingress = None;
    }
    let program: &mut Xdp = ebpf
        .program_mut(CLOSED_PROGRAM)
        .ok_or_else(|| anyhow!("missing {CLOSED_PROGRAM}"))?
        .try_into()?;
    let ingress = attach_with_fallback(program, iface, modes, persist, hooks.ingress.take(), None)?;
    hooks.ingress = Some(ingress);
    hooks.is_ingress_closed = true;
    if is_held {
        // If that fails, attaching the policy tries it again.
        hook_order::opened(iface);
    }
    Ok(())
}

fn close_egress(
    ebpf: &mut Ebpf,
    iface: &str,
    persist: Option<&Persist>,
    hooks: &mut Hooks,
) -> Result<()> {
    let program: &mut SchedClassifier = ebpf
        .program_mut(TC_PROGRAM)
        .ok_or_else(|| anyhow!("missing {TC_PROGRAM}"))?
        .try_into()?;
    let egress = attach_tc(
        program,
        iface,
        LinkRole::Egress,
        persist,
        hooks.egress.take(),
        attach_first(iface),
    )?;
    hooks.egress = Some(egress);
    hooks.is_egress_closed = true;
    Ok(())
}

/// Attach at egress ahead of every other program.
fn attach_first(
    iface: &str,
) -> impl Fn(&mut SchedClassifier) -> Result<SchedClassifierLink> + use<'_> {
    move |program| {
        let first = TcAttachOptions::TcxOrder(LinkOrder::first());
        let netlink = NlOptions {
            priority: NETLINK_PRIORITY,
            ..Default::default()
        };
        let id = program
            .attach_with_options(iface, TcAttachType::Egress, first)
            .or_else(|_| {
                let options = TcAttachOptions::Netlink(netlink);
                program.attach_with_options(iface, TcAttachType::Egress, options)
            })
            .with_context(|| format!("closing the egress of {iface}"))?;
        program.take_link(id).context("owning the egress hook")
    }
}

/// Without a hook nothing else keeps a guest from sending. Returns the index of
/// the device, unless it is gone or was down before.
pub(super) fn take_down(name: &str, persist: Option<&Persist>) -> Result<Option<u32>> {
    let ifindex = match if_nametoindex(name) {
        Ok(ifindex) => ifindex,
        Err(error) if says_gone(&error) => return Ok(None),
        Err(error) => return Err(error).context("taking it down failed"),
    };
    if link_is_down(name) {
        return Ok(None);
    }
    // First, so that an agent that dies in between leaves no port down for ever.
    if let Some(Err(error)) = persist.map(|persist| persist.remember_down(name, ifindex)) {
        warn!("{name}: another agent will not know why it is down: {error:#}");
    }
    if let Err(error) = set_link(name, "down").context("taking it down failed") {
        if let Some(Err(note)) = persist.map(|persist| persist.forget_down(name, ifindex)) {
            warn!("{note:#}");
        }
        return Err(error);
    }
    error!("{name} cannot be filtered and was taken down. It comes up again once it can be");
    Ok(Some(ifindex))
}

fn load(ebpf: &mut Ebpf, names: &[&'static str]) -> Result<()> {
    for (name, result) in load_programs(ebpf, names, 1) {
        result.with_context(|| format!("loading {name}"))?;
    }
    Ok(())
}

impl Firewall {
    /// Change hooks. Meanwhile the guard does not, and the ports that it has
    /// closed are this firewall's to open.
    pub(super) fn with_hooks<T>(&mut self, change: impl FnOnce(&mut Self) -> T) -> T {
        let shared = self.guard.clone();
        let mut guard = lock(&shared);
        let (ingress, egress) = guard.take_closed();
        // A port can have its egress hook without the one that makes the guard
        // leave it alone. If that hook is pinned, the guard has switched it over,
        // and what is kept here is the same link. Kept as a filter, nobody would
        // switch it back. Dropped as a closed one, it would take the pin along.
        for name in egress.keys() {
            let ours = [
                self.egress_attached.remove(name),
                self.closed_egress.remove(name),
            ];
            for link in ours.into_iter().flatten() {
                // The pin stays: it is the guard's now.
                drop(link.into_parts());
            }
        }
        self.closed_ingress.extend(ingress);
        self.closed_egress.extend(egress);
        let result = change(self);
        self.tell(&mut guard);
        result
    }

    /// Tell `guard` which ports are guests' and which it has to leave alone.
    pub(super) fn tell(&mut self, guard: &mut Guard) {
        guard.links = self.single_links();
        if !self.guests.close {
            // The configuration does not name them any more.
            let is_named = |name: &String| self.applied.interfaces.iter().any(|i| i.name == *name);
            self.closed_ingress.retain(|name, _| is_named(name));
            self.closed_egress.retain(|name, _| is_named(name));
        }
        guard.down.append(&mut self.taken_down);
        guard.bring_up(|name| {
            (self.xdp_links.contains_key(name)
                && !self.unclosed.contains(name)
                && !self.unhooked.contains(name))
                || (self.closed_ingress.contains_key(name) && self.closed_egress.contains_key(name))
        });
        guard.hooked = (self.xdp_links.values())
            .chain(self.closed_ingress.values().map(|(_, link)| link))
            .map(|link| link.ifindex)
            .collect();
        guard.guests.clone_from(&self.guests);
        guard.primary = (host_interfaces(&self.applied, &self.primary).into_iter())
            .map(String::from)
            .collect();
        guard.persist.clone_from(&self.persist);
    }

    /// Close the ports that `cfg` names and that nothing filters yet, until their
    /// rules are in force.
    pub(super) fn close_new_guests(&mut self, cfg: &RuntimeConfig) {
        if !self.guests.close {
            return;
        }
        let guests = self.guests_of(cfg);
        self.guests.remember(guests);
        self.with_hooks(|_| ());
        if let Err(error) = lock(&self.guard).close_guests() {
            warn!("{error:#}");
        }
    }

    /// Close every guest's port that `cfg` gives no policy. One that cannot be
    /// closed is taken down, so that it does not keep the node from `cfg`. Fails
    /// if not even that works for one that a hook filtered; one without a hook is
    /// tried again later.
    pub(super) fn close_ports_without_policy(&mut self, cfg: &RuntimeConfig) -> Result<()> {
        if !self.guests.close {
            return Ok(());
        }
        let present = kernel_interfaces()?;
        let known = std::mem::take(&mut self.unclosed);
        (self.left_open).retain(|name| present.contains(name));
        let mut failed = Vec::new();
        for name in self.ports_to_close(cfg, &present) {
            let was_left_open = self.left_open.remove(&name);
            let filtered = was_left_open || self.xdp_links.contains_key(&name);
            let closed = self.close_port(&name);
            // Also if only its hook told that it is a guest's, and that is gone.
            self.guests.remember([name.clone()]);
            match closed {
                Ok(()) => warn!("{name} is closed: the configuration does not name this port"),
                Err(_) if is_gone(&name) => {}
                Err(error) => {
                    self.unclosed.insert(name.clone());
                    match take_down(&name, self.persist.as_ref()) {
                        Ok(index) => {
                            if !known.contains(&name) {
                                warn!("closing {name} failed: {error:#}");
                            }
                            self.taken_down.extend(index.map(|index| (name, index)));
                        }
                        Err(down) if filtered => {
                            failed.push(format!("{name}: {error:#}; {down:#}"));
                            self.left_open.insert(name);
                        }
                        Err(down) => error!("{name} is open: {error:#}; {down:#}"),
                    }
                }
            }
        }
        if !failed.is_empty() {
            bail!("could not close {}", failed.join("; "));
        }
        Ok(())
    }

    /// Switch the hooks of `name` over to the programs that drop everything, and
    /// attach those that it lacks.
    pub(super) fn close_port(&mut self, name: &str) -> Result<()> {
        let mode = (self.attached.iter())
            .find(|(attached, _)| attached == name)
            .map_or(XdpMode::Skb, |(_, mode)| *mode);
        let mut hooks = Hooks {
            ingress: self.xdp_links.remove(name).map(|link| (mode, link)),
            egress: self.egress_attached.remove(name),
            ..Hooks::default()
        };
        if hooks.ingress.is_none() {
            hooks.ingress = self.closed_ingress.remove(name);
            hooks.is_ingress_closed = hooks.ingress.is_some();
        }
        if hooks.egress.is_none() {
            hooks.egress = self.closed_egress.remove(name);
            hooks.is_egress_closed = hooks.egress.is_some();
        }
        let persist = self.persist.as_ref();
        let (mode, anyway) = (self.attach_mode, !self.guests.close);
        let closed = close(&mut self.ebpf, name, mode, persist, &mut hooks, anyway);
        self.put_back(name, hooks);
        closed
    }

    /// Keep `hooks` where they belong: those of the closed programs apart from
    /// those that still enforce a policy.
    fn put_back(&mut self, name: &str, hooks: Hooks) {
        if hooks.is_ingress_closed || hooks.ingress.is_none() {
            self.forget_attachment(name);
        }
        match hooks.ingress {
            Some(ingress) if hooks.is_ingress_closed => {
                self.closed_ingress.insert(name.to_owned(), ingress);
            }
            Some((_, link)) => {
                self.xdp_links.insert(name.to_owned(), link);
            }
            None => {}
        }
        let links = match hooks.is_egress_closed {
            true => &mut self.closed_egress,
            false => &mut self.egress_attached,
        };
        links.extend(hooks.egress.map(|link| (name.to_owned(), link)));
    }

    /// The `present` ports without a policy that are not closed yet.
    pub(super) fn ports_to_close(&self, cfg: &RuntimeConfig, present: &[String]) -> Vec<String> {
        // Until the start is over, hooks of the previous agent count as well.
        let pinned: HashSet<String> = (self.persist.iter())
            .filter(|persist| !persist.is_settled())
            .filter_map(|persist| persist.link_pins().ok())
            .flatten()
            .filter(|(role, ..)| matches!(role, LinkRole::Xdp(_)))
            .map(|(_, name, _)| name)
            .collect();
        let hooked = |name: &str| {
            self.xdp_links.contains_key(name)
                || self.closed_ingress.contains_key(name)
                || pinned.contains(name)
        };
        let mut ports = self
            .guests
            .without_policy(cfg, &self.primary, present, hooked);
        ports.retain(|name| {
            !(self.closed_ingress.contains_key(name) && self.closed_egress.contains_key(name))
        });
        ports
    }

    pub(super) fn forget_attachment(&mut self, name: &str) {
        self.attached.retain(|(attached, _)| attached != name);
        self.config_attached.remove(name);
        self.auto_attached.remove(name);
        self.bum_attached.remove(name);
    }

    /// A hook follows its device to another name, and everything kept by name
    /// goes with it.
    pub(super) fn follow_renamed_devices(&mut self) {
        let names: HashMap<String, String> = (self.xdp_links.iter())
            .chain((self.closed_ingress.iter()).map(|(name, (_, link))| (name, link)))
            .filter_map(|(name, link)| Some((name.clone(), link.new_name(name)?)))
            .chain(
                (self.egress_attached.iter())
                    .chain(&self.closed_egress)
                    .chain(&self.bum_attached)
                    .filter_map(|(name, link)| Some((name.clone(), link.new_name(name)?))),
            )
            .collect();
        if names.is_empty() {
            return;
        }
        if let Some(persist) = &self.persist
            && let Err(error) = persist.follow_devices()
        {
            warn!("{error:#}");
            return;
        }
        for (before, now) in &names {
            info!("{before} is now called {now}; its hooks go with it");
        }
        rename(&mut self.xdp_links, &names, InterfaceLink::follow);
        rename(&mut self.closed_ingress, &names, |(_, link), name| {
            link.follow(name)
        });
        for links in [
            &mut self.egress_attached,
            &mut self.closed_egress,
            &mut self.bum_attached,
        ] {
            rename(links, &names, InterfaceLink::follow);
        }
        rename(&mut self.config_attached, &names, |_, _| {});
        crate::xdp_devices::lock(&self.xdp_devices).rename(&names);
        for (name, _) in &mut self.attached {
            if let Some(now) = names.get(name) {
                name.clone_from(now);
            }
        }
        self.auto_attached = (self.auto_attached.drain())
            .map(|name| names.get(&name).cloned().unwrap_or(name))
            .collect();
        // An interface of the host that nobody asked to filter under this name.
        for name in names.values() {
            let wanted = self.applied.interfaces.iter().any(|i| i.name == *name)
                || self.primary.contains(name)
                || self.guests.contains(name)
                || (self.guests.close && connects_a_guest(name));
            if !wanted {
                self.xdp_links.remove(name);
                self.egress_attached.remove(name);
                self.forget_attachment(name);
            }
        }
        self.renamed = true;
    }

    /// Keep the names of the guests' ports in force.
    pub(super) fn remember_guests(&mut self) {
        if !self.guests.close {
            return;
        }
        let guests = self.guests_of(&self.applied);
        self.guests.remember(guests);
    }

    /// Whether `name` may be taken down: never an interface that the host needs.
    pub(super) fn is_a_guests_port(&self, cfg: &RuntimeConfig, name: &str) -> bool {
        self.guests.close
            && !host_interfaces(cfg, &self.primary).contains(name)
            && (self.guests.contains(name) || self.guests_of(cfg).iter().any(|port| port == name))
    }

    fn guests_of(&self, cfg: &RuntimeConfig) -> Vec<String> {
        let of_the_host = host_interfaces(cfg, &self.primary);
        (cfg.interfaces.iter())
            .filter(|i| !of_the_host.contains(i.name.as_str()))
            .filter(|i| i.vni != 0 || connects_a_guest(&i.name))
            .map(|i| i.name.clone())
            .collect()
    }

    /// Every port that was a guest's, for the next agent on this host.
    pub fn known_guests(&self) -> &BTreeSet<String> {
        &self.guests.known
    }

    pub fn closed_ports(&self) -> impl Iterator<Item = &String> {
        let coming = self.coming_links();
        (self.closed_ingress.keys()).filter(move |name| !coming.contains(*name))
    }
}

/// Move the entries of `map` whose name has changed. Two may have swapped.
pub(crate) fn rename<T>(
    map: &mut BTreeMap<String, T>,
    names: &HashMap<String, String>,
    follow: impl Fn(&mut T, &str),
) {
    let moved: Vec<(&String, T)> = (names.iter())
        .filter_map(|(before, now)| Some((now, map.remove(before)?)))
        .collect();
    for (now, mut entry) in moved {
        follow(&mut entry, now);
        map.insert(now.clone(), entry);
    }
}

/// A guard that the agent and [`crate::link_watch`] share.
pub type SharedGuard = Arc<Mutex<Guard>>;

pub fn lock(guard: &SharedGuard) -> MutexGuard<'_, Guard> {
    guard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Load what closes a port, so that it takes no time later. Returns whether it is
/// loaded; it is not while there is no port to close. If another thread is at it, this
/// waits for that.
///
/// Best before the agent is ready: the object has many per-CPU maps, and while they
/// are made, the kernel may lack such memory for a device that comes up. Its IPv6
/// addresses then have no route to their network.
pub fn prepare(guard: &SharedGuard) -> Result<bool> {
    let loading = lock(guard).loading.clone();
    let _turn = loading.lock().unwrap_or_else(PoisonError::into_inner);
    {
        let mut guard = lock(guard);
        if guard.guests.close || guard.ebpf.is_some() {
            load(guard.ebpf()?, &[CLOSED_PROGRAM, TC_PROGRAM])?;
            return Ok(true);
        }
        if guard.links.is_empty() {
            return Ok(false);
        }
    }
    // The firewall may be at work already, and does not wait for this.
    let loaded = small_object().and_then(|mut ebpf| {
        load(&mut ebpf, &[CLOSED_PROGRAM, TC_PROGRAM])?;
        release_maps(&mut ebpf);
        Ok(ebpf)
    });
    lock(guard).ebpf.get_or_insert(loaded?);
    Ok(true)
}

/// Close the ports that no hook filters, as [`Guard::close_guests`] does, but let the
/// firewall have the guard in between.
pub fn close_new_ports(guard: &SharedGuard) -> Result<()> {
    let open = lock(guard).open_ports()?;
    let close = |name: String| {
        let closed = lock(guard).close(&name);
        // Whoever waits for a lock gets it only if it is free for a moment.
        std::thread::sleep(TURN);
        closed.err()
    };
    in_one(open.into_iter().filter_map(close))
}

/// One error that names them all.
fn in_one(errors: impl Iterator<Item = anyhow::Error>) -> Result<()> {
    let errors: Vec<String> = errors.map(|error| format!("{error:#}")).collect();
    ensure!(errors.is_empty(), "could not close {}", errors.join("; "));
    Ok(())
}

fn release_maps(ebpf: &mut Ebpf) {
    let unused: Vec<String> = (ebpf.maps())
        .map(|(name, _)| name.to_owned())
        .filter(|name| !RECOVERY_MAPS.contains(&name.as_str()))
        .collect();
    for name in unused {
        ebpf.take_map(&name);
    }
}

/// The object with its large tables cut down: nothing here uses them.
fn small_object() -> Result<Ebpf> {
    super::bump_memlock_rlimit();
    let object = crate::btf::kernel_object(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/velstra"
    )))?;
    let mut loader = aya::EbpfLoader::new();
    for (name, _) in crate::state_tables::Sizing::for_connections(1).maps() {
        loader.map_max_entries(name, 1);
    }
    crate::spb::size_maps(&mut loader, None);
    loader.load(&object).context("loading the eBPF object")
}

/// What protects the host before there is a configuration, and later the ports
/// of new guests until the firewall knows them.
///
/// Hooks of the agent before stay as they are, with two exceptions. If it was
/// interrupted during an update, its programs refuse everything, and an uplink
/// under them would keep the host from its controller: such an uplink gets the
/// recovery filter. And guests' ports without a hook are closed.
pub struct Guard {
    ebpf: Option<Ebpf>,
    /// Held by whoever makes `ebpf` in [`prepare`], before the lock of the guard.
    loading: Arc<Mutex<()>>,
    mode: AttachMode,
    persist: Option<Persist>,
    guests: GuestPorts,
    /// Links of the configuration that may come at any time (see
    /// [`super::single_link`]). Each is closed until its rules are in force.
    links: BTreeSet<String>,
    primary: Vec<String>,
    ingress: BTreeMap<String, Ingress>,
    egress: BTreeMap<String, Egress>,
    /// The devices (by index) that the firewall has a hook on.
    hooked: HashSet<u32>,
    /// The ports that could not be filtered and are down for that, with the index
    /// of the device.
    down: BTreeMap<String, u32>,
    /// Whether an uplink runs the recovery filter.
    is_recovering: bool,
}

impl Guard {
    /// Whether what closes a port is loaded.
    pub(super) fn closes(&self) -> bool {
        self.ebpf.is_some()
    }

    pub fn new(
        mode: AttachMode,
        persist: Option<Persist>,
        guests: GuestPorts,
        primary: &[String],
    ) -> Self {
        Self {
            ebpf: None,
            loading: Arc::default(),
            mode,
            persist,
            guests,
            links: BTreeSet::new(),
            primary: primary.to_vec(),
            ingress: BTreeMap::new(),
            egress: BTreeMap::new(),
            hooked: HashSet::new(),
            down: BTreeMap::new(),
            is_recovering: false,
        }
    }

    /// Put the pins of the agent before in order, and with a controller give the
    /// host its uplinks back, as far as `plan` says.
    /// A local configuration needs no way to the host: it is there already.
    pub fn take_stock(&mut self, plan: &recovery::Plan) -> Result<()> {
        let Some(persist) = self.persist.clone() else {
            return Ok(());
        };
        persist.follow_devices()?;
        if !self.guests.close {
            return persist.sweep_unused_generations();
        }
        // One that is up, or a new device with the name, is no business of ours.
        for (name, ifindex) in persist.taken_down()? {
            if if_nametoindex(&name).is_ok_and(|now| now == ifindex) && link_is_down(&name) {
                self.down.insert(name, ifindex);
            } else {
                persist.forget_down(&name, ifindex)?;
            }
        }
        for hook in persist.cut_off_hooks(RECOVERY_PROGRAM)? {
            if self.is_a_guests(&hook.iface) {
                info!("{}: closed since an interrupted update", hook.iface);
                continue;
            }
            self.recover(&hook, plan)
                .with_context(|| format!("giving {} back to the host", hook.iface))?;
            warn!(
                "{}: the agent before was interrupted during an update; until a configuration \
                 is in force it lets in only {plan}. If the way to the controllers needs a \
                 routing protocol, name it in --recovery-allow",
                hook.iface
            );
        }
        persist.sweep_unused_generations()
    }

    fn is_a_guests(&self, name: &str) -> bool {
        !self.primary.iter().any(|primary| primary == name)
            && (self.guests.contains(name) || connects_a_guest(name))
    }

    /// Let in one more source, of a controller for example.
    pub fn admit(&mut self, allowed: &Allowed) -> Result<()> {
        let mut table: LpmTrie<_, [u8; 20], u32> = LpmTrie::try_from(
            self.ebpf()?
                .map_mut(RECOVERY_SOURCES)
                .ok_or_else(|| anyhow!("{RECOVERY_SOURCES} map missing"))?,
        )?;
        for (bits, key) in allowed.entries() {
            table
                .insert(&Key::new(bits, key), 1, 0)
                .with_context(|| format!("letting in {allowed}"))?;
        }
        Ok(())
    }

    pub fn is_recovering(&self) -> bool {
        self.is_recovering
    }

    fn recover(&mut self, hook: &PinnedHook, plan: &recovery::Plan) -> Result<()> {
        match hook.role {
            LinkRole::Xdp(mode) => {
                // Taking it off could leave the host without a way to its
                // controller: a hook above keeps a generic one from going on.
                if mode == XdpModeName::Driver
                    && let Some(reason) = crate::native_xdp::unfit(&hook.iface)
                {
                    warn!(
                        "{}: until a configuration is in force its filter may not see every \
                         frame: {reason}",
                        hook.iface
                    );
                }
                for allowed in &plan.allowed {
                    self.admit(allowed)?;
                }
                let ebpf = self.ebpf()?;
                program_link_layer(ebpf, &hook.iface, hook.facts.ifindex)?;
                load(ebpf, &[RECOVERY_PROGRAM])?;
                let program: &mut Xdp = ebpf
                    .program_mut(RECOVERY_PROGRAM)
                    .ok_or_else(|| anyhow!("missing {RECOVERY_PROGRAM}"))?
                    .try_into()?;
                swap_pinned::<XdpLink>(&hook.path, hook.facts.ifindex, |link, _| {
                    let id = program.attach_to_link(link)?;
                    Ok(program.take_link(id)?)
                })?;
                self.is_recovering = true;
            }
            // What the host sends is its own.
            LinkRole::Egress => crate::persist::remove_pin(&hook.path)?,
            LinkRole::Bum | LinkRole::SegmentMark | LinkRole::SegmentEgress | LinkRole::Card => {}
        }
        Ok(())
    }

    /// Whether the port `name` is to have a hook as soon as it is there.
    fn is_watched(&self, name: &str) -> bool {
        let is_a_guests = self.guests.close && self.guests.contains(name);
        self.links.contains(name) || (is_a_guests && !self.primary.iter().any(|p| p == name))
    }

    /// Free the maps of this guard. What closes a port uses none, and a start that
    /// fails needs only those of the recovery filter.
    pub(super) fn release_maps(&mut self) {
        if let Some(ebpf) = &mut self.ebpf {
            release_maps(ebpf);
        }
    }

    /// The device with this index is gone. Another one may get it.
    pub fn forget_device(&mut self, ifindex: u32) {
        self.hooked.remove(&ifindex);
    }

    /// The firewall did not start, and its hooks are gone with it, except pinned
    /// ones. Those of ports that were closed before are among them.
    pub fn close_guests_again(&mut self) -> Result<()> {
        self.hooked.clear();
        self.close_guests()
    }

    /// Close the ports of guests that no hook filters. Call it again when there may be
    /// new ones.
    pub fn close_guests(&mut self) -> Result<()> {
        let open = self.open_ports()?;
        in_one(open.iter().filter_map(|name| self.close(name).err()))
    }

    /// Whether `name` is there, and is to be closed.
    fn is_open(&self, name: &str) -> bool {
        let is_closed = self.ingress.contains_key(name) && self.egress.contains_key(name);
        self.is_watched(name)
            && !is_closed
            && !is_gone(name)
            && !(self.links.contains(name) && needs_an_order(name))
            && !if_nametoindex(name).is_ok_and(|index| self.hooked.contains(&index))
    }

    /// The ports of guests and the single links that no hook filters.
    fn open_ports(&mut self) -> Result<Vec<String>> {
        if !self.guests.close && (self.links.is_empty() || self.ebpf.is_none()) {
            return Ok(Vec::new());
        }
        retain_current_ingress(&mut self.ingress);
        retain_current(&mut self.egress);
        let mut open = kernel_interfaces()?;
        open.retain(|name| self.is_open(name));
        if open.is_empty() {
            return Ok(open);
        }
        if let Some(persist) = &self.persist {
            persist.follow_devices()?;
            let pinned: HashSet<String> = (persist.hooks()?.into_iter())
                .filter(|hook| matches!(hook.role, LinkRole::Xdp(_)))
                .map(|hook| hook.iface)
                .filter(|name| !self.ingress.contains_key(name))
                .collect();
            open.retain(|name| !pinned.contains(name));
        }
        Ok(open)
    }

    /// Close `name`, unless it has a hook by now.
    pub(super) fn close(&mut self, name: &str) -> Result<()> {
        if !self.is_open(name) || (!self.guests.close && self.ebpf.is_none()) {
            return Ok(());
        }
        let (mode, persist, anyway) = (self.mode, self.persist.clone(), !self.guests.close);
        let mut hooks = Hooks {
            ingress: self.ingress.remove(name),
            egress: self.egress.remove(name),
            ..Hooks::default()
        };
        let closed = self
            .ebpf()
            .and_then(|ebpf| close(ebpf, name, mode, persist.as_ref(), &mut hooks, anyway));
        // A link of the configuration keeps the way it has to its peer.
        if hooks.ingress.is_none() && self.guests.close {
            match take_down(name, self.persist.as_ref()) {
                Ok(index) => self
                    .down
                    .extend(index.map(|index| (name.to_owned(), index))),
                Err(error) => error!("{name} is open: {error:#}"),
            }
        }
        // All that this guard attaches is closed.
        (self.ingress).extend(hooks.ingress.map(|hook| (name.to_owned(), hook)));
        (self.egress).extend(hooks.egress.map(|hook| (name.to_owned(), hook)));
        let closed = match closed {
            Ok(()) if self.links.contains(name) => {
                info!("{name}: closed until its rules are in force");
                Ok(())
            }
            Ok(()) => {
                info!("{name}: closed until there is a configuration");
                Ok(())
            }
            Err(_) if is_gone(name) => Ok(()),
            Err(error) => Err(error.context(name.to_owned())),
        };
        let both: HashSet<String> = (self.ingress.keys())
            .filter(|name| self.egress.contains_key(*name))
            .cloned()
            .collect();
        self.bring_up(|name| both.contains(name));
        closed
    }

    /// The ports that are down because nothing can filter them.
    pub(super) fn taken_down(&self) -> BTreeSet<String> {
        self.down.keys().cloned().collect()
    }

    fn forget_down(&self, name: &str, ifindex: u32) {
        if let Some(Err(error)) = (self.persist.as_ref()).map(|p| p.forget_down(name, ifindex)) {
            warn!("{error:#}");
        }
    }

    /// Bring the ports up again that have their hooks now.
    fn bring_up(&mut self, is_filtered: impl Fn(&str) -> bool) {
        let is_current =
            |name: &str, index: u32| if_nametoindex(name).is_ok_and(|now| now == index);
        let gone: Vec<String> = (self.down.iter())
            .filter(|(name, index)| !is_current(name, **index))
            .map(|(name, _)| name.clone())
            .collect();
        for name in gone {
            if let Some(index) = self.down.remove(&name) {
                self.forget_down(&name, index);
            }
        }
        let ready: Vec<String> = (self.down.keys())
            .filter(|name| is_filtered(name))
            .cloned()
            .collect();
        for name in ready {
            match set_link_up(&name) {
                Ok(()) => {
                    info!("{name} is filtered and up again");
                    if let Some(index) = self.down.remove(&name) {
                        self.forget_down(&name, index);
                    }
                }
                Err(error) => error!("{name} stays down: {error:#}"),
            }
        }
    }

    /// The hooks of the closed ports, for the firewall to take over.
    pub(super) fn take_closed(&mut self) -> (BTreeMap<String, Ingress>, BTreeMap<String, Egress>) {
        (
            std::mem::take(&mut self.ingress),
            std::mem::take(&mut self.egress),
        )
    }

    pub(super) fn persist(&self) -> Option<&Persist> {
        self.persist.as_ref()
    }

    pub fn guests(&self) -> &GuestPorts {
        &self.guests
    }

    fn ebpf(&mut self) -> Result<&mut Ebpf> {
        if self.ebpf.is_none() {
            self.ebpf = Some(small_object()?);
        }
        Ok(self.ebpf.as_mut().expect("just loaded"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> RuntimeConfig {
        let file =
            std::env::temp_dir().join(format!("velstra-closed-{:?}", std::thread::current().id()));
        std::fs::write(&file, text).unwrap();
        let config = velstra_config::load_file(&file).unwrap();
        std::fs::remove_file(file).unwrap();
        config
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn closed(guests: &GuestPorts, cfg: &RuntimeConfig, present: &[&str]) -> Vec<String> {
        guests.without_policy(cfg, &names(&["eth0"]), &names(present), |_| false)
    }

    const NAMED: &str = r#"
        [[policy]]
        id = 7
        [[interface]]
        name = "tap-named"
        policy = 7
    "#;

    #[test]
    fn a_known_port_without_a_policy_is_closed_and_the_hosts_are_not() {
        let guests = GuestPorts {
            close: true,
            known: ["tap-named", "tap-lost", "eth0", "lo"]
                .map(String::from)
                .into(),
            ..Default::default()
        };
        let present = ["lo", "eth0", "eth1", "tap-named", "tap-lost", "tap-foreign"];
        let cfg = config(NAMED);
        assert_eq!(closed(&guests, &cfg, &present), ["tap-lost"]);
        // A fabric that knows the host and none of its ports yet.
        let empty = RuntimeConfig::passthrough();
        assert_eq!(closed(&guests, &empty, &present), ["tap-named", "tap-lost"]);
        let local = GuestPorts {
            close: false,
            ..guests
        };
        assert!(closed(&local, &empty, &present).is_empty());
    }

    #[test]
    fn a_reserved_name_is_closed_until_the_configuration_has_it() {
        let guests = GuestPorts {
            reserved: Some("tap".into()),
            policy: Some(7),
            close: true,
            ..Default::default()
        };
        let present = ["eth0", "tap-named", "tap-new", "dummy0"];
        assert_eq!(closed(&guests, &config(NAMED), &present), ["tap-new"]);
    }

    #[test]
    fn entries_swap_names() {
        let mut map = BTreeMap::from([("a".to_string(), 1), ("b".into(), 2), ("c".into(), 3)]);
        let names = HashMap::from([("a".to_string(), "b".to_string()), ("b".into(), "a".into())]);
        rename(&mut map, &names, |_, _| {});
        assert_eq!(Vec::from_iter(map.into_values()), [2, 1, 3]);
    }

    #[test]
    fn a_port_with_the_prefix_needs_a_policy_that_exists() {
        let guests = |policy, close| GuestPorts {
            prefix: Some("tap".into()),
            policy,
            close,
            ..Default::default()
        };
        let (cfg, present) = (config(NAMED), ["eth0", "tap-named", "tap-new"]);
        assert_eq!(closed(&guests(None, true), &cfg, &present), ["tap-new"]);
        assert_eq!(closed(&guests(Some(9), true), &cfg, &present), ["tap-new"]);
        assert!(closed(&guests(Some(7), true), &cfg, &present).is_empty());
        assert_eq!(guests(None, false).policy_of_unnamed(&cfg), Some(0));
        assert_eq!(guests(Some(9), false).policy_of_unnamed(&cfg), Some(9));
    }

    #[test]
    fn the_kind_of_a_device_tells_a_guests_port_from_an_interface_of_the_host() {
        let root = std::env::temp_dir().join(format!("velstra-kind-{}", std::process::id()));
        let device = |name: &str, files: &[(&str, &str)]| {
            let path = root.join(name);
            std::fs::create_dir_all(&path).unwrap();
            for (file, text) in files {
                std::fs::write(path.join(file), text).unwrap();
            }
            kind_connects_a_guest(&path)
        };
        let own = |index| {
            [
                ("ifindex", index),
                ("iflink", index),
                ("uevent", "INTERFACE=x\n"),
            ]
        };
        assert!(!device("card", &own("2\n")));
        assert!(!device("dummy", &own("3\n")));
        assert!(device(
            "veth",
            &[("ifindex", "4\n"), ("iflink", "5\n"), ("uevent", "")]
        ));
        let vlan = [
            ("ifindex", "6\n"),
            ("iflink", "2\n"),
            ("uevent", "DEVTYPE=vlan\n"),
        ];
        assert!(!device("vlan", &vlan));
        assert!(!device("bridge", &[("ifindex", "7\n"), ("iflink", "7\n")]));
        assert!(device(
            "tap",
            &[("tun_flags", "0x1002\n"), ("ifindex", "8\n")]
        ));
        assert!(!device("gone", &[]));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_a_link_without_others_is_closed_before_the_rest_is_looked_at() {
        let root = std::env::temp_dir().join(format!("velstra-alone-{}", std::process::id()));
        let device = |name: &str, uevent: &str, beside: &[&str]| {
            let path = root.join(name);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("uevent"), uevent).unwrap();
            for name in beside {
                std::fs::create_dir(path.join(name)).unwrap();
            }
            stands_alone(&path)
        };
        assert!(device("tun", "INTERFACE=x\n", &[]));
        assert!(device("ppp", "DEVTYPE=ppp\nINTERFACE=x\n", &["queues"]));
        assert!(device("wg", "DEVTYPE=wireguard\n", &[]));
        assert!(!device("bond", "DEVTYPE=bond\n", &[]));
        assert!(!device("vlan", "DEVTYPE=vlan\n", &[]));
        assert!(!device("team", "INTERFACE=x\n", &["lower_eth0"]));
        assert!(!device("member", "INTERFACE=x\n", &["upper_bond0"]));
        assert!(!device("card", "INTERFACE=x\n", &["device"]));
        assert!(!stands_alone(&root.join("gone")));
        std::fs::remove_dir_all(root).unwrap();
    }
}

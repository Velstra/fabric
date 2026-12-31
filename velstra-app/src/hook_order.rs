//! Attaching the XDP program to an interface below one that has it already.
//!
//! The kernel refuses that: a VLAN that got its zone first would keep the
//! interface below it unfiltered. So the hooks above come off, the one below
//! goes on, and then those above again, from the bottom up. Meanwhile
//! [`PROGRAM`] drops what these interfaces receive, at the TC ingress hook. It
//! is a filter and not a link: if the agent dies in between, it stays, and the
//! next agent takes it away once the hooks are on.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result, anyhow, bail};
use aya::{
    Ebpf,
    programs::{
        ProgramError, SchedClassifier, Xdp, XdpMode,
        tc::{
            NlOptions, TcAttachOptions, TcAttachType, TcError, TcHandle, qdisc_add_clsact,
            qdisc_detach_program,
        },
        xdp::XdpLink,
    },
};
use log::{info, warn};

use crate::{
    firewall::{AttachMode, InterfaceLink, attach_with_fallback, xdp_mode_of},
    link_index::if_nametoindex,
    native_xdp::is_empty_bond,
    persist::Persist,
    port_numbers::KernelPortNumbers,
    xdp_devices,
};

mod cards;

pub const PROGRAM: &str = "velstra_hold";

/// Before what shapes or redirects at the same hook, and beside the HA guard,
/// which has the same priority and handle 1.
const PRIORITY: u16 = 1;
const HANDLE: TcHandle = TcHandle::new(0, 2);

/// What outlives a single attempt to attach.
#[derive(Default)]
pub struct HookOrder {
    /// Interfaces [`PROGRAM`] is on, and whether they had a hook before.
    closed: BTreeMap<String, bool>,
    /// Interfaces that could not be hooked with those above taken off, and which
    /// those were. Trying again would only interrupt them again.
    given_up: BTreeMap<String, Vec<String>>,
    pub cards: cards::Cards,
    /// Bonds that have generic mode because they had no member.
    without_member: BTreeSet<String>,
}

impl HookOrder {
    pub fn is_closed(&self, iface: &str) -> bool {
        self.closed.contains_key(iface)
    }

    /// Open what has its hook, in case that failed before. What is no longer to
    /// be hooked and never was is as it was before. One that had a hook stays
    /// closed.
    pub fn open_settled(&mut self, configured: &BTreeSet<String>, hooked: &dyn Fn(&str) -> bool) {
        self.closed.retain(|iface, had_hook| {
            !hooked(iface) && (*had_hook || configured.contains(iface)) || !opened(iface)
        });
    }

    /// Whether the bond `iface` has generic mode for no other reason than that it had
    /// no member, and has one now. Says so once.
    pub fn has_first_member(&mut self, iface: &str) -> bool {
        !is_empty_bond(iface) && self.without_member.remove(iface)
    }

    /// Open what an earlier agent left closed, except what this one has still to
    /// hook.
    pub fn open_after_start(&mut self, unhooked: &BTreeSet<String>) -> Result<()> {
        for iface in interfaces()? {
            if !unhooked.contains(&iface) && !opened(&iface) {
                self.closed.insert(iface, false);
            }
        }
        Ok(())
    }
}

pub struct Hooks<'a> {
    pub ebpf: &'a mut Ebpf,
    pub links: &'a mut BTreeMap<String, InterfaceLink<XdpLink>>,
    pub attached: &'a mut Vec<(String, XdpMode)>,
    /// The hooks of closed ports. One that is attached here is switched over.
    pub closed: &'a mut BTreeMap<String, (XdpMode, InterfaceLink<XdpLink>)>,
    pub order: &'a mut HookOrder,
    pub devices: &'a xdp_devices::Shared,
    pub numbers: &'a mut KernelPortNumbers,
    pub persist: Option<&'a Persist>,
    pub mode: AttachMode,
    /// The interfaces the configuration names.
    pub configured: BTreeSet<String>,
    /// Those that tunnel packets arrive on.
    pub tunnels: BTreeSet<String>,
    /// Those that belong to a tenant or have a guest behind them.
    pub guests: BTreeSet<String>,
}

impl Hooks<'_> {
    /// Attach the (loaded) program to `iface`.
    pub fn attach(&mut self, iface: &str) -> Result<XdpMode> {
        let result = self.attach_in_order(iface);
        if let Err(error) = &result {
            // The `hooks` query gives the whole reason, not only the last try's.
            xdp_devices::lock(self.devices).failed(iface, error)?;
        }
        result
    }

    /// Take the program off `iface` and attach it again, in the mode that is
    /// right now. What the interface receives in between is dropped, and goes on
    /// being dropped if it gets no program.
    pub fn attach_anew(&mut self, iface: &str) -> Result<XdpMode> {
        if !self.order.is_closed(iface) {
            self.close(iface)?;
        }
        self.detach(iface)?;
        self.attach(iface)
    }

    fn attach_in_order(&mut self, iface: &str) -> Result<XdpMode> {
        self.tell_devices();
        if self.links.get(iface).is_some_and(|l| l.is_current(iface))
            && let Some((_, mode)) = self.attached.iter().find(|(name, _)| name == iface)
        {
            // It came back together with one below it.
            return Ok(*mode);
        }
        if let Some(bond) = self.bond_above(iface) {
            // An earlier agent may have closed it, and the bond with it.
            self.open(iface);
            bail!("{iface} is a member of {bond}, whose program runs on its members already");
        }
        // Before anything is interrupted for it.
        let modes = self.mode.candidates_on(iface)?;
        self.release_members(iface)?;
        self.uncover_for(iface, modes)?;
        self.cover_cards_first(iface)?;
        let refused = match self.attach_one(iface) {
            Ok(mode) => {
                self.order.given_up.remove(iface);
                // An earlier agent may have closed it.
                self.open(iface);
                return Ok(mode);
            }
            Err(error) => error,
        };
        let above = above(iface, &|name| self.is_hooked(name), &uppers)?;
        if above.is_empty() {
            return Err(refused);
        }
        if self.order.given_up.get(iface) == Some(&above) {
            // Those above have their hooks again.
            self.open_all(&[iface.to_owned()]);
            return Err(refused.context("not tried again until the interfaces above change"));
        }
        info!(
            "{iface}: attaching below {}; what they receive is dropped meanwhile",
            above.join(", ")
        );
        let all: Vec<String> = above.iter().cloned().chain([iface.to_owned()]).collect();
        let attached = self.attach_with_those_above_off(
            &above,
            &all,
            |hooks| hooks.attach_one(iface),
            |hooks| hooks.detach(iface),
        );
        match attached {
            Ok(mode) => {
                self.order.given_up.remove(iface);
                Ok(mode)
            }
            Err(error) => {
                self.order.given_up.insert(iface.to_owned(), above);
                Err(error)
            }
        }
    }

    /// An interface that became a member of the bond `iface` after it had a hook
    /// of its own would keep the bond out of native mode.
    fn release_members(&mut self, iface: &str) -> Result<()> {
        let members = linked(iface, "lower_")?;
        let left: Vec<String> = members
            .into_iter()
            .filter(|name| is_bond(iface) && self.is_hooked(name))
            .filter(|name| !self.configured.contains(name))
            .collect();
        if left.is_empty() {
            return Ok(());
        }
        if !self.order.is_closed(iface) {
            self.close(iface)?;
        }
        info!(
            "{iface}: taking the hooks off its members {}",
            left.join(", ")
        );
        left.iter().try_for_each(|name| self.detach(name))
    }

    /// Take off what is on `iface` in a mode that is not to be used now. The
    /// kernel takes no program in another mode beside it.
    fn release_other_mode(&mut self, iface: &str, modes: &[XdpMode]) -> Result<()> {
        let held = self.closed.get(iface).map(|(mode, _)| *mode);
        if !has_other_mode(iface, held, modes, self.persist)? {
            return Ok(());
        }
        info!("{iface}: its program changes the mode; what it receives is dropped meanwhile");
        if !self.order.is_closed(iface) {
            self.close(iface)?;
        }
        self.detach(iface)?;
        self.closed.remove(iface);
        Ok(())
    }

    /// `attach` something below the hooks of `above`, which come off for it.
    /// `closed` are those that receive nothing meanwhile. After an error `undo`
    /// takes away what may have been attached.
    fn attach_with_those_above_off<T>(
        &mut self,
        above: &[String],
        closed: &[String],
        attach: impl FnOnce(&mut Self) -> Result<T>,
        undo: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<T> {
        for name in closed {
            if !self.order.is_closed(name)
                && let Err(error) = self.close(name)
                && exists(name)
            {
                self.open_all(closed);
                return Err(error);
            }
        }
        // Pins of an earlier agent that this configuration has no use for go too.
        let wanted: Vec<&String> = above
            .iter()
            .filter(|name| self.links.contains_key(*name) || self.configured.contains(*name))
            .collect();
        for name in above.iter().rev() {
            self.detach(name)?;
        }
        let mut result = attach(self);
        for name in &wanted {
            if result.is_ok()
                && let Err(error) = self.attach_again(name)
            {
                result = Err(error);
            }
        }
        if result.is_err() {
            // Back to what it was.
            for name in wanted.iter().rev() {
                if let Err(error) = self.detach(name) {
                    warn!("{name}: {error:#}");
                }
            }
            if let Err(error) = undo(self) {
                warn!("{error:#}");
            }
            for name in &wanted {
                if let Err(error) = self.attach_again(name) {
                    warn!("{name}: dropping what it receives until it has its hook: {error:#}");
                }
            }
        }
        self.open_all(closed);
        result
    }

    /// One that went away meanwhile must not cost the others their hooks.
    fn attach_again(&mut self, iface: &str) -> Result<()> {
        match self.attach_one(iface) {
            Err(error) if exists(iface) => Err(error),
            _ => Ok(()),
        }
    }

    /// The natively hooked bond `iface` is a member of.
    fn bond_above(&self, iface: &str) -> Option<String> {
        let native = |name: &str| {
            self.attached
                .iter()
                .any(|(attached, mode)| attached == name && !matches!(mode, XdpMode::Skb))
        };
        uppers(iface)
            .into_iter()
            .flatten()
            .find(|name| native(name) && is_bond(name))
    }

    fn is_hooked(&self, name: &str) -> bool {
        self.links.contains_key(name)
            // A closed port is not taken off: nothing else keeps it closed.
            || (!self.closed.contains_key(name)
                && self.pins(name).is_ok_and(|pins| !pins.is_empty()))
    }

    fn pins(&self, name: &str) -> Result<Vec<std::path::PathBuf>> {
        let Some(persist) = self.persist else {
            return Ok(Vec::new());
        };
        let pins = persist.xdp_pins(name)?;
        Ok(pins.into_iter().map(|(_, path)| path).collect())
    }

    fn attach_one(&mut self, iface: &str) -> Result<XdpMode> {
        let has_no_member = is_empty_bond(iface);
        let modes = self.mode.candidates_on(iface)?;
        self.release_other_mode(iface, modes)?;
        let program: &mut Xdp = self
            .ebpf
            .program_mut("velstra")
            .ok_or_else(|| anyhow!("eBPF object has no `velstra` program"))?
            .try_into()?;
        // Written down before the first packet reaches the program, and before what
        // keeps the interface closed is taken.
        xdp_devices::lock(self.devices).attaching(iface)?;
        let held = self.closed.remove(iface);
        let (mode, link) = attach_with_fallback(
            program,
            iface,
            modes,
            self.persist,
            held,
            Some(&mut *self.numbers),
        )
        .or_else(|error| {
            xdp_devices::lock(self.devices).failed(iface, &error)?;
            Err(error)
        })?;
        if self.mode == AttachMode::Auto && has_no_member && matches!(mode, XdpMode::Skb) {
            self.order.without_member.insert(iface.to_owned());
        } else {
            self.order.without_member.remove(iface);
        }
        self.links.insert(iface.to_owned(), link);
        self.attached.retain(|(name, _)| name != iface);
        self.attached.push((iface.to_owned(), mode));
        let is_native = !matches!(mode, XdpMode::Skb);
        if let Err(error) = xdp_devices::lock(self.devices).attached(iface, is_native) {
            // Another interface can be the reason. The hook stays, and the next
            // write of the table makes up for it.
            warn!("{iface}: {error:#}");
        }
        if self.mode == AttachMode::Auto
            && let Some(reason) = crate::native_xdp::unfit(iface)
        {
            warn!("{iface} has generic XDP mode, not the native one: {reason}");
        }
        Ok(mode)
    }

    fn detach(&mut self, iface: &str) -> Result<()> {
        // Before the link goes, which removes its pin.
        detach_pins(iface, self.persist)?;
        self.links.remove(iface);
        self.attached.retain(|(name, _)| name != iface);
        xdp_devices::lock(self.devices).detached(iface)
    }

    fn close(&mut self, iface: &str) -> Result<()> {
        hold(self.ebpf, iface)?;
        let had_hook = self.is_hooked(iface) || self.closed.contains_key(iface);
        self.order.closed.insert(iface.to_owned(), had_hook);
        Ok(())
    }

    fn open(&mut self, iface: &str) {
        if opened(iface) {
            self.order.closed.remove(iface);
        } else {
            self.order.closed.insert(iface.to_owned(), true);
        }
    }

    /// Open those that are closed, except what lost a hook it is to have.
    fn open_all(&mut self, ifaces: &[String]) {
        for iface in ifaces.iter().rev() {
            let Some(&had_hook) = self.order.closed.get(iface) else {
                continue;
            };
            if self.is_hooked(iface) || !had_hook || !self.configured.contains(iface) {
                self.open(iface);
            }
        }
    }
}

/// Drop what `iface` receives until it is [`opened`], also if the agent ends.
pub fn hold(ebpf: &mut Ebpf, iface: &str) -> Result<()> {
    // One that is there already is as good.
    let _ = qdisc_add_clsact(iface);
    let program: &mut SchedClassifier = ebpf
        .program_mut(PROGRAM)
        .ok_or_else(|| anyhow!("eBPF object has no `{PROGRAM}` program"))?
        .try_into()?;
    if program.fd().is_err() {
        program
            .load()
            .with_context(|| format!("loading {PROGRAM}"))?;
    }
    let options = NlOptions {
        priority: PRIORITY,
        handle: HANDLE,
        ..NlOptions::default()
    };
    let options = TcAttachOptions::Netlink(options);
    match program.attach_with_options(iface, TcAttachType::Ingress, options) {
        // Dropped, it would take the filter away with the agent.
        Ok(id) => std::mem::forget(program.take_link(id)?),
        // Still there from an earlier agent.
        Err(ProgramError::TcError(TcError::NetlinkError(error)))
            if error.raw_os_error() == Some(libc::EEXIST) => {}
        Err(error) => return Err(error).with_context(|| format!("closing {iface}")),
    }
    Ok(())
}

/// Whether a program is on `iface` in a mode that is not one of `modes`: `held`
/// by this agent, or pinned.
pub fn has_other_mode(
    iface: &str,
    held: Option<XdpMode>,
    modes: &[XdpMode],
    persist: Option<&Persist>,
) -> Result<bool> {
    let pins = match persist {
        Some(persist) => persist.xdp_pins(iface)?,
        None => Vec::new(),
    };
    let pinned = pins.into_iter().map(|(name, _)| xdp_mode_of(name));
    Ok(is_other_mode(pinned.chain(held), modes))
}

fn is_other_mode(mut present: impl Iterator<Item = XdpMode>, modes: &[XdpMode]) -> bool {
    present.any(|mode| !modes.contains(&mode))
}

/// Take the pinned programs off `iface` at once, not when the kernel gets to it.
pub fn detach_pins(iface: &str, persist: Option<&Persist>) -> Result<()> {
    if let Some(persist) = persist
        && let Ok(index) = if_nametoindex(iface)
    {
        for (_, pin) in persist.xdp_pins(iface)? {
            crate::persist::detach_pinned(&pin, index)?;
        }
    }
    Ok(())
}

pub fn opened(iface: &str) -> bool {
    open(iface)
        .inspect_err(|error| warn!("{error:#}; trying again"))
        .is_ok()
}

fn open(iface: &str) -> Result<()> {
    match qdisc_detach_program(iface, TcAttachType::Ingress, PROGRAM) {
        Ok(()) => info!("{iface}: open again"),
        Err(TcError::IoError(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
        // Without a clsact qdisc, or without the interface, there is no filter.
        Err(TcError::NetlinkError(error))
            if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENODEV)) => {}
        Err(error) if !exists(iface) => warn!("{iface} went away: {error}"),
        Err(error) => return Err(error).with_context(|| format!("opening {iface} again")),
    }
    Ok(())
}

fn is_bond(iface: &str) -> bool {
    Path::new("/sys/class/net")
        .join(iface)
        .join("bonding")
        .exists()
}

fn exists(iface: &str) -> bool {
    Path::new("/sys/class/net").join(iface).exists()
}

/// The interfaces the kernel has now.
pub fn interfaces() -> Result<Vec<String>> {
    interfaces_in(Path::new("/sys/class/net")).context("listing the interfaces")
}

/// The bonding driver has a file among them, `bonding_masters`.
fn interfaces_in(path: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            found.extend(entry.file_name().into_string());
        }
    }
    Ok(found)
}

/// Lower interfaces first, so that none has to be attached below another.
pub fn sort<T>(ifaces: &mut [T], name: impl Fn(&T) -> &str) {
    ifaces.sort_by_cached_key(|iface| depth(name(iface), 0));
}

fn depth(iface: &str, above: usize) -> usize {
    // Interfaces are not stacked deeper than this; a loop ends here as well.
    const DEEPEST: usize = 8;
    if above == DEEPEST {
        return above;
    }
    linked(iface, "lower_")
        .unwrap_or_default()
        .iter()
        .map(|lower| depth(lower, above + 1))
        .max()
        .unwrap_or(above)
}

fn uppers(iface: &str) -> Result<BTreeSet<String>> {
    linked(iface, "upper_")
}

/// The interfaces the kernel calls `upper_` or `lower_` of `iface`.
pub fn linked(iface: &str, prefix: &str) -> Result<BTreeSet<String>> {
    linked_at(&Path::new("/sys/class/net").join(iface), prefix)
}

/// [`linked`], for the interface with this directory.
pub fn linked_at(path: &Path, prefix: &str) -> Result<BTreeSet<String>> {
    let read = || -> std::io::Result<BTreeSet<String>> {
        let mut found = BTreeSet::new();
        for entry in std::fs::read_dir(path)? {
            if let Some(name) = entry?
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(prefix))
            {
                found.insert(name.to_owned());
            }
        }
        Ok(found)
    };
    match read() {
        Ok(found) => Ok(found),
        Err(_) if !path.exists() => Ok(BTreeSet::new()),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// The hooked interfaces that keep the kernel from attaching to `iface`, each
/// before those above it. An interface without a hook hides those above it.
fn above(
    iface: &str,
    hooked: &dyn Fn(&str) -> bool,
    uppers: &dyn Fn(&str) -> Result<BTreeSet<String>>,
) -> Result<Vec<String>> {
    fn visit(
        iface: &str,
        hooked: &dyn Fn(&str) -> bool,
        uppers: &dyn Fn(&str) -> Result<BTreeSet<String>>,
        seen: &mut BTreeSet<String>,
        found: &mut Vec<String>,
    ) -> Result<()> {
        for name in uppers(iface)? {
            if hooked(&name) && seen.insert(name.clone()) {
                visit(&name, hooked, uppers, seen, found)?;
                found.push(name);
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    visit(iface, hooked, uppers, &mut BTreeSet::new(), &mut found)?;
    found.reverse();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_among_the_interfaces_is_none() {
        let root = std::env::temp_dir().join(format!("velstra-links-{}", std::process::id()));
        let devices = root.join("devices");
        let class = root.join("class");
        std::fs::create_dir_all(devices.join("bond0")).unwrap();
        std::fs::create_dir_all(&class).unwrap();
        // The kernel shows an interface as a link to its directory.
        std::os::unix::fs::symlink(devices.join("bond0"), class.join("bond0")).unwrap();
        std::fs::write(class.join("bonding_masters"), "bond0\n").unwrap();
        let found = interfaces_in(&class);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(found.unwrap(), ["bond0"]);
    }

    #[test]
    fn a_program_in_a_mode_not_to_be_used_comes_off() {
        use XdpMode::{Driver, Skb};
        let is_other = |present: &[XdpMode], modes| is_other_mode(present.iter().copied(), modes);
        // A card that does not run a native program for every frame.
        assert!(is_other(&[Driver], &[Skb]));
        assert!(is_other(&[Skb, Driver], &[Skb]));
        // Any other: what an earlier agent pinned is taken over in place.
        assert!(!is_other(&[Driver], &[Driver, Skb]));
        assert!(!is_other(&[Skb], &[Driver, Skb]));
        assert!(!is_other(&[], &[Skb]));
    }

    fn of(iface: &str, hooked: &[&str]) -> Vec<String> {
        let uppers = |name: &str| {
            let above: &[&str] = match name {
                "eth0" => &["bond0"],
                "bond0" => &["br0", "bond0.20"],
                "bond0.20" => &["br0"],
                "br0" => &["br0.30"],
                _ => &[],
            };
            Ok(above.iter().map(|name| name.to_string()).collect())
        };
        above(iface, &|name| hooked.contains(&name), &uppers).unwrap()
    }

    #[test]
    fn what_is_above_comes_bottom_up() {
        assert_eq!(of("bond0", &["bond0.20"]), ["bond0.20"]);
        assert_eq!(
            of("bond0", &["br0", "bond0.20", "br0.30"]),
            ["bond0.20", "br0", "br0.30"]
        );
        assert_eq!(of("br0.30", &["br0"]), Vec::<String>::new());
    }

    #[test]
    fn an_interface_without_a_hook_hides_those_above_it() {
        assert_eq!(of("eth0", &["bond0.20"]), Vec::<String>::new());
        assert_eq!(of("bond0", &["br0.30"]), Vec::<String>::new());
    }
}

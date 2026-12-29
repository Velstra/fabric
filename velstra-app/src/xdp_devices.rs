//! Which device the XDP program may run on, and for which interface.
//!
//! Attached natively to a bond, the kernel runs the program on the members of
//! the bond and names the member as the incoming interface. The data plane asks
//! [`MAP`] which interface that stands for and drops what it finds nothing for.
//! So an interface and its members are written here before the program is
//! attached, and a thread follows the members for as long as the agent runs.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use aya::{
    Ebpf,
    maps::{HashMap, Map, MapData, MapError},
};
use log::{error, info, warn};

use crate::{
    link_index::{if_nametoindex, interface_missing},
    persist::interface_name,
};

pub const MAP: &str = "XDP_DEVICES";
pub const TAGS: &str = "TAGS_SEEN";
pub const CHECKSUMS: &str = "CHECKSUMS";

pub mod checksums;
mod features;

/// How long to wait before something that failed is tried again, and at least
/// between two looks at the VLAN tags.
const INTERVAL: Duration = Duration::from_secs(1);

/// What the program runs on, by interface index.
type Table = BTreeMap<u32, u32>;

/// How far the program is on an interface.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hook {
    /// About to be attached, natively if that works.
    Trying,
    Generic,
    Native,
}

/// An interface and the devices below it, by index.
#[derive(Clone, Default)]
struct Seen {
    index: Option<u32>,
    members: BTreeSet<u32>,
    /// `None` if the kernel did not say. A device stays what it is, and asking waits
    /// for changes of interfaces, so it is asked once for each index.
    is_veth: Option<bool>,
}

impl Seen {
    /// What is known already, if this is still the same device.
    fn or_known(mut self, iface: &str, before: Option<&Seen>) -> Self {
        self.is_veth = before
            .filter(|before| before.index == self.index)
            .and_then(|before| before.is_veth)
            .or_else(|| checksums::is_veth(iface).ok())
            // The name may belong to another device by now, whose answer this is.
            .filter(|_| index(iface).is_ok_and(|now| now == self.index));
        self
    }
}

pub struct XdpDevices {
    map: HashMap<MapData, u32, u32>,
    hooked: BTreeMap<String, (Hook, Seen)>,
    written: Table,
    /// Something changed since [`warn_about_tags`] looked.
    tags_due: bool,
    /// What [`warn_about_tags`] has said already, with the interface.
    warned: BTreeSet<(String, String)>,
    /// Whether the program misses the tags of VLANs above an interface, as last
    /// looked at. Asking the driver waits for changes of interfaces.
    misses_tags: BTreeMap<String, bool>,
    /// The answers of [`misses_tags`] that `egress_vlans.rs` has acted on.
    acted_on: BTreeMap<u32, bool>,
    /// Interfaces on which the program has seen a tag since the last look.
    tags_seen: HashMap<MapData, u32, u32>,
    /// What the VLANs above an interface had received when no tag was seen.
    received: BTreeMap<u32, Received>,
    /// Interfaces whose VLANs receive although the program sees no tag.
    beside: BTreeSet<u32>,
    /// Why the last attempt to attach to an interface failed.
    failed: BTreeMap<String, String>,
    /// What the data plane knows about checksums, by interface index.
    checksums: HashMap<MapData, u32, u32>,
    checksums_written: Table,
    /// Cards with a native program that is not the firewall's.
    covered: BTreeSet<u32>,
    /// Whether there are tunnels at all.
    has_tunnels: bool,
    /// The interfaces that `underlay` is about. It says nothing about others.
    underlays: BTreeSet<String>,
    underlay: checksums::UnderlayChecksums,
}

/// The packets that each VLAN above an interface has received.
type Received = BTreeMap<String, u64>;

pub type Shared = Arc<Mutex<XdpDevices>>;

pub fn lock(devices: &Shared) -> MutexGuard<'_, XdpDevices> {
    devices.lock().unwrap_or_else(PoisonError::into_inner)
}

impl XdpDevices {
    /// Through a handle of its own: attaching borrows the programs.
    pub fn open(ebpf: &Ebpf, underlay: checksums::UnderlayChecksums) -> Result<Shared> {
        let open = |name: &str| -> Result<HashMap<MapData, u32, u32>> {
            let Map::HashMap(data) = ebpf
                .map(name)
                .with_context(|| format!("{name} map missing"))?
            else {
                anyhow::bail!("{name} is not a hash map");
            };
            let data = MapData::from_fd(data.fd().as_fd().try_clone_to_owned()?)?;
            Ok(HashMap::try_from(Map::HashMap(data))?)
        };
        Ok(Arc::new(Mutex::new(Self {
            map: open(MAP)?,
            tags_seen: open(TAGS)?,
            received: BTreeMap::new(),
            beside: BTreeSet::new(),
            hooked: BTreeMap::new(),
            written: Table::new(),
            tags_due: false,
            warned: BTreeSet::new(),
            misses_tags: BTreeMap::new(),
            acted_on: BTreeMap::new(),
            failed: BTreeMap::new(),
            checksums: open(CHECKSUMS)?,
            checksums_written: Table::new(),
            covered: BTreeSet::new(),
            has_tunnels: false,
            underlays: BTreeSet::new(),
            underlay,
        })))
    }

    /// Before the program is attached to `iface`.
    pub fn attaching(&mut self, iface: &str) -> Result<()> {
        self.set(iface, Hook::Trying)
    }

    pub fn attached(&mut self, iface: &str, native: bool) -> Result<()> {
        self.failed.remove(iface);
        let hook = if native { Hook::Native } else { Hook::Generic };
        // Also if the look at the interface fails that `set` takes first.
        if let Some((known, _)) = self.hooked.get_mut(iface) {
            *known = hook;
        }
        self.set(iface, hook)
    }

    fn set(&mut self, iface: &str, hook: Hook) -> Result<()> {
        self.misses_tags.remove(iface);
        let seen = see(iface)?.or_known(iface, self.hooked.get(iface).map(|(_, seen)| seen));
        self.hooked.insert(iface.to_owned(), (hook, seen));
        self.tags_due = true;
        self.write()
    }

    pub fn failed(&mut self, iface: &str, error: &anyhow::Error) -> Result<()> {
        self.failed.insert(iface.to_owned(), format!("{error:#}"));
        self.detached(iface)
    }

    /// What there is to say about `iface`, for the `hooks` query.
    pub fn error(&self, iface: &str) -> Option<&str> {
        self.failed.get(iface).map(String::as_str)
    }

    pub fn warning(&self, iface: &str) -> Option<String> {
        let of = self.warned.iter().filter(|(name, _)| name == iface);
        let texts: Vec<&str> = of.map(|(_, text)| text.as_str()).collect();
        (!texts.is_empty()).then(|| texts.join("; "))
    }

    /// The program is no longer on `iface`.
    pub fn detached(&mut self, iface: &str) -> Result<()> {
        self.hooked.remove(iface);
        self.misses_tags.remove(iface);
        self.write()
    }

    /// The device with this index is gone, and another one may get it.
    pub fn forget(&mut self, index: u32) -> Result<()> {
        self.received.remove(&index);
        self.beside.remove(&index);
        self.acted_on.remove(&index);
        crate::firewall::remove_entry(&mut self.tags_seen, &index)
            .context("forgetting where tags were seen")
    }

    /// What is known without asking the driver, or whom to ask.
    fn known_to_miss(&self, interface: u32) -> Result<bool, (String, Hook)> {
        if self.beside.contains(&interface) {
            return Ok(true);
        }
        let Some((name, (hook, _))) = self
            .hooked
            .iter()
            .find(|(_, (_, seen))| seen.index == Some(interface))
        else {
            return Ok(false);
        };
        (self.misses_tags.get(name).copied()).ok_or_else(|| (name.clone(), *hook))
    }

    /// Keep an answer, unless the interface was hooked anew while the driver was
    /// asked.
    fn remember(&mut self, name: &str, hook: Hook, index: Option<u32>, missed: bool) {
        if matches!(self.hooked.get(name), Some((now, seen)) if *now == hook && seen.index == index)
        {
            self.misses_tags.insert(name.to_owned(), missed);
        }
    }

    /// Learn from what arrived since the last look where the tags are. No driver
    /// says it of a veth, whose peer decides, and some do not say it of themselves.
    pub fn look_for_tags(&mut self) -> Result<()> {
        let interfaces: BTreeSet<u32> = self.acted_on.keys().copied().collect();
        self.received.retain(|index, _| interfaces.contains(index));
        self.beside.retain(|index| interfaces.contains(index));
        for index in interfaces {
            let Some((name, _)) = (self.hooked.iter()).find(|(_, (_, s))| s.index == Some(index))
            else {
                continue;
            };
            // First: whatever a VLAN has counted has passed the program before.
            let now = received_by_vlans(name);
            let is_seen = match self.tags_seen.get(&index, 0) {
                Ok(_) => {
                    (self.tags_seen.remove(&index)).context("forgetting where tags were seen")?;
                    true
                }
                Err(MapError::KeyNotFound) => false,
                Err(error) => return Err(error).context("reading where tags were seen"),
            };
            let before = if is_seen {
                // A VLAN may count the last of these frames only after this look,
                // so the next one is where counting begins.
                self.received.remove(&index);
                None
            } else {
                self.received.insert(index, now.clone())
            };
            let is_beside = before.is_some_and(|before| has_grown(&before, &now));
            let changed = if is_seen {
                self.beside.remove(&index)
            } else {
                is_beside && self.beside.insert(index)
            };
            self.tags_due |= changed;
        }
        Ok(())
    }

    pub fn acted_on(&mut self, answers: BTreeMap<u32, bool>) {
        self.acted_on = answers;
    }

    /// Only the interfaces that `is_hooked` says are left.
    pub fn retain(&mut self, is_hooked: impl Fn(&str) -> bool) {
        let before = self.hooked.len();
        self.hooked.retain(|name, _| is_hooked(name));
        self.misses_tags
            .retain(|name, _| self.hooked.contains_key(name));
        if self.hooked.len() != before
            && let Err(error) = self.write()
        {
            warn!("{error:#}");
        }
    }

    /// These interfaces are called otherwise now. They are the same devices, so
    /// the map does not change.
    pub fn rename(&mut self, names: &std::collections::HashMap<String, String>) {
        crate::firewall::rename(&mut self.hooked, names, |_, _| {});
        crate::firewall::rename(&mut self.failed, names, |_, _| {});
        crate::firewall::rename(&mut self.misses_tags, names, |_, _| {});
        self.underlays = (std::mem::take(&mut self.underlays).into_iter())
            .map(|name| names.get(&name).cloned().unwrap_or(name))
            .collect();
        self.tags_due = true;
    }

    /// Look at every interface again. What is known of one that cannot be looked at
    /// stays: that does not mean that a member is gone.
    fn refresh(&mut self) -> Result<()> {
        let mut looked = Ok(());
        for (name, (_, seen)) in &mut self.hooked {
            match see_again(name, seen) {
                Ok(now) => *seen = now,
                Err(error) => looked = Err(error),
            }
        }
        self.tags_due = true;
        self.write().and(looked)
    }

    /// What fails does not keep the rest from being written.
    fn write(&mut self) -> Result<()> {
        let devices = self.write_devices();
        self.write_checksums().and(devices)
    }

    /// The cards that have a native program besides those of the firewall, whether
    /// there are tunnels, and which interfaces are nothing but an underlay.
    pub fn cover(
        &mut self,
        cards: BTreeSet<u32>,
        has_tunnels: bool,
        underlays: BTreeSet<String>,
    ) -> Result<()> {
        if self.covered == cards && self.has_tunnels == has_tunnels && self.underlays == underlays {
            return Ok(());
        }
        self.covered = cards;
        self.has_tunnels = has_tunnels;
        self.underlays = underlays;
        self.write_checksums()
    }

    /// The cards below `iface`, or itself, that need a native program for it. Not
    /// those that run the firewall's.
    pub fn cards_below(&self, iface: &str) -> io::Result<BTreeSet<String>> {
        let open = checksums::open(iface, &|name| self.runs_natively(name))?;
        let cards = (open.into_iter()).filter(|(_, source)| *source == checksums::Source::Card);
        Ok(cards.map(|(name, _)| name).collect())
    }

    /// The devices from which `iface` may receive frames with an open checksum.
    pub fn open_checksums(&self, iface: &str) -> io::Result<checksums::Open> {
        checksums::open(iface, &|name| self.is_covered(name))
    }

    /// What the operator says about `iface`.
    pub fn underlay(&self, iface: &str) -> checksums::UnderlayChecksums {
        if self.underlays.contains(iface) {
            self.underlay
        } else {
            checksums::UnderlayChecksums::Checked
        }
    }

    fn runs_natively(&self, name: &str) -> bool {
        matches!(self.hooked.get(name), Some((Hook::Native, _)))
    }

    fn is_covered(&self, name: &str) -> bool {
        self.runs_natively(name)
            || if_nametoindex(name).is_ok_and(|index| self.covered.contains(&index))
    }

    /// An interface that cannot be looked at keeps what it has.
    fn write_checksums(&mut self) -> Result<()> {
        let mut wanted = Table::new();
        // Looking may wait for changes of interfaces.
        for (name, (_, seen)) in self.hooked.iter().filter(|_| self.has_tunnels) {
            let Some(index) = seen.index else { continue };
            let bits = match self.open_checksums(name) {
                Ok(open) => checksums::bits(seen.is_veth == Some(true), &open, self.underlay(name)),
                Err(error) => {
                    log::debug!("looking below {name}: {error}");
                    self.checksums_written.get(&index).copied().unwrap_or(0)
                }
            };
            if bits != 0 {
                wanted.insert(index, bits);
            }
        }
        let mut result = Ok(());
        for index in self.checksums_written.keys().copied().collect::<Vec<_>>() {
            if wanted.contains_key(&index) {
                continue;
            }
            if let Err(error) = self.checksums.remove(&index)
                && !matches!(self.checksums.get(&index, 0), Err(MapError::KeyNotFound))
            {
                result = Err(error).context("removing what is known about checksums");
                continue;
            }
            self.checksums_written.remove(&index);
        }
        for (index, bits) in wanted {
            if self.checksums_written.get(&index) == Some(&bits) {
                continue;
            }
            if let Err(error) = self.checksums.insert(index, bits, 0) {
                result = Err(error).context("writing what is known about checksums");
                continue;
            }
            self.checksums_written.insert(index, bits);
        }
        result
    }

    fn write_devices(&mut self) -> Result<()> {
        let wanted = table(&self.hooked);
        let mut result = Ok(());
        // What no longer holds goes first: a device can move to another bond.
        for (&device, _) in self
            .written
            .clone()
            .iter()
            .filter(|(device, interface)| wanted.get(device) != Some(interface))
        {
            // `remove` does not say of a missing entry that it is missing.
            if let Err(error) = self.map.remove(&device)
                && !matches!(self.map.get(&device, 0), Err(MapError::KeyNotFound))
            {
                result = Err(error).context("removing a receiving device");
                continue;
            }
            self.written.remove(&device);
        }
        for (&device, &interface) in &wanted {
            if self.written.get(&device) == Some(&interface) {
                continue;
            }
            if let Err(error) = self.map.insert(device, interface, 0) {
                result = Err(error).context("writing a receiving device");
                continue;
            }
            self.written.insert(device, interface);
            if device != interface {
                info!("device {device} receives for interface {interface}");
            }
        }
        result
    }
}

/// Whether the program runs on the interface with this index but cannot tell the
/// frames of a VLAN above from its own. Asking the driver waits for changes of
/// interfaces, so nobody else has to wait for the answer.
pub fn misses_tags(devices: &Shared, interface: u32) -> bool {
    let known = lock(devices).known_to_miss(interface);
    let (name, hook) = match known {
        Ok(known) => return known,
        Err(ask) => ask,
    };
    match missed_tags(&name, hook) {
        Ok(texts) => {
            let missed = !texts.is_empty();
            lock(devices).remember(&name, hook, Some(interface), missed);
            missed
        }
        // Asked again the next time. Until then the last answer holds.
        Err(error) => {
            log::debug!("asking {name} about VLAN tags: {error:#}");
            (lock(devices).acted_on.get(&interface)).is_some_and(|missed| *missed)
        }
    }
}

/// Whether an answer that was acted on is another one now.
pub fn tags_changed(devices: &Shared) -> bool {
    let before = lock(devices).acted_on.clone();
    before
        .into_iter()
        .any(|(interface, missed)| misses_tags(devices, interface) != missed)
}

/// The program tells the frames of a VLAN from those of the interface below it by
/// the tag, so the tag has to be in the frame. If it is not, the policy of the
/// interface judges the frame first, and what the program forwards for it never
/// gets to the VLAN.
fn warn_about_tags(devices: &Shared) {
    let hooked = {
        let mut devices = lock(devices);
        if !std::mem::take(&mut devices.tags_due) {
            return;
        }
        devices.hooked.clone()
    };
    let asked = hooked
        .into_iter()
        .filter(|(name, (hook, _))| *hook != Hook::Trying && carries_vlans(name));
    let answers: Vec<_> = asked
        .map(|(name, (hook, seen))| {
            let texts = missed_tags(&name, hook);
            (name, hook, seen.index, texts)
        })
        .collect();

    let mut devices = lock(devices);
    let mut found = BTreeSet::new();
    devices.misses_tags.clear();
    for (name, hook, index, texts) in answers {
        let mut texts = match texts {
            Ok(texts) => texts,
            Err(error) => {
                log::debug!("asking {name} about VLAN tags: {error:#}");
                devices.tags_due = true;
                let said = devices.warned.iter().filter(|(of, _)| *of == name);
                found.extend(said.cloned());
                continue;
            }
        };
        devices.remember(&name, hook, index, !texts.is_empty());
        if texts.is_empty() && index.is_some_and(|index| devices.beside.contains(&index)) {
            texts.push(format!(
                "{name} receives VLAN tags beside the frames; if it is a veth, turn \
                 tx-vlan-offload off at its peer"
            ));
        }
        found.extend(texts.into_iter().map(|text| (name.clone(), text)));
    }
    for (_, problem) in found.difference(&devices.warned) {
        warn!("{problem}: the policy below a VLAN judges its frames before that of the VLAN");
    }
    devices.warned = found;
}

/// Every hooked interface stands for itself, and the members of a natively
/// hooked one stand for that one. The kernel lets no program onto a member then,
/// so it does not matter that the configuration may name the member as well.
fn table(hooked: &BTreeMap<String, (Hook, Seen)>) -> Table {
    let below = |wanted: Hook| {
        hooked
            .values()
            .filter(move |(hook, _)| *hook == wanted)
            .filter_map(|(_, seen)| Some((seen.index?, &seen.members)))
            .flat_map(|(interface, members)| members.iter().map(move |&member| (member, interface)))
    };
    let themselves = hooked.values().filter_map(|(_, seen)| seen.index);
    // The later one holds.
    below(Hook::Trying)
        .chain(themselves.map(|index| (index, index)))
        .chain(below(Hook::Native))
        .collect()
}

/// The hook stays on a device that gets another name. The firewall follows it a
/// moment later, see [`XdpDevices::rename`].
fn see_again(iface: &str, before: &Seen) -> Result<Seen> {
    let now = see(iface)?;
    let renamed = (before.index)
        .filter(|before| now.index != Some(*before))
        .and_then(interface_name);
    match renamed {
        Some(name) => Ok(see(&name)?.or_known(&name, Some(before))),
        None => Ok(now.or_known(iface, Some(before))),
    }
}

fn see(iface: &str) -> Result<Seen> {
    let mut below = BTreeSet::new();
    for member in members(iface)? {
        below.extend(index(&member)?);
    }
    Ok(Seen {
        index: index(iface)?,
        members: below,
        is_veth: None,
    })
}

/// None if there is no such interface.
fn index(iface: &str) -> Result<Option<u32>> {
    match if_nametoindex(iface) {
        Ok(index) => Ok(Some(index)),
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(interface_missing) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The devices directly below `iface`. Where the program runs natively only a
/// bond has any, and Hyper-V's netvsc, which hands the program to its SR-IOV
/// function (from the kernel's source, not tested). A VLAN has no native XDP.
fn members(iface: &str) -> Result<BTreeSet<String>> {
    let path = format!("/sys/class/net/{iface}");
    let entries = match std::fs::read_dir(&path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {path}")),
    };
    let mut found = BTreeSet::new();
    for entry in entries {
        let name = match entry {
            Ok(entry) => entry.file_name(),
            // The interface went away while its directory was read.
            Err(_) if !std::path::Path::new(&path).exists() => return Ok(BTreeSet::new()),
            Err(error) => return Err(error).with_context(|| format!("reading {path}")),
        };
        if let Some(member) = name.to_str().and_then(|name| name.strip_prefix("lower_")) {
            found.insert(member.to_owned());
        }
    }
    Ok(found)
}

/// Why the program on `iface` does not see the tags of the VLANs above it.
fn missed_tags(iface: &str, hook: Hook) -> Result<Vec<String>> {
    // The kernel takes out the tag of this VLAN only, and that of one above later.
    if is_vlan(iface)? {
        return Ok(Vec::new());
    }
    let below = members(iface)?;
    if hook == Hook::Generic && !below.is_empty() {
        return Ok(vec![format!(
            "{iface} runs in generic XDP mode, in which the program sees no VLAN tags"
        )]);
    }
    let mut texts = Vec::new();
    // A bond always says yes, but its members decide. Netvsc receives by itself too.
    if !is_a(&std::path::Path::new("/sys/class/net").join(iface), "bond")? && strips_tags(iface)? {
        texts.push(format!(
            "{iface} takes VLAN tags out of received frames; turn rx-vlan-offload off"
        ));
    }
    for member in &below {
        if strips_tags(member)? {
            texts.push(format!(
                "{member} below {iface} takes VLAN tags out of received frames; turn \
                 rx-vlan-offload off"
            ));
        }
    }
    Ok(texts)
}

fn carries_vlans(iface: &str) -> bool {
    !vlans_above(iface).is_empty()
}

/// The directories in sysfs of the VLANs directly above `iface`.
fn vlans_above(iface: &str) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(format!("/sys/class/net/{iface}")) else {
        return Vec::new();
    };
    let above = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("upper_"))
        .map(|entry| entry.path());
    above
        .filter(|path| says_vlan(path).unwrap_or(false))
        .collect()
}

fn received_by_vlans(iface: &str) -> Received {
    let count = |path: std::path::PathBuf| {
        let packets = std::fs::read_to_string(path.join("statistics/rx_packets")).ok()?;
        let name = path.file_name()?.to_string_lossy().into_owned();
        Some((name, packets.trim().parse().ok()?))
    };
    vlans_above(iface).into_iter().filter_map(count).collect()
}

/// One that is new or was made anew begins to count now.
fn has_grown(before: &Received, now: &Received) -> bool {
    now.iter()
        .any(|(vlan, packets)| before.get(vlan).is_some_and(|before| before < packets))
}

pub fn is_vlan(iface: &str) -> io::Result<bool> {
    says_vlan(&std::path::Path::new("/sys/class/net").join(iface))
}

fn says_vlan(device: &std::path::Path) -> io::Result<bool> {
    is_a(device, "vlan")
}

fn is_a(device: &std::path::Path, kind: &str) -> io::Result<bool> {
    let uevent = std::fs::read_to_string(device.join("uevent"))?;
    Ok(uevent
        .lines()
        .any(|line| line.strip_prefix("DEVTYPE=") == Some(kind)))
}

/// Whether the device takes the VLAN tag out of what it receives. False if its
/// driver cannot say it.
fn strips_tags(iface: &str) -> io::Result<bool> {
    const ETHTOOL_GFLAGS: u32 = 0x25;
    const ETH_FLAG_RXVLAN: u32 = 1 << 8;
    Ok(ethtool(iface, ETHTOOL_GFLAGS)? & ETH_FLAG_RXVLAN != 0)
}

/// Whether the kernel merges the TCP segments that the device receives, before a
/// program in generic mode sees them.
pub fn merges_segments(iface: &str) -> io::Result<bool> {
    const ETHTOOL_GGRO: u32 = 0x2b;
    const IFF_NAPI: u32 = 0x10;
    // Every device has the setting. A tap acts on it only with this flag.
    let flags = std::path::Path::new("/sys/class/net")
        .join(iface)
        .join("tun_flags");
    if let Ok(flags) = std::fs::read_to_string(flags) {
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16);
        if flags.is_ok_and(|flags| flags & IFF_NAPI == 0) {
            return Ok(false);
        }
    }
    Ok(ethtool(iface, ETHTOOL_GGRO)? != 0)
}

/// The answer to an ethtool command that has a number as its answer, 0 if the
/// driver does not know it.
fn ethtool(iface: &str, command: u32) -> io::Result<u32> {
    #[repr(C)]
    struct Value {
        command: u32,
        data: u32,
    }

    if iface.len() >= libc::IFNAMSIZ {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: socket takes no pointers; the descriptor is owned once.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly created descriptor nobody else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut value = Value { command, data: 0 };
    // SAFETY: an all-zero ifreq is valid; the name fits with its final zero.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(iface.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_data = (&raw mut value).cast();
    // SAFETY: the request and the value it points to outlive the call.
    let answer =
        unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCETHTOOL as _, &raw mut request) };
    if answer == 0 {
        return Ok(value.data);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EOPNOTSUPP) => Ok(0),
        _ => Err(error),
    }
}

/// Follow the members of the bonds from now on.
pub fn follow(devices: &Shared) -> Result<()> {
    let devices = Arc::downgrade(devices);
    // Before the first look, so that nothing in between is missed.
    let links = LinkReports::open()
        .inspect_err(|error| warn!("looking for new members of bonds every second only: {error:#}"))
        .ok();
    thread::Builder::new()
        .name("xdp-devices".into())
        .spawn(move || {
            let mut buffer = vec![0; 64 * 1024];
            let mut problem = String::new();
            let mut changed = true;
            let mut looked_at_tags = Instant::now();
            while let Some(devices) = devices.upgrade() {
                if changed || !problem.is_empty() {
                    let now = lock(&devices)
                        .refresh()
                        .err()
                        .map_or(String::new(), |error| format!("{error:#}"));
                    if now != problem && !now.is_empty() {
                        error!("members of bonds are not up to date: {now}");
                    }
                    problem = now;
                }
                if looked_at_tags.elapsed() >= INTERVAL {
                    warn_about_tags(&devices);
                    looked_at_tags = Instant::now();
                }
                drop(devices);
                changed = match &links {
                    Some(links) => links.wait(&mut buffer),
                    None => {
                        thread::sleep(INTERVAL);
                        true
                    }
                };
            }
        })
        .context("starting the thread that follows the members of bonds")?;
    Ok(())
}

/// What the kernel reports about its links. Only that there was a report counts.
struct LinkReports(OwnedFd);

impl LinkReports {
    fn open() -> Result<Self> {
        // SAFETY: socket takes no pointers; the descriptor is owned once.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        ensure!(
            raw >= 0,
            "opening a netlink socket: {}",
            io::Error::last_os_error()
        );
        // SAFETY: raw is a newly created descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: an all-zero sockaddr_nl is valid.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        address.nl_groups = libc::RTMGRP_LINK as u32;
        // SAFETY: the address and its size are valid for the call.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        ensure!(
            bound == 0,
            "listening for links: {}",
            io::Error::last_os_error()
        );
        let timeout = libc::timeval {
            tv_sec: INTERVAL.as_secs() as libc::time_t,
            tv_usec: 0,
        };
        // SAFETY: the option value points to a valid timeval of the given size.
        let set = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        };
        ensure!(
            set == 0,
            "bounding netlink reads: {}",
            io::Error::last_os_error()
        );
        Ok(Self(fd))
    }

    /// Wait for a report, for [`INTERVAL`] at most, and take all there are.
    /// Whether links may have changed.
    fn wait(&self, buffer: &mut [u8]) -> bool {
        let mut flags = 0;
        loop {
            // SAFETY: the buffer is writable for its whole length.
            let received = unsafe {
                libc::recv(
                    self.0.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    flags,
                )
            };
            if received < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::WouldBlock {
                    return flags != 0;
                }
                // Without room for a report the kernel says so once.
                if error.raw_os_error() != Some(libc::ENOBUFS) {
                    warn!("waiting for changes of links: {error}");
                    thread::sleep(INTERVAL);
                }
                return true;
            }
            flags = libc::MSG_DONTWAIT;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(hooked: &[(&str, Hook)]) -> Vec<(u32, u32)> {
        let seen = |name: &str| {
            let (index, members): (_, &[u32]) = match name {
                "eth0" => (Some(2), &[]),
                "bond0" => (Some(10), &[2, 3]),
                "bond0.20" => (Some(11), &[10]),
                _ => (None, &[]),
            };
            let members = members.iter().copied().collect();
            Seen {
                index,
                members,
                is_veth: None,
            }
        };
        let hooked = hooked
            .iter()
            .map(|&(name, hook)| (name.to_owned(), (hook, seen(name))));
        table(&hooked.collect()).into_iter().collect()
    }

    const BOND: [(u32, u32); 3] = [(2, 10), (3, 10), (10, 10)];

    #[test]
    fn a_device_keeps_its_kind_until_its_index_changes() {
        let before = |index| Seen {
            index: Some(index),
            is_veth: Some(true),
            ..Seen::default()
        };
        let now = see("lo").unwrap();
        let index = now.index.unwrap();
        let known = now.clone().or_known("lo", Some(&before(index)));
        assert_eq!(known.is_veth, Some(true));
        let other = now.clone().or_known("lo", Some(&before(index + 1)));
        assert_eq!(other.is_veth, Some(false));
        assert_eq!(now.clone().or_known("lo", None).is_veth, Some(false));
        let renamed = Seen {
            index: Some(index + 1),
            ..now
        };
        assert_eq!(renamed.or_known("lo", None).is_veth, None);
    }

    #[test]
    fn a_member_stands_for_its_bond_only_where_the_program_runs_on_it() {
        assert_eq!(of(&[("eth0", Hook::Native)]), [(2, 2)]);
        assert_eq!(of(&[("bond0", Hook::Trying)]), BOND);
        assert_eq!(of(&[("bond0", Hook::Native)]), BOND);
        assert_eq!(of(&[("bond0", Hook::Generic)]), [(10, 10)]);
        assert_eq!(of(&[("missing", Hook::Native)]), []);
    }

    #[test]
    fn a_vlan_being_attached_takes_nothing_from_the_bond_below_it() {
        for vlan in [Hook::Trying, Hook::Generic] {
            let table = of(&[("bond0", Hook::Native), ("bond0.20", vlan)]);
            assert_eq!(table, [(2, 10), (3, 10), (10, 10), (11, 11)]);
        }
    }

    #[test]
    fn a_member_that_is_configured_as_well_stands_for_its_bond() {
        // The kernel refuses it, and it is tried again and again.
        assert_eq!(of(&[("bond0", Hook::Native), ("eth0", Hook::Trying)]), BOND);
        // It was there first, so it is the bond that will be refused.
        assert_eq!(
            of(&[("bond0", Hook::Trying), ("eth0", Hook::Native)])[0],
            (2, 2)
        );
    }

    #[test]
    fn only_a_vlan_that_was_there_before_has_received_since() {
        let of = |counts: &[(&str, u64)]| -> Received {
            counts.iter().map(|(n, c)| (n.to_string(), *c)).collect()
        };
        let before = of(&[("upper_eth0.20", 7), ("upper_eth0.30", 5)]);
        assert!(!has_grown(&before, &before));
        assert!(!has_grown(&before, &of(&[("upper_eth0.20", 2)])));
        assert!(!has_grown(&before, &of(&[("upper_eth0.40", 9)])));
        assert!(has_grown(
            &before,
            &of(&[("upper_eth0.20", 7), ("upper_eth0.30", 6)])
        ));
    }

    /// Otherwise an answer that was not given would be kept as one.
    #[test]
    fn what_cannot_be_asked_is_no_answer() {
        assert!(!strips_tags("lo").unwrap());
        assert!(strips_tags("velstra-none").is_err());
        assert!(strips_tags("velstra-too-long-a-name").is_err());
        assert!(missed_tags("lo", Hook::Generic).unwrap().is_empty());
        assert!(missed_tags("velstra-none", Hook::Native).is_err());
    }

    #[test]
    fn an_interface_that_is_not_there_is_no_error() {
        let seen = see("velstra-none").unwrap();
        assert_eq!((seen.index, seen.members.len()), (None, 0));
        assert!(see("lo").unwrap().index.is_some());
    }

    /// One use of the context's own answer would be a bond without its rules. The
    /// recovery filter has no rules: it only asks whether the device carries bare
    /// IP, which neither a bond nor its members do.
    #[test]
    fn the_data_plane_asks_the_context_in_one_place_only() {
        let sources = concat!(env!("CARGO_MANIFEST_DIR"), "/../velstra-ebpf/src");
        for file in std::fs::read_dir(sources).unwrap().flatten() {
            let text = std::fs::read_to_string(file.path()).unwrap();
            let once = file.file_name() == "ingress.rs" || file.file_name() == "closed.rs";
            let expected = usize::from(once);
            assert_eq!(
                text.matches(".ingress_ifindex()").count(),
                expected,
                "{:?}",
                file.path()
            );
        }
    }
}

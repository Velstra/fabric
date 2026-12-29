//! Keeping the datapath alive across an agent restart (DP-12, DP-27).
//!
//! Without this, every XDP and TC attachment belongs to the agent process: the
//! moment it dies the programs detach and the links forward unfiltered until a
//! new agent attaches again, and the connection-state maps die with it, so
//! every established and NAT'd connection is dropped on every restart.
//!
//! With `[state] persist = true` the agent pins, under [`ROOT`] in bpffs:
//!
//! * every XDP and TC link, so a dead agent leaves the last policy
//!   **enforcing**, and the next agent swaps its programs in with one atomic
//!   `bpf_link_update` per link instead of detaching and re-attaching;
//! * the connection-state maps (`CONNTRACK`, `FW_FLOWS`, `SYN_FLOWS` and the
//!   SYN-cookie key), so the next agent adopts the flows in flight.
//!
//! State is adopted only into an identical layout. The pins live in a directory
//! named by [`layout_tag`]: a different state-struct layout, table size or
//! interface-to-policy assignment gives a different directory, the old one is
//! removed, and the agent starts with empty tables and says so. A pinned map is
//! also checked against the expected kernel definition before it is reused.
//!
//! One agent at a time owns the directory, by a lock that ends with its
//! process. A start that fails detaches nothing: hooks are only taken away once
//! the agent has all of its own in place (see [`Persist::settle`]). That holds as
//! well for an agent that does not persist its own: it takes over what is pinned
//! and removes the pins afterwards.

use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, bail};
use aya::{
    EbpfLoader,
    maps::{MapData, MapType},
};
use log::{info, warn};

use crate::state_tables::Sizing;

mod hooks;
pub use hooks::{PinnedHook, detach_pinned, interface_name, link_facts};

/// Where everything is pinned. Must be on bpffs.
pub const ROOT: &str = "/sys/fs/bpf/velstra";
const LINKS: &str = "links";
const STATE_PREFIX: &str = "state-";
const PROGS_PREFIX: &str = "progs-";
/// Holds a directory for each device that an agent took down (see
/// [`Persist::remember_down`]). Like an ifindex, it does not outlive a boot.
const DOWN: &str = "down";

/// The tail-call program arrays. The kernel empties a program array once no
/// user-space reference to it remains (to break reference cycles), so a dead
/// agent's pinned links would keep running programs whose every tail call
/// fails — dropping all traffic instead of enforcing the last policy. Each
/// agent therefore pins its own arrays, under a directory of its own; the next
/// agent removes them once its programs have replaced the old ones.
pub const PROGRAM_ARRAYS: [&str; 3] = ["VELSTRA_PROGS", "V4_STATE_PROGS", "EGRESS_PROGS"];

/// Bump when the **meaning** of any field of `FirewallKey`, `FirewallState`,
/// `FlowKey`, `FlowState` or `SynFlow` changes without its size changing. A
/// size change is caught on its own; a reinterpretation is not, and adopting
/// state written under another meaning would enforce nonsense.
pub const STATE_LAYOUT_VERSION: u32 = 1;

/// One connection-state map the agent pins, with its expected definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateMap {
    pub name: &'static str,
    pub kind: MapKind,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

/// The map types a state map may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    // In this order: the position is hashed into the name of the directory that
    // released agents pinned their state under.
    LruHash,
    Array,
    Hash,
}

impl MapKind {
    fn matches(self, kind: MapType) -> bool {
        matches!(
            (self, kind),
            (MapKind::Hash, MapType::Hash)
                | (MapKind::LruHash, MapType::LruHash)
                | (MapKind::Array, MapType::Array)
        )
    }
}

fn size<T>() -> u32 {
    size_of::<T>() as u32
}

/// Every map whose contents survive a restart, sized by `sizing`.
pub fn state_maps(sizing: &Sizing) -> [StateMap; 4] {
    use velstra_common::{FirewallKey, FirewallState, FlowKey, FlowState, SynFlow};
    [
        StateMap {
            name: "FW_FLOWS",
            kind: MapKind::LruHash,
            key_size: size::<FirewallKey>(),
            value_size: size::<FirewallState>(),
            max_entries: sizing.fw_flows,
        },
        StateMap {
            name: "CONNTRACK",
            kind: MapKind::LruHash,
            key_size: size::<FlowKey>(),
            value_size: size::<FlowState>(),
            max_entries: sizing.conntrack,
        },
        StateMap {
            name: "SYN_FLOWS",
            kind: MapKind::LruHash,
            key_size: size::<FlowKey>(),
            value_size: size::<SynFlow>(),
            max_entries: sizing.syn_flows,
        },
        // The cookie key travels with the half-open handshakes it signed.
        StateMap {
            name: "SYN_SECRET",
            kind: MapKind::Array,
            key_size: size::<u32>(),
            value_size: size::<u64>(),
            max_entries: 2,
        },
    ]
}

/// The numbers `FW_FLOWS` calls guest ports by, pinned beside it.
///
/// Not one of [`state_maps`]: agents before it pinned state without numbers, and
/// that state is still good. It names no port, so the numbers start afresh.
pub fn port_numbers() -> StateMap {
    StateMap {
        name: crate::port_numbers::MAP,
        kind: MapKind::Hash,
        key_size: size::<u32>(),
        value_size: size::<velstra_common::PortNumber>(),
        max_entries: 8192,
    }
}

/// The directory name state is pinned under: every property that decides
/// whether old state may be read by the new agent.
///
/// `identity` is the interface → policy-id assignment. Policy ids are scoped
/// into every state key, and a policy id that moved to another zone while the
/// agent was down must not let the new owner inherit the old owner's flows —
/// exactly what a live reload answers with `reload-reset`.
pub fn layout_tag(maps: &[StateMap], identity: &[(String, u32)]) -> String {
    let mut hash = Fnv::new();
    hash.write(&STATE_LAYOUT_VERSION.to_le_bytes());
    for map in maps {
        hash.write(map.name.as_bytes());
        hash.write(&[map.kind as u8]);
        for field in [map.key_size, map.value_size, map.max_entries] {
            hash.write(&field.to_le_bytes());
        }
    }
    let mut identity = identity.to_vec();
    identity.sort();
    for (name, policy) in identity {
        hash.write(name.as_bytes());
        hash.write(&[0]);
        hash.write(&policy.to_le_bytes());
    }
    format!("{STATE_PREFIX}{:016x}", hash.0)
}

/// FNV-1a: stable across builds and Rust versions, unlike `DefaultHasher`.
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

/// What a link pin is for. The XDP attach mode is part of the name because the
/// kernel does not report it for a link and an operator who changed the mode
/// must get a fresh attachment rather than the old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRole {
    Xdp(XdpModeName),
    /// The egress firewall.
    Egress,
    /// Replication of broadcasts to the other nodes.
    Bum,
    /// The two EVPN multihoming hooks.
    SegmentMark,
    SegmentEgress,
    /// The program on a card below an interface with a tunnel.
    Card,
}

const PREFIXES: [(LinkRole, &str); 5] = [
    (LinkRole::Egress, "egress-"),
    (LinkRole::Bum, "bum-"),
    (LinkRole::SegmentMark, "esmark-"),
    (LinkRole::SegmentEgress, "esegress-"),
    (LinkRole::Card, "card-"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpModeName {
    Driver,
    Skb,
    Hardware,
}

impl XdpModeName {
    fn as_str(self) -> &'static str {
        match self {
            XdpModeName::Driver => "drv",
            XdpModeName::Skb => "skb",
            XdpModeName::Hardware => "hw",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "drv" => XdpModeName::Driver,
            "skb" => XdpModeName::Skb,
            "hw" => XdpModeName::Hardware,
            _ => return None,
        })
    }
}

/// The pin file name of `role` on `iface`. bpffs refuses a dot in a file name,
/// and an interface name has no colon, so that one stands for the other.
pub fn link_file(role: LinkRole, iface: &str) -> String {
    let iface = iface.replace('.', ":");
    match role {
        LinkRole::Xdp(mode) => format!("xdp-{}-{iface}", mode.as_str()),
        role => {
            let prefix = PREFIXES.iter().find(|(known, _)| *known == role);
            format!(
                "{}{iface}",
                prefix.expect("every other role has a prefix").1
            )
        }
    }
}

/// The role and interface a pin file name stands for, if it is one of ours.
pub fn parse_link_file(file: &str) -> Option<(LinkRole, String)> {
    let name = |iface: &str| valid_iface(iface).then(|| iface.replace(':', "."));
    for (role, prefix) in PREFIXES {
        if let Some(iface) = file.strip_prefix(prefix) {
            return Some((role, name(iface)?));
        }
    }
    let rest = file.strip_prefix("xdp-")?;
    let (mode, iface) = rest.split_once('-')?;
    let mode = XdpModeName::parse(mode)?;
    Some((LinkRole::Xdp(mode), name(iface)?))
}

/// Where the pin at `path` is once its interface is called `iface`.
pub fn renamed_pin(path: &Path, iface: &str) -> PathBuf {
    let file = path.file_name().and_then(|file| file.to_str());
    match file.and_then(parse_link_file) {
        Some((role, _)) => path.with_file_name(link_file(role, iface)),
        None => path.to_path_buf(),
    }
}

/// The name of a device and its index as one file name. bpffs takes no dots.
fn down_file(name: &str, ifindex: u32) -> String {
    let name: String = name.bytes().map(|byte| format!("{byte:02x}")).collect();
    format!("{ifindex}-{name}")
}

fn parse_down_file(file: &str) -> Option<(String, u32)> {
    let (ifindex, name) = file.split_once('-')?;
    let bytes: Option<Vec<u8>> = (0..name.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(name.get(at..at + 2)?, 16).ok())
        .collect();
    let name = String::from_utf8(bytes?).ok()?;
    valid_iface(&name).then_some((name, ifindex.parse().ok()?))
}

fn valid_iface(name: &str) -> bool {
    !name.is_empty() && name.len() < 16 && !name.contains(['/', '\0'])
}

/// The pin directory the agent owns.
#[derive(Debug, Clone)]
pub struct Persist {
    root: PathBuf,
    /// Whether dropping a hook detaches it.
    settled: Arc<AtomicBool>,
    _lock: Arc<File>,
}

/// The outcome of preparing the state directory.
#[derive(Debug)]
pub struct StateDir {
    pub path: PathBuf,
    /// The previous agent's maps are reused; `false` means fresh tables.
    pub adopted: bool,
}

/// Another agent owns the pin directory.
#[derive(Debug)]
pub struct Busy(PathBuf);

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "another running agent uses {}", self.0.display())
    }
}

impl std::error::Error for Busy {}

impl Persist {
    /// Open (creating if needed) the pin directory under `root`, which must be
    /// on a mounted bpffs.
    pub fn open(root: &Path) -> Result<Self> {
        let parent = root.parent().unwrap_or(root);
        anyhow::ensure!(
            on_bpffs(parent)?,
            "{} is not a mounted bpffs; cannot persist the datapath",
            parent.display()
        );
        std::fs::create_dir_all(root.join(LINKS))
            .with_context(|| format!("creating {}", root.display()))?;
        let lock = lock(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            settled: Arc::default(),
            _lock: Arc::new(lock),
        })
    }

    /// From now on a hook the agent drops is one it no longer wants. Before
    /// this, and after [`Self::unsettle`], dropping one means that the agent
    /// ends, and the hook stays.
    pub fn settle(&self) {
        self.settled.store(true, Ordering::SeqCst);
    }

    pub fn unsettle(&self) {
        self.settled.store(false, Ordering::SeqCst);
    }

    pub fn is_settled(&self) -> bool {
        self.settled.load(Ordering::SeqCst)
    }

    /// Shared with every hook, which asks it when dropped.
    pub fn settled(&self) -> Arc<AtomicBool> {
        self.settled.clone()
    }

    /// The configuration now assigns interfaces to policies as `tag` says, and
    /// the state in `dir` was written under it. The next agent looks there.
    pub fn retag_state(&self, dir: &mut PathBuf, tag: &str) -> Result<()> {
        let wanted = self.root.join(tag);
        if *dir != wanted {
            std::fs::rename(&*dir, &wanted)
                .with_context(|| format!("renaming {}", dir.display()))?;
            *dir = wanted;
        }
        Ok(())
    }

    /// Pick the state directory for `maps` under `tag`, removing every other
    /// layout's directory and any pinned map that does not match `maps`.
    pub fn prepare_state(&self, tag: &str, maps: &[StateMap]) -> Result<StateDir> {
        for entry in read_dir(&self.root)? {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(STATE_PREFIX) && name != tag {
                warn!(
                    "connection state pinned under {name} has another layout or interface \
                     assignment; starting with empty state tables"
                );
                remove_tree(&entry.path())?;
            }
        }
        let path = self.root.join(tag);
        let present = maps.iter().filter(|m| path.join(m.name).exists()).count();
        let mut adopted = present == maps.len();
        if adopted {
            for map in maps {
                if let Err(error) = check_pinned(&path.join(map.name), map) {
                    warn!("not adopting pinned {}: {error:#}", map.name);
                    adopted = false;
                }
            }
        } else if present > 0 {
            warn!("pinned connection state is incomplete; starting with empty state tables");
        }
        if !adopted && path.exists() {
            remove_tree(&path)?;
        }
        std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
        if adopted {
            info!("adopting the connection state of the previous agent ({tag})");
        }
        let numbers = port_numbers();
        let pin = path.join(numbers.name);
        if pin.exists()
            && let Err(error) = check_pinned(&pin, &numbers)
        {
            warn!("not adopting pinned {}: {error:#}", numbers.name);
            remove_pin(&pin)?;
        }
        Ok(StateDir { path, adopted })
    }

    /// Point the loader's state maps at `dir`: reused when pinned there,
    /// created and pinned there otherwise.
    pub fn apply<'a>(loader: &mut EbpfLoader<'a>, dir: &Path, maps: &[StateMap]) {
        for map in maps {
            loader.map_pin_path(map.name, dir.join(map.name));
        }
    }

    /// The pin path of `role` on `iface`.
    pub fn link_path(&self, role: LinkRole, iface: &str) -> PathBuf {
        self.root.join(LINKS).join(link_file(role, iface))
    }

    /// Every pinned XDP link for `iface`, whatever its mode.
    pub fn xdp_pins(&self, iface: &str) -> Result<Vec<(XdpModeName, PathBuf)>> {
        Ok(self
            .link_pins()?
            .into_iter()
            .filter_map(|(role, name, path)| match role {
                LinkRole::Xdp(mode) if name == iface => Some((mode, path)),
                _ => None,
            })
            .collect())
    }

    /// Every link pin, parsed.
    pub fn link_pins(&self) -> Result<Vec<(LinkRole, String, PathBuf)>> {
        let mut pins = Vec::new();
        for entry in read_dir(&self.root.join(LINKS))? {
            let file = entry.file_name();
            let file = file.to_string_lossy();
            match parse_link_file(&file) {
                Some((role, iface)) => pins.push((role, iface, entry.path())),
                None => warn!("ignoring unexpected pin {}", entry.path().display()),
            }
        }
        Ok(pins)
    }

    /// This agent is about to take the device down. Whichever agent can filter it
    /// again brings it up.
    pub fn remember_down(&self, name: &str, ifindex: u32) -> Result<()> {
        let path = self.root.join(DOWN).join(down_file(name, ifindex));
        std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))
    }

    pub fn forget_down(&self, name: &str, ifindex: u32) -> Result<()> {
        let path = self.root.join(DOWN).join(down_file(name, ifindex));
        match std::fs::remove_dir(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(error).with_context(|| format!("removing {}", path.display()))
            }
            _ => Ok(()),
        }
    }

    /// The devices that were taken down, by name and index.
    pub fn taken_down(&self) -> Result<Vec<(String, u32)>> {
        Ok(read_dir(&self.root.join(DOWN))?
            .iter()
            .filter_map(|entry| parse_down_file(&entry.file_name().to_string_lossy()))
            .collect())
    }

    /// Pin this agent's tail-call program arrays (see [`PROGRAM_ARRAYS`]) and its
    /// gate in a directory no other agent uses. Returns that directory.
    pub fn pin_program_arrays(&self, ebpf: &aya::Ebpf) -> Result<PathBuf> {
        let generation = format!(
            "{PROGS_PREFIX}{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = self.root.join(generation);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        for name in PROGRAM_ARRAYS.into_iter().chain([hooks::GATE]) {
            ebpf.map(name)
                .with_context(|| format!("{name} missing"))?
                .pin(dir.join(name))
                .with_context(|| format!("pinning {name}"))?;
        }
        Ok(dir)
    }

    /// Remove every agent's program arrays except `keep`'s. Called once this
    /// agent's programs own every pinned link: the previous agent's programs
    /// are then unreachable and may go.
    pub fn sweep_program_arrays(&self, keep: &Path) -> Result<()> {
        for entry in read_dir(&self.root)? {
            let path = entry.path();
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(PROGS_PREFIX) && path != keep {
                remove_tree(&path)?;
            }
        }
        Ok(())
    }

    /// Remove every pin. What this process holds itself stays attached until it
    /// ends.
    pub fn discard(self) -> Result<()> {
        remove_tree(&self.root)
    }

    /// Detach every pinned link and drop every pinned state map. Refused while
    /// an agent uses them.
    pub fn release(root: &Path) -> Result<()> {
        if root.exists() {
            let _lock = lock(root)?;
            remove_tree(root)?;
        }
        Ok(())
    }
}

/// Take `root` for this process. The kernel gives it back when the process ends.
fn lock(root: &Path) -> Result<File> {
    let dir = File::open(root).with_context(|| format!("opening {}", root.display()))?;
    // SAFETY: a plain system call on a descriptor that is open.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err(Busy(root.to_owned()).into());
        }
        return Err(error).with_context(|| format!("locking {}", root.display()));
    }
    Ok(dir)
}

fn read_dir(path: &Path) -> Result<Vec<std::fs::DirEntry>> {
    match std::fs::read_dir(path) {
        Ok(entries) => entries
            .collect::<io::Result<Vec<_>>>()
            .with_context(|| format!("listing {}", path.display())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| format!("listing {}", path.display())),
    }
}

/// bpffs supports unlink and rmdir but not `remove_dir_all`'s openat walk on
/// every kernel, so walk it by hand.
fn remove_tree(path: &Path) -> Result<()> {
    if path.is_dir() {
        for entry in read_dir(path)? {
            remove_tree(&entry.path())?;
        }
        std::fs::remove_dir(path).with_context(|| format!("removing {}", path.display()))
    } else {
        remove_pin(path)
    }
}

/// The device that the pinned link at `path` is attached to. A pin is named after an
/// interface, but its link follows the device.
pub fn pinned_device(path: &Path) -> Result<u32> {
    let link = aya::programs::links::PinnedLink::from_pin(path).context("opening the pin")?;
    let link = aya::programs::links::FdLink::from(link);
    let id = link.info().context("reading the pinned link")?.id();
    Ok(link_facts(id)?.ifindex)
}

/// Remove one pin; one that is already gone is not an error.
pub fn remove_pin(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn check_pinned(path: &Path, expected: &StateMap) -> Result<()> {
    let map = MapData::from_pin(path).with_context(|| format!("opening {}", path.display()))?;
    let info = map.info().context("reading pinned map metadata")?;
    let kind = info.map_type()?;
    let found = (
        info.key_size(),
        info.value_size(),
        info.max_entries(),
        expected.kind.matches(kind),
    );
    if found
        != (
            expected.key_size,
            expected.value_size,
            expected.max_entries,
            true,
        )
    {
        bail!(
            "pinned definition {kind:?} key {} value {} entries {} does not match {:?}",
            found.0,
            found.1,
            found.2,
            expected
        );
    }
    Ok(())
}

fn on_bpffs(path: &Path) -> Result<bool> {
    const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
    let text = path
        .to_str()
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    let c_path = std::ffi::CString::new(text).context("pin path contains NUL")?;
    // SAFETY: statfs writes only into the zeroed struct handed to it.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(error).with_context(|| format!("statfs {}", path.display()));
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(stat.f_type as i64 == BPF_FS_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps() -> [StateMap; 4] {
        state_maps(&Sizing::for_connections(65_536))
    }

    #[test]
    fn the_state_of_release_0_6_0_is_still_found() {
        // The directory an agent of that release made for these tables.
        let mut maps = maps();
        maps[0].max_entries = 98_304;
        maps[1].max_entries = 32_768;
        maps[2].max_entries = 32_768;
        let identity: Vec<_> = ["tapa", "tapb", "tapc", "tapd"]
            .map(|name| (name.to_string(), 2))
            .into();
        assert_eq!(layout_tag(&maps, &identity), "state-e85c12c1036169cb");
    }

    #[test]
    fn the_layout_tag_is_stable_and_names_every_property_that_matters() {
        let identity = vec![("lan0".to_string(), 1), ("wan0".to_string(), 2)];
        let tag = layout_tag(&maps(), &identity);
        assert!(tag.starts_with(STATE_PREFIX) && tag.len() == STATE_PREFIX.len() + 16);
        // Order of the interface list is not a property of the layout.
        let reversed: Vec<_> = identity.iter().rev().cloned().collect();
        assert_eq!(tag, layout_tag(&maps(), &reversed));
        // Deterministic: the same inputs name the same directory every run.
        assert_eq!(tag, layout_tag(&maps(), &identity));

        // A resized table, a renumbered zone or a moved interface: fresh state.
        let resized = state_maps(&Sizing::for_connections(131_072));
        assert_ne!(tag, layout_tag(&resized, &identity));
        let renumbered = vec![("lan0".to_string(), 2), ("wan0".to_string(), 1)];
        assert_ne!(tag, layout_tag(&maps(), &renumbered));
        let mut widened = maps();
        widened[0].value_size += 8;
        assert_ne!(tag, layout_tag(&widened, &identity));
    }

    #[test]
    fn the_state_maps_are_the_ones_the_datapath_keys_connections_on() {
        let names: Vec<_> = maps().iter().map(|m| m.name).collect();
        assert_eq!(names, ["FW_FLOWS", "CONNTRACK", "SYN_FLOWS", "SYN_SECRET"]);
        let sizing = Sizing::for_connections(65_536);
        assert_eq!(maps()[0].max_entries, sizing.fw_flows);
        // The expected definition follows the shared types, so a datapath that
        // widens a state struct gets a fresh state directory, not a misread.
        use velstra_common::{FirewallKey, FirewallState, FlowKey, FlowState};
        assert_eq!(
            (maps()[0].key_size, maps()[0].value_size),
            (size::<FirewallKey>(), size::<FirewallState>())
        );
        assert_eq!(
            (maps()[1].key_size, maps()[1].value_size),
            (size::<FlowKey>(), size::<FlowState>())
        );
    }

    #[test]
    fn only_one_process_owns_the_directory() {
        let root = std::env::temp_dir().join(format!("velstra-lock-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let held = lock(&root).unwrap();
        let error = Persist::release(&root).unwrap_err();
        assert!(error.to_string().contains("another running agent"));
        drop(held);
        Persist::release(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn link_pin_names_round_trip_and_reject_foreign_files() {
        for (role, iface) in [
            (LinkRole::Xdp(XdpModeName::Driver), "wan0"),
            (LinkRole::Xdp(XdpModeName::Skb), "lan0.10"),
            (LinkRole::Xdp(XdpModeName::Hardware), "eth-x"),
            (LinkRole::Egress, "ppp0"),
            (LinkRole::Bum, "tap-egress-1"),
            (LinkRole::SegmentMark, "eth0"),
            (LinkRole::SegmentEgress, "eth0"),
            (LinkRole::Card, "eth0.7"),
        ] {
            let file = link_file(role, iface);
            assert!(!file.contains('.'), "bpffs refuses {file}");
            assert_eq!(parse_link_file(&file), Some((role, iface.into())), "{file}");
            let renamed = renamed_pin(Path::new("/pins/").join(&file).as_path(), "other");
            assert_eq!(renamed, Path::new("/pins/").join(link_file(role, "other")));
        }
        for foreign in [
            "xdp-",
            "xdp-fast-wan0",
            "egress-",
            "egress-averyveryverylongname",
            "HA_OWNER",
        ] {
            assert_eq!(parse_link_file(foreign), None, "{foreign}");
        }
    }

    #[test]
    fn a_device_that_was_taken_down_is_known_by_name_and_index() {
        for (name, ifindex) in [("tap-a", 7), ("eth0.100", 4_000_000_000), ("ü-1", 1)] {
            let file = down_file(name, ifindex);
            assert!(!file.contains('.'), "bpffs refuses {file}");
            assert_eq!(parse_down_file(&file), Some((name.into(), ifindex)));
        }
        for file in ["", "7", "7-", "7-7", "7-zz", "x-61", "7-612f62", "-61"] {
            assert_eq!(parse_down_file(file), None, "{file}");
        }
    }

    #[test]
    fn a_path_off_bpffs_is_refused() {
        let dir = std::env::temp_dir().join(format!("velstra-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let error = Persist::open(&dir.join("velstra")).unwrap_err();
        assert!(format!("{error:#}").contains("not a mounted bpffs"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! What the kernel says about the pinned hooks: which device each one sits on,
//! and whether the programs behind it still admit anything.
//!
//! Pins are named after interfaces, but a hook follows its device. While no
//! agent runs, a device can be renamed, or deleted and created again.

use std::{
    collections::{HashMap, HashSet},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use aya::{
    maps::{Array, Map, MapData},
    programs::links::{FdLink, PinnedLink},
};
use log::{info, warn};
use velstra_common::CONFIG_READY;

use super::{LINKS, LinkRole, PROGS_PREFIX, Persist, link_file, parse_link_file, read_dir};

/// The map that says whether a generation of programs has a complete
/// configuration. Pinned beside its program arrays.
pub(super) const GATE: &str = "APPLY_STATE";
/// A hook on its way to another name. Interrupted, it is found by this.
const MOVING: &str = "moving-";

/// What the kernel knows about an attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkFacts {
    pub program: u32,
    /// Zero once the device is gone.
    pub ifindex: u32,
}

const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const BPF_LINK_GET_FD_BY_ID: libc::c_int = 30;
const BPF_LINK_DETACH: libc::c_int = 34;

#[repr(C)]
struct IdAttr {
    id: u32,
    next: u32,
    flags: u32,
}

#[repr(C)]
struct DetachAttr {
    link_fd: u32,
}

#[repr(C)]
struct InfoAttr {
    fd: u32,
    length: u32,
    info: u64,
}

/// `struct bpf_link_info` up to the union, whose first field is the ifindex for
/// an XDP and for a TCX attachment. Aya does not expose it.
#[repr(C)]
#[derive(Default)]
struct RawLinkInfo {
    kind: u32,
    id: u32,
    program: u32,
    padding: u32,
    ifindex: u32,
    attach_type: u32,
}

fn bpf<T>(command: libc::c_int, attributes: &T) -> io::Result<libc::c_long> {
    // SAFETY: the kernel reads `size_of::<T>()` bytes of a struct laid out as
    // the command wants it, and writes only through the pointer in `InfoAttr`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_ref(attributes),
            size_of::<T>(),
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

/// Look up the XDP or TCX attachment with the kernel ID `id`.
pub fn link_facts(id: u32) -> io::Result<LinkFacts> {
    facts_of(&open_link(id)?)
}

fn open_link(id: u32) -> io::Result<OwnedFd> {
    let link = bpf(
        BPF_LINK_GET_FD_BY_ID,
        &IdAttr {
            id,
            next: 0,
            flags: 0,
        },
    )?;
    // SAFETY: the kernel has just given this descriptor to us.
    Ok(unsafe { OwnedFd::from_raw_fd(link as i32) })
}

fn facts_of(link: &OwnedFd) -> io::Result<LinkFacts> {
    let mut info = RawLinkInfo::default();
    bpf(
        BPF_OBJ_GET_INFO_BY_FD,
        &InfoAttr {
            fd: link.as_raw_fd() as u32,
            length: size_of::<RawLinkInfo>() as u32,
            info: std::ptr::from_mut(&mut info) as u64,
        },
    )?;
    Ok(LinkFacts {
        program: info.program,
        ifindex: info.ifindex,
    })
}

/// Take the program of a pinned hook off the interface `ifindex`, and remove the
/// pin. A pin whose hook sits on another device by now is left alone.
///
/// Without the pin the kernel does that by itself, but later, in a worker. Until
/// then it refuses programs on this interface and on those above and below.
pub fn detach_pinned(path: &Path, ifindex: u32) -> Result<()> {
    let link = pinned_id(path).and_then(|id| Ok(open_link(id)?));
    let detached = link.and_then(|link| {
        let device = facts_of(&link)?.ifindex;
        if device != 0 && device != ifindex {
            return Ok(false);
        }
        let link_fd = link.as_raw_fd() as u32;
        bpf(BPF_LINK_DETACH, &DetachAttr { link_fd })?;
        Ok(true)
    });
    match detached {
        Ok(false) => return Ok(()),
        Ok(true) => {}
        Err(error) => warn!("taking the program of {} off: {error:#}", path.display()),
    }
    super::remove_pin(path)
}

/// The present name of the interface with this index in our namespace.
pub fn interface_name(ifindex: u32) -> Option<String> {
    let mut buffer = [0u8; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size the call asks for.
    let found = unsafe { libc::if_indextoname(ifindex, buffer.as_mut_ptr().cast()) };
    if ifindex == 0 || found.is_null() {
        return None;
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&buffer).ok()?;
    name.to_str().ok().map(str::to_owned)
}

/// One pinned hook.
#[derive(Debug)]
pub struct PinnedHook {
    pub role: LinkRole,
    pub iface: String,
    pub path: PathBuf,
    pub facts: LinkFacts,
}

/// The programs of one start of an agent.
struct Generation {
    dir: PathBuf,
    /// The kernel ID and the content of its [`GATE`]. An earlier version did not
    /// pin it.
    gate: Option<(u32, u32)>,
}

impl Persist {
    /// Every pinned hook with what the kernel knows about it.
    pub fn hooks(&self) -> Result<Vec<PinnedHook>> {
        let mut hooks = Vec::new();
        for (role, iface, path) in self.link_pins()? {
            match pinned_facts(&path) {
                Ok(facts) => hooks.push(PinnedHook {
                    role,
                    iface,
                    path,
                    facts,
                }),
                Err(error) => warn!("reading {}: {error:#}", path.display()),
            }
        }
        Ok(hooks)
    }

    /// Give every pin the present name of the device its hook sits on, and
    /// remove those whose device is gone.
    pub fn follow_devices(&self) -> Result<()> {
        let mut moving = Vec::new();
        for (number, entry) in read_dir(&self.root.join(LINKS))?.into_iter().enumerate() {
            let path = entry.path();
            let file = entry.file_name().to_string_lossy().into_owned();
            // "moving-<number>-<pin name>" after an interruption.
            let pin = file
                .strip_prefix(MOVING)
                .and_then(|rest| rest.split_once('-'))
                .map_or(file.as_str(), |(_, pin)| pin);
            let Some((role, iface)) = parse_link_file(pin) else {
                continue;
            };
            let facts = match pinned_facts(&path) {
                Ok(facts) => facts,
                Err(error) => {
                    warn!("reading {}: {error:#}", path.display());
                    continue;
                }
            };
            let Some(name) = interface_name(facts.ifindex) else {
                info!("{iface} is gone; removing its {role:?} hook");
                super::remove_pin(&path)?;
                continue;
            };
            if file != link_file(role, &name) {
                // Two devices may have swapped their names.
                let temporary = path.with_file_name(format!("{MOVING}{number}-{pin}"));
                std::fs::rename(&path, &temporary)
                    .with_context(|| format!("renaming {}", path.display()))?;
                moving.push((temporary, role, iface.to_owned(), name));
            }
        }
        for (temporary, role, before, name) in moving {
            info!("{before} is now called {name}; its {role:?} hook goes with it");
            std::fs::rename(&temporary, self.link_path(role, &name))
                .with_context(|| format!("renaming {}", temporary.display()))?;
        }
        Ok(())
    }

    /// The hooks whose programs refuse everything, because the agent they belong
    /// to was interrupted while it changed its configuration, and those that run
    /// `recovery` since an earlier start.
    pub fn cut_off_hooks(&self, recovery: &str) -> Result<Vec<PinnedHook>> {
        let shut: HashSet<u32> = (self.generations()?.iter())
            .filter_map(|generation| generation.gate)
            .filter(|(_, state)| *state != CONFIG_READY)
            .map(|(id, _)| id)
            .collect();
        let hooks = self.hooks()?;
        let programs = programs_of(&hooks);
        Ok((hooks.into_iter())
            .filter(|hook| {
                (programs.get(&hook.facts.program)).is_some_and(|program| {
                    program.is_called(recovery) || program.maps.iter().any(|map| shut.contains(map))
                })
            })
            .collect())
    }

    /// Remove the programs of starts that failed. Those a hook still runs stay,
    /// and all of them if that is not known of every hook.
    pub fn sweep_unused_generations(&self) -> Result<()> {
        let generations = self.generations()?;
        let hooks = self.hooks()?;
        let programs = programs_of(&hooks);
        let known = |hook: &PinnedHook| programs.contains_key(&hook.facts.program);
        if hooks.len() != self.link_pins()?.len() || !hooks.iter().all(known) {
            return Ok(());
        }
        let used: HashSet<u32> = (programs.values())
            .flat_map(|program| program.maps.iter().copied())
            .collect();
        for generation in generations {
            if generation.gate.is_some_and(|(id, _)| !used.contains(&id)) {
                info!("removing the programs of a start that failed");
                super::remove_tree(&generation.dir)?;
            }
        }
        Ok(())
    }

    fn generations(&self) -> Result<Vec<Generation>> {
        let mut generations = Vec::new();
        for entry in read_dir(&self.root)? {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(PROGS_PREFIX)
            {
                let dir = entry.path();
                let gate = dir.join(GATE);
                let gate = if gate.exists() {
                    Some(read_gate(&gate).with_context(|| format!("reading {}", gate.display()))?)
                } else {
                    None
                };
                generations.push(Generation { dir, gate });
            }
        }
        Ok(generations)
    }
}

fn pinned_id(path: &Path) -> Result<u32> {
    let link = FdLink::from(PinnedLink::from_pin(path).context("opening the pin")?);
    Ok(link.info().context("reading the link")?.id())
}

fn pinned_facts(path: &Path) -> Result<LinkFacts> {
    link_facts(pinned_id(path)?).context("reading the link's device")
}

fn read_gate(path: &Path) -> Result<(u32, u32)> {
    let data = MapData::from_pin(path)?;
    let id = data.info()?.id();
    let gate: Array<_, u32> = Array::try_from(Map::Array(data))?;
    Ok((id, gate.get(&0, 0)?))
}

/// What the kernel knows about a program behind a hook.
struct Loaded {
    /// The kernel keeps the first 15 bytes.
    name: Vec<u8>,
    maps: Vec<u32>,
}

impl Loaded {
    fn is_called(&self, name: &str) -> bool {
        !self.name.is_empty() && self.name == name.as_bytes()[..name.len().min(15)]
    }
}

/// The programs behind `hooks`, by their kernel ID.
fn programs_of(hooks: &[PinnedHook]) -> HashMap<u32, Loaded> {
    let wanted: HashSet<u32> = hooks.iter().map(|hook| hook.facts.program).collect();
    if wanted.is_empty() {
        return HashMap::new();
    }
    // Programs of others come and go while we list them.
    aya::programs::loaded_programs()
        .filter_map(Result::ok)
        .filter(|program| wanted.contains(&program.id()))
        .filter_map(|program| {
            let loaded = Loaded {
                name: program.name().to_vec(),
                maps: program.map_ids().ok()??,
            };
            Some((program.id(), loaded))
        })
        .collect()
}

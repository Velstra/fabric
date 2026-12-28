//! Which interfaces may receive frames with a checksum that is still to be filled
//! in, see `velstra_common::may_unwrap`.

use std::{collections::BTreeMap, io, path::Path};

use velstra_common::checksums::{COMPLETE, SENDS_ANY};

/// Where a frame comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The card of a virtual machine. With a native program its driver takes
    /// finished frames only.
    Card,
    /// A veth, a tap or another virtual device. They hand over what the sender
    /// left open, to a native program as well.
    Virtual,
    /// A card whose driver marks a frame as open whose checksum it could not judge.
    Judging,
    /// The kernel merges the datagrams it receives before a program in generic
    /// mode sees them, and leaves the checksum of what comes out open.
    Merging,
}

/// What the operator says about the interfaces that tunnel packets arrive on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum UnderlayChecksums {
    /// Nothing: the agent goes by the device.
    #[default]
    Checked,
    /// They deliver finished checksums only, whatever the device could do.
    Finished,
}

/// The devices that may leave a checksum open.
pub type Open = BTreeMap<String, Source>;

/// Interfaces are not stacked deeper than this; a loop ends here as well.
const DEEPEST: usize = 8;

/// How to look at the interfaces of this host.
struct Look<'a> {
    below: &'a dyn Fn(&str) -> io::Result<Vec<String>>,
    source: &'a dyn Fn(&str) -> io::Result<Option<Source>>,
    merges: &'a dyn Fn(&str) -> io::Result<bool>,
    covered: &'a dyn Fn(&str) -> bool,
}

/// The [`Open`] devices below `iface`, or itself. `covered` says which have a
/// native program: that of a bond runs on its members.
pub fn open(iface: &str, covered: &dyn Fn(&str) -> bool) -> io::Result<Open> {
    let look = Look {
        below: &below,
        source: &source,
        merges: &super::features::merges_datagrams,
        covered,
    };
    look.at(iface)
}

impl Look<'_> {
    fn at(&self, iface: &str) -> io::Result<Open> {
        let mut found = Open::new();
        // A native program runs before anything is merged, and with a program in
        // generic mode on the receiving device itself nothing is.
        let may_merge = !(self.covered)(iface);
        self.collect(iface, false, may_merge, DEEPEST, &mut found)?;
        Ok(found)
    }

    fn collect(
        &self,
        iface: &str,
        covered_above: bool,
        may_merge: bool,
        left: usize,
        found: &mut Open,
    ) -> io::Result<()> {
        let Some(left) = left.checked_sub(1) else {
            return Err(io::Error::other("interfaces are stacked too deep"));
        };
        let is_covered = covered_above || (self.covered)(iface);
        let lower = (self.below)(iface)?;
        for name in &lower {
            if may_merge && (self.merges)(name)? {
                found.insert(name.clone(), Source::Merging);
            }
            self.collect(name, is_covered, may_merge, left, found)?;
        }
        if lower.is_empty()
            && let Some(source) = (self.source)(iface)?
            && !(source == Source::Card && is_covered)
        {
            // Without this one there would still be the merging to turn off.
            found.insert(iface.to_owned(), source);
        }
        Ok(())
    }
}

/// Whether everything may be unwrapped that arrives over these devices. No sender
/// can vouch for what the kernel of this host does when it merges.
pub fn unwraps_all(open: &Open, underlay: UnderlayChecksums) -> bool {
    match underlay {
        UnderlayChecksums::Checked => open.is_empty(),
        UnderlayChecksums::Finished => !open.values().any(|source| *source == Source::Merging),
    }
}

pub fn bits(is_veth: bool, open: &Open, underlay: UnderlayChecksums) -> u32 {
    let complete = if unwraps_all(open, underlay) {
        COMPLETE
    } else {
        0
    };
    let any = if is_veth { SENDS_ANY } else { 0 };
    complete | any
}

fn device(iface: &str) -> std::path::PathBuf {
    Path::new("/sys/class/net").join(iface)
}

fn below(iface: &str) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(device(iface))? {
        if let Some(name) = entry?.file_name().to_str()
            && let Some(name) = name.strip_prefix("lower_")
        {
            found.push(name.to_owned());
        }
    }
    Ok(found)
}

/// Where the kernel lists devices that are hardware, or look like it. A device on
/// any other bus belongs to a hypervisor: Xen's `vif`, IBM's `ibmveth` and Oracle's
/// `vnet_port` are known to hand over open checksums, and others are not known.
const HARDWARE: [&str; 9] = [
    "pci",
    "auxiliary",
    "usb",
    "platform",
    "mdio_bus",
    "spi",
    "sdio",
    "fsl-mc",
    "bcma",
];

/// `None` for a card whose frames come off a wire, or as if they did. This is from
/// the kernel's source: only virtio cards are tested.
fn source(iface: &str) -> io::Result<Option<Source>> {
    Ok(match source_of(&device(iface))? {
        Some(Source::Judging) if !super::features::judges_checksums(iface)? => None,
        source => source,
    })
}

fn source_of(device: &Path) -> io::Result<Option<Source>> {
    let Some(driver) = name_behind(&device.join("device/driver"))? else {
        // Virtual devices have none. Unless the whole device went away.
        std::fs::metadata(device)?;
        return Ok(Some(Source::Virtual));
    };
    let bus = name_behind(&device.join("device/subsystem"))?;
    Ok(match (driver.as_str(), bus.as_deref()) {
        ("virtio_net", _) => Some(Source::Card),
        ("vmxnet3", _) => Some(Source::Judging),
        ("hv_netvsc", _) => None,
        (_, Some(bus)) if HARDWARE.contains(&bus) => None,
        _ => Some(Source::Virtual),
    })
}

/// The last part of what the link at `path` points to.
fn name_behind(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read_link(path) {
        Ok(target) => Ok(target
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Most devices are told apart without asking the kernel, which takes longer: a
/// veth points to another device, has none below it and has no type.
pub(super) fn is_veth(iface: &str) -> anyhow::Result<bool> {
    let device = device(iface);
    let read = |file: &str| std::fs::read_to_string(device.join(file));
    let may_be = !matches!(read("iflink")?.trim(), "" | "0")
        && !device.join("tun_flags").exists()
        && !device.join("device").exists()
        && !read("uevent")?.contains("DEVTYPE=")
        && below(iface)?.is_empty();
    Ok(may_be && crate::link_index::is_veth(iface)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// eth0, card0 and veth0 alone; bond0 on card1 and card2, vlan on bond0; br0 on
    /// eth0 and veth0; wide on eth1, which merges.
    fn open(iface: &str, covered: &[&str]) -> Vec<(String, Source)> {
        let below = |name: &str| {
            let names: &[&str] = match name {
                "bond0" => &["card1", "card2"],
                "vlan" => &["bond0"],
                "br0" => &["eth0", "veth0"],
                "wide" => &["eth1"],
                _ => &[],
            };
            Ok(names.iter().map(|name| name.to_string()).collect())
        };
        let source = |name: &str| {
            Ok(match name {
                "eth0" | "eth1" => None,
                "veth0" => Some(Source::Virtual),
                _ => Some(Source::Card),
            })
        };
        let look = Look {
            below: &below,
            source: &source,
            merges: &|name| Ok(name == "eth1"),
            covered: &|name| covered.contains(&name),
        };
        look.at(iface).unwrap().into_iter().collect()
    }

    fn cards(names: &[&str]) -> Vec<(String, Source)> {
        let card = |name: &&str| (name.to_string(), Source::Card);
        names.iter().map(card).collect()
    }

    #[test]
    fn a_wire_leaves_nothing_open_and_a_card_does_without_a_program() {
        assert_eq!(open("eth0", &[]), []);
        assert_eq!(open("card0", &[]), cards(&["card0"]));
        assert_eq!(open("card0", &["card0"]), []);
    }

    #[test]
    fn every_member_of_a_bond_needs_a_program() {
        assert_eq!(open("vlan", &[]), cards(&["card1", "card2"]));
        assert_eq!(open("vlan", &["card1"]), cards(&["card2"]));
        assert_eq!(open("vlan", &["card1", "card2"]), []);
        // One on the bond runs on the members.
        assert_eq!(open("vlan", &["bond0"]), []);
    }

    #[test]
    fn a_program_does_not_help_with_a_virtual_device() {
        let veth = [("veth0".to_owned(), Source::Virtual)];
        assert_eq!(open("veth0", &["veth0"]), veth);
        assert_eq!(open("br0", &["br0"]), veth);
    }

    #[test]
    fn merging_below_matters_unless_the_interface_itself_has_a_native_program() {
        let merging = [("eth1".to_owned(), Source::Merging)];
        assert_eq!(open("wide", &[]), merging);
        // It runs before the kernel merges, so what the VLAN gets is merged.
        assert_eq!(open("wide", &["eth1"]), merging);
        assert_eq!(open("wide", &["wide"]), []);
        assert_eq!(open("eth1", &[]), []);
    }

    #[test]
    fn a_card_is_judged_by_its_driver_and_an_unknown_one_by_its_bus() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("velstra-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let of = |driver: &str, bus: &str| {
            let device = root.join(format!("{driver}-{bus}"));
            std::fs::create_dir_all(device.join("device")).unwrap();
            symlink(root.join(driver), device.join("device/driver")).unwrap();
            symlink(root.join(bus), device.join("device/subsystem")).unwrap();
            source_of(&device).unwrap()
        };
        assert_eq!(of("ixgbe", "pci"), None);
        assert_eq!(of("hv_netvsc", "vmbus"), None);
        assert_eq!(of("virtio_net", "virtio"), Some(Source::Card));
        assert_eq!(of("vmxnet3", "pci"), Some(Source::Judging));
        for (driver, bus) in [("vif", "xen"), ("ibmveth", "vio"), ("new", "new")] {
            assert_eq!(of(driver, bus), Some(Source::Virtual), "{driver}");
        }
        assert!(source_of(&root.join("gone")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_operator_vouches_for_the_devices_but_not_for_merging() {
        let all = |sources: &[Source], underlay| {
            let open = (sources.iter().enumerate()).map(|(n, source)| (n.to_string(), *source));
            unwraps_all(&open.collect(), underlay)
        };
        let vouched = [Source::Card, Source::Virtual, Source::Judging];
        assert!(all(&[], UnderlayChecksums::Checked));
        assert!(!all(&vouched[..1], UnderlayChecksums::Checked));
        assert!(all(&vouched, UnderlayChecksums::Finished));
        let merging = [Source::Virtual, Source::Merging];
        assert!(!all(&merging, UnderlayChecksums::Finished));
        assert_eq!(UnderlayChecksums::default(), UnderlayChecksums::Checked);
    }

    #[test]
    fn a_loop_ends() {
        let look = Look {
            below: &|_| Ok(vec!["loop".to_owned()]),
            source: &|_| Ok(None),
            merges: &|_| Ok(false),
            covered: &|_| false,
        };
        assert!(look.at("loop").is_err());
    }

    #[test]
    fn the_loopback_of_this_host_is_a_virtual_device_and_no_veth() {
        assert_eq!(source("lo").unwrap(), Some(Source::Virtual));
        assert!(!is_veth("lo").unwrap());
        assert!(is_veth("missing0").is_err(), "not a device of another kind");
        assert!(source("no-such-link").is_err());
    }
}

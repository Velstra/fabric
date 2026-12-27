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
    /// The kernel merges the datagrams it receives before a program in generic
    /// mode sees them, and leaves the checksum of what comes out open.
    Merging,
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

pub fn bits(iface: &str, open: &Open) -> u32 {
    let complete = if open.is_empty() { COMPLETE } else { 0 };
    let any = if is_veth(iface) { SENDS_ANY } else { 0 };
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

/// `None` for a card whose frames come off a wire, or as if they did.
fn source(iface: &str) -> io::Result<Option<Source>> {
    source_of(&device(iface))
}

fn source_of(device: &Path) -> io::Result<Option<Source>> {
    let driver = match std::fs::read_link(device.join("device/driver")) {
        Ok(driver) => driver,
        // Virtual devices have none.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Unless the whole device went away.
            std::fs::metadata(device)?;
            return Ok(Some(Source::Virtual));
        }
        Err(error) => return Err(error),
    };
    Ok(match driver.file_name().and_then(|name| name.to_str()) {
        Some("virtio_net") => Some(Source::Card),
        // The cards of Xen and of IBM's hypervisor hand over open checksums too. It
        // is not known that a native program would change that.
        Some("vif" | "ibmveth") | None => Some(Source::Virtual),
        Some(_) => None,
    })
}

/// A veth is the only device that points to another one, has none below it and
/// has no type. Both ends can have the same number, each in its namespace. Then
/// the kernel is asked, which takes longer.
fn is_veth(iface: &str) -> bool {
    let device = device(iface);
    let read = |file: &str| std::fs::read_to_string(device.join(file)).unwrap_or_default();
    let peer = read("iflink");
    let may_be = !peer.is_empty()
        && !device.join("tun_flags").exists()
        && !device.join("device").exists()
        && !read("uevent").contains("DEVTYPE=")
        && below(iface).is_ok_and(|lower| lower.is_empty());
    may_be && (peer != read("ifindex") || crate::link_index::is_veth(iface).unwrap_or(false))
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
        assert!(!is_veth("lo"));
        assert!(source("no-such-link").is_err());
    }
}

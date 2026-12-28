//! Where a program in native mode would not see every frame, or not safely.
//!
//! Some drivers accept a native program and then pass frames on without it. The
//! agent uses generic mode there, in which the kernel runs the program itself.

use std::{io, path::Path};

const INTERFACES: &str = "/sys/class/net";

/// `VIRTIO_NET_F_MRG_RXBUF` in the kernel's `include/uapi/linux/virtio_net.h`.
const MERGEABLE_BUFFERS: usize = 15;

/// Interfaces are not stacked deeper than this; a loop ends here as well.
const DEEPEST: usize = 8;

/// Why native mode is not to be used on `iface`: because of its own driver or
/// that of a device below it, on which the kernel would run the program.
pub fn unfit(iface: &str) -> Option<String> {
    look(Path::new(INTERFACES), iface, 0)
}

fn look(interfaces: &Path, iface: &str, above: usize) -> Option<String> {
    let path = interfaces.join(iface);
    if !path.exists() {
        return Some(format!("{iface} is not in {}", interfaces.display()));
    }
    if let Some(reason) = own(&path) {
        return Some(format!("{iface}: {reason}"));
    }
    if above == DEEPEST {
        return None;
    }
    match below(&path) {
        Ok(names) => names
            .iter()
            .find_map(|name| look(interfaces, name, above + 1)),
        Err(error) => Some(format!("{iface}: what is below it is not known: {error}")),
    }
}

/// Whether `iface` is a bond that has no member now. With a program in native mode the
/// kernel would let no card join it that lacks this mode, and whoever sets up the bond
/// may not try again later.
pub fn is_empty_bond(iface: &str) -> bool {
    lacks_a_member(&Path::new(INTERFACES).join(iface))
}

fn lacks_a_member(path: &Path) -> bool {
    path.join("bonding").exists() && below(path).is_ok_and(|names| names.is_empty())
}

fn own(path: &Path) -> Option<String> {
    let driver = match std::fs::read_link(path.join("device/driver")) {
        Ok(driver) => driver,
        // Not backed by a device, like a VLAN, a bond or a veth.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => return Some(format!("its driver is not known: {error}")),
    };
    match driver.file_name()?.to_str()? {
        // Without them the driver can choose receive buffers for which it takes
        // the program and never runs it.
        "virtio_net" => match std::fs::read_to_string(path.join("device/features")) {
            Ok(features) if has(&features, MERGEABLE_BUFFERS) => None,
            Ok(_) => Some("this virtio card has no mergeable receive buffers".into()),
            Err(error) => Some(format!("the features of this virtio card: {error}")),
        },
        // From the kernel's source, not tested: what comes in over the SR-IOV
        // function passes the program if that function cannot take it.
        "hv_netvsc" => Some("hv_netvsc may receive past a native program".into()),
        // From the kernel's source, not tested.
        "vmxnet3" => Some("vmxnet3 cannot take every frame with a native program".into()),
        _ => None,
    }
}

/// One character for each feature, the first for number 0.
fn has(features: &str, number: usize) -> bool {
    features.as_bytes().get(number) == Some(&b'1')
}

fn below(path: &Path) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        names.extend(
            name.to_str()
                .and_then(|name| name.strip_prefix("lower_"))
                .map(str::to_owned),
        );
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    use super::*;

    /// As a virtio card shows them, with mergeable buffers and without.
    const MERGEABLE: &str = "1111010111111111111101010000110010000000";
    const NOT_MERGEABLE: &str = "1111010111111110111101010000110010000000";

    struct Interfaces(PathBuf);

    impl Interfaces {
        fn new(test: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("velstra-native-{}-{test}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn card(&self, name: &str, driver: &str, features: Option<&str>) {
            let device = self.0.join(name).join("device");
            fs::create_dir_all(&device).unwrap();
            symlink(Path::new("/drivers").join(driver), device.join("driver")).unwrap();
            if let Some(features) = features {
                fs::write(device.join("features"), format!("{features}\n")).unwrap();
            }
        }

        fn stacked(&self, name: &str, lower: &str) {
            let path = self.0.join(name);
            fs::create_dir_all(&path).unwrap();
            symlink(self.0.join(lower), path.join(format!("lower_{lower}"))).unwrap();
        }

        fn unfit(&self, name: &str) -> bool {
            look(&self.0, name, 0).is_some()
        }
    }

    impl Drop for Interfaces {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_virtio_card_needs_mergeable_buffers() {
        let all = Interfaces::new("virtio");
        all.card("good", "virtio_net", Some(MERGEABLE));
        all.card("bad", "virtio_net", Some(NOT_MERGEABLE));
        all.card("short", "virtio_net", Some("1111"));
        all.card("unread", "virtio_net", None);
        assert!(!all.unfit("good"));
        assert!(all.unfit("bad"));
        assert!(all.unfit("short"));
        assert!(all.unfit("unread"));
    }

    #[test]
    fn other_drivers_are_judged_by_name() {
        let all = Interfaces::new("drivers");
        for (name, unfit) in [("hv_netvsc", true), ("vmxnet3", true), ("ixgbe", false)] {
            all.card(name, name, None);
            assert_eq!(all.unfit(name), unfit, "{name}");
        }
        fs::create_dir_all(all.0.join("veth0")).unwrap();
        assert!(!all.unfit("veth0"));
        assert!(all.unfit("gone"));
    }

    #[test]
    fn only_a_bond_can_lack_a_member() {
        let all = Interfaces::new("empty");
        all.card("good", "virtio_net", Some(MERGEABLE));
        assert!(!lacks_a_member(&all.0.join("good")));
        fs::create_dir_all(all.0.join("bond0/bonding")).unwrap();
        assert!(lacks_a_member(&all.0.join("bond0")));
        all.stacked("bond0", "good");
        assert!(!lacks_a_member(&all.0.join("bond0")));
    }

    #[test]
    fn one_member_is_enough_for_a_bond() {
        let all = Interfaces::new("bond");
        all.card("good", "virtio_net", Some(MERGEABLE));
        all.card("bad", "virtio_net", Some(NOT_MERGEABLE));
        all.stacked("bond0", "good");
        assert!(!all.unfit("bond0"));
        all.stacked("bond0", "bad");
        assert!(all.unfit("bond0"));
        all.stacked("bond0.10", "bond0");
        assert!(all.unfit("bond0.10"));
    }

    #[test]
    fn a_loop_ends() {
        let all = Interfaces::new("loop");
        all.stacked("a", "b");
        all.stacked("b", "a");
        assert!(!all.unfit("a"));
    }
}

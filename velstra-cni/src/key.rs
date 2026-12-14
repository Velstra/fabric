//! The identity of one attachment. The CNI spec identifies an attachment by
//! network name, container id and `CNI_IFNAME` together — one container may
//! join several networks, or one network through several interfaces — so the
//! host veth name, the controller port record and the IPAM lease owner are all
//! derived from all three.
//!
//! Versions before this keyed all three by container id alone. Their state is
//! still found (see [`locate_port_record`] and [`locate_lease`]) so DEL and
//! CHECK keep working for attachments made before an upgrade.

use std::path::Path;

use anyhow::{Result, bail};

use crate::{ipam::Ipam, record};

/// Longest interface name Linux accepts (`IFNAMSIZ` - 1).
const MAX_IFNAME: usize = 15;

/// Longest attachment id; it becomes a file name, with a temporary-file
/// suffix added while a record is written.
const MAX_ID: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentKey {
    network: String,
    container_id: String,
    ifname: String,
}

/// Refuse a component that could escape the state directory, collide with
/// the `:` separator, or is not what the CNI spec allows anyway.
fn check_component(what: &str, value: &str) -> Result<()> {
    if value.is_empty() || value == "." || value == ".." {
        bail!("invalid {what} {value:?}");
    }
    if let Some(c) = value
        .chars()
        .find(|c| *c == '/' || *c == ':' || c.is_whitespace() || c.is_control())
    {
        bail!("invalid {what} {value:?}: it contains {c:?}");
    }
    Ok(())
}

impl AttachmentKey {
    pub fn new(network: &str, container_id: &str, ifname: &str) -> Result<Self> {
        check_component("network name", network)?;
        check_component("container id", container_id)?;
        check_component("interface name", ifname)?;
        if ifname.len() > MAX_IFNAME {
            bail!("interface name {ifname:?} is longer than {MAX_IFNAME} bytes");
        }
        let key = Self {
            network: network.to_string(),
            container_id: container_id.to_string(),
            ifname: ifname.to_string(),
        };
        if key.id().len() > MAX_ID {
            bail!("attachment id {:?} is longer than {MAX_ID} bytes", key.id());
        }
        Ok(key)
    }

    /// `network:container:ifname` — the port record name and the IPAM lease
    /// owner. `:` cannot occur in any component, so distinct keys never share
    /// an id.
    pub fn id(&self) -> String {
        format!("{}:{}:{}", self.network, self.container_id, self.ifname)
    }

    /// Host-side veth name: `vel` + 48 bits of an FNV-1a hash of the whole
    /// key, 15 characters, the most an interface name may have.
    pub fn host_veth(&self) -> String {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for part in [&self.network, &self.container_id, &self.ifname] {
            // The separator keeps ("ab","c") and ("a","bc") apart.
            for b in part.bytes().chain([0]) {
                hash ^= b as u64;
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        format!("vel{:012x}", hash >> 16)
    }

    /// Where this attachment's state lives in this version's layout.
    pub fn current(&self) -> Located {
        Located {
            record: self.id(),
            host_veth: self.host_veth(),
            legacy: false,
        }
    }

    /// Where versions keyed by container id alone kept it.
    fn legacy(&self) -> Located {
        Located {
            record: self.container_id.clone(),
            host_veth: legacy_host_veth(&self.container_id),
            legacy: true,
        }
    }
}

/// The host veth name versions before attachment keys used: `vel` + 32 bits
/// of an FNV-1a hash of the container id.
fn legacy_host_veth(container_id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in container_id.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("vel{:08x}", hash as u32)
}

/// Where an attachment's state was found.
#[derive(Debug, PartialEq, Eq)]
pub struct Located {
    /// Port record name (controller mode) or IPAM lease owner (standalone).
    pub record: String,
    pub host_veth: String,
    /// Made by a version that keyed state by container id alone.
    pub legacy: bool,
}

/// Controller mode: this attachment's port record, else one an earlier
/// version wrote under the bare container id, else (nothing recorded) the
/// current layout.
///
/// Earlier versions could hold only one attachment per container — a second
/// ADD replaced the first's veth and record — and a runtime sets up all of a
/// sandbox's networks when it creates it, so a container with a legacy record
/// predates the upgrade and that record is its one attachment.
pub fn locate_port_record(state_root: &Path, key: &AttachmentKey) -> Result<Located> {
    let current = key.current();
    if record::read(state_root, &current.record)?.is_some() {
        return Ok(current);
    }
    let legacy = key.legacy();
    if record::read(state_root, &legacy.record)?.is_some() {
        return Ok(legacy);
    }
    Ok(current)
}

/// Standalone mode: the lease owner and veth of this attachment, falling back
/// to a lease an earlier version took under the bare container id in this
/// network (see [`locate_port_record`]).
pub fn locate_lease(ipam: &Ipam, key: &AttachmentKey) -> Result<Located> {
    let current = key.current();
    if ipam.lookup(&current.record)?.is_some() {
        return Ok(current);
    }
    let legacy = key.legacy();
    if ipam.lookup(&legacy.record)?.is_some() {
        return Ok(legacy);
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::record::PortRecord;

    fn key(network: &str, container: &str, ifname: &str) -> AttachmentKey {
        AttachmentKey::new(network, container, ifname).unwrap()
    }

    fn root(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("velstra-cni-key-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    /// If this fails, two attachments of one container share a veth name or
    /// a record, and ADD of the second destroys the first.
    #[test]
    fn every_part_of_the_key_separates_attachments() {
        let base = key("blue", "abc123", "eth0");
        let others = [
            key("red", "abc123", "eth0"),
            key("blue", "abc124", "eth0"),
            key("blue", "abc123", "net1"),
            // Shifting bytes between parts is a different key too.
            key("blu", "eabc123", "eth0"),
        ];
        for other in &others {
            assert_ne!(base.id(), other.id());
            assert_ne!(base.host_veth(), other.host_veth(), "{other:?}");
        }
        assert_eq!(base.host_veth(), key("blue", "abc123", "eth0").host_veth());
        let veth = base.host_veth();
        assert_eq!(veth.len(), 15, "{veth}");
        assert!(veth.starts_with("vel"));
        assert!(veth[3..].bytes().all(|b| b.is_ascii_hexdigit()));
        // Never the name an earlier version gave the container's veth.
        assert_ne!(veth, legacy_host_veth("abc123"));
        assert_eq!(base.id(), "blue:abc123:eth0");
    }

    #[test]
    fn the_legacy_veth_name_is_unchanged() {
        // What versions before attachment keys derived for "abc123".
        assert_eq!(legacy_host_veth("abc123"), "vel2f0aff65");
        assert_ne!(legacy_host_veth("abc124"), "vel2f0aff65");
    }

    /// If this fails, a crafted container id or interface name can make the
    /// plugin read, write or delete files outside its state directory.
    #[test]
    fn unsafe_components_are_refused() {
        for (network, container, ifname) in [
            ("", "c", "eth0"),
            ("n", "", "eth0"),
            ("n", "c", ""),
            ("n", "..", "eth0"),
            ("n", ".", "eth0"),
            ("../n", "c", "eth0"),
            ("n", "a/b", "eth0"),
            ("n", "a:b", "eth0"),
            ("n", "c", "eth 0"),
            ("n", "c", "eth\n0"),
            ("n", "c", "averyveryverylongname"),
        ] {
            assert!(
                AttachmentKey::new(network, container, ifname).is_err(),
                "{network:?} {container:?} {ifname:?}"
            );
        }
        assert!(AttachmentKey::new("n", &"c".repeat(300), "eth0").is_err());
        AttachmentKey::new("k8s-pod-network", "0123abcdef_x.y-z", "eth0.100").unwrap();
    }

    /// If this fails, DEL of an attachment made before the upgrade no longer
    /// finds its port record or veth, and the port leaks.
    #[test]
    fn a_port_record_from_before_the_upgrade_is_still_found() {
        let root = root("records");
        let key = key("blue", "pod-old", "eth0");
        assert_eq!(locate_port_record(&root, &key).unwrap(), key.current());

        record::write(&root, "pod-old", &PortRecord::Port("port-1".into())).unwrap();
        let found = locate_port_record(&root, &key).unwrap();
        assert!(found.legacy);
        assert_eq!(found.record, "pod-old");
        assert_eq!(found.host_veth, legacy_host_veth("pod-old"));

        // A record in the current layout wins.
        record::write(&root, &key.id(), &PortRecord::Port("port-2".into())).unwrap();
        assert_eq!(locate_port_record(&root, &key).unwrap(), key.current());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_lease_from_before_the_upgrade_is_still_found() {
        let root = root("leases");
        let ipam = Ipam::open("blue", "10.0.0.0/29", &root).unwrap();
        let key = key("blue", "pod-old", "eth0");
        assert_eq!(locate_lease(&ipam, &key).unwrap(), key.current());

        ipam.allocate("pod-old", None).unwrap();
        let found = locate_lease(&ipam, &key).unwrap();
        assert!(found.legacy);
        assert_eq!(found.record, "pod-old");

        ipam.allocate(&key.id(), None).unwrap();
        assert_eq!(locate_lease(&ipam, &key).unwrap(), key.current());
        let _ = std::fs::remove_dir_all(&root);
    }
}

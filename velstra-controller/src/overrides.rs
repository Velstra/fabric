//! The configurations operators set on a controller without a cluster.
//!
//! They are often stricter than what they replace, a quarantine for example. So
//! one that cannot be kept is refused, and a file that cannot be read ends the
//! start: without a controller agents keep what they have, while one that forgot
//! an override would give them the weaker configuration.
//!
//! A cluster keeps them in its log. A member notes that it is one, so that it
//! does not go back to its own old file if it runs alone later.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use log::{info, warn};
use prost::Message;
use serde::{Deserialize, Serialize};
use velstra_proto::{InterfaceAssignment, NodeConfig};

const FILE: &str = "overrides.toml";
const FORMAT: u32 = 1;
/// There if the controller last ran in a cluster.
const CLUSTER_FILE: &str = "cluster.toml";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    format: u32,
    overrides: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Membership {
    /// Absent if the cluster was only in memory.
    raft_dir: Option<PathBuf>,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Self {
        Self { dir: dir.into() }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// Note that the cluster keeps the overrides from now on, and put the file of
    /// this controller aside.
    pub fn leave_to_cluster(&self, raft_dir: Option<&Path>) -> Result<()> {
        let own = self.path();
        let has_own = own.try_exists().unwrap_or(true);
        let raft_dir = raft_dir.map(std::path::absolute).transpose()?;
        let text = toml::to_string(&Membership { raft_dir })?;
        // First the note: with it, the file does not count any more.
        if let Err(error) = self.replace(&self.dir.join(CLUSTER_FILE), text.as_bytes()) {
            ensure!(
                !has_own,
                "{} would be used again later: {error:#}",
                own.display()
            );
            warn!(
                "{error:#}. If this controller runs without the cluster later, it does not know \
                 what was set there with `admin set`"
            );
            return Ok(());
        }
        if has_own {
            let aside = own.with_extension("toml.old");
            std::fs::rename(&own, &aside).with_context(|| format!("renaming {}", own.display()))?;
            warn!(
                "the cluster does not know the configurations set on this controller alone: set \
                 those still needed again. The file is now {}",
                aside.display()
            );
        }
        Ok(())
    }

    /// What was set last, here or in the cluster this controller was in.
    pub async fn load(&self) -> Result<HashMap<String, NodeConfig>> {
        let note = self.dir.join(CLUSTER_FILE);
        let text = match std::fs::read_to_string(&note) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return self.load_own(),
            Err(error) => return Err(error).with_context(|| format!("reading {}", note.display())),
        };
        let from_cluster = async {
            let membership: Membership = toml::from_str(&text)?;
            let dir = (membership.raft_dir).context("the cluster was only in memory")?;
            let applied = velstra_raft::read_applied(&dir).await?;
            let nodes = applied.overrides.iter();
            let overrides: HashMap<_, _> = nodes
                .map(|(node, text)| Ok((node.clone(), decode(text)?)))
                .collect::<Result<_>>()?;
            info!(
                "this controller was in a cluster: {} override(s) taken over from {}, as of \
                 entry {}",
                overrides.len(),
                dir.display(),
                applied.mark.map_or(0, |mark| mark.index)
            );
            Ok::<_, anyhow::Error>(overrides)
        };
        let overrides = from_cluster.await.with_context(|| {
            format!(
                "this controller was in a cluster, and what was set there with `admin set` cannot \
                 be read. Restore the cluster's --raft-dir, or remove {} to start without it",
                note.display()
            )
        })?;
        self.save(&overrides)?;
        std::fs::remove_file(&note).with_context(|| format!("removing {}", note.display()))?;
        Ok(overrides)
    }

    fn load_own(&self) -> Result<HashMap<String, NodeConfig>> {
        let path = self.path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                info!("no {}: starting without overrides", path.display());
                return Ok(HashMap::new());
            }
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        let metadata = std::fs::metadata(&path)?;
        // Whoever owns the process owns its entry in /proc. A volume may give the
        // group more rights than the file was created with.
        ensure!(
            metadata.mode() & 0o002 == 0
                && metadata.uid() == std::fs::metadata("/proc/self")?.uid(),
            "{} belongs to another user, or everyone can write it",
            path.display()
        );
        let read = || -> Result<_> {
            let saved: Saved = toml::from_str(&text)?;
            ensure!(saved.format == FORMAT, "its format is {}", saved.format);
            let nodes = saved.overrides.into_iter();
            nodes
                .map(|(node, text)| {
                    let config = decode(&text).with_context(|| format!("node {node:?}"))?;
                    // Decoding drops what it does not know.
                    ensure!(
                        encode(&config) == text,
                        "node {node:?}: a later version wrote it, with settings that this one \
                         does not know"
                    );
                    Ok((node, config))
                })
                .collect()
        };
        read().with_context(|| {
            format!(
                "cannot read {}; restore it, or remove it and set the configurations again",
                path.display()
            )
        })
    }

    pub fn save(&self, overrides: &HashMap<String, NodeConfig>) -> Result<()> {
        let nodes = overrides.iter();
        let saved = Saved {
            format: FORMAT,
            overrides: nodes.map(|(node, c)| (node.clone(), encode(c))).collect(),
        };
        self.replace(&self.path(), toml::to_string(&saved)?.as_bytes())
    }

    fn replace(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        replace_or_restore(path, bytes, velstra_raft::replace_file)
            .with_context(|| format!("writing {}", path.display()))
    }
}

/// Replace a file, or leave the old content there. An error of `replace` can come
/// after it wrote the new content, which would then apply after a restart although
/// it was refused.
fn replace_or_restore(
    path: &Path,
    bytes: &[u8],
    replace: impl Fn(&Path, &[u8]) -> io::Result<()>,
) -> Result<()> {
    let read = || match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    };
    let old = read()?;
    let Err(error) = replace(path, bytes) else {
        return Ok(());
    };
    if read().ok() != Some(old.clone()) {
        let _ = match &old {
            Some(old) => replace(path, old),
            None => std::fs::remove_file(path),
        };
        ensure!(
            read().ok() == Some(old),
            "{error}. The new content is there all the same and applies after a restart"
        );
    }
    Err(error.into())
}

/// The ports that lose their network by `set`, which replaces all of `beneath`.
pub fn left_out(beneath: &NodeConfig, set: &NodeConfig) -> Option<String> {
    let mut ports: Vec<&str> = (beneath.interfaces.iter())
        .filter(|port| {
            let same = set.interfaces.iter().find(|i| i.name == port.name);
            same.is_none_or(|same| {
                let network = network(beneath, port);
                network.is_some() && network != self::network(set, same)
            })
        })
        .map(|port| port.name.as_str())
        .collect();
    ports.sort_unstable();
    (!ports.is_empty()).then(|| {
        format!(
            "the configuration set by hand replaces all the node had, and leaves out ports or \
             their networks: {}",
            ports.join(", ")
        )
    })
}

/// The segment `port` is on; `None` without an overlay.
fn network(config: &NodeConfig, port: &InterfaceAssignment) -> Option<u32> {
    let vni = port.vni.unwrap_or(port.policy);
    (vni != 0 && (config.overlay.is_some() || config.srv6.is_some())).then_some(vni)
}

pub fn encode(config: &NodeConfig) -> String {
    BASE64_STANDARD.encode(config.encode_to_vec())
}

pub fn decode(text: &str) -> Result<NodeConfig> {
    Ok(NodeConfig::decode(&*BASE64_STANDARD.decode(text)?)?)
}

#[cfg(test)]
mod tests {
    use velstra_proto::Overlay;

    use super::*;

    fn config(overlay: bool, ports: &[(&str, u32, Option<u32>)]) -> NodeConfig {
        let port = |&(name, policy, vni): &(&str, u32, Option<u32>)| InterfaceAssignment {
            name: name.into(),
            policy,
            vni,
            ..Default::default()
        };
        NodeConfig {
            overlay: overlay.then(Overlay::default),
            interfaces: ports.iter().map(port).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_change_that_is_refused_is_not_on_disk() {
        let dir = std::env::temp_dir().join(format!("velstra-refused-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE);
        // As if the directory could not be synced after the renaming.
        let unsynced = |path: &Path, bytes: &[u8]| {
            std::fs::write(path, bytes)?;
            Err(io::Error::other("injected"))
        };
        assert!(replace_or_restore(&path, b"new", unsynced).is_err());
        assert!(!path.exists());
        std::fs::write(&path, b"old").unwrap();
        let error = replace_or_restore(&path, b"new", unsynced).unwrap_err();
        assert_eq!(error.to_string(), "injected");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        // Nor can the old content be put back.
        let stuck = |path: &Path, _: &[u8]| {
            std::fs::write(path, b"new")?;
            Err(io::Error::other("injected"))
        };
        let error = replace_or_restore(&path, b"new", stuck).unwrap_err();
        assert!(error.to_string().contains("after a restart"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_port_without_its_network_is_left_out() {
        let beneath = config(true, &[("b", 9, Some(5000)), ("a", 9, Some(5001))]);
        let named = |set: NodeConfig| {
            let text = left_out(&beneath, &set)?;
            Some(text.rsplit_once(": ").unwrap().1.to_owned())
        };
        // Another policy is what the override is for.
        let quarantine = config(true, &[("a", 7, Some(5001)), ("b", 7, Some(5000))]);
        assert_eq!(named(quarantine), None);
        assert_eq!(named(config(true, &[])).as_deref(), Some("a, b"));
        let other = config(true, &[("a", 7, None), ("b", 7, Some(5000))]);
        assert_eq!(named(other).as_deref(), Some("a"));
        let without_overlay = config(false, &[("a", 7, Some(5001)), ("b", 7, Some(5000))]);
        assert_eq!(named(without_overlay).as_deref(), Some("a, b"));
    }

    #[test]
    fn a_node_without_networks_loses_only_ports() {
        let beneath = config(false, &[("a", 1, None), ("b", 0, None)]);
        assert_eq!(
            left_out(&beneath, &config(false, &[("a", 7, None), ("b", 7, None)])),
            None
        );
        assert!(left_out(&beneath, &config(false, &[("a", 7, None)])).is_some());
    }
}

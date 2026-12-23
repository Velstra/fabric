//! The configurations operators set on a controller without a cluster.
//!
//! They are often stricter than what they replace, a quarantine for example. So
//! one that cannot be kept is refused, and a file that cannot be read ends the
//! start: without a controller agents keep what they have, while one that forgot
//! an override would give them the weaker configuration.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use prost::Message;
use serde::{Deserialize, Serialize};
use velstra_proto::{InterfaceAssignment, NodeConfig};

const FILE: &str = "overrides.toml";
const FORMAT: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    format: u32,
    overrides: BTreeMap<String, String>,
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

    /// What was saved last; nothing if nothing ever was.
    pub fn load(&self) -> Result<HashMap<String, NodeConfig>> {
        let path = self.path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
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
        let text = toml::to_string(&saved)?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        velstra_raft::replace_file(&self.path(), text.as_bytes())
            .with_context(|| format!("writing {}", self.path().display()))
    }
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

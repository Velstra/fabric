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
use velstra_proto::NodeConfig;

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

pub fn encode(config: &NodeConfig) -> String {
    BASE64_STANDARD.encode(config.encode_to_vec())
}

pub fn decode(text: &str) -> Result<NodeConfig> {
    Ok(NodeConfig::decode(&*BASE64_STANDARD.decode(text)?)?)
}

//! The last configuration this node enforced, kept on disk.
//!
//! An agent that starts applies it at once instead of leaving the node with
//! half an update, or without filters after a reboot, until a controller
//! answers. It also says how old a controller's configuration may be: the mark in
//! it outlives the agent. And it names the ports that were guests', so that one
//! which a later configuration does not know is closed.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use serde::{Deserialize, Serialize};
use velstra_proto::NodeConfig;

/// Where it is unless `--state-dir` says otherwise.
pub const STATE_DIR: &str = "/var/lib/velstra";
const FILE: &str = "applied";
const FORMAT: u32 = 1;

#[derive(Debug, Default, PartialEq)]
pub struct Applied {
    pub config: Option<NodeConfig>,
    pub guests: BTreeSet<String>,
}

/// The first line of the file. The configuration follows it.
#[derive(Serialize, Deserialize)]
struct Header {
    format: u32,
    node: String,
    guests: BTreeSet<String>,
    /// Of the configuration; there is none if it is missing here.
    digest: Option<String>,
}

pub struct Store {
    dir: PathBuf,
    node: String,
    written: Vec<u8>,
}

impl Store {
    pub fn new(dir: &Path, node: &str) -> Self {
        Self {
            dir: dir.to_owned(),
            node: node.to_owned(),
            written: Vec::new(),
        }
    }

    /// What was saved. Nothing is an empty answer; a file that cannot be read or
    /// is damaged is an error.
    pub fn load(&self) -> Result<Applied> {
        let path = self.dir.join(FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Applied::default()),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        let (header, applied) =
            decode(&bytes).with_context(|| format!("{} is damaged", path.display()))?;
        ensure!(
            header.node == self.node,
            "{} is from node {:?}, this is {:?}",
            path.display(),
            header.node,
            self.node
        );
        Ok(applied)
    }

    /// Replace what was saved, so that a crash leaves the old or the new one.
    pub fn save(&mut self, config: Option<&NodeConfig>, guests: &BTreeSet<String>) -> Result<()> {
        let bytes = encode(&self.node, config, guests)?;
        if bytes == self.written {
            return Ok(());
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let (path, new) = (self.dir.join(FILE), self.dir.join(format!("{FILE}.new")));
        let write = || -> io::Result<()> {
            // One left behind may have been created with other rights.
            match std::fs::remove_file(&new) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&new)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&new, &path)?;
            File::open(&self.dir)?.sync_all()
        };
        write().with_context(|| format!("writing {}", path.display()))?;
        self.written = bytes;
        Ok(())
    }
}

/// Forget the configuration in `dir`, and with it which cluster this node
/// follows. Its guests' ports stay known. Returns whether there was one.
pub fn forget(dir: &Path) -> Result<bool> {
    let path = dir.join(FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    match decode(&bytes) {
        Ok((header, applied)) => {
            Store::new(dir, &header.node).save(None, &applied.guests)?;
            Ok(applied.config.is_some())
        }
        Err(_) => {
            std::fs::remove_file(&path)
                .with_context(|| format!("removing the damaged {}", path.display()))?;
            Ok(true)
        }
    }
}

fn encode(node: &str, config: Option<&NodeConfig>, guests: &BTreeSet<String>) -> Result<Vec<u8>> {
    let body = config.map(Message::encode_to_vec);
    let header = Header {
        format: FORMAT,
        node: node.to_owned(),
        guests: guests.clone(),
        digest: body.as_deref().map(digest),
    };
    let mut bytes = serde_json::to_vec(&header)?;
    bytes.push(b'\n');
    bytes.extend(body.unwrap_or_default());
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<(Header, Applied)> {
    let end = (bytes.iter())
        .position(|byte| *byte == b'\n')
        .context("it has no header")?;
    let header: Header = serde_json::from_slice(&bytes[..end]).context("reading its header")?;
    ensure!(header.format == FORMAT, "unknown format {}", header.format);
    let body = &bytes[end + 1..];
    let config = match &header.digest {
        None => None,
        Some(expected) => {
            ensure!(
                digest(body) == *expected,
                "the configuration is not complete"
            );
            Some(NodeConfig::decode(body).context("reading the configuration")?)
        }
    };
    let guests = header.guests.clone();
    Ok((header, Applied { config, guests }))
}

fn digest(bytes: &[u8]) -> String {
    STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use velstra_proto::FabricMark;

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let name = format!("velstra-applied-{name}-{}", std::process::id());
            Self(std::env::temp_dir().join(name))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config() -> NodeConfig {
        NodeConfig {
            version: 4,
            mark: Some(FabricMark {
                cluster: 9,
                epoch: 1,
                index: 12,
            }),
            ..NodeConfig::default()
        }
    }

    fn guests() -> BTreeSet<String> {
        ["tap-a".to_string()].into()
    }

    #[test]
    fn what_was_saved_is_loaded_and_only_root_can_read_it() {
        let dir = Dir::new("round-trip");
        let mut store = Store::new(&dir.0, "n1");
        assert_eq!(store.load().unwrap(), Applied::default());
        store.save(Some(&NodeConfig::default()), &guests()).unwrap();
        store.save(Some(&config()), &guests()).unwrap();
        let applied = Store::new(&dir.0, "n1").load().unwrap();
        assert_eq!(applied.config, Some(config()));
        assert_eq!(applied.guests, guests());
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.0.join(FILE)), 0o600);
        assert_eq!(mode(&dir.0), 0o700);
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn a_damaged_file_and_one_of_another_node_are_errors() {
        let dir = Dir::new("damaged");
        let mut store = Store::new(&dir.0, "n1");
        store.save(Some(&config()), &guests()).unwrap();
        assert!(Store::new(&dir.0, "n2").load().is_err());
        let path = dir.0.join(FILE);
        let bytes = std::fs::read(&path).unwrap();
        for length in 0..bytes.len() {
            std::fs::write(&path, &bytes[..length]).unwrap();
            assert!(store.load().is_err(), "{length} of {} bytes", bytes.len());
        }
        assert!(forget(&dir.0).unwrap());
        assert_eq!(store.load().unwrap(), Applied::default());
    }

    #[test]
    fn forgetting_the_configuration_keeps_the_guests() {
        let dir = Dir::new("forget");
        assert!(!forget(&dir.0).unwrap());
        let mut store = Store::new(&dir.0, "n1");
        store.save(Some(&config()), &guests()).unwrap();
        assert!(forget(&dir.0).unwrap());
        let applied = store.load().unwrap();
        assert_eq!((applied.config, applied.guests), (None, guests()));
        assert!(!forget(&dir.0).unwrap());
    }
}

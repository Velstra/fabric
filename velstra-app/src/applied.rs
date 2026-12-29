//! The last configuration this node enforced, kept on disk.
//!
//! An agent that starts applies it at once instead of leaving the node with
//! half an update, or without filters after a reboot, until a controller
//! answers. It also says how old a controller's configuration may be: the mark in
//! it outlives the agent. A second file names the ports that were guests', so
//! that one which a later configuration does not know is closed. It is apart,
//! because it still counts when the configuration cannot be used.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use serde::{Deserialize, Serialize};
use velstra_proto::NodeConfig;

/// Where it is unless `--state-dir` says otherwise.
pub const STATE_DIR: &str = "/var/lib/velstra";
const CONFIG: &str = "applied";
const GUESTS: &str = "guests";
const FORMAT: u32 = 1;
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What can be used of the files.
#[derive(Debug, Default)]
pub struct Applied {
    pub config: Option<NodeConfig>,
    pub guests: BTreeSet<String>,
    /// Why the rest cannot.
    pub problems: Vec<anyhow::Error>,
}

/// The first line of the file with the configuration, which follows it.
#[derive(Serialize, Deserialize)]
struct Header {
    format: u32,
    /// The version of the agent that wrote it.
    version: String,
    node: String,
    digest: String,
}

pub struct Store {
    dir: PathBuf,
    node: String,
    guests: Content<BTreeSet<String>>,
    config: Content<Vec<u8>>,
    /// Who may own the files.
    owner: u32,
    /// Why what was on disk could not be used, until it is replaced.
    unusable: Option<String>,
    /// What could not be saved.
    unsaved: Option<String>,
}

/// The content of a file: what this process has written, and what should be there
/// instead.
struct Content<T> {
    written: Option<T>,
    unwritten: Option<T>,
}

impl<T> Default for Content<T> {
    fn default() -> Self {
        Self {
            written: None,
            unwritten: None,
        }
    }
}

impl Store {
    pub fn new(dir: &Path, node: &str) -> Self {
        Self {
            dir: dir.to_owned(),
            node: node.to_owned(),
            guests: Content::default(),
            config: Content::default(),
            // SAFETY: the call cannot fail and touches no memory of ours.
            owner: unsafe { libc::geteuid() },
            unusable: None,
            unsaved: None,
        }
    }

    /// What was saved. A file that does not exist is no problem.
    pub fn load(&mut self) -> Applied {
        let mut applied = Applied::default();
        let config = self.read(CONFIG, |bytes| decode(bytes, &self.node));
        match config {
            Ok(config) => applied.config = config,
            Err(error) => applied.problems.push(error),
        }
        match self.read(GUESTS, |bytes| Ok(serde_json::from_slice(bytes)?)) {
            Ok(guests) => applied.guests = guests.unwrap_or_default(),
            Err(error) => applied.problems.push(error),
        }
        self.unusable = joined(
            applied
                .problems
                .iter()
                .map(|problem| format!("{problem:#}")),
        );
        applied
    }

    fn read<T>(&self, file: &str, decode: impl Fn(&[u8]) -> Result<T>) -> Result<Option<T>> {
        let path = self.dir.join(file);
        let read = || -> Result<Option<T>> {
            let metadata = match std::fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            ensure!(
                metadata.uid() == self.owner && metadata.mode() & 0o022 == 0,
                "others can write it"
            );
            decode(&std::fs::read(&path)?).map(Some)
        };
        read().with_context(|| format!("cannot use {}", path.display()))
    }

    /// Replace what was saved. If that fails, the older configuration goes: after
    /// a reboot it might open what the present one closes. [`Self::retry`] tries
    /// again.
    pub fn save(&mut self, config: &NodeConfig, guests: &BTreeSet<String>) -> Result<()> {
        if self.guests.written.as_ref() != Some(guests) {
            self.guests.unwritten = Some(guests.clone());
        }
        let bytes = encode(&self.node, config)?;
        self.config.unwritten = (self.config.written.as_ref() != Some(&bytes)).then_some(bytes);
        self.retry()
    }

    /// Write what could not be written, if there is anything.
    pub fn retry(&mut self) -> Result<()> {
        let guests = self.save_guests();
        let config = self.save_config();
        let problems = [&config, &guests].map(|saved| saved.as_ref().err());
        self.unsaved = joined(problems.into_iter().flatten().map(|(text, _)| text.clone()));
        if self.unsaved.is_none() && self.config.written.is_some() {
            self.unusable = None;
        }
        config.and(guests).map_err(|(_, error)| error)
    }

    fn save_guests(&mut self) -> Result<(), (String, anyhow::Error)> {
        let Some(guests) = &self.guests.unwritten else {
            return Ok(());
        };
        let written = serde_json::to_vec(guests)
            .map_err(Into::into)
            .and_then(|bytes| self.replace(GUESTS, &bytes));
        if let Err(error) = written {
            let problem = "The names of new guests' ports are not on disk";
            return Err((problem.into(), error));
        }
        self.guests.written = self.guests.unwritten.take();
        Ok(())
    }

    fn save_config(&mut self) -> Result<(), (String, anyhow::Error)> {
        let Some(bytes) = &self.config.unwritten else {
            return Ok(());
        };
        let Err(error) = self.replace(CONFIG, bytes) else {
            self.config.written = self.config.unwritten.take();
            return Ok(());
        };
        self.config.written = None;
        let problem = match self.remove() {
            Ok(_) => "The configuration is not on disk: after a reboot this node waits for a \
                      controller"
                .into(),
            Err(error) => {
                format!("An older configuration would be applied after a reboot: {error:#}")
            }
        };
        Err((problem, error))
    }

    pub fn is_unsaved(&self) -> bool {
        self.unsaved.is_some()
    }

    /// What an operator should know, if anything.
    pub fn problem(&self) -> Option<String> {
        joined(
            [&self.unusable, &self.unsaved]
                .into_iter()
                .flatten()
                .cloned(),
        )
    }

    /// So that a crash leaves the old or the new content.
    fn replace(&self, file: &str, bytes: &[u8]) -> Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let (path, new) = (self.dir.join(file), self.dir.join(format!("{file}.new")));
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
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&new, &path)?;
            File::open(&self.dir)?.sync_all()
        };
        write().with_context(|| format!("writing {}", path.display()))
    }

    /// Remove the configuration; the result says whether there was one.
    fn remove(&self) -> Result<bool> {
        let path = self.dir.join(CONFIG);
        let remove = || match std::fs::remove_file(&path) {
            Ok(()) => File::open(&self.dir)?.sync_all().map(|()| true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        };
        remove().with_context(|| format!("removing {}", path.display()))
    }
}

fn joined(problems: impl Iterator<Item = String>) -> Option<String> {
    let problems = problems.collect::<Vec<_>>().join(". ");
    Some(problems).filter(|problems| !problems.is_empty())
}

/// Shared by the task that saves configurations and the one that tries again.
pub type SharedStore = Arc<Mutex<Store>>;

pub fn locked(store: &SharedStore) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wait until the configuration in force is on disk. No other one is applied or
/// saved after that, so that the end of the process cannot come in between.
pub fn finish_saving(store: &SharedStore) {
    std::mem::forget(locked(store));
}

/// Forget the configuration in `dir`, and with it which cluster this node
/// follows. Its guests' ports stay known. Returns whether there was one.
pub fn forget(dir: &Path) -> Result<bool> {
    Store::new(dir, "").remove()
}

fn encode(node: &str, config: &NodeConfig) -> Result<Vec<u8>> {
    let body = config.encode_to_vec();
    let header = Header {
        format: FORMAT,
        version: VERSION.into(),
        node: node.to_owned(),
        digest: digest(&body),
    };
    let mut bytes = serde_json::to_vec(&header)?;
    bytes.push(b'\n');
    bytes.extend(body);
    Ok(bytes)
}

fn decode(bytes: &[u8], node: &str) -> Result<NodeConfig> {
    let end = (bytes.iter())
        .position(|byte| *byte == b'\n')
        .context("it has no header")?;
    let header: Header = serde_json::from_slice(&bytes[..end]).context("reading its header")?;
    let version = &header.version;
    ensure!(
        header.format == FORMAT,
        "version {version} wrote it in the format {}",
        header.format
    );
    ensure!(
        header.node == node,
        "it is from node {:?}, this is {node:?}",
        header.node
    );
    let body = &bytes[end + 1..];
    ensure!(digest(body) == header.digest, "it is not complete");
    let config = NodeConfig::decode(body).context("reading the configuration")?;
    // Decoding drops what it does not know, and that may be what closes a port.
    ensure!(
        config.encoded_len() == body.len(),
        "version {version} wrote it, with settings that this version, {VERSION}, does not know"
    );
    Ok(config)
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

        fn load(&self) -> Applied {
            Store::new(&self.0, "n1").load()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(version: u64) -> NodeConfig {
        NodeConfig {
            version,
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

    /// The configuration is refused, and the guests are known all the same.
    fn assert_refused(dir: &Dir, why: &str) {
        let applied = dir.load();
        assert_eq!((applied.config, applied.guests), (None, guests()), "{why}");
        assert_eq!(applied.problems.len(), 1, "{why}");
        let problem = format!("{:#}", applied.problems[0]);
        assert!(problem.contains(why), "{problem}");
    }

    #[test]
    fn what_was_saved_is_loaded_and_only_root_can_read_it() {
        let dir = Dir::new("round-trip");
        let mut store = Store::new(&dir.0, "n1");
        let nothing = store.load();
        assert!(nothing.config.is_none() && nothing.problems.is_empty());
        store.save(&NodeConfig::default(), &guests()).unwrap();
        store.save(&config(4), &guests()).unwrap();
        let applied = dir.load();
        assert_eq!(applied.config, Some(config(4)));
        assert_eq!(applied.guests, guests());
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.0), 0o700);
        for file in std::fs::read_dir(&dir.0).unwrap() {
            assert_eq!(mode(&file.unwrap().path()), 0o600);
        }
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn a_file_that_is_not_right_is_refused() {
        let dir = Dir::new("damaged");
        let mut store = Store::new(&dir.0, "n1");
        store.save(&config(4), &guests()).unwrap();
        let elsewhere = Store::new(&dir.0, "n2").load();
        assert!(elsewhere.config.is_none() && elsewhere.problems.len() == 1);
        let path = dir.0.join(CONFIG);
        let set_mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o620);
        assert_refused(&dir, "others can write it");
        set_mode(0o600);
        let mut foreign = Store::new(&dir.0, "n1");
        foreign.owner += 1;
        let applied = foreign.load();
        assert!(applied.config.is_none() && applied.guests.is_empty());
        assert_eq!(applied.problems.len(), 2);
        let bytes = std::fs::read(&path).unwrap();
        for length in 0..bytes.len() {
            std::fs::write(&path, &bytes[..length]).unwrap();
            assert_refused(&dir, "cannot use");
        }
        assert!(forget(&dir.0).unwrap());
        assert!(dir.load().problems.is_empty());
    }

    #[test]
    fn settings_of_a_later_version_are_not_dropped_silently() {
        let dir = Dir::new("later");
        Store::new(&dir.0, "n1")
            .save(&config(4), &guests())
            .unwrap();
        let mut body = config(4).encode_to_vec();
        // Field 1000, a number: 1.
        body.extend([0xc0, 0x3e, 1]);
        let header = Header {
            format: FORMAT,
            version: "99.1.0".into(),
            node: "n1".into(),
            digest: digest(&body),
        };
        let mut bytes = serde_json::to_vec(&header).unwrap();
        bytes.push(b'\n');
        bytes.extend(body);
        std::fs::write(dir.0.join(CONFIG), bytes).unwrap();
        assert_refused(&dir, "version 99.1.0 wrote it");
    }

    #[test]
    fn an_older_configuration_goes_if_the_present_one_cannot_be_saved() {
        let dir = Dir::new("full");
        let mut store = Store::new(&dir.0, "n1");
        store.save(&config(4), &guests()).unwrap();
        // Not even root can create a file of that name now.
        let blocker = dir.0.join(format!("{CONFIG}.new"));
        std::fs::create_dir(&blocker).unwrap();
        let other_blocker = dir.0.join(format!("{GUESTS}.new"));
        std::fs::create_dir(&other_blocker).unwrap();
        let more = BTreeSet::from(["tap-a".to_string(), "tap-b".to_string()]);
        store.save(&config(5), &more).unwrap_err();
        assert!(store.problem().unwrap().contains("not on disk"));
        let applied = dir.load();
        assert_eq!((applied.config, applied.guests), (None, guests()));
        store.retry().unwrap_err();
        std::fs::remove_dir(&blocker).unwrap();
        store.retry().unwrap_err();
        assert_eq!(dir.load().config, Some(config(5)));
        assert!(store.problem().unwrap().contains("guests"));
        std::fs::remove_dir(&other_blocker).unwrap();
        store.retry().unwrap();
        assert_eq!(store.problem(), None);
        assert_eq!(dir.load().guests, more);
        // One that is on disk again needs no file.
        std::fs::create_dir(&blocker).unwrap();
        store.save(&config(5), &more).unwrap();
    }

    #[test]
    fn an_unusable_file_is_a_problem_until_it_is_replaced() {
        let dir = Dir::new("unusable");
        let mut store = Store::new(&dir.0, "n1");
        store.load();
        assert_eq!(store.problem(), None);
        store.save(&config(4), &guests()).unwrap();
        std::fs::write(dir.0.join(CONFIG), "").unwrap();
        let mut store = Store::new(&dir.0, "n1");
        store.load();
        // There is nothing to write that would end it.
        store.retry().unwrap();
        assert!(store.problem().unwrap().contains("cannot use"));
        assert!(!store.is_unsaved());
        store.save(&config(5), &guests()).unwrap();
        assert_eq!(store.problem(), None);
    }

    #[test]
    fn the_end_waits_for_a_slow_save_and_allows_no_other() {
        let dir = Dir::new("slow");
        let store = Arc::new(Mutex::new(Store::new(&dir.0, "n1")));
        let (begun, has_begun) = std::sync::mpsc::channel();
        let other = store.clone();
        let saving = std::thread::spawn(move || {
            let mut store = locked(&other);
            begun.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            store.save(&config(5), &guests()).unwrap();
        });
        has_begun.recv().unwrap();
        finish_saving(&store);
        assert_eq!(dir.load().config, Some(config(5)));
        assert!(store.try_lock().is_err());
        saving.join().unwrap();
    }

    #[test]
    fn forgetting_the_configuration_keeps_the_guests() {
        let dir = Dir::new("forget");
        assert!(!forget(&dir.0).unwrap());
        Store::new(&dir.0, "n1")
            .save(&config(4), &guests())
            .unwrap();
        assert!(forget(&dir.0).unwrap());
        let applied = dir.load();
        assert_eq!((applied.config, applied.guests), (None, guests()));
        assert!(!forget(&dir.0).unwrap());
    }
}

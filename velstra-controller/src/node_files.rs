//! The per-node config directory (`--config-dir`): one `<node>.toml` per node.
//!
//! A file that cannot be used must not change what its node does. The node
//! keeps its last valid config, and the problem is shown until it is solved: in
//! the log, in `admin list` and in the REST API. That holds for a file that is
//! gone, empty or cut off as well, because none of these says that somebody
//! wanted the node to be without a policy. `removed = true` says it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use log::{error, info};
use prost::Message;
use velstra_config::{FileConfig, file_config_to_proto};
use velstra_proto::NodeConfig;

use crate::Shared;

/// The pause before a file that is new or has changed is read again. Whoever
/// writes it in place may not have finished.
const SETTLE: Duration = Duration::from_millis(500);

const GONE: &str = "its file is gone; to remove the node, write `removed = true` into its file";
const ALL_GONE: &str = "every node file is gone at once, which looks like a missing mount; to \
                        remove a node, write `removed = true` into its file";
const UNSETTLED: &str = "its file is still being written";

/// What is known from the directory.
#[derive(Default, Clone)]
pub struct NodeFiles {
    /// The directory has been read at least once.
    pub loaded: bool,
    /// The last valid config of each node, without a version.
    pub configs: HashMap<String, NodeConfig>,
    /// The nodes whose file says that they are removed.
    pub removed: BTreeSet<String>,
    /// Why a node's file is not in force, for every file that is not.
    pub problems: BTreeMap<String, String>,
    /// A hash of each file as it was at the last look. Only a file that has not
    /// changed since is used.
    seen: BTreeMap<String, u64>,
    /// Some file has changed since the look before.
    unsettled: bool,
}

/// What a node file says.
enum Content {
    Config(Box<NodeConfig>),
    Removed,
}

impl NodeFiles {
    /// The state after another look at `dir`.
    pub fn rescan(&self, dir: &Path) -> Self {
        let files = match list(dir) {
            Ok(files) => files,
            Err(e) => {
                return self.keep_all(&format!("cannot read the directory: {}", e.root_cause()));
            }
        };
        if files.is_empty() && !self.configs.is_empty() {
            return self.keep_all(ALL_GONE);
        }
        let mut next = Self {
            loaded: true,
            ..Self::default()
        };
        for (node, path) in &files {
            let text = std::fs::read_to_string(path).context("cannot be read");
            if let Ok(text) = &text {
                let hash = hash_of(text);
                next.seen.insert(node.clone(), hash);
                if self.seen.get(node) != Some(&hash) {
                    next.unsettled = true;
                    next.keep(self, node, UNSETTLED);
                    continue;
                }
            }
            match text.and_then(|text| parse(&text)) {
                Ok(Content::Config(config)) => {
                    next.configs.insert(node.clone(), *config);
                }
                Ok(Content::Removed) => {
                    next.removed.insert(node.clone());
                }
                Err(e) => {
                    if !self.problems.contains_key(node) {
                        error!("{}: {e:#}", path.display());
                    }
                    // Without the details, which quote the file.
                    next.keep(self, node, &format!("its file: {e}"));
                }
            }
        }
        for node in self.configs.keys() {
            if !files.contains_key(node) {
                next.keep(self, node, GONE);
            }
        }
        next
    }

    /// Leave `node` as it was in `last`. A file that has only just changed is not
    /// a problem yet if the node has a config.
    fn keep(&mut self, last: &Self, node: &str, problem: &str) {
        let config = last.configs.get(node);
        if let Some(config) = config {
            self.configs.insert(node.to_owned(), config.clone());
        }
        if last.removed.contains(node) {
            self.removed.insert(node.to_owned());
        }
        let known = config.is_some() || last.removed.contains(node);
        let problem = if problem == UNSETTLED && known {
            last.problems.get(node).cloned()
        } else {
            Some(problem.to_owned())
        };
        self.problems
            .extend(problem.map(|problem| (node.to_owned(), problem)));
    }

    /// A hash of what each node's file, or its last valid state, says. Equal
    /// files have equal hashes on every controller.
    pub fn hashes(&self) -> BTreeMap<String, u64> {
        let configs = self.configs.iter().map(|(node, config)| {
            let mut hasher = DefaultHasher::new();
            config.encode_to_vec().hash(&mut hasher);
            (node.clone(), hasher.finish())
        });
        let removed = self.removed.iter().map(|node| (node.clone(), 0));
        configs.chain(removed).collect()
    }

    fn keep_all(&self, problem: &str) -> Self {
        let problems = self.configs.keys().map(|n| (n.clone(), problem.into()));
        Self {
            problems: problems.collect(),
            unsettled: false,
            ..self.clone()
        }
    }
}

fn hash_of(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// The node files in `dir`, by node.
fn list(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut files = BTreeMap::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "toml")
            && let Some(node) = path.file_stem().and_then(|stem| stem.to_str())
        {
            files.insert(node.to_string(), path);
        }
    }
    Ok(files)
}

/// Read and validate the text of a node file into a version-less `NodeConfig`.
fn parse(text: &str) -> Result<Content> {
    let table: toml::Table = toml::from_str(text).context("syntax error")?;
    // An interrupted write leaves an empty file.
    if table.is_empty() {
        bail!("is empty; to remove the node, write `removed = true`");
    }
    if let Some(removed) = table.get("removed") {
        if table.len() > 1 {
            bail!("says `removed` and something else");
        }
        if removed.as_bool() != Some(true) {
            bail!("`removed` can only be true");
        }
        return Ok(Content::Removed);
    }
    let file: FileConfig = toml::from_str(text).context("syntax error")?;
    file.resolve().context("invalid configuration")?; // validate before serving
    Ok(Content::Config(Box::new(file_config_to_proto(&file, 0))))
}

/// Look at the directory and serve what is new in it.
pub async fn refresh(shared: &Shared, dir: &Path) {
    let before = shared.state.read().await.files.clone();
    let mut files = before.rescan(dir);
    if files.unsettled {
        tokio::time::sleep(SETTLE).await;
        files = files.rescan(dir);
    }
    if !files.loaded && !before.loaded {
        error!("cannot read {}; its nodes are not served", dir.display());
    }
    for (node, problem) in &files.problems {
        if before.problems.get(node) == Some(problem) {
            continue;
        }
        let consequence = if files.configs.contains_key(node) {
            "it keeps its last valid configuration"
        } else {
            "it has no configuration and is not served"
        };
        error!("node {node:?}: {problem}; {consequence}");
    }
    for node in before.problems.keys() {
        if files.configs.contains_key(node) && !files.problems.contains_key(node) {
            info!("node {node:?}: its file is in force again");
        }
    }
    let changed = files.configs != before.configs || files.removed != before.removed;
    let mut state = shared.state.write().await;
    state.emptied.extend(files.removed.iter().cloned());
    state.files = files;
    if changed {
        shared.recompute(&mut state);
    }
}

/// Background task: look at the directory every `interval`.
pub async fn watch(shared: Arc<Shared>, dir: PathBuf, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        refresh(&shared, &dir).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let name = format!("velstra-node-files-{name}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, node: &str, text: &str) {
            std::fs::write(self.0.join(format!("{node}.toml")), text).unwrap();
        }

        fn delete(&self, node: &str) {
            std::fs::remove_file(self.0.join(format!("{node}.toml"))).unwrap();
        }

        /// Two looks, with nothing written in between.
        fn settled(&self, files: &NodeFiles) -> NodeFiles {
            let files = files.rescan(&self.0).rescan(&self.0);
            assert!(!files.unsettled);
            files
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn two_nodes(name: &str) -> (Dir, NodeFiles) {
        let dir = Dir::new(name);
        dir.write("a", "drop_icmp = true");
        dir.write("b", "drop_icmp = true");
        let files = dir.settled(&NodeFiles::default());
        assert!(files.loaded && files.problems.is_empty());
        assert_eq!(files.configs.len(), 2);
        (dir, files)
    }

    #[test]
    fn a_file_that_cannot_be_used_leaves_the_last_valid_config_and_is_reported() {
        let (dir, files) = two_nodes("error");
        for text in [
            "drop_icmp = oops",
            "default_action = \"nonsense\"",
            "",
            "\n# drop_icmp = true\n",
            "removed = false",
            "removed = true\ndrop_icmp = true",
        ] {
            dir.write("a", text);
            dir.write("new", text);
            let next = dir.settled(&files);
            assert_eq!(next.configs, files.configs, "{text:?}");
            assert!(next.removed.is_empty(), "{text:?}");
            assert_eq!(next.problems.keys().collect::<Vec<_>>(), ["a", "new"]);
            assert!(!next.problems["a"].contains("oops"), "quotes the file");
        }
        dir.write("a", "log = true");
        dir.delete("new");
        let next = dir.settled(&files);
        assert!(next.problems.is_empty() && next.configs["a"].log);
    }

    #[test]
    fn a_file_is_used_only_after_it_was_read_twice_alike() {
        let (dir, files) = two_nodes("twice");
        let mut now = files.clone();
        for text in ["log = true", "log = true\ndrop_icmp = true"] {
            dir.write("a", text);
            now = now.rescan(&dir.0);
            assert!(now.unsettled && now.problems.is_empty());
            assert_eq!(now.configs, files.configs);
        }
        let done = now.rescan(&dir.0);
        assert!(done.configs["a"].log && done.configs["a"].drop_icmp);

        // A node that has nothing to keep is shown as not ready.
        dir.write("new", "log = true");
        assert_eq!(done.rescan(&dir.0).problems["new"], UNSETTLED);
    }

    #[test]
    fn only_the_marker_removes_a_node() {
        let (dir, files) = two_nodes("removed");
        dir.delete("a");
        let mut gone = files.clone();
        for _ in 0..3 {
            gone = gone.rescan(&dir.0);
            assert_eq!(gone.configs, files.configs);
            assert_eq!(gone.problems.keys().collect::<Vec<_>>(), ["a"]);
        }
        dir.write("a", "removed = true");
        let removed = dir.settled(&gone);
        assert!(removed.problems.is_empty() && removed.removed.contains("a"));
        assert!(!removed.configs.contains_key("a"));
        // The file has done its duty.
        dir.delete("a");
        let after = dir.settled(&removed);
        assert!(after.problems.is_empty() && !after.configs.contains_key("a"));

        // The last node goes the same way.
        dir.write("b", "removed = true");
        assert!(dir.settled(&after).configs.is_empty());
    }

    #[test]
    fn an_unreadable_or_suddenly_empty_directory_changes_nothing() {
        let (dir, files) = two_nodes("mount");
        dir.delete("a");
        dir.delete("b");
        let mut now = files.clone();
        for _ in 0..3 {
            now = now.rescan(&dir.0);
            assert_eq!(now.configs, files.configs);
            assert_eq!(now.problems.len(), 2);
        }
        std::fs::remove_dir(&dir.0).unwrap();
        let next = now.rescan(&dir.0);
        assert!(next.loaded);
        assert_eq!(next.configs, files.configs);
        assert_eq!(next.problems.len(), 2);

        assert!(!NodeFiles::default().rescan(&dir.0).loaded);
    }
}

//! The per-node config directory (`--config-dir`): one `<node>.toml` per node.
//!
//! A file that cannot be used must not change what its node does. The node
//! keeps its last valid config, and the problem is shown until it is solved: in
//! the log, in `admin list` and in the REST API. Deleting a file removes the
//! node, but only if the directory still looks like one. If every file is gone
//! at once, a mount has failed rather than somebody deleted them all.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use log::{error, info};
use velstra_config::{FileConfig, file_config_to_proto};
use velstra_proto::NodeConfig;

use crate::Shared;

/// What is known from the directory.
#[derive(Default, Clone)]
pub struct NodeFiles {
    /// The directory has been read at least once.
    pub loaded: bool,
    /// The last valid config of each node, without a version.
    pub configs: HashMap<String, NodeConfig>,
    /// Why a node's file is not in force, for every file that is not.
    pub problems: BTreeMap<String, String>,
    /// Files that were missing at the last look. Some editors replace a file by
    /// deleting it first, so a file counts as deleted when it is missing twice.
    missing: HashSet<String>,
}

impl NodeFiles {
    /// The state after another look at `dir`, and the nodes whose file was
    /// deleted.
    pub fn rescan(&self, dir: &Path) -> (Self, Vec<String>) {
        let files = match list(dir) {
            Ok(files) => files,
            Err(e) => {
                let problem = format!("cannot read the directory: {}", e.root_cause());
                return (self.keep_all(&problem), Vec::new());
            }
        };
        if files.is_empty() && !self.configs.is_empty() {
            return (self.keep_all("every node file is gone at once"), Vec::new());
        }
        let mut next = Self {
            loaded: true,
            ..Self::default()
        };
        for (node, path) in &files {
            match load(path) {
                Ok(config) => {
                    next.configs.insert(node.clone(), config);
                }
                Err(e) => {
                    if !self.problems.contains_key(node) {
                        error!("{}: {e:#}", path.display());
                    }
                    // Without the details, which quote the file.
                    next.problems.insert(node.clone(), format!("its file: {e}"));
                    let last = self.configs.get(node).cloned();
                    next.configs.extend(last.map(|last| (node.clone(), last)));
                }
            }
        }
        let mut deleted = Vec::new();
        for (node, last) in &self.configs {
            if files.contains_key(node) {
                continue;
            }
            if self.missing.contains(node) {
                deleted.push(node.clone());
            } else {
                next.missing.insert(node.clone());
                next.configs.insert(node.clone(), last.clone());
            }
        }
        (next, deleted)
    }

    fn keep_all(&self, problem: &str) -> Self {
        let problems = self.configs.keys().map(|n| (n.clone(), problem.into()));
        Self {
            problems: problems.collect(),
            missing: HashSet::new(),
            ..self.clone()
        }
    }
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

/// Read and validate one node TOML file into a version-less `NodeConfig`.
fn load(path: &Path) -> Result<NodeConfig> {
    let text = std::fs::read_to_string(path).context("cannot be read")?;
    let file: FileConfig = toml::from_str(&text).context("syntax error")?;
    file.resolve().context("invalid configuration")?; // validate before serving
    Ok(file_config_to_proto(&file, 0))
}

/// Look at the directory once and serve what is new in it.
pub async fn refresh(shared: &Shared, dir: &Path) {
    let before = shared.state.read().await.files.clone();
    let (files, deleted) = before.rescan(dir);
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
        let in_force = files.configs.contains_key(node) && !files.missing.contains(node);
        if in_force && !files.problems.contains_key(node) {
            info!("node {node:?}: its file is in force again");
        }
    }
    let changed = files.configs != before.configs;
    let mut state = shared.state.write().await;
    state.files = files;
    state.emptied.extend(deleted);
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
        let (files, deleted) = NodeFiles::default().rescan(&dir.0);
        assert!(files.loaded && files.problems.is_empty() && deleted.is_empty());
        assert_eq!(files.configs.len(), 2);
        (dir, files)
    }

    #[test]
    fn a_file_with_an_error_leaves_the_last_valid_config_and_is_reported() {
        let (dir, files) = two_nodes("error");
        for text in ["drop_icmp = oops", "default_action = \"nonsense\""] {
            dir.write("a", text);
            dir.write("new", text);
            let (next, deleted) = files.rescan(&dir.0);
            assert!(deleted.is_empty());
            assert_eq!(next.configs, files.configs);
            assert_eq!(next.problems.keys().collect::<Vec<_>>(), ["a", "new"]);
            assert!(!next.problems["a"].contains("oops"), "quotes the file");
        }
        dir.write("a", "log = true");
        dir.delete("new");
        let (next, _) = files.rescan(&dir.0);
        assert!(next.problems.is_empty() && next.configs["a"].log);
    }

    #[test]
    fn a_deleted_file_removes_its_node_on_the_second_look() {
        let (dir, files) = two_nodes("deleted");
        dir.delete("a");
        let (once, deleted) = files.rescan(&dir.0);
        assert!(deleted.is_empty());
        assert_eq!(once.configs, files.configs);
        let (twice, deleted) = once.rescan(&dir.0);
        assert_eq!(deleted, ["a"]);
        assert!(!twice.configs.contains_key("a"));
        // Back in between: not deleted.
        dir.write("a", "drop_icmp = true");
        let (back, deleted) = once.rescan(&dir.0);
        assert!(deleted.is_empty() && back.missing.is_empty());
    }

    #[test]
    fn an_unreadable_or_suddenly_empty_directory_changes_nothing() {
        let (dir, files) = two_nodes("mount");
        dir.delete("a");
        dir.delete("b");
        let mut now = files.clone();
        for _ in 0..3 {
            let (next, deleted) = now.rescan(&dir.0);
            assert!(deleted.is_empty());
            assert_eq!(next.configs, files.configs);
            assert_eq!(next.problems.len(), 2);
            now = next;
        }
        std::fs::remove_dir(&dir.0).unwrap();
        let (next, deleted) = now.rescan(&dir.0);
        assert!(deleted.is_empty() && next.loaded);
        assert_eq!(next.configs, files.configs);
        assert_eq!(next.problems.len(), 2);

        let (never, _) = NodeFiles::default().rescan(&dir.0);
        assert!(!never.loaded);
    }
}

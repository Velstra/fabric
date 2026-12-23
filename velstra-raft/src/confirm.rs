//! How up to date this node's state is known to be.
//!
//! A node that was cut off, or that is still replaying its log, holds an older
//! fabric and cannot tell from its own state. The leader can: it knows when a
//! majority last acknowledged it, and until then nobody else can have committed
//! anything. A follower asks it.

use std::{
    collections::{BTreeMap, hash_map::DefaultHasher},
    hash::{BuildHasher, BuildHasherDefault},
    time::Duration,
};

use anyhow::{Result, bail};
use openraft::{BasicNode, Raft, RaftMetrics};
use serde::{Deserialize, Serialize};

use crate::store::{NodeId, TypeConfig};

/// "Everything committed up to `age_ms` ago has an index of at most `index`."
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmed {
    /// Index of the last entry the leader has applied.
    pub index: u64,
    /// Time since a majority last acknowledged the leader.
    pub age_ms: u64,
    /// What the leader has: see [`Settings`](crate::Settings).
    #[serde(default)]
    pub cluster: u64,
    #[serde(default)]
    pub changed: u64,
    /// See [`hash_of`].
    #[serde(default)]
    pub files: u64,
}

/// A hash of the hashes of all node files.
pub(crate) fn hash_of(files: &BTreeMap<String, u64>) -> u64 {
    BuildHasherDefault::<DefaultHasher>::default().hash_one(files)
}

impl Confirmed {
    pub fn age(&self) -> Duration {
        Duration::from_millis(self.age_ms)
    }
}

/// The confirmation this node can give, if it leads.
pub(crate) async fn confirmed_now(raft: &Raft<TypeConfig>) -> Result<Confirmed> {
    // They were current when they were published. If this process was stopped
    // since, the age in them is wrong, and only the next ones say so.
    let mut metrics = raft.metrics();
    metrics.borrow_and_update();
    metrics.changed().await?;
    let metrics = metrics.borrow().clone();
    confirmed_by_leader(&metrics)
}

/// The confirmation the node with these metrics can give, if it leads.
fn confirmed_by_leader(metrics: &RaftMetrics<NodeId, BasicNode>) -> Result<Confirmed> {
    if let Err(fatal) = &metrics.running_state {
        bail!("raft has stopped: {fatal}");
    }
    if metrics.current_leader != Some(metrics.id) {
        bail!("this controller is not the leader");
    }
    // A leader may not yet know everything its predecessor committed. It does
    // once it has applied the first entry of its own term.
    let applied = metrics
        .last_applied
        .filter(|log| log.leader_id.term == metrics.current_term);
    match (applied, metrics.millis_since_quorum_ack) {
        (Some(log), Some(age_ms)) => Ok(Confirmed {
            index: log.index,
            age_ms,
            ..Confirmed::default()
        }),
        _ => bail!("the leader has just been elected"),
    }
}

#[cfg(test)]
mod tests {
    use openraft::{CommittedLeaderId, LogId};

    use super::*;

    fn leader(term: u64, applied: Option<(u64, u64)>, ack: Option<u64>) -> Result<Confirmed> {
        let mut metrics = RaftMetrics::new_initial(1);
        metrics.current_leader = Some(1);
        metrics.current_term = term;
        metrics.last_applied =
            applied.map(|(term, index)| LogId::new(CommittedLeaderId::new(term, 1), index));
        metrics.millis_since_quorum_ack = ack;
        confirmed_by_leader(&metrics)
    }

    #[test]
    fn only_a_leader_that_applied_an_entry_of_its_term_confirms() {
        let expected = Confirmed {
            index: 9,
            age_ms: 120,
            ..Confirmed::default()
        };
        assert_eq!(leader(3, Some((3, 9)), Some(120)).unwrap(), expected);
        assert!(leader(3, Some((2, 9)), Some(120)).is_err());
        assert!(leader(3, None, Some(120)).is_err());
        assert!(leader(3, Some((3, 9)), None).is_err());
        assert!(confirmed_by_leader(&RaftMetrics::new_initial(1)).is_err());
    }
}

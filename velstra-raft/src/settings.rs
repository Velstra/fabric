//! What the controllers agree on besides the fabric.
//!
//! A member of an earlier version reads the requests that change these settings
//! and ignores them (see [`TopoRequest::RemoveHost`]). Once it is upgraded, its
//! state lacks what the others have, and no log entry will tell it. Therefore
//! every member reports its settings to the leader, and the leader states the
//! newest ones again if they differ. The cluster gets its ID the same way, once
//! every member runs a version that knows of it.
//!
//! [`TopoRequest::RemoveHost`]: crate::store::TopoRequest::RemoveHost

use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    confirm::Confirmed,
    store::{ClusterRequest, NodeId},
};

/// How long a member's report counts. It sends one every second.
const REPORT_VALIDITY: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Random, and only changed by an operator; 0 until it is given. See
    /// [`Mark`](crate::Mark).
    #[serde(default)]
    pub cluster: u64,
    #[serde(default)]
    pub epoch: u64,
    /// Configs an operator has set, by node. Their encoding is the caller's.
    #[serde(default)]
    pub overrides: BTreeMap<String, String>,
    /// Index of the log entry that changed the epoch or the overrides last.
    #[serde(default)]
    pub changed: u64,
}

impl Settings {
    /// Of two members' settings the higher ones are complete.
    fn rank(&self) -> (u64, bool) {
        (self.changed, self.cluster != 0)
    }

    /// Apply the log entry at `index`.
    pub(crate) fn apply(&mut self, request: ClusterRequest, index: u64) -> Result<(), String> {
        match request {
            ClusterRequest::AdoptRestoredState { epoch, after } => {
                self.expect(after)?;
                self.epoch = epoch.max(self.epoch.saturating_add(1));
                self.changed = index;
            }
            ClusterRequest::SetId { id, after } => {
                self.expect(after)?;
                self.cluster = id;
                self.changed = index;
            }
            ClusterRequest::SetOverride {
                node,
                config,
                after,
            } => {
                self.expect(after)?;
                match config {
                    Some(config) => self.overrides.insert(node, config),
                    None => self.overrides.remove(&node),
                };
                self.changed = index;
            }
            ClusterRequest::Restate(settings) => {
                let is_newer = settings.changed > self.changed;
                // Newer settings may still come from a member without the ID.
                let cluster = match self.cluster {
                    known if known == 0 || (is_newer && settings.cluster != 0) => settings.cluster,
                    known => known,
                };
                if is_newer {
                    *self = settings;
                }
                self.cluster = cluster;
            }
        }
        Ok(())
    }

    /// A member that missed the change at `after` must not look as if it knew
    /// everything up to this one.
    fn expect(&self, after: u64) -> Result<(), String> {
        if self.changed == after {
            Ok(())
        } else {
            Err("the settings were changed at the same time; try again".into())
        }
    }
}

/// What a member tells the leader when it asks for a confirmation.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub member: NodeId,
    /// Index of the last entry it has applied.
    pub applied: u64,
    pub cluster: u64,
    pub changed: u64,
    /// Its settings, if the leader's seemed to lack something.
    #[serde(default)]
    pub settings: Option<Settings>,
    /// A hash of each node file in force there, unless the leader has the same.
    #[serde(default)]
    pub files: Option<BTreeMap<String, u64>>,
}

impl Report {
    fn rank(&self) -> (u64, bool) {
        (self.changed, self.cluster != 0)
    }
}

/// The reports this member has received. Only a leader gets any.
#[derive(Default)]
pub(crate) struct Reports(Mutex<BTreeMap<NodeId, (Instant, Report)>>);

impl Reports {
    pub fn add(&self, report: Report) {
        let mut reports = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        reports.insert(report.member, (Instant::now(), report));
    }

    pub fn recent(&self) -> Vec<Report> {
        let mut reports = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        reports.retain(|_, (at, _)| at.elapsed() < REPORT_VALIDITY);
        reports.values().map(|(_, report)| report.clone()).collect()
    }
}

/// What a leader has to state so that every member has the newest settings, and
/// the cluster an ID. `complete` says that `reports` has one of every other
/// member, `applied` is the leader's own index, and `id` the ID to give.
pub(crate) fn restatement(
    own: &Settings,
    applied: u64,
    reports: &[Report],
    complete: bool,
    id: u64,
) -> Option<Settings> {
    // What a report claims beyond the leader's own log says nothing yet.
    let reports = || reports.iter().filter(|report| report.changed <= applied);
    let mut best = own.clone();
    for report in reports() {
        if let Some(settings) = &report.settings
            && settings.rank() > best.rank()
        {
            best = settings.clone();
        }
    }
    if reports().any(|report| report.rank() > best.rank()) {
        // The next report of that member will bring them.
        return None;
    }
    if best.cluster == 0 && complete {
        best.cluster = id;
    }
    let behind = |report: &Report| {
        report.applied >= best.changed
            && (report.changed, report.cluster) != (best.changed, best.cluster)
    };
    (best != *own || reports().any(behind)).then_some(best)
}

/// Whether the settings of a member are older than the leader's, although it has
/// applied what the leader had: it ran an earlier version when they changed.
pub(crate) fn missed_a_change(own: &Settings, applied: u64, leader: &Confirmed) -> bool {
    applied >= leader.index && own.changed < leader.changed
}

/// Whether some member knows settings that `own` lacks.
pub(crate) fn lacks_some(own: &Settings, reports: &[Report]) -> bool {
    reports.iter().any(|report| report.changed > own.changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(node: &str, after: u64) -> ClusterRequest {
        ClusterRequest::SetOverride {
            node: node.into(),
            config: Some("config".into()),
            after,
        }
    }

    fn report(settings: &Settings, applied: u64, whole: bool) -> Report {
        Report {
            member: 2,
            applied,
            cluster: settings.cluster,
            changed: settings.changed,
            settings: whole.then(|| settings.clone()),
            files: None,
        }
    }

    #[test]
    fn the_id_comes_only_when_every_member_would_take_it() {
        let own = Settings::default();
        let other = report(&own, 5, false);
        assert_eq!(restatement(&own, 5, &[], false, 7), None);
        assert_eq!(
            restatement(&own, 5, std::slice::from_ref(&other), false, 7),
            None
        );
        let stated = restatement(&own, 5, &[other], true, 7).unwrap();
        assert_eq!(stated.cluster, 7);

        // It stays, whatever a later leader makes up.
        let mut member = own;
        for id in [7, 8] {
            let mut again = stated.clone();
            again.cluster = id;
            member.apply(ClusterRequest::Restate(again), 6).unwrap();
            assert_eq!(member.cluster, 7);
        }
    }

    #[test]
    fn a_member_that_missed_a_change_gets_it_from_any_other() {
        let mut knows = Settings {
            cluster: 7,
            ..Settings::default()
        };
        let mut missed = Settings::default();
        knows.apply(set("n1", 0), 10).unwrap();
        // It ignored entry 10, and must not take the next one for the whole.
        knows.apply(set("n2", 10), 11).unwrap();
        assert!(missed.apply(set("n2", 10), 11).is_err());

        // The leader knows more.
        let stated = restatement(&knows, 11, &[report(&missed, 11, false)], true, 9).unwrap();
        assert_eq!(stated, knows);
        // It has not applied the entries yet, so nothing is missing.
        let late = report(&missed, 9, false);
        assert_eq!(restatement(&knows, 11, &[late], true, 9), None);
        // The leader is the one that missed it, and waits for the content.
        assert!(lacks_some(&missed, &[report(&knows, 11, false)]));
        let asked = restatement(&missed, 11, &[report(&knows, 11, false)], true, 9);
        assert_eq!(asked, None);
        let stated = restatement(&missed, 11, &[report(&knows, 11, true)], true, 9).unwrap();
        assert_eq!(stated, knows);

        missed.apply(ClusterRequest::Restate(stated), 12).unwrap();
        assert_eq!(missed, knows);
        assert_eq!(
            restatement(&missed, 12, &[report(&knows, 12, false)], true, 9),
            None
        );
    }

    #[test]
    fn a_member_knows_that_it_missed_a_change() {
        let own = Settings::default();
        let leader = Confirmed {
            index: 12,
            changed: 10,
            ..Confirmed::default()
        };
        // It still has to apply it.
        assert!(!missed_a_change(&own, 9, &leader));
        assert!(missed_a_change(&own, 12, &leader));
        let mut knows = own;
        knows.changed = 10;
        assert!(!missed_a_change(&knows, 12, &leader));
    }

    #[test]
    fn a_change_that_overtakes_a_restatement_is_kept() {
        let mut own = Settings {
            cluster: 7,
            ..Settings::default()
        };
        let old = own.clone();
        own.apply(set("n1", 0), 10).unwrap();
        own.apply(ClusterRequest::Restate(old), 11).unwrap();
        assert!(own.overrides.contains_key("n1"));
    }

    #[test]
    fn a_new_id_replaces_the_old_one_everywhere() {
        let old = Settings {
            cluster: 7,
            ..Settings::default()
        };
        let mut own = old.clone();
        let request = |after| ClusterRequest::SetId { id: 8, after };
        assert!(own.apply(request(3), 10).is_err());
        own.apply(request(0), 10).unwrap();
        assert_eq!((own.cluster, own.changed), (8, 10));
        // One that missed it, and a statement from before.
        let stated = restatement(&own, 11, &[report(&old, 11, false)], true, 9).unwrap();
        let mut missed = old.clone();
        missed.apply(ClusterRequest::Restate(stated), 12).unwrap();
        assert_eq!(missed, own);
        own.apply(ClusterRequest::Restate(old), 13).unwrap();
        assert_eq!(own.cluster, 8);
    }

    #[test]
    fn an_adopted_state_has_a_higher_epoch_and_forgets_nothing() {
        let mut own = Settings::default();
        own.apply(set("n1", 0), 3).unwrap();
        for (epoch, expected) in [(100, 100), (50, 101)] {
            let after = own.changed;
            let request = ClusterRequest::AdoptRestoredState { epoch, after };
            own.apply(request, after + 1).unwrap();
            assert_eq!(own.epoch, expected);
        }
        assert!(own.overrides.contains_key("n1"));
    }
}

//! Whether this controller may answer agents.
//!
//! An agent applies what a controller tells it, so a controller that does not
//! know the present configuration has to say so instead of answering. A single
//! controller is its own authority. A member of a cluster knows it while the
//! leader, backed by a majority, confirms again and again that nothing newer has
//! been committed than what this member has applied. After `VALIDITY` without a
//! confirmation it stops answering, and its agents ask another controller or
//! keep what they have.
//!
//! A controller that takes routes from Wren does not have them right after its
//! start, so it waits for them, but not forever ([`crate::evpn::settled`]).

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use log::{info, warn};
use tokio::time::{Instant, sleep, timeout};
use velstra_raft::RaftNode;

use crate::Shared;

/// How long a confirmation holds. Longer than an election, so that agents stay
/// where they are when the leader changes.
const VALIDITY: Duration = Duration::from_secs(10);
/// Pause between two confirmations, and before the first one.
const INTERVAL: Duration = Duration::from_secs(1);
const FIRST_INTERVAL: Duration = Duration::from_millis(200);
/// How long a controller that has just started waits for its cluster's ID.
/// Without one its agents would later not notice another cluster. It does not
/// come while a member runs an earlier version.
const ID_PATIENCE: Duration = Duration::from_secs(10);
/// How long it waits for Wren's routes. BGP needs that long to bring them after
/// a reboot.
pub const ROUTES_PATIENCE: Duration = Duration::from_secs(30);
/// How long an agent with a configuration has to keep it if there are no routes
/// and nobody they could come from. That is how long a running controller keeps
/// them when Wren goes away.
pub const UNKNOWN_ROUTES_PATIENCE: Duration = crate::evpn::STALE_HOLD;
/// After this time a difference between the controllers' node files is none that
/// somebody is just removing.
const FILES_PATIENCE: Duration = Duration::from_secs(30);
/// Longest wait for the leader's answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);
/// How often to look whether the applied state has reached the confirmed one.
const CATCH_UP_POLL: Duration = Duration::from_millis(50);

/// What the controller knows about its own state.
pub struct Readiness {
    clustered: bool,
    /// Everything committed before this moment is in the served state.
    confirmed: Mutex<Option<Instant>>,
    /// Since when the routes from Wren are awaited, unless they are known.
    routes_awaited: Mutex<Option<Instant>>,
    has_a_dump: AtomicBool,
    stopping: AtomicBool,
}

impl Readiness {
    pub fn new(clustered: bool) -> Self {
        Self {
            clustered,
            confirmed: Mutex::new(None),
            routes_awaited: Mutex::new(None),
            has_a_dump: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        }
    }

    /// The controller is about to end, so agents should ask another one.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// Agents get no answer until [`routes_are_known`](Self::routes_are_known).
    pub fn wait_for_routes(&self) {
        *lock(&self.routes_awaited) = Some(Instant::now());
    }

    pub fn routes_are_known(&self) {
        *lock(&self.routes_awaited) = None;
    }

    /// Wren has sent all routes that it knew at that moment.
    pub fn dump_is_there(&self) {
        self.has_a_dump.store(true, Ordering::Relaxed);
    }

    pub fn has_a_dump(&self) -> bool {
        self.has_a_dump.load(Ordering::Relaxed)
    }

    /// Why agents get no answer now, if so. One that has a configuration keeps it
    /// longer while its routes are in doubt.
    pub fn check(&self, has_config: bool) -> Result<(), &'static str> {
        if self.stopping.load(Ordering::Relaxed) {
            return Err("this controller is stopping");
        }
        let patience = match has_config {
            true => UNKNOWN_ROUTES_PATIENCE,
            false => ROUTES_PATIENCE,
        };
        if lock(&self.routes_awaited).is_some_and(|since| since.elapsed() < patience) {
            return Err("this controller is still waiting for the routes from Wren");
        }
        if !self.clustered {
            return Ok(());
        }
        match *lock(&self.confirmed) {
            None => Err("this controller has not caught up with its cluster yet"),
            Some(at) if at.elapsed() >= VALIDITY => {
                Err("this controller has lost contact with the majority of its cluster")
            }
            Some(_) => Ok(()),
        }
    }

    fn confirm(&self, at: Instant) {
        *lock(&self.confirmed) = Some(at);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Background task of a cluster member: renew the confirmation, and wake the
/// config streams when the controller starts or stops answering.
pub async fn follow_cluster(shared: Arc<Shared>, raft: Arc<RaftNode>) {
    let mut answering = false;
    let id_by = Instant::now() + ID_PATIENCE;
    let mut waited_in_vain = false;
    let mut differing_since = BTreeMap::new();
    loop {
        match raft.settle().await {
            Ok(missing) if !missing.is_empty() && !waited_in_vain && Instant::now() >= id_by => {
                waited_in_vain = true;
                warn!(
                    "the cluster has no ID: controller {missing:?} is down or runs an earlier \
                     version. Until then agents do not notice if this cluster is replaced by \
                     another one. If one is not coming back, run `velstra-controller orch \
                     new-cluster-id --without ...`"
                );
            }
            Ok(_) => {}
            Err(e) => log::debug!("cannot settle the cluster's settings: {e:#}"),
        }
        compare_files(&shared, &raft, &mut differing_since).await;
        if let Some(at) = confirm(&shared, &raft, id_by).await {
            shared.readiness.confirm(at);
        }
        let now = shared.readiness.check(false);
        if now.is_ok() != answering {
            answering = now.is_ok();
            match now {
                Ok(()) => info!("caught up with the cluster; answering agents"),
                Err(reason) => warn!("no longer answering agents: {reason}"),
            }
            shared.wake_watchers();
        }
        sleep(if answering { INTERVAL } else { FIRST_INTERVAL }).await;
    }
}

/// The moment up to which the served state is known to be complete.
async fn confirm(shared: &Shared, raft: &RaftNode, id_by: Instant) -> Option<Instant> {
    let files = shared.state.read().await.files.hashes();
    let asked = Instant::now();
    let confirmed = match timeout(ANSWER_TIMEOUT, raft.confirm(files)).await {
        Ok(Ok(confirmed)) => confirmed,
        Ok(Err(e)) => {
            log::debug!("no confirmation from the leader: {e:#}");
            return None;
        }
        Err(_) => {
            log::debug!("no confirmation from the leader in time");
            return None;
        }
    };
    let at = asked.checked_sub(confirmed.age())?;
    // Deriving the configs of a large fabric takes time.
    while asked.elapsed() < VALIDITY {
        let served = shared.state.read().await.mark;
        if let Some(mark) = served.filter(|mark| mark.index >= confirmed.index) {
            if raft.lacks_settings(&confirmed).await {
                log::debug!("this controller still lacks settings of the cluster");
                return None;
            }
            // It is this task that gives the ID, so it cannot wait for it here.
            return (mark.cluster != 0 || Instant::now() >= id_by).then_some(at);
        }
        sleep(CATCH_UP_POLL).await;
    }
    None
}

/// As the leader, show the nodes whose files differ between controllers: what
/// such a node gets depends on the controller its agent asks.
async fn compare_files(shared: &Shared, raft: &RaftNode, since: &mut BTreeMap<String, Instant>) {
    let mut differing = if raft.is_leader() {
        raft.differing_files()
    } else {
        BTreeMap::new()
    };
    since.retain(|node, _| differing.contains_key(node));
    differing.retain(|node, _| {
        let since = since.entry(node.clone()).or_insert_with(Instant::now);
        since.elapsed() >= FILES_PATIENCE
    });
    if shared.state.read().await.differing == differing {
        return;
    }
    let mut state = shared.state.write().await;
    for (node, members) in &differing {
        if !state.differing.contains_key(node) {
            warn!("node {node:?}: its file is not the same on controller {members:?} as here");
        }
    }
    state.differing = differing;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cluster_member_answers_only_on_a_recent_confirmation() {
        assert!(Readiness::new(false).check(false).is_ok());
        let readiness = Readiness::new(true);
        assert!(readiness.check(false).is_err());
        readiness.confirm(Instant::now());
        assert!(readiness.check(false).is_ok());
        readiness.confirm(Instant::now().checked_sub(VALIDITY).unwrap());
        assert!(readiness.check(false).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_routes_from_wren_are_awaited_for_a_while() {
        let readiness = Readiness::new(false);
        readiness.wait_for_routes();
        assert!(readiness.check(false).is_err());
        readiness.routes_are_known();
        assert!(readiness.check(true).is_ok());

        readiness.wait_for_routes();
        tokio::time::advance(ROUTES_PATIENCE).await;
        assert!(readiness.check(false).is_ok());
        assert!(readiness.check(true).is_err());
        tokio::time::advance(UNKNOWN_ROUTES_PATIENCE - ROUTES_PATIENCE).await;
        assert!(readiness.check(true).is_ok());
    }
}

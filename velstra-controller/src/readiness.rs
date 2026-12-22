//! Whether this controller may answer agents.
//!
//! An agent applies what a controller tells it, so a controller that does not
//! know the present configuration has to say so instead of answering. A single
//! controller knows it once it has read its files. A member of a cluster knows
//! it while the leader, backed by a majority, confirms again and again that
//! nothing newer has been committed than what this member has applied. After
//! `VALIDITY` without a confirmation it stops answering, and its agents ask
//! another controller or keep what they have.

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use log::{info, warn};
use tokio::time::{sleep, timeout};
use velstra_raft::RaftNode;

use crate::Shared;

/// How long a confirmation holds. Longer than an election, so that agents stay
/// where they are when the leader changes.
const VALIDITY: Duration = Duration::from_secs(10);
/// Pause between two confirmations, and before the first one.
const INTERVAL: Duration = Duration::from_secs(1);
const FIRST_INTERVAL: Duration = Duration::from_millis(200);
/// Longest wait for the leader's answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);
/// How often to look whether the applied state has reached the confirmed one.
const CATCH_UP_POLL: Duration = Duration::from_millis(50);

/// What the controller knows about its own state.
pub struct Readiness {
    clustered: bool,
    files_loaded: AtomicBool,
    /// Everything committed before this moment is in the served state.
    confirmed: Mutex<Option<Instant>>,
}

impl Readiness {
    pub fn new(clustered: bool) -> Self {
        Self {
            clustered,
            files_loaded: AtomicBool::new(false),
            confirmed: Mutex::new(None),
        }
    }

    /// The node files have been read, or there are none to read.
    pub fn files_loaded(&self) {
        self.files_loaded.store(true, Ordering::SeqCst);
    }

    /// Why agents get no answer now, if so.
    pub fn check(&self) -> Result<(), &'static str> {
        if !self.files_loaded.load(Ordering::SeqCst) {
            return Err("the node configurations have not been read yet");
        }
        if !self.clustered {
            return Ok(());
        }
        let confirmed = *self
            .confirmed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match confirmed {
            None => Err("this controller has not caught up with its cluster yet"),
            Some(at) if at.elapsed() >= VALIDITY => {
                Err("this controller has lost contact with the majority of its cluster")
            }
            Some(_) => Ok(()),
        }
    }

    fn confirm(&self, at: Instant) {
        *self
            .confirmed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(at);
    }
}

/// Background task of a cluster member: renew the confirmation, and wake the
/// config streams when the controller starts or stops answering.
pub async fn follow_cluster(shared: Arc<Shared>, raft: Arc<RaftNode>) {
    let mut answering = false;
    loop {
        if let Some(at) = confirm(&shared, &raft).await {
            shared.readiness.confirm(at);
        }
        let now = shared.readiness.check();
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
async fn confirm(shared: &Shared, raft: &RaftNode) -> Option<Instant> {
    let asked = Instant::now();
    let confirmed = match timeout(ANSWER_TIMEOUT, raft.confirm()).await {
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
        let served = shared.state.read().await.mark.map(|mark| mark.index);
        if served.is_some_and(|index| index >= confirmed.index) {
            return Some(at);
        }
        sleep(CATCH_UP_POLL).await;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_controller_answers_once_its_files_are_read() {
        let readiness = Readiness::new(false);
        assert!(readiness.check().is_err());
        readiness.files_loaded();
        assert!(readiness.check().is_ok());
    }

    #[test]
    fn a_cluster_member_answers_only_on_a_recent_confirmation() {
        let readiness = Readiness::new(true);
        readiness.files_loaded();
        assert!(readiness.check().is_err());
        readiness.confirm(Instant::now());
        assert!(readiness.check().is_ok());
        readiness.confirm(Instant::now().checked_sub(VALIDITY).unwrap());
        assert!(readiness.check().is_err());
    }
}

//! Follows this node's configuration on whichever controller is alive.
//!
//! The agent only ever reads from its `WatchConfig` stream, so a controller
//! that loses power or its cable leaves a connection that looks open and says
//! nothing. [`controller_client`](crate::controller_client) probes every
//! connection; this module leaves a dead one and asks the next controller.

use std::{
    hash::{BuildHasher, RandomState},
    time::Duration,
};

use log::{info, warn};
use tonic::Streaming;
use velstra_proto::NodeConfig;

use crate::controller_client::{TlsOptions, watch_any};

/// Pauses between rounds in which no controller answered: doubled, capped.
const BACKOFF_FLOOR: Duration = Duration::from_millis(500);
const BACKOFF_CEIL: Duration = Duration::from_secs(10);
/// All agents of a lost controller notice within seconds of each other. Each
/// waits a random part of this before it moves, so they do not arrive at once.
const MOVE_SPREAD: Duration = Duration::from_secs(1);

/// This node's configuration, from any of the controllers.
pub struct ConfigFeed {
    endpoints: Vec<String>,
    node_id: String,
    tls: Option<TlsOptions>,
    /// Index of the controller to ask first.
    next: usize,
    stream: Option<Open>,
    backoff: Backoff,
}

struct Open {
    messages: Streaming<NodeConfig>,
    endpoint: String,
    /// Version of the last config received on this connection. Versions are
    /// counted per controller and mean nothing on another connection.
    version: Option<u64>,
}

impl ConfigFeed {
    /// `first` is the index of the controller to ask first, normally the one
    /// that served the initial config.
    pub fn new(
        endpoints: Vec<String>,
        node_id: String,
        tls: Option<TlsOptions>,
        first: usize,
    ) -> Self {
        Self {
            endpoints,
            node_id,
            tls,
            next: first,
            stream: None,
            backoff: Backoff::new(),
        }
    }

    /// Wait for the next config. The first one after every (re)connect is
    /// returned even if nothing changed. Waits for as long as no controller
    /// answers; the caller's last config stays in force meanwhile.
    pub async fn next(&mut self) -> NodeConfig {
        loop {
            let Some(open) = self.stream.as_mut() else {
                self.connect().await;
                continue;
            };
            match open.messages.message().await {
                Ok(Some(config)) => {
                    self.backoff.reset();
                    if open.version == Some(config.version) {
                        continue; // the same config again
                    }
                    open.version = Some(config.version);
                    return config;
                }
                Ok(None) => warn!("{} closed the config stream; reconnecting", open.endpoint),
                Err(e) => warn!("lost controller {}: {e}; reconnecting", open.endpoint),
            }
            self.stream = None;
            // Ask this one again only after all others.
            self.next = (self.next + 1) % self.endpoints.len();
            tokio::time::sleep(random_part(MOVE_SPREAD)).await;
        }
    }

    /// Drop the connection so that the next call to [`next`](Self::next)
    /// returns the desired config again, even if it has not changed.
    pub fn restart(&mut self) {
        self.stream = None;
    }

    async fn connect(&mut self) {
        match watch_any(&self.endpoints, self.next, &self.node_id, &self.tls).await {
            Ok((messages, index)) => {
                let endpoint = self.endpoints[index].clone();
                info!("watching config from {endpoint}");
                self.next = index;
                self.stream = Some(Open {
                    messages,
                    endpoint,
                    version: None,
                });
            }
            Err(e) => {
                let pause = self.backoff.next();
                warn!(
                    "no controller reachable ({e:#}); retrying in {:.1}s, keeping the last config",
                    pause.as_secs_f32()
                );
                tokio::time::sleep(pause).await;
            }
        }
    }
}

/// Doubling pauses, each shortened by up to half at random.
pub struct Backoff(Duration);

impl Backoff {
    pub fn new() -> Self {
        Self(BACKOFF_FLOOR)
    }

    pub fn reset(&mut self) {
        self.0 = BACKOFF_FLOOR;
    }

    pub fn next(&mut self) -> Duration {
        let full = self.0;
        self.0 = (full * 2).min(BACKOFF_CEIL);
        full - random_part(full / 2)
    }
}

/// A random duration below `limit`. Spreads load; not for anything secret.
fn random_part(limit: Duration) -> Duration {
    let random = RandomState::new().hash_one(0u8) as u32;
    limit.mul_f64(f64::from(random) / (f64::from(u32::MAX) + 1.0))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tokio::time::timeout;

    use super::*;
    use crate::controller_client::fake::Controller;

    fn feed(controllers: &[&Controller]) -> ConfigFeed {
        let endpoints = controllers.iter().map(|c| c.url.clone()).collect();
        ConfigFeed::new(endpoints, "node".into(), None, 0)
    }

    /// The case that kept agents on a controller without power: the connection
    /// stays open, nothing is refused or reset, nothing ever arrives again.
    #[tokio::test]
    async fn a_silent_controller_is_left_and_a_change_still_arrives() {
        let (first, second) = (Controller::start(1).await, Controller::start(10).await);
        let mut feed = feed(&[&first, &second]);
        assert_eq!(feed.next().await.version, 1);

        first.silence();
        let silent = Instant::now();
        second.publish(11);
        let config = timeout(Duration::from_secs(15), feed.next())
            .await
            .expect("the agent stayed on the silent controller");
        assert_eq!(config.version, 11);
        assert!(silent.elapsed() > Duration::from_secs(4), "left too early");
    }

    /// Connections to the dead controller still open (its kernel, or a proxy in
    /// front of it, accepts them), so the attempt itself needs a deadline too.
    #[tokio::test]
    async fn a_controller_that_accepts_but_never_answers_is_passed_over() {
        let (first, second) = (Controller::start(1).await, Controller::start(10).await);
        first.silence();
        let mut feed = feed(&[&first, &second]);
        let config = timeout(Duration::from_secs(8), feed.next())
            .await
            .expect("the first controller was waited for");
        assert_eq!(config.version, 10);
    }

    #[tokio::test]
    async fn a_quiet_but_living_controller_is_kept() {
        let (first, second) = (Controller::start(1).await, Controller::start(10).await);
        let mut feed = feed(&[&first, &second]);
        assert_eq!(feed.next().await.version, 1);
        // Longer than two probe intervals and their timeout.
        assert!(
            timeout(Duration::from_secs(16), feed.next()).await.is_err(),
            "the agent left a controller that only had nothing to say"
        );
        first.publish(2);
        assert_eq!(feed.next().await.version, 2);
        assert_eq!(first.watches(), 1);
        assert_eq!(second.watches(), 0);
    }

    #[tokio::test]
    async fn a_restart_returns_an_unchanged_config_from_the_same_controller() {
        let (first, second) = (Controller::start(1).await, Controller::start(10).await);
        let mut feed = feed(&[&first, &second]);
        assert_eq!(feed.next().await.version, 1);
        feed.restart();
        assert_eq!(feed.next().await.version, 1);
        assert_eq!(second.watches(), 0);
    }

    #[test]
    fn pauses_grow_to_the_ceiling_and_never_fall_below_half() {
        let mut backoff = Backoff::new();
        let mut full = BACKOFF_FLOOR;
        for _ in 0..8 {
            let pause = backoff.next();
            assert!(pause <= full && pause >= full / 2, "{pause:?} of {full:?}");
            full = (full * 2).min(BACKOFF_CEIL);
        }
        backoff.reset();
        assert!(backoff.next() <= BACKOFF_FLOOR);
    }
}

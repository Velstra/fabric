//! Follows this node's configuration on whichever controller is alive.
//!
//! The agent only ever reads from its `WatchConfig` stream, so a controller
//! that loses power or its cable leaves a connection that looks open and says
//! nothing. [`controller_client`](crate::controller_client) probes every
//! connection; this module leaves a dead one and asks the next controller.

use std::{
    collections::{BTreeMap, hash_map::DefaultHasher},
    hash::{BuildHasher, BuildHasherDefault, RandomState},
    time::{Duration, Instant},
};

use log::{info, warn};
use tokio::time::timeout;
use tonic::Streaming;
use velstra_proto::{FabricMark, NodeConfig, NodeRequest};

use crate::controller_client::{CALL_TIMEOUT, TlsOptions, watch_any};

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
    /// Whether the node has a config already.
    has_config: bool,
    /// The mark of the last config returned.
    held: Option<FabricMark>,
    /// Since when each controller has sent only configs that are not applied.
    refused: BTreeMap<String, Instant>,
}

struct Open {
    messages: Streaming<NodeConfig>,
    endpoint: String,
    /// Version of the last config received on this connection. Versions are
    /// counted per controller and mean nothing on another connection.
    version: Option<u64>,
}

impl ConfigFeed {
    pub fn new(endpoints: Vec<String>, node_id: String, tls: Option<TlsOptions>) -> Self {
        Self {
            endpoints: in_order_of(&node_id, endpoints),
            node_id,
            tls,
            next: 0,
            stream: None,
            backoff: Backoff::new(),
            has_config: false,
            held: None,
            refused: BTreeMap::new(),
        }
    }

    /// Continue from a config that is in force already: one that would take the
    /// node back from it is refused.
    pub fn resume(&mut self, config: &NodeConfig) {
        self.held = config.mark;
        self.has_config = true;
    }

    /// Wait for the next config. The first one after every (re)connect is
    /// returned even if nothing changed. Waits for as long as no controller has
    /// one to give; the caller's last config stays in force meanwhile. A config
    /// that would take the node back is never returned.
    pub async fn next(&mut self) -> NodeConfig {
        loop {
            let Some(open) = self.stream.as_mut() else {
                self.connect().await;
                continue;
            };
            let useful = open.version.is_some();
            // A live connection on which the first config does not arrive.
            let patience = if useful { Duration::MAX } else { CALL_TIMEOUT };
            let received = match timeout(patience, open.messages.message()).await {
                Ok(received) => received.map_err(|status| status.to_string()),
                Err(_) => Err("no config in time".into()),
            };
            match received {
                Ok(Some(config)) if open.version == Some(config.version) => continue,
                Ok(Some(config)) => match admit(&mut self.held, &config) {
                    Ok(()) => {
                        self.backoff.reset();
                        open.version = Some(config.version);
                        self.refused.remove(&open.endpoint);
                        self.has_config = true;
                        return config;
                    }
                    Err(reason) => {
                        let since = (self.refused.entry(open.endpoint.clone()))
                            .or_insert_with(Instant::now);
                        warn!(
                            "ignoring the config from {} for {} s now, the last one stays: {reason}",
                            open.endpoint,
                            since.elapsed().as_secs()
                        );
                    }
                },
                Ok(None) => warn!("{} closed the config stream; reconnecting", open.endpoint),
                Err(e) => warn!("lost controller {}: {e}; reconnecting", open.endpoint),
            }
            self.stream = None;
            // Ask this one again only after all others.
            self.next = (self.next + 1) % self.endpoints.len();
            // A connection that brought nothing is a failed attempt.
            let pause = if useful {
                random_part(MOVE_SPREAD)
            } else {
                self.backoff.next()
            };
            tokio::time::sleep(pause).await;
        }
    }

    /// Drop the connection so that the next call to [`next`](Self::next)
    /// returns the desired config again, even if it has not changed.
    pub fn restart(&mut self) {
        self.stream = None;
    }

    async fn connect(&mut self) {
        let request = NodeRequest {
            node_id: self.node_id.clone(),
            has_config: self.has_config,
        };
        match watch_any(&self.endpoints, self.next, &request, &self.tls).await {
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
                    "no controller has a config for node {:?} ({e:#}); asking again in {:.1}s",
                    self.node_id,
                    pause.as_secs_f32()
                );
                tokio::time::sleep(pause).await;
            }
        }
    }
}

/// Accept `config` in place of one with the mark `held`, or say why not.
fn admit(held: &mut Option<FabricMark>, config: &NodeConfig) -> Result<(), String> {
    // A controller of an earlier version sends this for every node it does not
    // know, or does not know yet.
    if config.is_without_content() && !config.intentionally_empty {
        return Err("it is empty, and does not say that this is meant".into());
    }
    match (&held, &config.mark) {
        // Zero is the mark of a cluster that has no ID yet, because one of its
        // controllers is of an earlier version.
        (Some(held), Some(new))
            if held.cluster != 0 && new.cluster != held.cluster && new.epoch <= held.epoch =>
        {
            return Err(format!(
                "it is from another cluster ({}, this node follows {}). If the cluster was \
                 built anew and is complete, run `velstra-controller orch adopt-restored-state`",
                cluster_name(new.cluster),
                cluster_name(held.cluster)
            ));
        }
        (Some(held), Some(new)) if (new.epoch, new.index) < (held.epoch, held.index) => {
            return Err(format!(
                "it is older ({}/{}, this node has {}/{}). If the cluster was restored \
                 from a backup, run `velstra-controller orch adopt-restored-state`",
                new.epoch, new.index, held.epoch, held.index
            ));
        }
        (Some(_), None) => {
            return Err(
                "it does not say how old it is. If this controller replaces a \
                 cluster, or an upgrade was undone, stop this agent, run \
                 `velstra forget-configuration` and start it again"
                    .into(),
            );
        }
        _ => {}
    }
    let cluster_of = |mark: &Option<FabricMark>| mark.map_or(0, |mark| mark.cluster);
    let cluster = cluster_of(&config.mark);
    if cluster != 0 && cluster != cluster_of(held) {
        info!("following cluster {} from now on", cluster_name(cluster));
    }
    *held = config.mark;
    Ok(())
}

fn cluster_name(id: u64) -> String {
    if id == 0 {
        "without an ID".into()
    } else {
        format!("{id:016x}")
    }
}

/// The controllers in an order that differs from node to node, so that the
/// agents of a lost controller spread over all the others.
fn in_order_of(node_id: &str, mut endpoints: Vec<String>) -> Vec<String> {
    let hash = BuildHasherDefault::<DefaultHasher>::default();
    endpoints.sort_by_cached_key(|endpoint| hash.hash_one((node_id, endpoint)));
    endpoints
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
    use super::*;
    use crate::controller_client::fake::{Controller, config};

    /// A feed that asks the controllers in the order given.
    fn feed(controllers: &[&Controller]) -> ConfigFeed {
        let endpoints: Vec<_> = controllers.iter().map(|c| c.url.clone()).collect();
        let mut feed = ConfigFeed::new(endpoints.clone(), "node".into(), None);
        feed.endpoints = endpoints;
        feed
    }

    const CLUSTER: u64 = 7;

    fn marked(version: u64, epoch: u64, index: u64) -> NodeConfig {
        NodeConfig {
            mark: Some(FabricMark {
                cluster: CLUSTER,
                epoch,
                index,
            }),
            ..config(version)
        }
    }

    async fn nothing_arrives(feed: &mut ConfigFeed) {
        let received = timeout(Duration::from_secs(3), feed.next()).await;
        assert!(received.is_err(), "applied {received:?}");
    }

    /// What a controller of an earlier version sends before it knows the node.
    #[tokio::test]
    async fn an_empty_config_is_never_applied_unless_it_is_meant() {
        let controller = Controller::start(1).await;
        controller.publish_config(NodeConfig::default());
        let mut feed = feed(&[&controller]);
        nothing_arrives(&mut feed).await;

        controller.publish(2);
        assert_eq!(feed.next().await.version, 2);
        controller.publish_config(NodeConfig {
            version: 3,
            ..Default::default()
        });
        nothing_arrives(&mut feed).await;
        controller.publish_config(NodeConfig {
            version: 4,
            intentionally_empty: true,
            ..Default::default()
        });
        assert_eq!(feed.next().await.version, 4);
    }

    #[tokio::test]
    async fn an_older_config_is_not_applied_and_another_controller_is_asked() {
        let (first, second) = (Controller::start(1).await, Controller::start(1).await);
        first.publish_config(marked(1, 0, 20));
        second.publish_config(marked(7, 0, 19));
        let mut feed = feed(&[&first, &second]);
        assert_eq!(feed.next().await.version, 1);
        first.silence();
        let received = timeout(Duration::from_secs(20), feed.next()).await;
        assert!(received.is_err(), "went back to {received:?}");
        assert!(second.watches() >= 1);

        // The other one has caught up; nothing else about its config changed.
        second.publish_config(marked(7, 0, 20));
        let caught_up = timeout(Duration::from_secs(30), feed.next()).await;
        assert_eq!(caught_up.expect("stayed away").version, 7);
    }

    #[test]
    fn only_an_operator_takes_a_node_back() {
        let mut held = None;
        for (config, accepted) in [
            (config(1), true),        // a controller without marks
            (marked(1, 0, 50), true), // the upgrade
            (marked(1, 0, 50), true),
            (marked(1, 0, 49), false),
            (config(1), false),
            (marked(1, 1_700_000_000, 3), true), // adopt-restored-state
            (marked(1, 0, 60), false),
            (marked(1, 1_700_000_000, 4), true),
        ] {
            let admitted = admit(&mut held, &config);
            assert_eq!(admitted.is_ok(), accepted, "{:?} {admitted:?}", config.mark);
        }
    }

    /// A cluster built anew counts from the start, and passes the index of the
    /// old one before it knows every port.
    #[test]
    fn another_cluster_is_followed_only_after_an_operator_said_so() {
        let of = |cluster, epoch, index| NodeConfig {
            mark: Some(FabricMark {
                cluster,
                epoch,
                index,
            }),
            ..config(1)
        };
        let mut held = None;
        for (config, accepted) in [
            (of(0, 0, 50), true), // not every controller is upgraded
            (of(7, 0, 49), false),
            (of(7, 0, 50), true), // now they are
            (of(8, 0, 9000), false),
            (of(0, 0, 9000), false), // built anew, no leader yet
            (of(8, 1_700_000_000, 3), true),
            (of(7, 0, 60), false),
            (of(9, 1_700_000_000, 9000), false),
        ] {
            let admitted = admit(&mut held, &config);
            assert_eq!(admitted.is_ok(), accepted, "{:?} {admitted:?}", config.mark);
        }
    }

    #[test]
    fn nodes_ask_the_controllers_in_different_orders() {
        let controllers = ["a", "b", "c"].map(|c| format!("http://{c}:50051"));
        let orders: Vec<_> = (0..60)
            .map(|n| in_order_of(&format!("n{n}"), controllers.to_vec()))
            .collect();
        assert_eq!(orders[0], in_order_of("n0", controllers.to_vec()));
        for lost in &controllers {
            for heir in controllers.iter().filter(|c| *c != lost) {
                let moved = orders.iter().filter(|order| {
                    let at = order.iter().position(|c| c == lost).unwrap();
                    order[(at + 1) % order.len()] == *heir
                });
                assert!(moved.count() >= 10, "few nodes go from {lost} to {heir}");
            }
        }
    }

    /// A controller that ends every stream at once must not be asked in a loop.
    #[tokio::test]
    async fn a_controller_without_a_config_is_asked_ever_more_rarely() {
        let controller = Controller::start(1).await;
        controller.refuse(true);
        let mut feed = feed(&[&controller]);
        nothing_arrives(&mut feed).await;
        let asked = controller.watches();
        assert!((2..=6).contains(&asked), "asked {asked} times in 3 s");
        controller.refuse(false);
        let config = timeout(Duration::from_secs(8), feed.next()).await;
        assert_eq!(config.expect("gave up").version, 1);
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

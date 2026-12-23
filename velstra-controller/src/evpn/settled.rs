//! When the routes from Wren are complete after the controller's start.
//!
//! Wren sends what it knows at once, but after a reboot its BGP sessions are
//! still coming up, and a config without their routes would take these away from
//! agents that have them. Wren does not tell when it is done, so this asks for
//! its sessions: once all of them are up, there are routes, and no more have come
//! for a while, nothing more is expected.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use log::{debug, info, warn};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{Instant, sleep, timeout},
};

use crate::{
    Shared,
    readiness::{ROUTES_PATIENCE, UNKNOWN_ROUTES_PATIENCE},
};

const INTERVAL: Duration = Duration::from_millis(500);
/// Routes of a session come in bursts, with pauses shorter than this.
const QUIET: Duration = Duration::from_secs(3);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// What Wren can still be waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sessions {
    /// It has nobody to get routes from.
    None,
    AllUp,
    SomeUp,
    AllDown,
}

impl Sessions {
    async fn ask(socket: &Path) -> std::io::Result<Self> {
        let evpn = ask(socket, "show evpn").await?;
        if evpn.contains("not enabled") || evpn.starts_with("no evpn instances") {
            return Ok(Self::None);
        }
        Ok(Self::parse(&ask(socket, "show bgp neighbors").await?))
    }

    /// Lines like `10.0.0.2 AS 65002 Established hold 90`.
    fn parse(neighbors: &str) -> Self {
        let states = neighbors.lines().filter_map(|line| {
            let mut words = line.split_whitespace().skip(1);
            (words.next() == Some("AS")).then(|| words.nth(1)).flatten()
        });
        let (up, down): (Vec<_>, Vec<_>) = states
            .filter(|state| *state != "admin-shutdown")
            .partition(|state| *state == "Established");
        match (up.is_empty(), down.is_empty()) {
            (true, true) => Self::None,
            (false, true) => Self::AllUp,
            (false, false) => Self::SomeUp,
            (true, false) => Self::AllDown,
        }
    }
}

async fn ask(socket: &Path, command: &str) -> std::io::Result<String> {
    let exchange = async {
        let mut stream = UnixStream::connect(socket).await?;
        stream.write_all(format!("{command}\n").as_bytes()).await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        Ok(answer)
    };
    timeout(ANSWER_TIMEOUT, exchange)
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// Watches the number of routes and the sessions.
struct Settling {
    since: Instant,
    /// The number of routes, `None` before Wren has sent any list, with all
    /// sessions up or not.
    seen: (Option<usize>, bool),
    unchanged_since: Instant,
}

impl Settling {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            since: now,
            seen: (None, false),
            unchanged_since: now,
        }
    }

    /// Whether the routes are complete, as far as anyone can tell.
    fn is_over(&mut self, routes: Option<usize>, sessions: Option<Sessions>) -> bool {
        let seen = (routes, sessions == Some(Sessions::AllUp));
        if seen != self.seen {
            (self.seen, self.unchanged_since) = (seen, Instant::now());
        }
        let is_quiet = self.unchanged_since.elapsed() >= QUIET;
        let is_late = self.since.elapsed() >= ROUTES_PATIENCE;
        match (routes, sessions) {
            (_, Some(Sessions::None)) => true,
            (None, _) => false,
            // A route reflector sends its routes only once it has them itself.
            (Some(count), Some(Sessions::AllUp)) => (is_quiet && count > 0) || is_late,
            // A neighbour that is gone for good.
            (Some(_), Some(Sessions::SomeUp)) => is_late,
            (Some(count), _) => is_late && count > 0,
        }
    }
}

/// Tell the agents' side once the routes are complete.
pub async fn wait_for_routes(socket: PathBuf, shared: Arc<Shared>) {
    let mut settling = Settling::new();
    let mut warned = false;
    loop {
        let sessions = Sessions::ask(&socket).await;
        if let Err(error) = &sessions {
            debug!("evpn: cannot ask wren for its sessions: {error}");
        }
        let routes = match shared.readiness.has_a_dump() {
            true => Some(shared.evpn_learned.read().await.keys().len()),
            false => None,
        };
        let waited = settling.since.elapsed();
        if settling.is_over(routes, sessions.ok()) {
            info!("evpn: the routes from wren are complete after {waited:.1?}");
            break;
        }
        if waited >= UNKNOWN_ROUTES_PATIENCE {
            warn!("evpn: still no routes from wren; agents lose those they have");
            break;
        }
        if waited >= ROUTES_PATIENCE && !warned {
            warned = true;
            warn!(
                "evpn: no routes from wren and no BGP session. Agents that have a configuration \
                 keep it, and get no changes, for up to {UNKNOWN_ROUTES_PATIENCE:?} after the start"
            );
        }
        sleep(INTERVAL).await;
    }
    shared.readiness.routes_are_known();
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    #[test]
    fn the_sessions_are_read() {
        let up = "10.0.0.2 AS 65002 Established hold 90 \"to AS 1 Idle\"\n";
        let down = "10.0.0.3 AS 4200000000 Idle\n";
        let off = "10.0.0.4 AS 65004 admin-shutdown\n";
        for (answer, expected) in [
            ("no bgp neighbors configured\n".to_string(), Sessions::None),
            (off.into(), Sessions::None),
            (format!("{up}{off}"), Sessions::AllUp),
            (format!("{up}{down}"), Sessions::SomeUp),
            (format!("{down}{off}"), Sessions::AllDown),
        ] {
            assert_eq!(Sessions::parse(&answer), expected, "{answer}");
        }
    }

    /// Seconds until the routes count as complete, for `wren` that says after so
    /// many seconds how many routes and which sessions it has.
    async fn seconds(wren: impl Fn(u64) -> (Option<usize>, Option<Sessions>)) -> Option<u64> {
        let mut settling = Settling::new();
        for second in 0..100 {
            let (routes, sessions) = wren(second);
            if settling.is_over(routes, sessions) {
                return Some(second);
            }
            advance(Duration::from_secs(1)).await;
        }
        None
    }

    #[tokio::test(start_paused = true)]
    async fn routes_are_complete_when_no_more_are_expected() {
        use Sessions::{AllDown, AllUp, SomeUp};
        // Without EVPN there is nothing to wait for.
        assert_eq!(seconds(|_| (None, Some(Sessions::None))).await, Some(0));
        // A fabric without routes looks like one whose route reflector is up and
        // sends them later.
        assert_eq!(seconds(|_| (Some(0), Some(AllUp))).await, Some(30));
        let reflected = |at| match at {
            0..12 => (Some(0), Some(AllUp)),
            _ => (Some(5), Some(AllUp)),
        };
        assert_eq!(seconds(reflected).await, Some(15));
        // The first list has one route, and the others are still coming.
        let converging = |at| match at {
            0..5 => (Some(1), Some(SomeUp)),
            5..9 => (Some(at as usize), Some(AllUp)),
            _ => (Some(9), Some(AllUp)),
        };
        assert_eq!(seconds(converging).await, Some(12));
        // One neighbour never comes, or routes never stop changing.
        assert_eq!(seconds(|_| (Some(4), Some(SomeUp))).await, Some(30));
        let restless = |at| (Some(at as usize), Some(AllUp));
        assert_eq!(seconds(restless).await, Some(30));
        // Nobody to ask: an empty list proves nothing.
        assert_eq!(seconds(|_| (Some(0), Some(AllDown))).await, None);
        assert_eq!(seconds(|_| (None, None)).await, None);
        let late = |at| match at {
            0..50 => (Some(0), Some(AllDown)),
            _ => (Some(0), Some(SomeUp)),
        };
        assert_eq!(seconds(late).await, Some(50));
    }
}

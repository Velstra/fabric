//! A local **query socket** for the running agent (roadmap C23).
//!
//! The agent owns the eBPF maps, so it is the only process that can answer "what
//! is this firewall doing right now". Until this existed the only way to see the
//! counters was to scrape them out of the agent's journal — which meant the answer
//! depended on `--stats-interval` having been set, on log retention, and on
//! whatever the last dump happened to contain. The flow table could not be seen at
//! all.
//!
//! A Unix socket with a one-line request/response protocol, mirroring the control
//! socket the co-located Wren daemon exposes:
//!
//! ```text
//! status            → readiness and the last configuration error
//! undelivered       → frames that native XDP cannot deliver: per line the
//!                     interface they are for and those they come from, or `none`
//! stats             → the per-CPU counter table, summed
//! hooks             → per interface: XDP native, generic or none, and why (JSON).
//!                     `merges_segments` names devices whose merged TCP segments a
//!                     generic hook cannot send on
//! capacity          → observed raw state-map occupancy and 80% pressure status (JSON)
//! ha-status         → actual forwarding authority and standby replica freshness
//! firewall-states   → complete active firewall-state table
//! firewall-state-summary [limit] → active total and bounded state sample
//! rule-stats [limit] → exact counters, total-rule count and ring overflows
//! packet-events [limit] → events not yet returned to this (legacy) request
//! packet-events-since <id> [limit] [epoch] → events after a reader's cursor (from run
//!                   `epoch`), as JSON
//! packet-events-tail [limit] → the newest events; consumes nothing
//! flows [limit]     → the live NAT flow table (0 = all; default 100)
//! top [limit]       → hosts ranked by the traffic volume attributed to them
//! cgnat <ip>        → the WAN port block an internal address holds
//! blocks            → sources blocked at run time, and for how much longer
//! flowspec          → the BGP FlowSpec rules in force, and what was refused
//! block <cidr> [s]  → block a source for a while (roadmap C11)
//! unblock <cidr>    → lift one early (`all` lifts every one)
//! reload            → reconcile the validated local configuration in place
//! reload-reset      → also invalidate the previous policy namespace's state
//! expire-state <nat|firewall> <scan-limit> → reclaim expired state now (never gates traffic)
//! port <name>       → `filtered` or `closed` once the link may go up; until then
//!                     `waiting: <reason>`, `down` or `missing`
//! reconcile-links   → hook what appeared; `ok`, or `held-down: <link>…` naming
//!                     the held links still down because their hooks are not
//!                     in place (everything else reconciled)
//! ```
//!
//! This is a privileged local control interface: reload commands apply the
//! validated file and block/unblock manage transient source blocks. The socket
//! lives in the appliance's root-owned 0700 `/run` directory; its directory
//! permissions govern access to these mutations as well as the diagnostics.

use std::{path::PathBuf, sync::Arc};

use log::{info, warn};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Mutex,
};

use crate::{
    firewall::Firewall,
    flows::{render_flows, render_top_talkers},
};

/// How many flows `flows` returns when the caller names no limit. A full table can
/// be tens of thousands of entries; a default dump should be readable, and asking
/// for `flows 0` is the explicit way to say "all of it".
const DEFAULT_FLOW_LIMIT: usize = 100;

/// How long a run-time block lasts when the caller names no duration.
const DEFAULT_BLOCK_SECS: u64 = 3600;

/// The longest a run-time block may last. A day is already far beyond "react to
/// what you just saw"; anything an operator wants to hold longer belongs in the
/// configuration, where it is written down and survives a restart on purpose.
const MAX_BLOCK_SECS: u64 = 86_400;

/// How often expired blocks are swept up. A block whose deadline passed must lift
/// itself without anyone asking — otherwise the deadline is only a promise kept
/// when someone happens to run `blocks`.
const BLOCK_SWEEP: std::time::Duration = std::time::Duration::from_secs(10);

/// Lift expired run-time blocks, forever. Spawned alongside [`serve`].
pub async fn expire_blocks_loop(firewall: Arc<Mutex<Firewall>>) {
    let mut tick = tokio::time::interval(BLOCK_SWEEP);
    loop {
        tick.tick().await;
        let lifted = firewall.lock().await.expire_blocks();
        if lifted > 0 {
            info!("lifted {lifted} expired run-time block(s)");
        }
    }
}

/// Serve the query socket at `path` until the process ends.
///
/// A stale socket file from a previous run is removed first: the agent is
/// restarted far more often than the path changes, and refusing to start because
/// yesterday's socket file is still there would be a self-inflicted outage.
pub async fn serve(
    path: PathBuf,
    firewall: Arc<Mutex<Firewall>>,
    config: Option<PathBuf>,
    ha: crate::ha::Shared,
) {
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = match UnixListener::bind(&path) {
        Ok(l) => {
            pin_socket_permissions(&path);
            l
        }
        Err(e) => {
            // Diagnostics must never take the data plane with them.
            warn!("query socket {} unavailable: {e}", path.display());
            return;
        }
    };
    info!("query socket listening on {}", path.display());
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let fw = firewall.clone();
                let source = config.clone();
                let ha = ha.clone();
                tokio::spawn(async move { handle(stream, fw, source, ha).await });
            }
            Err(e) => {
                warn!("query socket accept failed: {e}");
                // Keep the listener alive across transient descriptor/resource
                // exhaustion, without spinning on an immediately-ready error.
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
    }
}

/// Answer one request. Errors are reported to the caller as text rather than
/// logged and dropped — someone is waiting on this socket for an answer.
async fn handle(
    stream: UnixStream,
    firewall: Arc<Mutex<Firewall>>,
    config: Option<PathBuf>,
    ha: crate::ha::Shared,
) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await.is_err() {
        return;
    }
    let reply = if line.trim() == "ha-status" {
        format!("{}\n", ha.lock().await.telemetry(crate::ha::now_ns()))
    } else {
        respond(line.trim(), &firewall, config.as_deref()).await
    };
    let _ = reader.get_mut().write_all(reply.as_bytes()).await;
}

/// Dispatch one command to its rendering.
async fn respond(
    line: &str,
    firewall: &Arc<Mutex<Firewall>>,
    config: Option<&std::path::Path>,
) -> String {
    let mut tokens = line.split_whitespace();
    let verb = tokens.next().unwrap_or("");
    // Collected rather than consumed one at a time: reading the limit off the
    // iterator here would swallow the argument every *other* verb needs, and the
    // resulting bug is silent — the command works, it just acts on the wrong
    // token.
    let args: Vec<&str> = tokens.collect();
    let limit = parse_limit(args.first().copied());
    match verb {
        "expire-state" => {
            let Some((table, limit)) = expiry_request(&args) else {
                return format!("usage: expire-state <nat|firewall> <1..={MAX_EXPIRY_SCAN}>\n");
            };
            // One immediate pass of the background collector: it never closes
            // the datapath gate, so it can neither stall nor block traffic
            // (DP-41).
            match crate::reclaim::expire_now(firewall, table, limit).await {
                Ok(report) => format!("{report}\n"),
                Err(error) => format!("error: expiry maintenance: {error:#}\n"),
            }
        }
        "reload" | "reload-reset" => {
            let Some(path) = config else {
                return "error: node is controller-managed or has no config file\n".into();
            };
            match velstra_config::load_file(path) {
                Err(e) => format!("error: invalid configuration: {e:#}\n"),
                Ok(cfg) => {
                    let mut fw = firewall.lock().await;
                    if fw.requires_restart(&cfg) {
                        return "restart-required\n".into();
                    }
                    match fw.reconfigure_with_reset(&cfg, verb == "reload-reset") {
                        Ok(()) => "ok\n".into(),
                        Err(e) => format!("error: applying configuration: {e:#}\n"),
                    }
                }
            }
        }
        "reconcile-links" => {
            let mut fw = firewall.lock().await;
            match fw.reconcile_links() {
                Err(e) => format!("error: reconciling packet hooks: {e:#}\n"),
                Ok(()) => held_down_reply(&fw.dark_held_links()),
            }
        }
        "port" => {
            let [name] = args[..] else {
                return "usage: port <interface>\n".into();
            };
            match firewall.lock().await.port_state(name) {
                Ok(state) => format!("{state}\n"),
                Err(error) => format!("error: reading the state of {name}: {error:#}\n"),
            }
        }
        "status" => match firewall.lock().await.configuration_status() {
            Ok(status) => status,
            Err(error) => format!("error: reading configuration state: {error:#}\n"),
        },
        "undelivered" => {
            let delivery = firewall.lock().await.delivery();
            match tokio::task::spawn_blocking(move || delivery.unreachable())
                .await
                .map_err(anyhow::Error::from)
                .and_then(|found| found)
            {
                Ok(lost) if lost.is_empty() => "none\n".into(),
                Ok(lost) => (lost.iter())
                    .map(|(to, from)| {
                        let from = Vec::from_iter(from.iter().map(String::as_str)).join(" ");
                        format!("{to} {from}\n")
                    })
                    .collect(),
                Err(error) => format!("error: {error:#}\n"),
            }
        }
        "stats" => {
            let fw = firewall.lock().await;
            match fw.read_stats() {
                // The agent's own log health rides along: records dropped
                // because the log output (journald) stopped reading.
                Ok(stats) => format!(
                    "{}  {:<20} {:>14}\n  {:<20} {:>14}\n",
                    stats.render(),
                    "log_lines_dropped",
                    crate::logwriter::dropped(),
                    "log_lines_suppressed",
                    crate::dplog::suppressed()
                ),
                Err(e) => format!("error: reading statistics: {e:#}\n"),
            }
        }
        // A primary `--iface` without its hook, one name per line; empty when
        // every primary is attached.
        "missing-interfaces" => firewall
            .lock()
            .await
            .waiting_primaries()
            .into_iter()
            .map(|name| format!("{name}\n"))
            .collect(),
        // Not part of `status`: what reads that compares the whole answer.
        "hooks" => {
            let (mut hooks, delivery) = {
                let firewall = firewall.lock().await;
                (firewall.hooks(), firewall.delivery())
            };
            // Without an answer the hooks are still worth telling.
            let merged = tokio::task::spawn_blocking(move || delivery.merged()).await;
            for (name, devices) in merged.unwrap_or_default() {
                hooks[name]["merges_segments"] = Vec::from_iter(devices).into();
            }
            format!("{hooks}\n")
        }
        "capacity" => format!("{}\n", crate::capacity::query(firewall.clone()).await),
        "firewall-states" => {
            let fw = firewall.lock().await;
            match fw.read_firewall_states() {
                Ok(value) => format!("{value}\n"),
                Err(e) => format!("error: reading firewall states: {e:#}\n"),
            }
        }
        "firewall-state-summary" => {
            let fw = firewall.lock().await;
            match fw.read_firewall_state_summary(limit.unwrap_or(200).clamp(1, 1000)) {
                Ok(value) => format!("{value}\n"),
                Err(error) => format!("error: reading firewall state summary: {error:#}\n"),
            }
        }
        "rule-stats" => {
            let snapshot = { firewall.lock().await.rule_counter_snapshot() };
            match snapshot {
                Ok(snapshot) => match tokio::task::spawn_blocking(move || {
                    snapshot.read(limit.filter(|limit| *limit > 0).unwrap_or(usize::MAX))
                })
                .await
                {
                    Ok(Ok(value)) => format!("{value}\n"),
                    Ok(Err(error)) => format!("error: reading rule counters: {error:#}\n"),
                    Err(error) => format!("error: rule counter task failed: {error}\n"),
                },
                Err(error) => format!("error: opening rule counters: {error:#}\n"),
            }
        }
        "packet-events" => {
            let mut fw = firewall.lock().await;
            match fw.read_packet_events(limit.unwrap_or(100)) {
                Ok(rows) => rows.into_iter().map(|row| format!("{row}\n")).collect(),
                Err(e) => format!("error: reading packet events: {e:#}\n"),
            }
        }
        // Readers keep their own cursor; none of them consumes another's events.
        "packet-events-since" => {
            let Some(cursor) = args.first().and_then(|t| t.parse::<u64>().ok()) else {
                return "usage: packet-events-since <id> [limit]\n".to_string();
            };
            let limit = parse_limit(args.get(1).copied()).unwrap_or(512);
            // The run the cursor came from, third so a reader that predates it
            // is unaffected and an older agent simply ignores it.
            let epoch = args.get(2).and_then(|t| t.parse::<u64>().ok());
            match firewall
                .lock()
                .await
                .packet_events_since(cursor, epoch, limit)
            {
                Ok(page) => format!("{page}\n"),
                Err(e) => format!("error: reading packet events: {e:#}\n"),
            }
        }
        "packet-events-tail" => match firewall
            .lock()
            .await
            .packet_events_tail(limit.unwrap_or(100))
        {
            Ok(rows) => rows.into_iter().map(|row| format!("{row}\n")).collect(),
            Err(e) => format!("error: reading packet events: {e:#}\n"),
        },
        "flows" | "top" => {
            let mut fw = firewall.lock().await;
            match fw.read_flows().await {
                Ok(flows) => {
                    if verb == "flows" {
                        render_flows(&flows, limit.unwrap_or(DEFAULT_FLOW_LIMIT))
                    } else {
                        render_top_talkers(&flows, limit.unwrap_or(10))
                    }
                }
                Err(e) => format!("error: reading the flow table: {e:#}\n"),
            }
        }
        // Deterministic CGNAT (C16): which WAN ports an internal address holds.
        // Answered by the agent rather than by the CLI so the reply comes from the
        // *same* arithmetic the data plane hands ports out with — a second
        // implementation would eventually name the wrong subscriber.
        "cgnat" => {
            let Some(addr) = args
                .first()
                .and_then(|t| t.parse::<std::net::Ipv4Addr>().ok())
                .map(|ip| ip.octets())
            else {
                return "usage: cgnat <internal-ipv4>\n".to_string();
            };
            let fw = firewall.lock().await;
            match fw.cgnat_blocks(addr) {
                Ok(blocks) if blocks.is_empty() => {
                    "no interface is configured with cgnat port blocks\n".to_string()
                }
                Ok(blocks) => {
                    let mut out = String::new();
                    for (iface, first, last) in blocks {
                        let a = addr;
                        out.push_str(&format!(
                            "{}.{}.{}.{} -> ports {first}-{last} on {iface}\n",
                            a[0], a[1], a[2], a[3]
                        ));
                    }
                    out
                }
                Err(e) => format!("error: reading the cgnat layout: {e:#}\n"),
            }
        }
        // Run-time source blocks (roadmap C11): a detector acts on what it saw.
        // Every block carries a deadline — see `Firewall::expire_blocks` for why
        // an appliance must not be able to lock an address out indefinitely on
        // its own reading of a packet.
        "blocks" => {
            let mut fw = firewall.lock().await;
            fw.expire_blocks();
            let blocks = fw.runtime_blocks();
            if blocks.is_empty() {
                "no run-time blocks\n".to_string()
            } else {
                let mut out = String::new();
                for (cidr, secs) in blocks {
                    out.push_str(&format!("{cidr} blocked, {secs}s remaining\n"));
                }
                out
            }
        }
        // A3. Both halves, always: a feed that is being consumed and enforcing
        // nothing looks exactly like one that is not being consumed, and the
        // difference is what somebody needs during an attack.
        "flowspec" => {
            let fw = firewall.lock().await;
            let (rules, refused) = fw.flowspec_state();
            let mut out = String::new();
            if rules.is_empty() {
                out.push_str("no flowspec rules in force\n");
            } else {
                out.push_str(&format!("{} rule(s) in force\n", rules.len()));
                for rule in rules {
                    let end = match (rule.src, rule.dst) {
                        (Some(src), _) => format!("from {src}"),
                        (_, Some(dst)) => format!("to {dst}"),
                        _ => "from anywhere".to_string(),
                    };
                    let port = if rule.key.port == 0 {
                        String::new()
                    } else {
                        format!("/{}", rule.key.port)
                    };
                    out.push_str(&format!(
                        "  {:?} proto {}{} {}\n",
                        rule.action, rule.key.proto, port, end
                    ));
                }
            }
            if !refused.is_empty() {
                out.push_str(&format!(
                    "{} advertised rule(s) NOT enforced\n",
                    refused.len()
                ));
                for (spec, why) in refused {
                    out.push_str(&format!("  [{spec}]: {why}\n"));
                }
            }
            out
        }
        "block" => {
            let Some(cidr) = args.first() else {
                return "usage: block <cidr> [seconds]\n".to_string();
            };
            let secs = args
                .get(1)
                .and_then(|t| t.parse::<u64>().ok())
                .unwrap_or(DEFAULT_BLOCK_SECS);
            if secs == 0 || secs > MAX_BLOCK_SECS {
                return format!("error: a block lasts 1..={MAX_BLOCK_SECS} seconds\n");
            }
            let mut fw = firewall.lock().await;
            match fw.block_source(cidr, std::time::Duration::from_secs(secs)) {
                Ok(true) => format!("blocked {cidr} for {secs}s\n"),
                // Not an error: the caller asked for an outcome that already
                // holds, and permanently. Saying so beats reporting success and
                // letting the expiry later switch the operator's block off.
                Ok(false) => {
                    format!("{cidr} is already blocked by the configuration; left as it is\n")
                }
                Err(e) => format!("error: blocking {cidr}: {e:#}\n"),
            }
        }
        "unblock" => {
            let Some(cidr) = args.first() else {
                return "usage: unblock <cidr|all>\n".to_string();
            };
            let mut fw = firewall.lock().await;
            // `all` exists for the false-positive storm: a rule that was too broad
            // blocks a dozen addresses in a minute, and lifting them one at a time
            // is exactly the wrong thing to be doing at that moment.
            if *cidr == "all" {
                match fw.unblock_all() {
                    Ok(0) => "no run-time blocks to lift\n".to_string(),
                    Ok(n) => format!("lifted {n} run-time block(s)\n"),
                    Err(e) => format!("error: lifting run-time blocks: {e:#}\n"),
                }
            } else {
                match fw.unblock_source(cidr) {
                    Ok(true) => format!("unblocked {cidr}\n"),
                    Ok(false) => format!("{cidr} is not blocked at run time\n"),
                    Err(e) => format!("error: unblocking {cidr}: {e:#}\n"),
                }
            }
        }
        "" => "usage: stats | flows [limit] | top [limit] | cgnat <ip> | blocks | \
               block <cidr> [seconds] | unblock <cidr>\n"
            .to_string(),
        other => {
            format!(
                "error: unknown query {other:?}; try: status | stats | flows | top | cgnat | \
                 blocks | block | unblock\n"
            )
        }
    }
}

/// The most entries one `expire-state` call walks.
const MAX_EXPIRY_SCAN: usize = 65_536;

fn expiry_request<'a>(args: &[&'a str]) -> Option<(&'a str, usize)> {
    let [table @ ("nat" | "firewall"), limit] = args else {
        return None;
    };
    let limit = limit.parse::<usize>().ok()?;
    (1..=MAX_EXPIRY_SCAN)
        .contains(&limit)
        .then_some((*table, limit))
}

/// Parse an optional limit argument. An unparseable one yields `None` (the
/// default) rather than an error: a diagnostics command should answer with
/// something useful instead of arguing about its arguments.
fn parse_limit(token: Option<&str>) -> Option<usize> {
    token.and_then(|t| t.parse().ok())
}

/// The `reconcile-links` answer once everything else reconciled. Held links
/// still down are their own answer, not an `error:` — their segment is dark,
/// which is the fail-closed state, not a broken reconcile — so a caller can
/// tell "this link cannot be hooked" from "the reconcile itself failed" and
/// decide which of them a commit may not survive.
fn held_down_reply(dark: &[String]) -> String {
    if dark.is_empty() {
        "ok\n".into()
    } else {
        format!("held-down: {}\n", dark.join(" "))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn expiry_command_requires_an_explicit_bounded_table() {
        assert_eq!(
            super::expiry_request(&["nat", "65536"]),
            Some(("nat", 65536))
        );
        assert_eq!(
            super::expiry_request(&["firewall", "1"]),
            Some(("firewall", 1))
        );
        for args in [
            &[][..],
            &["nat"][..],
            &["all", "2"],
            &["nat", "0"],
            &["nat", "65537"],
            &["nat", "oops"],
            &["nat", "1", "extra"],
        ] {
            assert!(super::expiry_request(args).is_none());
        }
    }
    use super::*;

    #[test]
    fn dark_held_links_are_named_apart_from_a_failed_reconcile() {
        assert_eq!(held_down_reply(&[]), "ok\n");
        let reply = held_down_reply(&["lan0".into(), "eth2".into()]);
        assert_eq!(reply, "held-down: lan0 eth2\n");
        assert!(!reply.starts_with("error:"));
    }

    #[test]
    fn a_limit_is_optional_and_a_bad_one_falls_back() {
        assert_eq!(parse_limit(None), None);
        assert_eq!(parse_limit(Some("25")), Some(25));
        // Explicitly "all", which the renderers take as no cap.
        assert_eq!(parse_limit(Some("0")), Some(0));
        // Garbage means "you get the default", not an error page.
        assert_eq!(parse_limit(Some("lots")), None);
        assert_eq!(parse_limit(Some("-3")), None);
    }
}

/// Pin the socket's permissions instead of inheriting the process umask.
///
/// `bind` creates the file with `0666 & !umask`, so what a caller may do with
/// this socket depended on how the service manager happened to launch us — a
/// `umask 0` override (not exotic under systemd drop-ins) left it connectable
/// by every local user, and behind it sit the firewall's internals. Root-only,
/// explicitly: the deployment that wants a broader audience grants it through
/// group ownership on the parent directory, which is a decision made where the
/// users are defined rather than defaulted here.
fn pin_socket_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        // The socket still works for root; saying so beats failing the agent.
        log::warn!("could not pin permissions on {}: {e}", path.display());
    }
}

#[cfg(test)]
mod socket_permissions {
    use std::os::unix::fs::PermissionsExt;

    /// The socket's mode is this code's decision, not the launcher's.
    ///
    /// Whatever umask this test process happens to run under, the pinned mode
    /// comes out 0600 — which is the whole point: before the pin, the answer to
    /// "who may talk to the firewall's control socket" was whatever
    /// `0666 & !umask` came to under the service manager of the day.
    #[tokio::test]
    async fn the_socket_mode_is_pinned_not_inherited() {
        let dir = std::env::temp_dir().join(format!("velstra-sock-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("query.sock");
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        super::pin_socket_permissions(&path);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            mode, 0o600,
            "the control socket's permissions are back to depending on the umask"
        );
    }
}

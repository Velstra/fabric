//! # Velstra control plane
//!
//! The user-space daemon and CLI. It compiles the eBPF data plane in (via the
//! build script), loads it, programs the firewall maps, attaches the XDP hook,
//! and reports live statistics. Config comes from either a local TOML file or a
//! central [controller](velstra_controller) over gRPC, which can push live
//! updates that are re-applied to the maps without detaching.
//!
//! ```text
//! velstra run      --iface eth0 --config rules.toml             # local config
//! velstra run      --iface eth0 --controller http://ctl:50051   # central config
//! velstra validate rules.toml                                   # parse + print
//! ```

mod btf;
mod capacity;
mod conntrack_sync;
mod controller_client;
mod controller_watch;
mod dplog;
mod firewall;
mod flow_revocation;
mod flows;
mod flowspec;
mod ha;
mod host_inventory;
mod ipfix;
mod local_destination;
mod logwriter;
mod mapping;
mod notify;
mod packet_events;
mod parallel_load;
mod persist;
mod policy_tries;
mod portal;
mod query;
mod reclaim;
mod route_lookup;
mod routes;
mod spb;
mod state_tables;
mod wren;

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use clap::{Args, Parser, Subcommand};
use log::{error, info, warn};
use tokio::{signal, sync::Mutex};
use velstra_config::RuntimeConfig;

use crate::{
    controller_client::Reporter,
    controller_watch::{Backoff, ConfigFeed},
    firewall::{AttachMode, Firewall},
};

/// Velstra — a next-gen, eBPF/XDP software-defined networking stack.
#[derive(Debug, Parser)]
#[command(name = "velstra", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
// The CLI command enum is parsed once at startup; the size difference between a
// large `Run` and a tiny `Validate` is irrelevant here.
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Load the firewall, attach it to an interface and serve (requires root).
    Run(RunArgs),
    /// Install or explicitly disable the persistent HA kernel guard.
    HaGuard(ValidateArgs),
    /// Parse a config file and print the resolved ruleset. No privileges needed.
    Validate(ValidateArgs),
    /// Load every program into the kernel verifier without attaching to a NIC.
    VerifyEbpf(VerifyEbpfArgs),
    /// Detach every hook and drop all connection state a persisting agent
    /// (`[state] persist = true`) left pinned. Run only with the agent stopped.
    ReleaseDatapath,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Network interface to attach to. Repeat `--iface` to attach to several
    /// (e.g. the client-facing and backend-facing NICs) so bidirectional NAT
    /// state is shared across them. At least one is required unless
    /// `--auto-attach` or `--controller` is set. One that does not exist yet at
    /// start (a VLAN, bridge or tunnel still being created) is not an error:
    /// the agent warns, attaches it when it appears, warns again every minute
    /// while it is missing and lists it in the `missing-interfaces` query. Any
    /// other failure to look an interface up still stops the agent.
    #[arg(short, long, num_args = 1..)]
    iface: Vec<String>,

    /// Auto-attach to interfaces whose name starts with this prefix as they
    /// appear (e.g. `--auto-attach tap` or `tap*`) — for VMs/pods joining the
    /// fabric without listing every interface. Their policy comes from the
    /// config's `[[interface]]` assignments, else `--auto-policy`.
    #[arg(long)]
    auto_attach: Option<String>,

    /// Policy id assigned to auto-attached interfaces not named in the config.
    #[arg(long, default_value_t = 0)]
    auto_policy: u32,

    /// Serve a privileged query/control socket (`stats`, `flows`, `reload`,
    /// `expire-state`). Place it in a root-owned 0700 directory; access permits
    /// policy changes and bounded maintenance, not only diagnostics.
    /// Unset ⇒ no socket.
    #[arg(long)]
    query_socket: Option<PathBuf>,

    /// Serve the captive-portal socket at this path (`sessions`, `allow`,
    /// `revoke`), so a portal can admit a device it has just authenticated.
    /// Separate from `--query-socket` on purpose: this is the only socket on
    /// which anything can be opened, and it should be possible to run the
    /// diagnostics one without it. Unset ⇒ no socket, and no way in.
    #[arg(long)]
    portal_socket: Option<PathBuf>,

    /// Serve the port-mapping socket at this path (`mappings`, `map`, `unmap`),
    /// so a NAT-PMP/PCP daemon can open an inbound port for a while. A third
    /// socket rather than a third verb on an existing one: opening an inbound
    /// port is a different amount of trust than admitting a guest or adding a
    /// drop, and a service that needs one should not be handed the others.
    #[arg(long)]
    mapping_socket: Option<PathBuf>,

    /// Path to a local TOML config. Mutually exclusive with `--controller`.
    #[arg(short, long, conflicts_with = "controllers")]
    config: Option<PathBuf>,

    /// Controller endpoint(s), e.g. `https://10.0.0.1:50051`. Repeatable for an
    /// HA controller cluster: the node fetches its config from the first
    /// reachable controller and, if that one goes down, fails over to the next.
    /// Config reads are served by any cluster member (leader or follower).
    #[arg(long = "controller")]
    controllers: Vec<String>,

    /// Node identity sent to the controller. Defaults to the system hostname.
    #[arg(long)]
    node_id: Option<String>,

    /// PEM CA certificate to verify the controller (enables TLS).
    #[arg(long, requires = "controllers")]
    tls_ca: Option<PathBuf>,
    /// Client certificate for mutual TLS to the controller.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// Client private key for mutual TLS to the controller.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Server name to validate against the controller's certificate.
    #[arg(long)]
    tls_domain: Option<String>,

    /// Orchestrator endpoint(s), e.g. `https://10.0.0.1:50052`. Repeatable.
    /// When set, this node self-registers as a VTEP host with the controller
    /// (`AddHost`) so the orchestrator can place ports on it — the agent's side
    /// of the Kubernetes CNI integration. Uses the same TLS as `--controller`.
    #[arg(long = "orchestrator")]
    orchestrators: Vec<String>,
    /// This node's underlay VTEP IPv4, advertised in self-registration. Required
    /// with `--orchestrator`.
    #[arg(long, requires = "orchestrators")]
    vtep_ip: Option<String>,
    /// Underlay interface whose MAC is advertised in self-registration. Defaults
    /// to the first `--iface`.
    #[arg(long)]
    underlay_iface: Option<String>,
    /// Encapsulation advertised in self-registration.
    #[arg(long, value_enum, default_value_t = EncapArg::Vxlan)]
    encap: EncapArg,

    /// This host's SRv6 locator as `prefix/len` (e.g. `fc00:0:1::/64`), advertised
    /// in self-registration. Required with `--encap srv6` and refused without it:
    /// every service SID this host instantiates, and the outer source it sends
    /// from, are derived from it, so an SRv6 host without one has an endpoint that
    /// encapsulates nowhere. The controller refuses the mismatch either way rather
    /// than defaulting one from the other.
    #[arg(long)]
    srv6_locator: Option<String>,

    /// Keep the filters in place while no agent runs, and hand connections to
    /// the next one. On by default with `--controller`; a local `--config` says
    /// so in `[state] persist`. `velstra release-datapath` removes them.
    #[arg(long, action = clap::ArgAction::Set, requires = "controllers")]
    persist: Option<bool>,

    /// XDP attach mode.
    #[arg(long, value_enum, default_value_t = AttachMode::Auto)]
    xdp_mode: AttachMode,

    /// Also attach the **egress** firewall (a TC clsact hook) to each `--iface`.
    /// Filters host-originated / tap-bound traffic by destination and records
    /// stateful flows for the return path. Off by default (it can drop traffic
    /// the ingress hook never sees).
    #[arg(long, default_value_t = false)]
    egress: bool,

    /// Seconds between live statistics dumps. `0` disables periodic dumps.
    #[arg(long, default_value_t = 5)]
    stats_interval: u64,

    /// Path to the co-located Wren routing daemon's control socket. When set, the
    /// agent reads locally-learned tenant MAC/IPs out of the data plane every few
    /// seconds and advertises each to Wren (`evpn advertise <vni> <mac> <ip>`),
    /// which re-advertises them as type-2 EVPN routes to remote VTEPs (roadmap
    /// B4b). Unset ⇒ the whole learn-and-advertise task is inert.
    #[arg(long)]
    wren_socket: Option<PathBuf>,

    /// Enforce the BGP FlowSpec rules the co-located Wren advertises (roadmap
    /// A3). Needs `--wren-socket`, which is the same socket the feed comes over.
    ///
    /// Off by default, and deliberately: enforcing it means letting a BGP peer
    /// drop traffic on this box, which is a decision an operator makes rather
    /// than one they discover.
    #[arg(long)]
    flowspec: bool,

    /// The broadest prefix an advertised FlowSpec rule may carry; anything
    /// broader is refused and named in the log.
    ///
    /// A `/0` from a peer having a bad day would otherwise take the site off the
    /// air, and that is a failure mode worth a floor rather than a post-mortem.
    /// `0` accepts anything, for an operator who means it.
    #[arg(long, default_value_t = 8)]
    flowspec_min_prefix: u8,

    /// Follow Wren's forwarding table (`monitor routes`) into the ROUTES trie,
    /// FPM-style: each learned route's next hop is resolved to a MAC and
    /// programmed; a withdrawn route is removed. Needs `--wren-socket`.
    #[arg(long)]
    wren_routes: bool,

    /// The policy id learned routes are programmed under.
    #[arg(long, default_value_t = 0)]
    wren_routes_policy: u32,

    /// The kernel routing table (VRF) to follow; 254 is `main`.
    #[arg(long, default_value_t = 254)]
    wren_routes_table: u32,
}

#[derive(Debug, Args)]
struct ValidateArgs {
    /// Path to the TOML config to validate.
    config: PathBuf,
}

#[derive(Debug, Args)]
struct VerifyEbpfArgs {
    /// ELF object to verify; omit to verify the embedded release object.
    object: Option<PathBuf>,
    /// Refuse a program that verifies but uses more verifier instructions than
    /// this. The default keeps 30 % of the kernel's 1,000,000 in reserve.
    #[arg(long, default_value_t = firewall::VERIFIER_INSN_BUDGET)]
    max_insns: u32,
}

/// Encapsulation advertised when the agent self-registers its host.
#[derive(Copy, Clone, Debug, Default, clap::ValueEnum)]
enum EncapArg {
    #[default]
    Vxlan,
    Geneve,
    Srv6,
}

impl EncapArg {
    /// The matching `velstra.v1.Encap` proto value.
    fn as_proto(self) -> i32 {
        match self {
            EncapArg::Vxlan => velstra_proto::Encap::Vxlan as i32,
            EncapArg::Geneve => velstra_proto::Encap::Geneve as i32,
            EncapArg::Srv6 => velstra_proto::Encap::Srv6 as i32,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // `RUST_LOG=info` (or finer) controls verbosity; default to `info`. Records
    // go through a bounded, lossy queue: a journal that stops reading must not
    // stall the agent (see `logwriter`).
    let outputs = logwriter::installed();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .target(env_logger::Target::Pipe(Box::new(outputs.log.clone())))
        .init();
    let _flush_logs = logwriter::FlushOnExit(vec![outputs.log.clone(), outputs.stats.clone()]);

    let cli = Cli::parse();
    match cli.command {
        Command::Validate(args) => validate(args),
        Command::HaGuard(args) => ha::prepare_guard(&velstra_config::load_file(&args.config)?),
        Command::VerifyEbpf(args) => {
            let object = args.object.map(std::fs::read).transpose()?;
            Firewall::verify_object(object.as_deref(), args.max_insns)
        }
        Command::Run(args) => run(args).await,
        Command::ReleaseDatapath => {
            persist::Persist::release(std::path::Path::new(persist::ROOT))?;
            println!("released {}", persist::ROOT);
            Ok(())
        }
    }
}

/// `velstra validate` — load and pretty-print a config without touching the
/// kernel. Handy in CI and for editing rules safely.
fn validate(args: ValidateArgs) -> Result<()> {
    let cfg = velstra_config::load_file(&args.config)?;
    println!("Configuration {} is valid:\n", args.config.display());
    print!("{cfg}");
    Ok(())
}

/// The system hostname, used as the default node id for the controller.
fn default_node_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "velstra-node".to_string())
}

/// `velstra run` — the daemon.
async fn run(args: RunArgs) -> Result<()> {
    firewall::timing::initialize();
    // A bridge that only bridges (`[spb]` in --config) attaches its classifier
    // to its own ports and needs no firewall interface.
    if args.iface.is_empty()
        && args.auto_attach.is_none()
        && args.controllers.is_empty()
        && args.config.is_none()
    {
        anyhow::bail!(
            "specify at least one --iface, --auto-attach <prefix>, or --controller (config-driven attach)"
        );
    }

    // TLS for the controller connection, if a CA was supplied.
    let tls = args
        .tls_ca
        .as_ref()
        .map(|ca| controller_client::TlsOptions {
            ca: ca.clone(),
            client_cert: args.tls_cert.clone(),
            client_key: args.tls_key.clone(),
            domain: args.tls_domain.clone(),
        });

    // Self-register this node as a VTEP host so the orchestrator can place ports
    // on it (the agent side of the Kubernetes CNI flow). Before the first
    // config, because the controller has none for a host it does not know.
    if !args.orchestrators.is_empty() {
        let spec = build_host_spec(&args)?;
        info!("self-registering host {:?} (vtep {})", spec.id, spec.vtep);
        tokio::spawn(register_host_loop(
            args.orchestrators.clone(),
            tls.clone(),
            spec,
        ));
    }

    // Resolve the initial config. In controller mode this waits until some
    // controller has one for this node. Hooks a previous agent left attached
    // stay in force meanwhile.
    let mut feed = None;
    let initial = if !args.controllers.is_empty() {
        let node_id = args.node_id.clone().unwrap_or_else(default_node_id);
        info!(
            "connecting to controller(s) {:?} as node {node_id:?}",
            args.controllers
        );
        notify::status("Waiting for a configuration from a controller");
        let feed = feed.insert(ConfigFeed::new(
            args.controllers.clone(),
            node_id,
            tls.clone(),
        ));
        tokio::select! {
            first = first_config(feed) => on_this_host(first, persist_hooks(args.persist)),
            stop = shutdown_signal() => return stop,
        }
    } else if let Some(path) = &args.config {
        velstra_config::load_file(path)?
    } else {
        warn!("no --config or --controller supplied; using a fail-open (pass-all) policy");
        RuntimeConfig::passthrough()
    };

    if args.iface.is_empty()
        && args.auto_attach.is_none()
        && args.controllers.is_empty()
        && initial.spb.is_none()
    {
        anyhow::bail!(
            "specify at least one --iface, --auto-attach <prefix>, or --controller (config-driven attach), \
             or configure [spb]"
        );
    }
    if let Some(spb) = &initial.spb {
        spb_ports_exclusive(spb, &args.iface, args.auto_attach.as_deref())?;
    }
    if let Some(sync) = &initial.conntrack_sync {
        sync.require_authenticated()?;
    }
    log_policy("policy", &initial);
    if initial.ha.is_some() {
        anyhow::ensure!(
            args.xdp_mode != AttachMode::Hw,
            "HA fencing does not support NIC offload"
        );
        ha::prepare_guard(&initial)?;
    }
    let ha_state = ha::State::new(initial.ha.clone())?;

    let firewall = Arc::new(Mutex::new(Firewall::load_and_attach(
        &args.iface,
        args.xdp_mode,
        &initial,
        args.egress,
        args.auto_attach
            .as_deref()
            .map(|pattern| (attach_prefix(pattern), args.auto_policy)),
    )?));
    let served = enforce(&args, initial, tls, &firewall, ha_state, feed).await;
    // Whatever ended it, a persisting agent leaves its pinned hooks enforcing
    // for the next one rather than detaching them (DP-12).
    firewall.lock().await.keep_attached_for_restart();
    served?;

    match firewall.lock().await.read_stats() {
        Ok(stats) => {
            write_statistics("Final", &stats);
        }
        Err(error) => warn!("could not read final statistics: {error:#}"),
    }
    info!("Exiting.");
    Ok(())
}

/// The first configuration this version can use.
async fn first_config(feed: &mut ConfigFeed) -> RuntimeConfig {
    loop {
        match velstra_config::runtime_from_proto(&feed.next().await) {
            Ok(config) => return config,
            Err(e) => error!("controller sent an invalid config: {e:#}; waiting for another"),
        }
    }
}

/// Whether hooks stay while no agent runs, with a controller.
fn persist_hooks(wanted: Option<bool>) -> bool {
    wanted.unwrap_or_else(|| {
        let usable = persist::Persist::open(std::path::Path::new(persist::ROOT));
        if let Err(error) = &usable {
            warn!("nothing filters this node while the agent is down: {error:#}");
        }
        usable.is_ok()
    })
}

/// A controller's configuration with what only this host decides.
fn on_this_host(config: RuntimeConfig, persist: bool) -> RuntimeConfig {
    let state = velstra_config::StateTables {
        persist,
        ..config.state
    };
    RuntimeConfig { state, ..config }
}

/// Everything that runs while the datapath is attached.
async fn enforce(
    args: &RunArgs,
    initial: RuntimeConfig,
    tls: Option<controller_client::TlsOptions>,
    firewall: &Arc<Mutex<Firewall>>,
    ha_state: ha::Shared,
    feed: Option<ConfigFeed>,
) -> Result<()> {
    let _ha_lifetime = ha::register_agent(initial.ha.is_some())?;
    for (iface, mode) in &firewall.lock().await.attached {
        info!("attached to {iface} in {mode:?} mode");
    }
    info!("Velstra is live. Press Ctrl-C to detach.");

    // Read-only diagnostics socket (C23): the agent owns the maps, so it is the
    // only process that can answer what the data plane is currently doing.
    if let Some(path) = args.query_socket.clone() {
        let source = args
            .controllers
            .is_empty()
            .then(|| args.config.clone())
            .flatten();
        tokio::spawn(query::serve(
            path,
            firewall.clone(),
            source,
            ha_state.clone(),
        ));
        // A run-time block carries a deadline; this is what makes the deadline
        // real rather than something only honoured when someone asks.
        tokio::spawn(query::expire_blocks_loop(firewall.clone()));
    }

    // DP-07: reclaim expired connection state in the background, so the LRU
    // never has to choose which live connection to evict while dead ones sit
    // in the tables. Never touches the datapath gate.
    // The SYN-proxy splices conntrack sync holds as imported, which the
    // splice sweep must leave alone where this node cannot know it is active.
    let imported_splices = conntrack_sync::secure::ImportedSplices::default();
    tokio::spawn(reclaim::run(
        firewall.clone(),
        ha_state.clone(),
        imported_splices.clone(),
    ));

    // C20: the captive-portal socket, where a portal admits a device it has
    // authenticated. Every session it opens carries a deadline, and the sweep is
    // what makes that deadline something other than a promise.
    if let Some(path) = args.portal_socket.clone() {
        tokio::spawn(portal::serve(path, firewall.clone()));
        tokio::spawn(portal::expire_sessions_loop(firewall.clone()));
    }

    // C18: port mappings a host on the inside asked for. Every one carries a
    // deadline, and the sweep is what stops an inbound port outliving whatever
    // wanted it.
    if let Some(path) = args.mapping_socket.clone() {
        tokio::spawn(mapping::serve(path, firewall.clone()));
        tokio::spawn(mapping::expire_mappings_loop(firewall.clone()));
    }

    // Auto-attach: pick up matching interfaces (VM taps, pod veths) as they appear.
    if let Some(pattern) = args.auto_attach.clone() {
        info!("auto-attach watching for interfaces matching {pattern:?}");
        tokio::spawn(auto_attach_loop(
            firewall.clone(),
            pattern,
            args.xdp_mode,
            args.auto_policy,
        ));
    }

    // Attach to config-named interfaces (every `[[interface]]` in the policy, not
    // just the `--iface` attach points) as they appear — without needing an
    // --auto-attach prefix. Needed in BOTH modes: a controller may name a veth
    // before the CNI creates it, and a file-config appliance (e.g. a
    // firewall/router) names every zoned NIC + VLAN it must filter and NAT on,
    // which `--iface` alone (one primary) would otherwise miss.
    // The same poll attaches a primary `--iface` that did not exist at start.
    let primary_waiting = !firewall.lock().await.waiting_primaries().is_empty();
    if !args.controllers.is_empty() || args.config.is_some() || primary_waiting {
        tokio::spawn(config_attach_loop(firewall.clone(), args.xdp_mode));
    }

    // In controller mode, apply pushed updates in the background — reconnecting
    // (and failing over to another controller) whenever the stream breaks.
    if let Some(feed) = feed {
        tokio::spawn(watch_updates(firewall.clone(), feed, initial.state.persist));
    }

    // B4b: local MAC learning → EVPN advertise. When a local Wren control socket
    // is given, take the `LOCAL_MACS` map handle and run a task that advertises
    // each locally-learned tenant MAC/IP to Wren. Opt-in and best-effort.
    if let Some(socket) = args.wren_socket.clone() {
        match firewall.lock().await.take_local_macs() {
            Ok(map) => {
                info!(
                    "local-MAC learning: advertising to wren socket {}",
                    socket.display()
                );
                tokio::spawn(wren::learn_and_advertise(
                    map,
                    socket,
                    Duration::from_secs(2),
                ));
            }
            Err(e) => warn!("could not start local-MAC learning: {e:#}"),
        }
    }

    // A3: enforce what a BGP peer asks this box to drop. Same socket as the EVPN
    // advertisement above — it is one daemon — but its own opt-in, because
    // advertising what this box has learned and letting a peer filter its
    // traffic are different decisions.
    if args.flowspec {
        match args.wren_socket.clone() {
            Some(socket) => {
                info!(
                    "flowspec: enforcing rules from {} (floor /{})",
                    socket.display(),
                    args.flowspec_min_prefix
                );
                tokio::spawn(flowspec::enforce(
                    socket,
                    firewall.clone(),
                    args.flowspec_min_prefix,
                ));
            }
            // Said out loud rather than ignored: an operator who asked for
            // enforcement and got silence would believe it was happening.
            None => warn!("--flowspec needs --wren-socket; nothing is being enforced"),
        }
    }

    // Wren's forwarding table into ROUTES. Same socket again, its own opt-in
    // for the same reason as FlowSpec: letting a routing daemon decide where
    // this box forwards is a decision, not a side effect of having it around.
    if args.wren_routes {
        match args.wren_socket.clone() {
            Some(socket) => {
                info!(
                    "wren routes: following table {} from {} into policy {}",
                    args.wren_routes_table,
                    socket.display(),
                    args.wren_routes_policy
                );
                tokio::spawn(routes::follow(
                    socket,
                    firewall.clone(),
                    args.wren_routes_policy,
                    args.wren_routes_table,
                ));
            }
            None => warn!("--wren-routes needs --wren-socket; nothing is being followed"),
        }
    }

    // IEEE 802.1aq: attach the bridging classifier to the `[spb]` ports and
    // follow wren's forwarding database. Absent `[spb]`, nothing of it is
    // loaded or attached.
    if let Some(spb) = &initial.spb {
        spb::start(
            firewall,
            spb,
            args.wren_socket.as_deref(),
            args.stats_interval,
        )
        .await
        .context("starting SPB")?;
    }

    // C9 stateful-HA conntrack sync: when the config carries `[conntrack_sync]`,
    // take the CONNTRACK map handle and run the pfsync-analog task — push our flow
    // table to the HA peer(s) and apply theirs — so established NAT flows survive a
    // VRRP failover. Opt-in (present only on an HA appliance) and best-effort.
    // C12 IPFIX flow export. Shares the conntrack handle rather than taking it:
    // the same table feeds HA sync and the query socket, and a single owner
    // would mean choosing which one an operator gets.
    if let Some(fx) = initial.flow_export.clone() {
        match ipfix::parse_collector(&fx.collector) {
            Ok(collector) => {
                let handle = { firewall.lock().await.conntrack_handle() };
                match handle {
                    Ok(conntrack) => {
                        tokio::spawn(ipfix::run(
                            conntrack,
                            collector,
                            fx.observation_domain,
                            fx.interval_secs,
                        ));
                    }
                    Err(e) => warn!("could not start flow export: {e:#}"),
                }
            }
            // A collector named by a hostname the appliance cannot resolve yet
            // is a warning, not a reason to come up without a firewall.
            Err(e) => warn!("flow export disabled: {e:#}"),
        }
    }

    if let Some(ha) = initial.ha.clone() {
        tokio::spawn(ha::monitor(firewall.clone(), ha_state.clone(), ha));
    }

    if let Some(cts) = initial.conntrack_sync.clone() {
        // Take both flow tables the datapath keys on: CONNTRACK (NAT) and FW_FLOWS
        // (stateful-firewall replies). Both must cross to the backup or a failover
        // drops established connections.
        let handles = {
            let mut fw = firewall.lock().await;
            match (fw.conntrack_handle(), fw.fw_flows_handle()) {
                (Ok(ct), Ok(ff)) => Ok((ct, ff)),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        };
        match handles {
            Ok((conntrack, fw_flows)) => {
                info!(
                    "conntrack-sync: enabled (listen {}, {} peer(s))",
                    cts.listen,
                    cts.peers.len()
                );
                match firewall.lock().await.syn_flows_handle() {
                    Ok(synproxy) => {
                        tokio::spawn(conntrack_sync::secure::run(
                            firewall.clone(),
                            conntrack,
                            fw_flows,
                            synproxy,
                            ha_state.clone(),
                            cts,
                            imported_splices.clone(),
                        ));
                    }
                    Err(error) => warn!("could not start authenticated state sync: {error:#}"),
                }
            }
            Err(e) => warn!("could not start conntrack-sync: {e:#}"),
        }
    }

    // In controller mode, also report statistics back periodically.
    let reporter = if !args.controllers.is_empty() && args.stats_interval > 0 {
        let node_id = args.node_id.clone().unwrap_or_else(default_node_id);
        Some(Reporter::new(
            args.controllers.clone(),
            node_id,
            tls.clone(),
        ))
    } else {
        None
    };

    tokio::spawn(report_ready(firewall.clone()));
    serve(firewall, args.stats_interval, reporter).await
}

/// Tell the service manager once every interface is filtered. The loops above
/// attach what the start could not.
async fn report_ready(firewall: Arc<Mutex<Firewall>>) {
    let mut before = std::collections::BTreeSet::new();
    loop {
        let unfiltered = firewall.lock().await.unfiltered_interfaces();
        if unfiltered.is_empty() {
            return notify::ready();
        }
        if unfiltered != before {
            let names = Vec::from_iter(unfiltered.iter().map(String::as_str)).join(", ");
            error!("not ready: nothing filters {names}");
            notify::status(&format!("Nothing filters {names}"));
            before = unfiltered;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Log a one-line summary of a config's scale.
fn log_policy(label: &str, cfg: &RuntimeConfig) {
    let rules: usize = cfg.policies.iter().map(|p| p.port_rules.len()).sum();
    let blocks: usize = cfg.policies.iter().map(|p| p.blocklist.len()).sum();
    info!(
        "{label}: {} polic(y/ies), {} interface(s), {blocks} blocklist + {rules} port rule(s), {} route(s), {} service(s)",
        cfg.policies.len(),
        cfg.interfaces.len(),
        cfg.routes.len(),
        cfg.services.len()
    );
}

/// Background task: re-apply each config the controllers push. The agent keeps
/// running on its last-applied config the whole time no controller is
/// reachable, so a controller outage never interrupts the data plane.
async fn watch_updates(firewall: Arc<Mutex<Firewall>>, mut feed: ConfigFeed, persist: bool) {
    let mut backoff = Backoff::new();
    loop {
        // Every reconnect repeats the config. `reconfigure` leaves the datapath
        // alone if nothing has changed.
        let node_config = feed.next().await;
        let cfg = match velstra_config::runtime_from_proto(&node_config) {
            Ok(cfg) => on_this_host(cfg, persist),
            Err(e) => {
                warn!("controller sent an invalid config: {e:#}");
                continue;
            }
        };
        let applied = firewall.lock().await.reconfigure(&cfg);
        match applied {
            Ok(()) => {
                backoff.reset();
                log_policy(
                    &format!("applied controller update v{}", node_config.version),
                    &cfg,
                );
            }
            Err(e) => {
                let pause = backoff.next();
                error!(
                    "failed to apply controller update: {e:#}; retrying in {:.1}s",
                    pause.as_secs_f32()
                );
                tokio::time::sleep(pause).await;
                // Ask for the latest desired state, even if its version has
                // not changed since this failure.
                feed.restart();
            }
        }
    }
}

/// List current network interface names from `/sys/class/net`.
fn list_interfaces() -> Vec<String> {
    std::fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// The interface name prefix an `--auto-attach` pattern stands for.
fn attach_prefix(pattern: &str) -> &str {
    pattern.trim_end_matches('*')
}

/// Background task: every few seconds, reconcile auto-attach against the live
/// interface list so interfaces matching `pattern` are picked up as they appear
/// and dropped as they go.
/// An SPB port carries bridged frames only: the firewall's XDP hook on it
/// would judge backbone frames as host traffic. Refuse the overlap at start.
fn spb_ports_exclusive(
    spb: &velstra_config::ResolvedSpb,
    ifaces: &[String],
    auto_attach: Option<&str>,
) -> Result<()> {
    for name in spb.all_interfaces() {
        anyhow::ensure!(
            !ifaces.iter().any(|i| i == name),
            "{name} is both an --iface and an [spb] port"
        );
        if let Some(prefix) = auto_attach {
            anyhow::ensure!(
                !name.starts_with(prefix),
                "[spb] port {name} matches --auto-attach {prefix:?}"
            );
        }
    }
    Ok(())
}

async fn auto_attach_loop(
    firewall: Arc<Mutex<Firewall>>,
    pattern: String,
    mode: AttachMode,
    default_policy: u32,
) {
    let prefix = attach_prefix(&pattern);
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
        ticker.tick().await;
        let present = list_interfaces();
        firewall
            .lock()
            .await
            .reconcile_auto_attach(&present, prefix, mode, default_policy);
    }
}

/// Background task (controller mode): attach the firewall/LB to interfaces the
/// pushed config names, as they appear, and forget them when their netdev goes.
async fn config_attach_loop(firewall: Arc<Mutex<Firewall>>, mode: AttachMode) {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
        ticker.tick().await;
        let present = list_interfaces();
        let wait = firewall::timing::Span::start(firewall::timing::Phase::ReconcileLockWait);
        let mut fw = firewall.lock().await;
        drop(wait);
        let _hold = firewall::timing::Span::start(firewall::timing::Phase::ReconcileLockHold);
        fw.reconcile_config_interfaces(&present, mode);
        fw.attach_waiting_primaries();
    }
}

/// Read an interface's MAC address string from `/sys/class/net/<iface>/address`.
fn read_iface_mac(iface: &str) -> Result<String> {
    let path = format!("/sys/class/net/{iface}/address");
    let mac = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    let mac = mac.trim().to_string();
    if mac.is_empty() {
        anyhow::bail!("{path} is empty");
    }
    Ok(mac)
}

/// Build the [`HostSpec`] this node advertises when self-registering as a VTEP.
fn build_host_spec(args: &RunArgs) -> Result<velstra_proto::HostSpec> {
    let id = args.node_id.clone().unwrap_or_else(default_node_id);
    let vtep = args
        .vtep_ip
        .clone()
        .ok_or_else(|| anyhow!("--orchestrator requires --vtep-ip"))?;
    let underlay_iface = args
        .underlay_iface
        .clone()
        .or_else(|| args.iface.first().cloned())
        .ok_or_else(|| anyhow!("--orchestrator requires --underlay-iface or an --iface"))?;
    let underlay_mac = read_iface_mac(&underlay_iface)?;
    Ok(velstra_proto::HostSpec {
        id,
        vtep,
        underlay_iface,
        underlay_mac,
        encap: args.encap.as_proto(),
        udp_port: 0,     // encap default
        underlay_mtu: 0, // default (1500)
        // Stated, never derived: a locator is a fabric-level address plan, has to
        // be routable in the underlay and unique per host, and nothing on the
        // machine knows any of that.
        srv6_locator: args.srv6_locator.clone().unwrap_or_default(),
    })
}

/// Background task: register this node's host with the controller, retrying
/// until it succeeds once (`AddHost` is replace-idempotent).
async fn register_host_loop(
    endpoints: Vec<String>,
    tls: Option<controller_client::TlsOptions>,
    spec: velstra_proto::HostSpec,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(3));
    loop {
        ticker.tick().await;
        match controller_client::register_host(&endpoints, &tls, &spec).await {
            Ok(()) => {
                info!("registered host {:?} with the controller", spec.id);
                return;
            }
            Err(e) => warn!("host registration failed: {e:#}; retrying"),
        }
    }
}

/// Resolve on the first shutdown signal — **SIGINT** (Ctrl-C) *or* **SIGTERM**
/// (what `systemd`, Kubernetes, and `kill` send by default). Handling both means
/// the agent detaches cleanly under a process manager, not just at an interactive
/// terminal.
async fn shutdown_signal() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal as unix_signal};
    let mut term = unix_signal(SignalKind::terminate())?;
    tokio::select! {
        result = signal::ctrl_c() => result?,
        _ = term.recv() => {}
    }
    Ok(())
}

/// Block until a shutdown signal, optionally dumping (and reporting) statistics
/// every `interval` seconds.
async fn serve(
    firewall: &Arc<Mutex<Firewall>>,
    interval: u64,
    mut reporter: Option<Reporter>,
) -> Result<()> {
    if interval == 0 {
        shutdown_signal().await?;
        return Ok(());
    }

    // Keep one signal subscription alive while optional telemetry is in
    // flight. Recreating it after each tick loses SIGTERM received inside an
    // awaited RPC, leaving systemd to force-kill the agent later.
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval));
    // The first tick fires immediately; skip it so we don't print all-zeros.
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            result = &mut shutdown => {
                result?;
                return Ok(());
            }
            _ = ticker.tick() => {
                let stats = match firewall.lock().await.read_stats() {
                    Ok(stats) => stats,
                    Err(error) => {
                        // Telemetry is optional. An observation failure must
                        // not stop the agent and detach a working firewall.
                        warn!("could not read datapath statistics; keeping firewall active: {error:#}");
                        continue;
                    }
                };
                write_statistics("Live", &stats);
                if let Some(reporter) = reporter.as_mut() {
                    tokio::select! {
                        biased;
                        result = &mut shutdown => {
                            result?;
                            return Ok(());
                        }
                        result = reporter.report(&stats) => {
                            if let Err(error) = result {
                                warn!("could not report stats to controller: {error}");
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Statistics output must not unwind the firewall if its log consumer closes.
/// Print a statistics table, one record on the non-blocking stdout queue so a
/// stalled journal never holds the agent up.
fn write_statistics(title: &str, stats: &firewall::Stats) {
    use std::io::Write;
    let table = format!("\n{title} statistics:\n{}", stats.render());
    if let Err(error) = logwriter::installed()
        .stats
        .clone()
        .write_all(table.as_bytes())
    {
        warn!("could not write datapath statistics: {error}");
    }
}

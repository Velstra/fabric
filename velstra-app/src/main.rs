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

mod applied;
mod btf;
mod capacity;
mod conntrack_sync;
mod controller_client;
mod controller_watch;
mod dplog;
mod egress_vlans;
mod firewall;
mod flow_revocation;
mod flows;
mod flowspec;
mod ha;
mod hook_order;
mod host_inventory;
mod ipfix;
mod link_index;
mod link_watch;
mod local_destination;
mod logwriter;
mod mapping;
mod native_xdp;
mod notify;
mod packet_events;
mod parallel_load;
mod persist;
mod policy_tries;
mod port_numbers;
mod portal;
mod query;
mod reclaim;
mod recovery;
mod redirect;
mod route_lookup;
mod routes;
mod spb;
mod state_tables;
mod wren;
mod xdp_devices;

use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use clap::{Args, Parser, Subcommand};
use log::{error, info, warn};
use tokio::{
    signal::unix::{Signal, SignalKind, signal},
    sync::Mutex,
};
use velstra_config::RuntimeConfig;
use velstra_proto::NodeConfig;

use crate::{
    applied::{SharedStore, Store, finish_saving, locked},
    controller_client::Reporter,
    controller_watch::{Backoff, ConfigFeed},
    firewall::{AttachMode, Firewall, Guard, GuestPorts, SharedGuard, Unfiltered},
    persist::Persist,
    redirect::Found,
    xdp_devices::checksums::UnderlayChecksums,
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
    /// Forget the last configuration from a controller, and which cluster it came
    /// from, so that the next start accepts another. Run only with the agent
    /// stopped. Guests' ports stay closed until a configuration names them.
    ForgetConfiguration {
        /// The agent's `--state-dir`.
        #[arg(long, default_value = applied::STATE_DIR)]
        state_dir: PathBuf,
    },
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
    /// Defaults to 0 with a local config. With a controller an interface that
    /// has no policy is closed.
    #[arg(long)]
    auto_policy: Option<u32>,

    /// Interfaces whose name starts with this prefix are guests' ports: closed
    /// from the start of the agent until the controller's config names them.
    /// Without it that holds for the ports a config has named before.
    #[arg(long, requires = "controllers")]
    guest_prefix: Option<String>,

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

    /// Where the last configuration from a controller is kept. The next start
    /// applies it before it asks a controller.
    #[arg(long, default_value = applied::STATE_DIR)]
    state_dir: PathBuf,

    /// What an uplink lets in while the agent has no configuration and the one
    /// before was killed during an update, besides answers from the controllers
    /// and the name servers: `tcp/PORT`, `udp/PORT`, `ospf`, or `answers` to what
    /// this host asks, each followed by `@NETWORK`. Only `tcp/22` may go without
    /// one. Replaces the default, so name ssh too.
    #[arg(long, value_delimiter = ',', value_name = "WHAT@NETWORK", default_value = recovery::DEFAULT)]
    recovery_allow: Vec<recovery::Allowed>,

    /// XDP attach mode.
    #[arg(long, value_enum, default_value_t = AttachMode::Auto)]
    xdp_mode: AttachMode,

    /// What you state about the interfaces that tunnel packets arrive on.
    /// `finished`: every sender on them finishes its checksums, so the agent
    /// unwraps for every port and does not check. Only for a virtual underlay on
    /// which you control every sender. See "Tunnels over virtual network cards" in
    /// docs/agent.md.
    #[arg(long, value_enum, default_value_t = UnderlayChecksums::Checked)]
    underlay_checksums: UnderlayChecksums,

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

/// How long the end waits for what cannot be interrupted, such as the lookup of a
/// name while no name server answers.
const END_AT_THE_LATEST: Duration = Duration::from_millis(500);

fn main() -> Result<()> {
    // `RUST_LOG=info` (or finer) controls verbosity; default to `info`. Records
    // go through a bounded, lossy queue: a journal that stops reading must not
    // stall the agent (see `logwriter`).
    let outputs = logwriter::installed();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .target(env_logger::Target::Pipe(Box::new(outputs.log.clone())))
        .init();
    let _flush_logs = logwriter::FlushOnExit(vec![outputs.log.clone(), outputs.stats.clone()]);

    let runtime = tokio::runtime::Runtime::new()?;
    let ended = runtime.block_on(execute(Cli::parse()));
    runtime.shutdown_timeout(END_AT_THE_LATEST);
    ended
}

async fn execute(cli: Cli) -> Result<()> {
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
        Command::ForgetConfiguration { state_dir } => {
            if applied::forget(&state_dir)? {
                println!("forgot the configuration in {}", state_dir.display());
            } else {
                println!("there is no configuration in {}", state_dir.display());
            }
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

    let recovery = recovery::Plan::new(
        &args.recovery_allow,
        args.controllers.iter().chain(&args.orchestrators),
    )?;
    // From here on a signal is kept until something waits for it.
    let mut stop = Shutdown::new()?;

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

    let with_controller = !args.controllers.is_empty();
    let local = match &args.config {
        Some(path) => Some(velstra_config::load_file(path)?),
        None if with_controller => None,
        None => {
            warn!("no --config or --controller supplied; using a fail-open (pass-all) policy");
            Some(RuntimeConfig::passthrough())
        }
    };

    // Before anything is asked of a controller: what the agent before left, what
    // it enforced last, and the guests' ports that nothing filters.
    let (pins, persist) = open_pins(match &local {
        Some(config) => Some(config.state.persist),
        None => args.persist,
    })
    .or_else(|error| without_pins(error, with_controller))?;
    let node_id = args.node_id.clone().unwrap_or_else(default_node_id);
    let mut store = Store::new(&args.state_dir, &node_id);
    let applied = if with_controller {
        store.load()
    } else {
        Default::default()
    };
    for problem in &applied.problems {
        error!("{problem:#}");
    }
    let guests = GuestPorts {
        prefix: args
            .auto_attach
            .as_deref()
            .map(attach_prefix)
            .map(Into::into),
        policy: args.auto_policy,
        reserved: args
            .guest_prefix
            .as_deref()
            .map(attach_prefix)
            .map(Into::into),
        close: with_controller,
        known: applied.guests,
    };
    if with_controller && guests.reserved.is_none() && guests.prefix.is_none() {
        warn!(
            "without --guest-prefix, the port of a new guest is open until a configuration names it"
        );
    }
    let mut guard = Guard::new(
        args.xdp_mode,
        pins,
        guests,
        &host_interfaces(&args, applied.config.as_ref()),
    );
    if let Err(error) = guard.take_stock(&recovery) {
        error!("taking stock of the previous agent's hooks: {error:#}");
    }
    // Loading the datapath takes a while, and after a boot nothing filters the
    // guests until it is done.
    if let Err(error) = guard.close_guests() {
        error!("guests are not filtered yet: {error:#}");
    }
    let guard = SharedGuard::new(guard.into());
    link_watch::start(guard.clone())?;

    let mut feed = None;
    let (initial, firewall, ha_state) = if let Some(initial) = local {
        let (firewall, ha_state) = start(&args, &initial, &guard)?;
        (initial, firewall, ha_state)
    } else {
        info!(
            "connecting to controller(s) {:?} as node {node_id:?}",
            args.controllers
        );
        let mut from = ConfigFeed::new(args.controllers.clone(), node_id, tls.clone());
        let resumed = match &applied.config {
            Some(config) => {
                from.resume(config);
                let resumed = resume(&args, config, persist, &guard);
                // It may have taken the uplink over and not opened its gate.
                if resumed.is_none()
                    && let Err(error) = firewall::lock(&guard).take_stock(&recovery)
                {
                    error!("taking stock after the failed start: {error:#}");
                }
                resumed
            }
            None => None,
        };
        let started = match resumed {
            Some(started) => started,
            None => {
                let Some((received, config)) =
                    wait_for_config(&mut from, &guard, &recovery, store.problem(), &mut stop).await
                else {
                    return Ok(());
                };
                let initial = on_this_host(config, persist);
                let (firewall, ha_state) = start(&args, &initial, &guard)?;
                keep_applied(&mut store, &received, firewall.known_guests());
                (initial, firewall, ha_state)
            }
        };
        feed = Some((from, Arc::new(std::sync::Mutex::new(store))));
        started
    };
    // Now, and not when the first link comes. If it fails, `link_watch` tries it
    // again and reports it.
    if let Err(error) = firewall::prepare(&guard) {
        log::debug!("loading what closes new links: {error:#}");
    }
    drop(guard);
    let firewall = Arc::new(Mutex::new(firewall));
    let store = feed.as_ref().map(|(_, store)| store.clone());
    let served = enforce(&args, initial, tls, &firewall, ha_state, feed, &mut stop).await;
    // Kept until the end: an update takes this lock before that of the store.
    let firewall = firewall.lock().await;
    store.iter().for_each(finish_saving);
    // Whatever ended it, a persisting agent leaves its pinned hooks enforcing
    // for the next one rather than detaching them (DP-12).
    firewall.keep_attached_for_restart();
    served?;

    match firewall.read_stats() {
        Ok(stats) => {
            write_statistics("Final", &stats);
        }
        Err(error) => warn!("could not read final statistics: {error:#}"),
    }
    info!("Exiting.");
    Ok(())
}

/// The first configuration this version can use.
async fn first_config(feed: &mut ConfigFeed) -> (NodeConfig, RuntimeConfig) {
    loop {
        let received = feed.next().await;
        match velstra_config::runtime_from_proto(&received) {
            Ok(config) => return (received, config),
            Err(e) => error!("controller sent an invalid config: {e:#}; waiting for another"),
        }
    }
}

/// Load the datapath and put `initial` in force.
fn start(
    args: &RunArgs,
    initial: &RuntimeConfig,
    guard: &SharedGuard,
) -> Result<(Firewall, ha::Shared)> {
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
    log_policy("policy", initial);
    if initial.ha.is_some() {
        anyhow::ensure!(
            args.xdp_mode != AttachMode::Hw,
            "HA fencing does not support NIC offload"
        );
        ha::prepare_guard(initial)?;
    }
    let ha_state = ha::State::new(initial.ha.clone())?;
    if args.underlay_checksums == UnderlayChecksums::Finished {
        warn!(
            "`--underlay-checksums finished`: tunnel packets that arrive on the interfaces of \
             tunnels are unwrapped without a look at their checksums"
        );
    }
    let firewall = Firewall::load_and_attach(
        &args.iface,
        args.xdp_mode,
        initial,
        args.egress,
        args.underlay_checksums,
        guard,
    )?;
    Ok((firewall, ha_state))
}

/// Start with the configuration this node had last. If that fails, the hooks of
/// the previous agent stay, and a controller has to send another one.
fn resume(
    args: &RunArgs,
    last: &NodeConfig,
    persist: bool,
    guard: &SharedGuard,
) -> Option<(RuntimeConfig, Firewall, ha::Shared)> {
    let started = velstra_config::runtime_from_proto(last).and_then(|config| {
        let initial = on_this_host(config, persist);
        let (firewall, ha_state) = start(args, &initial, guard)?;
        Ok((initial, firewall, ha_state))
    });
    match started {
        Ok(started) => {
            info!("the last configuration is in force; asking the controllers for a newer one");
            Some(started)
        }
        Err(error) => {
            if let Err(error) = firewall::lock(guard).close_guests_again() {
                error!("guests are not filtered: {error:#}");
            }
            error!("cannot apply the last configuration, waiting for a controller: {error:#}");
            None
        }
    }
}

/// The first usable configuration, or nothing if the agent is told to stop.
async fn wait_for_config(
    feed: &mut ConfigFeed,
    guard: &SharedGuard,
    recovery: &recovery::Plan,
    unusable: Option<String>,
    stop: &mut Shutdown,
) -> Option<(NodeConfig, RuntimeConfig)> {
    let reason = unusable.map_or_else(String::new, |reason| format!(". {reason}"));
    notify::status(&format!(
        "Waiting for a configuration from a controller{reason}"
    ));
    let first = first_config(feed);
    tokio::pin!(first);
    let is_recovering = firewall::lock(guard).is_recovering();
    let mut controllers = is_recovering.then(|| recovery.look_up());
    loop {
        tokio::select! {
            Some(answers) = next_of(&mut controllers) => {
                if let Err(error) = firewall::lock(guard).admit(&answers) {
                    error!("{error:#}");
                }
            }
            config = &mut first => return Some(config),
            () = stop.requested() => return None,
        }
    }
}

/// The next message, or a wait without end where there is no channel.
async fn next_of<T>(channel: &mut Option<tokio::sync::mpsc::Receiver<T>>) -> Option<T> {
    match channel {
        Some(channel) => channel.recv().await,
        None => std::future::pending().await,
    }
}

/// Write down what is in force. Without that the node still works, but a start
/// without a controller does not.
fn keep_applied(store: &mut Store, config: &NodeConfig, guests: &BTreeSet<String>) {
    if let Err(error) = store.save(config, guests) {
        error!("the next start will not have this configuration: {error:#}");
    }
}

/// The interfaces that the host needs itself, as far as they are known before
/// there is a configuration.
fn host_interfaces(args: &RunArgs, last: Option<&NodeConfig>) -> Vec<String> {
    let last = last.and_then(|config| velstra_config::runtime_from_proto(config).ok());
    let underlay = last.iter().flat_map(|config| {
        let overlay = config.overlay.iter().map(|o| o.underlay_iface.clone());
        (overlay.chain(config.srv6.iter().map(|s| s.underlay_iface.clone())))
            .chain(config.underlay_ifaces.iter().flatten().cloned())
    });
    (args.iface.iter().cloned())
        .chain(args.underlay_iface.clone())
        .chain(underlay)
        .collect()
}

/// The directory with the pinned hooks, and whether this agent leaves its own
/// there. `wanted` is what the operator said.
fn open_pins(wanted: Option<bool>) -> Result<(Option<Persist>, bool)> {
    let root = std::path::Path::new(persist::ROOT);
    if wanted == Some(false) && !root.exists() {
        return Ok((None, false));
    }
    match Persist::open(root) {
        Ok(pins) => Ok((Some(pins), wanted.unwrap_or(true))),
        Err(error) if wanted == Some(true) || error.is::<persist::Busy>() => Err(error),
        Err(error) => {
            warn!("nothing filters this node while the agent is down: {error:#}");
            Ok((None, false))
        }
    }
}

/// An agent with a local configuration that pins nothing may run beside another.
fn without_pins(error: anyhow::Error, with_controller: bool) -> Result<(Option<Persist>, bool)> {
    if with_controller || !error.is::<persist::Busy>() {
        return Err(error);
    }
    warn!("keeping the pinned datapath: {error:#}");
    Ok((None, false))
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
    feed: Option<(ConfigFeed, SharedStore)>,
    stop: &mut Shutdown,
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
        tokio::spawn(auto_attach_loop(firewall.clone()));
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
    let mut store = None;
    if let Some((feed, saved)) = feed {
        let persist = initial.state.persist;
        store = Some(saved.clone());
        tokio::spawn(watch_updates(firewall.clone(), feed, persist, saved));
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

    let lasting = initial.state.persist || args.controllers.is_empty();
    tokio::spawn(report_state(firewall.clone(), lasting, store));
    serve(firewall, args.stats_interval, reporter, stop).await
}

/// How long the service manager waits for an interface that cannot be filtered.
/// Everything else on the node waits with it.
const READY_AT_THE_LATEST: Duration = Duration::from_secs(30);

/// How often a configuration that could not be saved is tried again.
const SAVE_INTERVAL: Duration = Duration::from_secs(10);

/// How often to look for frames that cannot be delivered.
const DELIVERY_INTERVAL: Duration = Duration::from_secs(10);

/// Tell the service manager once every interface is filtered, and what is not as
/// it should be from then on. The loops above attach what the start could not.
/// `lasting` says that the filters outlive the agent.
async fn report_state(firewall: Arc<Mutex<Firewall>>, lasting: bool, store: Option<SharedStore>) {
    let started = tokio::time::Instant::now();
    let mut saved = started;
    let mut ready = false;
    let mut before = None;
    let mut looked = None::<tokio::time::Instant>;
    let mut undelivered = Undelivered::default();
    loop {
        if looked.is_none_or(|looked| looked.elapsed() >= DELIVERY_INTERVAL) {
            looked = Some(tokio::time::Instant::now());
            let delivery = firewall.lock().await.delivery();
            let look = move || (delivery.unreachable(), delivery.merged());
            match tokio::task::spawn_blocking(look).await {
                Ok((unreachable, merged)) => undelivered.update(
                    unreachable
                        .inspect_err(|error| log::debug!("looking for lost frames: {error:#}"))
                        .ok(),
                    merged,
                ),
                Err(error) => log::debug!("looking for lost frames: {error}"),
            }
        }
        let (unfiltered, closed) = {
            let mut firewall = firewall.lock().await;
            let unfiltered = firewall.unfiltered_interfaces();
            let closed = firewall.closed_ports().cloned().collect::<BTreeSet<_>>();
            let closed = (closed.into_iter())
                .filter(|name| {
                    let elsewhere = [&unfiltered.down, &unfiltered.failed, &unfiltered.waiting];
                    !elsewhere.iter().any(|names| names.contains(name))
                })
                .collect();
            (unfiltered, closed)
        };
        let mut status = status_line(&unfiltered, &closed, lasting);
        for problem in undelivered.problems() {
            status = format!("{status}. {problem}");
        }
        let mut has_problem = false;
        if let Some(store) = &store {
            let mut store = locked(store);
            if store.is_unsaved() && saved.elapsed() >= SAVE_INTERVAL {
                saved = tokio::time::Instant::now();
                match store.retry() {
                    Ok(()) => info!("the configuration is on disk now"),
                    Err(error) => log::debug!("saving the configuration again: {error:#}"),
                }
            }
            if let Some(problem) = store.problem() {
                has_problem = true;
                status = format!("{status}. {problem}");
            }
        }
        let changed = before.as_ref() != Some(&status);
        if changed && (has_problem || !unfiltered.is_empty()) {
            error!("{status}");
        }
        if !ready && (unfiltered.is_empty() || started.elapsed() >= READY_AT_THE_LATEST) {
            if !unfiltered.is_empty() {
                error!("not waiting for these interfaces any longer: {status}");
            }
            ready = true;
            notify::ready(&status);
        } else if changed {
            notify::status(&status);
        }
        before = Some(status);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Where a reader finds what to do about it.
const DELIVERY_HELP: &str = "See docs/agent.md under \"XDP mode\"";

/// How many interfaces a message names.
const NAMED: usize = 5;

/// The frames that the datapath cannot deliver, as last looked at.
#[derive(Default)]
struct Undelivered {
    unreachable: Found,
    merged: Found,
}

impl Undelivered {
    /// Log what is new. `unreachable` is none if the kernel does not tell.
    fn update(&mut self, unreachable: Option<Found>, merged: Found) {
        if let Some(unreachable) = unreachable.filter(|found| *found != self.unreachable) {
            match unreachable_problem(&unreachable) {
                Some(problem) => warn!("{problem}. {DELIVERY_HELP}"),
                None => info!("native XDP can deliver to every interface now"),
            }
            self.unreachable = unreachable;
        }
        if merged != self.merged {
            match merged_problem(&merged) {
                Some(problem) => warn!("{problem}. {DELIVERY_HELP}"),
                None => info!("no device merges TCP segments for generic XDP now"),
            }
            self.merged = merged;
        }
    }

    fn problems(&self) -> impl Iterator<Item = String> {
        [
            unreachable_problem(&self.unreachable),
            merged_problem(&self.merged),
        ]
        .into_iter()
        .flatten()
    }
}

fn unreachable_problem(found: &Found) -> Option<String> {
    (!found.is_empty()).then(|| {
        let from = found.values().flatten().collect();
        let to = found.keys().collect();
        format!(
            "Native XDP on {} cannot deliver to {}",
            listed(from),
            listed(to)
        )
    })
}

fn merged_problem(found: &Found) -> Option<String> {
    (!found.is_empty()).then(|| {
        let from = found.keys().collect();
        let devices = found.values().flatten().collect();
        format!(
            "Generic XDP on {} cannot send on the TCP segments that the kernel merges on {}",
            listed(from),
            listed(devices)
        )
    })
}

fn listed(names: BTreeSet<&String>) -> String {
    let named = Vec::from_iter(names.iter().take(NAMED).map(|name| name.as_str())).join(", ");
    match names.len().saturating_sub(NAMED) {
        0 => named,
        more => format!("{named} and {more} more"),
    }
}

fn status_line(unfiltered: &Unfiltered, closed: &BTreeSet<String>, lasting: bool) -> String {
    let list =
        |names: &BTreeSet<String>| Vec::from_iter(names.iter().map(String::as_str)).join(", ");
    let mut parts = Vec::new();
    if !unfiltered.open.is_empty() {
        parts.push(format!("Nothing filters {}", list(&unfiltered.open)));
    }
    let held = unfiltered
        .held
        .difference(closed)
        .cloned()
        .collect::<BTreeSet<_>>();
    if !held.is_empty() {
        parts.push(format!("An earlier filter stays on {}", list(&held)));
    }
    if !unfiltered.down.is_empty() {
        let down = list(&unfiltered.down);
        parts.push(format!("Taken down, because it cannot be filtered: {down}"));
    }
    if !unfiltered.waiting.is_empty() {
        let waiting = list(&unfiltered.waiting);
        parts.push(format!("Closed until its rules are in force: {waiting}"));
    }
    if !unfiltered.failed.is_empty() {
        let failed = list(&unfiltered.failed);
        parts.push(format!("Closed, because it cannot be filtered: {failed}"));
    }
    if parts.is_empty() {
        parts.push("The data plane is in place".into());
    }
    if !closed.is_empty() {
        parts.push(format!("Closed, without a policy: {}", list(closed)));
    }
    if !lasting {
        parts.push("Nothing filters this node once the agent stops".into());
    }
    parts.join(". ")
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
async fn watch_updates(
    firewall: Arc<Mutex<Firewall>>,
    mut feed: ConfigFeed,
    persist: bool,
    store: SharedStore,
) {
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
        let applied = {
            let mut firewall = firewall.lock().await;
            // Taken first, see `finish_saving`.
            let mut store = locked(&store);
            let applied = firewall.reconfigure(&cfg);
            let guests = firewall.known_guests().clone();
            // Saving can take long, and others wait for the firewall.
            drop(firewall);
            if applied.is_ok() {
                keep_applied(&mut store, &node_config, &guests);
            }
            applied
        };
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

async fn auto_attach_loop(firewall: Arc<Mutex<Firewall>>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
        ticker.tick().await;
        let present = list_interfaces();
        firewall.lock().await.reconcile_auto_attach(&present);
    }
}

/// Background task (controller mode): attach the firewall/LB to interfaces the
/// pushed config names, as they appear, and forget them when their netdev goes.
async fn config_attach_loop(firewall: Arc<Mutex<Firewall>>, mode: AttachMode) {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
        ticker.tick().await;
        for look in 1..=firewall::LOOKS {
            let host = match firewall::Observed::now() {
                Ok(host) => host,
                Err(error) => {
                    warn!("listing the interfaces: {error:#}");
                    break;
                }
            };
            let wait = firewall::timing::Span::start(firewall::timing::Phase::ReconcileLockWait);
            // Free between two looks: whoever waits for the firewall has it then.
            let mut fw = firewall.lock().await;
            drop(wait);
            let _hold = firewall::timing::Span::start(firewall::timing::Phase::ReconcileLockHold);
            let rest = fw.reconcile_config_interfaces(host, mode);
            if rest == firewall::Rest::None || look == firewall::LOOKS {
                fw.attach_waiting_primaries();
                fw.follow_vlan_tags();
                fw.follow_cards();
                fw.tell_refused_tunnels();
                break;
            }
        }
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
///
/// There is one for the life of the process. A signal that arrives while nothing
/// waits, during the load of the programs for instance, is kept.
struct Shutdown {
    interrupt: Signal,
    terminate: Signal,
}

impl Shutdown {
    fn new() -> Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn requested(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }
}

/// Block until a shutdown signal, optionally dumping (and reporting) statistics
/// every `interval` seconds.
async fn serve(
    firewall: &Arc<Mutex<Firewall>>,
    interval: u64,
    mut reporter: Option<Reporter>,
    stop: &mut Shutdown,
) -> Result<()> {
    if interval == 0 {
        stop.requested().await;
        return Ok(());
    }

    // Keep one signal subscription alive while optional telemetry is in
    // flight. Recreating it after each tick loses SIGTERM received inside an
    // awaited RPC, leaving systemd to force-kill the agent later.
    let shutdown = stop.requested();
    tokio::pin!(shutdown);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval));
    // The first tick fires immediately; skip it so we don't print all-zeros.
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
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
                        () = &mut shutdown => return Ok(()),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn found<const N: usize>(key: &str, values: [&str; N]) -> Found {
        Found::from([(key.to_owned(), values.map(str::to_owned).into())])
    }

    #[test]
    fn frames_that_get_lost_are_named_with_both_ends() {
        assert_eq!(unreachable_problem(&Found::new()), None);
        assert_eq!(merged_problem(&Found::new()), None);
        assert_eq!(
            unreachable_problem(&found("trunk.20", ["uplink", "tap1"])).unwrap(),
            "Native XDP on tap1, uplink cannot deliver to trunk.20"
        );
        assert_eq!(
            merged_problem(&found("trunk.20", ["trunk"])).unwrap(),
            "Generic XDP on trunk.20 cannot send on the TCP segments that the kernel merges on trunk"
        );
    }

    #[test]
    fn a_long_list_is_cut() {
        let from = ["tap1", "tap2", "tap3", "tap4", "tap5", "tap6", "tap7"];
        assert_eq!(
            unreachable_problem(&found("trunk.20", from)).unwrap(),
            "Native XDP on tap1, tap2, tap3, tap4, tap5 and 2 more cannot deliver to trunk.20"
        );
    }

    #[test]
    fn what_the_kernel_does_not_tell_leaves_what_was_known() {
        let mut undelivered = Undelivered::default();
        undelivered.update(Some(found("trunk.20", ["tap1"])), Found::new());
        undelivered.update(None, found("tap2", ["tap2"]));
        assert_eq!(undelivered.problems().count(), 2);
        undelivered.update(Some(Found::new()), Found::new());
        assert_eq!(undelivered.problems().count(), 0);
    }
}

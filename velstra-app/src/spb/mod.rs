//! Shortest Path Bridging (IEEE 802.1aq) — the agent's half.
//!
//! Wren runs the SPB IS-IS instance and computes the forwarding database; the
//! kernel has no 802.1ah or SPVID forwarding, so this agent is the bridge's
//! data plane. It
//!
//! 1. attaches the TC classifier `velstra_spb` (and fills its tail-call table)
//!    on every port the `[spb]` section names — backbone and customer ports —
//!    and nowhere else ([`Dataplane::attach`]);
//! 2. subscribes to `monitor spb` on wren's control socket ([`run`]), builds
//!    the feed into a [`feed::Store`], and
//! 3. programs the maps from it ([`program::desired`], [`Dataplane::apply`]),
//!    writing only what changed.
//!
//! ## Snapshots and reconnects
//!
//! Every connection starts with a full snapshot. It is built into a fresh store
//! and nothing is programmed until `% end-of-dump`; then the maps are brought
//! to it in one pass that overwrites in place the entries both sides hold,
//! adds the new ones and only then removes those the snapshot no longer names.
//! A frame never finds a hole that neither the old nor the new state has. A
//! stream that ends before `% end-of-dump` changes nothing. While wren is away
//! the programmed state stays in force (like learned routes): the ingress
//! check still keeps a stale tree loop-free, and dropping the forwarding
//! database on every wren restart would make each restart an outage.
//!
//! Wren orders ports before the entries that use them and withdrawals after,
//! and the maps are programmed after every line, so every intermediate state is
//! one wren itself was in.

pub mod feed;
pub mod program;

use std::{
    collections::BTreeMap,
    ffi::CString,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf,
    maps::{Array, HashMap, MapData, PerCpuArray, ProgramArray},
    programs::{
        ProgramError, SchedClassifier,
        tc::{SchedClassifierLink, TcAttachType, qdisc_add_clsact},
    },
};
use feed::{Line, Store, parse_line};
use log::{info, warn};
use program::{Desired, Tables, desired};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Mutex,
};
use velstra_common::spb::{
    SpbConfig, SpbCounter, SpbLocalSet, SpbMacKey, SpbTree, SpbUni, SpbUniKey,
};
use velstra_config::ResolvedSpb;

/// The entry program, attached at TC ingress on every SPB port.
pub const ENTRY: &str = "velstra_spb";
/// `SPB_PROGS` slots, as `velstra-ebpf/src/spb.rs` numbers them.
pub const TAIL_PROGRAMS: [(u32, &str); 4] = [
    (0, "velstra_spbm_uni"),
    (1, "velstra_spbm_nni"),
    (2, "velstra_spbv_uni"),
    (3, "velstra_spbv_nni"),
];

/// Maps sized down to one entry when the configuration has no `[spb]`: the
/// C-MAC LRU is preallocated by the kernel whatever it holds. The hash maps
/// are created without preallocation and cost nothing empty.
pub const SHRINK_WITHOUT_SPB: [&str; 1] = ["SPB_CMAC"];

/// The ifindex of `name`, if it exists.
fn ifindex_of(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

fn hash<K: aya::Pod, V: aya::Pod>(ebpf: &mut Ebpf, name: &str) -> Result<HashMap<MapData, K, V>> {
    let map = ebpf
        .take_map(name)
        .ok_or_else(|| anyhow!("eBPF object has no {name} map"))?;
    HashMap::try_from(map).with_context(|| format!("{name} as a hash map"))
}

/// The SPB maps and hooks, moved out of the agent's eBPF object: nothing else
/// in the agent reads them, so the SPB task owns them without the firewall's
/// lock.
pub struct Dataplane {
    config: Array<MapData, SpbConfig>,
    ports: HashMap<MapData, u32, u8>,
    uni: HashMap<MapData, SpbUniKey, SpbUni>,
    spbm_ucast: HashMap<MapData, SpbMacKey, u32>,
    spbm_mcast: HashMap<MapData, SpbMacKey, SpbTree>,
    spbm_local: HashMap<MapData, u32, SpbLocalSet>,
    spbv_spvid: HashMap<MapData, u32, SpbTree>,
    spbv_mcast: HashMap<MapData, SpbMacKey, SpbTree>,
    spbv_ucast: HashMap<MapData, SpbMacKey, u32>,
    spbv_own: HashMap<MapData, u32, u32>,
    spbv_local: HashMap<MapData, u32, SpbLocalSet>,
    stats: PerCpuArray<MapData, u64>,
    /// Held so the kernel keeps the tail-call table filled: a program array
    /// with no user-space reference left is emptied.
    _programs: ProgramArray<MapData>,
    /// What the maps hold now.
    programmed: Tables,
    /// The classifier on each port: name → (ifindex, link). Dropping a link
    /// detaches it.
    links: BTreeMap<String, (u32, SchedClassifierLink)>,
}

impl Dataplane {
    /// Load the SPB programs, fill their tail-call table, take the maps, and
    /// attach the entry program to every `[spb]` port that exists now (the
    /// rest are attached by [`Self::reconcile_links`] when they appear).
    ///
    /// The maps are empty when the first frame arrives, which the datapath
    /// reads as "not ready" and answers by dropping SPB data and passing
    /// everything else, so attaching before the feed has spoken is safe.
    pub fn attach(ebpf: &mut Ebpf, spb: &ResolvedSpb) -> Result<Self> {
        let mut fds = Vec::new();
        for (slot, name) in TAIL_PROGRAMS {
            let program: &mut SchedClassifier = ebpf
                .program_mut(name)
                .ok_or_else(|| anyhow!("eBPF object has no {name} program"))?
                .try_into()?;
            match program.load() {
                Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
                Err(e) => return Err(e).with_context(|| format!("loading {name}")),
            }
            fds.push((slot, program.fd()?.try_clone()?));
        }
        let mut programs = ProgramArray::try_from(
            ebpf.take_map("SPB_PROGS")
                .ok_or_else(|| anyhow!("eBPF object has no SPB_PROGS map"))?,
        )?;
        for (slot, fd) in &fds {
            programs
                .set(*slot, fd, 0)
                .with_context(|| format!("registering SPB stage {slot}"))?;
        }
        {
            let entry: &mut SchedClassifier = ebpf
                .program_mut(ENTRY)
                .ok_or_else(|| anyhow!("eBPF object has no {ENTRY} program"))?
                .try_into()?;
            match entry.load() {
                Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
                Err(e) => return Err(e).context("loading velstra_spb"),
            }
        }
        let config = Array::try_from(
            ebpf.take_map("SPB_CONFIG")
                .ok_or_else(|| anyhow!("eBPF object has no SPB_CONFIG map"))?,
        )?;
        let stats = PerCpuArray::try_from(
            ebpf.take_map("SPB_STATS")
                .ok_or_else(|| anyhow!("eBPF object has no SPB_STATS map"))?,
        )?;
        let mut this = Self {
            config,
            ports: hash(ebpf, "SPB_PORTS")?,
            uni: hash(ebpf, "SPB_UNI")?,
            spbm_ucast: hash(ebpf, "SPBM_UCAST")?,
            spbm_mcast: hash(ebpf, "SPBM_MCAST")?,
            spbm_local: hash(ebpf, "SPBM_LOCAL")?,
            spbv_spvid: hash(ebpf, "SPBV_SPVID")?,
            spbv_mcast: hash(ebpf, "SPBV_MCAST")?,
            spbv_ucast: hash(ebpf, "SPBV_UCAST")?,
            spbv_own: hash(ebpf, "SPBV_OWN")?,
            spbv_local: hash(ebpf, "SPBV_LOCAL")?,
            stats,
            _programs: programs,
            programmed: Tables::default(),
            links: BTreeMap::new(),
        };
        this.reconcile_links(ebpf, spb);
        Ok(this)
    }

    /// Whether a port exists without the classifier on its current
    /// incarnation, or lost it: cheap, so the periodic check takes the agent's
    /// object lock only when there is something to attach.
    pub fn links_stale(&self, spb: &ResolvedSpb) -> bool {
        spb.all_interfaces().into_iter().any(|name| {
            let current = ifindex_of(name);
            let hooked = self.links.get(name).map(|(i, _)| *i);
            current.is_some() && current != hooked || current.is_none() && hooked.is_some()
        })
    }

    /// Attach the classifier to every `[spb]` port that exists and does not
    /// have it on its current incarnation. A port that does not exist yet is
    /// reported and tried again on the next call.
    pub fn reconcile_links(&mut self, ebpf: &mut Ebpf, spb: &ResolvedSpb) {
        let Some(program) = ebpf.program_mut(ENTRY) else {
            warn!("spb: eBPF object has no {ENTRY} program");
            return;
        };
        let Ok(program) = <&mut SchedClassifier>::try_from(program) else {
            warn!("spb: {ENTRY} is not a TC classifier");
            return;
        };
        for name in spb.all_interfaces() {
            let Some(ifindex) = ifindex_of(name) else {
                if self.links.remove(name).is_some() {
                    warn!("spb: port {name} disappeared");
                }
                continue;
            };
            if self.links.get(name).is_some_and(|(i, _)| *i == ifindex) {
                continue;
            }
            // A recreated interface: the old link went with the old one.
            self.links.remove(name);
            let _ = qdisc_add_clsact(name);
            match program
                .attach(name, TcAttachType::Ingress)
                .and_then(|id| program.take_link(id))
            {
                Ok(link) => {
                    info!("spb: attached to {name} (ifindex {ifindex})");
                    self.links.insert(name.to_owned(), (ifindex, link));
                }
                Err(e) => warn!("spb: could not attach to {name}: {e}"),
            }
        }
    }

    /// Bring the maps to `next`: write what is new or changed, then remove
    /// what `next` no longer has. Returns whether anything was written.
    pub fn apply(&mut self, next: &Tables) -> Result<bool> {
        let prev = &self.programmed;
        let mut changed = false;
        // Forwarding state first, identity and ports last: a port starts being
        // classified only when everything it can lead to is in place.
        changed |= sync(
            &mut self.spbm_ucast,
            &prev.spbm_ucast,
            &next.spbm_ucast,
            "SPBM_UCAST",
        )?;
        changed |= sync(
            &mut self.spbm_mcast,
            &prev.spbm_mcast,
            &next.spbm_mcast,
            "SPBM_MCAST",
        )?;
        changed |= sync(
            &mut self.spbm_local,
            &prev.spbm_local,
            &next.spbm_local,
            "SPBM_LOCAL",
        )?;
        changed |= sync(
            &mut self.spbv_spvid,
            &prev.spbv_spvid,
            &next.spbv_spvid,
            "SPBV_SPVID",
        )?;
        changed |= sync(
            &mut self.spbv_mcast,
            &prev.spbv_mcast,
            &next.spbv_mcast,
            "SPBV_MCAST",
        )?;
        changed |= sync(
            &mut self.spbv_ucast,
            &prev.spbv_ucast,
            &next.spbv_ucast,
            "SPBV_UCAST",
        )?;
        changed |= sync(
            &mut self.spbv_own,
            &prev.spbv_own,
            &next.spbv_own,
            "SPBV_OWN",
        )?;
        changed |= sync(
            &mut self.spbv_local,
            &prev.spbv_local,
            &next.spbv_local,
            "SPBV_LOCAL",
        )?;
        changed |= sync(&mut self.uni, &prev.uni, &next.uni, "SPB_UNI")?;
        changed |= sync(&mut self.ports, &prev.ports, &next.ports, "SPB_PORTS")?;
        if prev.config != next.config {
            let cfg = next.config.unwrap_or_default();
            self.config.set(0, cfg, 0).context("writing SPB_CONFIG")?;
            changed = true;
        }
        self.programmed = next.clone();
        Ok(changed)
    }

    /// The counters, summed over CPUs, with their names.
    pub fn counters(&self) -> Result<Vec<(&'static str, u64)>> {
        SpbCounter::ALL
            .iter()
            .map(|(counter, name)| {
                let values = self.stats.get(&(*counter as u32), 0)?;
                Ok((*name, values.iter().sum()))
            })
            .collect()
    }

    pub fn programmed(&self) -> &Tables {
        &self.programmed
    }

    pub fn attached(&self) -> usize {
        self.links.len()
    }
}

/// One map from `prev` to `next`: upserts, then removals.
fn sync<K, V>(
    map: &mut HashMap<MapData, K, V>,
    prev: &BTreeMap<K, V>,
    next: &BTreeMap<K, V>,
    name: &str,
) -> Result<bool>
where
    K: aya::Pod + Ord,
    V: aya::Pod + PartialEq,
{
    let mut changed = false;
    for (key, value) in next {
        if prev.get(key) != Some(value) {
            map.insert(key, value, 0)
                .with_context(|| format!("writing {name}"))?;
            changed = true;
        }
    }
    for key in prev.keys() {
        if !next.contains_key(key) {
            // Already gone is fine: the goal is that it is not there.
            let _ = map.remove(key);
            changed = true;
        }
    }
    Ok(changed)
}

const BACKOFF_FLOOR: Duration = Duration::from_millis(500);
const BACKOFF_CEIL: Duration = Duration::from_secs(10);
/// How often a waiting entry (a port that did not exist) is tried again, and
/// missing hooks attached.
const RETRY: Duration = Duration::from_secs(5);

/// Shared between the feed task and whoever reads SPB state.
pub type Shared = Arc<Mutex<Dataplane>>;

/// Follow wren's `monitor spb` for as long as the agent runs.
///
/// `ebpf` is the agent's object, locked only to attach a hook to a port that
/// appeared late; `stats_interval` (seconds, `0`: never) paces the counter
/// dump in the agent's statistics style.
pub async fn run(
    dataplane: Shared,
    ebpf: Arc<Mutex<crate::firewall::Firewall>>,
    socket: PathBuf,
    spb: ResolvedSpb,
    stats_interval: u64,
) {
    if stats_interval > 0 {
        tokio::spawn(report(
            dataplane.clone(),
            Duration::from_secs(stats_interval),
        ));
    }
    let mut backoff = BACKOFF_FLOOR;
    loop {
        match subscribe(&socket, &dataplane, &ebpf, &spb).await {
            Ok(()) => {
                info!("spb: wren closed the feed; resubscribing, keeping what is programmed");
                backoff = BACKOFF_FLOOR;
            }
            Err(e) => {
                warn!(
                    "spb: wren feed unavailable ({e}); retrying in {:.1}s, keeping what is programmed",
                    backoff.as_secs_f32()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(BACKOFF_CEIL);
                continue;
            }
        }
        tokio::time::sleep(BACKOFF_FLOOR).await;
    }
}

async fn subscribe(
    socket: &Path,
    dataplane: &Shared,
    firewall: &Arc<Mutex<crate::firewall::Firewall>>,
    spb: &ResolvedSpb,
) -> std::io::Result<()> {
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_all(b"monitor spb\n").await?;
    stream.flush().await?;
    info!("spb: subscribed to wren's feed at {}", socket.display());

    let mut store = Store::default();
    let mut lines = BufReader::new(stream).lines();
    let mut settled = false;
    let mut last_waiting: Vec<String> = Vec::new();
    let mut tick = tokio::time::interval(RETRY);
    tick.tick().await;

    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Some(line) = line? else { return Ok(()) };
                if line.trim().is_empty() {
                    continue;
                }
                if !line.starts_with(['+', '-', '%']) {
                    // `error: spb is not enabled`, or a usage line from a wren
                    // without SPB: an error, so the retry backs off.
                    return Err(std::io::Error::other(format!(
                        "wren refused the spb subscription: {}",
                        line.trim()
                    )));
                }
                match parse_line(&line) {
                    Ok(Line::EndOfDump) => {
                        // Always, even when nothing changed: a reconnect after
                        // wren lost its last entry is exactly that, and the
                        // previous connection's state must not outlive it.
                        settled = true;
                        info!(
                            "spb: snapshot complete ({} entries, {} ports up)",
                            store.entries(),
                            store.ports.len()
                        );
                        push(dataplane, &store, spb, &mut last_waiting, true).await;
                    }
                    Ok(parsed) => {
                        if store.apply(parsed) && settled {
                            push(dataplane, &store, spb, &mut last_waiting, false).await;
                        }
                    }
                    Err(why) => warn!("spb: {why}"),
                }
            }
            _ = tick.tick() => {
                if dataplane.lock().await.links_stale(spb) {
                    let mut fw = firewall.lock().await;
                    let mut dp = dataplane.lock().await;
                    dp.reconcile_links(fw.ebpf_mut(), spb);
                }
                if settled {
                    push(dataplane, &store, spb, &mut last_waiting, false).await;
                }
            }
        }
    }
}

/// Program the maps from `store`. Errors are logged and retried on the next
/// line or tick; the previous state stays programmed meanwhile.
async fn push(
    dataplane: &Shared,
    store: &Store,
    spb: &ResolvedSpb,
    last_waiting: &mut Vec<String>,
    snapshot: bool,
) {
    let Desired { tables, waiting } = desired(store, spb, ifindex_of);
    if waiting != *last_waiting {
        for why in &waiting {
            warn!("spb: not programmed: {why}");
        }
        *last_waiting = waiting;
    }
    let mut dp = dataplane.lock().await;
    match dp.apply(&tables) {
        Ok(changed) if changed || snapshot => info!(
            "spb: programmed {} forwarding entries, {} attachments, {} ports{}; {} waiting",
            tables.entries(),
            tables.uni.len(),
            tables.ports.len(),
            if tables.config.is_some() {
                ""
            } else {
                " (bridge identity not yet known)"
            },
            last_waiting.len()
        ),
        Ok(_) => {}
        Err(e) => warn!("spb: programming failed ({e:#}); will retry"),
    }
}

/// Print the counters every `every`, in the agent's statistics layout, so a
/// log reader finds `spb_*` the way it finds the firewall's counters.
async fn report(dataplane: Shared, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.tick().await;
    loop {
        tick.tick().await;
        let dp = dataplane.lock().await;
        match dp.counters() {
            Ok(counters) => {
                let mut table = format!(
                    "\nSPB statistics ({} entries, {} ports hooked):\n",
                    dp.programmed().entries(),
                    dp.attached()
                );
                for (name, value) in counters {
                    table.push_str(&format!("  {name:<26} {value:>14}\n"));
                }
                print!("{table}");
            }
            Err(e) => warn!("spb: could not read counters: {e:#}"),
        }
    }
}

/// Start SPB when the configuration has a `[spb]` section: attach and spawn
/// the feed task. The socket is `spb.wren_socket`, else the agent's
/// `--wren-socket`; without either, nothing is attached and the reason is
/// logged as an error, because SPB with no forwarding database would only drop
/// customer frames.
pub async fn start(
    firewall: &Arc<Mutex<crate::firewall::Firewall>>,
    spb: &ResolvedSpb,
    fallback_socket: Option<&Path>,
    stats_interval: u64,
) -> Result<()> {
    let Some(socket) = spb
        .wren_socket
        .clone()
        .or_else(|| fallback_socket.map(Path::to_path_buf))
    else {
        anyhow::bail!("[spb] needs wren's feed: set spb.wren_socket or --wren-socket");
    };
    let dataplane = {
        let mut fw = firewall.lock().await;
        Dataplane::attach(fw.ebpf_mut(), spb)?
    };
    info!(
        "spb: classifier on {} of {} ports; following {}",
        dataplane.attached(),
        spb.all_interfaces().len(),
        socket.display()
    );
    let shared = Arc::new(Mutex::new(dataplane));
    tokio::spawn(run(
        shared,
        firewall.clone(),
        socket,
        spb.clone(),
        stats_interval,
    ));
    Ok(())
}

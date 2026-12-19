//! Shortest Path Bridging (IEEE 802.1aq) — the agent's half.
//!
//! Wren runs the SPB IS-IS instance and computes the forwarding database; the
//! kernel has no 802.1ah or SPVID forwarding, so this agent is the bridge's
//! data plane. It
//!
//! 1. sizes the SPB maps from `[spb]` when the object is loaded
//!    ([`size_maps`]), and to one entry each on a host without it;
//! 2. writes the bridge's ports and attachments (no identity yet), then
//!    attaches the TC classifier `velstra_spb` (and fills its tail-call table)
//!    on every port the `[spb]` section names — backbone and customer ports —
//!    and nowhere else ([`Dataplane::attach`]), so SPB data is dropped as not
//!    ready, never handed to the host, until wren has spoken;
//! 3. subscribes to `monitor spb` on wren's control socket ([`run`]), builds
//!    the feed into a [`feed::Store`], and
//! 4. programs the maps from it ([`program::desired`], [`apply::reconcile`]),
//!    writing only what changed and recording each entry as it lands.
//!
//! ## Snapshots and reconnects
//!
//! Every connection starts with a full snapshot. It is built into a fresh store
//! and nothing is programmed until `% end-of-dump`; then the maps are brought
//! to it in one pass that writes every new or changed entry and only then
//! removes those the snapshot no longer names. A frame never finds a hole that
//! neither the old nor the new state has. A stream that ends before
//! `% end-of-dump` changes nothing. While wren is away the programmed state
//! stays in force (like learned routes): the ingress check still keeps a stale
//! tree loop-free, and dropping the forwarding database on every wren restart
//! would make each restart an outage.
//!
//! After the snapshot, changes are applied in batches: the first change
//! starts a short timer ([`COALESCE`]) and everything that arrives before it
//! fires is programmed in one pass. Wren orders ports before the entries that
//! use them and withdrawals after, and a pass writes before it removes, so a
//! batch is as safe as the lines one by one.
//!
//! A line the agent cannot read is skipped, but an unreadable withdrawal (or
//! [`MAX_BAD_LINES`] unreadable lines) ends the subscription: the next one
//! starts with a fresh snapshot, which a lost withdrawal would otherwise
//! never be corrected by. A line longer than [`MAX_LINE`] does the same.

pub mod apply;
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
    Ebpf, EbpfLoader,
    maps::{Array, HashMap, MapData, MapError, PerCpuArray, ProgramArray},
    programs::{
        ProgramError, SchedClassifier,
        tc::{SchedClassifierLink, TcAttachType, qdisc_add_clsact},
    },
    sys::SyscallError,
};
use feed::{Line, Store, parse_line};
use log::{info, warn};
use program::{Desired, Ifindexes, Tables, desired, ifindexes, with_attachments};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Mutex,
    time::Instant,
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

/// Every SPB map of the object.
pub const MAPS: [&str; 14] = [
    "SPB_CONFIG",
    "SPB_PORTS",
    "SPB_UNI",
    "SPBM_UCAST",
    "SPBM_MCAST",
    "SPBM_LOCAL",
    "SPBV_SPVID",
    "SPBV_MCAST",
    "SPBV_UCAST",
    "SPBV_OWN",
    "SPBV_LOCAL",
    "SPB_CMAC",
    "SPB_STATS",
    "SPB_PROGS",
];

/// Size the SPB maps before the object is loaded. With `[spb]`, the FDBs and
/// the learned-MAC table take the section's sizes. Without it nothing reads
/// any of them, and one entry each keeps their memory — the kernel allocates
/// a hash map's buckets, and the whole LRU, when it creates the map, however
/// empty it stays — off the host.
pub fn size_maps(loader: &mut EbpfLoader<'_>, spb: Option<&ResolvedSpb>) {
    let Some(spb) = spb else {
        for name in MAPS {
            loader.map_max_entries(name, 1);
        }
        return;
    };
    let t = spb.tables;
    for (name, entries) in [
        ("SPBM_UCAST", t.unicast),
        ("SPBV_UCAST", t.unicast),
        ("SPBM_MCAST", t.multicast),
        ("SPBV_MCAST", t.multicast),
        ("SPB_CMAC", t.learned_macs),
    ] {
        loader.map_max_entries(name, entries);
    }
}

/// The ifindex of `name`, if it exists. A blocking ioctl: called through
/// [`program::ifindexes`] once per port and refresh, off the async workers.
fn ifindex_of(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// Every `[spb]` port's ifindex, looked up on a blocking thread.
async fn lookup_ports(spb: &ResolvedSpb) -> Ifindexes {
    let spb = spb.clone();
    match tokio::task::spawn_blocking(move || ifindexes(&spb, ifindex_of)).await {
        Ok(index) => index,
        Err(e) => {
            warn!("spb: looking up the ports failed: {e}");
            Ifindexes::new()
        }
    }
}

fn hash<K: aya::Pod, V: aya::Pod>(ebpf: &mut Ebpf, name: &str) -> Result<HashMap<MapData, K, V>> {
    let map = ebpf
        .take_map(name)
        .ok_or_else(|| anyhow!("eBPF object has no {name} map"))?;
    HashMap::try_from(map).with_context(|| format!("{name} as a hash map"))
}

/// Whether a removal failed only because the key was not there.
fn already_gone(e: &MapError) -> bool {
    match e {
        MapError::KeyNotFound | MapError::ElementNotFound => true,
        MapError::SyscallError(SyscallError { io_error, .. }) => {
            io_error.raw_os_error() == Some(libc::ENOENT)
        }
        _ => false,
    }
}

impl<K: aya::Pod, V: aya::Pod> apply::Table<K, V> for HashMap<MapData, K, V> {
    fn put(&mut self, key: &K, value: &V) -> Result<()> {
        Ok(self.insert(key, value, 0)?)
    }

    fn del(&mut self, key: &K) -> Result<()> {
        match self.remove(key) {
            Err(e) if !already_gone(&e) => Err(e.into()),
            _ => Ok(()),
        }
    }
}

impl apply::Table<u32, SpbConfig> for Array<MapData, SpbConfig> {
    fn put(&mut self, index: &u32, value: &SpbConfig) -> Result<()> {
        Ok(self.set(*index, value, 0)?)
    }

    fn del(&mut self, index: &u32) -> Result<()> {
        Ok(self.set(*index, SpbConfig::default(), 0)?)
    }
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
    /// What the maps hold now, entry by entry.
    programmed: Tables,
    /// The classifier on each port: name → (ifindex, link). Dropping a link
    /// detaches it.
    links: BTreeMap<String, (u32, SchedClassifierLink)>,
}

impl Dataplane {
    /// Load the SPB programs, fill their tail-call table, take the maps, write
    /// the ports and attachments of `spb` (no identity), and only then attach
    /// the entry program to every `[spb]` port in `index` (the rest are
    /// attached by [`Self::reconcile_links`] when they appear).
    ///
    /// From the first frame on, a port is an SPB port to the datapath, and
    /// with no identity it answers SPB data by dropping it (`not_ready`):
    /// customer frames never reach the host stack, whatever wren is doing.
    /// Frames that are not SPB data pass.
    pub fn attach(ebpf: &mut Ebpf, spb: &ResolvedSpb, index: &Ifindexes) -> Result<Self> {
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
        let before = desired(&Store::default(), spb, &Tables::default(), index).tables;
        let out = this.apply(&before);
        if let Some(why) = out.failed.first() {
            anyhow::bail!("writing the SPB ports and attachments: {why}");
        }
        this.reconcile_links(ebpf, spb, index);
        Ok(this)
    }

    /// Whether a port exists without the classifier on its current
    /// incarnation, or lost it: cheap, so the periodic check takes the agent's
    /// object lock only when there is something to attach.
    pub fn links_stale(&self, spb: &ResolvedSpb, index: &Ifindexes) -> bool {
        spb.all_interfaces()
            .into_iter()
            .any(|name| index.get(name).copied() != self.links.get(name).map(|(i, _)| *i))
    }

    /// Attach the classifier to every `[spb]` port in `index` that does not
    /// have it on its current incarnation. A port that does not exist yet is
    /// tried again on the next call.
    pub fn reconcile_links(&mut self, ebpf: &mut Ebpf, spb: &ResolvedSpb, index: &Ifindexes) {
        let Some(program) = ebpf.program_mut(ENTRY) else {
            warn!("spb: eBPF object has no {ENTRY} program");
            return;
        };
        let Ok(program) = <&mut SchedClassifier>::try_from(program) else {
            warn!("spb: {ENTRY} is not a TC classifier");
            return;
        };
        for name in spb.all_interfaces() {
            let Some(&ifindex) = index.get(name) else {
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

    /// Bring the maps to `next` ([`apply::reconcile`]).
    pub fn apply(&mut self, next: &Tables) -> apply::Outcome {
        let mut maps = apply::Maps {
            config: &mut self.config,
            ports: &mut self.ports,
            uni: &mut self.uni,
            spbm_ucast: &mut self.spbm_ucast,
            spbm_mcast: &mut self.spbm_mcast,
            spbm_local: &mut self.spbm_local,
            spbv_spvid: &mut self.spbv_spvid,
            spbv_mcast: &mut self.spbv_mcast,
            spbv_ucast: &mut self.spbv_ucast,
            spbv_own: &mut self.spbv_own,
            spbv_local: &mut self.spbv_local,
        };
        apply::reconcile(&mut maps, &mut self.programmed, next)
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

const BACKOFF_FLOOR: Duration = Duration::from_millis(500);
const BACKOFF_CEIL: Duration = Duration::from_secs(10);
/// How often a waiting entry (a port that did not exist) is tried again, the
/// ports looked up again, and missing hooks attached.
const RETRY: Duration = Duration::from_secs(5);
/// How long changes after the snapshot are collected before they are
/// programmed together.
pub const COALESCE: Duration = Duration::from_millis(20);
/// The longest line read from wren. Its longest lines are trees, at well under
/// a kilobyte for the 16 ports a tree may have.
pub const MAX_LINE: usize = 16 * 1024;
/// Unreadable lines one subscription tolerates before it starts over.
pub const MAX_BAD_LINES: usize = 16;
/// Unreadable lines logged per subscription; the rest are only counted.
const LOGGED_BAD_LINES: usize = 3;

/// Shared between the feed task and whoever reads SPB state.
pub type Shared = Arc<Mutex<Dataplane>>;

/// Read one line of at most [`MAX_LINE`] bytes, without its newline;
/// `None` at the end of the stream (a partial last line is dropped).
///
/// Cancel-safe the way `select!` needs it: what was read of a line stays in
/// `buf`, and the next call goes on from there.
async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    loop {
        let room = (MAX_LINE + 1).saturating_sub(buf.len()) as u64;
        let n = (&mut *reader).take(room).read_until(b'\n', buf).await?;
        if buf.last() == Some(&b'\n') {
            buf.pop();
            let line = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(Some(line));
        }
        if buf.len() > MAX_LINE {
            buf.clear();
            return Err(std::io::Error::other(format!(
                "a line from wren is longer than {MAX_LINE} bytes"
            )));
        }
        if n == 0 {
            return Ok(None);
        }
    }
}

/// Follow wren's `monitor spb` for as long as the agent runs.
///
/// `ebpf` is the agent's object, locked only to attach a hook to a port that
/// appeared late; `index` the ports as [`start`] found them; `stats_interval`
/// (seconds, `0`: never) paces the counter dump in the agent's statistics
/// style.
pub async fn run(
    dataplane: Shared,
    ebpf: Arc<Mutex<crate::firewall::Firewall>>,
    socket: PathBuf,
    spb: ResolvedSpb,
    mut index: Ifindexes,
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
        match subscribe(&socket, &dataplane, &ebpf, &spb, &mut index).await {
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

/// What one subscription has seen and still has to program.
struct Feed {
    store: Store,
    /// `% end-of-dump` has arrived on this connection.
    settled: bool,
    /// When the changes since the last pass are programmed.
    flush: Option<Instant>,
    /// Unreadable lines on this connection.
    bad: usize,
    last_waiting: Vec<String>,
}

impl Feed {
    fn new() -> Self {
        Self {
            store: Store::default(),
            settled: false,
            flush: None,
            bad: 0,
            last_waiting: Vec::new(),
        }
    }

    /// Take one line. `Ok(true)`: the snapshot just completed, program now.
    /// An error ends the subscription.
    fn take(&mut self, line: &str) -> std::io::Result<bool> {
        if line.trim().is_empty() {
            return Ok(false);
        }
        if !line.starts_with(['+', '-', '%']) {
            // `error: spb is not enabled`, or a usage line from a wren
            // without SPB: an error, so the retry backs off.
            return Err(std::io::Error::other(format!(
                "wren refused the spb subscription: {}",
                line.trim()
            )));
        }
        match parse_line(line) {
            Ok(Line::EndOfDump) => {
                // Always, even when nothing changed: a reconnect after wren
                // lost its last entry is exactly that, and the previous
                // connection's state must not outlive it.
                self.settled = true;
                self.flush = None;
                Ok(true)
            }
            Ok(parsed) => {
                if self.store.apply(parsed) && self.settled && self.flush.is_none() {
                    self.flush = Some(Instant::now() + COALESCE);
                }
                Ok(false)
            }
            Err(why) => {
                self.bad += 1;
                if self.bad <= LOGGED_BAD_LINES {
                    warn!("spb: skipping a line from wren: {why}");
                }
                if line.starts_with('-') || self.bad >= MAX_BAD_LINES {
                    return Err(std::io::Error::other(format!(
                        "{} unreadable line(s) from wren, the last: {why}; \
                         starting over from a fresh snapshot",
                        self.bad
                    )));
                }
                Ok(false)
            }
        }
    }
}

async fn subscribe(
    socket: &Path,
    dataplane: &Shared,
    firewall: &Arc<Mutex<crate::firewall::Firewall>>,
    spb: &ResolvedSpb,
    index: &mut Ifindexes,
) -> std::io::Result<()> {
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_all(b"monitor spb\n").await?;
    stream.flush().await?;
    info!("spb: subscribed to wren's feed at {}", socket.display());

    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let mut feed = Feed::new();
    let mut tick = tokio::time::interval(RETRY);
    tick.tick().await;

    loop {
        let flush_at = feed.flush;
        tokio::select! {
            line = read_line(&mut reader, &mut buf) => {
                let Some(line) = line? else { return Ok(()) };
                if feed.take(&line)? {
                    info!(
                        "spb: snapshot complete ({} entries, {} ports up)",
                        feed.store.entries(),
                        feed.store.ports.len()
                    );
                    push(dataplane, &mut feed, spb, index, true).await;
                }
            }
            _ = tokio::time::sleep_until(flush_at.unwrap_or_else(Instant::now)), if flush_at.is_some() => {
                feed.flush = None;
                push(dataplane, &mut feed, spb, index, false).await;
            }
            _ = tick.tick() => {
                *index = lookup_ports(spb).await;
                if dataplane.lock().await.links_stale(spb, index) {
                    let mut fw = firewall.lock().await;
                    let mut dp = dataplane.lock().await;
                    dp.reconcile_links(fw.ebpf_mut(), spb, index);
                }
                push(dataplane, &mut feed, spb, index, false).await;
            }
        }
    }
}

/// Program the maps from the feed's store. Refusals are logged and retried on
/// the next batch or tick; what was written meanwhile stays programmed and on
/// record.
async fn push(
    dataplane: &Shared,
    feed: &mut Feed,
    spb: &ResolvedSpb,
    index: &Ifindexes,
    snapshot: bool,
) {
    let mut dp = dataplane.lock().await;
    let Desired { tables, waiting } = if feed.settled {
        desired(&feed.store, spb, dp.programmed(), index)
    } else {
        // No snapshot on this connection yet: only the bridge's own ports
        // and attachments follow the interfaces.
        let fresh = desired(&Store::default(), spb, dp.programmed(), index);
        Desired {
            tables: with_attachments(dp.programmed(), &fresh.tables),
            waiting: fresh.waiting,
        }
    };
    if waiting != feed.last_waiting {
        for why in &waiting {
            warn!("spb: not programmed: {why}");
        }
        feed.last_waiting = waiting;
    }
    let out = dp.apply(&tables);
    drop(dp);
    for why in &out.failed {
        warn!("spb: programming failed ({why}); will retry");
    }
    if out.changed || snapshot {
        info!(
            "spb: programmed {} forwarding entries, {} attachments, {} ports{}; {} waiting",
            tables.entries(),
            tables.uni.len(),
            tables.ports.len(),
            if tables.config.is_some() {
                ""
            } else {
                " (bridge identity not yet known)"
            },
            feed.last_waiting.len()
        );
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

/// Backbone ports whose MTU leaves no room for the encapsulation: 22 bytes
/// over the largest SPBM customer port (B-DA, B-SA, B-TAG, I-TAG, with room
/// for a customer tag carried inside), 4 over the largest SPBV one (the
/// SPVID tag). `mtu` reads a port's MTU.
pub fn mtu_warnings(spb: &ResolvedSpb, mtu: impl Fn(&str) -> Option<u32>) -> Vec<String> {
    let largest = |names: Vec<&str>| names.into_iter().filter_map(&mtu).max();
    let spbm = largest(spb.services.iter().map(|s| s.interface.as_str()).collect());
    let spbv = largest(spb.spbv.iter().map(|e| e.interface.as_str()).collect());
    let need = [
        spbm.map(|m| (m + 22, "SPBM")),
        spbv.map(|m| (m + 4, "SPBV")),
    ];
    let mut out = Vec::new();
    for nni in &spb.nni {
        let Some(have) = mtu(nni) else { continue };
        for (need, what) in need.iter().flatten() {
            if have < *need {
                out.push(format!(
                    "backbone port {nni} has MTU {have}, {what} needs {need} for the \
                     customer ports' frames; larger frames are dropped (too_big)"
                ));
            }
        }
    }
    out
}

fn sysfs_mtu(name: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/mtu"))
        .ok()?
        .trim()
        .parse()
        .ok()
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
    let index = lookup_ports(spb).await;
    let dataplane = {
        let mut fw = firewall.lock().await;
        Dataplane::attach(fw.ebpf_mut(), spb, &index)?
    };
    info!(
        "spb: classifier on {} of {} ports; following {}",
        dataplane.attached(),
        spb.all_interfaces().len(),
        socket.display()
    );
    let checked = spb.clone();
    if let Ok(warnings) =
        tokio::task::spawn_blocking(move || mtu_warnings(&checked, sysfs_mtu)).await
    {
        for why in warnings {
            warn!("spb: {why}");
        }
    }
    let shared = Arc::new(Mutex::new(dataplane));
    tokio::spawn(run(
        shared,
        firewall.clone(),
        socket,
        spb.clone(),
        index,
        stats_interval,
    ));
    Ok(())
}

#[cfg(test)]
mod tests;

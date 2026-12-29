//! VCS2: mutually authenticated, ordered state replication. Fresh challenges
//! bind each connection to a session; sequence numbers and HMAC authenticate
//! every bounded frame. This provides authenticity, not confidentiality: use a
//! dedicated HA link or WireGuard when flow metadata must be encrypted.
//!
//! One producer reads all three LRU maps in kernel batches. Each peer gets an initial
//! snapshot followed by changes and deletions. Imported entries are not echoed;
//! once a local packet changes one, the local dataplane owns it. All application
//! is fenced by the firewall's configuration lock and policy fingerprint.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    os::fd::{AsFd, AsRawFd},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use aya::{
    Pod,
    maps::{HashMap, IterableMap, MapData},
};
use log::{info, warn};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore, watch},
    time::timeout,
};
use velstra_common::{FirewallKey, FirewallState, FlowKey, FlowState, SynFlow};
use velstra_config::{ResolvedConntrackSync, ResolvedRule, RuntimeConfig};

use super::{
    Datagram, decode_datagram, decode_key, encode_firewall_batch, encode_key, encode_nat_batch,
    monotonic_ns,
};
use crate::{
    firewall::Firewall,
    ha::{self, Authority},
};

const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_FRAME: usize = 32_768;
// Each of CONNTRACK, FW_FLOWS and SYN_FLOWS has at most 65,536 entries.
const MAX_ENTRIES: usize = 196_608 + 4096;
const BEGIN: u8 = 0;
const UPSERT: u8 = 1;
const DELETE: u8 = 2;
const END: u8 = 3;
const HEARTBEAT: u8 = 4;
/// Receiver to sender, once, right after the handshake: the record kinds this
/// receiver decodes beyond VCS2's original set. An older receiver sends
/// nothing; an older sender never reads it. Authenticated with a key derived
/// from the session key ([`features_key`]), so it cannot collide with the
/// sender's state frames.
const FEATURES: u8 = 5;
/// The receiver decodes the owner's clock record (VWC1).
const FEATURE_CLOCK: u8 = 1;
/// How long a sender waits for the announcement before treating its receiver
/// as one that predates it.
const FEATURE_WAIT: Duration = Duration::from_millis(500);
type Key = Vec<u8>;
type Entries = BTreeMap<Key, Record>;
type NatMap = Arc<Mutex<HashMap<MapData, FlowKey, FlowState>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Record {
    Nat(FlowKey, FlowState),
    Firewall(FirewallKey, FirewallState),
    SynProxy(FlowKey, SynFlow),
    Wireguard(ha::wireguard::Endpoint),
    /// The owner's wall clock (see [`ha::wireguard::PeerClock`]).
    Clock(ha::wireguard::PeerClock),
}

impl Record {
    fn key(self) -> Key {
        match self {
            Self::Clock(_) => vec![6],
            Self::Wireguard(endpoint) => {
                let mut key = vec![5];
                key.extend_from_slice(&endpoint.interface);
                key.extend_from_slice(&endpoint.public_key);
                key
            }
            Self::Nat(key, _) => {
                let mut out = vec![3];
                encode_key(&key, &mut out);
                out
            }
            Self::SynProxy(key, _) => {
                let mut out = vec![4];
                encode_key(&key, &mut out);
                out
            }
            Self::Firewall(_, _) => {
                let wire = self.encode(0);
                let mut out = vec![2];
                out.extend_from_slice(&wire[8..52]);
                out
            }
        }
    }
    fn encode(self, now: u64) -> Vec<u8> {
        // The parent codec intentionally excludes ages over seven days. Such
        // entries are omitted by the producer before calling this method.
        match self {
            Self::Clock(clock) => {
                let mut wire = b"VWC1".to_vec();
                wire.extend_from_slice(&clock.wall_ns.to_le_bytes());
                wire.push(u8::from(clock.synchronised));
                wire
            }
            Self::Wireguard(endpoint) => {
                let mut wire = b"VWG1".to_vec();
                wire.extend_from_slice(&endpoint.interface);
                wire.extend_from_slice(&endpoint.public_key);
                wire.extend_from_slice(&endpoint.ip);
                wire.extend_from_slice(&endpoint.port.to_le_bytes());
                wire.push(endpoint.family);
                wire
            }
            Self::SynProxy(key, state) => {
                // Secure-stream-only record: legacy UDP never accepts SYN state.
                let mut out = b"VSP1".to_vec();
                encode_key(&key, &mut out);
                out.extend_from_slice(&state.cookie.to_le_bytes());
                out.extend_from_slice(&state.delta.to_le_bytes());
                out.extend_from_slice(&state.client_isn.to_le_bytes());
                out.extend_from_slice(&state.flags.to_le_bytes());
                out.extend_from_slice(&[0; 2]);
                out
            }
            Self::Nat(key, mut state) => {
                state.age_ns = state.idle_ns(now).min(604_800_000_000_000);
                state.last_seen_ns = 0;
                encode_nat_batch(&[(key, state)], 0).remove(0)
            }
            Self::Firewall(key, mut state) => {
                state.age_ns = state.idle_ns(now).min(604_800_000_000_000);
                state.last_seen_ns = 0;
                encode_firewall_batch(&[(key, state)], 0).remove(0)
            }
        }
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(b"VWC1") {
            ensure!(bytes.len() == 13, "invalid clock record length");
            let wall_ns = u64::from_le_bytes(bytes[4..12].try_into()?);
            ensure!(wall_ns > 0 && bytes[12] <= 1, "invalid clock record");
            return Ok(Self::Clock(ha::wireguard::PeerClock {
                wall_ns,
                synchronised: bytes[12] == 1,
            }));
        }
        if bytes.starts_with(b"VWG1") {
            ensure!(
                bytes.len() == 71,
                "invalid WireGuard endpoint record length"
            );
            let endpoint = ha::wireguard::Endpoint {
                interface: bytes[4..20].try_into()?,
                public_key: bytes[20..52].try_into()?,
                ip: bytes[52..68].try_into()?,
                port: u16::from_le_bytes(bytes[68..70].try_into()?),
                family: bytes[70],
            };
            endpoint.validate()?;
            return Ok(Self::Wireguard(endpoint));
        }
        if bytes.starts_with(b"VSP1") {
            ensure!(bytes.len() == 40, "invalid SYN-proxy record length");
            let key = decode_key(&bytes[4..24]);
            let state = SynFlow {
                cookie: u32::from_le_bytes(bytes[24..28].try_into()?),
                delta: u32::from_le_bytes(bytes[28..32].try_into()?),
                client_isn: u32::from_le_bytes(bytes[32..36].try_into()?),
                flags: u16::from_le_bytes(bytes[36..38].try_into()?),
                _pad: 0,
            };
            ensure!(
                key.policy == 0
                    && key.dst_ip == [0; 4]
                    && key.proto == 6
                    && key.src_port != 0
                    && key.dst_port != 0
                    && bytes[21..24] == [0; 3]
                    && bytes[38..40] == [0; 2]
                    && (state.flags == SynFlow::SPLICED || (state.flags == 0 && state.delta == 0)),
                "invalid SYN-proxy state"
            );
            return Ok(Self::SynProxy(key, state));
        }
        match decode_datagram(bytes) {
            Some(Datagram::Nat(mut entries)) if entries.len() == 1 => {
                let (key, value) = entries.remove(0);
                Ok(Self::Nat(key, value))
            }
            Some(Datagram::Firewall(mut entries)) if entries.len() == 1 => {
                let (key, value) = entries.remove(0);
                Ok(Self::Firewall(key, value))
            }
            _ => bail!("invalid VCS2 state record"),
        }
    }
    fn received(self, now: u64) -> Self {
        match self {
            Self::SynProxy(_, _) | Self::Wireguard(_) | Self::Clock(_) => self,
            Self::Nat(key, state) => Self::Nat(
                key,
                FlowState {
                    last_seen_ns: now,
                    ..state
                },
            ),
            Self::Firewall(key, state) => Self::Firewall(
                key,
                FirewallState {
                    last_seen_ns: now,
                    ..state
                },
            ),
        }
    }
}

#[derive(Clone)]
struct Snapshot {
    authority: Option<Authority>,
    policy: [u8; 32],
    entries: Entries,
}
struct Imported {
    peer: IpAddr,
    record: Record,
}

/// The SYN-proxy splice keys this agent holds as imported from a peer,
/// shared with the agent's splice sweep: a peer's splice can arrive a dump
/// before the state that claims it, so a node must not judge a splice it
/// only holds on the peer's behalf (see `crate::reclaim`).
pub type ImportedSplices = Arc<std::sync::Mutex<HashSet<FlowKey>>>;

/// The imported records, with their SYN-proxy keys mirrored into an
/// [`ImportedSplices`] set on every change.
struct ImportedRecords {
    map: BTreeMap<Key, Imported>,
    splices: ImportedSplices,
}

impl ImportedRecords {
    fn new(splices: ImportedSplices) -> Self {
        if let Ok(mut set) = splices.lock() {
            set.clear();
        }
        Self {
            map: BTreeMap::new(),
            splices,
        }
    }
    fn splices(&self) -> std::sync::MutexGuard<'_, HashSet<FlowKey>> {
        // A poisoned lock still holds a usable set; never lose the mirror.
        self.splices.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn get(&self, key: &Key) -> Option<&Imported> {
        self.map.get(key)
    }
    fn contains_key(&self, key: &Key) -> bool {
        self.map.contains_key(key)
    }
    fn len(&self) -> usize {
        self.map.len()
    }
    fn iter(&self) -> impl Iterator<Item = (&Key, &Imported)> {
        self.map.iter()
    }
    fn insert(&mut self, key: Key, imported: Imported) {
        if let Record::SynProxy(splice, _) = imported.record {
            self.splices().insert(splice);
        }
        self.map.insert(key, imported);
    }
    fn remove(&mut self, key: &Key) {
        if let Some(Imported {
            record: Record::SynProxy(splice, _),
            ..
        }) = self.map.remove(key)
        {
            self.splices().remove(&splice);
        }
    }
    fn retain(&mut self, mut keep: impl FnMut(&Key, &Imported) -> bool) {
        let mut gone = Vec::new();
        self.map.retain(|key, imported| {
            let kept = keep(key, imported);
            if !kept && let Record::SynProxy(splice, _) = imported.record {
                gone.push(splice);
            }
            kept
        });
        let mut set = self.splices();
        for splice in gone {
            set.remove(&splice);
        }
    }
    fn clear(&mut self) {
        self.map.clear();
        self.splices().clear();
    }
}
struct Store {
    nat: NatMap,
    firewall: HashMap<MapData, FirewallKey, FirewallState>,
    synproxy: HashMap<MapData, FlowKey, SynFlow>,
    endpoints: BTreeMap<Key, ha::wireguard::Endpoint>,
    peer_clock: Option<ha::wireguard::ClockObservation>,
    imported: ImportedRecords,
    policy: Option<[u8; 32]>,
    local_addresses: BTreeSet<IpAddr>,
}

impl Store {
    fn local_firewall(&self, key: &FirewallKey) -> bool {
        let (src, dst) = if key.family == 4 {
            (
                IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&key.src[..4]).expect("IPv4 key width"),
                )),
                IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&key.dst[..4]).expect("IPv4 key width"),
                )),
            )
        } else {
            (
                IpAddr::V6(std::net::Ipv6Addr::from(key.src)),
                IpAddr::V6(std::net::Ipv6Addr::from(key.dst)),
            )
        };
        self.local_addresses.contains(&src) || self.local_addresses.contains(&dst)
    }
    fn generation(&mut self, policy: [u8; 32]) {
        if self.policy != Some(policy) {
            self.imported.clear();
            self.policy = Some(policy);
        }
    }
    async fn snapshot(&mut self, policy: [u8; 32], authoritative: bool) -> Result<Snapshot> {
        self.generation(policy);
        let nat = self.nat.lock().await;
        let mut entries = Entries::new();
        // Kernel writers continue while LOOKUP_BATCH copies the map. Sample
        // time after each dump: a timestamp refreshed during the syscall must
        // not look like a foreign-clock entry and become a false tombstone.
        let nat_entries = batch_read(&*nat)?;
        let now = monotonic_ns();
        for (key, state) in nat_entries {
            if state.idle_ns(now) <= 604_800_000_000_000 {
                let record = Record::Nat(key, state);
                entries.insert(record.key(), record);
            }
        }
        let firewall_entries = batch_read(&self.firewall)?;
        let now = monotonic_ns();
        for (key, state) in firewall_entries {
            if self.local_firewall(&key) {
                continue;
            }
            if state.idle_ns(now) <= 604_800_000_000_000 {
                let record = Record::Firewall(key, state);
                entries.insert(record.key(), record);
            }
        }
        for (key, state) in batch_read(&self.synproxy)? {
            let record = Record::SynProxy(key, state);
            entries.insert(record.key(), record);
        }
        self.imported
            .retain(|key, imported| entries.get(key) == Some(&imported.record));
        // A leased owner owns its entire complete baseline, including stable
        // SYN splices that never change after import. Standalone mesh mode
        // alone suppresses unchanged imports to prevent echo loops.
        if !authoritative {
            entries.retain(|key, _| !self.imported.contains_key(key));
        }
        Ok(Snapshot {
            authority: None,
            policy,
            entries,
        })
    }
    async fn apply(&mut self, peer: IpAddr, kind: u8, record: Record) -> Result<()> {
        self.apply_inner(peer, kind, record, false).await
    }
    async fn apply_inner(
        &mut self,
        peer: IpAddr,
        kind: u8,
        mut record: Record,
        authoritative: bool,
    ) -> Result<()> {
        let key = record.key();
        if matches!(record,Record::Firewall(key,_) if self.local_firewall(&key)) {
            self.imported.remove(&key);
            return Ok(());
        }

        if let Record::Clock(clock) = record {
            ensure!(authoritative, "HA clock requires witness authority");
            self.peer_clock = (kind != DELETE).then(|| ha::wireguard::ClockObservation {
                wall_ns: clock.wall_ns,
                synchronised: clock.synchronised,
                observed_ns: ha::now_ns(),
            });
            return Ok(());
        }
        if let Record::Wireguard(endpoint) = record {
            ensure!(
                authoritative,
                "WireGuard endpoint requires witness authority"
            );
            if kind == DELETE {
                self.endpoints.remove(&key);
            } else {
                ensure!(
                    self.endpoints.len() < 4096 || self.endpoints.contains_key(&key),
                    "too many WireGuard endpoints"
                );
                self.endpoints.insert(key, endpoint);
            }
            return Ok(());
        }
        let mut nat = self.nat.lock().await;
        let local = match record {
            Record::Wireguard(_) | Record::Clock(_) => unreachable!("handled above"),
            Record::SynProxy(k, _) => self
                .synproxy
                .get(&k, 0)
                .ok()
                .map(|v| Record::SynProxy(k, v)),
            Record::Nat(k, _) => nat.get(&k, 0).ok().map(|v| Record::Nat(k, v)),
            Record::Firewall(k, _) => self
                .firewall
                .get(&k, 0)
                .ok()
                .map(|v| Record::Firewall(k, v)),
        };
        // Never delete or overwrite locally advanced state. This also prevents
        // an old master's queued snapshot undoing a locally observed TCP RST.
        let ours = self
            .imported
            .get(&key)
            .is_some_and(|i| i.peer == peer && local == Some(i.record));
        if local.is_some() && !ours && !authoritative {
            return Ok(());
        }
        if kind == DELETE {
            if ours || authoritative && local.is_some() {
                match record {
                    Record::Wireguard(_) | Record::Clock(_) => unreachable!("handled above"),
                    Record::SynProxy(k, _) => self.synproxy.remove(&k)?,
                    Record::Nat(k, _) => nat.remove(&k)?,
                    Record::Firewall(k, _) => self.firewall.remove(&k)?,
                }
                self.imported.remove(&key);
            }
        } else {
            ensure!(
                self.imported.len() < MAX_ENTRIES || self.imported.contains_key(&key),
                "peer state exceeds bounded map capacity"
            );
            // A successor owns flow state, while accounting stays local even
            // when the former master rejoins with older, locally owned values.
            if let (Record::Nat(key, incoming), Some(Record::Nat(_, old))) = (&mut record, local) {
                let _ = key;
                incoming.packets = old.packets;
                incoming.bytes = old.bytes;
            }
            let record = record.received(monotonic_ns());
            match record {
                Record::Wireguard(_) | Record::Clock(_) => unreachable!("handled above"),
                Record::SynProxy(k, v) => self.synproxy.insert(k, v, 0)?,
                Record::Nat(k, v) => nat.insert(k, v, 0)?,
                Record::Firewall(k, v) => self.firewall.insert(k, v, 0)?,
            }
            self.imported.insert(key, Imported { peer, record });
        }
        Ok(())
    }
    /// Called only while HA's kernel lease is closed and its authority lock is
    /// held. A complete successor snapshot supersedes old locally owned state.
    async fn replace_ha(&mut self, peer: IpAddr, records: Entries) -> Result<()> {
        let absent_nat: Vec<_> = batch_read(&*self.nat.lock().await)?
            .into_iter()
            .filter(|(k, v)| !records.contains_key(&Record::Nat(*k, *v).key()))
            .collect();
        let absent_fw: Vec<_> = batch_read(&self.firewall)?
            .into_iter()
            .filter(|(k, v)| {
                !self.local_firewall(k) && !records.contains_key(&Record::Firewall(*k, *v).key())
            })
            .collect();
        let absent_syn: Vec<_> = batch_read(&self.synproxy)?
            .into_iter()
            .filter(|(k, v)| !records.contains_key(&Record::SynProxy(*k, *v).key()))
            .collect();
        {
            let mut nat = self.nat.lock().await;
            for (key, _) in absent_nat {
                nat.remove(&key)?;
            }
        }
        for (key, _) in absent_fw {
            self.firewall.remove(&key)?;
        }
        for (key, _) in absent_syn {
            self.synproxy.remove(&key)?;
        }
        self.imported.clear();
        self.endpoints.clear();
        self.peer_clock = None;
        for record in records.into_values() {
            self.apply_inner(peer, UPSERT, record, true).await?;
        }
        Ok(())
    }
    async fn finish_snapshot(&mut self, peer: IpAddr, seen: &HashSet<Key>) -> Result<()> {
        let absent: Vec<_> = self
            .imported
            .iter()
            .filter(|(key, item)| item.peer == peer && !seen.contains(*key))
            .map(|(_, item)| item.record)
            .collect();
        for record in absent {
            self.apply(peer, DELETE, record).await?;
        }
        Ok(())
    }
}

/// BPF_MAP_LOOKUP_BATCH uses one syscall per bucket batch instead of two per
/// flow. A concurrent dump is bounded; errors never become an empty snapshot
/// that could accidentally delete a peer's working state.
pub(crate) fn batch_read<T: std::borrow::Borrow<MapData>, K: Pod, V: Pod>(
    map: &HashMap<T, K, V>,
) -> Result<Vec<(K, V)>> {
    #[repr(C)]
    struct Attr {
        in_batch: u64,
        out_batch: u64,
        keys: u64,
        values: u64,
        count: u32,
        map_fd: u32,
        elem_flags: u64,
        flags: u64,
    }
    let mut cursor = 0u32;
    let mut first = true;
    let mut capacity = 512usize;
    let mut output = Vec::new();
    loop {
        // Aya Pod permits zero-filled values; buffers stay initialized even on
        // an error. Only the count reported by a successful/final call is read.
        let mut keys: Vec<K> = vec![unsafe { std::mem::zeroed() }; capacity];
        let mut values: Vec<V> = vec![unsafe { std::mem::zeroed() }; capacity];
        let input = cursor;
        let mut attr = Attr {
            in_batch: if first {
                0
            } else {
                &input as *const u32 as u64
            },
            out_batch: &mut cursor as *mut u32 as u64,
            keys: keys.as_mut_ptr() as u64,
            values: values.as_mut_ptr() as u64,
            count: capacity as u32,
            map_fd: map.map().fd().as_fd().as_raw_fd() as u32,
            elem_flags: 0,
            flags: 0,
        };
        // Linux UAPI enum bpf_cmd: BPF_MAP_LOOKUP_BATCH = 24.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                24,
                &mut attr as *mut Attr,
                std::mem::size_of::<Attr>(),
            )
        };
        let error = io::Error::last_os_error();
        if rc < 0 && error.raw_os_error() == Some(libc::ENOSPC) {
            ensure!(
                capacity < 65_536,
                "conntrack batch bucket exceeds map capacity"
            );
            capacity *= 2;
            cursor = input;
            continue;
        }
        if rc < 0 && error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error).context("reading conntrack map batch");
        }
        let count = attr.count as usize;
        ensure!(
            count <= capacity && output.len() + count <= MAX_ENTRIES,
            "conntrack dump exceeds bounded map capacity"
        );
        output.extend(keys.into_iter().zip(values).take(count));
        if rc < 0 {
            return Ok(output);
        }
        ensure!(
            count > 0 && (first || cursor != input),
            "conntrack dump made no progress"
        );
        first = false;
    }
}

fn proof(secret: &[u8], label: &[u8], client: &[u8; 32], server: &[u8; 32]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut context = hmac::Context::with_key(&key);
    context.update(b"Velstra VCS2\0");
    context.update(label);
    context.update(client);
    context.update(server);
    context.sign().as_ref().to_vec()
}
fn verify_proof(
    secret: &[u8],
    label: &[u8],
    client: &[u8; 32],
    server: &[u8; 32],
    tag: &[u8],
) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut message = b"Velstra VCS2\0".to_vec();
    message.extend_from_slice(label);
    message.extend_from_slice(client);
    message.extend_from_slice(server);
    hmac::verify(&key, &message, tag).map_err(|_| anyhow!("VCS2 authentication failed"))
}
fn nonce() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow!("HA random source unavailable"))?;
    Ok(bytes)
}

async fn handshake(stream: &mut TcpStream, secret: &[u8], client_side: bool) -> Result<hmac::Key> {
    let (client, server) = if client_side {
        let client = nonce()?;
        stream.write_all(b"VCS2").await?;
        stream.write_all(&client).await?;
        let mut server = [0; 32];
        let mut tag = [0; 32];
        stream.read_exact(&mut server).await?;
        stream.read_exact(&mut tag).await?;
        verify_proof(secret, b"server", &client, &server, &tag)?;
        stream
            .write_all(&proof(secret, b"client", &client, &server))
            .await?;
        (client, server)
    } else {
        let mut magic = [0; 4];
        let mut client = [0; 32];
        stream.read_exact(&mut magic).await?;
        ensure!(&magic == b"VCS2", "unsupported conntrack protocol");
        stream.read_exact(&mut client).await?;
        let server = nonce()?;
        stream.write_all(&server).await?;
        stream
            .write_all(&proof(secret, b"server", &client, &server))
            .await?;
        let mut tag = [0; 32];
        stream.read_exact(&mut tag).await?;
        verify_proof(secret, b"client", &client, &server, &tag)?;
        (client, server)
    };
    Ok(hmac::Key::new(
        hmac::HMAC_SHA256,
        &proof(secret, b"state", &client, &server),
    ))
}

struct Session {
    key: hmac::Key,
    sequence: u64,
}

/// The key of the receiver's feature announcement: distinct from the state
/// key, so the two directions never share a sequence space.
fn features_key(state: &hmac::Key) -> hmac::Key {
    hmac::Key::new(
        hmac::HMAC_SHA256,
        hmac::sign(state, b"VCS2 receiver features").as_ref(),
    )
}

/// Receiver side: say which optional records this agent decodes.
async fn announce_features(stream: &mut TcpStream, state: &hmac::Key) -> Result<()> {
    let mut session = Session {
        key: features_key(state),
        sequence: 0,
    };
    write_frame(stream, &mut session, [0; 32], FEATURES, &[FEATURE_CLOCK]).await
}

/// Sender side: the receiver's feature bits, or none from a receiver that
/// predates the announcement (or sent anything unauthenticated).
async fn peer_features(stream: &mut TcpStream, state: &hmac::Key) -> u8 {
    let Ok(Ok(bytes)) = timeout(FEATURE_WAIT, read_frame(stream)).await else {
        return 0;
    };
    let mut session = Session {
        key: features_key(state),
        sequence: 0,
    };
    match session.verify(&bytes) {
        Ok((_, FEATURES, [bits])) => *bits,
        _ => 0,
    }
}

/// Whether a record may go to a receiver with these feature bits.
fn exportable(record: &Record, features: u8) -> bool {
    !matches!(record, Record::Clock(_)) || features & FEATURE_CLOCK != 0
}
impl Session {
    fn frame(&mut self, policy: [u8; 32], kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
        ensure!(payload.len() <= MAX_FRAME, "state frame exceeds limit");
        let mut bytes = Vec::with_capacity(77 + payload.len());
        bytes.extend_from_slice(&self.sequence.to_le_bytes());
        bytes.extend_from_slice(&policy);
        bytes.push(kind);
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes.extend_from_slice(hmac::sign(&self.key, &bytes).as_ref());
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("state sequence exhausted")?;
        Ok(bytes)
    }
    fn verify<'a>(&mut self, bytes: &'a [u8]) -> Result<([u8; 32], u8, &'a [u8])> {
        ensure!(bytes.len() >= 77, "truncated state frame");
        let length = u32::from_le_bytes(bytes[41..45].try_into()?) as usize;
        ensure!(
            length <= MAX_FRAME && bytes.len() == 77 + length,
            "invalid state frame length"
        );
        hmac::verify(&self.key, &bytes[..45 + length], &bytes[45 + length..])
            .map_err(|_| anyhow!("state frame authentication failed"))?;
        ensure!(
            u64::from_le_bytes(bytes[..8].try_into()?) == self.sequence,
            "replayed or reordered state frame"
        );
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("state sequence exhausted")?;
        Ok((bytes[8..40].try_into()?, bytes[40], &bytes[45..45 + length]))
    }
}

async fn write_frame(
    stream: &mut TcpStream,
    session: &mut Session,
    policy: [u8; 32],
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    timeout(
        IO_TIMEOUT,
        stream.write_all(&session.frame(policy, kind, payload)?),
    )
    .await??;
    Ok(())
}
async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut header = [0; 45];
    stream.read_exact(&mut header).await?;
    let length = u32::from_le_bytes(header[41..45].try_into()?) as usize;
    ensure!(length <= MAX_FRAME, "oversized state frame");
    let mut bytes = vec![0; 77 + length];
    bytes[..45].copy_from_slice(&header);
    stream.read_exact(&mut bytes[45..]).await?;
    Ok(bytes)
}

fn pack(records: &[Record], now: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    for record in records {
        let wire = record.encode(now);
        if wire.is_empty() {
            continue;
        }
        bytes.extend_from_slice(&(wire.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&wire);
    }
    bytes
}
fn unpack(mut bytes: &[u8]) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    while !bytes.is_empty() {
        ensure!(bytes.len() >= 2, "truncated state record size");
        let length = u16::from_le_bytes(bytes[..2].try_into()?) as usize;
        ensure!(
            length <= 96 && bytes.len() >= 2 + length,
            "invalid state record size"
        );
        records.push(Record::decode(&bytes[2..2 + length])?);
        bytes = &bytes[2 + length..];
    }
    Ok(records)
}

async fn send_records(
    stream: &mut TcpStream,
    session: &mut Session,
    policy: [u8; 32],
    kind: u8,
    records: Vec<Record>,
) -> Result<()> {
    for batch in records.chunks(256) {
        write_frame(stream, session, policy, kind, &pack(batch, monotonic_ns())).await?;
    }
    Ok(())
}

async fn push(
    stream: TcpStream,
    secret: Arc<String>,
    snapshots: watch::Receiver<Option<Arc<Snapshot>>>,
) -> Result<()> {
    let mut unavailable = snapshots.clone();
    // Retire even a stalled handshake/write when export authority is lost.
    // Cancelling an in-progress frame is safe only because we drop this TCP
    // session entirely; the next session always starts with a full snapshot.
    tokio::select! {
        biased;
        _ = unavailable.wait_for(Option::is_none) => Ok(()),
        result = push_available(stream, secret, snapshots) => result,
    }
}

async fn push_available(
    mut stream: TcpStream,
    secret: Arc<String>,
    mut snapshots: watch::Receiver<Option<Arc<Snapshot>>>,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let key = timeout(IO_TIMEOUT, handshake(&mut stream, secret.as_bytes(), true)).await??;
    let features = peer_features(&mut stream, &key).await;
    if features & FEATURE_CLOCK == 0 {
        // Once per session: an older standby, or one that did not answer in
        // time. It still receives everything it can decode.
        log::info!(
            "conntrack-sync: {} announced no HA clock support within {} ms; withholding the owner's clock record from it",
            stream
                .peer_addr()
                .map_or_else(|_| "peer".into(), |a| a.ip().to_string()),
            FEATURE_WAIT.as_millis()
        );
    }
    let mut session = Session { key, sequence: 0 };
    let mut previous: Option<Arc<Snapshot>> = None;
    loop {
        let next = snapshots.borrow_and_update().clone();
        if let Some(next) = next {
            if previous
                .as_ref()
                .is_none_or(|old| old.policy != next.policy || old.authority != next.authority)
            {
                write_frame(
                    &mut stream,
                    &mut session,
                    next.policy,
                    BEGIN,
                    &encode_authority(&next.authority),
                )
                .await?;
                send_records(
                    &mut stream,
                    &mut session,
                    next.policy,
                    UPSERT,
                    next.entries
                        .values()
                        .filter(|r| exportable(r, features))
                        .copied()
                        .collect(),
                )
                .await?;
                write_frame(&mut stream, &mut session, next.policy, END, &[]).await?;
            } else if let Some(old) = &previous {
                let changed = next
                    .entries
                    .iter()
                    .filter(|(key, record)| old.entries.get(*key) != Some(*record))
                    .map(|(_, record)| *record)
                    .filter(|record| exportable(record, features))
                    .collect();
                let deleted = old
                    .entries
                    .iter()
                    .filter(|(key, _)| !next.entries.contains_key(*key))
                    .map(|(_, record)| *record)
                    .filter(|record| exportable(record, features))
                    .collect();
                send_records(&mut stream, &mut session, next.policy, UPSERT, changed).await?;
                send_records(&mut stream, &mut session, next.policy, DELETE, deleted).await?;
            }
            write_frame(&mut stream, &mut session, next.policy, HEARTBEAT, &[]).await?;
            previous = Some(next);
        } else {
            return Ok(());
        }
        snapshots.changed().await?;
    }
}

async fn send_peer(
    peer: SocketAddr,
    secret: Arc<String>,
    mut snapshots: watch::Receiver<Option<Arc<Snapshot>>>,
) {
    let mut retry = 50u64;
    loop {
        // Standbys must not authenticate idle sessions or consume receiver
        // permits. Drop the watch borrow before connecting or awaiting I/O.
        if snapshots.has_changed().is_err() || snapshots.wait_for(Option::is_some).await.is_err() {
            return;
        }
        let mut unavailable = snapshots.clone();
        let result = tokio::select! {
            biased;
            _ = unavailable.wait_for(Option::is_none) => {
                retry = 50;
                continue;
            }
            result = timeout(IO_TIMEOUT, TcpStream::connect(peer)) => result,
        };
        let result = match result {
            Ok(Ok(stream)) => {
                retry = 50;
                push(stream, secret.clone(), snapshots.clone()).await
            }
            Ok(Err(error)) => Err(error.into()),
            Err(error) => Err(error.into()),
        };
        log::debug!("conntrack-sync: peer {peer} disconnected: {result:?}");
        tokio::select! {
            biased;
            _ = unavailable.wait_for(Option::is_none) => { retry = 50; }
            _ = tokio::time::sleep(Duration::from_millis(retry)) => {
                retry = (retry * 2).min(1000);
            }
        }
    }
}

fn encode_authority(authority: &Option<Authority>) -> Vec<u8> {
    let Some(a) = authority else {
        return Vec::new();
    };
    let mut bytes = a.term.to_le_bytes().to_vec();
    bytes.push(a.owner);
    bytes.extend_from_slice(&a.boot);
    bytes
}
fn decode_authority(bytes: &[u8], policy: [u8; 32]) -> Result<Option<Authority>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    ensure!(bytes.len() == 25, "invalid HA authority length");
    let term = u64::from_le_bytes(bytes[..8].try_into()?);
    let owner = bytes[8];
    ensure!(term > 0 && (1..=2).contains(&owner), "invalid HA authority");
    Ok(Some(Authority {
        term,
        owner,
        boot: bytes[9..25].try_into()?,
        policy,
    }))
}

/// How often a standby says it is refusing its peer's state because the two
/// policies differ. The sender reconnects every interval, so one line per
/// session would flood the journal; none at all (the old debug-only path)
/// left an unsynchronized pair looking healthy (T4.8-ct).
const POLICY_REFUSAL_WARN_EVERY: Duration = Duration::from_secs(60);

fn policy_refusal_due(last: &mut Option<std::time::Instant>, now: std::time::Instant) -> bool {
    let due = last.is_none_or(|at| now.saturating_duration_since(at) >= POLICY_REFUSAL_WARN_EVERY);
    if due {
        *last = Some(now);
    }
    due
}

fn warn_policy_refusal(peer: IpAddr, now: std::time::Instant) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let due = LAST
        .lock()
        .map(|mut last| policy_refusal_due(&mut last, now))
        .unwrap_or(true);
    if due {
        warn!(
            "conntrack-sync: refusing state from {peer}: its firewall policy differs from ours; \
             no connection state is replicated until both members hold the same policy"
        );
    }
}

struct Receiver {
    firewall: Arc<Mutex<Firewall>>,
    store: Arc<Mutex<Store>>,
    ha: ha::Shared,
    generation: Arc<AtomicU64>,
    idle_timeout: Duration,
}
async fn receive(
    mut stream: TcpStream,
    peer: IpAddr,
    secret: Arc<String>,
    context: Receiver,
) -> Result<()> {
    let Receiver {
        firewall,
        store,
        ha,
        generation,
        idle_timeout,
    } = context;
    stream.set_nodelay(true)?;
    let key = timeout(IO_TIMEOUT, handshake(&mut stream, secret.as_bytes(), false)).await??;
    announce_features(&mut stream, &key).await?;
    // A reconnect supersedes the previous authenticated stream. Its queued
    // frames cannot roll the new snapshot back, even if both sockets survive.
    let ticket = generation.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    let mut session = Session { key, sequence: 0 };
    let mut seen: Option<HashSet<Key>> = None;
    let mut initialized = false;
    let mut authority = None;
    let mut staged = Entries::new();
    loop {
        let bytes = timeout(idle_timeout, read_frame(&mut stream)).await??;
        let (policy, kind, payload) = session.verify(&bytes)?;
        let fw = firewall.lock().await;
        ensure!(
            generation.load(Ordering::SeqCst) == ticket,
            "state session superseded"
        );
        ensure!(
            initialized || kind == BEGIN,
            "state session requires an initial snapshot"
        );
        if fw.sync_policy()? != policy {
            warn_policy_refusal(peer, std::time::Instant::now());
            bail!("peer firewall policy differs; refusing state");
        }
        let mut ha = ha.lock().await;
        if kind == BEGIN {
            authority = decode_authority(payload, policy)?;
        }
        ha.receive_authority(&authority, policy, peer)?;
        let mut store = store.lock().await;
        store.generation(policy);
        match kind {
            BEGIN => {
                ensure!(seen.is_none(), "invalid snapshot start");
                seen = Some(HashSet::new());
                staged.clear();
                initialized = true;
            }
            UPSERT | DELETE => {
                let mut endpoints_changed = false;
                for record in unpack(payload)? {
                    if kind == DELETE && matches!(record, Record::SynProxy(..)) {
                        log::debug!(
                            "conntrack-sync: deleting SYN state term={} record={record:?}",
                            authority.as_ref().map_or(0, |a| a.term)
                        );
                    }
                    endpoints_changed |= matches!(record, Record::Wireguard(_) | Record::Clock(_));
                    if let Some(seen) = &mut seen {
                        ensure!(kind == UPSERT, "deletion inside snapshot");
                        seen.insert(record.key());
                        ensure!(seen.len() <= MAX_ENTRIES, "oversized peer snapshot");
                    }
                    if authority.is_some() && seen.is_some() {
                        staged.insert(record.key(), record);
                    } else {
                        store
                            .apply_inner(peer, kind, record, authority.is_some())
                            .await?;
                    }
                }
                if let Some(authority) = authority
                    .as_ref()
                    .filter(|_| seen.is_none() && endpoints_changed)
                {
                    ha::wireguard::publish(
                        &ha,
                        authority,
                        store.endpoints.values().copied().collect(),
                    )?;
                    ha::wireguard::publish_clock(
                        std::path::Path::new(ha::wireguard::CLOCK_DIR),
                        store.peer_clock,
                    )?;
                }
            }
            END => {
                ensure!(payload.is_empty(), "invalid snapshot end");
                let seen = seen.take().context("snapshot end without start")?;
                if let Some(authority) = &authority {
                    log::debug!(
                        "conntrack-sync: installing HA snapshot term={} records={} syn={}",
                        authority.term,
                        staged.len(),
                        staged
                            .values()
                            .filter(|r| matches!(r, Record::SynProxy(..)))
                            .count()
                    );
                    ha.begin_install();
                    store.replace_ha(peer, std::mem::take(&mut staged)).await?;
                    ha::wireguard::publish(
                        &ha,
                        authority,
                        store.endpoints.values().copied().collect(),
                    )?;
                    ha::wireguard::publish_clock(
                        std::path::Path::new(ha::wireguard::CLOCK_DIR),
                        store.peer_clock,
                    )?;
                    ha.snapshot_ready(authority);
                } else {
                    store.finish_snapshot(peer, &seen).await?;
                }
            }
            HEARTBEAT => {
                ensure!(payload.is_empty() && seen.is_none(), "incomplete snapshot");
                if let Some(authority) = &authority {
                    ha.heartbeat(authority);
                }
            }
            _ => bail!("unknown state frame operation"),
        }
    }
}

/// Empty the replicated tables of a standby whose state stayed unusable (see
/// `ha::State::track_usable`). Same lock order as a snapshot install (HA
/// state, then the store), and readiness is withdrawn before the first map
/// write, so a partial failure is never advertised as warm or as cold.
async fn discard_stale_state(ha: &ha::Shared, store: &Mutex<Store>, local: IpAddr) -> Result<()> {
    let mut ha = ha.lock().await;
    if !ha.flush_due() {
        return Ok(());
    }
    ha.begin_install();
    store.lock().await.replace_ha(local, Entries::new()).await?;
    ha.discarded_stale_state();
    info!(
        "conntrack-sync: discarded replicated state that stayed unusable for {} s; \
         this member is cold until a complete snapshot arrives",
        ha::STALE_STATE_DISCARD_NS / 1_000_000_000
    );
    Ok(())
}

async fn control_scope(
    ha: &ha::Shared,
    config: &ResolvedConntrackSync,
) -> Result<BTreeSet<IpAddr>> {
    let Some(config_ha) = ha.lock().await.config.clone() else {
        return Ok(BTreeSet::new());
    };
    let mut scope = ha::control_addresses(&config_ha)?;
    if !config.listen.ip().is_unspecified() {
        scope.insert(config.listen.ip());
    }
    scope.extend(config.peers.iter().map(|peer| peer.ip()));
    Ok(scope)
}

pub async fn run(
    firewall: Arc<Mutex<Firewall>>,
    nat: NatMap,
    flows: HashMap<MapData, FirewallKey, FirewallState>,
    synproxy: HashMap<MapData, FlowKey, SynFlow>,
    ha: ha::Shared,
    config: ResolvedConntrackSync,
    imported_splices: ImportedSplices,
) {
    let secret = Arc::new(
        config
            .secret
            .clone()
            .expect("authenticated sync configuration"),
    );
    let initial_scope = loop {
        match control_scope(&ha, &config).await {
            Ok(scope) => break scope,
            Err(error) => {
                warn!("conntrack-sync: cannot determine control ownership: {error:#}; retrying");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let store = Arc::new(Mutex::new(Store {
        nat,
        firewall: flows,
        synproxy,
        endpoints: BTreeMap::new(),
        peer_clock: None,
        imported: ImportedRecords::new(imported_splices),
        policy: None,
        local_addresses: initial_scope,
    }));
    let (snapshots, receiver) = watch::channel(None);
    for peer in config.peers.iter().copied() {
        tokio::spawn(send_peer(peer, secret.clone(), receiver.clone()));
    }
    let permits = Arc::new(Semaphore::new(config.peers.len().max(1) * 2));
    let generations: BTreeMap<_, _> = config
        .peers
        .iter()
        .map(|peer| (peer.ip(), Arc::new(AtomicU64::new(0))))
        .collect();
    let idle_timeout = IO_TIMEOUT.max(Duration::from_millis(config.interval_ms.saturating_mul(3)));
    let mut ticker = tokio::time::interval(Duration::from_millis(config.interval_ms));
    let mut clock: Option<(ha::wireguard::PeerClock, u64)> = None;
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut export_authority = None;
    loop {
        let listener = match TcpListener::bind(config.listen).await {
            Ok(listener) => listener,
            Err(error) => {
                warn!(
                    "conntrack-sync: cannot bind {}: {error}; retrying",
                    config.listen
                );
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        info!(
            "conntrack-sync: authenticated TCP listening on {}, polling every {}ms",
            config.listen, config.interval_ms
        );
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else { break; };
                    let Some(generation) = generations.get(&remote.ip()).cloned() else { continue; };
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                    let secret = secret.clone(); let firewall = firewall.clone(); let store = store.clone(); let ha = ha.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = receive(stream, remote.ip(), secret, Receiver{firewall, store, ha, generation, idle_timeout}).await { log::debug!("conntrack-sync: rejected/closed session from {remote}: {error:#}"); }
                    });
                }
                _ = ticker.tick() => {
                    if let Err(error) = discard_stale_state(&ha, &store, config.listen.ip()).await {
                        warn!("conntrack-sync: discarding unusable standby state failed: {error:#}; retrying");
                    }
                    // Batch dumps can be large. Do not hold the configuration
                    // or lease-heartbeat lock while scanning kernel maps. The
                    // epoch and authority are rechecked after the bounded dump.
                    let result = async {
                        let control=control_scope(&ha,&config).await?;
                        store.lock().await.local_addresses=control;
                        let generation = firewall.lock().await.sync_generation()?;
                        let policy = generation.0;
                        let (authority,wg_interfaces) = {
                            let ha=ha.lock().await;
                            (ha.authority_for_send(policy)?,ha.config.as_ref().map(|c|c.wireguard.clone()).unwrap_or_default())
                        };
                        let endpoints = if authority.is_some(){ha::wireguard::scan(&wg_interfaces).await?}else{Vec::new()};
                        let mut snapshot = {
                            let mut store = store.lock().await;
                            store.snapshot(policy, authority.is_some()).await?
                        };
                        if let Some(a) = authority.as_ref().filter(|_| export_authority != authority) {
                            log::debug!("conntrack-sync: exporting HA snapshot term={} records={} syn={}",a.term,snapshot.entries.len(),snapshot.entries.values().filter(|r|matches!(r,Record::SynProxy(..))).count());
                        }
                        for endpoint in endpoints {let record=Record::Wireguard(endpoint);snapshot.entries.insert(record.key(),record);}
                        // The owner's wall clock rides along for a WireGuard pair (PeerClock).
                        if authority.is_none() || wg_interfaces.is_empty() {
                            clock = None;
                        } else if clock_due(clock.map(|(_, at)| at), ha::now_ns()) {
                            clock = ha::wireguard::PeerClock::sample().map(|c| (c, ha::now_ns()));
                        }
                        if let Some((sample, _)) = clock {let record=Record::Clock(sample);snapshot.entries.insert(record.key(),record);}
                        let fw = firewall.lock().await;
                        ensure!(fw.sync_generation()? == generation, "policy changed during state dump");
                        ensure!(ha.lock().await.authority_for_send(policy)? == authority, "HA authority changed during state dump");
                        snapshot.authority = authority.clone(); export_authority = authority;
                        Ok::<_,anyhow::Error>(snapshot)
                    }.await;
                    match result {
                        Ok(snapshot) => { snapshots.send_replace(Some(Arc::new(snapshot))); }
                        Err(error) => { export_authority = None; snapshots.send_replace(None); log::debug!("conntrack-sync: snapshot unavailable: {error:#}"); }
                    }
                }
            }
        }
    }
}

/// Whether the owner's replicated clock sample, taken at CLOCK_BOOTTIME
/// `previous`, is due for a refresh at `now`.
fn clock_due(previous: Option<u64>, now: u64) -> bool {
    previous.is_none_or(|at| now < at || now - at >= ha::wireguard::CLOCK_REFRESH_NS)
}

/// One rule's digest record, in the field order the digest has always used.
/// A `dst-local` rule names no address (the loader refuses one that does), so
/// nothing member-specific can enter through it.
fn rule_record(r: &ResolvedRule) -> serde_json::Value {
    use serde_json::json;
    json!([
        r.name,
        r.key.proto,
        r.key.port,
        r.icmp_type,
        r.in_interface,
        r.scope,
        r.src.map(|c| (c.octets, c.prefix)),
        r.dst.map(|c| (c.octets, c.prefix)),
        r.src6.map(|c| (c.octets, c.prefix)),
        r.dst6.map(|c| (c.octets, c.prefix)),
        r.action.as_u32(),
        r.log,
        r.limit
    ])
}

/// One policy's digest record (HA-02). Rules toward this host (`dst-local`,
/// expanded per member by the agent) are kept apart from the ordered rule list
/// and hashed as a set, marked as local so they never hash like a rule to any
/// destination. The portal gate is always this member's own
/// address in the zone, so only its families are hashed. A policy with neither
/// hashes exactly as it always has, so a pair whose policy never had a
/// member-local field keeps the digest an older member computes.
fn policy_record(p: &velstra_config::PolicyConfig) -> serde_json::Value {
    use serde_json::json;
    let mut record = json!({
        "id":p.id, "global":[p.global.default_action,p.global.flags],
        "block4":p.blocklist.iter().map(|c| (c.octets,c.prefix)).collect::<Vec<_>>(),
        "block6":p.blocklist6.iter().map(|c| (c.octets,c.prefix)).collect::<Vec<_>>(),
        "mac":p.mac_rules.iter().map(|(m,a)| (*m,a.as_u32())).collect::<Vec<_>>(),
        "portal":p.portal.map(|g| (g.portal4,g.portal6)),
        "rules":p.port_rules.iter().filter(|r| !r.dst_local).map(rule_record).collect::<Vec<_>>()
    });
    let local: BTreeSet<String> = p
        .port_rules
        .iter()
        .filter(|r| r.dst_local)
        .map(|r| rule_record(r).to_string())
        .collect();
    if !local.is_empty() {
        record["local_rules"] = json!(local);
    }
    if let Some(gate) = p.portal {
        record["portal"] = json!({"local": [gate.portal4 != [0; 4], gate.portal6 != [0; 16]]});
    }
    record
}

/// Canonical, versioned JSON of the shared dataplane policy. Local addresses,
/// MACs, routes and sync endpoints are excluded; policy IDs, interface bindings,
/// state lifetimes, filtering and NAT semantics must agree before state applies.
/// A member's own addresses inside the policy are excluded too, by
/// [`policy_record`].
pub(crate) fn policy_fingerprint(cfg: &RuntimeConfig) -> Result<[u8; 32]> {
    use serde_json::json;
    let control = match cfg.ha.as_ref() {
        Some(ha) => ha.validated_control_interfaces(&cfg.interfaces)?,
        None => BTreeSet::new(),
    };
    let policies: Vec<_> = cfg.policies.iter().map(policy_record).collect();
    let mut interfaces: Vec<_> = cfg
        .interfaces
        .iter()
        .map(|i| {
            json!([
                // A typed marker cannot collide with an ordinary interface
                // name. Keep ALL remaining policy/tenant-security semantics.
                if control.contains(i.name.as_str()) {
                    json!({"ha_control_binding":true})
                } else {
                    json!(i.name)
                },
                i.policy,
                i.vni,
                i.masquerade,
                i.snat_address,
                i.mss,
                i.binding.as_ref().map(|b| json!([b.mac, b.v4, b.v6])),
                i.rate_limit_mbit,
                [i.cgnat.base_port, i.cgnat.block_size, i.cgnat.blocks]
            ])
        })
        .collect();
    if !control.is_empty() {
        // Member-local ancestry can occur at different document positions.
        // A sorted multiset preserves every binding and its multiplicity; it
        // never drops an unguarded or accidentally unlisted data interface.
        interfaces.sort_by_cached_key(serde_json::Value::to_string);
    }
    let forwards: Vec<_> = cfg
        .port_forwards
        .iter()
        .map(|p| {
            json!([
                p.policy,
                p.proto,
                p.port,
                p.dst_ip,
                p.dst_port,
                p.match_dst,
                p.snat_ip,
                p.reply_policy
            ])
        })
        .collect();
    let services: Vec<_> = cfg
        .services
        .iter()
        .map(|s| {
            json!([
                s.key.policy,
                s.key.vip,
                s.key.port,
                s.key.proto,
                s.backends
                    .iter()
                    .map(|b| (b.ip, b.port))
                    .collect::<Vec<_>>(),
                s.live,
                s.router_nat,
                s.reply_policy,
                s.client_affinity
            ])
        })
        .collect();
    let bytes = json!({"version":if control.is_empty(){5}else{6},"ha":cfg.ha.as_ref().map(|h|json!([h.cluster,h.interfaces,h.wireguard_ports,h.wireguard,h.wireguard_policy])),"policies":policies,"interfaces":interfaces,"forwards":forwards,"services":services,
        "timeouts":[cfg.conntrack.tcp_syn,cfg.conntrack.tcp_established,cfg.conntrack.tcp_closing,cfg.conntrack.udp,cfg.conntrack.udp_stream,cfg.conntrack.icmp],
        "synproxy":cfg.synproxy.iter().map(|s| match s.policy {
            // A port proxied on every policy keeps its earlier record, so the
            // digest of an unscoped configuration does not move (DP-31).
            None => json!([s.port, s.mss]),
            Some(policy) => json!([s.port, s.mss, policy]),
        }).collect::<Vec<_>>(),"fail_closed":cfg.fail_closed}).to_string();
    Ok(digest::digest(&digest::SHA256, bytes.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA256 length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel_map<K: Pod, V: Pod>() -> HashMap<MapData, K, V> {
        use std::os::fd::{FromRawFd, OwnedFd};
        #[repr(C)]
        struct Create {
            kind: u32,
            key: u32,
            value: u32,
            entries: u32,
            flags: u32,
        }
        let attr = Create {
            kind: 9,
            key: std::mem::size_of::<K>() as u32,
            value: std::mem::size_of::<V>() as u32,
            entries: 4096,
            flags: 0,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                0,
                &attr as *const Create,
                std::mem::size_of::<Create>(),
            )
        };
        assert!(
            fd >= 0,
            "creating isolated LRU map: {}",
            io::Error::last_os_error()
        );
        let data = MapData::from_fd(unsafe { OwnedFd::from_raw_fd(fd as i32) }).unwrap();
        HashMap::try_from(aya::maps::Map::LruHashMap(data)).unwrap()
    }

    fn kernel_store() -> Store {
        Store {
            nat: Arc::new(Mutex::new(kernel_map())),
            firewall: kernel_map(),
            synproxy: kernel_map(),
            endpoints: BTreeMap::new(),
            peer_clock: None,
            imported: ImportedRecords::new(ImportedSplices::default()),
            policy: None,
            local_addresses: BTreeSet::new(),
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_batches_replication_deletion_and_local_ownership() {
        let mut source = kernel_store();
        let mut target = kernel_store();
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let now = monotonic_ns();
        for port in 1..=1025 {
            let key = FlowKey::new(7, [10, 0, 0, 1], [198, 51, 100, 1], port, 443, 6);
            let state = FlowState {
                last_seen_ns: now,
                age_ns: 0,
                nat_ip: [192, 0, 2, 100],
                nat2_ip: [0; 4],
                nat_port: port,
                nat2_port: 0,
                flags: 1,
                _pad: 0,
                packets: 12,
                bytes: 1200,
            };
            source.nat.lock().await.insert(key, state, 0).unwrap();
        }
        let mut key =
            FirewallKey::ipv4(FlowKey::new(7, [10, 0, 0, 1], [198, 51, 100, 1], 1, 443, 6));
        key.family = 6;
        key.src = [1; 16];
        key.dst = [2; 16];
        source
            .firewall
            .insert(
                key,
                FirewallState {
                    last_seen_ns: now,
                    age_ns: 0,
                    phase: FirewallState::ESTABLISHED,
                    reply: 1,
                    ..FirewallState::UNTRACKED
                },
                0,
            )
            .unwrap();
        let snapshot = source.snapshot([1; 32], false).await.unwrap();
        assert_eq!(snapshot.entries.len(), 1026);
        target.generation(snapshot.policy);
        let mut seen = HashSet::new();
        for batch in snapshot
            .entries
            .values()
            .copied()
            .collect::<Vec<_>>()
            .chunks(256)
        {
            for record in unpack(&pack(batch, monotonic_ns())).unwrap() {
                seen.insert(record.key());
                target.apply(peer, UPSERT, record).await.unwrap();
            }
        }
        target.finish_snapshot(peer, &seen).await.unwrap();
        assert_eq!(batch_read(&*target.nat.lock().await).unwrap().len(), 1025);
        assert_eq!(
            target.firewall.get(&key, 0).unwrap().phase,
            FirewallState::ESTABLISHED
        );
        // Receiving a record must not echo it or import the sender's counters.
        assert!(
            target
                .snapshot([1; 32], false)
                .await
                .unwrap()
                .entries
                .is_empty()
        );
        let record = *snapshot
            .entries
            .values()
            .find(|r| matches!(r, Record::Nat(_, _)))
            .unwrap();
        let Record::Nat(nat_key, _) = record else {
            unreachable!()
        };
        assert_eq!(target.nat.lock().await.get(&nat_key, 0).unwrap().packets, 0);
        // A real local packet changes the kernel value. A queued peer deletion
        // must not remove that newly active flow or reset its accounting.
        let mut active = target.nat.lock().await.get(&nat_key, 0).unwrap();
        active.packets = 1;
        active.bytes = 64;
        active.last_seen_ns = monotonic_ns();
        target.nat.lock().await.insert(nat_key, active, 0).unwrap();
        target.apply(peer, DELETE, record).await.unwrap();
        target.apply(peer, UPSERT, record).await.unwrap();
        assert_eq!(target.nat.lock().await.get(&nat_key, 0).unwrap(), active);
        assert_eq!(
            target.snapshot([1; 32], false).await.unwrap().entries.len(),
            1
        );
        // Reconnection with an empty full snapshot removes only this peer's
        // unchanged imports, retaining the flow already owned locally.
        target.finish_snapshot(peer, &HashSet::new()).await.unwrap();
        assert_eq!(batch_read(&*target.nat.lock().await).unwrap().len(), 1);
        assert!(batch_read(&target.firewall).unwrap().is_empty());
        let empty = kernel_store();
        assert!(batch_read(&*empty.nat.lock().await).unwrap().is_empty());
    }
    fn syn_record() -> Record {
        let key = FlowKey::new(0, [10, 2, 0, 10], [0; 4], 12345, 8443, 6);
        let mut state = SynFlow::pending(u32::MAX - 3, 42);
        state.splice(9); // The sequence adjustment wraps around u32.
        Record::SynProxy(key, state)
    }

    #[test]
    fn synproxy_wire_preserves_splice_and_rejects_malformed_state() {
        let record = syn_record();
        let wire = record.encode(0);
        assert_eq!(Record::decode(&wire).unwrap(), record);
        assert_eq!(unpack(&pack(&[record], 0)).unwrap(), vec![record]);
        assert!(
            decode_datagram(&wire).is_none(),
            "legacy UDP must not import SYN state"
        );
        for length in 0..wire.len() {
            assert!(Record::decode(&wire[..length]).is_err());
        }
        let mut extra = wire.clone();
        extra.push(0);
        assert!(Record::decode(&extra).is_err());
        for (index, value) in [
            (4, 1),
            (12, 1),
            (16, 0),
            (20, 17),
            (21, 1),
            (36, 2),
            (38, 1),
        ] {
            let mut invalid = wire.clone();
            invalid[index] = value;
            if index == 16 {
                invalid[17] = 0;
            }
            assert!(
                Record::decode(&invalid).is_err(),
                "accepted invalid field at {index}"
            );
        }
        let Record::SynProxy(key, _) = record else {
            unreachable!()
        };
        let pending = Record::SynProxy(key, SynFlow::pending(123, 456));
        assert_eq!(Record::decode(&pending.encode(0)).unwrap(), pending);
        let mut invalid = wire;
        invalid[36..38].copy_from_slice(&0u16.to_le_bytes());
        assert!(
            Record::decode(&invalid).is_err(),
            "pending state cannot carry a splice delta"
        );
    }

    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_synproxy_snapshot_splice_deletion_and_local_ownership() {
        let mut source = kernel_store();
        let mut target = kernel_store();
        target.generation([1; 32]);
        let peer = "192.0.2.1".parse().unwrap();
        let Record::SynProxy(key, spliced) = syn_record() else {
            unreachable!()
        };
        let pending = SynFlow::pending(spliced.cookie, spliced.client_isn);
        source.synproxy.insert(key, pending, 0).unwrap();
        for state in [pending, spliced] {
            source.synproxy.insert(key, state, 0).unwrap();
            let snapshot = source.snapshot([1; 32], false).await.unwrap();
            assert_eq!(snapshot.entries.len(), 1);
            let record = snapshot.entries.values().copied().next().unwrap();
            target
                .apply(peer, UPSERT, Record::decode(&record.encode(0)).unwrap())
                .await
                .unwrap();
            assert_eq!(target.synproxy.get(&key, 0).unwrap(), state);
            assert!(
                target
                    .snapshot([1; 32], false)
                    .await
                    .unwrap()
                    .entries
                    .is_empty(),
                "import echoed"
            );
        }
        // An independently completed local splice must survive a queued update
        // or deletion from the peer. Reconciliation keeps the same map FD.
        let mut local = spliced;
        local.splice(200);
        target.synproxy.insert(key, local, 0).unwrap();
        target
            .apply(peer, UPSERT, Record::SynProxy(key, pending))
            .await
            .unwrap();
        target.finish_snapshot(peer, &HashSet::new()).await.unwrap();
        assert_eq!(target.synproxy.get(&key, 0).unwrap(), local);
        assert_eq!(
            target.snapshot([1; 32], false).await.unwrap().entries.len(),
            1
        );
        let mut target = kernel_store();
        target.apply(peer, UPSERT, syn_record()).await.unwrap();
        target.finish_snapshot(peer, &HashSet::new()).await.unwrap();
        assert!(target.synproxy.get(&key, 0).is_err());
    }

    #[test]
    fn clock_records_roundtrip_and_reject_malformed_samples() {
        let clock = ha::wireguard::PeerClock {
            wall_ns: 1_795_312_020_353_569_926,
            synchronised: true,
        };
        let record = Record::Clock(clock);
        let bytes = record.encode(0);
        assert_eq!(bytes.len(), 13);
        assert_eq!(Record::decode(&bytes).unwrap(), record);
        assert_eq!(unpack(&pack(&[record], 0)).unwrap(), vec![record]);
        // One clock per snapshot, whatever it says.
        let unsynced = Record::Clock(ha::wireguard::PeerClock {
            wall_ns: 1,
            synchronised: false,
        });
        assert_eq!(record.key(), unsynced.key());
        assert_eq!(Record::decode(&unsynced.encode(0)).unwrap(), unsynced);
        for n in 0..bytes.len() {
            assert!(Record::decode(&bytes[..n]).is_err());
        }
        let mut flag = bytes.clone();
        flag[12] = 2;
        assert!(Record::decode(&flag).is_err());
        let mut zero = bytes;
        zero[4..12].copy_from_slice(&[0; 8]);
        assert!(Record::decode(&zero).is_err());
    }

    #[test]
    fn the_owner_refreshes_its_replicated_clock_once_a_second() {
        let second = ha::wireguard::CLOCK_REFRESH_NS;
        assert!(clock_due(None, 5));
        assert!(!clock_due(Some(5), 5));
        assert!(!clock_due(Some(5), 5 + second - 1));
        assert!(clock_due(Some(5), 5 + second));
        // A clock that went backwards (a restarted agent's stale state) refreshes.
        assert!(clock_due(Some(10), 5));
    }

    #[test]
    fn wireguard_records_roundtrip_and_reject_noncanonical_endpoints() {
        let mut endpoint = ha::wireguard::Endpoint {
            interface: [0; 16],
            public_key: [3; 32],
            ip: [0; 16],
            port: 51820,
            family: 4,
        };
        endpoint.interface[..3].copy_from_slice(b"wg0");
        endpoint.ip[..4].copy_from_slice(&[192, 0, 2, 1]);
        let record = Record::Wireguard(endpoint);
        let bytes = record.encode(0);
        assert_eq!(Record::decode(&bytes).unwrap(), record);
        assert_eq!(unpack(&pack(&[record], 0)).unwrap(), vec![record]);
        for n in 0..bytes.len() {
            assert!(Record::decode(&bytes[..n]).is_err());
        }
        let mut invalid = bytes;
        invalid[70] = 7;
        assert!(Record::decode(&invalid).is_err());
        endpoint.interface = [b'a'; 16];
        assert!(endpoint.validate().is_err());
    }
    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_ha_successor_replaces_former_master_locals_without_resetting_counters() {
        let peer = "10.0.0.2".parse().unwrap();
        let mut store = kernel_store();
        let key = FlowKey::new(0, [10, 0, 0, 1], [198, 51, 100, 1], 12345, 443, 6);
        let old = FlowState {
            packets: 31,
            bytes: 991,
            ..FlowState::forward([192, 0, 2, 1], 0)
        };
        store.nat.lock().await.insert(key, old, 0).unwrap();
        let mut successor = old;
        successor.nat_ip = [192, 0, 2, 254];
        successor.packets = 999;
        successor.bytes = 9999;
        let record = Record::Nat(key, successor);
        let mut records = Entries::new();
        records.insert(record.key(), record);
        let fw_key = FirewallKey::ipv4(key);
        let old_fw = FirewallState {
            last_seen_ns: monotonic_ns(),
            age_ns: 0,
            phase: FirewallState::ESTABLISHED,
            reply: 1,
            ..FirewallState::UNTRACKED
        };
        store.firewall.insert(fw_key, old_fw, 0).unwrap();
        let successor_fw = FirewallState {
            phase: FirewallState::CLOSING,
            ..old_fw
        };
        let fw_record = Record::Firewall(fw_key, successor_fw);
        records.insert(fw_record.key(), fw_record);
        let Record::SynProxy(syn_key, successor_syn) = syn_record() else {
            unreachable!()
        };
        store
            .synproxy
            .insert(syn_key, SynFlow::pending(123, 456), 0)
            .unwrap();
        let syn_record = Record::SynProxy(syn_key, successor_syn);
        records.insert(syn_record.key(), syn_record);
        store.replace_ha(peer, records).await.unwrap();
        let imported = store.nat.lock().await.get(&key, 0).unwrap();
        assert_eq!(imported.nat_ip, [192, 0, 2, 254]);
        assert_eq!(imported.packets, 31);
        assert_eq!(imported.bytes, 991);
        assert_eq!(
            store.firewall.get(&fw_key, 0).unwrap().phase,
            FirewallState::CLOSING
        );
        assert_eq!(store.synproxy.get(&syn_key, 0).unwrap(), successor_syn);
        store.replace_ha(peer, Entries::new()).await.unwrap();
        assert!(store.nat.lock().await.get(&key, 0).is_err());
        assert!(store.firewall.get(&fw_key, 0).is_err());
        assert!(store.synproxy.get(&syn_key, 0).is_err());
    }

    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_snapshot_keeps_flows_refreshed_during_batch_dumps() {
        use std::sync::atomic::{AtomicBool, Ordering};
        fn duplicate<K: Pod, V: Pod>(map: &HashMap<MapData, K, V>) -> HashMap<MapData, K, V> {
            let data =
                MapData::from_fd(map.map().fd().as_fd().try_clone_to_owned().unwrap()).unwrap();
            HashMap::try_from(aya::maps::Map::LruHashMap(data)).unwrap()
        }
        struct Writer(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);
        impl Drop for Writer {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
                self.1.take().unwrap().join().unwrap();
            }
        }
        let mut store = kernel_store();
        let keys: Vec<_> = (1..=1025)
            .map(|port| FlowKey::new(7, [10, 0, 0, 1], [198, 51, 100, 1], port, 443, 6))
            .collect();
        let mut nat = duplicate(&*store.nat.lock().await);
        let mut firewall = duplicate(&store.firewall);
        fn refresh(
            nat: &mut HashMap<MapData, FlowKey, FlowState>,
            firewall: &mut HashMap<MapData, FirewallKey, FirewallState>,
            keys: &[FlowKey],
        ) {
            for key in keys {
                nat.insert(
                    key,
                    FlowState {
                        last_seen_ns: monotonic_ns(),
                        age_ns: 0,
                        nat_ip: [192, 0, 2, 100],
                        nat2_ip: [0; 4],
                        nat_port: 47000,
                        nat2_port: 0,
                        flags: 0,
                        _pad: 0,
                        packets: 1,
                        bytes: 64,
                    },
                    0,
                )
                .unwrap();
                firewall
                    .insert(
                        FirewallKey::ipv4(*key),
                        FirewallState {
                            last_seen_ns: monotonic_ns(),
                            age_ns: 0,
                            phase: FirewallState::ESTABLISHED,
                            reply: 0,
                            ..FirewallState::UNTRACKED
                        },
                        0,
                    )
                    .unwrap();
            }
        }
        refresh(&mut nat, &mut firewall, &keys);
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let writer = std::thread::spawn(move || {
            while !signal.load(Ordering::Relaxed) {
                refresh(&mut nat, &mut firewall, &keys);
            }
        });
        let _writer = Writer(stop, Some(writer));
        for _ in 0..32 {
            let snapshot = store.snapshot([8; 32], true).await.unwrap();
            assert_eq!(
                snapshot.entries.len(),
                2050,
                "concurrently refreshed live entries must never become deletion tombstones"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_ha_owner_reexports_unchanged_imported_splices_in_every_snapshot() {
        let mut store = kernel_store();
        let peer = "10.3.0.2".parse().unwrap();
        let record = syn_record();
        let policy = [8; 32];
        let mut entries = Entries::new();
        entries.insert(record.key(), record);
        store.generation(policy);
        store.replace_ha(peer, entries).await.unwrap();
        assert!(
            store
                .snapshot(policy, false)
                .await
                .unwrap()
                .entries
                .is_empty(),
            "standalone mesh suppresses unchanged imports"
        );
        for _ in 0..3 {
            assert_eq!(
                store
                    .snapshot(policy, true)
                    .await
                    .unwrap()
                    .entries
                    .get(&record.key()),
                Some(&record),
                "an HA owner's complete baseline must retain an unchanged imported splice"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_ha_preserves_node_local_control_connections_while_replacing_data() {
        let mut source = kernel_store();
        let mut target = kernel_store();
        let peer = "10.3.0.1".parse().unwrap();
        source.local_addresses.insert(peer);
        target.local_addresses.insert("10.3.0.2".parse().unwrap());
        target.local_addresses.insert("fd42:3::2".parse().unwrap());
        let state = FirewallState {
            last_seen_ns: monotonic_ns(),
            age_ns: 0,
            phase: FirewallState::ESTABLISHED,
            reply: 1,
            ..FirewallState::UNTRACKED
        };
        let source_control =
            FirewallKey::ipv4(FlowKey::new(3, [10, 3, 0, 1], [10, 3, 0, 3], 4000, 5440, 6));
        let target_control =
            FirewallKey::ipv4(FlowKey::new(3, [10, 3, 0, 2], [10, 3, 0, 3], 4001, 5440, 6));
        let target6 = FirewallKey {
            src: "fd42:3::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            dst: "fd42:3::3".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            family: 6,
            ..target_control
        };
        let data = FirewallKey::ipv4(FlowKey::new(
            7,
            [10, 2, 0, 10],
            [10, 1, 0, 10],
            12345,
            8443,
            6,
        ));
        source.firewall.insert(source_control, state, 0).unwrap();
        source.firewall.insert(data, state, 0).unwrap();
        target.firewall.insert(target_control, state, 0).unwrap();
        target.firewall.insert(target6, state, 0).unwrap();
        let snapshot = source.snapshot([8; 32], false).await.unwrap();
        assert!(
            !snapshot
                .entries
                .contains_key(&Record::Firewall(source_control, state).key())
        );
        assert!(
            snapshot
                .entries
                .contains_key(&Record::Firewall(data, state).key())
        );
        target.replace_ha(peer, snapshot.entries).await.unwrap();
        assert!(target.firewall.get(&data, 0).is_ok());
        assert_eq!(target.firewall.get(&target_control, 0).unwrap(), state);
        assert_eq!(target.firewall.get(&target6, 0).unwrap(), state);
        let closing = Record::Firewall(
            target_control,
            FirewallState {
                phase: FirewallState::CLOSING,
                ..state
            },
        );
        target
            .apply_inner(peer, UPSERT, closing, true)
            .await
            .unwrap();
        target
            .apply_inner(peer, DELETE, closing, true)
            .await
            .unwrap();
        assert_eq!(target.firewall.get(&target_control, 0).unwrap(), state);
        target.replace_ha(peer, Entries::new()).await.unwrap();
        assert!(target.firewall.get(&data, 0).is_err());
        assert_eq!(target.firewall.get(&target_control, 0).unwrap(), state);
        assert_eq!(target.firewall.get(&target6, 0).unwrap(), state);
        assert!(
            target
                .snapshot([8; 32], false)
                .await
                .unwrap()
                .entries
                .is_empty()
        );
    }

    fn session() -> Session {
        Session {
            key: hmac::Key::new(hmac::HMAC_SHA256, b"test-only session key"),
            sequence: 0,
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_BPF/CAP_SYS_ADMIN; runs in the HA kernel VM"]
    async fn kernel_authenticated_transport_applies_deltas_and_fences_policy_changes() {
        let initial = RuntimeConfig::passthrough();
        let mode = crate::firewall::AttachMode::Skb;
        let guard =
            crate::firewall::Guard::new(mode, None, crate::firewall::GuestPorts::default(), &[]);
        let guard = crate::firewall::SharedGuard::new(guard.into());
        let mut fw =
            Firewall::load_and_attach(&[], mode, &initial, false, Default::default(), &guard)
                .unwrap();
        let nat = fw.conntrack_handle().unwrap();
        let flows = fw.fw_flows_handle().unwrap();
        let synproxy = fw.syn_flows_handle().unwrap();
        let policy = fw.sync_policy().unwrap();
        let fw = Arc::new(Mutex::new(fw));
        let store = Arc::new(Mutex::new(Store {
            nat: nat.clone(),
            firewall: flows,
            synproxy,
            endpoints: BTreeMap::new(),
            peer_clock: None,
            imported: ImportedRecords::new(ImportedSplices::default()),
            policy: None,
            local_addresses: BTreeSet::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let secret = Arc::new("kernel test secret with sufficient entropy".to_string());
        let receiver = {
            let secret = secret.clone();
            let fw = fw.clone();
            let store = store.clone();
            tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                receive(
                    stream,
                    peer.ip(),
                    secret,
                    Receiver {
                        firewall: fw,
                        store,
                        ha: ha::State::new(None).unwrap(),
                        generation: Arc::new(AtomicU64::new(0)),
                        idle_timeout: IO_TIMEOUT,
                    },
                )
                .await
            })
        };
        let now = monotonic_ns();
        let key = FlowKey::new(0, [10, 0, 0, 1], [198, 51, 100, 1], 12345, 443, 6);
        let state = FlowState {
            last_seen_ns: now,
            age_ns: 0,
            nat_ip: [192, 0, 2, 100],
            nat2_ip: [0; 4],
            nat_port: 12345,
            nat2_port: 0,
            flags: 1,
            _pad: 0,
            packets: 100,
            bytes: 10000,
        };
        let record = Record::Nat(key, state);
        let splice = syn_record();
        let Record::SynProxy(syn_key, syn_state) = splice else {
            unreachable!()
        };
        let (snapshots, watcher) = watch::channel(Some(Arc::new(Snapshot {
            authority: None,
            policy,
            entries: BTreeMap::from([(record.key(), record), (splice.key(), splice)]),
        })));
        let sender = tokio::spawn(push(
            TcpStream::connect(address).await.unwrap(),
            secret,
            watcher,
        ));
        timeout(IO_TIMEOUT, async {
            while nat.lock().await.get(&key, 0).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            nat.lock().await.get(&key, 0).unwrap().nat_ip,
            [192, 0, 2, 100]
        );
        assert_eq!(nat.lock().await.get(&key, 0).unwrap().packets, 0);
        timeout(IO_TIMEOUT, async {
            while store.lock().await.synproxy.get(&syn_key, 0).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            store.lock().await.synproxy.get(&syn_key, 0).unwrap(),
            syn_state
        );
        snapshots.send_replace(Some(Arc::new(Snapshot {
            authority: None,
            policy,
            entries: Entries::new(),
        })));
        timeout(IO_TIMEOUT, async {
            while nat.lock().await.get(&key, 0).is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        timeout(IO_TIMEOUT, async {
            while store.lock().await.synproxy.get(&syn_key, 0).is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let mut changed = initial.clone();
        changed.policies[0].global.flags ^= velstra_common::ConfigFlags::STATEFUL;
        fw.lock().await.reconfigure(&changed).unwrap();
        snapshots.send_replace(Some(Arc::new(Snapshot {
            authority: None,
            policy,
            entries: BTreeMap::from([(record.key(), record), (splice.key(), splice)]),
        })));
        let error = timeout(IO_TIMEOUT, receiver)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("policy differs"), "{error:#}");
        assert!(nat.lock().await.get(&key, 0).is_err());
        assert!(store.lock().await.synproxy.get(&syn_key, 0).is_err());
        sender.abort();
    }
    #[test]
    fn authenticated_frames_reject_tampering_replay_and_other_sessions() {
        let frame = session().frame([42; 32], HEARTBEAT, &[]).unwrap();
        let mut receiver = session();
        assert!(receiver.verify(&frame).is_ok());
        assert!(receiver.verify(&frame).is_err());
        for index in 0..frame.len() {
            let mut damaged = frame.clone();
            damaged[index] ^= 1;
            assert!(session().verify(&damaged).is_err());
        }
        let mut wrong = Session {
            key: hmac::Key::new(hmac::HMAC_SHA256, b"another session"),
            sequence: 0,
        };
        assert!(wrong.verify(&frame).is_err());
    }
    #[test]
    fn mutual_challenges_are_not_reflectable_or_replayable() {
        let client = [1; 32];
        let server = [2; 32];
        let secret = b"correct test secret";
        let tag = proof(secret, b"server", &client, &server);
        assert!(verify_proof(secret, b"server", &client, &server, &tag).is_ok());
        assert!(verify_proof(secret, b"client", &client, &server, &tag).is_err());
        assert!(verify_proof(secret, b"server", &client, &[3; 32], &tag).is_err());
        assert!(verify_proof(b"wrong", b"server", &client, &server, &tag).is_err());
    }
    #[test]
    fn policy_fingerprint_fences_changed_filtering_without_node_local_routes() {
        let first = RuntimeConfig::passthrough();
        let mut second = first.clone();
        assert_eq!(
            policy_fingerprint(&first).unwrap(),
            policy_fingerprint(&second).unwrap()
        );
        second.policies[0].global.flags ^= velstra_common::ConfigFlags::STATEFUL;
        assert_ne!(
            policy_fingerprint(&first).unwrap(),
            policy_fingerprint(&second).unwrap()
        );
        second = first.clone();
        second.conntrack.tcp_established = 30;
        assert_ne!(
            policy_fingerprint(&first).unwrap(),
            policy_fingerprint(&second).unwrap()
        );
    }
    fn explicit_control_policy() -> RuntimeConfig {
        serde_json::from_value::<velstra_config::FileConfig>(serde_json::json!({
            "ha":{"enabled":true,"cluster":"test-cluster-0123456789","node":1,"interfaces":["data0"],"control_interfaces":["ctrl-a","sync-a"]},
            "conntrack_sync":{"listen":"10.3.0.1:5429","peer":["10.3.0.2:5429"],"secret":"fixture-state-secret-at-least-32bytes"},
            "interface":[{"name":"data0","policy":1,"vni":10},{"name":"ctrl-a","policy":2,"vni":0},{"name":"sync-a","policy":2,"vni":0}],
            "policy":[{"id":1,"default_action":"pass"},{"id":2,"default_action":"pass","port_rule":[{"proto":"tcp","port":5441,"action":"pass"}]}]
        })).unwrap().resolve().unwrap()
    }

    #[test]
    fn policy_fingerprint_explicit_control_names_and_order_are_member_local() {
        let first = explicit_control_policy();
        let mut peer = first.clone();
        let ha = peer.ha.as_mut().unwrap();
        ha.node = 2;
        ha.control_interfaces = vec!["ctrl-b".into(), "sync-b".into()];
        peer.interfaces[1].name = "ctrl-b".into();
        peer.interfaces[2].name = "sync-b".into();
        peer.interfaces.swap(0, 2);
        let sync = peer.conntrack_sync.as_mut().unwrap();
        sync.listen = "10.3.0.2:5429".parse().unwrap();
        sync.peers = vec!["10.3.0.1:5429".parse().unwrap()];
        peer.validate_firewall_capacity().unwrap();
        assert_eq!(
            policy_fingerprint(&first).unwrap(),
            policy_fingerprint(&peer).unwrap()
        );
        // Both control bindings remain in the multiset, not just one record
        // per common policy: adding another identically configured link differs.
        let mut extra = first.clone();
        let mut link = extra.interfaces[1].clone();
        link.name = "extra-control".into();
        extra.interfaces.push(link);
        extra
            .ha
            .as_mut()
            .unwrap()
            .control_interfaces
            .push("extra-control".into());
        extra.validate_firewall_capacity().unwrap();
        assert_ne!(
            policy_fingerprint(&first).unwrap(),
            policy_fingerprint(&extra).unwrap()
        );
    }

    #[test]
    fn policy_fingerprint_retains_all_guarded_and_control_security_semantics() {
        let first = explicit_control_policy();
        let expected = policy_fingerprint(&first).unwrap();
        let mut mutations = Vec::new();
        for interface in 0..first.interfaces.len() {
            for field in 0..8 {
                let mut changed = first.clone();
                let i = &mut changed.interfaces[interface];
                match field {
                    0 => i.policy = 0,
                    1 => i.vni += 1,
                    2 => i.masquerade = !i.masquerade,
                    3 => i.snat_address = Some([192, 0, 2, 100]),
                    4 => i.mss = 1400,
                    5 => i.rate_limit_mbit = Some(100),
                    6 => i.cgnat.base_port = 10000,
                    _ => {
                        i.binding = Some(velstra_config::PortIdentity {
                            mac: Some([0, 1, 2, 3, 4, 5]),
                            v4: vec!["192.0.2.4".parse().unwrap()],
                            v6: Vec::new(),
                        })
                    }
                }
                mutations.push(changed);
            }
        }
        let mut changed = first.clone();
        changed
            .policies
            .iter_mut()
            .find(|p| p.id == 2)
            .unwrap()
            .port_rules[0]
            .key
            .port = 5442;
        mutations.push(changed);
        let mut changed = first.clone();
        changed
            .policies
            .iter_mut()
            .find(|p| p.id == 1)
            .unwrap()
            .global
            .flags ^= velstra_common::ConfigFlags::STATEFUL;
        mutations.push(changed);
        let mut changed = first.clone();
        changed.conntrack.tcp_established = 30;
        mutations.push(changed);
        for (index, changed) in mutations.into_iter().enumerate() {
            assert_ne!(
                expected,
                policy_fingerprint(&changed).unwrap(),
                "mutation {index}"
            );
        }
    }

    #[test]
    fn policy_fingerprint_rejects_incomplete_overlapping_or_disabled_control_claims() {
        let first = explicit_control_policy();
        let mut mutations = Vec::new();
        let mut c = first.clone();
        c.ha.as_mut().unwrap().interfaces.clear();
        mutations.push(c);
        let mut c = first.clone();
        c.ha.as_mut()
            .unwrap()
            .control_interfaces
            .push("data0".into());
        mutations.push(c);
        let mut c = first.clone();
        c.ha.as_mut()
            .unwrap()
            .control_interfaces
            .push("ctrl-a".into());
        mutations.push(c);
        let mut c = first.clone();
        c.ha.as_mut().unwrap().control_interfaces = vec!["ctrl-a".into()];
        mutations.push(c);
        let mut c = first.clone();
        c.ha.as_mut()
            .unwrap()
            .control_interfaces
            .push("undeclared".into());
        mutations.push(c);
        let mut c = first.clone();
        c.ha.as_mut().unwrap().enabled = false;
        mutations.push(c);
        let mut c = first.clone();
        let mut link = c.interfaces[0].clone();
        link.name = "unlisted-data".into();
        c.interfaces.push(link);
        mutations.push(c);
        for c in mutations {
            assert!(c.validate_firewall_capacity().is_err());
            assert!(policy_fingerprint(&c).is_err());
        }
        // Legacy configurations still hash every unlisted interface by name.
        let mut legacy = first.clone();
        legacy.ha.as_mut().unwrap().control_interfaces.clear();
        let mut other = legacy.clone();
        other.interfaces[1].name = "other-control".into();
        assert_ne!(
            policy_fingerprint(&legacy).unwrap(),
            policy_fingerprint(&other).unwrap()
        );
        legacy.ha.as_mut().unwrap().enabled = false;
        other.ha.as_mut().unwrap().enabled = false;
        assert_ne!(
            policy_fingerprint(&legacy).unwrap(),
            policy_fingerprint(&other).unwrap()
        );
    }

    #[test]
    fn policy_fingerprint_legacy_version_five_golden_digest() {
        let legacy = RuntimeConfig::passthrough();
        let hex = policy_fingerprint(&legacy)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(
            hex,
            "1b44c3c7fa77a9a3092934f444ae00c27033e48fd67bbb1fd12a938024d4d55f"
        );
    }
    /// One member of a witness pair as Sentinel compiles it: a `to firewall`
    /// rule is emitted symbolically (`dst-local`, no address) and the agent
    /// expands it from the live host inventory, so a member's own addresses
    /// never appear in the policy (HA-02, DP-16). `portal` is the member's own
    /// captive-portal gate address, which does.
    fn member_policy(node: u8, portal: Option<&str>) -> RuntimeConfig {
        let rules = vec![
            serde_json::json!({"name":"web","proto":"tcp","port":443,"action":"pass","dst":"10.2.0.0/24"}),
            serde_json::json!({"name":"mgmt-ssh","proto":"tcp","port":22,"action":"pass","dst-local":true}),
            serde_json::json!({"name":"mgmt-dns","proto":"udp","port":53,"action":"pass","dst-local":true,"family":"ipv6"}),
        ];
        let mut policy = serde_json::json!({"id":1,"default_action":"drop","port_rule":rules});
        if let Some(address) = portal {
            let family = if address.contains(':') {
                "address6"
            } else {
                "address"
            };
            policy["portal"] = serde_json::json!({ family: address });
        }
        serde_json::from_value::<velstra_config::FileConfig>(serde_json::json!({
            "ha":{"enabled":true,"cluster":"test-cluster-0123456789","node":node,"interfaces":["data0"],"control_interfaces":["ctrl"]},
            "conntrack_sync":{"listen":format!("10.3.0.{node}:5429"),"peer":[format!("10.3.0.{}:5429", 3 - node)],"secret":"fixture-state-secret-at-least-32bytes"},
            "interface":[{"name":"data0","policy":1,"vni":10},{"name":"ctrl","policy":2,"vni":0}],
            "policy":[policy,{"id":2,"default_action":"pass"}]
        })).unwrap().resolve().unwrap()
    }

    #[test]
    fn policy_fingerprint_is_member_independent_for_rules_to_the_appliance_itself() {
        // HA-02: the live pair differed ONLY in `node` and the members' own
        // addresses, and the standby stayed "policy differs from the owner's"
        // forever.
        assert_eq!(
            policy_fingerprint(&member_policy(1, None)).unwrap(),
            policy_fingerprint(&member_policy(2, None)).unwrap()
        );
        // The captive-portal gate is the member's own address in the zone.
        assert_eq!(
            policy_fingerprint(&member_policy(1, Some("10.2.0.1"))).unwrap(),
            policy_fingerprint(&member_policy(2, Some("10.2.0.2"))).unwrap()
        );
    }

    #[test]
    fn policy_fingerprint_still_separates_every_member_local_rule_semantic() {
        let first = member_policy(1, None);
        let expected = policy_fingerprint(&first).unwrap();
        // The guarded data policy, whatever position resolution gave it.
        fn rules(cfg: &mut RuntimeConfig) -> &mut Vec<ResolvedRule> {
            &mut cfg
                .policies
                .iter_mut()
                .find(|p| p.id == 1)
                .expect("data policy")
                .port_rules
        }
        let mut mutations: Vec<(&str, RuntimeConfig)> = Vec::new();
        let mut c = first.clone();
        assert_eq!(rules(&mut c).iter().filter(|r| r.dst_local).count(), 2);
        for r in rules(&mut c).iter_mut().filter(|r| r.dst_local) {
            r.key = velstra_common::PortKey::new(6, 2222);
        }
        mutations.push(("local port", c));
        let mut c = first.clone();
        for r in rules(&mut c).iter_mut().filter(|r| r.dst_local) {
            r.action = velstra_common::Action::Drop;
        }
        mutations.push(("local action", c));
        let mut c = first.clone();
        rules(&mut c).retain(|r| !r.dst_local);
        mutations.push(("no rule to the appliance", c));
        let mut c = first.clone();
        rules(&mut c).retain(|r| !(r.dst_local && r.scope != 0));
        mutations.push(("no family-scoped rule to the appliance", c));
        let mut c = first.clone();
        for r in rules(&mut c).iter_mut() {
            // A symbolic rule must not hash like a rule to any destination.
            r.dst_local = false;
        }
        mutations.push(("the local mark dropped (any destination)", c));
        let mut c = first.clone();
        for r in rules(&mut c).iter_mut().filter(|r| !r.dst_local) {
            r.dst = velstra_common::parse_cidr_v4("10.2.1.0/24").ok();
        }
        mutations.push(("shared destination", c));
        mutations.push(("portal present", member_policy(1, Some("10.2.0.1"))));
        for (label, changed) in mutations {
            assert_ne!(expected, policy_fingerprint(&changed).unwrap(), "{label}");
        }
        assert_ne!(
            policy_fingerprint(&member_policy(1, Some("10.2.0.1"))).unwrap(),
            policy_fingerprint(&member_policy(1, Some("fd42:2::1"))).unwrap(),
            "portal family"
        );
    }

    #[test]
    fn a_policy_refusal_is_reported_once_per_interval() {
        let start = std::time::Instant::now();
        let mut last = None;
        assert!(policy_refusal_due(&mut last, start));
        assert!(!policy_refusal_due(
            &mut last,
            start + Duration::from_secs(59)
        ));
        assert!(policy_refusal_due(
            &mut last,
            start + POLICY_REFUSAL_WARN_EVERY
        ));
        assert!(!policy_refusal_due(
            &mut last,
            start + Duration::from_secs(61)
        ));
    }

    /// `dst-local` is the destination by itself: a rule that also names an
    /// address is refused at load, so no member-specific address can reach
    /// the digest through a local rule.
    #[test]
    fn a_local_destination_rule_names_no_address() {
        let error = serde_json::from_value::<velstra_config::FileConfig>(serde_json::json!({
            "policy":[{"id":1,"default_action":"drop","port_rule":[
                {"name":"bad","proto":"tcp","port":22,"action":"pass","dst":"10.1.0.1/32","dst-local":true}]}]
        }))
        .unwrap()
        .resolve()
        .unwrap_err();
        assert!(format!("{error:#}").contains("dst-local"), "{error:#}");
    }

    #[tokio::test]
    async fn tcp_sender_retires_session_when_snapshot_becomes_unavailable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (snapshots, receiver) = watch::channel(Some(Arc::new(Snapshot {
            authority: None,
            policy: [7; 32],
            entries: Entries::new(),
        })));
        let sender = tokio::spawn(push(stream, Arc::new("test secret".into()), receiver));
        let key = timeout(IO_TIMEOUT, handshake(&mut peer, b"test secret", false))
            .await
            .unwrap()
            .unwrap();
        let mut session = Session { key, sequence: 0 };
        for expected in [BEGIN, END, HEARTBEAT] {
            let bytes = timeout(IO_TIMEOUT, read_frame(&mut peer))
                .await
                .unwrap()
                .unwrap();
            let (policy, kind, _) = session.verify(&bytes).unwrap();
            assert_eq!(policy, [7; 32]);
            assert_eq!(kind, expected);
        }
        // The completed authenticated snapshot is the synchronization barrier:
        // retiring export authority must close the session, not leave an idle
        // socket until the receiver's three-second watchdog expires.
        snapshots.send_replace(None);
        let retired = timeout(Duration::from_secs(1), peer.read_u8()).await;
        sender.abort();
        assert!(
            matches!(retired, Ok(Err(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof),
            "sender did not retire its unavailable snapshot session: {retired:?}"
        );
    }

    #[tokio::test]
    async fn tcp_sender_cancels_stalled_handshake_on_authority_loss() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (snapshots, receiver) = watch::channel(Some(Arc::new(Snapshot {
            authority: None,
            policy: [7; 32],
            entries: Entries::new(),
        })));
        let sender = tokio::spawn(push(stream, Arc::new("test secret".into()), receiver));
        // Read the client's challenge but deliberately never answer it.
        let mut challenge = [0; 36];
        timeout(IO_TIMEOUT, peer.read_exact(&mut challenge))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&challenge[..4], b"VCS2");
        snapshots.send_replace(None);
        let retired = timeout(Duration::from_secs(1), peer.read_u8()).await;
        sender.abort();
        assert!(
            matches!(retired, Ok(Err(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof),
            "stalled handshake retained export session: {retired:?}"
        );
    }

    #[tokio::test]
    async fn tcp_sender_waits_for_snapshot_and_reconnects_with_full_state() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (snapshots, receiver) = watch::channel(None);
            let sender = tokio::spawn(send_peer(
                listener.local_addr().unwrap(),
                Arc::new("test secret".into()),
                receiver,
            ));
            // No exportable snapshot: not even a TCP connection may be made.
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
            for term in [1, 2] {
                let authority = Some(Authority {
                    term,
                    owner: 1,
                    boot: [3; 16],
                    policy: [7; 32],
                });
                let record = Record::Wireguard(ha::wireguard::Endpoint {
                    interface: *b"wg0\0\0\0\0\0\0\0\0\0\0\0\0\0",
                    public_key: [9; 32],
                    ip: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    port: 51820,
                    family: 4,
                });
                let snapshot = Arc::new(Snapshot {
                    authority: authority.clone(),
                    policy: [7; 32],
                    entries: [(record.key(), record)].into_iter().collect(),
                });
                snapshots.send_replace(Some(snapshot.clone()));
                let (mut peer, _) = listener.accept().await.unwrap();
                let key = handshake(&mut peer, b"test secret", false).await.unwrap();
                let mut session = Session { key, sequence: 0 };
                for expected in [BEGIN, UPSERT, END, HEARTBEAT] {
                    let bytes = read_frame(&mut peer).await.unwrap();
                    let (policy, kind, payload) = session.verify(&bytes).unwrap();
                    assert_eq!((policy, kind), ([7; 32], expected));
                    match kind {
                        BEGIN => assert_eq!(decode_authority(payload, policy).unwrap(), authority),
                        UPSERT => assert_eq!(unpack(payload).unwrap(), vec![record]),
                        _ => assert!(payload.is_empty()),
                    }
                }
                // Subsequent unchanged snapshots send only a heartbeat.
                snapshots.send_replace(Some(snapshot));
                let bytes = read_frame(&mut peer).await.unwrap();
                assert_eq!(session.verify(&bytes).unwrap().1, HEARTBEAT);
                snapshots.send_replace(None);
                assert_eq!(
                    peer.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
                assert!(
                    timeout(Duration::from_millis(100), listener.accept())
                        .await
                        .is_err()
                );
            }
            drop(snapshots);
            sender.await.unwrap();
        })
        .await
        .expect("sender lifecycle did not finish");
    }

    #[tokio::test]
    async fn tcp_sender_exits_when_snapshot_producer_closes_with_last_value_available() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (snapshots, receiver) = watch::channel(Some(Arc::new(Snapshot {
            authority: None,
            policy: [7; 32],
            entries: Entries::new(),
        })));
        drop(snapshots);
        timeout(
            Duration::from_secs(1),
            send_peer(
                listener.local_addr().unwrap(),
                Arc::new("test secret".into()),
                receiver,
            ),
        )
        .await
        .expect("closed producer caused a reconnect loop");
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    /// The records a receiver gets from one owner snapshot, read off the wire.
    async fn exported_records(announce: bool) -> Vec<Record> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = Record::Clock(ha::wireguard::PeerClock {
            wall_ns: 7,
            synchronised: false,
        });
        let endpoint = Record::Wireguard(ha::wireguard::Endpoint {
            interface: *b"wg0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            public_key: [9; 32],
            ip: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            port: 51820,
            family: 4,
        });
        let (_snapshots, receiver) = watch::channel(Some(Arc::new(Snapshot {
            authority: Some(Authority {
                term: 1,
                owner: 1,
                boot: [3; 16],
                policy: [7; 32],
            }),
            policy: [7; 32],
            entries: [(clock.key(), clock), (endpoint.key(), endpoint)]
                .into_iter()
                .collect(),
        })));
        let sender = tokio::spawn(send_peer(
            listener.local_addr().unwrap(),
            Arc::new("test secret".into()),
            receiver,
        ));
        let (mut peer, _) = listener.accept().await.unwrap();
        let key = handshake(&mut peer, b"test secret", false).await.unwrap();
        if announce {
            announce_features(&mut peer, &key).await.unwrap();
        }
        let mut session = Session { key, sequence: 0 };
        let mut records = Vec::new();
        for expected in [BEGIN, UPSERT, END] {
            let bytes = timeout(IO_TIMEOUT, read_frame(&mut peer))
                .await
                .unwrap()
                .unwrap();
            let (_, kind, payload) = session.verify(&bytes).unwrap();
            assert_eq!(kind, expected);
            if kind == UPSERT {
                records = unpack(payload).unwrap();
            }
        }
        sender.abort();
        records
    }

    /// An older standby rejects a VWC1 record as an invalid state record and
    /// drops the session, so it never warms (rolling upgrade). It announces
    /// nothing, and must be sent nothing it cannot decode.
    #[tokio::test]
    async fn a_receiver_that_announces_nothing_never_gets_the_clock_record() {
        let records = exported_records(false).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert!(matches!(records[0], Record::Wireguard(_)));
    }

    #[test]
    fn a_new_import_store_starts_with_no_held_splices() {
        // A restarted sync task holds nothing yet: a key left from before
        // would shield a splice from the sweep for good.
        let set = ImportedSplices::default();
        set.lock()
            .unwrap()
            .insert(FlowKey::new(0, [10, 2, 0, 10], [0; 4], 1, 8443, 6));
        let records = ImportedRecords::new(set.clone());
        assert_eq!(records.len(), 0);
        assert!(set.lock().unwrap().is_empty());
    }

    #[test]
    fn imported_splice_keys_are_mirrored_through_every_change() {
        let set = ImportedSplices::default();
        let mut records = ImportedRecords::new(set.clone());
        let peer: IpAddr = "10.3.0.2".parse().unwrap();
        let splice = |port| {
            Record::SynProxy(
                FlowKey::new(0, [10, 2, 0, 10], [0; 4], port, 8443, 6),
                SynFlow::pending(1, 2),
            )
        };
        let firewall = Record::Firewall(
            FirewallKey::ipv4(FlowKey::new(7, [10, 2, 0, 10], [10, 1, 0, 10], 1, 8443, 6)),
            FirewallState::UNTRACKED,
        );
        for record in [splice(1), splice(2), firewall] {
            records.insert(record.key(), Imported { peer, record });
        }
        let key = |record: Record| match record {
            Record::SynProxy(k, _) => k,
            _ => unreachable!(),
        };
        assert_eq!(
            *set.lock().unwrap(),
            HashSet::from([key(splice(1)), key(splice(2))])
        );
        records.remove(&splice(1).key());
        assert_eq!(*set.lock().unwrap(), HashSet::from([key(splice(2))]));
        records.retain(|k, _| *k != splice(2).key());
        assert!(set.lock().unwrap().is_empty());
        records.insert(
            splice(3).key(),
            Imported {
                peer,
                record: splice(3),
            },
        );
        records.clear();
        assert!(set.lock().unwrap().is_empty());
        assert_eq!(records.len(), 0);
    }

    #[tokio::test]
    async fn a_receiver_that_announces_the_clock_gets_it() {
        let records = exported_records(true).await;
        assert_eq!(records.len(), 2, "{records:?}");
        assert!(records.iter().any(|r| matches!(r, Record::Clock(_))));
    }

    #[tokio::test]
    async fn a_feature_announcement_is_authenticated_and_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let key = handshake(&mut stream, b"test secret", false).await.unwrap();
            // A frame under the state key, not the feature key, is refused.
            write_frame(
                &mut stream,
                &mut Session { key, sequence: 0 },
                [0; 32],
                FEATURES,
                &[FEATURE_CLOCK],
            )
            .await
            .unwrap();
            stream
        });
        let mut stream = TcpStream::connect(address).await.unwrap();
        let key = handshake(&mut stream, b"test secret", true).await.unwrap();
        assert_eq!(peer_features(&mut stream, &key).await, 0);
        drop(server.await.unwrap());
    }

    #[tokio::test]
    async fn tcp_handshake_and_frame_roundtrip_use_fresh_sessions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let key = handshake(&mut stream, b"test secret", false).await.unwrap();
            let mut session = Session { key, sequence: 0 };
            let bytes = read_frame(&mut stream).await.unwrap();
            let (policy, kind, payload) = session.verify(&bytes).unwrap();
            assert_eq!(policy, [7; 32]);
            assert_eq!(kind, HEARTBEAT);
            assert!(payload.is_empty());
        });
        let mut stream = TcpStream::connect(address).await.unwrap();
        let key = handshake(&mut stream, b"test secret", true).await.unwrap();
        write_frame(
            &mut stream,
            &mut Session { key, sequence: 0 },
            [7; 32],
            HEARTBEAT,
            &[],
        )
        .await
        .unwrap();
        server.await.unwrap();
    }
}

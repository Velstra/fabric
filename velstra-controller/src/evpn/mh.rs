//! The EVPN multihoming half of Wren's `monitor evpn` feed (RFC 7432 §8).
//!
//! Wren runs the multihoming control plane — Ethernet Segment routes, Ethernet
//! A-D routes, designated-forwarder election, aliasing and mass withdrawal — and
//! publishes the results as five line kinds. Each puts its own keyword right
//! after `evpn`, so [`super::parse_evpn_event`] dispatches on it:
//!
//! ```text
//! + evpn es <esi> local name <n> mode <m> vnis <v,..> [interfaces <i,..>]   # snapshot only
//! + evpn es <esi> peer <ip>                           # split-horizon peer joined
//! - evpn es <esi> peer <ip>                           # split-horizon peer left
//! + evpn df <esi> vni <vni> pe <ip> role df|non-df    # DF election result
//! + evpn ad <esi> pe <ip> mode <m> label <l>          # PE reaches the segment
//! - evpn ad <esi> pe <ip>                             # mass withdrawal
//! + evpn alias <esi> vni <vni> vteps <ip,..> mode <m> # aliasing / backup set
//! - evpn alias <esi> vni <vni>                        # no PE reaches it
//! + evpn mac-es vni <vni> mac <mac> esi <esi>         # MAC sits behind a segment
//! - evpn mac-es vni <vni> mac <mac>                   # binding gone
//! ```
//!
//! Wren does not enforce the DF or the split-horizon rule; the forwarding plane
//! does. This module holds what the feed says ([`MhLearned`]) and answers the
//! two questions the fabric derive asks of it per attached host: is this host
//! the DF for `(segment, VNI)`, and which VTEPs share the segment with it.
//!
//! Two kinds of entry have no withdrawal line: a local segment comes only from
//! Wren's configuration and appears only in the snapshot, and a DF result is
//! re-sent whenever it changes. Both still leave through the reconnect stale
//! hold when a dump stops naming them, via [`MhEvent::EsLocalRemove`] and
//! [`MhEvent::DfRemove`], which no line parses into.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use super::parse_mac;

/// A 10-octet Ethernet Segment Identifier (RFC 7432 §5).
pub type Esi = [u8; 10];

/// Parse the colon-hex form Wren prints (`03:02:00:5e:00:00:01:00:00:01`):
/// exactly ten two-digit hex octets. Only the form is checked; which ESIs may be
/// configured is the configuration's business, not the feed's.
pub fn parse_esi(s: &str) -> Option<Esi> {
    let mut esi = [0u8; 10];
    let mut parts = s.split(':');
    for slot in &mut esi {
        let part = parts.next()?;
        if part.len() != 2 || !part.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(esi)
}

/// A segment Wren itself is attached to, from its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSegment {
    pub name: String,
    pub single_active: bool,
    pub vnis: Vec<u32>,
    pub interfaces: Vec<String>,
}

/// One DF election result: who the DF is, and whether that is Wren's own router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearnedDf {
    pub pe: IpAddr,
    pub local: bool,
}

/// A PE that reaches a segment, from its per-ES Ethernet A-D route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearnedAd {
    pub single_active: bool,
    /// The ESI label; 0 under VXLAN, which filters by source VTEP instead.
    pub label: u32,
}

/// The PEs that reach a segment in one VNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedAlias {
    /// Ascending and without duplicates, so an identical set compares equal
    /// however the line ordered it.
    pub vteps: Vec<IpAddr>,
    pub single_active: bool,
}

/// One decoded multihoming line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MhEvent {
    EsLocal {
        esi: Esi,
        segment: LocalSegment,
    },
    EsPeerUpdate {
        esi: Esi,
        pe: IpAddr,
    },
    EsPeerWithdraw {
        esi: Esi,
        pe: IpAddr,
    },
    DfUpdate {
        esi: Esi,
        vni: u32,
        df: LearnedDf,
    },
    AdUpdate {
        esi: Esi,
        pe: IpAddr,
        ad: LearnedAd,
    },
    AdWithdraw {
        esi: Esi,
        pe: IpAddr,
    },
    AliasUpdate {
        esi: Esi,
        vni: u32,
        alias: LearnedAlias,
    },
    AliasWithdraw {
        esi: Esi,
        vni: u32,
    },
    MacEsUpdate {
        vni: u32,
        mac: [u8; 6],
        esi: Esi,
    },
    MacEsWithdraw {
        vni: u32,
        mac: [u8; 6],
    },
    /// A local segment a reconnect dump stopped naming. No line parses into it.
    EsLocalRemove {
        esi: Esi,
    },
    /// A DF result a reconnect dump stopped naming. No line parses into it.
    DfRemove {
        esi: Esi,
        vni: u32,
    },
}

/// Parse a multihoming line whose third token (`t[2]`) is `es`, `df`, `ad`,
/// `alias` or `mac-es`. Strict like the rest of the parser: an unknown keyword,
/// a missing field or a trailing token rejects the whole line.
pub(super) fn parse_mh_event(t: &[&str]) -> Option<MhEvent> {
    let withdraw = match *t.first()? {
        "+" => false,
        "-" => true,
        _ => return None,
    };
    match *t.get(2)? {
        "es" => parse_es(withdraw, t),
        "df" if !withdraw => parse_df(t),
        "ad" => parse_ad(withdraw, t),
        "alias" => parse_alias(withdraw, t),
        "mac-es" => parse_mac_es(withdraw, t),
        _ => None,
    }
}

/// The keyword/value pairs of a line's tail. `None` on an odd token count (a key
/// without its value) or a repeated key.
fn pairs<'a>(tail: &[&'a str]) -> Option<BTreeMap<&'a str, &'a str>> {
    let (chunks, rest) = tail.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = BTreeMap::new();
    for [key, value] in chunks {
        if out.insert(*key, *value).is_some() {
            return None;
        }
    }
    Some(out)
}

/// Take exactly the `keys` from a tail of keyword/value pairs, in that order,
/// rejecting any other keyword. `optional` keys may be absent.
fn fields<'a, const N: usize>(
    tail: &[&'a str],
    keys: [&str; N],
    optional: &[&str],
) -> Option<[Option<&'a str>; N]> {
    let mut map = pairs(tail)?;
    let mut out = [None; N];
    for (slot, key) in out.iter_mut().zip(keys) {
        *slot = map.remove(key);
        if slot.is_none() && !optional.contains(&key) {
            return None;
        }
    }
    map.is_empty().then_some(out)
}

fn parse_mode(s: &str) -> Option<bool> {
    match s {
        "all-active" => Some(false),
        "single-active" => Some(true),
        _ => None,
    }
}

fn parse_list<T: std::str::FromStr>(s: &str) -> Option<Vec<T>> {
    s.split(',').map(|v| v.parse().ok()).collect()
}

/// A PE address: an IP a VTEP can have. The unspecified address in a `df` line
/// would make every PE a non-DF, and in a peer list the DF candidate nobody is,
/// so it and group addresses reject the line like any other malformed field.
fn parse_pe(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.parse().ok()?;
    let usable = match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    };
    usable.then_some(ip)
}

fn parse_es(withdraw: bool, t: &[&str]) -> Option<MhEvent> {
    let esi = parse_esi(t.get(3)?)?;
    match (*t.get(4)?, withdraw) {
        ("peer", _) if t.len() == 6 => {
            let pe = parse_pe(t[5])?;
            Some(if withdraw {
                MhEvent::EsPeerWithdraw { esi, pe }
            } else {
                MhEvent::EsPeerUpdate { esi, pe }
            })
        }
        ("local", false) => {
            let [name, mode, vnis, interfaces] = fields(
                &t[5..],
                ["name", "mode", "vnis", "interfaces"],
                &["interfaces"],
            )?;
            Some(MhEvent::EsLocal {
                esi,
                segment: LocalSegment {
                    name: name?.to_string(),
                    single_active: parse_mode(mode?)?,
                    vnis: parse_list(vnis?)?,
                    interfaces: interfaces
                        .map(|i| i.split(',').map(str::to_string).collect())
                        .unwrap_or_default(),
                },
            })
        }
        _ => None,
    }
}

fn parse_df(t: &[&str]) -> Option<MhEvent> {
    let esi = parse_esi(t.get(3)?)?;
    let [vni, pe, role] = fields(&t[4..], ["vni", "pe", "role"], &[])?;
    let local = match role? {
        "df" => true,
        "non-df" => false,
        _ => return None,
    };
    Some(MhEvent::DfUpdate {
        esi,
        vni: vni?.parse().ok()?,
        df: LearnedDf {
            pe: parse_pe(pe?)?,
            local,
        },
    })
}

fn parse_ad(withdraw: bool, t: &[&str]) -> Option<MhEvent> {
    let esi = parse_esi(t.get(3)?)?;
    if withdraw {
        let [pe] = fields(&t[4..], ["pe"], &[])?;
        let pe = parse_pe(pe?)?;
        return Some(MhEvent::AdWithdraw { esi, pe });
    }
    let [pe, mode, label] = fields(&t[4..], ["pe", "mode", "label"], &[])?;
    Some(MhEvent::AdUpdate {
        esi,
        pe: parse_pe(pe?)?,
        ad: LearnedAd {
            single_active: parse_mode(mode?)?,
            label: label?.parse().ok()?,
        },
    })
}

fn parse_alias(withdraw: bool, t: &[&str]) -> Option<MhEvent> {
    let esi = parse_esi(t.get(3)?)?;
    if withdraw {
        let [vni] = fields(&t[4..], ["vni"], &[])?;
        let vni = vni?.parse().ok()?;
        return Some(MhEvent::AliasWithdraw { esi, vni });
    }
    let [vni, vteps, mode] = fields(&t[4..], ["vni", "vteps", "mode"], &[])?;
    let set = vteps?
        .split(',')
        .map(parse_pe)
        .collect::<Option<BTreeSet<IpAddr>>>()?;
    Some(MhEvent::AliasUpdate {
        esi,
        vni: vni?.parse().ok()?,
        alias: LearnedAlias {
            vteps: set.into_iter().collect(),
            single_active: parse_mode(mode?)?,
        },
    })
}

fn parse_mac_es(withdraw: bool, t: &[&str]) -> Option<MhEvent> {
    // `<sign> evpn mac-es vni V mac M [esi E]`: a fixed head, unlike the other
    // kinds, because the MAC binding is keyed the way the `vni … mac` line is.
    if t.get(3) != Some(&"vni") || t.get(5) != Some(&"mac") {
        return None;
    }
    let vni: u32 = t.get(4)?.parse().ok()?;
    let mac = parse_mac(t.get(6)?)?;
    match (withdraw, &t[7..]) {
        (true, []) => Some(MhEvent::MacEsWithdraw { vni, mac }),
        (false, ["esi", esi]) => Some(MhEvent::MacEsUpdate {
            vni,
            mac,
            esi: parse_esi(esi)?,
        }),
        _ => None,
    }
}

/// The multihoming state learned from the feed. Every table is keyed by what
/// its withdrawal names, so the reconnect stale hold can treat each entry on
/// its own ([`MhKey`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MhLearned {
    local: BTreeMap<Esi, LocalSegment>,
    peers: BTreeSet<(Esi, IpAddr)>,
    dfs: BTreeMap<(Esi, u32), LearnedDf>,
    ads: BTreeMap<(Esi, IpAddr), LearnedAd>,
    aliases: BTreeMap<(Esi, u32), LearnedAlias>,
    mac_es: BTreeMap<(u32, [u8; 6]), Esi>,
}

/// Insert `value` under `key`, reporting whether anything changed.
fn upsert<K: Ord, V: PartialEq>(map: &mut BTreeMap<K, V>, key: K, value: V) -> bool {
    if map.get(&key) == Some(&value) {
        return false;
    }
    map.insert(key, value);
    true
}

impl MhLearned {
    /// Fold one event in, returning whether anything changed.
    pub fn apply(&mut self, ev: &MhEvent) -> bool {
        match ev {
            MhEvent::EsLocal { esi, segment } => upsert(&mut self.local, *esi, segment.clone()),
            MhEvent::EsLocalRemove { esi } => self.local.remove(esi).is_some(),
            MhEvent::EsPeerUpdate { esi, pe } => self.peers.insert((*esi, *pe)),
            MhEvent::EsPeerWithdraw { esi, pe } => self.peers.remove(&(*esi, *pe)),
            MhEvent::DfUpdate { esi, vni, df } => upsert(&mut self.dfs, (*esi, *vni), *df),
            MhEvent::DfRemove { esi, vni } => self.dfs.remove(&(*esi, *vni)).is_some(),
            MhEvent::AdUpdate { esi, pe, ad } => upsert(&mut self.ads, (*esi, *pe), *ad),
            MhEvent::AdWithdraw { esi, pe } => self.ads.remove(&(*esi, *pe)).is_some(),
            MhEvent::AliasUpdate { esi, vni, alias } => {
                upsert(&mut self.aliases, (*esi, *vni), alias.clone())
            }
            MhEvent::AliasWithdraw { esi, vni } => self.aliases.remove(&(*esi, *vni)).is_some(),
            MhEvent::MacEsUpdate { vni, mac, esi } => upsert(&mut self.mac_es, (*vni, *mac), *esi),
            MhEvent::MacEsWithdraw { vni, mac } => self.mac_es.remove(&(*vni, *mac)).is_some(),
        }
    }

    /// The DF Wren elected for `(esi, vni)`. Wren reports it only for a segment
    /// it is attached to itself.
    pub fn df(&self, esi: &Esi, vni: u32) -> Option<LearnedDf> {
        self.dfs.get(&(*esi, vni)).copied()
    }

    /// Every PE the feed currently places on `esi`: Ethernet Segment peers,
    /// PEs with a per-ES A-D route, and PEs in any of its alias sets. A PE that
    /// was mass-withdrawn and is in no alias set is not among them.
    pub fn segment_pes(&self, esi: &Esi) -> BTreeSet<IpAddr> {
        let peers = self
            .peers
            .range((*esi, IpAddr::from([0u8; 4]))..)
            .take_while(|(e, _)| e == esi)
            .map(|(_, pe)| *pe);
        let ads = self
            .ads
            .range((*esi, IpAddr::from([0u8; 4]))..)
            .take_while(|((e, _), _)| e == esi)
            .map(|((_, pe), _)| *pe);
        let aliases = self
            .aliases
            .range((*esi, 0)..)
            .take_while(|((e, _), _)| e == esi)
            .flat_map(|(_, a)| a.vteps.iter().copied());
        peers.chain(ads).chain(aliases).collect()
    }

    /// Every `(vni, mac)` the feed binds to a segment, with that segment.
    pub fn mac_segments(&self) -> impl Iterator<Item = (u32, [u8; 6], Esi)> + '_ {
        self.mac_es
            .iter()
            .map(|((vni, mac), esi)| (*vni, *mac, *esi))
    }

    /// The segment a MAC lives behind and that segment's alias set in the
    /// MAC's VNI, when the feed has both: the PEs a remote host may share the
    /// MAC's unicast across (RFC 7432 §8.4). `None` for a single-homed MAC.
    pub fn mac_alias(&self, vni: u32, mac: [u8; 6]) -> Option<(Esi, &LearnedAlias)> {
        let esi = *self.mac_es.get(&(vni, mac))?;
        let alias = self.aliases.get(&(esi, vni))?;
        Some((esi, alias))
    }

    /// Whether the PE `me` must keep BUM traffic from the overlay off `esi` in
    /// `vni` because another PE is its designated forwarder.
    ///
    /// Wren's own result wins when it reported one: every PE on a segment
    /// elects the same DF, so the `pe` of a `df` line answers for all of them.
    /// Otherwise — the Wren this controller follows is not on the segment — the
    /// same RFC 7432 §8.5 modulus Wren runs is applied to the PEs the feed places
    /// on the segment plus `me`, which is the candidate list `me`'s own Wren
    /// elects from. With nothing learned that leaves `me` alone, and `me` the DF:
    /// a PE that knows of no other keeps forwarding, as Wren does until a peer's
    /// route arrives. Duplicates are the failure mode, never a black hole.
    pub fn is_non_df(&self, esi: &Esi, vni: u32, me: IpAddr) -> bool {
        let df = match self.df(esi, vni) {
            Some(df) => df.pe,
            None => {
                let mut candidates = self.segment_pes(esi);
                candidates.insert(me);
                match df_modulus(&candidates, vni) {
                    Some(df) => df,
                    None => return false,
                }
            }
        };
        df != me
    }

    /// Identities of every entry, for the reconnect stale hold.
    pub(super) fn keys(&self) -> impl Iterator<Item = MhKey> + '_ {
        let local = self.local.keys().map(|e| MhKey::Local(*e));
        let peers = self.peers.iter().map(|(e, p)| MhKey::Peer(*e, *p));
        let dfs = self.dfs.keys().map(|(e, v)| MhKey::Df(*e, *v));
        let ads = self.ads.keys().map(|(e, p)| MhKey::Ad(*e, *p));
        let aliases = self.aliases.keys().map(|(e, v)| MhKey::Alias(*e, *v));
        let mac_es = self.mac_es.keys().map(|(v, m)| MhKey::MacEs(*v, *m));
        local
            .chain(peers)
            .chain(dfs)
            .chain(ads)
            .chain(aliases)
            .chain(mac_es)
    }

    pub(super) fn contains(&self, key: &MhKey) -> bool {
        match key {
            MhKey::Local(e) => self.local.contains_key(e),
            MhKey::Peer(e, p) => self.peers.contains(&(*e, *p)),
            MhKey::Df(e, v) => self.dfs.contains_key(&(*e, *v)),
            MhKey::Ad(e, p) => self.ads.contains_key(&(*e, *p)),
            MhKey::Alias(e, v) => self.aliases.contains_key(&(*e, *v)),
            MhKey::MacEs(v, m) => self.mac_es.contains_key(&(*v, *m)),
        }
    }

    /// Copy the entry `key` names from `from`, if it holds one.
    pub(super) fn copy_entry(&mut self, from: &MhLearned, key: &MhKey) {
        match key {
            MhKey::Local(e) => {
                if let Some(s) = from.local.get(e) {
                    self.local.insert(*e, s.clone());
                }
            }
            MhKey::Peer(e, p) => {
                if from.peers.contains(&(*e, *p)) {
                    self.peers.insert((*e, *p));
                }
            }
            MhKey::Df(e, v) => {
                if let Some(df) = from.dfs.get(&(*e, *v)) {
                    self.dfs.insert((*e, *v), *df);
                }
            }
            MhKey::Ad(e, p) => {
                if let Some(ad) = from.ads.get(&(*e, *p)) {
                    self.ads.insert((*e, *p), *ad);
                }
            }
            MhKey::Alias(e, v) => {
                if let Some(a) = from.aliases.get(&(*e, *v)) {
                    self.aliases.insert((*e, *v), a.clone());
                }
            }
            MhKey::MacEs(v, m) => {
                if let Some(e) = from.mac_es.get(&(*v, *m)) {
                    self.mac_es.insert((*v, *m), *e);
                }
            }
        }
    }

    /// Entry counts for the snapshot log line: segments, DF results, MAC bindings.
    pub(super) fn counts(&self) -> (usize, usize, usize) {
        let segments: BTreeSet<&Esi> = self
            .local
            .keys()
            .chain(self.peers.iter().map(|(e, _)| e))
            .chain(self.ads.keys().map(|(e, _)| e))
            .chain(self.aliases.keys().map(|(e, _)| e))
            .collect();
        (segments.len(), self.dfs.len(), self.mac_es.len())
    }
}

/// RFC 7432 §8.5 service carving exactly as Wren runs it: the candidates in
/// ascending address order, the DF is the one at ordinal `vni mod N`.
pub fn df_modulus(candidates: &BTreeSet<IpAddr>, vni: u32) -> Option<IpAddr> {
    if candidates.is_empty() {
        return None;
    }
    candidates
        .iter()
        .nth(vni as usize % candidates.len())
        .copied()
}

/// The identity of one multihoming entry: what its withdrawal names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum MhKey {
    Local(Esi),
    Peer(Esi, IpAddr),
    Df(Esi, u32),
    Ad(Esi, IpAddr),
    Alias(Esi, u32),
    MacEs(u32, [u8; 6]),
}

impl MhKey {
    pub(super) fn of(ev: &MhEvent) -> Self {
        match ev {
            MhEvent::EsLocal { esi, .. } | MhEvent::EsLocalRemove { esi } => Self::Local(*esi),
            MhEvent::EsPeerUpdate { esi, pe } | MhEvent::EsPeerWithdraw { esi, pe } => {
                Self::Peer(*esi, *pe)
            }
            MhEvent::DfUpdate { esi, vni, .. } | MhEvent::DfRemove { esi, vni } => {
                Self::Df(*esi, *vni)
            }
            MhEvent::AdUpdate { esi, pe, .. } | MhEvent::AdWithdraw { esi, pe } => {
                Self::Ad(*esi, *pe)
            }
            MhEvent::AliasUpdate { esi, vni, .. } | MhEvent::AliasWithdraw { esi, vni } => {
                Self::Alias(*esi, *vni)
            }
            MhEvent::MacEsUpdate { vni, mac, .. } | MhEvent::MacEsWithdraw { vni, mac } => {
                Self::MacEs(*vni, *mac)
            }
        }
    }

    /// The event that removes this entry.
    pub(super) fn withdraw(&self) -> MhEvent {
        match *self {
            Self::Local(esi) => MhEvent::EsLocalRemove { esi },
            Self::Peer(esi, pe) => MhEvent::EsPeerWithdraw { esi, pe },
            Self::Df(esi, vni) => MhEvent::DfRemove { esi, vni },
            Self::Ad(esi, pe) => MhEvent::AdWithdraw { esi, pe },
            Self::Alias(esi, vni) => MhEvent::AliasWithdraw { esi, vni },
            Self::MacEs(vni, mac) => MhEvent::MacEsWithdraw { vni, mac },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESI: &str = "03:02:00:5e:00:00:01:00:00:01";
    const OTHER: &str = "03:02:00:5e:00:00:01:00:00:02";

    fn esi(s: &str) -> Esi {
        parse_esi(s).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn parse(line: &str) -> Option<MhEvent> {
        let t: Vec<&str> = line.split_whitespace().collect();
        parse_mh_event(&t)
    }

    fn learned(lines: &[&str]) -> MhLearned {
        let mut mh = MhLearned::default();
        for line in lines {
            mh.apply(&parse(line).unwrap_or_else(|| panic!("unparsed: {line}")));
        }
        mh
    }

    #[test]
    fn esi_round_trips_and_rejects_malformed_forms() {
        assert_eq!(velstra_config::fmt_esi(&esi(ESI)), ESI);
        assert_eq!(esi("FF:ff:00:00:00:00:00:00:00:0a")[0], 0xff);
        for bad in [
            "",
            "03:02:00:5e:00:00:01:00:00",       // nine octets
            "03:02:00:5e:00:00:01:00:00:01:02", // eleven
            "03:02:00:5e:00:00:01:00:00:1",     // a one-digit octet
            "03:02:00:5e:00:00:01:00:00:zz",
            "03-02-00-5e-00-00-01-00-00-01",
            "+3:02:00:5e:00:00:01:00:00:01", // from_str_radix would accept the sign
        ] {
            assert_eq!(parse_esi(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn parses_a_local_segment_with_and_without_interfaces() {
        let line = format!(
            "+ evpn es {ESI} local name server-a mode all-active vnis 10100,10101 interfaces bond0"
        );
        assert_eq!(
            parse(&line).unwrap(),
            MhEvent::EsLocal {
                esi: esi(ESI),
                segment: LocalSegment {
                    name: "server-a".into(),
                    single_active: false,
                    vnis: vec![10100, 10101],
                    interfaces: vec!["bond0".into()],
                },
            }
        );
        let line = format!("+ evpn es {ESI} local name s mode single-active vnis 10100");
        let Some(MhEvent::EsLocal { segment, .. }) = parse(&line) else {
            panic!("not a local segment");
        };
        assert!(segment.single_active);
        assert!(segment.interfaces.is_empty());
    }

    #[test]
    fn parses_peer_join_and_leave() {
        assert_eq!(
            parse(&format!("+ evpn es {ESI} peer 10.0.0.2")).unwrap(),
            MhEvent::EsPeerUpdate {
                esi: esi(ESI),
                pe: ip("10.0.0.2")
            }
        );
        assert_eq!(
            parse(&format!("- evpn es {ESI} peer 10.0.0.2")).unwrap(),
            MhEvent::EsPeerWithdraw {
                esi: esi(ESI),
                pe: ip("10.0.0.2")
            }
        );
    }

    #[test]
    fn parses_df_results_for_either_role() {
        assert_eq!(
            parse(&format!("+ evpn df {ESI} vni 10100 pe 10.0.0.1 role df")).unwrap(),
            MhEvent::DfUpdate {
                esi: esi(ESI),
                vni: 10100,
                df: LearnedDf {
                    pe: ip("10.0.0.1"),
                    local: true
                },
            }
        );
        let Some(MhEvent::DfUpdate { df, .. }) = parse(&format!(
            "+ evpn df {ESI} vni 10101 pe 10.0.0.2 role non-df"
        )) else {
            panic!("not a df line");
        };
        assert!(!df.local);
    }

    #[test]
    fn parses_ad_routes_and_mass_withdrawal() {
        assert_eq!(
            parse(&format!(
                "+ evpn ad {ESI} pe 10.0.0.2 mode single-active label 0"
            ))
            .unwrap(),
            MhEvent::AdUpdate {
                esi: esi(ESI),
                pe: ip("10.0.0.2"),
                ad: LearnedAd {
                    single_active: true,
                    label: 0
                },
            }
        );
        assert_eq!(
            parse(&format!("- evpn ad {ESI} pe 10.0.0.2")).unwrap(),
            MhEvent::AdWithdraw {
                esi: esi(ESI),
                pe: ip("10.0.0.2")
            }
        );
    }

    #[test]
    fn parses_alias_sets_in_a_canonical_order() {
        let a = parse(&format!(
            "+ evpn alias {ESI} vni 10100 vteps 10.0.0.2,10.0.0.1,10.0.0.2 mode all-active"
        ))
        .unwrap();
        let b = parse(&format!(
            "+ evpn alias {ESI} vni 10100 vteps 10.0.0.1,10.0.0.2 mode all-active"
        ))
        .unwrap();
        assert_eq!(a, b, "order and repeats do not make a different set");
        let MhEvent::AliasUpdate { alias, .. } = a else {
            panic!("not an alias line");
        };
        assert_eq!(alias.vteps, vec![ip("10.0.0.1"), ip("10.0.0.2")]);
        assert_eq!(
            parse(&format!("- evpn alias {ESI} vni 10100")).unwrap(),
            MhEvent::AliasWithdraw {
                esi: esi(ESI),
                vni: 10100
            }
        );
    }

    #[test]
    fn a_mac_has_an_alias_set_only_with_its_segment_and_the_set_in_its_vni() {
        let mac = [2, 0, 0x5e, 0, 1, 1];
        let mut mh = learned(&[&format!(
            "+ evpn alias {ESI} vni 10100 vteps 10.0.0.2,10.0.0.1 mode all-active"
        )]);
        assert_eq!(mh.mac_alias(10100, mac), None, "no mac-es binding yet");
        mh.apply(
            &parse(&format!(
                "+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi {ESI}"
            ))
            .unwrap(),
        );
        let (seg, alias) = mh.mac_alias(10100, mac).expect("bound and aliased");
        assert_eq!(seg, esi(ESI));
        assert_eq!(alias.vteps, vec![ip("10.0.0.1"), ip("10.0.0.2")]);
        assert!(!alias.single_active);
        assert_eq!(mh.mac_alias(10101, mac), None, "another VNI");
        mh.apply(&parse(&format!("- evpn alias {ESI} vni 10100")).unwrap());
        assert_eq!(mh.mac_alias(10100, mac), None, "the set is gone");
    }

    #[test]
    fn parses_mac_to_segment_bindings() {
        let mac = [0x02, 0x00, 0x5e, 0x00, 0x01, 0x01];
        assert_eq!(
            parse(&format!(
                "+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi {ESI}"
            ))
            .unwrap(),
            MhEvent::MacEsUpdate {
                vni: 10100,
                mac,
                esi: esi(ESI)
            }
        );
        assert_eq!(
            parse("- evpn mac-es vni 10100 mac 02:00:5e:00:01:01").unwrap(),
            MhEvent::MacEsWithdraw { vni: 10100, mac }
        );
    }

    #[test]
    fn rejects_malformed_multihoming_lines() {
        for bad in [
            // No withdrawal exists for a DF result or a local segment.
            format!("- evpn df {ESI} vni 10100 pe 10.0.0.1 role df"),
            format!("- evpn es {ESI} local name s mode all-active vnis 1"),
            // Bad ESI, address, mode, role, number.
            "+ evpn es 03:02:00 peer 10.0.0.2".to_string(),
            format!("+ evpn es {ESI} peer not-an-ip"),
            format!("+ evpn ad {ESI} pe 10.0.0.2 mode both label 0"),
            format!("+ evpn df {ESI} vni 10100 pe 10.0.0.1 role maybe"),
            format!("+ evpn df {ESI} vni x pe 10.0.0.1 role df"),
            format!("+ evpn alias {ESI} vni 10100 vteps 10.0.0.1,nope mode all-active"),
            format!("+ evpn es {ESI} local name s mode all-active vnis 1,x"),
            // Addresses no PE can have.
            format!("+ evpn df {ESI} vni 10100 pe 0.0.0.0 role non-df"),
            format!("+ evpn es {ESI} peer ::"),
            format!("+ evpn ad {ESI} pe 224.0.0.1 mode all-active label 0"),
            format!("- evpn ad {ESI} pe 255.255.255.255"),
            format!("+ evpn alias {ESI} vni 10100 vteps 10.0.0.1,ff02::1 mode all-active"),
            // Missing, unknown, repeated and dangling fields.
            format!("+ evpn df {ESI} vni 10100 pe 10.0.0.1"),
            format!("+ evpn ad {ESI} pe 10.0.0.2 mode all-active"),
            format!("+ evpn ad {ESI} pe 10.0.0.2 mode all-active label 0 extra 1"),
            format!("+ evpn df {ESI} vni 1 vni 2 pe 10.0.0.1 role df"),
            format!("+ evpn alias {ESI} vni 10100 vteps 10.0.0.1 mode"),
            format!("- evpn ad {ESI} pe 10.0.0.2 mode all-active"),
            format!("- evpn alias {ESI} vni 10100 vteps 10.0.0.1"),
            format!("+ evpn es {ESI} peer 10.0.0.2 extra"),
            format!("+ evpn es {ESI} neighbour 10.0.0.2"),
            "+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01".to_string(),
            format!("- evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi {ESI}"),
            format!("+ evpn mac-es mac 02:00:5e:00:01:01 vni 10100 esi {ESI}"),
            format!("+ evpn mac-es vni 10100 mac 02:00:5e:00:01 esi {ESI}"),
            format!("* evpn es {ESI} peer 10.0.0.2"),
        ] {
            assert_eq!(parse(&bad), None, "should reject: {bad:?}");
        }
    }

    #[test]
    fn apply_reports_changes_only() {
        let mut mh = MhLearned::default();
        let join = parse(&format!("+ evpn es {ESI} peer 10.0.0.2")).unwrap();
        assert!(mh.apply(&join));
        assert!(!mh.apply(&join));
        let df = parse(&format!("+ evpn df {ESI} vni 10100 pe 10.0.0.1 role df")).unwrap();
        assert!(mh.apply(&df));
        assert!(!mh.apply(&df));
        let moved = parse(&format!(
            "+ evpn df {ESI} vni 10100 pe 10.0.0.2 role non-df"
        ))
        .unwrap();
        assert!(mh.apply(&moved), "a new DF is a change");
        assert_eq!(mh.dfs[&(esi(ESI), 10100)].pe, ip("10.0.0.2"));
        let leave = parse(&format!("- evpn es {ESI} peer 10.0.0.2")).unwrap();
        assert!(mh.apply(&leave));
        assert!(!mh.apply(&leave), "already gone");
        assert!(mh.apply(&MhEvent::DfRemove {
            esi: esi(ESI),
            vni: 10100
        }));
        assert_eq!(mh, MhLearned::default());
    }

    #[test]
    fn segment_pes_unite_peers_ad_routes_and_alias_sets_per_segment() {
        let mh = learned(&[
            &format!("+ evpn es {ESI} peer 10.0.0.2"),
            &format!("+ evpn ad {ESI} pe 10.0.0.3 mode all-active label 0"),
            &format!("+ evpn alias {ESI} vni 10100 vteps 10.0.0.3,10.0.0.4 mode all-active"),
            // Another segment, sorting right after this one: none of its PEs leak.
            &format!("+ evpn es {OTHER} peer 10.0.0.9"),
            &format!("+ evpn ad {OTHER} pe 10.0.0.8 mode all-active label 0"),
            &format!("+ evpn alias {OTHER} vni 1 vteps 10.0.0.7 mode all-active"),
        ]);
        let pes: Vec<IpAddr> = mh.segment_pes(&esi(ESI)).into_iter().collect();
        assert_eq!(pes, ["10.0.0.2", "10.0.0.3", "10.0.0.4"].map(ip));
        assert_eq!(mh.segment_pes(&esi(OTHER)).len(), 3);
    }

    #[test]
    fn modulus_orders_candidates_like_wren() {
        let set: BTreeSet<IpAddr> = ["10.0.0.2", "10.0.0.1"].map(ip).into_iter().collect();
        assert_eq!(df_modulus(&set, 10100), Some(ip("10.0.0.1")));
        assert_eq!(df_modulus(&set, 10101), Some(ip("10.0.0.2")));
        assert_eq!(df_modulus(&BTreeSet::new(), 10100), None);
    }

    /// Wren's own result names the DF for every PE on the segment.
    #[test]
    fn a_reported_df_decides_for_every_pe() {
        let mh = learned(&[&format!(
            "+ evpn df {ESI} vni 10100 pe 10.0.0.2 role non-df"
        )]);
        assert!(mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.1")));
        assert!(!mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.2")));
    }

    /// Without a `df` line, the PEs the feed places on the segment plus the
    /// host asked about elect by the modulus, as that host's Wren would.
    #[test]
    fn without_a_df_line_the_modulus_over_learned_pes_decides() {
        let mh = learned(&[
            &format!("+ evpn ad {ESI} pe 10.0.0.1 mode all-active label 0"),
            &format!("+ evpn ad {ESI} pe 10.0.0.2 mode all-active label 0"),
        ]);
        // {10.0.0.1, 10.0.0.2}: even VNIs → .1, odd → .2, from either side.
        assert!(!mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.1")));
        assert!(mh.is_non_df(&esi(ESI), 10101, ip("10.0.0.1")));
        assert!(mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.2")));
        assert!(!mh.is_non_df(&esi(ESI), 10101, ip("10.0.0.2")));
    }

    /// A PE whose own routes are not in the feed yet still counts itself, as its
    /// Wren does; the one already known counts both. While the views differ both
    /// may forward (duplicates), but neither leaves the segment without a DF.
    #[test]
    fn a_pe_not_yet_in_the_feed_counts_itself() {
        let mh = learned(&[&format!(
            "+ evpn ad {ESI} pe 10.0.0.2 mode all-active label 0"
        )]);
        assert!(!mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.1")));
        assert!(mh.is_non_df(&esi(ESI), 10101, ip("10.0.0.1")));
        assert!(!mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.2")));
        assert!(!mh.is_non_df(&esi(ESI), 10101, ip("10.0.0.2")));
    }

    /// Knowing nobody else on the segment, a PE stays the DF: duplicates, not a
    /// black hole.
    #[test]
    fn a_pe_alone_on_a_segment_is_its_df() {
        let mh = MhLearned::default();
        assert!(!mh.is_non_df(&esi(ESI), 10100, ip("10.0.0.1")));
        assert!(!mh.is_non_df(&esi(ESI), 10101, ip("10.0.0.1")));
    }

    #[test]
    fn keys_cover_every_entry_and_withdraw_removes_it() {
        let lines = [
            format!("+ evpn es {ESI} local name s mode all-active vnis 10100"),
            format!("+ evpn es {ESI} peer 10.0.0.2"),
            format!("+ evpn df {ESI} vni 10100 pe 10.0.0.1 role df"),
            format!("+ evpn ad {ESI} pe 10.0.0.2 mode all-active label 0"),
            format!("+ evpn alias {ESI} vni 10100 vteps 10.0.0.2 mode all-active"),
            format!("+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi {ESI}"),
        ];
        let full = learned(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        let keys: Vec<MhKey> = full.keys().collect();
        assert_eq!(keys.len(), lines.len());
        let mut copy = MhLearned::default();
        for key in &keys {
            assert!(full.contains(key));
            assert!(!copy.contains(key));
            copy.copy_entry(&full, key);
        }
        assert_eq!(copy, full);
        for key in &keys {
            assert!(copy.apply(&key.withdraw()), "{key:?}");
        }
        assert_eq!(copy, MhLearned::default());
        assert_eq!(full.counts(), (1, 1, 1));
    }
}

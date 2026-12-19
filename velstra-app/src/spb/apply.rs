//! Bringing the maps from what they hold to what they should hold.
//!
//! The record of what the maps hold ([`Tables`]) is updated one key at a time,
//! as each write or removal succeeds, so a refused write (a full map, the
//! kernel out of memory) never leaves the record out of step with the kernel:
//! whatever was written stays known, and whatever is no longer wanted is
//! removed on a later pass even when this one failed half-way.
//!
//! One pass writes every new or changed entry of every map, then removes what
//! is no longer wanted, so a frame never finds a hole that neither the old nor
//! the new state has. Writes that were refused are tried once more after the
//! removals, which is what lets a full map move to a new set of entries.

use std::collections::BTreeMap;

use anyhow::Result;
use velstra_common::spb::{SpbConfig, SpbLocalSet, SpbMacKey, SpbTree, SpbUni, SpbUniKey};

use super::program::Tables;

/// One kernel map, as the reconciliation sees it.
pub trait Table<K, V> {
    fn put(&mut self, key: &K, value: &V) -> Result<()>;
    /// Remove `key`; a key that is already gone is not an error.
    fn del(&mut self, key: &K) -> Result<()>;
}

/// The maps, borrowed for one pass.
pub struct Maps<'a> {
    pub config: &'a mut dyn Table<u32, SpbConfig>,
    pub ports: &'a mut dyn Table<u32, u8>,
    pub uni: &'a mut dyn Table<SpbUniKey, SpbUni>,
    pub spbm_ucast: &'a mut dyn Table<SpbMacKey, u32>,
    pub spbm_mcast: &'a mut dyn Table<SpbMacKey, SpbTree>,
    pub spbm_local: &'a mut dyn Table<u32, SpbLocalSet>,
    pub spbv_spvid: &'a mut dyn Table<u32, SpbTree>,
    pub spbv_mcast: &'a mut dyn Table<SpbMacKey, SpbTree>,
    pub spbv_ucast: &'a mut dyn Table<SpbMacKey, u32>,
    pub spbv_own: &'a mut dyn Table<u32, u32>,
    pub spbv_local: &'a mut dyn Table<u32, SpbLocalSet>,
}

/// What a pass did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Anything was written or removed.
    pub changed: bool,
    /// The first refusal of each map that still failed at the end of the
    /// pass, with the map's name.
    pub failed: Vec<String>,
}

/// Record `map`'s refusal, once per map.
fn note(failed: &mut Vec<String>, map: &str, e: anyhow::Error) {
    if !failed.iter().any(|f| f.starts_with(map)) {
        failed.push(format!("{map}: {e:#}"));
    }
}

fn upsert<K: Ord + Clone, V: PartialEq + Clone>(
    map: &mut dyn Table<K, V>,
    have: &mut BTreeMap<K, V>,
    want: &BTreeMap<K, V>,
    name: &str,
    out: &mut Outcome,
    failed: &mut Vec<String>,
) {
    for (key, value) in want {
        if have.get(key) == Some(value) {
            continue;
        }
        match map.put(key, value) {
            Ok(()) => {
                have.insert(key.clone(), value.clone());
                out.changed = true;
            }
            Err(e) => note(failed, name, e),
        }
    }
}

fn remove<K: Ord + Clone, V>(
    map: &mut dyn Table<K, V>,
    have: &mut BTreeMap<K, V>,
    want: &BTreeMap<K, V>,
    name: &str,
    out: &mut Outcome,
    failed: &mut Vec<String>,
) {
    let stale: Vec<K> = have
        .keys()
        .filter(|k| !want.contains_key(k))
        .cloned()
        .collect();
    for key in stale {
        match map.del(&key) {
            Ok(()) => {
                have.remove(&key);
                out.changed = true;
            }
            Err(e) => note(failed, name, e),
        }
    }
}

/// Every write of the pass, forwarding state first and identity and ports
/// last: a port is classified only once everything it can lead to is there.
fn upserts(m: &mut Maps, have: &mut Tables, want: &Tables, out: &mut Outcome, f: &mut Vec<String>) {
    upsert(
        m.spbm_ucast,
        &mut have.spbm_ucast,
        &want.spbm_ucast,
        "SPBM_UCAST",
        out,
        f,
    );
    upsert(
        m.spbm_mcast,
        &mut have.spbm_mcast,
        &want.spbm_mcast,
        "SPBM_MCAST",
        out,
        f,
    );
    upsert(
        m.spbm_local,
        &mut have.spbm_local,
        &want.spbm_local,
        "SPBM_LOCAL",
        out,
        f,
    );
    upsert(
        m.spbv_spvid,
        &mut have.spbv_spvid,
        &want.spbv_spvid,
        "SPBV_SPVID",
        out,
        f,
    );
    upsert(
        m.spbv_mcast,
        &mut have.spbv_mcast,
        &want.spbv_mcast,
        "SPBV_MCAST",
        out,
        f,
    );
    upsert(
        m.spbv_ucast,
        &mut have.spbv_ucast,
        &want.spbv_ucast,
        "SPBV_UCAST",
        out,
        f,
    );
    upsert(
        m.spbv_own,
        &mut have.spbv_own,
        &want.spbv_own,
        "SPBV_OWN",
        out,
        f,
    );
    upsert(
        m.spbv_local,
        &mut have.spbv_local,
        &want.spbv_local,
        "SPBV_LOCAL",
        out,
        f,
    );
    upsert(m.uni, &mut have.uni, &want.uni, "SPB_UNI", out, f);
    upsert(m.ports, &mut have.ports, &want.ports, "SPB_PORTS", out, f);
    if have.config != want.config {
        // No identity is the disabled entry, never a hole.
        match m.config.put(&0, &want.config.unwrap_or_default()) {
            Ok(()) => {
                have.config = want.config;
                out.changed = true;
            }
            Err(e) => note(f, "SPB_CONFIG", e),
        }
    }
}

/// Every removal of the pass, in the opposite order: a port stops being
/// classified before what it led to goes.
fn removals(
    m: &mut Maps,
    have: &mut Tables,
    want: &Tables,
    out: &mut Outcome,
    f: &mut Vec<String>,
) {
    remove(m.ports, &mut have.ports, &want.ports, "SPB_PORTS", out, f);
    remove(m.uni, &mut have.uni, &want.uni, "SPB_UNI", out, f);
    remove(
        m.spbv_local,
        &mut have.spbv_local,
        &want.spbv_local,
        "SPBV_LOCAL",
        out,
        f,
    );
    remove(
        m.spbv_own,
        &mut have.spbv_own,
        &want.spbv_own,
        "SPBV_OWN",
        out,
        f,
    );
    remove(
        m.spbv_ucast,
        &mut have.spbv_ucast,
        &want.spbv_ucast,
        "SPBV_UCAST",
        out,
        f,
    );
    remove(
        m.spbv_mcast,
        &mut have.spbv_mcast,
        &want.spbv_mcast,
        "SPBV_MCAST",
        out,
        f,
    );
    remove(
        m.spbv_spvid,
        &mut have.spbv_spvid,
        &want.spbv_spvid,
        "SPBV_SPVID",
        out,
        f,
    );
    remove(
        m.spbm_local,
        &mut have.spbm_local,
        &want.spbm_local,
        "SPBM_LOCAL",
        out,
        f,
    );
    remove(
        m.spbm_mcast,
        &mut have.spbm_mcast,
        &want.spbm_mcast,
        "SPBM_MCAST",
        out,
        f,
    );
    remove(
        m.spbm_ucast,
        &mut have.spbm_ucast,
        &want.spbm_ucast,
        "SPBM_UCAST",
        out,
        f,
    );
}

/// Bring `maps` from `have` (what they hold, updated as the pass goes) to
/// `want`. A refusal does not stop the pass: the other entries and maps are
/// still written, so one full table cannot keep the ports, attachments and
/// identity from being programmed.
pub fn reconcile(maps: &mut Maps, have: &mut Tables, want: &Tables) -> Outcome {
    let mut out = Outcome::default();
    let mut first = Vec::new();
    upserts(maps, have, want, &mut out, &mut first);
    let mut failed = Vec::new();
    removals(maps, have, want, &mut out, &mut failed);
    if !first.is_empty() {
        // Removals may have made room.
        upserts(maps, have, want, &mut out, &mut failed);
    }
    out.failed = failed;
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use anyhow::bail;
    use velstra_common::spb::port_role;

    use super::*;

    /// A map with a capacity and a list of keys it refuses, which records
    /// every operation in a shared log.
    struct Fake<K, V> {
        name: &'static str,
        entries: BTreeMap<K, V>,
        max: usize,
        refuse: BTreeSet<K>,
        log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl<K: Ord + Clone + std::fmt::Debug, V: Clone> Fake<K, V> {
        fn new(name: &'static str, log: &std::rc::Rc<std::cell::RefCell<Vec<String>>>) -> Self {
            Self {
                name,
                entries: BTreeMap::new(),
                max: usize::MAX,
                refuse: BTreeSet::new(),
                log: log.clone(),
            }
        }
    }

    impl<K: Ord + Clone + std::fmt::Debug, V: Clone> Table<K, V> for Fake<K, V> {
        fn put(&mut self, key: &K, value: &V) -> Result<()> {
            if self.refuse.contains(key) {
                bail!("ENOMEM");
            }
            if !self.entries.contains_key(key) && self.entries.len() >= self.max {
                bail!("E2BIG");
            }
            self.entries.insert(key.clone(), value.clone());
            self.log
                .borrow_mut()
                .push(format!("put {} {key:?}", self.name));
            Ok(())
        }
        fn del(&mut self, key: &K) -> Result<()> {
            self.entries.remove(key);
            self.log
                .borrow_mut()
                .push(format!("del {} {key:?}", self.name));
            Ok(())
        }
    }

    struct Kernel {
        log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        config: Fake<u32, SpbConfig>,
        ports: Fake<u32, u8>,
        uni: Fake<SpbUniKey, SpbUni>,
        spbm_ucast: Fake<SpbMacKey, u32>,
        spbm_mcast: Fake<SpbMacKey, SpbTree>,
        spbm_local: Fake<u32, SpbLocalSet>,
        spbv_spvid: Fake<u32, SpbTree>,
        spbv_mcast: Fake<SpbMacKey, SpbTree>,
        spbv_ucast: Fake<SpbMacKey, u32>,
        spbv_own: Fake<u32, u32>,
        spbv_local: Fake<u32, SpbLocalSet>,
    }

    impl Kernel {
        fn new() -> Self {
            let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            Self {
                config: Fake::new("SPB_CONFIG", &log),
                ports: Fake::new("SPB_PORTS", &log),
                uni: Fake::new("SPB_UNI", &log),
                spbm_ucast: Fake::new("SPBM_UCAST", &log),
                spbm_mcast: Fake::new("SPBM_MCAST", &log),
                spbm_local: Fake::new("SPBM_LOCAL", &log),
                spbv_spvid: Fake::new("SPBV_SPVID", &log),
                spbv_mcast: Fake::new("SPBV_MCAST", &log),
                spbv_ucast: Fake::new("SPBV_UCAST", &log),
                spbv_own: Fake::new("SPBV_OWN", &log),
                spbv_local: Fake::new("SPBV_LOCAL", &log),
                log,
            }
        }

        fn pass(&mut self, have: &mut Tables, want: &Tables) -> Outcome {
            let mut maps = Maps {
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
            reconcile(&mut maps, have, want)
        }

        fn take_log(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.borrow_mut())
        }
    }

    fn mac(i: u8) -> SpbMacKey {
        SpbMacKey::new(4051, [2, 0, 0x5e, 0, 0, i])
    }

    fn tables(ucast: &[u8], ports: &[u32]) -> Tables {
        Tables {
            config: Some(SpbConfig::new([2, 0, 0x5e, 0, 0, 1], 1)),
            ports: ports.iter().map(|&p| (p, port_role::NNI)).collect(),
            spbm_ucast: ucast.iter().map(|&i| (mac(i), 11)).collect(),
            ..Tables::default()
        }
    }

    #[test]
    fn a_refused_write_leaves_the_record_true_to_the_kernel() {
        let mut k = Kernel::new();
        let mut have = Tables::default();
        // SPBM_UCAST takes its entries; SPBM_MCAST then refuses one.
        let mut want = tables(&[3, 4], &[11]);
        let tree = SpbTree::new(11, [2, 0, 0x5e, 0, 0, 3], 4051, true, &[]).unwrap();
        want.spbm_mcast.insert(mac(0x10), tree);
        k.spbm_mcast.refuse.insert(mac(0x10));
        let out = k.pass(&mut have, &want);
        assert_eq!(out.failed.len(), 1, "{:?}", out.failed);
        assert!(out.failed[0].starts_with("SPBM_MCAST"));
        // What went in is on record, what did not is not.
        assert_eq!(have.spbm_ucast, want.spbm_ucast);
        assert!(have.spbm_mcast.is_empty());
        // And the ports and identity were written all the same.
        assert_eq!(have.ports, want.ports);
        assert_eq!(have.config, want.config);
        assert_eq!(k.config.entries[&0], want.config.unwrap());

        // The feed withdraws the unicast entries: they leave the kernel,
        // although the pass that wrote them did not finish.
        k.spbm_mcast.refuse.clear();
        let next = tables(&[], &[11]);
        let out = k.pass(&mut have, &next);
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert!(k.spbm_ucast.entries.is_empty());
        assert!(k.spbm_mcast.entries.is_empty());
        assert_eq!(have, next);
    }

    #[test]
    fn writes_come_before_removals_across_every_map() {
        let mut k = Kernel::new();
        let mut have = Tables::default();
        k.pass(&mut have, &tables(&[3], &[11]));
        k.take_log();
        k.pass(&mut have, &tables(&[4], &[12]));
        let log = k.take_log();
        let last_put = log.iter().rposition(|l| l.starts_with("put")).unwrap();
        let first_del = log.iter().position(|l| l.starts_with("del")).unwrap();
        assert!(last_put < first_del, "{log:?}");
        // The new port is classified last of the writes, the old one is
        // unclassified first of the removals.
        assert!(log[last_put].starts_with("put SPB_PORTS"), "{log:?}");
        assert!(log[first_del].starts_with("del SPB_PORTS"), "{log:?}");
    }

    #[test]
    fn a_full_map_moves_to_a_new_set_after_the_removals() {
        let mut k = Kernel::new();
        k.spbm_ucast.max = 2;
        let mut have = Tables::default();
        assert!(k.pass(&mut have, &tables(&[3, 4], &[11])).failed.is_empty());
        // Two entries replaced by two others: the writes find the map full,
        // the removals make room, the retry fills it.
        let want = tables(&[5, 6], &[11]);
        let out = k.pass(&mut have, &want);
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert_eq!(have, want);
        assert_eq!(
            k.spbm_ucast.entries.keys().copied().collect::<Vec<_>>(),
            [mac(5), mac(6)]
        );
    }

    #[test]
    fn an_identity_that_goes_away_is_disabled_not_left() {
        let mut k = Kernel::new();
        let mut have = Tables::default();
        k.pass(&mut have, &tables(&[], &[11]));
        let mut next = tables(&[], &[11]);
        next.config = None;
        k.pass(&mut have, &next);
        assert_eq!(k.config.entries[&0], SpbConfig::default());
        assert!(!k.config.entries[&0].is_enabled());
        assert_eq!(have.config, None);
    }
}

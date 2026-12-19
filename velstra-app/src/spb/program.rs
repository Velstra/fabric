//! What the SPB maps should hold: the feed's [`Store`] and the `[spb]`
//! attachments, with every port name resolved to an ifindex. Pure (the
//! resolver is passed in), so it is tested without a kernel.

use std::collections::{BTreeMap, BTreeSet};

use velstra_common::spb::{
    SpbConfig, SpbEgress, SpbLocalSet, SpbMacKey, SpbTree, SpbUni, SpbUniKey, port_role, uni_kind,
};
use velstra_config::ResolvedSpb;

use super::feed::{Mac, Store};

/// The contents of every SPB map.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Tables {
    /// `SPB_CONFIG[0]`; `None` until the feed has named this bridge.
    pub config: Option<SpbConfig>,
    pub ports: BTreeMap<u32, u8>,
    pub uni: BTreeMap<SpbUniKey, SpbUni>,
    pub spbm_ucast: BTreeMap<SpbMacKey, u32>,
    pub spbm_mcast: BTreeMap<SpbMacKey, SpbTree>,
    pub spbm_local: BTreeMap<u32, SpbLocalSet>,
    pub spbv_spvid: BTreeMap<u32, SpbTree>,
    pub spbv_mcast: BTreeMap<SpbMacKey, SpbTree>,
    pub spbv_ucast: BTreeMap<SpbMacKey, u32>,
    pub spbv_own: BTreeMap<u32, u32>,
    pub spbv_local: BTreeMap<u32, SpbLocalSet>,
}

impl Tables {
    /// Forwarding entries (the FDB maps, not ports or attachments).
    pub fn entries(&self) -> usize {
        self.spbm_ucast.len()
            + self.spbm_mcast.len()
            + self.spbv_spvid.len()
            + self.spbv_mcast.len()
            + self.spbv_ucast.len()
    }
}

/// The tables, and what could not be put in them, each with the reason.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Desired {
    pub tables: Tables,
    pub waiting: Vec<String>,
}

fn mac(m: &Mac) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

struct Ports<'a, R> {
    nni: BTreeSet<&'a str>,
    resolve: R,
}

impl<R: Fn(&str) -> Option<u32>> Ports<'_, R> {
    /// A backbone port wren names: one of `spb.nni`, and present.
    fn nni(&self, name: &str) -> Result<u32, String> {
        if !self.nni.contains(name) {
            return Err(format!("port {name} is not in spb.nni"));
        }
        (self.resolve)(name).ok_or_else(|| format!("port {name} does not exist"))
    }

    /// A tree: its ingress port (`0` at the source) and its replication set.
    fn tree(
        &self,
        what: &str,
        vid: u16,
        local: bool,
        incoming: Option<&String>,
        outgoing: &BTreeSet<String>,
    ) -> Result<SpbTree, String> {
        let in_ifindex = match incoming {
            Some(name) => self.nni(name).map_err(|e| format!("{what}: {e}"))?,
            None => 0,
        };
        let out = outgoing
            .iter()
            .map(|name| self.nni(name))
            .collect::<Result<Vec<u32>, String>>()
            .map_err(|e| format!("{what}: {e}"))?;
        SpbTree::new(in_ifindex, vid, local, &out).ok_or_else(|| {
            format!(
                "{what}: {} ports, more than the {} one tree holds",
                out.len(),
                velstra_common::spb::SPB_MAX_OUT
            )
        })
    }
}

/// The tables for `store` and `cfg`, resolving names with `resolve`.
///
/// An entry that cannot be programmed — a port outside `spb.nni`, an
/// interface that does not exist yet, a tree wider than the map — is left out
/// and listed in [`Desired::waiting`]. Leaving out a whole tree rather than a
/// port of it is deliberate: a partial replication set looks like a working
/// tree that loses frames.
pub fn desired(store: &Store, cfg: &ResolvedSpb, resolve: impl Fn(&str) -> Option<u32>) -> Desired {
    let ports = Ports {
        nni: cfg.nni.iter().map(String::as_str).collect(),
        resolve,
    };
    let mut d = Desired::default();
    let t = &mut d.tables;
    let waiting = &mut d.waiting;

    t.config = store
        .local
        .map(|l| SpbConfig::new(l.system_id, l.sp_source_id));

    for name in &cfg.nni {
        match (ports.resolve)(name) {
            Some(ifindex) => {
                t.ports.insert(ifindex, port_role::NNI);
            }
            None => waiting.push(format!("backbone port {name} does not exist")),
        }
    }

    // Customer attachments.
    let mut spbm_local: BTreeMap<u32, Vec<SpbEgress>> = BTreeMap::new();
    for s in &cfg.services {
        let Some(ifindex) = (ports.resolve)(&s.interface) else {
            waiting.push(format!(
                "isid {} port {} does not exist",
                s.isid, s.interface
            ));
            continue;
        };
        t.ports.insert(ifindex, port_role::UNI);
        t.uni.insert(
            SpbUniKey::new(ifindex, s.vid),
            SpbUni {
                kind: uni_kind::SPBM,
                _pad: 0,
                vid: s.bvid,
                isid: s.isid,
            },
        );
        spbm_local
            .entry(s.isid)
            .or_default()
            .push(SpbEgress::new(ifindex, s.vid));
    }
    let mut spbv_local: BTreeMap<u32, Vec<SpbEgress>> = BTreeMap::new();
    for e in &cfg.spbv {
        let Some(ifindex) = (ports.resolve)(&e.interface) else {
            waiting.push(format!(
                "base vid {} port {} does not exist",
                e.base_vid, e.interface
            ));
            continue;
        };
        t.ports.insert(ifindex, port_role::UNI);
        t.uni.insert(
            SpbUniKey::new(ifindex, e.vid),
            SpbUni {
                kind: uni_kind::SPBV,
                _pad: 0,
                vid: e.base_vid,
                isid: 0,
            },
        );
        spbv_local
            .entry(e.base_vid as u32)
            .or_default()
            .push(SpbEgress::new(ifindex, e.vid));
    }
    // Validation caps both at SPB_MAX_LOCAL, so `new` cannot refuse.
    t.spbm_local = spbm_local
        .into_iter()
        .filter_map(|(k, v)| Some((k, SpbLocalSet::new(&v)?)))
        .collect();
    t.spbv_local = spbv_local
        .into_iter()
        .filter_map(|(k, v)| Some((k, SpbLocalSet::new(&v)?)))
        .collect();

    // SPBM.
    for (&(vid, m), hop) in &store.unicast {
        match ports.nni(&hop.port) {
            Ok(ifindex) => {
                t.spbm_ucast.insert(SpbMacKey::new(vid, m), ifindex);
            }
            Err(e) => waiting.push(format!("unicast bvid {vid} mac {}: {e}", mac(&m))),
        }
    }
    for (key, tree) in &store.mcast {
        let what = format!(
            "mcast bvid {} isid {} source {}",
            key.bvid,
            key.isid,
            mac(&key.source)
        );
        match ports.tree(
            &what,
            key.bvid,
            tree.local,
            tree.incoming.as_ref(),
            &tree.outgoing,
        ) {
            Ok(entry) => {
                t.spbm_mcast
                    .insert(SpbMacKey::new(key.bvid, tree.da), entry);
            }
            Err(e) => waiting.push(e),
        }
    }

    // SPBV.
    let me = store.local.map(|l| l.system_id);
    for (&spvid, tree) in &store.spvid {
        if tree.incoming.is_none() && Some(tree.source) == me {
            t.spbv_own.insert(tree.base_vid as u32, spvid as u32);
        }
        // Every bridge on an SPVID's tree delivers it locally.
        let what = format!("spvid {spvid}");
        match ports.tree(
            &what,
            tree.base_vid,
            true,
            tree.incoming.as_ref(),
            &tree.outgoing,
        ) {
            Ok(entry) => {
                t.spbv_spvid.insert(spvid as u32, entry);
            }
            Err(e) => waiting.push(e),
        }
    }
    for (&(spvid, group), tree) in &store.spbv_mcast {
        let what = format!("spbv-mcast spvid {spvid} group {}", mac(&group));
        match ports.tree(
            &what,
            tree.base_vid,
            tree.local,
            tree.incoming.as_ref(),
            &tree.outgoing,
        ) {
            Ok(entry) => {
                t.spbv_mcast.insert(SpbMacKey::new(spvid, group), entry);
            }
            Err(e) => waiting.push(e),
        }
    }
    for (&(vid, m), hop) in &store.spbv_unicast {
        match ports.nni(&hop.port) {
            Ok(ifindex) => {
                t.spbv_ucast.insert(SpbMacKey::new(vid, m), ifindex);
            }
            Err(e) => waiting.push(format!("spbv-unicast vid {vid} mac {}: {e}", mac(&m))),
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use velstra_config::{ResolvedSpbService, ResolvedSpbvEdge};

    use super::*;
    use crate::spb::feed::parse_line;

    fn store(lines: &[&str]) -> Store {
        let mut s = Store::default();
        for l in lines {
            s.apply(parse_line(l).unwrap());
        }
        s
    }

    fn cfg() -> ResolvedSpb {
        ResolvedSpb {
            nni: vec!["ab".into(), "ad".into()],
            wren_socket: None,
            services: vec![
                ResolvedSpbService {
                    isid: 10000,
                    bvid: 4051,
                    interface: "cust1".into(),
                    vid: 0,
                },
                ResolvedSpbService {
                    isid: 10000,
                    bvid: 4051,
                    interface: "cust2".into(),
                    vid: 30,
                },
            ],
            spbv: vec![ResolvedSpbvEdge {
                base_vid: 100,
                interface: "cust3".into(),
                vid: 0,
            }],
        }
    }

    fn ifindex(name: &str) -> Option<u32> {
        match name {
            "ab" => Some(11),
            "ad" => Some(12),
            "cust1" => Some(21),
            "cust2" => Some(22),
            "cust3" => Some(23),
            _ => None,
        }
    }

    /// Bridge a of wren's four-bridge square, as its snapshot names it.
    const A_SNAPSHOT: &[&str] = &[
        "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x00001 mt 0",
        "+ spb port ab neighbor 02:00:5e:00:00:02",
        "+ spb port ad neighbor 02:00:5e:00:00:04",
        "+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
        "+ spb unicast bvid 4051 mac 02:00:5e:00:00:04 port ad nexthop 02:00:5e:00:00:04 owner 02:00:5e:00:00:04",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out ab,ad local no",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:03 da 03:00:03:00:27:10 spsrc 0x00003 in ab out - local yes",
        "+ spb spvid 101 base 100 source 02:00:5e:00:00:01 in local out ab,ad",
        "+ spb spvid 102 base 100 source 02:00:5e:00:00:02 in ab out ad",
        "+ spb spbv-mcast spvid 101 group 01:00:5e:00:00:01 base 100 source 02:00:5e:00:00:01 in local out ab local no",
        "+ spb spbv-unicast vid 100 mac 00:00:5e:00:53:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
    ];

    #[test]
    fn a_snapshot_becomes_the_maps_the_datapath_reads() {
        let d = desired(&store(A_SNAPSHOT), &cfg(), ifindex);
        assert!(d.waiting.is_empty(), "{:?}", d.waiting);
        let t = &d.tables;
        assert_eq!(t.config, Some(SpbConfig::new([2, 0, 0x5e, 0, 0, 1], 1)));
        assert_eq!(
            t.ports,
            BTreeMap::from([
                (11, port_role::NNI),
                (12, port_role::NNI),
                (21, port_role::UNI),
                (22, port_role::UNI),
                (23, port_role::UNI),
            ])
        );
        assert_eq!(t.uni[&SpbUniKey::new(22, 30)].isid, 10000);
        assert_eq!(t.uni[&SpbUniKey::new(23, 0)].kind, uni_kind::SPBV);
        assert_eq!(
            t.spbm_local[&10000],
            SpbLocalSet::new(&[SpbEgress::new(21, 0), SpbEgress::new(22, 30)]).unwrap()
        );
        assert_eq!(
            t.spbm_ucast[&SpbMacKey::new(4051, [2, 0, 0x5e, 0, 0, 3])],
            11
        );
        // The tree this bridge roots: keyed by the group B-DA the datapath
        // derives from its own SPSourceID and the I-SID.
        let own_da = velstra_common::spb::spbm_multicast_da(1, 10000);
        let own = t.spbm_mcast[&SpbMacKey::new(4051, own_da)];
        assert_eq!(
            (own.in_ifindex, own.local, own.outs()),
            (0, 0, &[11, 12][..])
        );
        let from_c = t.spbm_mcast[&SpbMacKey::new(4051, [3, 0, 3, 0, 0x27, 0x10])];
        assert_eq!(
            (from_c.in_ifindex, from_c.local, from_c.outs()),
            (11, 1, &[][..])
        );
        // SPBV: own SPVID for the Base VID, every SPVID tree delivers locally.
        assert_eq!(t.spbv_own, BTreeMap::from([(100, 101)]));
        assert_eq!(t.spbv_spvid[&101].outs(), &[11, 12]);
        assert_eq!(
            (t.spbv_spvid[&102].in_ifindex, t.spbv_spvid[&102].local),
            (11, 1)
        );
        assert_eq!(t.spbv_spvid[&102].vid, 100);
        assert_eq!(
            t.spbv_mcast[&SpbMacKey::new(101, [1, 0, 0x5e, 0, 0, 1])].outs(),
            &[11]
        );
        assert_eq!(
            t.spbv_ucast[&SpbMacKey::new(100, [0, 0, 0x5e, 0, 0x53, 3])],
            11
        );
        assert_eq!(t.entries(), 2 + 2 + 2 + 1 + 1);
    }

    #[test]
    fn nothing_names_this_bridge_until_the_local_line() {
        let d = desired(&store(&A_SNAPSHOT[1..]), &cfg(), ifindex);
        assert_eq!(d.tables.config, None);
        // Without knowing who it is, no SPVID is this bridge's own.
        assert!(d.tables.spbv_own.is_empty());
    }

    #[test]
    fn unprogrammable_entries_wait_with_their_reason() {
        let lines = [
            "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x00001 mt 0",
            // A port wren runs SPB on that the agent was not told about.
            "+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port xy nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
            "+ spb mcast bvid 4051 isid 5 source 02:00:5e:00:00:03 da 03:00:03:00:00:05 spsrc 0x00003 in ab out ad,xy local yes",
        ];
        let mut c = cfg();
        c.nni.push("gone".into());
        let d = desired(&store(&lines), &c, ifindex);
        assert!(d.tables.spbm_ucast.is_empty());
        // The whole tree waits, not just the port.
        assert!(d.tables.spbm_mcast.is_empty());
        assert_eq!(d.waiting.len(), 3, "{:?}", d.waiting);
        assert!(
            d.waiting
                .iter()
                .any(|w| w.contains("backbone port gone does not exist"))
        );
        assert!(
            d.waiting
                .iter()
                .any(|w| w.contains("port xy is not in spb.nni"))
        );
    }

    #[test]
    fn a_missing_customer_port_waits_without_hiding_the_others() {
        let d = desired(&store(A_SNAPSHOT), &cfg(), |n| {
            (n != "cust2").then(|| ifindex(n)).flatten()
        });
        assert_eq!(d.waiting, ["isid 10000 port cust2 does not exist"]);
        assert_eq!(
            d.tables.spbm_local[&10000],
            SpbLocalSet::new(&[SpbEgress::new(21, 0)]).unwrap()
        );
    }

    #[test]
    fn a_tree_wider_than_the_map_is_refused_by_name() {
        let names: Vec<String> = (0..17).map(|i| format!("n{i}")).collect();
        let mut c = cfg();
        c.nni = names.clone();
        let line = format!(
            "+ spb spvid 101 base 100 source 02:00:5e:00:00:01 in local out {}",
            names.join(",")
        );
        let d = desired(&store(&[&line]), &c, |n| {
            n.strip_prefix('n')
                .and_then(|i| i.parse::<u32>().ok())
                .map(|i| i + 100)
        });
        assert!(d.tables.spbv_spvid.is_empty());
        assert!(
            d.waiting.iter().any(|w| w.contains("more than the 16")),
            "{:?}",
            d.waiting
        );
    }
}

//! Shortest Path Bridging (IEEE 802.1aq) attachments: which ports are
//! backbone ports and which customer ports join which I-SID (SPBM) or Base VID
//! (SPBV). Wren computes the forwarding database itself and streams it to the
//! agent; this section only says where the bridge meets its customers.
//!
//! ```toml
//! [spb]
//! nni = ["eth1", "eth2"]              # backbone ports, as in wren's [[spb.interface]]
//! wren_socket = "/run/wren/wren.sock" # where `monitor spb` is read; default: --wren-socket
//!
//! [[spb.service]]                     # SPBM: a customer port (or VLAN on it) in an I-SID
//! isid = 10000
//! bvid = 4051
//! interface = "eth3"
//! vid = 0                             # 0 or omitted: every frame of the port
//!
//! [[spb.spbv]]                        # SPBV: a customer port (or VLAN on it) in a Base VID
//! base_vid = 100
//! interface = "eth4"
//! vid = 0                             # 0 or omitted: untagged frames of the port
//! ```
//!
//! Three optional keys size the forwarding tables, read when the agent starts:
//! `unicast_entries` (default 16384: SPBM B-MACs per B-VID plus SPBV customer
//! MACs), `multicast_entries` (default 16384: SPBM trees, one per source
//! bridge and I-SID, plus SPBV group trees) and `learned_macs` (default 8192:
//! customer MACs learned at this bridge). What does not fit is not programmed
//! and is named in the agent's log.
//!
//! The section is agent-local: a controller-pushed configuration never carries
//! it, like the HA and flow-export sections.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use velstra_common::spb::{
    ISID_MAX, ISID_RESERVED, SPB_LEARNED_MACS, SPB_MAX_LOCAL, SPB_MULTICAST_ENTRIES,
    SPB_PORTS_ENTRIES, SPB_UNI_ENTRIES, SPB_UNICAST_ENTRIES, SPBM_LOCAL_ENTRIES, VID_MAX,
};

/// Bounds of the table sizes `[spb]` sets: large enough for any SPB region
/// (a million trees is 5000 bridges with 200 I-SIDs each), small enough that a
/// typo cannot ask the kernel for gigabytes. Full, a multicast table of this
/// size takes about 150 MiB and the learned-MAC table, which the kernel
/// allocates whole at start, about 25 MiB; all of them together stay near
/// 500 MiB.
const MAX_FDB_ENTRIES: u32 = 1 << 20;
const MAX_LEARNED_MACS: u32 = 1 << 18;

/// `[spb]` as written.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbCfg {
    /// Turn the section off without deleting it. Default `true`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Backbone (NNI) ports. Required, at least one.
    pub nni: Vec<String>,
    /// Wren's control socket, read for `monitor spb`. Defaults to the agent's
    /// `--wren-socket`.
    #[serde(default)]
    pub wren_socket: Option<PathBuf>,
    /// SPBM service attachments. Spelled `[[spb.service]]`.
    #[serde(default, rename = "service")]
    pub services: Vec<SpbServiceCfg>,
    /// SPBV edge attachments. Spelled `[[spb.spbv]]`.
    #[serde(default)]
    pub spbv: Vec<SpbvEdgeCfg>,
    /// Size of the unicast FDBs (`SPBM_UCAST`, `SPBV_UCAST`), each.
    #[serde(default = "default_unicast_entries")]
    pub unicast_entries: u32,
    /// Size of the multicast FDBs (`SPBM_MCAST`, `SPBV_MCAST`), each.
    #[serde(default = "default_multicast_entries")]
    pub multicast_entries: u32,
    /// Size of the learned customer MAC table (`SPB_CMAC`, an LRU).
    #[serde(default = "default_learned_macs")]
    pub learned_macs: u32,
}

fn default_true() -> bool {
    true
}

fn default_unicast_entries() -> u32 {
    SPB_UNICAST_ENTRIES
}

fn default_multicast_entries() -> u32 {
    SPB_MULTICAST_ENTRIES
}

fn default_learned_macs() -> u32 {
    SPB_LEARNED_MACS
}

/// `[[spb.service]]`: frames of `interface` (all of them, or those tagged
/// `vid`) are carried in `isid` over `bvid`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbServiceCfg {
    /// The I-SID, `1`–`0xffffff`, not `0xff`; as in wren's `[[spb.service]]`.
    pub isid: u32,
    /// The B-VID the I-SID rides on, `1`–`4094`; as in wren's `[[spb.service]]`.
    pub bvid: u16,
    /// The customer port.
    pub interface: String,
    /// The customer VLAN on the port: tagged frames of it join the I-SID and
    /// lose the tag. `0` (default): port-based, every frame no VLAN attachment
    /// of the port claims, carried as it is.
    #[serde(default)]
    pub vid: u16,
}

/// `[[spb.spbv]]`: frames of `interface` (untagged ones, or those tagged `vid`)
/// belong to SPBV Base VID `base_vid`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbvEdgeCfg {
    /// The Base VID, `1`–`4094`; a wren `[[spb.bvid]]` with `mode = "spbv"`.
    pub base_vid: u16,
    /// The customer port.
    pub interface: String,
    /// The VLAN tag on the port: tagged frames of it are this Base VID's.
    /// `0` (default): untagged frames.
    #[serde(default)]
    pub vid: u16,
}

/// A validated `[spb]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSpb {
    pub nni: Vec<String>,
    pub wren_socket: Option<PathBuf>,
    pub services: Vec<ResolvedSpbService>,
    pub spbv: Vec<ResolvedSpbvEdge>,
    pub tables: SpbTableSizes,
}

/// The sizes of the forwarding tables `[spb]` sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpbTableSizes {
    pub unicast: u32,
    pub multicast: u32,
    pub learned_macs: u32,
}

impl Default for SpbTableSizes {
    fn default() -> Self {
        Self {
            unicast: SPB_UNICAST_ENTRIES,
            multicast: SPB_MULTICAST_ENTRIES,
            learned_macs: SPB_LEARNED_MACS,
        }
    }
}

/// A validated `[[spb.service]]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedSpbService {
    pub isid: u32,
    pub bvid: u16,
    pub interface: String,
    pub vid: u16,
}

/// A validated `[[spb.spbv]]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedSpbvEdge {
    pub base_vid: u16,
    pub interface: String,
    pub vid: u16,
}

impl ResolvedSpb {
    /// The customer ports, each once, in order.
    pub fn uni_interfaces(&self) -> BTreeSet<&str> {
        self.services
            .iter()
            .map(|s| s.interface.as_str())
            .chain(self.spbv.iter().map(|e| e.interface.as_str()))
            .collect()
    }

    /// Every port the SPB classifier attaches to.
    pub fn all_interfaces(&self) -> BTreeSet<&str> {
        let mut all = self.uni_interfaces();
        all.extend(self.nni.iter().map(String::as_str));
        all
    }
}

/// An interface name the kernel could have: 1–15 bytes, no `/`, no space.
fn check_ifname(what: &str, name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() < 16
            && !name.contains(['/', ' ', '\t', '\n', ':'])
            && name != "."
            && name != "..",
        "{what}: {name:?} is not an interface name"
    );
    Ok(())
}

fn check_vid(what: &str, vid: u16, zero_ok: bool) -> Result<()> {
    ensure!(
        (zero_ok || vid != 0) && vid <= VID_MAX,
        "{what}: VID {vid} is out of range ({}–{VID_MAX})",
        if zero_ok { 0 } else { 1 }
    );
    Ok(())
}

impl SpbCfg {
    /// Validate. `firewall_interfaces` are the `[[interface]]` names: an SPB port
    /// is the classifier's alone and may not also be a firewall port.
    pub fn resolve(&self, firewall_interfaces: &[String]) -> Result<Option<ResolvedSpb>> {
        if !self.enabled {
            return Ok(None);
        }
        ensure!(
            !self.nni.is_empty(),
            "spb.nni must name at least one backbone port"
        );
        let mut nni = BTreeSet::new();
        for name in &self.nni {
            check_ifname("spb.nni", name)?;
            ensure!(nni.insert(name.as_str()), "spb.nni lists {name:?} twice");
        }
        if let Some(path) = &self.wren_socket {
            ensure!(
                path.is_absolute(),
                "spb.wren_socket must be an absolute path (got {})",
                path.display()
            );
        }

        // One attachment per (port, VID), across both variants.
        let mut taken: BTreeMap<(String, u16), String> = BTreeMap::new();
        fn claim(
            taken: &mut BTreeMap<(String, u16), String>,
            iface: &str,
            vid: u16,
            what: String,
        ) -> Result<()> {
            if let Some(first) = taken.get(&(iface.to_owned(), vid)) {
                bail!("{what} and {first} both claim interface {iface:?} VID {vid}");
            }
            taken.insert((iface.to_owned(), vid), what);
            Ok(())
        }
        let mut isid_bvid: BTreeMap<u32, u16> = BTreeMap::new();
        let mut per_isid: BTreeMap<u32, usize> = BTreeMap::new();
        let mut services = Vec::with_capacity(self.services.len());
        for s in &self.services {
            let what = format!("spb.service isid {}", s.isid);
            ensure!(
                (1..=ISID_MAX).contains(&s.isid) && s.isid != ISID_RESERVED,
                "{what}: the I-SID must be 1–{ISID_MAX:#x} and not {ISID_RESERVED:#x}"
            );
            check_vid(&what, s.bvid, false)?;
            check_vid(&what, s.vid, true)?;
            check_ifname(&what, &s.interface)?;
            ensure!(
                !nni.contains(s.interface.as_str()),
                "{what}: {:?} is a backbone port (spb.nni)",
                s.interface
            );
            if let Some(&other) = isid_bvid.get(&s.isid) {
                ensure!(
                    other == s.bvid,
                    "{what} is on B-VID {} and {other}: an I-SID rides one B-VID",
                    s.bvid
                );
            }
            isid_bvid.insert(s.isid, s.bvid);
            let n = per_isid.entry(s.isid).or_default();
            *n += 1;
            ensure!(
                *n <= SPB_MAX_LOCAL,
                "{what}: more than {SPB_MAX_LOCAL} attachments on one bridge"
            );
            claim(&mut taken, &s.interface, s.vid, what)?;
            services.push(ResolvedSpbService {
                isid: s.isid,
                bvid: s.bvid,
                interface: s.interface.clone(),
                vid: s.vid,
            });
        }
        let bvids: BTreeSet<u16> = isid_bvid.values().copied().collect();
        let mut per_base: BTreeMap<u16, usize> = BTreeMap::new();
        let mut spbv = Vec::with_capacity(self.spbv.len());
        for e in &self.spbv {
            let what = format!("spb.spbv base_vid {}", e.base_vid);
            check_vid(&what, e.base_vid, false)?;
            check_vid(&what, e.vid, true)?;
            check_ifname(&what, &e.interface)?;
            ensure!(
                !nni.contains(e.interface.as_str()),
                "{what}: {:?} is a backbone port (spb.nni)",
                e.interface
            );
            ensure!(
                !bvids.contains(&e.base_vid),
                "{what}: VID {} is also an SPBM B-VID",
                e.base_vid
            );
            let n = per_base.entry(e.base_vid).or_default();
            *n += 1;
            ensure!(
                *n <= SPB_MAX_LOCAL,
                "{what}: more than {SPB_MAX_LOCAL} attachments on one bridge"
            );
            claim(&mut taken, &e.interface, e.vid, what)?;
            spbv.push(ResolvedSpbvEdge {
                base_vid: e.base_vid,
                interface: e.interface.clone(),
                vid: e.vid,
            });
        }

        for (key, value, max) in [
            ("unicast_entries", self.unicast_entries, MAX_FDB_ENTRIES),
            ("multicast_entries", self.multicast_entries, MAX_FDB_ENTRIES),
            ("learned_macs", self.learned_macs, MAX_LEARNED_MACS),
        ] {
            ensure!(
                (1..=max).contains(&value),
                "spb.{key} must be 1–{max} (got {value})"
            );
        }
        // The maps the section itself fills have fixed sizes. Every I-SID has
        // an attachment, so bounding the attachments bounds SPBM_LOCAL too.
        const _: () = assert!(SPBM_LOCAL_ENTRIES >= SPB_UNI_ENTRIES);
        ensure!(
            services.len() + spbv.len() <= SPB_UNI_ENTRIES as usize,
            "[spb] has {} attachments; a bridge holds at most {SPB_UNI_ENTRIES}",
            services.len() + spbv.len()
        );
        let resolved = ResolvedSpb {
            nni: self.nni.clone(),
            wren_socket: self.wren_socket.clone(),
            services,
            spbv,
            tables: SpbTableSizes {
                unicast: self.unicast_entries,
                multicast: self.multicast_entries,
                learned_macs: self.learned_macs,
            },
        };
        let ports = resolved.all_interfaces().len();
        ensure!(
            ports <= SPB_PORTS_ENTRIES as usize,
            "[spb] names {ports} ports; a bridge holds at most {SPB_PORTS_ENTRIES}"
        );
        for name in firewall_interfaces {
            ensure!(
                !resolved.all_interfaces().contains(name.as_str()),
                "interface {name:?} is both an [[interface]] and an [spb] port; \
                 an SPB port carries bridged frames only"
            );
        }
        Ok(Some(resolved))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Option<ResolvedSpb>> {
        #[derive(Deserialize)]
        struct Doc {
            spb: SpbCfg,
        }
        let doc: Doc = toml::from_str(text)?;
        doc.spb.resolve(&[])
    }

    #[test]
    fn a_full_section_resolves_with_its_defaults() {
        let spb = parse(
            r#"
            [spb]
            nni = ["eth1", "eth2"]
            [[spb.service]]
            isid = 10000
            bvid = 4051
            interface = "eth3"
            [[spb.service]]
            isid = 20000
            bvid = 4052
            interface = "eth3"
            vid = 30
            [[spb.spbv]]
            base_vid = 100
            interface = "eth4"
            "#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(spb.nni, ["eth1", "eth2"]);
        assert_eq!(spb.wren_socket, None);
        assert_eq!(
            spb.services,
            [
                ResolvedSpbService {
                    isid: 10000,
                    bvid: 4051,
                    interface: "eth3".into(),
                    vid: 0
                },
                ResolvedSpbService {
                    isid: 20000,
                    bvid: 4052,
                    interface: "eth3".into(),
                    vid: 30
                },
            ]
        );
        assert_eq!(
            spb.spbv,
            [ResolvedSpbvEdge {
                base_vid: 100,
                interface: "eth4".into(),
                vid: 0
            }]
        );
        assert_eq!(
            spb.all_interfaces().into_iter().collect::<Vec<_>>(),
            ["eth1", "eth2", "eth3", "eth4"]
        );
        assert_eq!(spb.tables, SpbTableSizes::default());
        assert_eq!(
            spb.tables,
            SpbTableSizes {
                unicast: 16384,
                multicast: 16384,
                learned_macs: 8192
            }
        );
    }

    #[test]
    fn table_sizes_are_set_and_bounded() {
        let s = parse(
            "[spb]\nnni = [\"e1\"]\nunicast_entries = 65536\n\
             multicast_entries = 200000\nlearned_macs = 32768",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            s.tables,
            SpbTableSizes {
                unicast: 65536,
                multicast: 200000,
                learned_macs: 32768
            }
        );
        for (key, bad) in [
            ("unicast_entries", 0u64),
            ("multicast_entries", (1 << 20) + 1),
            ("learned_macs", (1 << 18) + 1),
        ] {
            let err = format!(
                "{:#}",
                parse(&format!("[spb]\nnni = [\"e1\"]\n{key} = {bad}")).unwrap_err()
            );
            assert!(err.contains(&format!("spb.{key} must be")), "{err}");
        }
    }

    #[test]
    fn the_section_fits_the_maps_it_fills() {
        // More ports than SPB_PORTS holds.
        let mut text = String::from("[spb]\nnni = [");
        let names: Vec<String> = (0..SPB_PORTS_ENTRIES)
            .map(|i| format!("\"n{i}\""))
            .collect();
        text.push_str(&names.join(","));
        text.push_str("]\n[[spb.spbv]]\nbase_vid = 5\ninterface = \"u0\"\n");
        let err = format!("{:#}", parse(&text).unwrap_err());
        assert!(err.contains("ports; a bridge holds at most 512"), "{err}");
        // More attachments than SPB_UNI holds.
        let mut text = String::from("[spb]\nnni = [\"e0\"]\n");
        for i in 0..=SPBM_LOCAL_ENTRIES {
            text.push_str(&format!(
                "[[spb.service]]\nisid = {}\nbvid = 5\ninterface = \"u{}\"\nvid = {}\n",
                1000 + i,
                i / 4000,
                1 + i % 4000
            ));
        }
        let err = format!("{:#}", parse(&text).unwrap_err());
        assert!(
            err.contains("attachments; a bridge holds at most 4096"),
            "{err}"
        );
    }

    #[test]
    fn disabled_is_absent_and_the_socket_must_be_absolute() {
        assert_eq!(parse("[spb]\nenabled = false\nnni = []").unwrap(), None);
        let s = parse("[spb]\nnni = [\"e1\"]\nwren_socket = \"/run/wren/wren.sock\"")
            .unwrap()
            .unwrap();
        assert_eq!(s.wren_socket, Some(PathBuf::from("/run/wren/wren.sock")));
        assert!(parse("[spb]\nnni = [\"e1\"]\nwren_socket = \"wren.sock\"").is_err());
    }

    #[test]
    fn every_rule_refuses_with_its_reason() {
        let cases = [
            ("[spb]\nnni = []", "at least one"),
            ("[spb]\nnni = [\"e1\", \"e1\"]", "twice"),
            ("[spb]\nnni = [\"a/b\"]", "not an interface name"),
            ("[spb]\nnni = [\"e1\"]\nbogus = 1", "unknown field"),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 0\nbvid = 1\ninterface = \"e2\"",
                "I-SID",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 255\nbvid = 1\ninterface = \"e2\"",
                "I-SID",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 16777216\nbvid = 1\ninterface = \"e2\"",
                "I-SID",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 4095\ninterface = \"e2\"",
                "out of range",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 0\ninterface = \"e2\"",
                "out of range",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 5\ninterface = \"e1\"",
                "backbone port",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 5\ninterface = \"e2\"\n\
                 [[spb.service]]\nisid = 1\nbvid = 6\ninterface = \"e3\"",
                "rides one B-VID",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 5\ninterface = \"e2\"\n\
                 [[spb.service]]\nisid = 2\nbvid = 5\ninterface = \"e2\"",
                "both claim",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 5\ninterface = \"e2\"\n\
                 [[spb.spbv]]\nbase_vid = 5\ninterface = \"e3\"",
                "also an SPBM B-VID",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.service]]\nisid = 1\nbvid = 5\ninterface = \"e2\"\nvid = 7\n\
                 [[spb.spbv]]\nbase_vid = 6\ninterface = \"e2\"\nvid = 7",
                "both claim",
            ),
            (
                "[spb]\nnni = [\"e1\"]\n[[spb.spbv]]\nbase_vid = 6\ninterface = \"e1\"",
                "backbone port",
            ),
        ];
        for (text, why) in cases {
            let err = format!("{:#}", parse(text).unwrap_err());
            assert!(err.contains(why), "{text:?}: {err}");
        }
    }

    #[test]
    fn an_isid_has_at_most_the_attachments_the_map_holds() {
        let mut text = String::from("[spb]\nnni = [\"e0\"]\n");
        for i in 0..=SPB_MAX_LOCAL {
            text.push_str(&format!(
                "[[spb.service]]\nisid = 9\nbvid = 5\ninterface = \"u{i}\"\n"
            ));
        }
        let err = format!("{:#}", parse(&text).unwrap_err());
        assert!(err.contains("more than"), "{err}");
    }

    #[test]
    fn a_firewall_port_cannot_also_be_an_spb_port() {
        let doc: SpbCfg = toml::from_str("nni = [\"e1\"]").unwrap();
        let err = doc.resolve(&["e1".into()]).unwrap_err();
        assert!(format!("{err:#}").contains("both an [[interface]]"));
        assert!(doc.resolve(&["e9".into()]).unwrap().is_some());
    }
}

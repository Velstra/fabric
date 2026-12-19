//! Wren's `monitor spb` feed: the line parser and the state it builds.
//!
//! ```text
//! + spb local system-id <mac> sp-source-id <hex> mt <id>
//! + spb port <if> neighbor <mac>
//! - spb port <if>
//! + spb unicast bvid <vid> mac <mac> port <if> nexthop <mac> owner <mac>
//! - spb unicast bvid <vid> mac <mac>
//! + spb mcast bvid <vid> isid <isid> source <mac> da <mac> spsrc <hex> in <if|local> out <if,..|-> local yes|no
//! - spb mcast bvid <vid> isid <isid> source <mac>
//! + spb spvid <spvid> base <vid> source <mac> in <if|local> out <if,..|->
//! - spb spvid <spvid>
//! + spb spbv-mcast spvid <spvid> group <mac> base <vid> source <mac> in <if|local> out <if,..|-> local yes|no
//! - spb spbv-mcast spvid <spvid> group <mac>
//! + spb spbv-unicast vid <vid> mac <mac> port <if> nexthop <mac> owner <mac>
//! - spb spbv-unicast vid <vid> mac <mac>
//! % end-of-dump
//! ```
//!
//! A `+` installs or replaces the entry with that key. This is wren's own
//! grammar (`wren-daemon/src/spb/feed.rs`), read strictly: a line with a word
//! out of place, a number out of range or a trailing word is refused with the
//! reason, never guessed at, so a wren that grew a word shows in the log.

use std::collections::{BTreeMap, BTreeSet};

use velstra_common::{
    parse_mac,
    spb::{ISID_MAX, SP_SOURCE_ID_MAX, VID_MAX},
};

pub type Mac = [u8; 6];

/// This bridge, from the `local` line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Local {
    pub system_id: Mac,
    pub sp_source_id: u32,
    pub mt: u16,
}

/// A unicast entry: the port toward the MAC.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Hop {
    pub port: String,
    pub next_hop: Mac,
    pub owner: Mac,
}

/// An SPBM (S, G) tree key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct McKey {
    pub bvid: u16,
    pub isid: u32,
    pub source: Mac,
}

/// An SPBM (S, G) tree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct McTree {
    pub da: Mac,
    pub sp_source_id: u32,
    /// `None`: this bridge is the source.
    pub incoming: Option<String>,
    pub outgoing: BTreeSet<String>,
    pub local: bool,
}

/// An SPVID tree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpvidTree {
    pub base_vid: u16,
    pub source: Mac,
    pub incoming: Option<String>,
    pub outgoing: BTreeSet<String>,
}

/// An SPBV group tree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpbvMcTree {
    pub base_vid: u16,
    pub source: Mac,
    pub incoming: Option<String>,
    pub outgoing: BTreeSet<String>,
    pub local: bool,
}

/// One line of the feed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Line {
    Local(Local),
    PortUp {
        port: String,
        neighbor: Mac,
    },
    PortDown {
        port: String,
    },
    Unicast {
        vid: u16,
        mac: Mac,
        hop: Hop,
    },
    UnicastGone {
        vid: u16,
        mac: Mac,
    },
    Mcast {
        key: McKey,
        tree: McTree,
    },
    McastGone {
        key: McKey,
    },
    Spvid {
        spvid: u16,
        tree: SpvidTree,
    },
    SpvidGone {
        spvid: u16,
    },
    SpbvMcast {
        spvid: u16,
        group: Mac,
        tree: SpbvMcTree,
    },
    SpbvMcastGone {
        spvid: u16,
        group: Mac,
    },
    SpbvUnicast {
        vid: u16,
        mac: Mac,
        hop: Hop,
    },
    SpbvUnicastGone {
        vid: u16,
        mac: Mac,
    },
    EndOfDump,
}

/// The words of a line after `+ spb` / `- spb`, read in order.
struct Words<'a> {
    rest: std::slice::Iter<'a, &'a str>,
}

impl<'a> Words<'a> {
    fn next(&mut self, what: &str) -> Result<&'a str, String> {
        self.rest
            .next()
            .copied()
            .ok_or_else(|| format!("missing {what}"))
    }

    /// `keyword` followed by its value.
    fn value(&mut self, keyword: &str) -> Result<&'a str, String> {
        let word = self.next(keyword)?;
        if word != keyword {
            return Err(format!("expected {keyword:?}, found {word:?}"));
        }
        self.next(&format!("the value of {keyword}"))
    }

    fn vid(&mut self, keyword: &str) -> Result<u16, String> {
        let text = self.value(keyword)?;
        match text.parse::<u16>() {
            Ok(v) if (1..=VID_MAX).contains(&v) => Ok(v),
            _ => Err(format!("{keyword} {text:?} is not a VID (1-{VID_MAX})")),
        }
    }

    fn mac(&mut self, keyword: &str) -> Result<Mac, String> {
        let text = self.value(keyword)?;
        parse_mac(text).map_err(|e| format!("{keyword} {text:?}: {e}"))
    }

    fn port(&mut self, keyword: &str) -> Result<String, String> {
        port_name(self.value(keyword)?)
    }

    fn incoming(&mut self) -> Result<Option<String>, String> {
        match self.value("in")? {
            "local" => Ok(None),
            name => port_name(name).map(Some),
        }
    }

    fn outgoing(&mut self) -> Result<BTreeSet<String>, String> {
        let text = self.value("out")?;
        if text == "-" {
            return Ok(BTreeSet::new());
        }
        let mut out = BTreeSet::new();
        for name in text.split(',') {
            if !out.insert(port_name(name)?) {
                return Err(format!("out lists {name:?} twice"));
            }
        }
        Ok(out)
    }

    fn yes_no(&mut self, keyword: &str) -> Result<bool, String> {
        match self.value(keyword)? {
            "yes" => Ok(true),
            "no" => Ok(false),
            other => Err(format!("{keyword} {other:?} is neither yes nor no")),
        }
    }

    fn hop(&mut self) -> Result<Hop, String> {
        Ok(Hop {
            port: self.port("port")?,
            next_hop: self.mac("nexthop")?,
            owner: self.mac("owner")?,
        })
    }

    fn end(&mut self) -> Result<(), String> {
        match self.rest.next() {
            None => Ok(()),
            Some(word) => Err(format!("unexpected {word:?} at the end")),
        }
    }
}

/// A port name as wren prints it: an interface name, never `local` or `-`.
fn port_name(text: &str) -> Result<String, String> {
    if text.is_empty()
        || text.len() >= 16
        || text == "local"
        || text == "-"
        || text.contains(['/', ','])
        || text.chars().any(char::is_control)
    {
        return Err(format!("{text:?} is not a port name"));
    }
    Ok(text.to_owned())
}

fn hex(keyword: &str, text: &str, max: u32) -> Result<u32, String> {
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| format!("{keyword} {text:?} is not 0x-hex"))?;
    match u32::from_str_radix(digits, 16) {
        Ok(v) if v <= max && !digits.is_empty() => Ok(v),
        _ => Err(format!("{keyword} {text:?} is out of range (max {max:#x})")),
    }
}

/// Parse one line of the feed.
pub fn parse_line(line: &str) -> Result<Line, String> {
    let all: Vec<&str> = line.split_whitespace().collect();
    if all == ["%", "end-of-dump"] {
        return Ok(Line::EndOfDump);
    }
    let fail = |why: String| format!("{why}: {line:?}");
    let (add, kind, words) = match all.as_slice() {
        ["+", "spb", kind, rest @ ..] => (true, *kind, rest),
        ["-", "spb", kind, rest @ ..] => (false, *kind, rest),
        _ => return Err(fail("not a monitor spb line".into())),
    };
    let mut w = Words { rest: words.iter() };
    let parsed = parse_body(add, kind, &mut w).and_then(|l| w.end().map(|()| l));
    parsed.map_err(fail)
}

fn parse_body(add: bool, kind: &str, w: &mut Words<'_>) -> Result<Line, String> {
    Ok(match (kind, add) {
        ("local", true) => {
            let system_id = w.mac("system-id")?;
            let sp_source_id = hex("sp-source-id", w.value("sp-source-id")?, SP_SOURCE_ID_MAX)?;
            let mt = w.value("mt")?;
            let mt = mt
                .parse::<u16>()
                .ok()
                .filter(|m| *m <= 4095)
                .ok_or_else(|| format!("mt {mt:?} is out of range"))?;
            Line::Local(Local {
                system_id,
                sp_source_id,
                mt,
            })
        }
        ("port", true) => {
            let port = port_name(w.next("the port")?)?;
            Line::PortUp {
                port,
                neighbor: w.mac("neighbor")?,
            }
        }
        ("port", false) => Line::PortDown {
            port: port_name(w.next("the port")?)?,
        },
        ("unicast" | "spbv-unicast", _) => {
            let vid = w.vid(if kind == "unicast" { "bvid" } else { "vid" })?;
            let mac = w.mac("mac")?;
            match (kind, add) {
                ("unicast", true) => Line::Unicast {
                    vid,
                    mac,
                    hop: w.hop()?,
                },
                ("unicast", false) => Line::UnicastGone { vid, mac },
                (_, true) => Line::SpbvUnicast {
                    vid,
                    mac,
                    hop: w.hop()?,
                },
                (_, false) => Line::SpbvUnicastGone { vid, mac },
            }
        }
        ("mcast", _) => {
            let bvid = w.vid("bvid")?;
            let isid_text = w.value("isid")?;
            let isid = isid_text
                .parse::<u32>()
                .ok()
                .filter(|i| (1..=ISID_MAX).contains(i))
                .ok_or_else(|| format!("isid {isid_text:?} is out of range"))?;
            let key = McKey {
                bvid,
                isid,
                source: w.mac("source")?,
            };
            if !add {
                return Ok(Line::McastGone { key });
            }
            let da = w.mac("da")?;
            if da[0] & 1 == 0 {
                return Err("da is not a group address".into());
            }
            let sp_source_id = hex("spsrc", w.value("spsrc")?, SP_SOURCE_ID_MAX)?;
            Line::Mcast {
                key,
                tree: McTree {
                    da,
                    sp_source_id,
                    incoming: w.incoming()?,
                    outgoing: w.outgoing()?,
                    local: w.yes_no("local")?,
                },
            }
        }
        ("spvid", _) => {
            let spvid = w.next("the SPVID")?;
            let spvid = spvid
                .parse::<u16>()
                .ok()
                .filter(|v| (1..=VID_MAX).contains(v))
                .ok_or_else(|| format!("spvid {spvid:?} is not a VID"))?;
            if !add {
                return Ok(Line::SpvidGone { spvid });
            }
            Line::Spvid {
                spvid,
                tree: SpvidTree {
                    base_vid: w.vid("base")?,
                    source: w.mac("source")?,
                    incoming: w.incoming()?,
                    outgoing: w.outgoing()?,
                },
            }
        }
        ("spbv-mcast", _) => {
            let spvid = w.vid("spvid")?;
            let group = w.mac("group")?;
            if !add {
                return Ok(Line::SpbvMcastGone { spvid, group });
            }
            Line::SpbvMcast {
                spvid,
                group,
                tree: SpbvMcTree {
                    base_vid: w.vid("base")?,
                    source: w.mac("source")?,
                    incoming: w.incoming()?,
                    outgoing: w.outgoing()?,
                    local: w.yes_no("local")?,
                },
            }
        }
        (other, _) => {
            return Err(format!(
                "unknown entry {other:?} (or a withdrawal of something that has none)"
            ));
        }
    })
}

/// Everything the feed has said, as of now.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Store {
    pub local: Option<Local>,
    /// Ports with an adjacency, and the neighbour on each.
    pub ports: BTreeMap<String, Mac>,
    pub unicast: BTreeMap<(u16, Mac), Hop>,
    pub mcast: BTreeMap<McKey, McTree>,
    pub spvid: BTreeMap<u16, SpvidTree>,
    pub spbv_mcast: BTreeMap<(u16, Mac), SpbvMcTree>,
    pub spbv_unicast: BTreeMap<(u16, Mac), Hop>,
}

/// Insert or replace; whether the map changed.
fn put<K: Ord, V: PartialEq>(map: &mut BTreeMap<K, V>, key: K, value: V) -> bool {
    if map.get(&key) == Some(&value) {
        return false;
    }
    map.insert(key, value);
    true
}

impl Store {
    /// Apply one line. Returns whether anything changed. `EndOfDump` changes
    /// nothing: what to do at the end of a snapshot is the subscriber's call.
    pub fn apply(&mut self, line: Line) -> bool {
        match line {
            Line::Local(local) => {
                let changed = self.local != Some(local);
                self.local = Some(local);
                changed
            }
            Line::PortUp { port, neighbor } => put(&mut self.ports, port, neighbor),
            Line::PortDown { port } => self.ports.remove(&port).is_some(),
            Line::Unicast { vid, mac, hop } => put(&mut self.unicast, (vid, mac), hop),
            Line::UnicastGone { vid, mac } => self.unicast.remove(&(vid, mac)).is_some(),
            Line::Mcast { key, tree } => put(&mut self.mcast, key, tree),
            Line::McastGone { key } => self.mcast.remove(&key).is_some(),
            Line::Spvid { spvid, tree } => put(&mut self.spvid, spvid, tree),
            Line::SpvidGone { spvid } => self.spvid.remove(&spvid).is_some(),
            Line::SpbvMcast { spvid, group, tree } => {
                put(&mut self.spbv_mcast, (spvid, group), tree)
            }
            Line::SpbvMcastGone { spvid, group } => {
                self.spbv_mcast.remove(&(spvid, group)).is_some()
            }
            Line::SpbvUnicast { vid, mac, hop } => put(&mut self.spbv_unicast, (vid, mac), hop),
            Line::SpbvUnicastGone { vid, mac } => self.spbv_unicast.remove(&(vid, mac)).is_some(),
            Line::EndOfDump => false,
        }
    }

    /// How many forwarding entries the store holds (ports and identity aside).
    pub fn entries(&self) -> usize {
        self.unicast.len()
            + self.mcast.len()
            + self.spvid.len()
            + self.spbv_mcast.len()
            + self.spbv_unicast.len()
    }
}

#[cfg(test)]
#[path = "feed_tests.rs"]
mod tests;

//! Which VLANs are above an interface with a TC egress hook, so that it can leave
//! alone what the hook of the VLAN has judged (`velstra-ebpf/src/egress_vlan.rs`).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicUsize, Ordering},
};

use anyhow::{Context, Result};
use aya::{
    Ebpf,
    maps::{HashMap, IterableMap as _},
};
use log::warn;

use crate::{
    link_index::{Vlan, if_nametoindex, vlan},
    xdp_devices::{Shared, is_vlan, lock},
};

pub const MAP: &str = "EGRESS_VLANS";

type Table = BTreeMap<[u32; 2], u32>;

/// The mark of a hook has 16 bits.
const LAST_MARK: u32 = u16::MAX as u32;

/// Write down the VLANs among `hooked`, which have their hooks already: until
/// then the interface below judges what leaves over them.
///
/// It goes on doing so if its XDP program does not see the tags of its VLANs. The
/// program then judges what they receive as well, and has to know the connection.
pub fn write(ebpf: &mut Ebpf, hooked: &[String], devices: &Shared) -> Result<()> {
    static LEFT_OUT: AtomicUsize = AtomicUsize::new(0);

    let map = ebpf
        .map_mut(MAP)
        .with_context(|| format!("{MAP} map missing"))?;
    let mut map: HashMap<_, [u32; 2], u32> = HashMap::try_from(map)?;
    let written: Table = map.iter().collect::<Result<_, _>>()?;
    let mut vlans = Vec::new();
    let mut misses_tags = BTreeMap::new();
    for name in hooked {
        // Asking for the tag waits for RTNL, maybe with the packet gate closed. So
        // not for what sysfs knows is no VLAN, and once only for one that is.
        if !is_vlan(name).unwrap_or(true) {
            continue;
        }
        let known = numbers(name).and_then(|(index, below)| {
            let untold = crate::xdp_devices::misses_tags(devices, below);
            known(&written, index, below, untold)
        });
        let Some(vlan) = known.map_or_else(|| vlan(name), |known| Ok(Some(known)))? else {
            continue;
        };
        let untold = crate::xdp_devices::misses_tags(devices, vlan.below);
        misses_tags.insert(vlan.below, untold);
        vlans.push(vlan);
    }
    let untold = misses_tags.iter().filter(|(_, missed)| **missed);
    let untold = untold.map(|(below, _)| *below).collect();
    let room = map.map().info()?.max_entries() as usize;
    let (wanted, left_out) = table(&vlans, &untold, room);
    if LEFT_OUT.swap(left_out, Ordering::Relaxed) != left_out && left_out != 0 {
        warn!(
            "no room for {left_out} of the VLANs with a policy: the policy of the interface \
             below applies to what leaves over them as well"
        );
    }
    // First, to make room.
    for key in written.keys().filter(|key| !wanted.contains_key(*key)) {
        map.remove(key)?;
    }
    for (key, tag) in wanted {
        if written.get(&key) != Some(&tag) {
            map.insert(key, tag, 0)?;
        }
    }
    lock(devices).acted_on(misses_tags);
    Ok(())
}

/// The number of an interface and that of the one below, without RTNL.
fn numbers(name: &str) -> Option<(u32, u32)> {
    let below = std::fs::read_to_string(format!("/sys/class/net/{name}/iflink")).ok()?;
    Some((if_nametoindex(name).ok()?, below.trim().parse().ok()?))
}

/// A VLAN as it is written down. Its tag and the interface below never change.
/// Nobody compares the tag if the interface below is not told of the VLAN.
fn known(written: &Table, index: u32, below: u32, untold: bool) -> Option<Vlan> {
    if index > LAST_MARK {
        // Left out by [`table`], whatever its tag is.
        return Some(Vlan {
            index,
            below,
            tag: 0,
        });
    }
    let tag = *written.get(&[index, 0])?;
    (untold || written.get(&[below, index]) == Some(&tag)).then_some(Vlan { index, below, tag })
}

/// What the map is to hold, and how many VLANs have no place in it. Those with
/// the lowest numbers have one, so that it stays theirs. The interfaces in `untold`
/// do not learn of the VLANs above them.
fn table(vlans: &[Vlan], untold: &BTreeSet<u32>, room: usize) -> (Table, usize) {
    let vlans: BTreeSet<_> = vlans.iter().map(|v| (v.index, v.below, v.tag)).collect();
    let mut table = BTreeMap::new();
    let mut left_out = 0;
    for (index, below, tag) in vlans {
        if index > LAST_MARK || table.len() + 2 > room {
            left_out += 1;
            continue;
        }
        table.insert([index, 0], tag);
        if !untold.contains(&below) {
            table.insert([below, index], tag);
        }
    }
    (table, left_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: BTreeSet<u32> = BTreeSet::new();

    fn on_eth0(index: u32) -> Vlan {
        Vlan {
            index,
            below: 2,
            tag: 0x8100_0000 | (index & 0xfff),
        }
    }

    #[test]
    fn an_interface_knows_the_tag_of_each_vlan_directly_above() {
        let inner = Vlan {
            index: 6,
            below: 5,
            tag: 0x8100_001e,
        };
        let (table, left_out) = table(&[inner, on_eth0(5)], &NONE, 8);
        let expected = [
            ([2, 5], 0x8100_0005),
            ([5, 0], 0x8100_0005),
            ([5, 6], 0x8100_001e),
            ([6, 0], 0x8100_001e),
        ];
        assert_eq!((table, left_out), (expected.into(), 0));
    }

    #[test]
    fn a_vlan_that_is_written_down_is_known() {
        let (written, _) = table(&[on_eth0(5)], &NONE, 8);
        assert_eq!(known(&written, 5, 2, false), Some(on_eth0(5)));
        // Another one, and the same number above another interface.
        assert_eq!(known(&written, 6, 2, false), None);
        assert_eq!(known(&written, 5, 3, false), None);
        assert_eq!(known(&BTreeMap::new(), 5, 2, false), None);
    }

    #[test]
    fn an_interface_that_misses_tags_is_not_told_of_its_vlans() {
        let (written, left_out) = table(&[on_eth0(5)], &[2].into(), 8);
        assert_eq!((&written, left_out), (&[([5, 0], 0x8100_0005)].into(), 0));
        // Not asked for again, before the interface sees them.
        assert_eq!(known(&written, 5, 2, true), Some(on_eth0(5)));
        assert_eq!(known(&written, 5, 2, false), None);
    }

    #[test]
    fn a_number_that_does_not_fit_the_mark_is_left_out() {
        // The low half of 65541 is that of another VLAN.
        let (with, left_out) = table(&[on_eth0(5), on_eth0(65541)], &NONE, 8);
        assert_eq!((with, left_out), (table(&[on_eth0(5)], &NONE, 8).0, 1));
        assert_eq!(table(&[on_eth0(65535)], &NONE, 8).1, 0);
        assert_eq!(table(&[on_eth0(65536)], &NONE, 8), (BTreeMap::new(), 1));
        // Nobody has to ask for its tag.
        let none = BTreeMap::new();
        assert_eq!(known(&none, 65535, 2, false), None);
        assert!(known(&none, 65536, 2, false).is_some());
    }

    #[test]
    fn a_full_map_leaves_vlans_out_and_keeps_those_it_has() {
        let before = table(&[on_eth0(5), on_eth0(7)], &NONE, 5);
        assert_eq!((before.0.len(), before.1), (4, 0));
        let after = table(&[on_eth0(9), on_eth0(7), on_eth0(5)], &NONE, 5);
        assert_eq!(after, (before.0, 1));
    }
}

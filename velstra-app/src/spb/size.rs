//! How big the SPB maps are: what the loader sizes them to, and what that
//! costs in kernel memory.

use std::mem::size_of;

use aya::EbpfLoader;
use velstra_common::spb::{
    SPB_PORTS_ENTRIES, SPB_UNI_ENTRIES, SPB_VID_ENTRIES, SPBM_LOCAL_ENTRIES, SpbCmac, SpbCmacKey,
    SpbLocalSet, SpbMacKey, SpbTree, SpbUni, SpbUniKey,
};
use velstra_config::ResolvedSpb;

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

/// `struct bucket`, and `struct htab_elem` up to its key, on 64-bit.
const BUCKET: u64 = 16;
const ELEM_HEADER: u64 = 48;

/// One hash map: its bucket array, allocated when it is created, and its
/// elements, allocated then too when `preallocated` (the LRU) and as they are
/// written otherwise.
struct HashCost {
    buckets: u64,
    elements: u64,
    preallocated: bool,
}

fn hash<K, V>(entries: u32, preallocated: bool) -> HashCost {
    let round8 = |n: usize| (n as u64).div_ceil(8) * 8;
    HashCost {
        buckets: u64::from(entries).next_power_of_two() * BUCKET,
        elements: u64::from(entries)
            * (ELEM_HEADER + round8(size_of::<K>()) + round8(size_of::<V>())),
        preallocated,
    }
}

/// Kernel memory of the SPB hash maps for `spb`'s sizes, in bytes, roughly:
/// what the kernel allocates when it creates them, and the most they take
/// with every table full. A guide for sizing, not an accounting: the
/// kernel's allocator rounds element allocations up, and the small arrays
/// are left out.
pub fn memory_estimate(spb: &ResolvedSpb) -> (u64, u64) {
    let t = spb.tables;
    let maps = [
        hash::<u32, u8>(SPB_PORTS_ENTRIES, false),
        hash::<SpbUniKey, SpbUni>(SPB_UNI_ENTRIES, false),
        hash::<SpbMacKey, u32>(t.unicast, false),
        hash::<SpbMacKey, u32>(t.unicast, false),
        hash::<SpbMacKey, SpbTree>(t.multicast, false),
        hash::<SpbMacKey, SpbTree>(t.multicast, false),
        hash::<u32, SpbLocalSet>(SPBM_LOCAL_ENTRIES, false),
        hash::<u32, SpbTree>(SPB_VID_ENTRIES, false),
        hash::<u32, u32>(SPB_VID_ENTRIES, false),
        hash::<u32, SpbLocalSet>(SPB_VID_ENTRIES, false),
        hash::<SpbCmacKey, SpbCmac>(t.learned_macs, true),
    ];
    maps.iter().fold((0, 0), |(at_start, full), m| {
        let now = if m.preallocated { m.elements } else { 0 };
        (at_start + m.buckets + now, full + m.buckets + m.elements)
    })
}

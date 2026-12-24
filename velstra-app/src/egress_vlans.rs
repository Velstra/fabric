//! Which VLANs are above an interface with a TC egress hook, so that it can leave
//! alone what the hook of the VLAN has judged (`velstra-ebpf/src/egress_vlan.rs`).

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use aya::{Ebpf, maps::HashMap};

use crate::{hook_order::linked, link_index::if_nametoindex, xdp_devices::is_vlan};

pub const MAP: &str = "EGRESS_VLANS";

/// Write down the VLANs among `hooked`, before they get their hooks. One too
/// many does no harm: what no hook has judged is not taken for judged.
pub fn write(ebpf: &mut Ebpf, hooked: &[String]) -> Result<()> {
    let mut wanted = BTreeSet::new();
    for vlan in hooked.iter().filter(|name| is_vlan(name)) {
        let Ok(index) = if_nametoindex(vlan) else {
            continue;
        };
        wanted.insert([index, 0]);
        // A VLAN in between may have no hook.
        let mut upper = vlan.clone();
        while is_vlan(&upper)
            && let Some(lower) = linked(&upper, "lower_")?.pop_first()
        {
            if let Ok(below) = if_nametoindex(&lower) {
                wanted.insert([below, index & 0xffff]);
            }
            upper = lower;
        }
    }
    let map = ebpf
        .map_mut(MAP)
        .with_context(|| format!("{MAP} map missing"))?;
    let mut map: HashMap<_, [u32; 2], u32> = HashMap::try_from(map)?;
    let written: BTreeSet<[u32; 2]> = map.keys().collect::<Result<_, _>>()?;
    for key in written.difference(&wanted) {
        map.remove(key)?;
    }
    for key in wanted.difference(&written) {
        map.insert(key, 1, 0)?;
    }
    Ok(())
}

//! On which interfaces tunnel packets are unwrapped.
//!
//! The data plane knows the ports of tenants by their segment and by the flag that a
//! guest is behind them. A list in the configuration says it for all interfaces. A
//! port that only its name makes a guest's has neither, so it gets a mark here.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use aya::maps::HashMap;
use log::{debug, warn};
use velstra_common::{PORT_GUEST, UNDERLAY_LISTED, UNDERLAY_NEVER};
use velstra_config::RuntimeConfig;

use super::{Firewall, GuestPorts, if_indextoname, is_gone, program_underlays};

/// How often the log names the same interface.
const REPEAT: Duration = Duration::from_secs(600);

/// What `UNDERLAYS` says about `name`; `None` leaves it to its segment and its guest.
pub(super) fn mark(
    name: &str,
    cfg: &RuntimeConfig,
    guests: &GuestPorts,
    primary: &[String],
) -> Option<u8> {
    if (cfg.underlay_ifaces.as_ref()).is_some_and(|listed| listed.contains(name)) {
        return Some(UNDERLAY_LISTED);
    }
    // Its segment does not say so on a link without an Ethernet header, which has none.
    if (cfg.interfaces.iter()).any(|port| port.strict_source && port.name == name) {
        return Some(UNDERLAY_NEVER);
    }
    let is_guest = guests.names(name)
        && !primary.iter().any(|own| own == name)
        && !cfg.tunnel_exits().any(|exit| exit == name);
    is_guest.then_some(UNDERLAY_NEVER)
}

/// When the log last named an interface on which tunnel packets were refused.
#[derive(Default)]
pub(super) struct Refused(BTreeMap<String, Instant>);

impl Refused {
    /// Whether to name `iface` now.
    fn is_due(&mut self, iface: &str, now: Instant) -> bool {
        self.0
            .retain(|_, last| now.saturating_duration_since(*last) < REPEAT);
        if self.0.contains_key(iface) {
            return false;
        }
        self.0.insert(iface.to_owned(), now);
        true
    }
}

/// What to say about tunnel packets refused on `iface`; nothing if only a guest can be
/// there.
fn about(
    iface: &str,
    cfg: &RuntimeConfig,
    guests: &GuestPorts,
    primary: &[String],
) -> Option<String> {
    let refused = |why: &str, remedy: &str| {
        Some(format!(
            "tunnel packets of a peer arrive on {iface} and are dropped as untrusted, because \
             {why}. If {iface} is an underlay and no tenant's port, {remedy}"
        ))
    };
    if (cfg.interfaces.iter()).any(|port| port.strict_source && port.name == iface) {
        return refused("it has `strict_source`", "remove that");
    }
    let is_guest = mark(iface, cfg, guests, primary) == Some(UNDERLAY_NEVER)
        || (cfg.interfaces.iter()).any(|port| port.name == iface && port.guest & PORT_GUEST != 0);
    if is_guest {
        return None;
    }
    match &cfg.underlay_ifaces {
        Some(_) => refused("`underlay_ifaces` does not name it", "add it there"),
        None => refused(
            "it is on a segment, by its `vni` or the number of its policy",
            "name all underlays in `underlay_ifaces`",
        ),
    }
}

impl Firewall {
    pub(super) fn write_underlays(&mut self, cfg: &RuntimeConfig) -> Result<()> {
        program_underlays(
            &mut self.ebpf,
            cfg,
            &self.guests,
            &self.primary,
            &self.auto_attached,
        )
    }

    /// The same for one interface, before it gets its hook.
    pub(super) fn mark_underlay(&mut self, iface: &str, index: u32) -> Result<()> {
        let mark = mark(iface, &self.applied, &self.guests, &self.primary);
        let mut map: HashMap<_, u32, u8> = HashMap::try_from(
            (self.ebpf.map_mut("UNDERLAYS")).ok_or_else(|| anyhow!("UNDERLAYS map missing"))?,
        )?;
        match mark {
            Some(mark) => map.insert(index, mark, 0)?,
            None if map.get(&index, 0).is_ok() => map.remove(&index)?,
            None => {}
        }
        Ok(())
    }

    /// Say where tunnel packets of a peer were dropped since the last call.
    pub fn tell_refused_tunnels(&mut self) {
        match self.take_refused_tunnels() {
            Ok(names) => {
                for name in names {
                    let text = about(&name, &self.applied, &self.guests, &self.primary);
                    if let Some(text) = text
                        && self.refused_tunnels.is_due(&name, Instant::now())
                    {
                        warn!("{text}");
                    }
                }
            }
            Err(error) => debug!("looking for refused tunnel packets: {error:#}"),
        }
    }

    fn take_refused_tunnels(&mut self) -> Result<Vec<String>> {
        let mut map: HashMap<_, u32, u8> = HashMap::try_from(
            (self.ebpf.map_mut("REFUSED_TUNNELS"))
                .ok_or_else(|| anyhow!("REFUSED_TUNNELS map missing"))?,
        )?;
        let found: Vec<u32> = map.keys().collect::<Result<_, _>>()?;
        for index in &found {
            map.remove(index).context("removing what was read")?;
        }
        let names = found.into_iter().map(if_indextoname);
        Ok(names.filter(|name| !is_gone(name)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(list: &str) -> RuntimeConfig {
        let text = format!(
            r#"
            {list}
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            [[policy]]
            id = 7
            [[interface]]
            name = "eth0"
            policy = 7
            [[interface]]
            name = "eth1"
            policy = 7
            [[interface]]
            name = "tap0"
            policy = 7
            guest = true
            [[interface]]
            name = "vel0"
            policy = 0
            "#
        );
        let thread = std::thread::current().id();
        let file = std::env::temp_dir().join(format!("velstra-underlay-{thread:?}"));
        std::fs::write(&file, text).unwrap();
        let config = velstra_config::load_file(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        config
    }

    fn guests(prefix: Option<&str>, reserved: Option<&str>) -> GuestPorts {
        GuestPorts {
            prefix: prefix.map(Into::into),
            reserved: reserved.map(Into::into),
            ..Default::default()
        }
    }

    #[test]
    fn a_port_that_only_its_name_makes_a_guests_is_marked() {
        let cfg = config("");
        let own = ["vel-up".to_string()];
        let by_name = |name, guests: &GuestPorts| mark(name, &cfg, guests, &own);
        for guests in [guests(Some("vel"), None), guests(None, Some("vel"))] {
            assert_eq!(by_name("vel9", &guests), Some(UNDERLAY_NEVER));
            assert_eq!(by_name("vel0", &guests), Some(UNDERLAY_NEVER), "configured");
            assert_eq!(by_name("vel-up", &guests), None, "an --iface");
            assert_eq!(by_name("eth1", &guests), None);
        }
        assert_eq!(by_name("vel9", &guests(None, None)), None);
        // The tunnels need it, whatever the prefix covers.
        assert_eq!(by_name("eth0", &guests(Some("eth"), None)), None);
    }

    #[test]
    fn an_interface_with_a_strict_source_is_no_underlay() {
        let mut cfg = config("");
        let of = |cfg: &RuntimeConfig, name| mark(name, cfg, &guests(None, None), &["tap0".into()]);
        assert_eq!(of(&cfg, "tap0"), None);
        let port = (cfg.interfaces.iter_mut()).find(|port| port.name == "tap0");
        port.unwrap().strict_source = true;
        assert_eq!(of(&cfg, "tap0"), Some(UNDERLAY_NEVER), "also as an --iface");
        assert_eq!(of(&cfg, "eth1"), None);
        let text = about("tap0", &cfg, &guests(None, None), &[]).unwrap();
        assert!(
            text.contains("strict_source"),
            "it may be an underlay: {text}"
        );
    }

    #[test]
    fn what_the_list_names_is_an_underlay() {
        let cfg = config(r#"underlay_ifaces = ["eth0", "eth1"]"#);
        let guests = guests(Some("eth"), None);
        assert_eq!(mark("eth1", &cfg, &guests, &[]), Some(UNDERLAY_LISTED));
        assert_eq!(mark("eth2", &cfg, &guests, &[]), Some(UNDERLAY_NEVER));
        assert_eq!(mark("tap0", &cfg, &guests, &[]), None);
    }

    #[test]
    fn the_log_names_an_interface_that_may_be_an_underlay_and_the_list() {
        let guests = guests(Some("vel"), None);
        for list in ["", r#"underlay_ifaces = ["eth0"]"#] {
            let cfg = config(list);
            let text = about("eth1", &cfg, &guests, &[]).unwrap();
            assert!(text.contains("eth1") && text.contains("underlay_ifaces"));
            assert_eq!(about("tap0", &cfg, &guests, &[]), None);
            assert_eq!(about("vel0", &cfg, &guests, &[]), None);
        }
    }

    #[test]
    fn each_interface_is_named_once_in_a_while() {
        let mut refused = Refused::default();
        let now = Instant::now();
        assert!(refused.is_due("eth1", now));
        assert!(!refused.is_due("eth1", now + REPEAT / 2));
        assert!(refused.is_due("eth2", now + REPEAT / 2));
        assert!(refused.is_due("eth1", now + REPEAT));
        assert_eq!(refused.0.len(), 2);
    }
}

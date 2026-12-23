//! Whom an uplink lets in while the node has no configuration and the agent
//! before was killed during an update. The filter itself is `velstra_recovery`
//! in velstra-ebpf.
//!
//! The sources are the operator's choice (`--recovery-allow`), the controllers,
//! and the name servers. A controller that is known by name only can be looked up
//! once the filter is in place, so its addresses are added later.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use log::{debug, info, warn};
use tokio::sync::mpsc;
use velstra_common::{
    RECOVERY_KEY_BITS, RecoverySource, RecoveryUse, is_overlay, parse_cidr_v4, parse_cidr_v6,
    recovery_key,
};

/// The login that is open unless the operator says otherwise.
pub const DEFAULT: &str = "tcp/22";
/// How many times an operator may give the option.
pub const MAX_ALLOWED: usize = 128;

const TCP: u8 = 6;
const UDP: u8 = 17;
const OSPF: u8 = 89;

/// How often names are looked up again.
const LOOKUP_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    const ANYWHERE: [Self; 2] = [
        Self {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
        },
        Self {
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix: 0,
        },
    ];

    fn host(address: IpAddr) -> Self {
        // A resolver may give an IPv4 address in the form of an IPv6 one.
        let address = address.to_canonical();
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        Self { address, prefix }
    }
}

impl FromStr for Network {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (address, prefix) = if text.contains(':') {
            let network = parse_cidr_v6(text).with_context(|| format!("{text:?}"))?;
            (network.octets.into(), network.prefix)
        } else {
            let network = parse_cidr_v4(text).with_context(|| format!("{text:?}"))?;
            (network.octets.into(), network.prefix)
        };
        Ok(Self { address, prefix })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_host = self.prefix == if self.address.is_ipv4() { 32 } else { 128 };
        match is_host {
            true => write!(f, "{}", self.address),
            false => write!(f, "{}/{}", self.address, self.prefix),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Tcp(u16),
    Udp(u16),
    Ospf,
    /// Answers to connections and requests of the host.
    Answers,
}

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(port) => write!(f, "tcp/{port}"),
            Self::Udp(port) => write!(f, "udp/{port}"),
            Self::Ospf => write!(f, "ospf"),
            Self::Answers => write!(f, "answers"),
        }
    }
}

/// One thing that is let in, for example `tcp/179@10.0.0.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    what: What,
    /// `None` is anywhere.
    from: Option<Network>,
}

impl FromStr for Allowed {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (what, from) = match text.split_once('@') {
            Some((what, from)) => (what, Some(from.parse()?)),
            None => (text, None),
        };
        let port = |text: &str| -> Result<u16> {
            let port = text.parse().with_context(|| format!("port {text:?}"))?;
            ensure!(port != 0, "0 is not a port");
            Ok(port)
        };
        let what = match what.split_once('/') {
            Some(("tcp", text)) => What::Tcp(port(text)?),
            Some(("udp", text)) => What::Udp(port(text)?),
            None if what == "ospf" => What::Ospf,
            None if what == "answers" => What::Answers,
            _ => bail!("{what:?} is none of tcp/PORT, udp/PORT, ospf and answers"),
        };
        if let What::Udp(port) = what {
            ensure!(!is_overlay(port), "udp/{port} would open the guests");
        }
        ensure!(
            from.is_some() || what == What::Tcp(22),
            "say from which network, for example {what}@10.0.0.0/24"
        );
        Ok(Self { what, from })
    }
}

impl fmt::Display for Allowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.from {
            Some(from) => write!(f, "{} from {from}", self.what),
            None => write!(f, "{} from anywhere", self.what),
        }
    }
}

/// An entry of the table: the length of its prefix, and the key.
pub type Entry = (u32, [u8; 20]);

impl Allowed {
    fn answers(from: IpAddr) -> Self {
        Self {
            what: What::Answers,
            from: Some(Network::host(from)),
        }
    }

    pub fn entries(&self) -> Vec<Entry> {
        let uses: &[_] = match self.what {
            What::Tcp(port) => &[(RecoveryUse::Service, TCP, port)],
            What::Udp(port) => &[(RecoveryUse::Service, UDP, port)],
            What::Ospf => &[(RecoveryUse::Service, OSPF, 0)],
            What::Answers => &[(RecoveryUse::Answer, TCP, 0), (RecoveryUse::Answer, UDP, 0)],
        };
        let from = self
            .from
            .map_or(Network::ANYWHERE.to_vec(), |from| vec![from]);
        let source = |address| match address {
            IpAddr::V4(address) => RecoverySource::V4(address.octets()),
            IpAddr::V6(address) => RecoverySource::V6(address.octets()),
        };
        (from.iter())
            .flat_map(|from| {
                uses.iter().map(|&(purpose, protocol, port)| {
                    let key = recovery_key(purpose, protocol, port, &source(from.address));
                    (RECOVERY_KEY_BITS + u32::from(from.prefix), key)
                })
            })
            .collect()
    }
}

/// Everything that is let in, and what still has to be looked up.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub allowed: Vec<Allowed>,
    names: Vec<(String, u16)>,
}

impl Plan {
    /// `endpoints` are the URLs of the controllers.
    pub fn new<'a>(
        allowed: &[Allowed],
        endpoints: impl IntoIterator<Item = &'a String>,
    ) -> Result<Self> {
        ensure!(
            allowed.len() <= MAX_ALLOWED,
            "--recovery-allow takes at most {MAX_ALLOWED} entries"
        );
        let mut plan = Self {
            allowed: allowed.to_vec(),
            names: Vec::new(),
        };
        for url in endpoints {
            let uri: tonic::transport::Uri = url.parse().unwrap_or_default();
            let Some(host) = uri.host() else {
                warn!("{url:?} is not the URL of a controller");
                continue;
            };
            let host = host.trim_start_matches('[').trim_end_matches(']');
            match host.parse() {
                Ok(address) => plan.answers_from(address),
                Err(_) => plan
                    .names
                    .push((host.into(), uri.port_u16().unwrap_or(443))),
            }
        }
        for address in resolvers(|path| std::fs::read_to_string(path).unwrap_or_default()) {
            plan.answers_from(address);
        }
        Ok(plan)
    }

    fn answers_from(&mut self, address: IpAddr) {
        let answers = Allowed::answers(address);
        if !address.is_loopback() && !self.allowed.contains(&answers) {
            self.allowed.push(answers);
        }
    }

    /// Look the names of controllers up until the receiver is dropped, and send
    /// what to let in for them.
    pub fn look_up(&self) -> mpsc::Receiver<Allowed> {
        let (found, receiver) = mpsc::channel(16);
        let names = self.names.clone();
        tokio::spawn(async move {
            let mut known = Vec::new();
            while !names.is_empty() {
                for (name, port) in &names {
                    let addresses = match tokio::net::lookup_host((name.as_str(), *port)).await {
                        Ok(addresses) => addresses,
                        Err(error) => {
                            debug!("looking up the controller {name}: {error}");
                            continue;
                        }
                    };
                    for address in addresses.map(|address| address.ip()) {
                        let answers = Allowed::answers(address);
                        if known.contains(&answers) {
                            continue;
                        }
                        known.push(answers);
                        info!("the controller {name} is {address}");
                        if found.send(answers).await.is_err() {
                            return;
                        }
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(LOOKUP_INTERVAL) => {}
                    () = found.closed() => return,
                }
            }
        });
        receiver
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ICMP, DHCP")?;
        (self.allowed.iter()).try_for_each(|allowed| write!(f, ", {allowed}"))?;
        (self.names.iter())
            .try_for_each(|(name, _)| write!(f, ", answers from {name} once its address is known"))
    }
}

/// The name servers of this host. If it asks one on itself, that one asks those
/// that systemd-resolved knows.
fn resolvers(read: impl Fn(&Path) -> String) -> Vec<IpAddr> {
    let of = |path: &str| -> Vec<IpAddr> {
        (read(Path::new(path)).lines())
            .filter_map(|line| line.trim_start().strip_prefix("nameserver"))
            .filter(|rest| rest.starts_with([' ', '\t']))
            .filter_map(|rest| {
                let address = rest.split_whitespace().next()?;
                // A link-local one may name its interface.
                address.split('%').next()?.parse().ok()
            })
            .collect()
    };
    let mut servers = of("/etc/resolv.conf");
    if servers.iter().any(IpAddr::is_loopback) {
        servers.extend(of("/run/systemd/resolve/resolv.conf"));
    }
    servers.retain(|address| !address.is_loopback());
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(text: &str) -> Allowed {
        text.parse().unwrap()
    }

    #[test]
    fn everything_but_ssh_needs_a_network() {
        assert_eq!(allowed(DEFAULT).to_string(), "tcp/22 from anywhere");
        assert_eq!(
            allowed("tcp/179@10.0.0.7/24").to_string(),
            "tcp/179 from 10.0.0.0/24"
        );
        assert_eq!(allowed("ospf@fe80::/10").to_string(), "ospf from fe80::/10");
        assert_eq!(
            allowed("udp/3784@10.0.0.7").to_string(),
            "udp/3784 from 10.0.0.7"
        );
        for refused in [
            "tcp/179",
            "tcp/2222",
            "ospf",
            "answers",
            "udp/3784",
            "tcp/0@10.0.0.0/8",
            "22",
            "tcp/22@",
            "tcp/22@10.0.0.0/33",
            "gre@10.0.0.0/8",
            "udp/4789@10.0.0.0/8",
            "",
        ] {
            assert!(refused.parse::<Allowed>().is_err(), "{refused}");
        }
    }

    #[test]
    fn an_entry_covers_its_network_and_its_family() {
        let [(bits, key)] = allowed("tcp/179@10.0.0.7/24").entries()[..] else {
            panic!("not one entry");
        };
        assert_eq!((bits, &key[..8]), (56, &[4, TCP, 0, 179, 10, 0, 0, 0][..]));
        let anywhere = allowed(DEFAULT).entries();
        let families: Vec<_> = anywhere.iter().map(|(bits, key)| (*bits, key[0])).collect();
        assert_eq!(families, [(32, 4), (32, 6)]);
        assert_eq!(allowed("answers@fd00::/8").entries().len(), 2);
    }

    #[test]
    fn controllers_answer_by_address_and_are_looked_up_by_name() {
        let urls = [
            "https://10.0.0.1:50051",
            "http://[fd00::1]:50051",
            "https://controller.example:50051",
            "http://127.0.0.1:50051",
        ]
        .map(String::from);
        let plan = Plan::new(&[], &urls).unwrap();
        assert_eq!(plan.names, [("controller.example".to_string(), 50051)]);
        for known in ["10.0.0.1", "fd00::1"] {
            let answers = Allowed::answers(known.parse().unwrap());
            assert!(plan.allowed.contains(&answers), "{plan}");
        }
        assert!(!plan.to_string().contains("127.0.0.1"), "{plan}");
        let broken = Plan::new(&[], &["not a url".to_string()]).unwrap();
        assert!(broken.names.is_empty());
    }

    #[test]
    fn a_name_server_on_the_host_stands_for_those_it_asks() {
        let read = |stub: &'static str| {
            move |path: &Path| match path.to_str().unwrap() {
                "/etc/resolv.conf" => stub.to_string(),
                _ => "nameserver 10.0.0.2\n".to_string(),
            }
        };
        let direct = "# nameserver 1.1.1.1\nnameserver\t10.0.0.3\nnameserver fe80::1%eth0\n\
                      nameservers 10.0.0.4\noptions edns0\nnameserver x\n";
        let expected: [IpAddr; 2] = ["10.0.0.3".parse().unwrap(), "fe80::1".parse().unwrap()];
        assert_eq!(resolvers(read(direct)), expected);
        let expected: [IpAddr; 1] = ["10.0.0.2".parse().unwrap()];
        assert_eq!(resolvers(read("nameserver 127.0.0.53")), expected);
    }
}

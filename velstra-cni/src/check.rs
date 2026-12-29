//! CNI `CHECK`: compare what the earlier `ADD` set up — as recorded by this
//! plugin and as described by the runtime's `prevResult` — with what the kernel
//! holds now. CHECK only reads; it never repairs or removes anything.
//!
//! The comparison is a pure function of [`Expected`] and [`net::Observed`], so
//! every broken state can be tested without a network namespace.

use std::net::Ipv4Addr;

use anyhow::{Result, bail};

use crate::{
    filter::Filter,
    net::{self, Observed},
};

/// What a healthy attachment looks like.
#[derive(Debug)]
pub struct Expected<'a> {
    /// Host side of the veth pair.
    pub host_veth: &'a str,
    /// Container-side interface name (`CNI_IFNAME`).
    pub ifname: &'a str,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    /// Controller mode admits a pod only once the agent's XDP firewall is on
    /// its veth; a CHECK there must find it still attached.
    pub require_xdp: bool,
}

/// Every way `observed` differs from `expected`, empty when the attachment is
/// healthy.
pub fn problems(expected: &Expected, observed: &Observed) -> Vec<String> {
    let Expected {
        host_veth,
        ifname,
        address,
        prefix,
        gateway,
        require_xdp,
    } = *expected;
    let cidr = format!("{address}/{prefix}");
    let mut problems = Vec::new();

    match (&observed.host_link, observed.filter) {
        (None, _) => problems.push(format!("host interface {host_veth} is missing")),
        (_, Filter::Missing) if require_xdp => problems.push(format!(
            "no XDP firewall is attached to host interface {host_veth}"
        )),
        (_, Filter::Closed) if require_xdp => problems.push(format!(
            "host interface {host_veth} is closed: its rules are not in force"
        )),
        _ => {}
    }
    match observed.pod_addrs.as_deref() {
        None => problems.push(format!("container interface {ifname} is missing")),
        Some(addrs) if !net::shows_inet(addrs, &cidr) => problems.push(format!(
            "container interface {ifname} does not carry {cidr}"
        )),
        Some(_) => {}
    }
    let gateway = gateway.to_string();
    if !observed
        .pod_default_routes
        .as_deref()
        .is_some_and(|r| net::shows_route(r, &[("via", gateway.as_str()), ("dev", ifname)]))
    {
        problems.push(format!(
            "container has no default route via {gateway} on {ifname}"
        ));
    }
    if !observed
        .host_routes
        .as_deref()
        .is_some_and(|r| net::shows_route(r, &[("dev", host_veth)]))
    {
        problems.push(format!("host has no route to {address} via {host_veth}"));
    }
    problems
}

/// `Ok` for a healthy attachment, otherwise an error naming every problem.
pub fn verify(expected: &Expected, observed: &Observed) -> Result<()> {
    let problems = problems(expected, observed);
    if !problems.is_empty() {
        bail!("CHECK failed: {}", problems.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected(require_xdp: bool) -> Expected<'static> {
        Expected {
            host_veth: "vel1a2b3c4d",
            ifname: "eth0",
            address: Ipv4Addr::new(10, 244, 0, 5),
            prefix: 16,
            gateway: Ipv4Addr::new(10, 244, 0, 1),
            require_xdp,
        }
    }

    fn healthy() -> Observed {
        Observed {
            host_link: Some(
                "7: vel1a2b3c4d@if6: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    \
                 link/ether 3a:9c:11:22:33:44 brd ff:ff:ff:ff:ff:ff"
                    .into(),
            ),
            filter: Filter::Rules,
            pod_addrs: Some("2: eth0    inet 10.244.0.5/16 scope global eth0".into()),
            pod_default_routes: Some("default via 10.244.0.1 dev eth0".into()),
            host_routes: Some("10.244.0.5 dev vel1a2b3c4d scope link".into()),
        }
    }

    #[test]
    fn a_healthy_attachment_passes() {
        verify(&expected(true), &healthy()).unwrap();
        verify(&expected(false), &healthy()).unwrap();
    }

    /// If this fails, CHECK reports a broken attachment as healthy — the
    /// defect CHECK exists to catch.
    #[test]
    fn each_broken_state_is_reported() {
        type Breakage = Box<dyn Fn(&mut Observed)>;
        let cases: Vec<(&str, Breakage)> = vec![
            (
                "host interface vel1a2b3c4d is missing",
                Box::new(|o| o.host_link = None),
            ),
            (
                "container interface eth0 is missing",
                Box::new(|o| o.pod_addrs = None),
            ),
            (
                "does not carry 10.244.0.5/16",
                Box::new(|o| o.pod_addrs = Some("2: eth0 inet 10.244.0.6/16 scope global".into())),
            ),
            (
                "no default route via 10.244.0.1",
                Box::new(|o| o.pod_default_routes = Some("default via 10.244.0.9 dev eth0".into())),
            ),
            (
                "no default route via 10.244.0.1",
                Box::new(|o| o.pod_default_routes = None),
            ),
            (
                "host has no route to 10.244.0.5",
                Box::new(|o| o.host_routes = Some(String::new())),
            ),
            (
                "no XDP firewall is attached",
                Box::new(|o| o.filter = Filter::Missing),
            ),
            (
                "its rules are not in force",
                Box::new(|o| o.filter = Filter::Closed),
            ),
        ];
        for (want, break_it) in cases {
            let mut observed = healthy();
            break_it(&mut observed);
            let err = verify(&expected(true), &observed)
                .expect_err(want)
                .to_string();
            assert!(err.contains(want), "expected {want:?} in {err:?}");
        }
    }

    #[test]
    fn standalone_mode_does_not_require_xdp() {
        let mut observed = healthy();
        observed.filter = Filter::Missing;
        verify(&expected(false), &observed).unwrap();
    }
}

//! The EVPN multihoming hooks (velstra-ebpf `segment`): `velstra_es_mark` at
//! TC ingress on the overlay underlay, `velstra_es_egress` at TC egress on each
//! Ethernet Segment attachment. The `ES_PORTS` entries they read are written
//! by `program_es_ports` with the rest of an apply.
//!
//! Both are attached **first** on their hook and hand every frame they do not
//! drop to the next program, so they never stand in for the firewall's own
//! classifiers on the same interface. Best effort, like BUM replication: a
//! failed attach costs the filter — BUM duplicates on the segment — and never
//! the firewall.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf,
    programs::{
        LinkOrder, ProgramError,
        tc::{
            NlOptions, SchedClassifier, SchedClassifierLink, TcAttachOptions, TcAttachType,
            qdisc_add_clsact,
        },
    },
};
use log::{info, warn};
use velstra_config::RuntimeConfig;

use super::{InterfaceLink, if_nametoindex};

/// Copies a decapsulated frame's source VTEP from XDP metadata to `skb->mark`.
pub(super) const MARK_PROGRAM: &str = "velstra_es_mark";
/// DF and split-horizon filter on a segment attachment.
pub(super) const EGRESS_PROGRAM: &str = "velstra_es_egress";

/// The legacy (netlink) tc priority on kernels without TCX: ahead of the
/// firewall's filters, which take the kernel-chosen default.
const NETLINK_PRIORITY: u16 = 1;

/// The hooks currently attached, by interface name.
#[derive(Default)]
pub(super) struct EsHooks {
    mark: BTreeMap<String, InterfaceLink<SchedClassifierLink>>,
    egress: BTreeMap<String, InterfaceLink<SchedClassifierLink>>,
}

impl EsHooks {
    /// Attach what `cfg` needs and detach what it no longer does. Called on
    /// every apply: a controller-driven agent's attachments appear after it
    /// starts, as its tenant taps do.
    pub(super) fn sync(&mut self, ebpf: &mut Ebpf, cfg: &RuntimeConfig) {
        let underlay = cfg
            .overlay
            .as_ref()
            .filter(|_| !cfg.es_ports.is_empty())
            .map(|o| o.underlay_iface.as_str());
        self.mark
            .retain(|name, link| Some(name.as_str()) == underlay && link.is_current(name));
        self.egress.retain(|name, link| {
            cfg.es_ports.iter().any(|p| &p.iface == name) && link.is_current(name)
        });
        if let Some(underlay) = underlay
            && !self.mark.contains_key(underlay)
        {
            attach_into(
                &mut self.mark,
                ebpf,
                MARK_PROGRAM,
                underlay,
                TcAttachType::Ingress,
            );
        }
        for port in &cfg.es_ports {
            if self.egress.contains_key(&port.iface) || if_nametoindex(&port.iface).is_err() {
                // Attached, or not there yet: the apply that follows its
                // creation attaches it.
                continue;
            }
            attach_into(
                &mut self.egress,
                ebpf,
                EGRESS_PROGRAM,
                &port.iface,
                TcAttachType::Egress,
            );
        }
    }

    /// Forget hooks whose interface has gone; they detached with it.
    pub(super) fn prune(&mut self) {
        self.mark.retain(|name, link| link.is_current(name));
        self.egress.retain(|name, link| link.is_current(name));
    }
}

fn attach_into(
    links: &mut BTreeMap<String, InterfaceLink<SchedClassifierLink>>,
    ebpf: &mut Ebpf,
    program: &str,
    iface: &str,
    attach_type: TcAttachType,
) {
    match attach_first(ebpf, program, iface, attach_type) {
        Ok(link) => {
            info!("attached EVPN multihoming hook {program} to {iface}");
            links.insert(iface.to_string(), link);
        }
        Err(error) => warn!(
            "EVPN multihoming hook {program} on {iface} failed, BUM traffic may be \
             duplicated onto the segment: {error:#}"
        ),
    }
}

/// Load `program` if needed and attach it ahead of every other program on the
/// hook: TCX first where the kernel has it, else a netlink filter at
/// [`NETLINK_PRIORITY`].
fn attach_first(
    ebpf: &mut Ebpf,
    program: &str,
    iface: &str,
    attach_type: TcAttachType,
) -> Result<InterfaceLink<SchedClassifierLink>> {
    let classifier: &mut SchedClassifier = ebpf
        .program_mut(program)
        .ok_or_else(|| anyhow!("eBPF object has no `{program}` program"))?
        .try_into()?;
    match classifier.load() {
        Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
        Err(e) => return Err(e).with_context(|| format!("loading {program}")),
    }
    let ifindex = if_nametoindex(iface)?;
    // Idempotent: a pre-existing clsact qdisc is fine.
    let _ = qdisc_add_clsact(iface);
    let id = match classifier.attach_with_options(
        iface,
        attach_type,
        TcAttachOptions::TcxOrder(LinkOrder::first()),
    ) {
        Ok(id) => id,
        Err(_) => classifier
            .attach_with_options(
                iface,
                attach_type,
                TcAttachOptions::Netlink(NlOptions {
                    priority: NETLINK_PRIORITY,
                    ..Default::default()
                }),
            )
            .with_context(|| format!("attaching {program} to {iface}"))?,
    };
    let link = classifier
        .take_link(id)
        .with_context(|| format!("owning the {program} attachment"))?;
    InterfaceLink::new(iface, ifindex, link)
}

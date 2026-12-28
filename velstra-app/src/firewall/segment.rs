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

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf,
    programs::{
        LinkOrder, ProgramError,
        tc::{NlOptions, SchedClassifier, SchedClassifierLink, TcAttachOptions, TcAttachType},
    },
};
use log::{info, warn};
use velstra_config::RuntimeConfig;

use super::{InterfaceLink, attach_tc};
use crate::{
    link_index::is_gone,
    persist::{LinkRole, Persist},
};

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
    pub(super) fn sync(&mut self, ebpf: &mut Ebpf, cfg: &RuntimeConfig, persist: Option<&Persist>) {
        let underlays = (cfg.overlay.as_ref())
            .filter(|_| !cfg.es_ports.is_empty())
            .map(|overlay| {
                let only = || BTreeSet::from([overlay.underlay_iface.clone()]);
                cfg.underlay_ifaces.clone().unwrap_or_else(only)
            })
            .unwrap_or_default();
        self.mark
            .retain(|name, link| underlays.contains(name) && link.is_current(name));
        self.egress.retain(|name, link| {
            cfg.es_ports.iter().any(|p| &p.iface == name) && link.is_current(name)
        });
        for underlay in &underlays {
            // Of the list, one may appear later. The apply that follows attaches it.
            let is_later = cfg.underlay_ifaces.is_some() && is_gone(underlay);
            if self.mark.contains_key(underlay) || is_later {
                continue;
            }
            attach_into(
                &mut self.mark,
                ebpf,
                (MARK_PROGRAM, LinkRole::SegmentMark),
                underlay,
                TcAttachType::Ingress,
                persist,
            );
        }
        for port in &cfg.es_ports {
            if self.egress.contains_key(&port.iface) || is_gone(&port.iface) {
                // Attached, or not there yet: the apply that follows its
                // creation attaches it.
                continue;
            }
            attach_into(
                &mut self.egress,
                ebpf,
                (EGRESS_PROGRAM, LinkRole::SegmentEgress),
                &port.iface,
                TcAttachType::Egress,
                persist,
            );
        }
    }

    pub(super) fn links(&self) -> impl Iterator<Item = &InterfaceLink<SchedClassifierLink>> {
        self.mark.values().chain(self.egress.values())
    }

    pub(super) fn links_mut(
        &mut self,
    ) -> impl Iterator<Item = &mut InterfaceLink<SchedClassifierLink>> {
        self.mark.values_mut().chain(self.egress.values_mut())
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
    (program, role): (&str, LinkRole),
    iface: &str,
    attach_type: TcAttachType,
    persist: Option<&Persist>,
) {
    match attach_first(ebpf, (program, role), iface, attach_type, persist) {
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
    (program, role): (&str, LinkRole),
    iface: &str,
    attach_type: TcAttachType,
    persist: Option<&Persist>,
) -> Result<InterfaceLink<SchedClassifierLink>> {
    let classifier: &mut SchedClassifier = ebpf
        .program_mut(program)
        .ok_or_else(|| anyhow!("eBPF object has no `{program}` program"))?
        .try_into()?;
    match classifier.load() {
        Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
        Err(e) => return Err(e).with_context(|| format!("loading {program}")),
    }
    attach_tc(classifier, iface, role, persist, None, |classifier| {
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
        classifier
            .take_link(id)
            .with_context(|| format!("owning the {program} attachment"))
    })
}

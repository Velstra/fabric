//! A program on the cards below an interface with a tunnel, so that tunnel
//! packets can be unwrapped there.
//!
//! A virtual machine's card may hand over a frame whose checksum is still to be
//! filled in. A program in generic mode, as on a VLAN, must not unwrap that (see
//! `velstra_common::may_unwrap`). While a card has a native program its
//! driver asks the host for finished frames and drops every other. So
//! [`PROGRAM`], which lets everything pass, is attached to the card. The kernel
//! takes it only before the program above, which is why this belongs to the order
//! of the hooks.
//!
//! Where that does not work, the data plane goes on refusing such packets.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail};
use aya::programs::{Xdp, XdpMode, xdp::XdpLink};
use log::{info, warn};

use super::{Hooks, above, is_bond, linked, uppers};
use crate::{
    firewall::{InterfaceLink, attach_to_card},
    link_index::{if_nametoindex, xdp_programs},
    persist::{LinkRole, XdpModeName, detach_pinned, pinned_device},
    xdp_devices::{
        self,
        checksums::{Open, Source, UnderlayChecksums, unwraps_all},
    },
};

pub const PROGRAM: &str = "velstra_card";

#[derive(Default)]
pub struct Cards {
    /// Our program on each card.
    links: BTreeMap<String, InterfaceLink<XdpLink>>,
    /// Cards with a native program of somebody else, which does as well.
    foreign: BTreeMap<String, u32>,
    refused: BTreeMap<String, Refusal>,
    /// What is wrong with each interface with a tunnel.
    warnings: BTreeMap<String, String>,
}

/// Why a card has no program.
struct Refusal {
    reason: String,
    /// The hooks above it at that time. They are taken off for it only once.
    above: Vec<String>,
    /// The driver said no, so it does not matter what is above.
    is_final: bool,
}

impl Cards {
    pub fn links(&self) -> impl Iterator<Item = &InterfaceLink<XdpLink>> {
        self.links.values()
    }

    pub fn links_mut(&mut self) -> impl Iterator<Item = &mut InterfaceLink<XdpLink>> {
        self.links.values_mut()
    }

    /// What there is to say about the tunnels over `iface`, for the `hooks` query.
    pub fn warning(&self, iface: &str) -> Option<&str> {
        self.warnings.get(iface).map(String::as_str)
    }

    fn refusal(&self, card: &str) -> Option<&str> {
        self.refused
            .get(card)
            .map(|refusal| refusal.reason.as_str())
    }

    fn covered(&self) -> BTreeSet<u32> {
        let own = self.links.values().map(InterfaceLink::ifindex);
        own.chain(self.foreign.values().copied()).collect()
    }
}

impl Hooks<'_> {
    /// Give every card that needs it the program, and take it off the others.
    pub fn cover_cards(&mut self) {
        let wanted = match self.cards_to_cover() {
            Ok(wanted) => wanted,
            Err(error) => {
                warn!("looking for the cards below tunnels: {error:#}");
                return;
            }
        };
        let cards = &mut self.order.cards;
        cards.refused.retain(|card, _| wanted.contains(card));
        cards.foreign.retain(|card, _| wanted.contains(card));
        let unused: Vec<String> = (cards.links.iter())
            .filter(|(card, link)| !wanted.contains(*card) || !link.is_current(card))
            .map(|(card, _)| card.clone())
            .collect();
        for card in unused {
            self.uncover(&card);
        }
        for card in &wanted {
            self.cover(card);
        }
        self.tell_devices();
        self.warn_about_tunnels();
    }

    fn warn_about_tunnels(&mut self) {
        let mut warnings = BTreeMap::new();
        for iface in (self.tunnels.iter()).filter(|iface| self.links.contains_key(*iface)) {
            if self.guests.contains(iface) {
                warnings.insert(iface.clone(), of_a_tenant(iface));
                continue;
            }
            let open = match xdp_devices::lock(self.devices).open_checksums(iface) {
                Ok(open) if open.is_empty() => continue,
                Ok(open) => open,
                Err(error) => {
                    log::debug!("looking below {iface}: {error}");
                    continue;
                }
            };
            let reasons: Vec<String> = (open.iter())
                .map(|(device, source)| self.why_open(iface, device, *source))
                .collect();
            let reasons = reasons.join("; ");
            let underlay = xdp_devices::lock(self.devices).underlay(iface);
            warnings.insert(iface.clone(), about(iface, &open, underlay, &reasons));
        }
        for (iface, warning) in &warnings {
            if self.order.cards.warning(iface) != Some(warning) {
                warn!("{warning}");
            }
        }
        self.order.cards.warnings = warnings;
    }

    fn why_open(&self, iface: &str, device: &str, source: Source) -> String {
        if source == Source::Virtual {
            return format!("{device} is a virtual device");
        }
        if source == Source::Judging {
            return format!(
                "{device} leaves checksums open that it cannot judge, `ethtool -K {device} rx off` \
                 ends that"
            );
        }
        if source == Source::Merging {
            return format!(
                "{device} merges the datagrams it receives, turn rx-udp-gro-forwarding off there"
            );
        }
        if let Some(reason) = self.order.cards.refusal(device) {
            return format!("{device} takes no program: {reason}");
        }
        if device == iface || self.configured.contains(device) {
            return format!("{device} does not have its hook in native mode");
        }
        format!("{device} has no program yet")
    }

    /// Before an interface that has no hook gets one in generic mode for certain:
    /// then nothing has to come off for the card below it.
    pub(super) fn cover_cards_first(&mut self, iface: &str) -> Result<()> {
        let is_vlan = xdp_devices::is_vlan(iface).unwrap_or(false);
        if !is_vlan || !self.tunnels.contains(iface) || self.is_hooked(iface) {
            return Ok(());
        }
        for card in self.cards_below(iface)? {
            self.cover(&card);
        }
        self.tell_devices();
        Ok(())
    }

    /// Make room for a hook on `iface`: the kernel wants no program on it, nor on
    /// the members of a bond for one in native mode. The bond may still have the
    /// generic one of an earlier agent, which goes on relying on those below it.
    pub(super) fn uncover_for(&mut self, iface: &str, modes: &[XdpMode]) -> Result<()> {
        let mut cards = BTreeSet::from([iface.to_owned()]);
        let is_native = modes.contains(&XdpMode::Driver) && !self.takes_over_generic(iface)?;
        if is_native && is_bond(iface) {
            cards.extend(linked(iface, "lower_")?);
        }
        for card in cards {
            if self.order.cards.links.contains_key(&card) || self.card_pin(&card).is_some() {
                self.uncover(&card);
            }
        }
        Ok(())
    }

    fn takes_over_generic(&self, iface: &str) -> Result<bool> {
        let index = if_nametoindex(iface)?;
        let pins = match self.persist {
            Some(persist) => persist.xdp_pins(iface)?,
            None => Vec::new(),
        };
        Ok(pins.iter().any(|(mode, pin)| {
            matches!(mode, XdpModeName::Skb) && pinned_device(pin).is_ok_and(|on| on == index)
        }))
    }

    fn cards_to_cover(&self) -> Result<BTreeSet<String>> {
        let mut found = BTreeSet::new();
        for iface in &self.tunnels {
            let generic = (self.attached.iter())
                .any(|(name, mode)| name == iface && matches!(mode, XdpMode::Skb));
            if generic && self.links.contains_key(iface) {
                found.extend(self.cards_below(iface)?);
            }
        }
        Ok(found)
    }

    /// Those that are to have a hook of their own are left alone.
    fn cards_below(&self, iface: &str) -> Result<BTreeSet<String>> {
        let mut cards = xdp_devices::lock(self.devices).cards_below(iface)?;
        cards.retain(|card| card != iface && !self.configured.contains(card));
        Ok(cards)
    }

    fn cover(&mut self, card: &str) {
        if self.order.cards.links.contains_key(card) {
            return;
        }
        let above = match above(card, &|name| self.is_hooked(name), &uppers) {
            Ok(above) => above,
            Err(error) => {
                warn!("{card}: {error:#}");
                return;
            }
        };
        match self.try_to_cover(card, &above) {
            Ok(()) => {
                self.order.cards.refused.remove(card);
            }
            Err(error) => self.refuse(card, above, &error),
        }
    }

    fn refuse(&mut self, card: &str, above: Vec<String>, error: &anyhow::Error) {
        let cards = &mut self.order.cards;
        cards.foreign.remove(card);
        if cards.refused.get(card).is_some_and(|known| known.is_final) {
            return;
        }
        let refusal = Refusal {
            reason: format!("{error:#}"),
            above,
            is_final: is_from_the_driver(error),
        };
        if cards.refusal(card) != Some(&refusal.reason) {
            warn!(
                "{card} gets no program for the tunnel above it: {}",
                refusal.reason
            );
        }
        cards.refused.insert(card.to_owned(), refusal);
    }

    fn try_to_cover(&mut self, card: &str, above: &[String]) -> Result<()> {
        if let Some(reason) = crate::native_xdp::unfit(card) {
            bail!("{reason}");
        }
        if self.card_pin(card).is_none() {
            let there = xdp_programs(card)?;
            if there.native != 0 {
                let known = self
                    .order
                    .cards
                    .foreign
                    .insert(card.to_owned(), { if_nametoindex(card)? });
                if known.is_none() {
                    info!("{card} has a native program of somebody else; leaving it there");
                }
                return Ok(());
            }
            self.order.cards.foreign.remove(card);
            if there.generic != 0 {
                bail!("it has another program, in generic mode");
            }
        }
        let refused = match self.attach_card(card) {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        let tried = (self.order.cards.refused.get(card))
            .is_some_and(|before| before.is_final || before.above == above);
        if above.is_empty() || tried {
            return Err(refused);
        }
        info!(
            "{card}: attaching below {}; what they receive is dropped meanwhile",
            above.join(", ")
        );
        self.attach_with_those_above_off(
            above,
            above,
            |hooks| hooks.attach_card(card),
            |hooks| {
                hooks.uncover(card);
                Ok(())
            },
        )
    }

    fn attach_card(&mut self, card: &str) -> Result<()> {
        let program: &mut Xdp = self
            .ebpf
            .program_mut(PROGRAM)
            .ok_or_else(|| anyhow!("eBPF object has no `{PROGRAM}` program"))?
            .try_into()?;
        if program.fd().is_err() {
            program
                .load()
                .with_context(|| format!("loading {PROGRAM}"))?;
        }
        let link = attach_to_card(program, card, self.persist)?;
        info!("{card}: only frames with finished checksums from now on, for the tunnel above");
        self.order.cards.links.insert(card.to_owned(), link);
        self.tell_devices();
        Ok(())
    }

    fn uncover(&mut self, card: &str) {
        let link = self.order.cards.links.remove(card);
        // First: from here on nothing vouches for what the card receives.
        self.tell_devices();
        let index = (link.as_ref().map(InterfaceLink::ifindex)).or(if_nametoindex(card).ok());
        if let (Some(pin), Some(index)) = (self.card_pin(card), index)
            && let Err(error) = detach_pinned(&pin, index)
        {
            warn!("{card}: {error:#}");
        }
        drop(link);
        info!("{card}: taking the program for the tunnel off");
    }

    fn card_pin(&self, card: &str) -> Option<std::path::PathBuf> {
        let pin = self.persist?.link_path(LinkRole::Card, card);
        pin.exists().then_some(pin)
    }

    pub(super) fn tell_devices(&self) {
        let covered = self.order.cards.covered();
        // What the operator says about the underlay is not about a guest.
        let underlays = (self.tunnels.difference(&self.guests)).cloned().collect();
        let has_tunnels = !self.tunnels.is_empty();
        let told = xdp_devices::lock(self.devices).cover(covered, has_tunnels, underlays);
        if let Err(error) = told {
            warn!("{error:#}");
        }
    }
}

fn of_a_tenant(iface: &str) -> String {
    format!(
        "tunnel packets that arrive on {iface} are not unwrapped, because the configuration gives \
         it a `vni` or a guest. Tunnels need an interface without either, for example a VLAN on \
         the same card"
    )
}

/// What it means that packets from a tunnel over `iface` may lack a checksum.
fn about(iface: &str, open: &Open, underlay: UnderlayChecksums, reasons: &str) -> String {
    if unwraps_all(open, underlay) {
        return format!(
            "tunnel packets that arrive on {iface} are unwrapped for every port, because \
             `--underlay-checksums finished` says that they have finished checksums. The agent \
             does not check that, and cannot: {reasons}"
        );
    }
    let mut text = format!(
        "tunnel packets that arrive on {iface} reach veth ports only, the others are dropped \
         (overlay_drop_checksum), because they may lack a checksum: {reasons}"
    );
    if unwraps_all(open, UnderlayChecksums::Finished) {
        text.push_str(
            ". Multihoming and ports that are no veth need them. If every sender on this underlay \
             finishes its checksums, say so with `--underlay-checksums finished`",
        );
    }
    text
}

/// Before it asks the driver, the kernel looks for other programs on the card and
/// above it.
fn is_from_the_driver(error: &anyhow::Error) -> bool {
    let codes = (error.chain())
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .filter_map(std::io::Error::raw_os_error);
    codes
        .into_iter()
        .any(|code| matches!(code, libc::EOPNOTSUPP | libc::EINVAL))
}

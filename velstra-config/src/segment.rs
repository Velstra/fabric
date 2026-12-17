//! EVPN multihoming on this node: which tenant interfaces attach to an Ethernet
//! Segment (RFC 7432 §8), and the designated-forwarder and split-horizon state
//! the datapath enforces on them.
//!
//! ```toml
//! [[interface]]
//! name = "bond0"
//! policy = 0
//! vni = 10100
//! esi = "03:02:00:5e:00:00:01:00:00:01"
//!
//! [[ethernet_segment]]
//! esi = "03:02:00:5e:00:00:01:00:00:01"
//! peers = ["10.0.0.2"]     # the other VTEPs on the segment (split horizon)
//! non_df_vnis = [10101]    # VNIs another VTEP is the designated forwarder for
//! ```
//!
//! The two lists are what Wren's `monitor evpn` feed reports as `es … peer` and
//! `df … role non-df` lines; a fabric controller derives them, an appliance can
//! copy them from its own Wren. On an attachment the datapath then keeps
//! broadcast, unknown-unicast and multicast traffic from the overlay off the
//! segment when a peer sent it (the peer already delivered it there) or when
//! this host is not the DF for the attachment's VNI. Traffic from local ports
//! is never filtered.

use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use velstra_common::MAX_ES_PEERS;

/// One Ethernet Segment this host is attached to (`[[ethernet_segment]]`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EthernetSegmentCfg {
    /// The segment's identifier: ten colon-separated hex octets of ESI type 0
    /// to 5, as Wren's `[[bgp.evpn.segment]]` spells it.
    pub esi: String,
    /// The other VTEPs (IPv4) attached to the segment. Broadcast, unknown-unicast
    /// and multicast traffic one of them sent into the overlay is not delivered
    /// onto the segment again here: the sender already delivered it there.
    #[serde(default)]
    pub peers: Vec<String>,
    /// The VNIs for which another VTEP on the segment is the designated
    /// forwarder. In these, overlay BUM traffic is not delivered onto the
    /// segment by this host. Every other VNI on it, this host forwards.
    #[serde(default)]
    pub non_df_vnis: Vec<u32>,
    /// MACs behind this segment that are delivered straight to the
    /// attachment (`[[ethernet_segment.mac]]`). On an all-active segment a
    /// remote host may send a MAC's unicast to any PE of the alias set, not
    /// only the one that advertised it. A PE that only bridged it would have
    /// learned the MAC on its underlay port from the CE's own flooded traffic
    /// and drop the frame there. The pin delivers it to the CE instead.
    #[serde(default, rename = "mac")]
    pub macs: Vec<EsMacCfg>,
}

/// One MAC pinned to an Ethernet Segment's attachment (`[[ethernet_segment.mac]]`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EsMacCfg {
    /// The VNI the MAC lives in; an attachment of the segment must carry it.
    pub vni: u32,
    /// The CE-side unicast MAC.
    pub mac: String,
}

/// A pinned MAC as the agent programs it: `LOCAL_PORTS[(vni, mac)]` is the
/// attachment's ifindex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEsPin {
    /// The attachment the MAC is delivered to.
    pub iface: String,
    pub vni: u32,
    pub mac: [u8; 6],
}

/// One segment attachment as the datapath enforces it (`ES_PORTS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEsPort {
    /// The attached interface (resolved to an ifindex at load time).
    pub iface: String,
    pub esi: [u8; 10],
    /// The attachment's VNI.
    pub vni: u32,
    /// Another VTEP is the designated forwarder for `(esi, vni)`.
    pub non_df: bool,
    /// The other VTEPs on the segment, network-order octets.
    pub peers: Vec<[u8; 4]>,
}

/// Parse and validate an ESI the way Wren's configuration check does: ten
/// two-digit hex octets, a type octet of 0 to 5, and neither of the reserved
/// values (all-zero means single-homed, all-ones is MAX-ESI).
pub fn parse_esi(s: &str) -> Result<[u8; 10]> {
    let mut esi = [0u8; 10];
    let mut parts = s.split(':');
    for slot in &mut esi {
        let part = parts
            .next()
            .with_context(|| format!("esi {s:?}: expected ten octets"))?;
        ensure!(
            part.len() == 2 && part.bytes().all(|c| c.is_ascii_hexdigit()),
            "esi {s:?}: {part:?} is not a two-digit hex octet"
        );
        *slot = u8::from_str_radix(part, 16)?;
    }
    ensure!(
        parts.next().is_none(),
        "esi {s:?}: expected ten octets, got more"
    );
    ensure!(
        esi[0] <= 5,
        "esi {s:?}: type {} is not one RFC 7432 defines (0 to 5)",
        esi[0]
    );
    ensure!(esi != [0; 10] && esi != [0xff; 10], "esi {s:?} is reserved");
    Ok(esi)
}

/// The colon-hex form of `esi`, as [`parse_esi`] reads it back.
pub fn fmt_esi(esi: &[u8; 10]) -> String {
    esi.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// What [`resolve_segments`] needs to know about one resolved interface.
pub(crate) struct Attachment<'a> {
    pub name: &'a str,
    pub vni: u32,
    pub esi: Option<&'a str>,
}

/// Validate `[[ethernet_segment]]` against the interfaces that name a segment
/// and produce one [`ResolvedEsPort`] per attachment.
///
/// `local_vtep` is this host's VXLAN/Geneve VTEP, `None` when it has no
/// `[overlay]`. The filters key on a source VTEP, which only that overlay
/// carries, so segments without it are refused rather than accepted and inert.
pub(crate) fn resolve_segments(
    segments: &[EthernetSegmentCfg],
    attachments: &[Attachment<'_>],
    local_vtep: Option<[u8; 4]>,
) -> Result<Vec<ResolvedEsPort>> {
    let attached: Vec<&Attachment<'_>> = attachments.iter().filter(|a| a.esi.is_some()).collect();
    if segments.is_empty() && attached.is_empty() {
        return Ok(Vec::new());
    }
    let Some(local_vtep) = local_vtep else {
        bail!(
            "ethernet segments need a VXLAN or Geneve `[overlay]`: the datapath filters \
             by source VTEP, which an SRv6 or overlay-less host does not have"
        );
    };

    // (esi, declaration, peers), in declaration order.
    type Declared<'s> = ([u8; 10], &'s EthernetSegmentCfg, Vec<[u8; 4]>);
    let mut resolved: Vec<Declared<'_>> = Vec::new();
    for seg in segments {
        let esi = parse_esi(&seg.esi).context("[[ethernet_segment]]")?;
        ensure!(
            !resolved.iter().any(|(e, _, _)| *e == esi),
            "ethernet segment {} is declared twice",
            seg.esi
        );
        let peers = resolve_peers(seg, local_vtep)?;
        for (i, vni) in seg.non_df_vnis.iter().enumerate() {
            ensure!(
                (1..=0xFF_FFFF).contains(vni),
                "ethernet segment {}: non_df_vnis {vni} is not a 24-bit VNI",
                seg.esi
            );
            ensure!(
                !seg.non_df_vnis[..i].contains(vni),
                "ethernet segment {}: non_df_vnis lists {vni} twice",
                seg.esi
            );
        }
        resolved.push((esi, seg, peers));
    }

    let mut ports = Vec::with_capacity(attached.len());
    for a in attached {
        let text = a.esi.unwrap_or_default();
        let esi = parse_esi(text).with_context(|| format!("interface {:?}", a.name))?;
        let Some((_, seg, peers)) = resolved.iter().find(|(e, _, _)| *e == esi) else {
            bail!(
                "interface {:?} names ethernet segment {text}, which no [[ethernet_segment]] declares",
                a.name
            );
        };
        ensure!(
            a.vni != 0,
            "interface {:?} attaches to ethernet segment {text} but is not on a tenant segment (vni 0)",
            a.name
        );
        ports.push(ResolvedEsPort {
            iface: a.name.to_string(),
            esi,
            vni: a.vni,
            non_df: seg.non_df_vnis.contains(&a.vni),
            peers: peers.clone(),
        });
    }

    for (esi, seg, _) in &resolved {
        ensure!(
            ports.iter().any(|p| p.esi == *esi),
            "ethernet segment {} is declared but no interface attaches to it",
            seg.esi
        );
        for vni in &seg.non_df_vnis {
            ensure!(
                ports.iter().any(|p| p.esi == *esi && p.vni == *vni),
                "ethernet segment {}: non_df_vnis lists {vni}, which no attached interface carries",
                seg.esi
            );
        }
    }
    Ok(ports)
}

/// Resolve every segment's `[[ethernet_segment.mac]]` pins against the
/// attachments [`resolve_segments`] produced: each names a VNI exactly one
/// attachment of its segment carries, and a `(vni, mac)` is pinned once.
pub(crate) fn resolve_pins(
    segments: &[EthernetSegmentCfg],
    ports: &[ResolvedEsPort],
) -> Result<Vec<ResolvedEsPin>> {
    let mut pins: Vec<ResolvedEsPin> = Vec::new();
    for seg in segments {
        if seg.macs.is_empty() {
            continue;
        }
        let esi = parse_esi(&seg.esi).context("[[ethernet_segment]]")?;
        for pin in &seg.macs {
            let mac = velstra_common::parse_mac(&pin.mac).map_err(|e| {
                anyhow::anyhow!("ethernet segment {}: mac {:?}: {e}", seg.esi, pin.mac)
            })?;
            ensure!(
                mac[0] & 1 == 0 && mac != [0; 6],
                "ethernet segment {}: mac {} is not a unicast address",
                seg.esi,
                pin.mac
            );
            let carriers: Vec<&ResolvedEsPort> = ports
                .iter()
                .filter(|p| p.esi == esi && p.vni == pin.vni)
                .collect();
            let [port] = carriers.as_slice() else {
                bail!(
                    "ethernet segment {}: mac {} in vni {} needs exactly one attached interface \
                     carrying that vni, found {}",
                    seg.esi,
                    pin.mac,
                    pin.vni,
                    carriers.len()
                );
            };
            ensure!(
                !pins.iter().any(|p| p.vni == pin.vni && p.mac == mac),
                "mac {} in vni {} is pinned twice",
                pin.mac,
                pin.vni
            );
            pins.push(ResolvedEsPin {
                iface: port.iface.clone(),
                vni: pin.vni,
                mac,
            });
        }
    }
    Ok(pins)
}

fn resolve_peers(seg: &EthernetSegmentCfg, local_vtep: [u8; 4]) -> Result<Vec<[u8; 4]>> {
    ensure!(
        seg.peers.len() <= MAX_ES_PEERS,
        "ethernet segment {}: {} peers, at most {MAX_ES_PEERS} fit",
        seg.esi,
        seg.peers.len()
    );
    let mut peers: Vec<[u8; 4]> = Vec::with_capacity(seg.peers.len());
    for text in &seg.peers {
        let ip: Ipv4Addr = text.parse().with_context(|| {
            format!(
                "ethernet segment {}: peer {text:?} is not an IPv4 VTEP",
                seg.esi
            )
        })?;
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            "ethernet segment {}: peer {ip} is not a unicast VTEP",
            seg.esi
        );
        ensure!(
            ip.octets() != local_vtep,
            "ethernet segment {}: peer {ip} is this host's own VTEP",
            seg.esi
        );
        ensure!(
            !peers.contains(&ip.octets()),
            "ethernet segment {}: peer {ip} is listed twice",
            seg.esi
        );
        peers.push(ip.octets());
    }
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESI: &str = "03:02:00:5e:00:00:01:00:00:01";
    const VTEP: [u8; 4] = [10, 0, 0, 1];

    fn seg(peers: &[&str], non_df_vnis: &[u32]) -> EthernetSegmentCfg {
        EthernetSegmentCfg {
            esi: ESI.into(),
            peers: peers.iter().map(|p| p.to_string()).collect(),
            non_df_vnis: non_df_vnis.to_vec(),
            macs: Vec::new(),
        }
    }

    fn pinned(pins: &[(u32, &str)]) -> EthernetSegmentCfg {
        EthernetSegmentCfg {
            macs: pins
                .iter()
                .map(|(vni, mac)| EsMacCfg {
                    vni: *vni,
                    mac: mac.to_string(),
                })
                .collect(),
            ..seg(&["10.0.0.2"], &[])
        }
    }

    fn pins_for(segment: EthernetSegmentCfg) -> Result<Vec<ResolvedEsPin>> {
        let segments = [segment];
        let ports = resolve_segments(
            &segments,
            &[port("bond0", 100, Some(ESI)), port("bond1", 101, Some(ESI))],
            Some(VTEP),
        )?;
        resolve_pins(&segments, &ports)
    }

    #[test]
    fn pins_a_mac_to_the_attachment_carrying_its_vni() {
        let pins = pins_for(pinned(&[(101, "02:00:00:00:00:0c")])).unwrap();
        assert_eq!(
            pins,
            vec![ResolvedEsPin {
                iface: "bond1".into(),
                vni: 101,
                mac: [2, 0, 0, 0, 0, 0x0c],
            }]
        );
        assert!(pins_for(pinned(&[])).unwrap().is_empty());
    }

    #[test]
    fn refuses_a_pin_without_one_carrier_or_twice() {
        for (pins, want) in [
            (vec![(102, "02:00:00:00:00:0c")], "found 0"),
            (vec![(100, "01:00:5e:00:00:01")], "unicast"),
            (vec![(100, "00:00:00:00:00:00")], "unicast"),
            (vec![(100, "nope")], "mac"),
            (
                vec![(100, "02:00:00:00:00:0c"), (100, "02:00:00:00:00:0c")],
                "pinned twice",
            ),
        ] {
            let e = format!("{:#}", pins_for(pinned(&pins)).expect_err("refused"));
            assert!(e.contains(want), "{pins:?}: {e}");
        }
        let segments = [pinned(&[(100, "02:00:00:00:00:0c")])];
        let ports = resolve_segments(
            &segments,
            &[port("bond0", 100, Some(ESI)), port("bond2", 100, Some(ESI))],
            Some(VTEP),
        )
        .unwrap();
        let e = format!(
            "{:#}",
            resolve_pins(&segments, &ports).expect_err("ambiguous")
        );
        assert!(e.contains("found 2"), "{e}");
    }

    #[test]
    fn a_pin_parses_from_toml() {
        let seg: EthernetSegmentCfg = toml::from_str(
            r#"
            esi = "03:02:00:5e:00:00:01:00:00:01"
            [[mac]]
            vni = 100
            mac = "02:00:00:00:00:0c"
            "#,
        )
        .unwrap();
        assert_eq!(seg.macs.len(), 1);
        assert!(
            toml::from_str::<EthernetSegmentCfg>(
                r#"
                esi = "03:02:00:5e:00:00:01:00:00:01"
                [[mac]]
                vni = 100
                mac = "02:00:00:00:00:0c"
                port = "bond0"
                "#
            )
            .is_err(),
            "unknown pin field"
        );
    }

    fn port<'a>(name: &'a str, vni: u32, esi: Option<&'a str>) -> Attachment<'a> {
        Attachment { name, vni, esi }
    }

    fn err(
        segments: &[EthernetSegmentCfg],
        attachments: &[Attachment<'_>],
        local: Option<[u8; 4]>,
    ) -> String {
        format!(
            "{:#}",
            resolve_segments(segments, attachments, local).expect_err("should be refused")
        )
    }

    #[test]
    fn parses_valid_esis_and_refuses_reserved_or_malformed_ones() {
        assert_eq!(parse_esi(ESI).unwrap()[9], 1);
        assert_eq!(fmt_esi(&parse_esi(ESI).unwrap()), ESI);
        assert!(parse_esi("00:00:00:00:00:00:00:00:00:01").is_ok());
        for bad in [
            "00:00:00:00:00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff",
            "06:02:00:5e:00:00:01:00:00:01",
            "03:02:00:5e:00:00:01:00:00",
            "03:02:00:5e:00:00:01:00:00:01:02",
            "03:02:00:5e:00:00:01:00:00:1",
            "03:02:00:5e:00:00:01:00:00:zz",
            "+3:02:00:5e:00:00:01:00:00:01",
            "",
        ] {
            assert!(parse_esi(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resolves_one_port_per_attachment_with_its_vni_role() {
        let segments = [seg(&["10.0.0.2", "10.0.0.3"], &[101])];
        let ports = resolve_segments(
            &segments,
            &[
                port("bond0", 100, Some(ESI)),
                port("bond1", 101, Some(ESI)),
                port("tap0", 100, None),
            ],
            Some(VTEP),
        )
        .unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].iface, "bond0");
        assert!(!ports[0].non_df, "DF in vni 100");
        assert!(ports[1].non_df, "not the DF in vni 101");
        assert_eq!(ports[1].peers, vec![[10, 0, 0, 2], [10, 0, 0, 3]]);
        assert_eq!(ports[0].esi, parse_esi(ESI).unwrap());
    }

    #[test]
    fn no_segments_and_no_attachments_needs_no_overlay() {
        assert!(
            resolve_segments(&[], &[port("tap0", 100, None)], None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn refuses_segments_without_a_vxlan_overlay() {
        let e = err(&[seg(&[], &[])], &[port("bond0", 100, Some(ESI))], None);
        assert!(e.contains("[overlay]"), "{e}");
    }

    #[test]
    fn refuses_inconsistent_segments() {
        let ok_port = [port("bond0", 100, Some(ESI))];
        let cases: Vec<(Vec<EthernetSegmentCfg>, Vec<Attachment<'_>>, &str)> = vec![
            (
                vec![seg(&[], &[]), seg(&[], &[])],
                vec![port("bond0", 100, Some(ESI))],
                "declared twice",
            ),
            (
                vec![],
                vec![port("bond0", 100, Some(ESI))],
                "no [[ethernet_segment]]",
            ),
            (
                vec![seg(&[], &[])],
                vec![port("tap0", 100, None)],
                "no interface attaches",
            ),
            (
                vec![seg(&[], &[])],
                vec![port("bond0", 0, Some(ESI))],
                "vni 0",
            ),
            (
                vec![seg(&[], &[200])],
                vec![port("bond0", 100, Some(ESI))],
                "no attached interface",
            ),
            (
                vec![seg(&[], &[0])],
                vec![port("bond0", 100, Some(ESI))],
                "24-bit",
            ),
            (
                vec![seg(&[], &[100, 100])],
                vec![port("bond0", 100, Some(ESI))],
                "twice",
            ),
            (
                vec![seg(&["10.0.0.1"], &[])],
                vec![port("bond0", 100, Some(ESI))],
                "own VTEP",
            ),
            (
                vec![seg(&["10.0.0.2", "10.0.0.2"], &[])],
                vec![port("bond0", 100, Some(ESI))],
                "listed twice",
            ),
            (
                vec![seg(&["fd00::2"], &[])],
                vec![port("bond0", 100, Some(ESI))],
                "IPv4",
            ),
            (
                vec![seg(&["224.0.0.1"], &[])],
                vec![port("bond0", 100, Some(ESI))],
                "unicast",
            ),
            (
                vec![seg(&[], &[])],
                vec![port("bond0", 100, Some("03:02:00:5e:00:00:01:00:00:02"))],
                "no [[ethernet_segment]]",
            ),
        ];
        for (segments, attachments, want) in cases {
            let e = err(&segments, &attachments, Some(VTEP));
            assert!(e.contains(want), "want {want:?}, got {e}");
        }
        let too_many: Vec<String> = (2..=(MAX_ES_PEERS as u8 + 2))
            .map(|i| format!("10.0.0.{i}"))
            .collect();
        let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
        let e = err(&[seg(&too_many, &[])], &ok_port, Some(VTEP));
        assert!(e.contains("at most"), "{e}");
    }
}

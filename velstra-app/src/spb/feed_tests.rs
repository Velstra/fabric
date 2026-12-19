use super::*;

fn mac(s: &str) -> Mac {
    parse_mac(s).unwrap()
}

fn ports(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

const A: &str = "02:00:5e:00:00:01";
const B: &str = "02:00:5e:00:00:02";
const C: &str = "02:00:5e:00:00:03";

/// Every install and withdrawal form wren prints, as it prints it (lines of
/// wren's four-bridge smoke expectation for bridge a).
#[test]
fn every_line_form_parses() {
    let cases: Vec<(String, Line)> = vec![
        (
            format!("+ spb local system-id {A} sp-source-id 0x00001 mt 0"),
            Line::Local(Local {
                system_id: mac(A),
                sp_source_id: 1,
                mt: 0,
            }),
        ),
        (
            format!("+ spb port ab neighbor {B}"),
            Line::PortUp {
                port: "ab".into(),
                neighbor: mac(B),
            },
        ),
        ("- spb port ab".into(), Line::PortDown { port: "ab".into() }),
        (
            format!("+ spb unicast bvid 4051 mac {C} port ab nexthop {B} owner {C}"),
            Line::Unicast {
                vid: 4051,
                mac: mac(C),
                hop: Hop {
                    port: "ab".into(),
                    next_hop: mac(B),
                    owner: mac(C),
                },
            },
        ),
        (
            format!("- spb unicast bvid 4051 mac {C}"),
            Line::UnicastGone {
                vid: 4051,
                mac: mac(C),
            },
        ),
        (
            format!(
                "+ spb mcast bvid 4051 isid 10000 source {A} da 03:00:01:00:27:10 spsrc 0x00001 in local out ab,ad local no"
            ),
            Line::Mcast {
                key: McKey {
                    bvid: 4051,
                    isid: 10000,
                    source: mac(A),
                },
                tree: McTree {
                    da: mac("03:00:01:00:27:10"),
                    sp_source_id: 1,
                    incoming: None,
                    outgoing: ports(&["ab", "ad"]),
                    local: false,
                },
            },
        ),
        (
            format!(
                "+ spb mcast bvid 4051 isid 10000 source {C} da 03:00:03:00:27:10 spsrc 0x00003 in ab out - local yes"
            ),
            Line::Mcast {
                key: McKey {
                    bvid: 4051,
                    isid: 10000,
                    source: mac(C),
                },
                tree: McTree {
                    da: mac("03:00:03:00:27:10"),
                    sp_source_id: 3,
                    incoming: Some("ab".into()),
                    outgoing: BTreeSet::new(),
                    local: true,
                },
            },
        ),
        (
            format!("- spb mcast bvid 4051 isid 10000 source {C}"),
            Line::McastGone {
                key: McKey {
                    bvid: 4051,
                    isid: 10000,
                    source: mac(C),
                },
            },
        ),
        (
            format!("+ spb spvid 102 base 100 source {B} in ab out ad"),
            Line::Spvid {
                spvid: 102,
                tree: SpvidTree {
                    base_vid: 100,
                    source: mac(B),
                    incoming: Some("ab".into()),
                    outgoing: ports(&["ad"]),
                },
            },
        ),
        ("- spb spvid 102".into(), Line::SpvidGone { spvid: 102 }),
        (
            format!(
                "+ spb spbv-mcast spvid 101 group 01:00:5e:00:00:01 base 100 source {A} in local out ab local no"
            ),
            Line::SpbvMcast {
                spvid: 101,
                group: mac("01:00:5e:00:00:01"),
                tree: SpbvMcTree {
                    base_vid: 100,
                    source: mac(A),
                    incoming: None,
                    outgoing: ports(&["ab"]),
                    local: false,
                },
            },
        ),
        (
            "- spb spbv-mcast spvid 101 group 01:00:5e:00:00:01".into(),
            Line::SpbvMcastGone {
                spvid: 101,
                group: mac("01:00:5e:00:00:01"),
            },
        ),
        (
            format!(
                "+ spb spbv-unicast vid 100 mac 00:00:5e:00:53:03 port ab nexthop {B} owner {C}"
            ),
            Line::SpbvUnicast {
                vid: 100,
                mac: mac("00:00:5e:00:53:03"),
                hop: Hop {
                    port: "ab".into(),
                    next_hop: mac(B),
                    owner: mac(C),
                },
            },
        ),
        (
            "- spb spbv-unicast vid 100 mac 00:00:5e:00:53:03".into(),
            Line::SpbvUnicastGone {
                vid: 100,
                mac: mac("00:00:5e:00:53:03"),
            },
        ),
        ("% end-of-dump".into(), Line::EndOfDump),
    ];
    for (text, want) in cases {
        assert_eq!(parse_line(&text), Ok(want), "{text}");
        // Wren separates with single spaces; tolerate any whitespace run.
        let spaced = text.replace(' ', "  \t");
        assert!(parse_line(&spaced).is_ok(), "{spaced}");
    }
}

#[test]
fn malformed_lines_are_refused_with_a_reason_and_never_panic() {
    let bad = [
        "",
        "%",
        "% end-of-dump extra",
        "error: spb is not enabled",
        "+ evpn vni 1 mac 02:00:00:00:00:01 vtep 10.0.0.1",
        "* spb port ab neighbor 02:00:5e:00:00:02",
        "+ spb",
        "+ spb bogus 1",
        "- spb local",
        "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 1 mt 0",
        "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x100000 mt 0",
        "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x mt 0",
        "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x00001 mt 4096",
        "+ spb local system-id 02:00:5e:00:00:0 sp-source-id 0x00001 mt 0",
        "+ spb port ab",
        "+ spb port local neighbor 02:00:5e:00:00:02",
        "+ spb port ab neighbor 02:00:5e:00:00:02 extra",
        "- spb port",
        "+ spb unicast bvid 0 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
        "+ spb unicast bvid 4095 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
        "+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02",
        "+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 owner 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02",
        "+ spb unicast vid 4051 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
        "- spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ab",
        "+ spb mcast bvid 4051 isid 0 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out ab local no",
        "+ spb mcast bvid 4051 isid 16777216 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out ab local no",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 02:00:01:00:27:10 spsrc 0x00001 in local out ab local no",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out ab,ab local no",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out ab, local no",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out ab local maybe",
        "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in - out ab local no",
        "+ spb spvid 4095 base 100 source 02:00:5e:00:00:02 in ab out ad",
        "+ spb spvid 102 base 100 source 02:00:5e:00:00:02 in ab",
        "- spb spvid",
        "- spb spvid 102 base 100",
        "+ spb spbv-mcast spvid 101 group 01:00:5e:00:00:01 base 100 source 02:00:5e:00:00:01 in local out ab",
        "+ spb spbv-unicast vid 100 mac 00:00:5e:00:53:03 port a/b nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
        "+ spb spbv-unicast vid 100 mac 00:00:5e:00:53:03 port averyveryverylongname nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03",
    ];
    for line in bad {
        let err = parse_line(line).expect_err(line);
        assert!(!err.is_empty(), "{line}");
    }
    // A sweep of every prefix of a long valid line: none panics, and only the
    // whole line parses.
    let full = "+ spb spbv-mcast spvid 101 group 01:00:5e:00:00:01 base 100 source 02:00:5e:00:00:01 in local out ab local no";
    for end in 0..full.len() {
        if full.is_char_boundary(end) {
            let _ = parse_line(&full[..end]);
        }
    }
    assert!(parse_line(full).is_ok());
}

fn feed(store: &mut Store, lines: &[String]) -> bool {
    let mut changed = false;
    for line in lines {
        changed |= store.apply(parse_line(line).unwrap());
    }
    changed
}

#[test]
fn installs_replace_and_withdrawals_remove_reporting_change() {
    let mut s = Store::default();
    let line = format!("+ spb unicast bvid 4051 mac {C} port ab nexthop {B} owner {C}");
    assert!(feed(&mut s, std::slice::from_ref(&line)));
    // The same line again is no change.
    assert!(!feed(&mut s, std::slice::from_ref(&line)));
    // A new port for the same key replaces.
    assert!(feed(
        &mut s,
        &[format!(
            "+ spb unicast bvid 4051 mac {C} port ad nexthop 02:00:5e:00:00:04 owner {C}"
        )]
    ));
    assert_eq!(s.unicast.len(), 1);
    assert_eq!(s.unicast[&(4051, mac(C))].port, "ad");
    // The same MAC on another B-VID is another entry.
    assert!(feed(
        &mut s,
        &[format!(
            "+ spb unicast bvid 4052 mac {C} port ab nexthop {B} owner {C}"
        )]
    ));
    assert_eq!(s.entries(), 2);
    assert!(feed(&mut s, &[format!("- spb unicast bvid 4051 mac {C}")]));
    // Withdrawing what is not there changes nothing.
    assert!(!feed(&mut s, &[format!("- spb unicast bvid 4051 mac {C}")]));
    assert_eq!(s.entries(), 1);
    // SPBM and SPBV unicast tables are separate.
    assert!(!feed(
        &mut s,
        &[format!("- spb spbv-unicast vid 4052 mac {C}")]
    ));
    assert_eq!(s.entries(), 1);
    assert!(!s.apply(Line::EndOfDump));
}

/// A snapshot builds the same store as the equivalent live updates, and a
/// second snapshot (a reconnect) builds a store that names only what it says:
/// whatever wren withdrew while we were away is simply not in it.
#[test]
fn a_reconnect_snapshot_replaces_rather_than_merges() {
    let snapshot1 = vec![
        format!("+ spb local system-id {A} sp-source-id 0x00001 mt 0"),
        format!("+ spb port ab neighbor {B}"),
        "+ spb port ad neighbor 02:00:5e:00:00:04".to_string(),
        format!("+ spb unicast bvid 4051 mac {C} port ab nexthop {B} owner {C}"),
        format!("+ spb spvid 101 base 100 source {A} in local out ab,ad"),
    ];
    let mut first = Store::default();
    feed(&mut first, &snapshot1);
    assert_eq!(first.ports.len(), 2);
    assert_eq!(first.local.unwrap().sp_source_id, 1);

    // Port ab went down while disconnected: the new snapshot lacks it and the
    // entry that used it, and moved the entry to ad.
    let snapshot2 = vec![
        format!("+ spb local system-id {A} sp-source-id 0x00001 mt 0"),
        "+ spb port ad neighbor 02:00:5e:00:00:04".to_string(),
        format!("+ spb unicast bvid 4051 mac {C} port ad nexthop 02:00:5e:00:00:04 owner {C}"),
        format!("+ spb spvid 101 base 100 source {A} in local out ad"),
    ];
    let mut second = Store::default();
    feed(&mut second, &snapshot2);
    assert!(!second.ports.contains_key("ab"));
    assert_eq!(second.unicast[&(4051, mac(C))].port, "ad");
    assert_eq!(second.spvid[&101].outgoing, ports(&["ad"]));

    // Live diffs from the first state reach the same place.
    let mut live = first.clone();
    feed(
        &mut live,
        &[
            format!("+ spb unicast bvid 4051 mac {C} port ad nexthop 02:00:5e:00:00:04 owner {C}"),
            format!("+ spb spvid 101 base 100 source {A} in local out ad"),
            "- spb port ab".into(),
        ],
    );
    assert_eq!(live, second);
}

/// Wren announces a port before any entry names it and withdraws it after the
/// last one: applied in that order, no intermediate state names an unknown
/// port. The store does not depend on it (an entry may name a port that is
/// not up; the programmer leaves such an entry out), but the order is what
/// keeps the programmed maps consistent at every step.
#[test]
fn port_ordering_keeps_every_intermediate_state_consistent() {
    let lines = [
        format!("+ spb port ab neighbor {B}"),
        format!("+ spb unicast bvid 4051 mac {B} port ab nexthop {B} owner {B}"),
        format!(
            "+ spb mcast bvid 4051 isid 7 source {B} da 03:00:02:00:00:07 spsrc 0x00002 in ab out - local yes"
        ),
        format!("- spb mcast bvid 4051 isid 7 source {B}"),
        format!("- spb unicast bvid 4051 mac {B}"),
        "- spb port ab".into(),
    ];
    let mut s = Store::default();
    for line in &lines {
        s.apply(parse_line(line).unwrap());
        let named: BTreeSet<&String> = s
            .unicast
            .values()
            .map(|h| &h.port)
            .chain(s.mcast.values().filter_map(|t| t.incoming.as_ref()))
            .collect();
        for port in named {
            assert!(s.ports.contains_key(port), "after {line:?}: {port} unknown");
        }
    }
    assert_eq!(s, Store::default());
}

/// Wren's own four-bridge expectation (its smoke test's fixture) parses whole,
/// and every bridge's FDB names only ports that bridge has.
#[test]
fn wren_square_fixture_parses_line_for_line() {
    let fixture = include_str!("testdata-square-fdb.txt");
    let mut stores: BTreeMap<String, Store> = BTreeMap::new();
    let mut bridge = String::new();
    let mut lines = 0;
    for line in fixture.lines() {
        if let Some(name) = line.strip_prefix("## ") {
            bridge = name.to_owned();
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let parsed = parse_line(&format!("+ spb {line}")).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            stores.entry(bridge.clone()).or_default().apply(parsed),
            "{line}"
        );
        lines += 1;
    }
    assert_eq!(stores.len(), 4);
    assert!(lines >= 60, "{lines}");
    for (bridge, store) in &stores {
        let hops = store.unicast.values().chain(store.spbv_unicast.values());
        for hop in hops {
            assert!(hop.port.starts_with(bridge.as_str()), "{bridge}: {hop:?}");
        }
        // The datapath's ingress check for a group frame is the unicast path
        // back to its B-SA: it holds only if every tree arrives on the port
        // toward its source (802.1aq's congruent unicast and multicast).
        let mut checked = 0;
        for (key, tree) in &store.mcast {
            let Some(incoming) = &tree.incoming else {
                continue;
            };
            let back = &store.unicast[&(key.bvid, key.source)];
            assert_eq!(&back.port, incoming, "{bridge}: {key:?}");
            checked += 1;
        }
        assert!(checked > 0, "{bridge}");
    }
}

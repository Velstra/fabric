use std::collections::BTreeSet;

use velstra_config::{ResolvedSpbService, ResolvedSpbvEdge, SpbTableSizes};

use super::{size::MAPS, *};

fn cfg() -> ResolvedSpb {
    ResolvedSpb {
        nni: vec!["ab".into(), "ad".into()],
        wren_socket: None,
        services: vec![ResolvedSpbService {
            isid: 10000,
            bvid: 4051,
            interface: "cust1".into(),
            vid: 0,
        }],
        spbv: vec![ResolvedSpbvEdge {
            base_vid: 100,
            interface: "cust3".into(),
            vid: 0,
        }],
        tables: SpbTableSizes::default(),
    }
}

#[test]
fn every_spb_map_of_the_object_is_sized() {
    let source = include_str!("../../../velstra-ebpf/src/spb.rs");
    let declared: BTreeSet<&str> = source
        .lines()
        .filter_map(|l| l.strip_prefix("static "))
        .filter_map(|l| l.split(':').next())
        .collect();
    assert_eq!(declared, MAPS.into_iter().collect::<BTreeSet<_>>());
}

#[tokio::test]
async fn a_line_is_read_whole_and_an_overlong_one_ends_the_feed() {
    let text = b"+ spb port ab neighbor 02:00:5e:00:00:02\n% end-of-dump\npartial";
    let mut reader = BufReader::new(&text[..]);
    let mut buf = Vec::new();
    assert_eq!(
        read_line(&mut reader, &mut buf).await.unwrap().as_deref(),
        Some("+ spb port ab neighbor 02:00:5e:00:00:02")
    );
    assert_eq!(
        read_line(&mut reader, &mut buf).await.unwrap().as_deref(),
        Some("% end-of-dump")
    );
    // A partial last line is not a line.
    assert_eq!(read_line(&mut reader, &mut buf).await.unwrap(), None);

    let mut long = vec![b'+'; MAX_LINE + 1];
    long.push(b'\n');
    let mut reader = BufReader::new(&long[..]);
    let err = read_line(&mut reader, &mut Vec::new()).await.unwrap_err();
    assert!(err.to_string().contains("longer than"), "{err}");

    // Exactly MAX_LINE is still a line.
    let mut edge = vec![b'+'; MAX_LINE];
    edge.push(b'\n');
    let mut reader = BufReader::new(&edge[..]);
    let line = read_line(&mut reader, &mut Vec::new()).await.unwrap();
    assert_eq!(line.map(|l| l.len()), Some(MAX_LINE));
}

#[tokio::test]
async fn a_line_split_across_reads_survives_a_cancelled_read() {
    let (mut tx, rx) = tokio::io::duplex(64);
    let mut reader = BufReader::new(rx);
    let mut buf = Vec::new();
    tx.write_all(b"% end-of").await.unwrap();
    // The read is cancelled with half a line taken.
    let cancelled =
        tokio::time::timeout(Duration::from_millis(20), read_line(&mut reader, &mut buf)).await;
    assert!(cancelled.is_err());
    tx.write_all(b"-dump\n").await.unwrap();
    assert_eq!(
        read_line(&mut reader, &mut buf).await.unwrap().as_deref(),
        Some("% end-of-dump")
    );
}

#[test]
fn changes_after_the_snapshot_are_collected_into_one_pass() {
    let mut feed = Feed::new();
    let port = "+ spb port ab neighbor 02:00:5e:00:00:02";
    // Before the snapshot ends nothing is scheduled.
    assert!(!feed.take(port).unwrap());
    assert_eq!(feed.flush, None);
    assert!(feed.take("% end-of-dump").unwrap());
    assert!(feed.settled);
    // The first change schedules a pass; later ones join it.
    feed.take("+ spb port ad neighbor 02:00:5e:00:00:04")
        .unwrap();
    let first = feed.flush.expect("a pass is scheduled");
    feed.take("- spb port ab").unwrap();
    assert_eq!(feed.flush, Some(first));
    // A line that changes nothing schedules nothing.
    feed.flush = None;
    feed.take("+ spb port ad neighbor 02:00:5e:00:00:04")
        .unwrap();
    assert_eq!(feed.flush, None);
}

#[test]
fn an_unreadable_withdrawal_starts_over_and_other_bad_lines_are_counted() {
    let settled = || {
        let mut feed = Feed::new();
        assert!(feed.take("% end-of-dump").unwrap());
        feed
    };
    let mut feed = settled();
    assert!(feed.take("+ spb bogus 1").is_ok());
    assert_eq!(feed.bad, 1);
    let err = feed.take("- spb bogus 1").unwrap_err();
    assert!(err.to_string().contains("fresh snapshot"), "{err}");

    let mut feed = settled();
    for _ in 1..MAX_BAD_LINES {
        assert!(feed.take("+ spb bogus 1").is_ok());
    }
    assert!(feed.take("+ spb bogus 1").is_err());

    // Inside a snapshot one unreadable line is enough: the snapshot would
    // replace what is programmed without the entry.
    let mut feed = Feed::new();
    assert!(
        feed.take("+ spb port ab neighbor 02:00:5e:00:00:02")
            .is_ok()
    );
    let err = feed.take("+ spb bogus 1").unwrap_err();
    assert!(err.to_string().contains("fresh snapshot"), "{err}");

    let err = Feed::new().take("error: spb is not enabled").unwrap_err();
    assert!(err.to_string().contains("refused"), "{err}");
}

#[test]
fn a_backbone_port_too_small_for_the_encapsulation_is_named() {
    let mtus = |name: &str| match name {
        "ab" => Some(1600),
        "ad" => Some(1500),
        "cust1" => Some(1500),
        "cust3" => Some(1500),
        _ => None,
    };
    let warnings = mtu_warnings(&cfg(), mtus);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].starts_with("backbone port ad has MTU 1500, SPBM needs 1522"));
    assert!(warnings[1].starts_with("backbone port ad has MTU 1500, SPBV needs 1504"));
    // Enough room: nothing to say.
    assert!(
        mtu_warnings(&cfg(), |n| Some(if n.starts_with('a') {
            1522
        } else {
            1500
        }))
        .is_empty()
    );
}

#[test]
fn the_memory_estimate_follows_the_sizes() {
    let (start, full) = memory_estimate(&cfg());
    // The defaults: a few MiB when created, tens when full.
    assert!((1 << 20..8 << 20).contains(&start), "{start}");
    assert!((8 << 20..64 << 20).contains(&full), "{full}");
    let mut big = cfg();
    big.tables = SpbTableSizes {
        unicast: 1 << 20,
        multicast: 1 << 20,
        learned_macs: 1 << 18,
    };
    let (big_start, big_full) = memory_estimate(&big);
    assert!(big_start > start && big_full > full);
    // Even at the ceilings it stays well under a gigabyte.
    assert!(big_full < 1 << 30, "{big_full}");
}

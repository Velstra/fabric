//! The 802.1ah and SPVID encodings, read back by an independent dissector.
//!
//! Writes the frames the SPB datapath puts on a backbone port into a pcap and
//! asks tshark what it sees. Without tshark the test says so on stderr and
//! passes; with `VELSTRA_TSHARK=required` a missing tshark fails it, for a CI
//! job that means to run the comparison.

use std::{io::Write, process::Command};

use velstra_common::spb::{
    ETHERTYPE_8021AD, PBB_ITAG_HDR_LEN, build_pbb_header, build_pbb_itag_header, insert_vlan_tag,
    spbm_multicast_da,
};

const BSA: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01];
const BDA: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x03];
const CDA: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x02];
const CSA: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x01];

/// A customer IPv4 frame between two RFC 5737 documentation addresses.
fn customer_frame() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&CDA);
    f.extend_from_slice(&CSA);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4, IHL 5, total 28, TTL 64, ICMP, 192.0.2.1 -> 192.0.2.2, echo request.
    f.extend_from_slice(&[
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 8, 0, 0xf7, 0xff, 0,
        0, 0, 0,
    ]);
    f
}

/// A classic pcap file (microsecond, Ethernet link type) of `frames`.
fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (i, frame) in frames.iter().enumerate() {
        let len = u32::try_from(frame.len()).unwrap();
        out.extend_from_slice(&u32::try_from(i).unwrap().to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}

fn tshark_available() -> bool {
    let found = Command::new("tshark")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !found {
        assert_ne!(
            std::env::var("VELSTRA_TSHARK").as_deref(),
            Ok("required"),
            "VELSTRA_TSHARK=required but tshark is not on PATH"
        );
        eprintln!("SKIPPED: tshark not on PATH; the 802.1ah dissector comparison did not run");
    }
    found
}

/// `tshark -T fields` over `frames`, one row of `fields` per frame.
fn dissect(name: &str, frames: &[Vec<u8>], fields: &[&str]) -> Vec<Vec<String>> {
    let dir =
        std::env::temp_dir().join(format!("velstra-spb-tshark-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("frames.pcap");
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&pcap(frames))
        .unwrap();
    let mut cmd = Command::new("tshark");
    cmd.arg("-n")
        .arg("-r")
        .arg(&path)
        .args(["-T", "fields", "-E", "separator=|"]);
    for field in fields {
        cmd.args(["-e", field]);
    }
    let out = cmd.output().unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| l.split('|').map(str::to_owned).collect())
        .collect()
}

fn mac(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

#[test]
fn backbone_frames_dissect_as_8021ah_with_the_right_isid_and_bvid() {
    if !tshark_available() {
        return;
    }
    let inner = customer_frame();
    // Unicast, as the wire carries it.
    let mut unicast = build_pbb_header(BDA, BSA, 4051, 10000).to_vec();
    unicast.extend_from_slice(&inner);
    // Flooded: the group B-DA of SPSourceID 1, I-SID 20000 (RFC 6329 §5).
    let group = spbm_multicast_da(1, 20000);
    let mut flooded = build_pbb_header(group, BSA, 4052, 20000).to_vec();
    flooded.extend_from_slice(&inner);
    // The datapath's form: I-TAG header in the packet, B-TAG out of band,
    // which the kernel inserts at offset 12 on transmit.
    let mut oob = build_pbb_itag_header(BDA, BSA, 0xabcdef).to_vec();
    assert_eq!(oob.len(), PBB_ITAG_HDR_LEN);
    oob.extend_from_slice(&inner);
    let mut on_wire = vec![0u8; oob.len() + 4];
    let n = insert_vlan_tag(&oob, ETHERTYPE_8021AD, 4094, &mut on_wire).unwrap();
    on_wire.truncate(n);

    let rows = dissect(
        "pbb",
        &[unicast, flooded, on_wire],
        &[
            "eth.dst",
            "eth.src",
            "ieee8021ad.id",
            "ieee8021ah.isid",
            "ieee8021ah.cdst",
            "ieee8021ah.csrc",
            "ip.dst",
        ],
    );
    let want = |bda: [u8; 6], bvid: u16, isid: u32| {
        vec![
            mac(bda),
            mac(BSA),
            bvid.to_string(),
            isid.to_string(),
            mac(CDA),
            mac(CSA),
            "192.0.2.2".to_owned(),
        ]
    };
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0], want(BDA, 4051, 10000));
    assert_eq!(rows[1], want(group, 4052, 20000));
    assert_eq!(rows[1][0], "03:00:01:00:4e:20");
    assert_eq!(rows[2], want(BDA, 4094, 0xabcdef));
}

#[test]
fn spbv_frames_dissect_as_8021ad_with_the_spvid() {
    if !tshark_available() {
        return;
    }
    let inner = customer_frame();
    let mut tagged = vec![0u8; inner.len() + 4];
    let n = insert_vlan_tag(&inner, ETHERTYPE_8021AD, 101, &mut tagged).unwrap();
    tagged.truncate(n);
    let rows = dissect("spbv", &[tagged], &["eth.dst", "ieee8021ad.id", "ip.dst"]);
    assert_eq!(rows, [[mac(CDA), "101".to_owned(), "192.0.2.2".to_owned()]]);
}

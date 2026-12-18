//! `select(...) | limit(n)` must keep rendering the projected rows, re-capped.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::types::RawFrame;
use sharkpipe_lang::Session;

fn tcp_udp_frame(n: u16, payload: &[u8]) -> Vec<u8> {
    let src = [10, 0, 0, 1u8];
    let dst = [10, 0, 0, 2u8];
    // UDP
    let len = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&40000u16.to_be_bytes());
    udp.extend_from_slice(&9999u16.to_be_bytes());
    udp.extend_from_slice(&len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut csum = Vec::new();
    csum.extend_from_slice(&src);
    csum.extend_from_slice(&dst);
    csum.push(0);
    csum.push(17);
    csum.extend_from_slice(&len.to_be_bytes());
    csum.extend_from_slice(&udp);
    let mut c = internet_checksum(&csum);
    if c == 0 {
        c = 0xffff;
    }
    udp[6..8].copy_from_slice(&c.to_be_bytes());
    // IPv4
    let total = (20 + udp.len()) as u16;
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&n.to_be_bytes());
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    let csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip.extend_from_slice(&udp);
    // Ethernet
    let mut eth = Vec::new();
    eth.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    eth.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    eth.extend_from_slice(&0x0800u16.to_be_bytes());
    eth.extend_from_slice(&ip);
    eth
}

fn capture_file(frames: usize) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut raws = Vec::new();
    for i in 0..frames {
        let data = tcp_udp_frame(i as u16 + 1, b"hello");
        raws.push(RawFrame {
            number: i as u32 + 1,
            ts_sec: 1_700_000_000 + i as i64,
            ts_nsec: 0,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            link_type: 1,
            interface_id: 0,
            data,
        });
    }
    let bytes = write_pcapng(&raws);
    let path = std::env::temp_dir().join(format!(
        "sharkpipe_select_limit_{}_{}_{}.pcapng",
        std::process::id(),
        frames,
        n
    ));
    std::fs::write(&path, bytes).unwrap();
    path.to_string_lossy().replace('\\', "/")
}

#[test]
fn select_then_limit_keeps_rows() {
    let path = capture_file(5);
    let mut s = Session::new();
    let script = format!(
        "open(\"{}\") | select(frame, frame.len) | limit(2)",
        path
    );
    let out = s.eval(&script, false).unwrap();
    assert_eq!(out.command, "select");
    assert_eq!(out.data["matched_total"], 5);
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 2);
    assert!(out.data["rows"][0][0].as_str().unwrap() == "1");
    assert!(out.text.starts_with("frame  frame.len"));
    assert_eq!(out.data["truncated"], true);
}

#[test]
fn select_named_limit_can_be_recapped_by_trailing_limit() {
    let path = capture_file(5);
    let mut s = Session::new();
    let script = format!("open(\"{}\") | select(frame, limit=1) | limit(3)", path);
    let out = s.eval(&script, false).unwrap();
    assert_eq!(out.command, "select");
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 3);
    assert_eq!(out.data["truncated"], true);
}

#[test]
fn limit_without_select_still_reports_selection() {
    let path = capture_file(5);
    let mut s = Session::new();
    let script = format!("open(\"{}\") | filter(\"udp\") | limit(3)", path);
    let out = s.eval(&script, false).unwrap();
    assert_eq!(out.command, "limit");
    assert_eq!(out.data["selected"], 3);
    assert!(out.text.contains("selected 3 frames"));
}

#[test]
fn select_without_rows_when_filter_matches_nothing() {
    let path = capture_file(3);
    let mut s = Session::new();
    let script = format!(
        "open(\"{}\") | filter(\"tcp.port == 12345\") | select(frame) | limit(2)",
        path
    );
    let out = s.eval(&script, false).unwrap();
    assert_eq!(out.data["matched_total"], 0);
    assert_eq!(out.data["rows"].as_array().unwrap().len(), 0);
    assert!(out.text.contains("(no rows)"));
}

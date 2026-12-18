//! M21 performance tests: parallel stream post-pass, filter pushdown and
//! benchmark numbers.
//!
//! Run with timing output:
//!   cargo test -p sharkpipe-core --test perf_tests -- --nocapture
//!
//! Optional 100k-frame benchmark:
//!   $env:SHARKPIPE_BENCH_100K = "1"
//!   cargo test -p sharkpipe-core --test perf_tests -- --nocapture

#[path = "../examples/gen_fixture.rs"]
#[allow(dead_code)]
mod gen_fixture;

use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::dissect::{dissect_frame, DissectorState};
use sharkpipe_core::filter::CompiledFilter;
use sharkpipe_core::flow::Transport;
use sharkpipe_core::stream::{dissect_streams, dissect_streams_sequential};
use sharkpipe_core::types::Packet;
use std::time::Instant;

/// Frames that carry at least one reassembled layer (i.e. touched by the
/// stream post-pass).
fn touched(frames: &[Packet]) -> Vec<&Packet> {
    frames
        .iter()
        .filter(|p| p.layers.iter().any(|l| l.reassembled))
        .collect()
}

fn dissect_per_frame(raw: &[sharkpipe_core::types::RawFrame]) -> (Vec<Packet>, sharkpipe_core::flow::FlowTable) {
    let mut state = DissectorState::default();
    let frames: Vec<Packet> = raw.iter().map(|r| dissect_frame(&mut state, r)).collect();
    (frames, state.flows)
}

#[test]
fn filter_analyze_l2_l4_classification() {
    let a = |e: &str| CompiledFilter::compile(e).unwrap().analyze();

    // L2–L4 fields, frame.* annotations (tcpstat) and tcp.analysis.* are all
    // safe to evaluate without the stream post-pass.
    assert!(a("ip.addr == 10.0.0.1").is_l2_l4_only);
    assert!(a("tcp.port == 80 && ip.src == 10.0.0.1").is_l2_l4_only);
    assert!(a("tcp.flags & 0x02").is_l2_l4_only);
    assert!(a("tcp.analysis.retransmission").is_l2_l4_only);
    assert!(a("frame.time_relative < 1.0").is_l2_l4_only);
    assert!(a("len(ip.src) > 1").is_l2_l4_only);
    assert!(a("ipv6.exthdr.type == 0").is_l2_l4_only);
    assert!(a("tcp").is_l2_l4_only);

    // Application-level references are not.
    assert!(!a("http.host == \"example.com\"").is_l2_l4_only);
    assert!(!a("tcp && http").is_l2_l4_only);
    assert!(!a("upper(http.host) == \"X\"").is_l2_l4_only);
    assert!(!a("dns.qry.name == \"example.com\"").is_l2_l4_only);

    // Conservative exclusions: frame-wide search and frame.protocols (both
    // observe reassembled application layers).
    assert!(!a("frame contains \"GET\"").is_l2_l4_only);
    assert!(!a("frame.protocols contains \"http\"").is_l2_l4_only);

    // Deterministic, sorted, deduplicated vectors.
    let an = a("tcp.port == 80 || ip.src == 10.0.0.1 || ip.src == 10.0.0.2");
    assert_eq!(an.fields, vec!["ip.src".to_string(), "tcp.port".to_string()]);
    assert!(an.protocols.is_empty());
    let an2 = a("tcp && ip");
    assert_eq!(an2.protocols, vec!["ip".to_string(), "tcp".to_string()]);
    let an3 = a("len(ip.src) > 1 && upper(http.host) == \"X\"");
    assert_eq!(
        an3.fields,
        vec!["http.host".to_string(), "ip.src".to_string()]
    );
    assert_eq!(an3, a("len(ip.src) > 1 && upper(http.host) == \"X\""));

    // Schema-defined extra fields never allow pushdown; L2–L4 filters still do.
    let extra = vec!["myproto.type".to_string(), "myproto".to_string()];
    let f = CompiledFilter::compile_with_extra_fields("myproto.type == 1", &extra).unwrap();
    assert!(!f.analyze().is_l2_l4_only);
    let f2 = CompiledFilter::compile_with_extra_fields("ip.addr == 10.0.0.1", &extra).unwrap();
    assert!(f2.analyze().is_l2_l4_only);
}

#[test]
fn parallel_stream_pass_matches_sequential() {
    let cycles = 1000; // ~20k frames, ~2000 TCP flows with payload
    let raw = gen_fixture::generate(cycles);
    let frame_count = raw.len();
    let td = Instant::now();
    let (frames, flows) = dissect_per_frame(&raw);
    let per_frame_ms = td.elapsed();
    println!("  per-frame pass: {:?}", per_frame_ms);
    let tcp_flows = flows
        .flows()
        .iter()
        .filter(|f| f.key.transport == Transport::Tcp)
        .count();
    assert!(tcp_flows >= 8, "fixture must exercise the parallel path");
    println!(
        "parallel stream pass: {} frames, {} TCP flows",
        frame_count, tcp_flows
    );

    let mut seq = frames.clone();
    let mut par = frames.clone();
    let mut par2 = frames.clone();

    let t0 = Instant::now();
    dissect_streams_sequential(&mut seq, &flows, None);
    let seq_ms = t0.elapsed();

    let t1 = Instant::now();
    dissect_streams(&mut par, &flows, None);
    let par_ms = t1.elapsed();

    let t2 = Instant::now();
    dissect_streams(&mut par2, &flows, None);
    let par2_ms = t2.elapsed();

    // The stream pass must have attached application layers (HTTP + TLS).
    let http_frames = par.iter().filter(|p| p.has_protocol("http")).count();
    let tls_frames = par.iter().filter(|p| p.has_protocol("tls")).count();
    assert!(http_frames > 0, "expected reassembled http layers");
    assert!(tls_frames > 0, "expected reassembled tls layers");

    // Byte-identical output: parallel == sequential, parallel is deterministic.
    // Full JSON of every frame the stream pass touched (frames carrying
    // reassembled layers), plus a per-frame fingerprint over all frames.
    let fingerprint = |frames: &[Packet]| -> Vec<(u32, usize, String, String)> {
        frames
            .iter()
            .map(|p| {
                let chain: Vec<&str> = p.layers.iter().map(|l| l.protocol.as_str()).collect();
                (
                    p.meta.number,
                    p.layers.len(),
                    chain.join(":"),
                    format!("{}|{}|{}", p.top_protocol, p.info, p.expert.len()),
                )
            })
            .collect()
    };
    let ts = Instant::now();
    let seq_touched = touched(&seq);
    let par_touched = touched(&par);
    let par2_touched = touched(&par2);
    assert!(!seq_touched.is_empty(), "expected reassembled layers");
    assert_eq!(seq_touched.len(), par_touched.len());
    assert_eq!(par_touched.len(), par2_touched.len());
    let seq_json = serde_json::to_string(&seq_touched).unwrap();
    let par_json = serde_json::to_string(&par_touched).unwrap();
    let par2_json = serde_json::to_string(&par2_touched).unwrap();
    println!(
        "  json serialize touched frames ({} of {}, x3): {:?}",
        seq_touched.len(),
        frame_count,
        ts.elapsed()
    );
    assert_eq!(fingerprint(&seq), fingerprint(&par));
    assert_eq!(fingerprint(&par), fingerprint(&par2));
    assert!(
        seq_json == par_json,
        "parallel stream pass output differs from sequential"
    );
    assert!(
        par_json == par2_json,
        "parallel stream pass is not deterministic"
    );

    println!(
        "  sequential: {:?}, parallel: {:?} (rerun {:?}), speedup x{:.2}",
        seq_ms,
        par_ms,
        par2_ms,
        seq_ms.as_secs_f64() / par_ms.as_secs_f64().max(1e-9)
    );
}

#[test]
fn prefilter_pushdown_skips_stream_pass_for_l2_l4_filters() {
    let cycles = 300; // ~6k frames, ~600 HTTP/TLS flows
    let raw = gen_fixture::generate(cycles);
    let frame_count = raw.len();

    let full_options = CaptureOptions::default();
    let t0 = Instant::now();
    let full = Capture::from_raw_with_options("full".to_string(), raw.clone(), &full_options);
    let full_ms = t0.elapsed();
    assert!(full.invariants.ok, "full capture invariants failed");
    assert!(
        full.frames.iter().any(|p| p.has_protocol("http")),
        "full capture must have reassembled http layers"
    );
    assert!(
        full.frames.iter().any(|p| p.has_protocol("tls")),
        "full capture must have reassembled tls layers"
    );

    // L2–L4 prefilter: the stream post-pass is skipped.
    let l2_filter = CompiledFilter::compile("ip.addr == 192.168.1.10").unwrap();
    let analysis = l2_filter.analyze();
    assert!(analysis.is_l2_l4_only);
    assert_eq!(analysis.fields, vec!["ip.addr".to_string()]);
    let pre_options = CaptureOptions {
        prefilter: Some(l2_filter.clone()),
        ..Default::default()
    };
    let t1 = Instant::now();
    let pre = Capture::from_raw_with_options("pre".to_string(), raw.clone(), &pre_options);
    let pre_ms = t1.elapsed();
    assert!(pre.invariants.ok, "prefiltered capture invariants failed");
    assert!(
        pre.frames.iter().all(|p| !p.has_protocol("http")),
        "prefiltered capture must not carry reassembled http layers"
    );
    assert!(
        pre.frames.iter().all(|p| !p.has_protocol("tls")),
        "prefiltered capture must not carry reassembled tls layers"
    );
    assert!(
        pre.frames.iter().any(|p| p.has_protocol("tcp")),
        "per-frame L2–L4 layers must still be present"
    );

    // Same filter result as the fully dissected capture, and deterministic.
    let full_ids = full.apply_filter(&l2_filter);
    let pre_ids = pre.apply_filter(&l2_filter);
    assert!(!pre_ids.is_empty());
    assert_eq!(pre_ids, full_ids, "pushdown changed L2–L4 filter result");
    let pre_again = Capture::from_raw_with_options("pre2".to_string(), raw.clone(), &pre_options);
    let pre2_ids = pre_again.apply_filter(&l2_filter);
    assert_eq!(pre_ids, pre2_ids, "prefiltered capture is not deterministic");
    let summary_json = serde_json::to_string(&pre.summary).unwrap();
    let summary2_json = serde_json::to_string(&pre_again.summary).unwrap();
    assert_eq!(summary_json, summary2_json);

    // Non-L2–L4 prefilter: the stream post-pass must still run.
    let http_filter = CompiledFilter::compile("http.host == \"example.com\"").unwrap();
    assert!(!http_filter.analyze().is_l2_l4_only);
    let http_options = CaptureOptions {
        prefilter: Some(http_filter.clone()),
        ..Default::default()
    };
    let with_http = Capture::from_raw_with_options("pre-http".to_string(), raw, &http_options);
    assert!(with_http.invariants.ok);
    assert!(
        with_http.frames.iter().any(|p| p.has_protocol("http")),
        "non-L2–L4 prefilter must not skip the stream pass"
    );
    let http_ids = with_http.apply_filter(&http_filter);
    assert!(!http_ids.is_empty());
    assert_eq!(http_ids, full.apply_filter(&http_filter));

    println!(
        "prefilter pushdown: {} frames, full {:?}, prefiltered (L2–L4) {:?}, speedup x{:.2}",
        frame_count,
        full_ms,
        pre_ms,
        full_ms.as_secs_f64() / pre_ms.as_secs_f64().max(1e-9)
    );
}

#[test]
fn bench_100k_frames_optional() {
    if std::env::var("SHARKPIPE_BENCH_100K").ok().as_deref() != Some("1") {
        println!("bench_100k_frames_optional: skipped (set SHARKPIPE_BENCH_100K=1 to run)");
        return;
    }
    let cycles = 5000; // 5000*20 + 500 RSTs = 100,500 frames
    let raw = gen_fixture::generate(cycles);
    let frame_count = raw.len();
    println!("100k bench: {} frames", frame_count);

    let t0 = Instant::now();
    let full = Capture::from_raw_with_options(
        "full".to_string(),
        raw.clone(),
        &CaptureOptions::default(),
    );
    let full_ms = t0.elapsed();
    assert!(full.invariants.ok);

    let l2_filter = CompiledFilter::compile("ip.addr == 192.168.1.10").unwrap();
    let pre_options = CaptureOptions {
        prefilter: Some(l2_filter.clone()),
        ..Default::default()
    };
    let t1 = Instant::now();
    let pre = Capture::from_raw_with_options("pre".to_string(), raw, &pre_options);
    let pre_ms = t1.elapsed();
    assert!(pre.invariants.ok);
    assert_eq!(pre.apply_filter(&l2_filter), full.apply_filter(&l2_filter));

    println!(
        "100k bench: full open {:?} (summary frames={}), prefiltered L2–L4 open {:?}, speedup x{:.2}",
        full_ms,
        full.summary.frames,
        pre_ms,
        full_ms.as_secs_f64() / pre_ms.as_secs_f64().max(1e-9)
    );
}

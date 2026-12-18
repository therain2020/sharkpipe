//! M31 gate: deterministic mutation-resilience fuzz tests.
//!
//! A fixed-seed xorshift64 PRNG drives a fixed number of byte-level mutations
//! (truncate / flip / zero-run / duplicate-chunk / corrupt-length-field) over
//! three seed captures: the repo's `demo.pcapng`, and a synthetic pcapng plus a
//! synthetic classic pcap carrying v0.4 protocol frames (DHCPv6, SIP, RTP,
//! FTP control channel, CoAP via `schemas/coap.json`). Every mutated buffer is
//! fed to `Capture::from_bytes_with_options`: it must never panic, and whenever
//! a capture is produced its invariants must hold. The one classified
//! exception: if a mutation corrupts a file header's `original_len` field,
//! `pcap.rs` passes it through verbatim and `caplen_le_origlen` may fail while
//! all structural invariants (frame numbering, byte accounting, layer tiling)
//! still hold; those cases are counted separately, never silently ignored.
//! Everything is seed-driven — no time/rand sources, no external crates — so
//! failures are reproducible.
//!
//! Also checks that parsing the unmutated synthetic fixture twice yields
//! byte-identical `Summary` / frame JSON (output determinism), with and
//! without the CoAP schema.

use sharkpipe_core::bytes::internet_checksum;
use sharkpipe_core::capture::{Capture, CaptureOptions};
use sharkpipe_core::pcap::write_pcapng;
use sharkpipe_core::schema::parse_schema;
use sharkpipe_core::types::RawFrame;

// ---------------------------------------------------------------------------
// Deterministic PRNG (xorshift64*)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        assert!(seed != 0, "xorshift64 seed must be non-zero");
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform-ish value in `[0, n)`; `n` must be non-zero.
    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }
}

/// Fixed seed for the fuzz run — do not change without re-baselining.
const FUZZ_SEED: u64 = 0x5EED_0F_5A4B_1234;
/// Fixed iteration count: deterministic and fast (a few seconds max).
const FUZZ_ITERATIONS: usize = 500;

// ---------------------------------------------------------------------------
// Synthetic v0.4 fixture (Ethernet / IPv4 / UDP / TCP builders)
// ---------------------------------------------------------------------------

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];

const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

fn checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut buf = Vec::new();
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 20];
    v[0] = 0x45;
    let total = (20 + payload.len()) as u16;
    v[2..4].copy_from_slice(&total.to_be_bytes());
    v[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    v[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    v[8] = 64;
    v[9] = proto;
    v[12..16].copy_from_slice(&src);
    v[16..20].copy_from_slice(&dst);
    let ck = internet_checksum(&v);
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn eth(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&DST_MAC);
    v.extend_from_slice(&SRC_MAC);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn udp_v4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 17, &v);
    v[6..8].copy_from_slice(&ck.to_be_bytes());
    v
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth(&ipv4(src, dst, 17, &udp_v4(src, dst, sport, dport, payload)))
}

#[allow(clippy::too_many_arguments)]
fn tcp_frame(
    from_server: bool,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (src, dst) = if from_server {
        (SERVER_IP, CLIENT_IP)
    } else {
        (CLIENT_IP, SERVER_IP)
    };
    let mut seg = Vec::new();
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(0x50);
    seg.push(flags);
    seg.extend_from_slice(&64240u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0, 0, 0]);
    seg.extend_from_slice(payload);
    let ck = checksum_v4(src, dst, 6, &seg);
    seg[16..18].copy_from_slice(&ck.to_be_bytes());
    let mut frame = eth(&ipv4(src, dst, 6, &seg));
    if from_server {
        frame[..6].copy_from_slice(&SRC_MAC);
        frame[6..12].copy_from_slice(&DST_MAC);
    }
    frame
}

fn dhcpv6_opt(code: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
    v
}

fn dhcpv6_solicit() -> Vec<u8> {
    let mut v = vec![1, 0x01, 0x02, 0x03];
    v.extend_from_slice(&dhcpv6_opt(1, &[0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb]));
    v.extend_from_slice(&dhcpv6_opt(6, &[0x00, 0x17, 0x00, 0x18]));
    v
}

fn dhcpv6_reply() -> Vec<u8> {
    let mut v = vec![7, 0x01, 0x02, 0x03];
    v.extend_from_slice(&dhcpv6_opt(1, &[0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb]));
    v.extend_from_slice(&dhcpv6_opt(2, &[0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x11, 0x22]));
    v.extend_from_slice(&dhcpv6_opt(3, &[0u8; 12]));
    v
}

fn sip_invite() -> Vec<u8> {
    b"INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
From: <sip:alice@example.com>;tag=abc\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: 1234@example.com\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n"
        .to_vec()
}

fn sip_ok() -> Vec<u8> {
    b"SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
From: <sip:alice@example.com>;tag=abc\r\n\
To: <sip:bob@example.com>;tag=xyz\r\n\
Call-ID: 1234@example.com\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n"
        .to_vec()
}

fn rtp_packet() -> Vec<u8> {
    let mut v = Vec::new();
    v.push(0x80); // version 2
    v.push(96); // PT 96, marker clear
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&0x0002_7100u32.to_be_bytes());
    v.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    v.extend_from_slice(&[0xff; 4]);
    v
}

/// CoAP GET /tmp/temp (mirrors tests/ddl_v2_tests.rs `coap_payload`).
fn coap_get() -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x44); // version 1, CON, token length 4
    p.push(0x01); // code GET
    p.extend_from_slice(&0x1234u16.to_be_bytes());
    p.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // token
    p.push(0xB3); // delta 11, len 3 -> option 11 (Uri-Path) "tmp"
    p.extend_from_slice(b"tmp");
    p.push(0x04); // delta 0, len 4 -> option 11 again "temp"
    p.extend_from_slice(b"temp");
    p.push(0x11); // delta 1, len 1 -> option 12 (Content-Format) "2"
    p.push(b'2');
    p.push(0xD2); // delta 13 + ext 0, len 2 -> option 25 "hi"
    p.push(0x00);
    p.extend_from_slice(b"hi");
    p.push(0xFF); // payload marker
    p.extend_from_slice(b"hello");
    p
}

/// Raw synthetic frames exercising the v0.4 protocols (plus CoAP for the
/// schema path).
fn synthetic_frames() -> Vec<RawFrame> {
    let mut data: Vec<Vec<u8>> = Vec::new();
    // DHCPv6 Solicit / Reply.
    data.push(udp_frame(CLIENT_IP, SERVER_IP, 546, 547, &dhcpv6_solicit()));
    data.push(udp_frame(SERVER_IP, CLIENT_IP, 547, 546, &dhcpv6_reply()));
    // SIP INVITE / 200 OK over UDP 5060.
    data.push(udp_frame(CLIENT_IP, SERVER_IP, 5060, 5060, &sip_invite()));
    data.push(udp_frame(SERVER_IP, CLIENT_IP, 5060, 5060, &sip_ok()));
    // RTP over even UDP ports.
    data.push(udp_frame(CLIENT_IP, SERVER_IP, 5000, 5002, &rtp_packet()));
    // CoAP on its registered port so the schema applies.
    data.push(udp_frame(CLIENT_IP, SERVER_IP, 5683, 5683, &coap_get()));
    // FTP control channel: handshake + USER/PASS + replies + FINs.
    let mut cseq = 1001u32;
    let mut sseq = 5001u32;
    data.push(tcp_frame(false, 40012, 21, 1000, 0, SYN, &[]));
    data.push(tcp_frame(true, 21, 40012, 5000, 1001, SYN | ACK, &[]));
    let mut ftp = |from_server: bool, payload: &[u8]| {
        if from_server {
            data.push(tcp_frame(true, 21, 40012, sseq, cseq, PSH | ACK, payload));
            sseq += payload.len() as u32;
        } else {
            data.push(tcp_frame(false, 40012, 21, cseq, sseq, PSH | ACK, payload));
            cseq += payload.len() as u32;
        }
    };
    ftp(false, b"USER anonymous\r\n");
    ftp(true, b"331 Password required\r\n");
    ftp(false, b"PASS secret\r\n");
    ftp(true, b"230 Logged in\r\n");
    data.push(tcp_frame(false, 40012, 21, cseq, sseq, FIN | ACK, &[]));
    data.push(tcp_frame(true, 21, 40012, sseq, cseq + 1, FIN | ACK, &[]));

    data.into_iter()
        .enumerate()
        .map(|(i, bytes)| {
            let n = (i + 1) as u32;
            let len = bytes.len() as u32;
            RawFrame {
                number: n,
                ts_sec: 1_700_000_000 + n as i64,
                ts_nsec: 0,
                captured_len: len,
                original_len: len,
                link_type: 1,
                interface_id: 0,
                data: bytes,
            }
        })
        .collect()
}

/// Minimal classic pcap (little-endian, microsecond timestamps) writer so the
/// fuzzer also exercises the `read_pcap` path (record-length corruption).
fn write_pcap_classic(frames: &[RawFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for fr in frames {
        out.extend_from_slice(&(fr.ts_sec as u32).to_le_bytes());
        out.extend_from_slice(&(fr.ts_nsec / 1000).to_le_bytes());
        out.extend_from_slice(&(fr.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(fr.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&fr.data);
    }
    out
}

const COAP_JSON: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/coap.json"));

fn coap_schema() -> sharkpipe_core::schema::ProtoSchema {
    let s = parse_schema(COAP_JSON).expect("parse schemas/coap.json");
    s.validate().expect("validate schemas/coap.json");
    s
}

fn seed_corpora() -> Vec<(&'static str, Vec<u8>)> {
    let demo = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../demo.pcapng"
    ))
    .expect("read repo demo.pcapng");
    let frames = synthetic_frames();
    let synthetic_pcapng = write_pcapng(&frames);
    let synthetic_pcap = write_pcap_classic(&frames);
    vec![
        ("demo.pcapng", demo),
        ("synthetic.pcapng", synthetic_pcapng),
        ("synthetic.pcap", synthetic_pcap),
    ]
}

// ---------------------------------------------------------------------------
// Mutators
// ---------------------------------------------------------------------------

/// Applies 1..=3 chained mutations to `base`. Returns the mutated bytes and a
/// human-readable op log (so any panic is reproducible from the message).
fn mutate(base: &[u8], rng: &mut Rng) -> (Vec<u8>, Vec<String>) {
    let mut data = base.to_vec();
    let op_count = 1 + rng.below(3);
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        match rng.below(5) {
            0 => {
                // Truncate at a random offset.
                if !data.is_empty() {
                    let cut = rng.below(data.len());
                    data.truncate(cut);
                    ops.push(format!("truncate({})", cut));
                }
            }
            1 => {
                // Flip 1..=8 random bytes with a non-zero mask.
                let n = 1 + rng.below(8);
                for _ in 0..n {
                    if !data.is_empty() {
                        let idx = rng.below(data.len());
                        let mask = (rng.byte() % 0xff) + 1;
                        data[idx] ^= mask;
                    }
                }
                ops.push(format!("flip({})", n));
            }
            2 => {
                // Zero out a random run (1..=64 bytes).
                if !data.is_empty() {
                    let start = rng.below(data.len());
                    let room = data.len() - start;
                    let len = 1 + rng.below(room.min(64));
                    for b in &mut data[start..start + len] {
                        *b = 0;
                    }
                    ops.push(format!("zero({}..{})", start, start + len));
                }
            }
            3 => {
                // Duplicate a random chunk at a random insertion point.
                if !data.is_empty() {
                    let start = rng.below(data.len());
                    let room = data.len() - start;
                    let len = 1 + rng.below(room.min(64));
                    let chunk = data[start..start + len].to_vec();
                    let insert_at = rng.below(data.len() + 1);
                    data.splice(insert_at..insert_at, chunk);
                    ops.push(format!(
                        "dup({}..{})@{}",
                        start,
                        start + len,
                        insert_at
                    ));
                }
            }
            _ => {
                // Corrupt a 4-byte length field (pcap incl_len, pcapng block
                // length / EPB captured_len, or any 4-byte window) with an
                // extreme or random value.
                if data.len() >= 4 {
                    let off = rng.below(data.len() - 3);
                    let random = rng.next_u64() as u32;
                    let choices: [u32; 7] = [
                        0,
                        1,
                        0xffff,
                        0x7fff_ffff,
                        0xffff_ffff,
                        data.len() as u32,
                        random,
                    ];
                    let val = choices[rng.below(choices.len())];
                    data[off..off + 4].copy_from_slice(&val.to_le_bytes());
                    ops.push(format!("len@{}={:#010x}", off, val));
                }
            }
        }
    }
    (data, ops)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn deterministic_mutation_fuzz_never_panics_and_keeps_invariants() {
    let seeds = seed_corpora();
    let coap = coap_schema();
    let default_options = CaptureOptions::default();
    let mut schema_options = CaptureOptions::default();
    schema_options.schemas = vec![coap];

    // Sanity: every unmutated seed parses and passes invariants.
    for (label, bytes) in &seeds {
        let cap = Capture::from_bytes_with_options(label, bytes, &default_options)
            .unwrap_or_else(|e| panic!("unmutated seed {} failed to parse: {}", label, e));
        assert!(
            cap.invariants.ok,
            "invariants failed on unmutated seed {}: {:#?}",
            label,
            cap.invariants
                .checks
                .iter()
                .filter(|c| !c.ok)
                .collect::<Vec<_>>()
        );
    }

    let mut rng = Rng::new(FUZZ_SEED);
    let mut ok_captures = 0usize;
    let mut err_captures = 0usize;
    let mut checked_frames = 0usize;
    let mut schema_runs = 0usize;
    let mut metadata_len_violations = 0usize;

    for i in 0..FUZZ_ITERATIONS {
        let (label, base) = &seeds[rng.below(seeds.len())];
        let (mutated, ops) = mutate(base, &mut rng);
        // Every 5th iteration parses with the CoAP schema attached.
        let with_schema = i % 5 == 4;
        let opts = if with_schema {
            schema_runs += 1;
            &schema_options
        } else {
            &default_options
        };
        let source = format!("fuzz-{}-{}", label, i);
        match Capture::from_bytes_with_options(&source, &mutated, opts) {
            Ok(cap) => {
                ok_captures += 1;
                checked_frames += cap.frames.len();
                if !cap.invariants.ok {
                    let failed: Vec<_> = cap
                        .invariants
                        .checks
                        .iter()
                        .filter(|c| !c.ok)
                        .collect();
                    // Known parser-metadata quirk: when a mutation corrupts a
                    // file header's original_len field, `pcap.rs` passes it
                    // through verbatim, so `captured_len <= original_len` can
                    // fail even though every structural invariant (contiguous
                    // frame numbers, byte accounting, layer tiling) holds.
                    // That is a mutated file header, not a dissector defect —
                    // count it separately; any other failed check is a panic.
                    if failed.iter().all(|c| c.name == "caplen_le_origlen") {
                        metadata_len_violations += 1;
                        continue;
                    }
                    panic!(
                        "iteration {} seed {} schema={} ops {:?}: invariants failed: {:#?}",
                        i, label, with_schema, ops, failed
                    );
                }
            }
            Err(_) => err_captures += 1,
        }
    }

    println!(
        "fuzz: iterations={} ok={} err={} frames_checked={} schema_runs={} \
         header_len_only={} seed={:#x}",
        FUZZ_ITERATIONS,
        ok_captures,
        err_captures,
        checked_frames,
        schema_runs,
        metadata_len_violations,
        FUZZ_SEED
    );
    // Both outcomes must be exercised so the run is neither all-Err nor a
    // no-op; thresholds are deterministic given the fixed seed (baseline:
    // 136 Ok / 364 Err / 3 header-length-only invariant skips).
    assert!(
        ok_captures >= FUZZ_ITERATIONS / 5,
        "fuzz produced too few successful captures ({} of {})",
        ok_captures,
        FUZZ_ITERATIONS
    );
    assert!(
        err_captures >= 100,
        "fuzz produced too few rejected mutations ({}); mutators may be too gentle",
        err_captures
    );
    assert!(schema_runs > 0);
}

fn assert_fixture_deterministic(options: &CaptureOptions) -> Capture {
    let frames = synthetic_frames();
    let bytes = write_pcapng(&frames);
    let cap1 = Capture::from_bytes_with_options("v04-fixture", &bytes, options)
        .expect("parse unmutated v0.4 fixture (1)");
    let cap2 = Capture::from_bytes_with_options("v04-fixture", &bytes, options)
        .expect("parse unmutated v0.4 fixture (2)");
    assert!(
        cap1.invariants.ok,
        "invariants failed on unmutated v0.4 fixture: {:#?}",
        cap1.invariants
            .checks
            .iter()
            .filter(|c| !c.ok)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        serde_json::to_string(&cap1.summary).unwrap(),
        serde_json::to_string(&cap2.summary).unwrap(),
        "summary text must be deterministic"
    );
    assert_eq!(
        serde_json::to_string(&cap1.frames).unwrap(),
        serde_json::to_string(&cap2.frames).unwrap(),
        "frame output must be deterministic"
    );
    cap1
}

#[test]
fn unmutated_v04_fixture_is_deterministic() {
    let cap = assert_fixture_deterministic(&CaptureOptions::default());
    for proto in ["dhcpv6", "sip", "rtp", "ftp"] {
        assert!(
            cap.summary.protocols.iter().any(|p| p.name == proto),
            "expected protocol {} in summary: {:?}",
            proto,
            cap.summary.protocols.iter().map(|p| &p.name).collect::<Vec<_>>()
        );
    }
}

#[test]
fn coap_schema_fixture_is_deterministic() {
    let mut options = CaptureOptions::default();
    options.schemas = vec![coap_schema()];
    let cap = assert_fixture_deterministic(&options);
    assert!(
        cap.summary.protocols.iter().any(|p| p.name == "coap"),
        "expected coap protocol from schema: {:?}",
        cap.summary
            .protocols
            .iter()
            .map(|p| &p.name)
            .collect::<Vec<_>>()
    );
}

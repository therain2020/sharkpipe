//! Flow statistics and TCP analysis annotations (M17).
//!
//! Runs once after the per-frame dissectors and the stream post-pass
//! (`crate::capture::Capture::from_raw_with_options`). Like `names.rs`, it never
//! creates layers and never touches byte ranges: it only appends extra `Field`s to
//! existing layers of the frames it is handed.
//!
//! Field contract (`plans/sharkpipe/design.md` §12.1, `catalog.rs`):
//!
//! * `frame.time_relative` (f64 seconds since the first frame, 0.0 for frame 1)
//!   and `frame.time_delta` (f64 seconds since the previous frame, 0.0 for frame 1)
//!   on every `frame` layer.
//! * `tcp.analysis.*` on the `tcp` layer of the frame an event applies to. Each TCP
//!   connection is replayed in frame order, per direction:
//!   * `tcp.analysis.retransmission` — payload-bearing segment overlapping bytes
//!     already seen in the same direction (same seq resent or partial overlap).
//!   * `tcp.analysis.out_of_order` — payload-bearing segment whose seq is lower
//!     than the highest sequence seen so far in that direction but which does not
//!     overlap seen bytes (it fills a hole / looks like late data).
//!   * `tcp.analysis.fast_retransmission` — retransmission that follows >= 3
//!     duplicate ACKs of the same ack number from the opposite direction (the
//!     duplicate ack number equals the retransmitted segment's seq).
//!   * `tcp.analysis.lost_segment` — payload-bearing segment whose seq is greater
//!     than the expected next sequence number (gap before it).
//!   * `tcp.analysis.duplicate_ack` + `tcp.analysis.duplicate_ack_num` — pure ACK
//!     (no payload, no SYN/FIN/RST, not keep-alive) whose ack number equals the
//!     previous pure ACK's ack number from the same direction.
//!   * `tcp.analysis.zero_window` — segment advertising `window_size_value == 0`.
//!   * `tcp.analysis.window_full` — approximation: a payload-bearing segment whose
//!     end `seq + len` equals `ack + window` of the opposite direction's last
//!     ACK-flag segment with `window > 0` (the sender filled the receiver's
//!     advertised window; window scaling and SACK options are ignored).
//!   * `tcp.analysis.keep_alive` — basic Wireshark-style keep-alive heuristic: a
//!     non-SYN/FIN/RST segment with `len <= 1` whose seq is one less than the
//!     direction's expected next seq (probe), or its pure-ACK counterpart
//!     (`len == 0`, ack unchanged, seq one less than the previous sequence end).
//!   * `tcp.analysis.ack_rtt` (f64 seconds) — for payload-bearing segments: time
//!     between the segment's frame timestamp and the first ACK in the opposite
//!     direction that acknowledges at least `seq + len`. Attached to the segment's
//!     frame; pending segments are removed once acknowledged and capped in number.
//!
//! Sequence arithmetic uses `u32` wrapping deltas converted to `i32` and then to
//! `i64` offsets relative to the direction's first sequence number, so streams
//! crossing `u32::MAX` compare correctly (within the usual ±2^31 window).
//!
//! Also exposes flow statistics for the DSL agent (M23): [`flow_metrics`],
//! [`endpoint_stats`] and [`timeline`]. All outputs are deterministic (sorted,
//! no hash-map iteration order, no wall-clock timestamps).

use crate::flow::{Endpoint, FlowTable, IpAddrKey, Transport};
use crate::types::{Field, FieldValue, Layer, Packet};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Upper bound on unacknowledged payload segments tracked per direction for
/// `tcp.analysis.ack_rtt` (oldest entries are dropped first).
const MAX_PENDING: usize = 1024;

/// Upper bound on the number of buckets `timeline` allocates when the capture
/// spans a huge time range relative to `bucket_secs`; beyond it only non-empty
/// buckets are emitted.
const MAX_TIMELINE_BUCKETS: usize = 1_000_000;

// ---------------------------------------------------------------------------
// Public stats types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FlowMetrics {
    pub stream: u32,
    pub proto: &'static str,
    pub client: String,
    pub server: String,
    pub packets: u64,
    pub bytes: u64,
    pub duration: f64,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub retransmissions: u64,
    pub dup_acks: u64,
    pub zero_windows: u64,
    pub rtt_syn: Option<f64>,
    pub rtt_avg: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointStat {
    pub addr: String,
    pub port: u16,
    pub packets: u64,
    pub bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TimelineBucket {
    pub start_sec: f64,
    pub frames: u64,
    pub bytes: u64,
}

// ---------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------

fn make_field(protocol: &str, name: &str, label: &str, value: FieldValue, display: String) -> Field {
    Field {
        name: name.to_string(),
        label: label.to_string(),
        value,
        display,
        protocol: protocol.to_string(),
    }
}

fn layer_u64(layer: &Layer, name: &str) -> Option<u64> {
    layer.fields.iter().find_map(|f| match (&f.name[..], &f.value) {
        (n, FieldValue::U64(v)) if n == name => Some(*v),
        _ => None,
    })
}

fn layer_bool(layer: &Layer, name: &str) -> bool {
    layer
        .fields
        .iter()
        .any(|f| f.name == name && matches!(f.value, FieldValue::Bool(true)))
}

fn layer_str<'a>(layer: &'a Layer, name: &str) -> Option<&'a str> {
    layer
        .fields
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.value.as_str())
}

fn layer_f64(layer: &Layer, name: &str) -> Option<f64> {
    layer.fields.iter().find_map(|f| match (&f.name[..], &f.value) {
        (n, FieldValue::Float(v)) if n == name => Some(*v),
        _ => None,
    })
}

fn has_field(layer: &Layer, name: &str) -> bool {
    layer.fields.iter().any(|f| f.name == name)
}

fn fmt_float(v: f64) -> String {
    // Normalize negative zero so display output is stable.
    let v = if v == 0.0 { 0.0 } else { v };
    format!("{:.9}", v)
}

// ---------------------------------------------------------------------------
// annotate
// ---------------------------------------------------------------------------

/// Annotate `frames` in place with frame timing fields and `tcp.analysis.*`
/// fields. Idempotent: existing fields are left alone.
pub fn annotate(frames: &mut [Packet], _flows: &FlowTable) {
    annotate_frame_times(frames);
    annotate_tcp_analysis(frames);
}

fn annotate_frame_times(frames: &mut [Packet]) {
    if frames.is_empty() {
        return;
    }
    let ts: Vec<f64> = frames.iter().map(|p| p.meta.ts_epoch()).collect();
    let first = ts[0];
    for (i, pkt) in frames.iter_mut().enumerate() {
        let rel = ts[i] - first;
        let delta = if i == 0 { 0.0 } else { ts[i] - ts[i - 1] };
        let Some(layer) = pkt.layers.iter_mut().find(|l| l.protocol == "frame") else {
            continue;
        };
        let proto = layer.protocol.clone();
        if !has_field(layer, "frame.time_relative") {
            layer.fields.push(make_field(
                &proto,
                "frame.time_relative",
                "Time since first frame",
                FieldValue::Float(rel),
                fmt_float(rel),
            ));
        }
        if !has_field(layer, "frame.time_delta") {
            layer.fields.push(make_field(
                &proto,
                "frame.time_delta",
                "Time since previous frame",
                FieldValue::Float(delta),
                fmt_float(delta),
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// TCP analysis
// ---------------------------------------------------------------------------

struct AddedField {
    name: &'static str,
    label: &'static str,
    value: FieldValue,
    display: String,
}

impl AddedField {
    fn bool_true(name: &'static str, label: &'static str) -> Self {
        AddedField {
            name,
            label,
            value: FieldValue::Bool(true),
            display: "1".to_string(),
        }
    }
}

struct TcpSeg {
    idx: usize,
    ts: f64,
    stream: u32,
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    fin: bool,
    rst: bool,
    len: u32,
    window: u16,
    dir_a2b: bool,
}

struct PendingSeg {
    frame_idx: usize,
    end_rel: i64,
    ts: f64,
}

#[derive(Default)]
struct DirState {
    anchor: Option<u32>,
    /// Highest sequence end seen in this direction (SYN/FIN consume one).
    next_seq_rel: Option<i64>,
    /// Merged, sorted intervals of payload bytes already seen, relative offsets.
    seen: Vec<(i64, i64)>,
    /// (ack, window) of the last pure ACK sent by this direction.
    last_pure_ack: Option<(u32, u16)>,
    dup_ack_count: u32,
    prev_ack: Option<u32>,
    /// (ack, window) of the last ACK-flag segment sent by this direction.
    last_ack_window: Option<(u32, u16)>,
    pending: Vec<PendingSeg>,
}

impl DirState {
    /// Convert an absolute sequence number into an offset relative to the
    /// direction's anchor, setting the anchor on first use.
    fn rel(&mut self, seq: u32) -> i64 {
        let anchor = *self.anchor.get_or_insert(seq);
        (seq.wrapping_sub(anchor) as i32) as i64
    }
}

#[derive(Default)]
struct FlowState {
    a2b: DirState,
    b2a: DirState,
}

fn frame_endpoints(pkt: &Packet, tcp: &Layer) -> Option<(Endpoint, Endpoint)> {
    let sport = layer_u64(tcp, "tcp.srcport")? as u16;
    let dport = layer_u64(tcp, "tcp.dstport")? as u16;
    if let Some(ip) = pkt.layer("ip") {
        let sip = Ipv4Addr::from_str(layer_str(ip, "ip.src")?).ok()?.octets();
        let dip = Ipv4Addr::from_str(layer_str(ip, "ip.dst")?).ok()?.octets();
        Some((
            Endpoint {
                ip: IpAddrKey::V4(sip),
                port: sport,
            },
            Endpoint {
                ip: IpAddrKey::V4(dip),
                port: dport,
            },
        ))
    } else if let Some(ip6) = pkt.layer("ipv6") {
        let sip = Ipv6Addr::from_str(layer_str(ip6, "ipv6.src")?).ok()?.octets();
        let dip = Ipv6Addr::from_str(layer_str(ip6, "ipv6.dst")?).ok()?.octets();
        Some((
            Endpoint {
                ip: IpAddrKey::V6(sip),
                port: sport,
            },
            Endpoint {
                ip: IpAddrKey::V6(dip),
                port: dport,
            },
        ))
    } else {
        None
    }
}

fn collect_segments(frames: &[Packet]) -> Vec<TcpSeg> {
    let mut out = Vec::new();
    for (idx, pkt) in frames.iter().enumerate() {
        let Some(tcp) = pkt.layer("tcp") else {
            continue;
        };
        let Some(stream) = layer_u64(tcp, "tcp.stream") else {
            continue;
        };
        let Some((src, dst)) = frame_endpoints(pkt, tcp) else {
            continue;
        };
        let raw_flags = layer_u64(tcp, "tcp.flags").unwrap_or(0) as u16;
        let syn = layer_bool(tcp, "tcp.flags.syn") || (raw_flags & 0x002) != 0;
        let ack_flag = layer_bool(tcp, "tcp.flags.ack") || (raw_flags & 0x010) != 0;
        let fin = layer_bool(tcp, "tcp.flags.fin") || (raw_flags & 0x001) != 0;
        let rst = layer_bool(tcp, "tcp.flags.rst") || (raw_flags & 0x004) != 0;
        out.push(TcpSeg {
            idx,
            ts: pkt.meta.ts_epoch(),
            stream: stream as u32,
            seq: layer_u64(tcp, "tcp.seq").unwrap_or(0) as u32,
            ack: layer_u64(tcp, "tcp.ack").unwrap_or(0) as u32,
            syn,
            ack_flag,
            fin,
            rst,
            len: layer_u64(tcp, "tcp.len").unwrap_or(0) as u32,
            window: layer_u64(tcp, "tcp.window_size_value").unwrap_or(0) as u16,
            // Same ordering as `FlowKey::new`: the lower endpoint is `a`.
            dir_a2b: src <= dst,
        });
    }
    out
}

fn insert_interval(seen: &mut Vec<(i64, i64)>, s: i64, e: i64) {
    if e <= s {
        return;
    }
    let start_idx = seen.partition_point(|&(_, b)| b < s);
    let end_idx = seen.partition_point(|&(a, _)| a <= e);
    if start_idx >= end_idx {
        seen.insert(start_idx, (s, e));
        return;
    }
    let ns = s.min(seen[start_idx].0);
    let ne = e.max(seen[end_idx - 1].1);
    let _ = seen.splice(start_idx..end_idx, std::iter::once((ns, ne)));
}

fn annotate_tcp_analysis(frames: &mut [Packet]) {
    let segments = collect_segments(frames);
    if segments.is_empty() {
        return;
    }
    let mut states: BTreeMap<u32, FlowState> = BTreeMap::new();
    let mut adds: Vec<Vec<AddedField>> = (0..frames.len()).map(|_| Vec::new()).collect();

    for seg in &segments {
        let st = states.entry(seg.stream).or_default();
        let (d, opp) = if seg.dir_a2b {
            (&mut st.a2b, &mut st.b2a)
        } else {
            (&mut st.b2a, &mut st.a2b)
        };

        let rel_seq = d.rel(seg.seq);
        let rel_ack = if seg.ack_flag {
            Some(opp.rel(seg.ack))
        } else {
            None
        };

        // Keep-alive heuristic (checked before retransmission so a 1-byte probe
        // at next_seq - 1 is not misclassified as a retransmission).
        let ctrl = seg.syn || seg.fin || seg.rst;
        let one_behind_next = d.next_seq_rel == Some(rel_seq + 1);
        let keepalive_probe = !ctrl && seg.len <= 1 && one_behind_next;
        let keepalive_ack = !ctrl
            && seg.ack_flag
            && seg.len == 0
            && d.prev_ack == Some(seg.ack)
            && one_behind_next;
        let keep_alive = keepalive_probe || keepalive_ack;

        // Retransmission: payload range overlaps already-seen bytes.
        let seg_end = rel_seq + seg.len as i64;
        let retrans = seg.len > 0
            && !keep_alive
            && d.seen.iter().any(|&(a, b)| rel_seq < b && a < seg_end);

        // Out of order: late data behind the highest sequence seen, not a retrans.
        let out_of_order = seg.len > 0
            && !keep_alive
            && !retrans
            && d.next_seq_rel.map(|next| rel_seq < next).unwrap_or(false);

        // Lost segment: a gap between the expected next seq and this segment.
        let lost = seg.len > 0
            && !keep_alive
            && d.next_seq_rel.map(|next| rel_seq > next).unwrap_or(false);

        // Duplicate ACK: pure ACK repeating the previous pure ACK's ack number
        // with an unchanged advertised window (window updates are not dup ACKs).
        let pure_ack = seg.ack_flag && !ctrl && seg.len == 0;
        let mut dup_ack = false;
        if pure_ack && !keep_alive {
            match d.last_pure_ack {
                Some((prev_ack, prev_win)) if prev_ack == seg.ack && prev_win == seg.window => {
                    dup_ack = true;
                    d.dup_ack_count = d.dup_ack_count.saturating_add(1);
                }
                _ => {
                    d.last_pure_ack = Some((seg.ack, seg.window));
                    d.dup_ack_count = 0;
                }
            }
        }

        // Fast retransmission: retrans of a segment with >= 3 duplicate ACKs
        // for that seq number in the opposite direction.
        let fast_retrans = retrans
            && opp.last_pure_ack.map(|(a, _)| a) == Some(seg.seq)
            && opp.dup_ack_count >= 3;

        // Window full (approximation): segment end reaches the right edge of the
        // receiver's last advertised window.
        let window_full = seg.len > 0
            && !keep_alive
            && match opp.last_ack_window {
                Some((oack, owin)) => {
                    owin > 0
                        && seg.seq.wrapping_add(seg.len) == oack.wrapping_add(owin as u32)
                }
                None => false,
            };

        let zero_window = seg.window == 0;

        // ACK RTT: this segment's ACK acknowledges pending payload segments sent
        // by the opposite direction.
        if let Some(ack_rel) = rel_ack {
            if !opp.pending.is_empty() {
                let mut remaining = Vec::with_capacity(opp.pending.len());
                for p in opp.pending.drain(..) {
                    if p.end_rel <= ack_rel && ack_rel - p.end_rel <= (1i64 << 30) {
                        let rtt = seg.ts - p.ts;
                        if rtt >= 0.0 && rtt.is_finite() {
                            adds[p.frame_idx].push(AddedField {
                                name: "tcp.analysis.ack_rtt",
                                label: "Time since segment acknowledged",
                                value: FieldValue::Float(rtt),
                                display: fmt_float(rtt),
                            });
                        }
                    } else {
                        remaining.push(p);
                    }
                }
                opp.pending = remaining;
            }
        }

        // Record annotations on this frame.
        if retrans {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.retransmission",
                "TCP Retransmission",
            ));
        }
        if fast_retrans {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.fast_retransmission",
                "TCP Fast Retransmission",
            ));
        }
        if out_of_order {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.out_of_order",
                "TCP Out-Of-Order",
            ));
        }
        if lost {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.lost_segment",
                "TCP Previous segment not captured",
            ));
        }
        if dup_ack {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.duplicate_ack",
                "TCP Dup ACK",
            ));
            adds[seg.idx].push(AddedField {
                name: "tcp.analysis.duplicate_ack_num",
                label: "Duplicate ACK Number",
                value: FieldValue::U64(seg.ack as u64),
                display: seg.ack.to_string(),
            });
        }
        if zero_window {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.zero_window",
                "TCP ZeroWindow",
            ));
        }
        if window_full {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.window_full",
                "TCP Window Full",
            ));
        }
        if keep_alive {
            adds[seg.idx].push(AddedField::bool_true(
                "tcp.analysis.keep_alive",
                "TCP Keep-Alive",
            ));
        }

        // Update directional state.
        if seg.len > 0 {
            insert_interval(&mut d.seen, rel_seq, seg_end);
        }
        let end_with_ctrl = rel_seq
            + seg.len as i64
            + if seg.syn { 1 } else { 0 }
            + if seg.fin { 1 } else { 0 };
        d.next_seq_rel = Some(match d.next_seq_rel {
            Some(prev) => prev.max(end_with_ctrl),
            None => end_with_ctrl,
        });
        if seg.ack_flag {
            d.prev_ack = Some(seg.ack);
            d.last_ack_window = Some((seg.ack, seg.window));
        }
        if seg.len > 0 && !keep_alive {
            // A retransmission of the same byte range supersedes the older
            // pending entry so RTT is reported on the segment that is acked.
            d.pending.retain(|p| p.end_rel != seg_end);
            d.pending.push(PendingSeg {
                frame_idx: seg.idx,
                end_rel: seg_end,
                ts: seg.ts,
            });
            if d.pending.len() > MAX_PENDING {
                let drop = d.pending.len() - MAX_PENDING;
                d.pending.drain(..drop);
            }
        }
    }

    // Apply accumulated annotations to the tcp layers (skip existing fields so
    // fields already emitted by the per-frame dissector are not duplicated).
    for (pkt, fields) in frames.iter_mut().zip(adds.into_iter()) {
        if fields.is_empty() {
            continue;
        }
        let Some(layer) = pkt.layers.iter_mut().find(|l| l.protocol == "tcp") else {
            continue;
        };
        let proto = layer.protocol.clone();
        for f in fields {
            if has_field(layer, f.name) {
                continue;
            }
            layer
                .fields
                .push(make_field(&proto, f.name, f.label, f.value, f.display));
        }
    }
}

// ---------------------------------------------------------------------------
// Flow metrics / endpoint stats / timeline (DSL agent API, M23)
// ---------------------------------------------------------------------------

/// Per-flow metrics derived from a `FlowTable` and the annotated frames.
///
/// * `retransmissions` / `dup_acks` / `zero_windows` count the corresponding
///   `tcp.analysis.*` fields on the flow's frames.
/// * `rtt_syn` is the latency from the client SYN to the server SYN-ACK
///   (`None` when either is missing or the timestamps are out of order).
/// * `rtt_avg` is the mean of the flow's `tcp.analysis.ack_rtt` values.
///
/// Sorted by `stream` (then `proto`, `client`, `server` for ties between TCP and
/// UDP stream indices). Deterministic.
pub fn flow_metrics(frames: &[Packet], flows: &FlowTable) -> Vec<FlowMetrics> {
    let mut counts: BTreeMap<u32, (u64, u64, u64)> = BTreeMap::new();
    let mut rtt_sums: BTreeMap<u32, (f64, u64)> = BTreeMap::new();
    let mut syn_ts: BTreeMap<u32, f64> = BTreeMap::new();
    let mut synack_ts: BTreeMap<u32, f64> = BTreeMap::new();

    for p in frames {
        let Some(layer) = p.layer("tcp") else {
            continue;
        };
        let Some(stream) = layer_u64(layer, "tcp.stream") else {
            continue;
        };
        let stream = stream as u32;
        let e = counts.entry(stream).or_insert((0, 0, 0));
        if layer_bool(layer, "tcp.analysis.retransmission") {
            e.0 += 1;
        }
        if layer_bool(layer, "tcp.analysis.duplicate_ack") {
            e.1 += 1;
        }
        if layer_bool(layer, "tcp.analysis.zero_window") {
            e.2 += 1;
        }
        if let Some(rtt) = layer_f64(layer, "tcp.analysis.ack_rtt") {
            let s = rtt_sums.entry(stream).or_insert((0.0, 0));
            s.0 += rtt;
            s.1 += 1;
        }
        let syn = layer_bool(layer, "tcp.flags.syn");
        let ack = layer_bool(layer, "tcp.flags.ack");
        if syn && !ack {
            syn_ts.entry(stream).or_insert(p.meta.ts_epoch());
        } else if syn && ack {
            synack_ts.entry(stream).or_insert(p.meta.ts_epoch());
        }
    }

    let mut out = Vec::with_capacity(flows.flows().len());
    for f in flows.flows() {
        let is_tcp = f.key.transport == Transport::Tcp;
        let (retrans, dup, zero) = if is_tcp {
            counts.get(&f.stream).copied().unwrap_or((0, 0, 0))
        } else {
            (0, 0, 0)
        };
        let rtt_avg = if is_tcp {
            rtt_sums
                .get(&f.stream)
                .and_then(|(sum, n)| if *n > 0 { Some(*sum / *n as f64) } else { None })
        } else {
            None
        };
        let rtt_syn = if is_tcp {
            match (syn_ts.get(&f.stream), synack_ts.get(&f.stream)) {
                (Some(a), Some(b)) if b - a >= 0.0 => Some(b - a),
                _ => None,
            }
        } else {
            None
        };
        let client_is_a = f.client == f.key.a;
        let (bytes_c2s, bytes_s2c) = if client_is_a {
            (f.bytes_a2b, f.bytes_b2a)
        } else {
            (f.bytes_b2a, f.bytes_a2b)
        };
        out.push(FlowMetrics {
            stream: f.stream,
            proto: f.key.transport.as_str(),
            client: f.client.to_string(),
            server: f.server().to_string(),
            packets: f.packet_count() as u64,
            bytes: f.byte_count(),
            duration: f.duration_s(),
            bytes_c2s,
            bytes_s2c,
            retransmissions: retrans,
            dup_acks: dup,
            zero_windows: zero,
            rtt_syn,
            rtt_avg,
        });
    }
    out.sort_by(|a, b| {
        a.stream
            .cmp(&b.stream)
            .then(a.proto.cmp(b.proto))
            .then(a.client.cmp(&b.client))
            .then(a.server.cmp(&b.server))
    });
    out
}

/// Aggregate per-endpoint statistics over IPv4/IPv6 + TCP/UDP frames.
///
/// Rows are keyed by `(proto, addr, port)`; `bytes` is the sum of frame byte
/// lengths the endpoint appeared in (`tx_bytes + rx_bytes`), `packets` counts
/// each frame the endpoint appeared in once. Sorted by `bytes` descending, then
/// `addr`, then `port`. Deterministic.
pub fn endpoint_stats(frames: &[Packet]) -> Vec<EndpointStat> {
    let mut map: BTreeMap<(&'static str, String, u16), EndpointStat> = BTreeMap::new();
    for p in frames {
        let (proto, tlayer) = if let Some(l) = p.layer("tcp") {
            ("tcp", l)
        } else if let Some(l) = p.layer("udp") {
            ("udp", l)
        } else {
            continue;
        };
        let (src_ip, dst_ip) = if let Some(l) = p.layer("ip") {
            (layer_str(l, "ip.src"), layer_str(l, "ip.dst"))
        } else if let Some(l) = p.layer("ipv6") {
            (layer_str(l, "ipv6.src"), layer_str(l, "ipv6.dst"))
        } else {
            continue;
        };
        let (Some(src_ip), Some(dst_ip)) = (src_ip, dst_ip) else {
            continue;
        };
        let Some(sport) = layer_u64(tlayer, &format!("{proto}.srcport")) else {
            continue;
        };
        let Some(dport) = layer_u64(tlayer, &format!("{proto}.dstport")) else {
            continue;
        };
        let (sport, dport) = (sport as u16, dport as u16);
        let bytes = p.meta.captured_len as u64;

        let src = map
            .entry((proto, src_ip.to_string(), sport))
            .or_insert_with(|| EndpointStat {
                addr: src_ip.to_string(),
                port: sport,
                packets: 0,
                bytes: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            });
        src.packets += 1;
        src.bytes += bytes;
        src.tx_bytes += bytes;

        let dst = map
            .entry((proto, dst_ip.to_string(), dport))
            .or_insert_with(|| EndpointStat {
                addr: dst_ip.to_string(),
                port: dport,
                packets: 0,
                bytes: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            });
        dst.packets += 1;
        dst.bytes += bytes;
        dst.rx_bytes += bytes;
    }
    let mut out: Vec<EndpointStat> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then(a.addr.cmp(&b.addr))
            .then(a.port.cmp(&b.port))
    });
    out
}

/// Frame/byte counts in fixed-width time buckets starting at the first frame's
/// timestamp (`start_sec = first_ts + bucket_index * bucket_secs`).
///
/// Returns an empty vector for an empty capture or a non-positive / non-finite
/// bucket width. Only buckets up to the last frame seen are emitted. If the
/// span would exceed `MAX_TIMELINE_BUCKETS`, only non-empty buckets are emitted.
/// Deterministic.
pub fn timeline(frames: &[Packet], bucket_secs: f64) -> Vec<TimelineBucket> {
    if frames.is_empty() || !bucket_secs.is_finite() || bucket_secs <= 0.0 {
        return Vec::new();
    }
    let mut first_ts = f64::INFINITY;
    for p in frames {
        let ts = p.meta.ts_epoch();
        if ts < first_ts {
            first_ts = ts;
        }
    }
    let mut buckets: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for p in frames {
        let ts = p.meta.ts_epoch();
        let idx = ((ts - first_ts) / bucket_secs).floor();
        if !idx.is_finite() || idx < 0.0 {
            continue;
        }
        let idx = idx as u64;
        let e = buckets.entry(idx).or_insert((0, 0));
        e.0 += 1;
        e.1 += p.meta.captured_len as u64;
    }
    let Some(max_idx) = buckets.keys().next_back().copied() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if max_idx as usize >= MAX_TIMELINE_BUCKETS {
        for (idx, (f, b)) in buckets {
            out.push(TimelineBucket {
                start_sec: first_ts + idx as f64 * bucket_secs,
                frames: f,
                bytes: b,
            });
        }
        return out;
    }
    for idx in 0..=max_idx {
        let (f, b) = buckets.get(&idx).copied().unwrap_or((0, 0));
        out.push(TimelineBucket {
            start_sec: first_ts + idx as f64 * bucket_secs,
            frames: f,
            bytes: b,
        });
    }
    out
}

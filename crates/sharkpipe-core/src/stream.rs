//! Stream-level post-pass: reassembles TCP directional byte streams, runs
//! application-layer dissectors (TLS, HTTP/1, HTTP/2, WebSocket, MQTT, SMTP,
//! DNS-over-TCP, SSH) over them, and attaches the resulting protocol layers to
//! the frame where each message completes.

use crate::dissect::{
    dns, ftp, grpc, http, http2, kerberos, ldap, mqtt, mysql, pgsql, redis, sip, smb2, smtp, ssh,
    tls, websocket,
};
use crate::flow::{Flow, FlowTable, Transport};
use crate::types::{ExpertInfo, Field, FieldValue, Packet, Severity};
use sharkpipe_tlsdecrypt::KeyLog;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub frame: u32,
}

/// A reassembled byte stream with per-byte frame attribution.
#[derive(Debug, Clone, Default)]
pub struct ByteStream {
    pub bytes: Vec<u8>,
    pub spans: Vec<Span>,
}

impl ByteStream {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append `data` attributed to `frame`. Adjacent spans from the same frame
    /// are merged.
    pub fn push(&mut self, frame: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(data);
        let end = self.bytes.len();
        if let Some(last) = self.spans.last_mut() {
            if last.frame == frame && last.end == start {
                last.end = end;
                return;
            }
        }
        self.spans.push(Span { start, end, frame });
    }

    /// Append another stream's bytes/spans after this stream's bytes.
    pub fn append(&mut self, other: &ByteStream) {
        let off = self.bytes.len();
        if off == 0 {
            self.bytes = other.bytes.clone();
            self.spans = other.spans.clone();
            return;
        }
        self.bytes.extend_from_slice(&other.bytes);
        for s in &other.spans {
            let s2 = Span {
                start: s.start + off,
                end: s.end + off,
                frame: s.frame,
            };
            if let Some(last) = self.spans.last_mut() {
                if last.frame == s2.frame && last.end == s2.start {
                    last.end = s2.end;
                    continue;
                }
            }
            self.spans.push(s2);
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Frame number that contributed the byte at `offset`.
    pub fn frame_at(&self, offset: usize) -> Option<u32> {
        match self.spans.binary_search_by(|s| {
            if offset < s.start {
                std::cmp::Ordering::Greater
            } else if offset >= s.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            Ok(i) => Some(self.spans[i].frame),
            Err(_) => None,
        }
    }

    /// Frame number where the message occupying `[start, end)` completes.
    pub fn completing_frame(&self, end: usize) -> Option<u32> {
        if end == 0 || end > self.bytes.len() {
            return self.frame_at(self.bytes.len().saturating_sub(1));
        }
        self.frame_at(end - 1)
    }

    /// All distinct frames contributing to `[start, end)` in stream order.
    pub fn frames_for(&self, start: usize, end: usize) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        for s in &self.spans {
            if s.end <= start || s.start >= end {
                continue;
            }
            if out.last() != Some(&s.frame) {
                out.push(s.frame);
            }
        }
        out
    }

    /// Drop the first `offset` bytes, shifting spans.
    pub fn slice_from(&self, offset: usize) -> ByteStream {
        if offset >= self.bytes.len() {
            return ByteStream::new();
        }
        let mut out = ByteStream::new();
        for s in &self.spans {
            if s.end <= offset {
                continue;
            }
            let st = s.start.max(offset);
            out.push(s.frame, &self.bytes[st..s.end]);
        }
        out
    }
}

/// A protocol layer to attach to a frame (built by a stream dissector).
#[derive(Debug, Clone)]
pub struct StreamLayer {
    pub protocol: String,
    pub name: String,
    pub fields: Vec<Field>,
    pub expert: Vec<ExpertInfo>,
}

/// One layer attachment at one frame.
#[derive(Debug, Clone)]
pub struct StreamEvent {
    pub frame: u32,
    pub layer: StreamLayer,
    pub info: Option<String>,
}

impl StreamEvent {
    pub fn new(frame: u32, protocol: &str, name: &str) -> Self {
        StreamEvent {
            frame,
            layer: StreamLayer {
                protocol: protocol.to_string(),
                name: name.to_string(),
                fields: Vec::new(),
                expert: Vec::new(),
            },
            info: None,
        }
    }

    pub fn field(
        &mut self,
        name: &str,
        label: &str,
        value: FieldValue,
        display: impl Into<String>,
    ) {
        self.layer.fields.push(Field {
            name: name.to_string(),
            label: label.to_string(),
            value,
            display: display.into(),
            protocol: self.layer.protocol.clone(),
        });
    }

    pub fn expert(&mut self, severity: Severity, group: &str, message: &str) {
        self.layer.expert.push(ExpertInfo {
            severity,
            group: group.to_string(),
            message: message.to_string(),
        });
    }

    pub fn set_info(&mut self, info: impl Into<String>) {
        self.info = Some(info.into());
    }
}

fn looks_like_tls(p: &[u8]) -> bool {
    p.len() >= 5 && matches!(p[0], 0x14..=0x17) && p[1] == 0x03 && p[2] <= 0x04
}

fn looks_like_http(p: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    p.starts_with(b"HTTP/1.") || METHODS.iter().any(|m| p.starts_with(m))
}

fn looks_like_ssh(p: &[u8]) -> bool {
    p.starts_with(b"SSH-")
}

fn looks_like_mqtt(p: &[u8]) -> bool {
    // CONNECT packet: type 1, flags 0, followed by remaining-length byte(s) and
    // the protocol name "MQTT" / "MQIsdp".
    p.len() >= 8 && p[0] == 0x10 && (contains(p, b"MQTT") || contains(p, b"MQIsdp"))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

fn looks_like_smtp(p: &[u8]) -> bool {
    p.starts_with(b"220 ") || p.starts_with(b"EHLO ") || p.starts_with(b"HELO ")
}

/// Minimum number of streamable TCP flows before the stream post-pass is
/// parallelized (small captures stay sequential to avoid thread overhead).
#[cfg(not(target_arch = "wasm32"))]
const PARALLEL_MIN_FLOWS: usize = 8;
/// Minimum total flow byte count before the stream post-pass is parallelized.
#[cfg(not(target_arch = "wasm32"))]
const PARALLEL_MIN_BYTES: u64 = 64 * 1024;

// Compile-time check: `KeyLog` is shared read-only across stream workers.
const _: fn() = || {
    fn assert_sync<T: Sync>() {}
    assert_sync::<KeyLog>();
};

/// Run the stream post-pass over all TCP flows and attach events to frames.
///
/// Flows are processed in parallel when there are enough of them (see
/// [`PARALLEL_MIN_FLOWS`] / [`PARALLEL_MIN_BYTES`]) using `std::thread::scope`
/// with no external dependencies. Each flow is reassembled and dissected
/// independently; worker-local event lists are merged back in flow order, so
/// the event sequence — and therefore the output — is identical to the
/// sequential implementation ([`dissect_streams_sequential`]).
pub fn dissect_streams(frames: &mut [Packet], flows: &FlowTable, keylog: Option<&KeyLog>) {
    // wasm32-unknown-unknown has no threads: always use the sequential path
    // (identical output by construction).
    #[cfg(target_arch = "wasm32")]
    let events = collect_events_sequential(flows, keylog);
    #[cfg(not(target_arch = "wasm32"))]
    let events = collect_events_parallel(flows, keylog);
    apply_events(frames, events);
}

/// Sequential reference implementation of [`dissect_streams`].
pub fn dissect_streams_sequential(
    frames: &mut [Packet],
    flows: &FlowTable,
    keylog: Option<&KeyLog>,
) {
    let events = collect_events_sequential(flows, keylog);
    apply_events(frames, events);
}

fn collect_events_sequential(flows: &FlowTable, keylog: Option<&KeyLog>) -> Vec<StreamEvent> {
    let mut events: Vec<StreamEvent> = Vec::new();
    for flow in flows.flows() {
        if flow.key.transport != Transport::Tcp {
            continue;
        }
        let Some((c2s_buf, s2c_buf)) = flow.ordered_tcp_buffers() else {
            continue;
        };
        if !c2s_buf.has_data() && !s2c_buf.has_data() {
            continue;
        }
        let c2s = c2s_buf.byte_stream();
        let s2c = s2c_buf.byte_stream();
        process_flow(flow, &c2s, &s2c, keylog, &mut events);
    }
    events
}

/// Dissect one flow into `out` (worker body shared by both paths).
#[cfg(not(target_arch = "wasm32"))]
fn collect_flow_events(flow: &Flow, keylog: Option<&KeyLog>, out: &mut Vec<StreamEvent>) {
    let Some((c2s_buf, s2c_buf)) = flow.ordered_tcp_buffers() else {
        return;
    };
    if !c2s_buf.has_data() && !s2c_buf.has_data() {
        return;
    }
    let c2s = c2s_buf.byte_stream();
    let s2c = s2c_buf.byte_stream();
    process_flow(flow, &c2s, &s2c, keylog, out);
}

#[cfg(not(target_arch = "wasm32"))]
fn collect_events_parallel(flows: &FlowTable, keylog: Option<&KeyLog>) -> Vec<StreamEvent> {
    let all = flows.flows();
    let mut eligible: Vec<usize> = Vec::new();
    let mut total_bytes: u64 = 0;
    for (idx, flow) in all.iter().enumerate() {
        if flow.key.transport != Transport::Tcp {
            continue;
        }
        let Some((c2s_buf, s2c_buf)) = flow.ordered_tcp_buffers() else {
            continue;
        };
        if !c2s_buf.has_data() && !s2c_buf.has_data() {
            continue;
        }
        eligible.push(idx);
        total_bytes = total_bytes.saturating_add(flow.byte_count());
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if workers <= 1 || eligible.len() < PARALLEL_MIN_FLOWS || total_bytes < PARALLEL_MIN_BYTES {
        return collect_events_sequential(flows, keylog);
    }
    let workers = workers.min(eligible.len());
    let chunk_size = eligible.len().div_ceil(workers);

    // Each worker processes a contiguous chunk of eligible flows in ascending
    // flow order, so joining the chunks in spawn order reproduces the exact
    // sequential event order.
    let mut chunks: Vec<Vec<(usize, Vec<StreamEvent>)>> = Vec::with_capacity(workers);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for chunk in eligible.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut out: Vec<(usize, Vec<StreamEvent>)> = Vec::with_capacity(chunk.len());
                for &idx in chunk {
                    let mut evs: Vec<StreamEvent> = Vec::new();
                    collect_flow_events(&all[idx], keylog, &mut evs);
                    out.push((idx, evs));
                }
                out
            }));
        }
        for handle in handles {
            match handle.join() {
                Ok(res) => chunks.push(res),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });

    let mut events: Vec<StreamEvent> = Vec::new();
    for chunk in chunks {
        for (_, evs) in chunk {
            events.extend(evs);
        }
    }
    events
}

fn process_flow(
    flow: &Flow,
    c2s: &ByteStream,
    s2c: &ByteStream,
    keylog: Option<&KeyLog>,
    out: &mut Vec<StreamEvent>,
) {
    let is_tls = [flow.client.port, flow.server().port]
        .iter()
        .any(|p| matches!(p, 443 | 8443 | 993 | 995))
        || looks_like_tls(&c2s.bytes[..c2s.len().min(5)])
        || looks_like_tls(&s2c.bytes[..s2c.len().min(5)]);
    if is_tls {
        let outcome = tls::dissect_stream(c2s, s2c, keylog, flow.stream);
        out.extend(outcome.events);
        if let Some((pc2s, ps2c)) = outcome.plaintext {
            dissect_plain_stream(flow, &pc2s, &ps2c, outcome.alpn.as_deref(), out);
        }
        return;
    }
    dissect_plain_stream(flow, c2s, s2c, None, out);
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn dissect_plain_stream(
    flow: &Flow,
    c2s: &ByteStream,
    s2c: &ByteStream,
    alpn: Option<&str>,
    out: &mut Vec<StreamEvent>,
) {
    let ports = [flow.client.port, flow.server().port];
    let is_port = |list: &[u16]| ports.iter().any(|p| list.contains(p));

    if (alpn == Some("h2") || c2s.bytes.starts_with(H2_PREFACE)) && !is_port(&[53]) {
        http2::dissect_stream(c2s, s2c, out);
        grpc::dissect_stream(c2s, s2c, out);
    } else if is_port(&[53]) {
        dns::dissect_tcp_stream(c2s, s2c, out);
    } else if is_port(&[80, 8000, 8080, 8888])
        || looks_like_http(&c2s.bytes[..c2s.len().min(16)])
        || looks_like_http(&s2c.bytes[..s2c.len().min(16)])
    {
        let outcome = http::dissect_stream(c2s, s2c, out);
        if let Some(up) = outcome.websocket {
            let ws_c2s = c2s.slice_from(up.c2s_offset);
            let ws_s2c = s2c.slice_from(up.s2c_offset);
            websocket::dissect_stream(&ws_c2s, &ws_s2c, out);
        }
    } else if is_port(&[22]) || looks_like_ssh(&c2s.bytes) || looks_like_ssh(&s2c.bytes) {
        ssh::dissect_stream(c2s, s2c, out);
    } else if is_port(&[1883, 8883]) || looks_like_mqtt(&c2s.bytes) || looks_like_mqtt(&s2c.bytes) {
        mqtt::dissect_stream(c2s, s2c, out);
    } else if is_port(&[25, 465, 587])
        || looks_like_smtp(&c2s.bytes[..c2s.len().min(6)])
        || looks_like_smtp(&s2c.bytes[..s2c.len().min(6)])
    {
        smtp::dissect_stream(c2s, s2c, out);
    } else if is_port(&[445]) || smb2::looks_like(&c2s.bytes) || smb2::looks_like(&s2c.bytes) {
        smb2::dissect_stream(c2s, s2c, out);
    } else if is_port(&[5432]) {
        pgsql::dissect_stream(c2s, s2c, out);
    } else if is_port(&[3306]) {
        mysql::dissect_stream(c2s, s2c, out);
    } else if is_port(&[6379]) {
        redis::dissect_stream(c2s, s2c, out);
    } else if is_port(&[21]) {
        ftp::dissect_stream(c2s, s2c, out);
    } else if is_port(&[389]) {
        ldap::dissect_stream(c2s, s2c, out);
    } else if is_port(&[88]) {
        kerberos::dissect_stream(c2s, s2c, out);
    } else if is_port(&[5060]) {
        sip::dissect_stream(c2s, s2c, out);
    }
}

/// Attach collected stream events to frames as reassembled layers.
fn apply_events(frames: &mut [Packet], events: Vec<StreamEvent>) {
    if events.is_empty() {
        return;
    }
    let mut touched: Vec<usize> = Vec::new();
    for ev in events {
        if ev.frame == 0 {
            continue;
        }
        let Some(pkt) = frames.get_mut((ev.frame - 1) as usize) else {
            continue;
        };
        let mut layer = crate::types::Layer {
            protocol: ev.layer.protocol.clone(),
            name: ev.layer.name.clone(),
            start: 0,
            end: 0,
            reassembled: true,
            fields: ev.layer.fields,
            expert: ev.layer.expert,
        };
        for f in &mut layer.fields {
            f.protocol = ev.layer.protocol.clone();
        }
        pkt.expert.extend(layer.expert.iter().cloned());
        pkt.top_protocol = ev.layer.protocol.clone();
        if let Some(info) = ev.info {
            pkt.info = info;
        }
        pkt.layers.push(layer);
        touched.push((ev.frame - 1) as usize);
    }
    touched.sort_unstable();
    touched.dedup();
    for idx in touched {
        refresh_frame_protocols(&mut frames[idx]);
    }
}

/// Recompute `frame.protocols` from the current layer chain.
pub fn refresh_frame_protocols(pkt: &mut Packet) {
    let chain = pkt
        .layers
        .iter()
        .filter(|l| l.protocol != "frame")
        .map(|l| l.protocol.as_str())
        .collect::<Vec<_>>()
        .join(":");
    if let Some(frame_layer) = pkt.layers.first_mut() {
        if let Some(f) = frame_layer
            .fields
            .iter_mut()
            .find(|f| f.name == "frame.protocols")
        {
            f.value = FieldValue::Str(chain.clone());
            f.display = chain;
        }
    }
}

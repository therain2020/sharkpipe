use crate::bytes::hex_spaced;
use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpAddrKey {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl fmt::Display for IpAddrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpAddrKey::V4(b) => write!(f, "{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
            IpAddrKey::V6(b) => {
                let segs: Vec<u16> = (0..8)
                    .map(|i| u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]))
                    .collect();
                let s = segs
                    .iter()
                    .map(|s| format!("{:x}", s))
                    .collect::<Vec<_>>()
                    .join(":");
                write!(f, "{}", s)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddrKey,
    pub port: u16,
}

impl Endpoint {
    pub fn v4(ip: [u8; 4], port: u16) -> Self {
        Endpoint {
            ip: IpAddrKey::V4(ip),
            port,
        }
    }
    pub fn v6(ip: [u8; 16], port: u16) -> Self {
        Endpoint {
            ip: IpAddrKey::V6(ip),
            port,
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddrKey::V4(_) => write!(f, "{}:{}", self.ip, self.port),
            IpAddrKey::V6(_) => write!(f, "[{}]:{}", self.ip, self.port),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    A2B,
    B2A,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub transport: Transport,
    pub a: Endpoint,
    pub b: Endpoint,
}

impl FlowKey {
    /// Canonicalize a packet's src/dst endpoints into a flow key + packet direction.
    pub fn new(transport: Transport, src: Endpoint, dst: Endpoint) -> (FlowKey, Direction) {
        if src <= dst {
            (FlowKey { transport, a: src, b: dst }, Direction::A2B)
        } else {
            (FlowKey { transport, a: dst, b: src }, Direction::B2A)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DirBuffer {
    base_seq: Option<u32>,
    segments: Vec<(u32, Vec<u8>, u32)>,
    highest_end: Option<u32>,
    pub retransmissions: u32,
    pub out_of_order: u32,
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl DirBuffer {
    /// Push a TCP payload segment (no frame attribution).
    pub fn push(&mut self, seq: u32, payload: &[u8]) -> (bool, bool) {
        self.push_frame(seq, payload, 0)
    }

    /// Push a TCP payload segment. Returns (retransmission, out_of_order).
    ///
    /// - `retransmission`: the segment overlaps byte range already seen
    ///   (same seq again, or a partially overlapping resend).
    /// - `out_of_order`: the segment does not overlap seen data but arrives
    ///   ahead of the highest seq end seen, behind the earliest seq seen
    ///   (which also triggers a rebase of the stored offsets), or in a hole
    ///   behind the highest end.
    ///
    /// All sequence math uses wrapping arithmetic so streams crossing
    /// `u32::MAX` compare correctly.
    pub fn push_frame(&mut self, seq: u32, payload: &[u8], frame: u32) -> (bool, bool) {
        if payload.is_empty() {
            return (false, false);
        }
        let end = seq.wrapping_add(payload.len() as u32);
        let (mut retrans, mut ooo) = (false, false);
        match self.highest_end {
            Some(he) => {
                let lowest = self.base_seq.unwrap_or(seq);
                // A segment can only overlap buffered data if it starts before
                // the highest end and ends after the lowest start; when that
                // coarse test passes, verify against each buffered segment
                // (a segment landing inside a hole is not a retransmission).
                let overlaps = if seq_lt(seq, he) && seq_lt(lowest, end) {
                    let base = self.base_seq.unwrap_or(seq);
                    self.segments.iter().any(|(rel, data, _)| {
                        let s = base.wrapping_add(*rel);
                        let e = s.wrapping_add(data.len() as u32);
                        seq_lt(seq, e) && seq_lt(s, end)
                    })
                } else {
                    false
                };
                if overlaps {
                    retrans = true;
                    self.retransmissions += 1;
                } else if seq != he {
                    // Either ahead of everything seen, a late-arriving earlier
                    // segment (rebase), or a segment filling a hole — all out
                    // of order relative to arrival.
                    ooo = true;
                    self.out_of_order += 1;
                }
                if seq_lt(he, end) {
                    self.highest_end = Some(end);
                }
            }
            None => self.highest_end = Some(end),
        }
        let base = match self.base_seq {
            Some(b) => {
                if seq_lt(seq, b) {
                    let shift = b.wrapping_sub(seq);
                    for (rel, _, _) in self.segments.iter_mut() {
                        *rel = rel.wrapping_add(shift);
                    }
                    self.base_seq = Some(seq);
                    seq
                } else {
                    b
                }
            }
            None => {
                self.base_seq = Some(seq);
                seq
            }
        };
        let rel = seq.wrapping_sub(base);
        self.segments.push((rel, payload.to_vec(), frame));
        (retrans, ooo)
    }

    /// Reassemble the payload stream. Returns (bytes, gaps) where gaps are
    /// (start, end) offsets in the virtual stream coordinate space.
    pub fn reassemble(&self) -> (Vec<u8>, Vec<(usize, usize)>) {
        let mut segs: Vec<(u32, &[u8], u32)> = self
            .segments
            .iter()
            .map(|(r, d, f)| (*r, d.as_slice(), *f))
            .collect();
        // Stable sort by stream offset only: segments starting at the same
        // offset keep arrival order, so the first-seen bytes win on overlap.
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out: Vec<u8> = Vec::new();
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        let mut pos: usize = 0;
        for (rel, data, _) in segs {
            let start = rel as usize;
            if start > pos {
                gaps.push((pos, start));
                pos = start;
            }
            let end = start + data.len();
            if end <= pos {
                continue;
            }
            let skip = pos.saturating_sub(start).min(data.len());
            out.extend_from_slice(&data[skip..]);
            pos = end;
        }
        (out, gaps)
    }

    /// Reassembled byte stream with per-frame attribution (gaps are skipped,
    /// same byte ordering and overlap policy as `reassemble`).
    pub fn byte_stream(&self) -> crate::stream::ByteStream {
        let mut segs: Vec<(u32, &[u8], u32)> = self
            .segments
            .iter()
            .map(|(r, d, f)| (*r, d.as_slice(), *f))
            .collect();
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut bs = crate::stream::ByteStream::new();
        let mut pos: usize = 0;
        for (rel, data, frame) in segs {
            let start = rel as usize;
            if start > pos {
                pos = start;
            }
            let end = start + data.len();
            if end <= pos {
                continue;
            }
            let skip = pos.saturating_sub(start).min(data.len());
            bs.push(frame, &data[skip..]);
            pos = end;
        }
        bs
    }

    pub fn has_data(&self) -> bool {
        !self.segments.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TcpFlow {
    pub syn_seen: bool,
    pub syn_ack_seen: bool,
    pub fins: u32,
    pub rsts: u32,
    pub a2b: DirBuffer,
    pub b2a: DirBuffer,
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub key: FlowKey,
    pub stream: u32,
    pub client: Endpoint,
    pub frames: Vec<u32>,
    pub packets_a2b: u32,
    pub packets_b2a: u32,
    pub bytes_a2b: u64,
    pub bytes_b2a: u64,
    pub first_ts: f64,
    pub last_ts: f64,
    pub tcp: Option<TcpFlow>,
}

impl Flow {
    pub fn packet_count(&self) -> u32 {
        self.packets_a2b + self.packets_b2a
    }
    pub fn byte_count(&self) -> u64 {
        self.bytes_a2b + self.bytes_b2a
    }
    pub fn duration_s(&self) -> f64 {
        (self.last_ts - self.first_ts).max(0.0)
    }
    /// Returns (client_to_server, server_to_client) buffers for TCP flows.
    pub fn ordered_tcp_buffers(&self) -> Option<(&DirBuffer, &DirBuffer)> {
        let tcp = self.tcp.as_ref()?;
        if self.client == self.key.a {
            Some((&tcp.a2b, &tcp.b2a))
        } else {
            Some((&tcp.b2a, &tcp.a2b))
        }
    }
    pub fn server(&self) -> Endpoint {
        if self.client == self.key.a {
            self.key.b
        } else {
            self.key.a
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TcpOutcome {
    pub stream: u32,
    pub direction: Direction,
    pub retransmission: bool,
    pub out_of_order: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct UdpOutcome {
    pub stream: u32,
    pub direction: Direction,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowMode {
    Ascii,
    Hex,
    Raw,
}

#[derive(Debug, Clone)]
pub struct FollowDirection {
    pub label: String,
    pub from: Endpoint,
    pub to: Endpoint,
    pub bytes: usize,
    pub gaps: Vec<(usize, usize)>,
    pub truncated: bool,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct FollowResult {
    pub stream: u32,
    pub transport: &'static str,
    pub directions: Vec<FollowDirection>,
}

fn render_bytes(data: &[u8], mode: FollowMode) -> String {
    match mode {
        FollowMode::Ascii => data
            .iter()
            .map(|&b| {
                if b == b'\n' || b == b'\t' || b == b'\r' || (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect(),
        FollowMode::Hex => hex_spaced(data),
        FollowMode::Raw => String::from_utf8_lossy(data).into_owned(),
    }
}

#[derive(Debug, Default)]
pub struct FlowTable {
    flows: Vec<Flow>,
    index: HashMap<FlowKey, usize>,
    next_tcp_stream: u32,
    next_udp_stream: u32,
    udp_datagrams: HashMap<(u32, bool), Vec<Vec<u8>>>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn flows(&self) -> &[Flow] {
        &self.flows
    }

    pub fn find(&self, transport: Transport, stream: u32) -> Option<&Flow> {
        self.flows
            .iter()
            .find(|f| f.key.transport == transport && f.stream == stream)
    }

    pub fn flows_with_stream(&self, stream: u32) -> Vec<&Flow> {
        self.flows.iter().filter(|f| f.stream == stream).collect()
    }

    fn get_or_create(&mut self, key: FlowKey, src: Endpoint, frame: u32, ts: f64) -> &mut Flow {
        if let Some(&idx) = self.index.get(&key) {
            let flow = &mut self.flows[idx];
            flow.frames.push(frame);
            flow.first_ts = flow.first_ts.min(ts);
            flow.last_ts = flow.last_ts.max(ts);
            return flow;
        }
        let stream = match key.transport {
            Transport::Tcp => {
                let s = self.next_tcp_stream;
                self.next_tcp_stream += 1;
                s
            }
            Transport::Udp => {
                let s = self.next_udp_stream;
                self.next_udp_stream += 1;
                s
            }
        };
        let flow = Flow {
            key: key.clone(),
            stream,
            client: src,
            frames: vec![frame],
            packets_a2b: 0,
            packets_b2a: 0,
            bytes_a2b: 0,
            bytes_b2a: 0,
            first_ts: ts,
            last_ts: ts,
            tcp: if key.transport == Transport::Tcp {
                Some(TcpFlow::default())
            } else {
                None
            },
        };
        self.flows.push(flow);
        let idx = self.flows.len() - 1;
        self.index.insert(key, idx);
        &mut self.flows[idx]
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_tcp(
        &mut self,
        frame: u32,
        ts: f64,
        src: Endpoint,
        dst: Endpoint,
        seq: u32,
        flags: TcpFlags,
        payload: &[u8],
        frame_len: usize,
    ) -> TcpOutcome {
        let (key, direction) = FlowKey::new(Transport::Tcp, src, dst);
        let is_new = !self.index.contains_key(&key);
        let flow = self.get_or_create(key, src, frame, ts);
        // Client heuristic: the pure SYN sender is the client; if the first
        // handshake segment we see is a SYN-ACK, its receiver is the client.
        // Applies until the handshake direction has been established.
        let handshake_unseen = is_new
            || flow
                .tcp
                .as_ref()
                .map(|t| !t.syn_seen && !t.syn_ack_seen)
                .unwrap_or(false);
        if handshake_unseen {
            if flags.syn && !flags.ack {
                flow.client = src;
            } else if flags.syn && flags.ack {
                flow.client = dst;
            }
        }
        match direction {
            Direction::A2B => {
                flow.packets_a2b += 1;
                flow.bytes_a2b += frame_len as u64;
            }
            Direction::B2A => {
                flow.packets_b2a += 1;
                flow.bytes_b2a += frame_len as u64;
            }
        }
        let stream = flow.stream;
        let mut retransmission = false;
        let mut out_of_order = false;
        if let Some(tcp) = flow.tcp.as_mut() {
            if flags.syn && !flags.ack {
                tcp.syn_seen = true;
            }
            if flags.syn && flags.ack {
                tcp.syn_ack_seen = true;
            }
            if flags.fin {
                tcp.fins += 1;
            }
            if flags.rst {
                tcp.rsts += 1;
            }
            let buf = match direction {
                Direction::A2B => &mut tcp.a2b,
                Direction::B2A => &mut tcp.b2a,
            };
            let (r, o) = buf.push_frame(seq, payload, frame);
            retransmission = r;
            out_of_order = o;
        }
        TcpOutcome {
            stream,
            direction,
            retransmission,
            out_of_order,
        }
    }

    pub fn register_udp(
        &mut self,
        frame: u32,
        ts: f64,
        src: Endpoint,
        dst: Endpoint,
        payload: &[u8],
        frame_len: usize,
    ) -> UdpOutcome {
        let (key, direction) = FlowKey::new(Transport::Udp, src, dst);
        let flow = self.get_or_create(key, src, frame, ts);
        match direction {
            Direction::A2B => {
                flow.packets_a2b += 1;
                flow.bytes_a2b += frame_len as u64;
            }
            Direction::B2A => {
                flow.packets_b2a += 1;
                flow.bytes_b2a += frame_len as u64;
            }
        }
        let stream = flow.stream;
        self.udp_datagrams
            .entry((stream, direction == Direction::B2A))
            .or_default()
            .push(payload.to_vec());
        UdpOutcome { stream, direction }
    }

    pub fn follow(&self, stream: u32, mode: FollowMode, limit: usize) -> Option<FollowResult> {
        if let Some(flow) = self.find(Transport::Tcp, stream) {
            let (c2s, s2c) = flow.ordered_tcp_buffers()?;
            let client = flow.client;
            let server = flow.server();
            let mut directions = Vec::new();
            for (label, from, to, buf) in [
                ("client -> server", client, server, c2s),
                ("server -> client", server, client, s2c),
            ] {
                let (mut bytes, gaps) = buf.reassemble();
                let truncated = bytes.len() > limit;
                if truncated {
                    bytes.truncate(limit);
                }
                directions.push(FollowDirection {
                    label: label.to_string(),
                    from,
                    to,
                    bytes: bytes.len(),
                    gaps,
                    truncated,
                    content: render_bytes(&bytes, mode),
                });
            }
            return Some(FollowResult {
                stream,
                transport: "tcp",
                directions,
            });
        }
        if let Some(flow) = self.find(Transport::Udp, stream) {
            let client = flow.client;
            let server = flow.server();
            // `udp_datagrams` keys are (stream, is_b2a): register_udp stores a
            // datagram under `true` when it flowed key.b -> key.a, `false` when
            // key.a -> key.b. `client` is always one of key.a / key.b, so the
            // client -> server datagrams are B2A iff client != key.a.
            let client_is_a = client == flow.key.a;
            let mut directions = Vec::new();
            for (label, from, to, key_b) in [
                ("client -> server", client, server, !client_is_a),
                ("server -> client", server, client, client_is_a),
            ] {
                let empty = Vec::new();
                let dgrams = self
                    .udp_datagrams
                    .get(&(stream, key_b))
                    .unwrap_or(&empty);
                let mut bytes: Vec<u8> = dgrams.iter().flat_map(|d| d.iter().copied()).collect();
                let truncated = bytes.len() > limit;
                if truncated {
                    bytes.truncate(limit);
                }
                directions.push(FollowDirection {
                    label: label.to_string(),
                    from,
                    to,
                    bytes: bytes.len(),
                    gaps: Vec::new(),
                    truncated,
                    content: render_bytes(&bytes, mode),
                });
            }
            return Some(FollowResult {
                stream,
                transport: "udp",
                directions,
            });
        }
        None
    }

    /// Total reassembly gap count across all TCP flows (for invariants).
    pub fn total_gaps(&self) -> usize {
        self.flows
            .iter()
            .filter_map(|f| f.tcp.as_ref())
            .map(|t| {
                let (_, g1) = t.a2b.reassemble();
                let (_, g2) = t.b2a.reassemble();
                g1.len() + g2.len()
            })
            .sum()
    }
}

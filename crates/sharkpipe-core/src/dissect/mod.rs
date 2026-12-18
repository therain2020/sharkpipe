use crate::bytes::hex;
use crate::flow::FlowTable;
use crate::types::{
    ExpertInfo, Field, FieldValue, FrameMeta, Layer, Packet, RawFrame, Severity,
};
use std::collections::HashMap;

pub mod arp;
pub mod ber;
pub mod data;
pub mod dhcp;
pub mod dhcpv6;
pub mod dns;
pub mod dtls;
pub mod eth;
pub mod frag;
pub mod ftp;
pub mod grpc;
pub mod h3;
pub mod http;
pub mod http2;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
pub mod kerberos;
pub mod ldap;
pub mod mqtt;
pub mod mysql;
pub mod ntp;
pub mod pgsql;
pub mod protobuf;
pub mod qpack;
pub mod quic;
pub mod radius;
pub mod redis;
pub mod rtp;
pub mod sip;
pub mod smb2;
pub mod smtp;
pub mod snmp;
pub mod ssh;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod websocket;
pub mod wireguard;
pub mod x509;

#[derive(Default)]
pub struct ExtMap {
    map: HashMap<&'static str, Box<dyn std::any::Any>>,
}

impl std::fmt::Debug for ExtMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ExtMap({} entries)", self.map.len())
    }
}

impl ExtMap {
    pub fn get_or_default_mut<T: Default + 'static>(&mut self, key: &'static str) -> &mut T {
        self.map
            .entry(key)
            .or_insert_with(|| Box::new(T::default()))
            .downcast_mut::<T>()
            .expect("ExtMap type mismatch")
    }

    pub fn get<T: 'static>(&self, key: &'static str) -> Option<&T> {
        self.map.get(key).and_then(|b| b.downcast_ref::<T>())
    }

    pub fn remove(&mut self, key: &'static str) {
        self.map.remove(key);
    }
}

#[derive(Debug, Default)]
pub struct DissectorState {
    pub flows: FlowTable,
    /// Stream-level buffers for TLS handshakes split over multiple TCP segments.
    /// Key: (tcp.stream, direction_is_b2a as u8)
    pub tls_buffers: HashMap<(u32, u8), Vec<u8>>,
    /// Expert notes to attach to frames already dissected earlier in the
    /// capture (e.g. fragment frames annotated once reassembly completes).
    /// Applied by `Capture::from_raw_with_options` after the per-frame loop.
    pub pending_notes: Vec<PendingNote>,
    /// IPv4 fragment reassembly buffers: (src, dst, ip.id, proto).
    pub frag_v4: HashMap<([u8; 4], [u8; 4], u16, u8), frag::FragBuf>,
    /// IPv6 fragment reassembly buffers: (src, dst, fragment identification).
    pub frag_v6: HashMap<([u8; 16], [u8; 16], u32), frag::FragBuf>,
    /// Keylog + RSA key parsed from CaptureOptions, for per-frame dissectors
    /// that need decryption keys (e.g. QUIC).
    pub keylog: Option<sharkpipe_tlsdecrypt::KeyLog>,
    /// Per-module persistent dissection state (e.g. QUIC connections).
    pub ext: ExtMap,
}

/// An expert note queued for an earlier frame.
#[derive(Debug, Clone)]
pub struct PendingNote {
    pub frame: u32,
    pub severity: Severity,
    pub group: String,
    pub message: String,
}

impl PendingNote {
    pub fn new(frame: u32, severity: Severity, group: &str, message: impl Into<String>) -> Self {
        PendingNote {
            frame,
            severity,
            group: group.to_string(),
            message: message.into(),
        }
    }
}

pub struct Ctx<'a> {
    pub frame_number: u32,
    pub frame_len: usize,
    pub ts: f64,
    pub state: &'a mut DissectorState,
}

pub struct PacketBuilder {
    pub layers: Vec<Layer>,
    pub expert: Vec<ExpertInfo>,
    pub info: String,
    pub top_protocol: String,
    reassembled: bool,
}

impl PacketBuilder {
    pub fn new() -> Self {
        PacketBuilder {
            layers: Vec::new(),
            expert: Vec::new(),
            info: String::new(),
            top_protocol: String::new(),
            reassembled: false,
        }
    }

    /// Newly pushed layers are marked `reassembled` (excluded from byte-range tiling).
    pub fn set_reassembled(&mut self, v: bool) {
        self.reassembled = v;
    }

    pub fn layer(&mut self, protocol: &str, name: &str, start: usize, end: usize) -> &mut Layer {
        self.layers.push(Layer {
            protocol: protocol.to_string(),
            name: name.to_string(),
            start,
            end,
            reassembled: self.reassembled,
            fields: Vec::new(),
            expert: Vec::new(),
        });
        self.top_protocol = protocol.to_string();
        self.layers.last_mut().unwrap()
    }

    /// Add a field to the most recently pushed layer.
    pub fn field(
        &mut self,
        abbrev: &str,
        label: &str,
        value: FieldValue,
        display: impl Into<String>,
    ) {
        let protocol = self
            .layers
            .last()
            .map(|l| l.protocol.clone())
            .unwrap_or_default();
        if let Some(layer) = self.layers.last_mut() {
            layer.fields.push(Field {
                name: abbrev.to_string(),
                label: label.to_string(),
                value,
                display: display.into(),
                protocol,
            });
        }
    }

    pub fn expert(&mut self, severity: Severity, group: &str, message: &str) {
        let e = ExpertInfo {
            severity,
            group: group.to_string(),
            message: message.to_string(),
        };
        self.expert.push(e.clone());
        if let Some(layer) = self.layers.last_mut() {
            layer.expert.push(e);
        }
    }

    pub fn set_info(&mut self, info: impl Into<String>) {
        self.info = info.into();
    }

    pub fn set_info_if_empty(&mut self, info: impl Into<String>) {
        if self.info.is_empty() {
            self.info = info.into();
        }
    }

    pub fn last_end(&self) -> usize {
        self.layers.last().map(|l| l.end).unwrap_or(0)
    }

    pub fn finish(mut self, meta: FrameMeta) -> Packet {
        let chain = self
            .layers
            .iter()
            .filter(|l| l.protocol != "frame")
            .map(|l| l.protocol.as_str())
            .collect::<Vec<_>>()
            .join(":");
        if let Some(frame_layer) = self.layers.first_mut() {
            frame_layer.fields.push(Field {
                name: "frame.protocols".to_string(),
                label: "Protocols in frame".to_string(),
                value: FieldValue::Str(chain.clone()),
                display: chain,
                protocol: "frame".to_string(),
            });
        }
        let consumed = self
            .layers
            .iter()
            .rev()
            .find(|l| !l.reassembled)
            .map(|l| l.end)
            .unwrap_or(0);
        let top_protocol = if self.top_protocol.is_empty() {
            "data".to_string()
        } else {
            self.top_protocol
        };
        Packet {
            meta,
            layers: self.layers,
            info: self.info,
            expert: self.expert,
            consumed,
            top_protocol,
        }
    }
}

impl Default for PacketBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Dissect a raw frame into a Packet (frame layer + protocol layers).
pub fn dissect_frame(state: &mut DissectorState, raw: &RawFrame) -> Packet {
    let meta = raw.meta();
    let n = raw.data.len();
    let mut b = PacketBuilder::new();

    b.layer("frame", "Frame", 0, n);
    b.field(
        "frame.number",
        "Frame Number",
        FieldValue::U64(raw.number as u64),
        raw.number.to_string(),
    );
    b.field(
        "frame.time_epoch",
        "Arrival Time (epoch)",
        FieldValue::Str(meta.ts_epoch_str()),
        meta.ts_epoch_str(),
    );
    b.field(
        "frame.len",
        "Frame Length",
        FieldValue::U64(raw.original_len as u64),
        raw.original_len.to_string(),
    );
    b.field(
        "frame.cap_len",
        "Capture Length",
        FieldValue::U64(raw.captured_len as u64),
        raw.captured_len.to_string(),
    );
    b.field(
        "frame.interface_id",
        "Interface id",
        FieldValue::U64(raw.interface_id as u64),
        raw.interface_id.to_string(),
    );
    if raw.captured_len as usize != n {
        b.expert(
            Severity::Warn,
            "Malformed",
            &format!(
                "Capture length field ({}) differs from actual data length ({})",
                raw.captured_len, n
            ),
        );
    }
    if raw.original_len > raw.captured_len {
        b.expert(
            Severity::Note,
            "Protocol",
            &format!(
                "Frame is truncated: captured {} of {} bytes",
                raw.captured_len, raw.original_len
            ),
        );
    }

    let mut ctx = Ctx {
        frame_number: raw.number,
        frame_len: n,
        ts: meta.ts_epoch(),
        state,
    };

    if n > 0 {
        match raw.link_type {
            1 => eth::dissect(&mut ctx, &raw.data, 0, &mut b),
            other => {
                data::dissect(&mut ctx, &raw.data, 0, &mut b);
                b.set_info(format!(
                    "Unsupported link type {} ({} bytes)",
                    other, n
                ));
                b.expert(
                    Severity::Note,
                    "Protocol",
                    &format!("Unsupported link type {} — payload left as data", other),
                );
            }
        }
    }

    // Safety net: if a dissector chain stopped short, account for remaining bytes as data.
    let last_end = b.last_end();
    if last_end < n {
        let context = Ctx {
            frame_number: raw.number,
            frame_len: n,
            ts: meta.ts_epoch(),
            state: ctx.state,
        };
        let mut ctx = context;
        data::dissect(&mut ctx, &raw.data, last_end, &mut b);
    }

    b.finish(meta)
}

pub fn data_display(d: &[u8]) -> String {
    format!("{} bytes ({})", d.len(), hex(d))
}

//! IPv4/IPv6 fragment reassembly buffers and reassembled-payload helpers.

use super::{data, icmp, tcp, udp, Ctx, PacketBuilder, PendingNote};
use crate::flow::IpAddrKey;
use crate::types::Severity;

/// Buffer collecting the payload bytes of a fragmented datagram.
#[derive(Debug, Default)]
pub struct FragBuf {
    bytes: Vec<u8>,
    filled: Vec<bool>,
    total_len: Option<usize>,
    proto: Option<u8>,
    /// Frames contributing fragments, in arrival order.
    pub frames: Vec<u32>,
    complete: bool,
}

impl FragBuf {
    /// Record a fragment. `offset` and lengths are in bytes; `more` is the MF flag.
    pub fn insert(
        &mut self,
        offset: usize,
        payload: &[u8],
        more: bool,
        frame: u32,
        proto: Option<u8>,
    ) {
        let end = offset + payload.len();
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.filled.resize(end, false);
        }
        self.bytes[offset..end].copy_from_slice(payload);
        for f in &mut self.filled[offset..end] {
            *f = true;
        }
        if !more {
            self.total_len = Some(end);
        }
        // Prefer the next-header value carried by the first fragment (offset 0).
        if self.proto.is_none() || (offset == 0 && proto.is_some()) {
            self.proto = proto;
        }
        if !self.frames.contains(&frame) {
            self.frames.push(frame);
        }
        self.complete = match self.total_len {
            Some(t) => self.filled.len() >= t && self.filled[..t].iter().all(|&x| x),
            None => false,
        };
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn proto(&self) -> Option<u8> {
        self.proto
    }

    /// Contiguous datagram bytes (valid once `is_complete`).
    pub fn assemble(&self) -> Vec<u8> {
        let t = self.total_len.unwrap_or(0).min(self.bytes.len());
        self.bytes[..t].to_vec()
    }
}

/// Queue an expert note on every fragment frame of a completed datagram.
pub fn note_fragments(ctx: &mut Ctx, frames: &[u32], message: String) {
    for &f in frames {
        ctx.state
            .pending_notes
            .push(PendingNote::new(f, Severity::Note, "Protocol", message.clone()));
    }
}

/// Dissect a reassembled IPv4 payload; layers are appended marked `reassembled`.
pub fn dissect_v4_payload(
    ctx: &mut Ctx,
    b: &mut PacketBuilder,
    proto: u8,
    payload: &[u8],
    src: [u8; 4],
    dst: [u8; 4],
) {
    b.set_reassembled(true);
    match proto {
        6 => tcp::dissect(ctx, payload, 0, b, IpAddrKey::V4(src), IpAddrKey::V4(dst)),
        17 => udp::dissect(ctx, payload, 0, b, IpAddrKey::V4(src), IpAddrKey::V4(dst)),
        1 => icmp::dissect(ctx, payload, 0, b),
        _ => data::dissect(ctx, payload, 0, b),
    }
    b.set_reassembled(false);
}

/// Dissect a reassembled IPv6 payload; layers are appended marked `reassembled`.
pub fn dissect_v6_payload(
    ctx: &mut Ctx,
    b: &mut PacketBuilder,
    proto: u8,
    payload: &[u8],
    src: [u8; 16],
    dst: [u8; 16],
) {
    b.set_reassembled(true);
    match proto {
        6 => tcp::dissect(ctx, payload, 0, b, IpAddrKey::V6(src), IpAddrKey::V6(dst)),
        17 => udp::dissect(ctx, payload, 0, b, IpAddrKey::V6(src), IpAddrKey::V6(dst)),
        58 => icmp::dissect_v6(ctx, payload, 0, b),
        _ => data::dissect(ctx, payload, 0, b),
    }
    b.set_reassembled(false);
}

/// Reassembled layers carry synthetic byte ranges; keep the builder's `last_end()`
/// at or beyond the captured frame length so the top-level padding safety net
/// does not append a stray layer after them.
pub fn guard_safety_net(b: &mut PacketBuilder, frame_len: usize) {
    if let Some(last) = b.layers.last_mut() {
        if last.reassembled && last.end < frame_len {
            last.end = frame_len;
        }
    }
}

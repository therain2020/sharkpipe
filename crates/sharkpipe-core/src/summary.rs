use crate::findings::Finding;
use crate::flow::FlowTable;
use crate::types::Packet;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolStat {
    pub name: String,
    pub frames: u64,
    pub bytes: u64,
    pub pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub frames: u64,
    pub bytes: u64,
    pub duration_s: f64,
    pub first_ts: f64,
    pub last_ts: f64,
    pub protocols: Vec<ProtocolStat>,
    pub streams: u64,
    pub findings_count: usize,
}

pub fn summarize(frames: &[Packet], flows: &FlowTable, findings: &[Finding]) -> Summary {
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    let mut first_ts = f64::MAX;
    let mut last_ts = f64::MIN;
    for p in frames {
        let flen = p.meta.captured_len as u64;
        total_bytes += flen;
        let ts = p.meta.ts_epoch();
        if ts < first_ts {
            first_ts = ts;
        }
        if ts > last_ts {
            last_ts = ts;
        }
        for layer in &p.layers {
            let e = counts.entry(layer.protocol.clone()).or_insert((0, 0));
            e.0 += 1;
            e.1 += flen;
        }
    }
    if frames.is_empty() {
        first_ts = 0.0;
        last_ts = 0.0;
    }
    let total_frames = frames.len() as u64;
    // Order: frame first, then by frame count descending then name.
    let mut protocols: Vec<ProtocolStat> = counts
        .into_iter()
        .map(|(name, (f, b))| ProtocolStat {
            name,
            frames: f,
            bytes: b,
            pct: if total_frames > 0 {
                (f as f64 / total_frames as f64 * 1000.0).round() / 10.0
            } else {
                0.0
            },
        })
        .collect();
    protocols.sort_by(|a, b| {
        let a_is_frame = a.name == "frame";
        let b_is_frame = b.name == "frame";
        // `frame` first, then frame count descending, then name.
        b_is_frame
            .cmp(&a_is_frame)
            .then(b.frames.cmp(&a.frames))
            .then(a.name.cmp(&b.name))
    });
    Summary {
        frames: total_frames,
        bytes: total_bytes,
        duration_s: (last_ts - first_ts).max(0.0),
        first_ts: if first_ts == f64::MAX { 0.0 } else { first_ts },
        last_ts: if last_ts == f64::MIN { 0.0 } else { last_ts },
        protocols,
        streams: flows.flows().len() as u64,
        findings_count: findings.len(),
    }
}

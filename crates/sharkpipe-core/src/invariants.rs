use crate::flow::FlowTable;
use crate::types::Packet;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct InvariantCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvariantReport {
    pub ok: bool,
    pub checks: Vec<InvariantCheck>,
}

fn check(name: &str, ok: bool, detail: impl Into<String>) -> InvariantCheck {
    InvariantCheck {
        name: name.to_string(),
        ok,
        detail: detail.into(),
    }
}

pub fn check_invariants(frames: &[Packet], flows: &FlowTable) -> InvariantReport {
    let mut checks = Vec::new();

    // 1. Frame numbers contiguous 1..N
    let bad_numbers: Vec<String> = frames
        .iter()
        .enumerate()
        .filter(|(i, p)| p.meta.number as usize != i + 1)
        .map(|(i, p)| format!("#{} at index {}", p.meta.number, i))
        .take(5)
        .collect();
    checks.push(check(
        "frame_numbers_contiguous",
        bad_numbers.is_empty(),
        if bad_numbers.is_empty() {
            format!("{} frames numbered 1..{}", frames.len(), frames.len())
        } else {
            format!("bad frame numbers: {}", bad_numbers.join(", "))
        },
    ));

    // 2. Bytes fully accounted for every frame
    let bad_accounting: Vec<String> = frames
        .iter()
        .filter(|p| p.consumed != p.meta.captured_len as usize)
        .map(|p| {
            format!(
                "frame {}: consumed {} != captured {}",
                p.meta.number, p.consumed, p.meta.captured_len
            )
        })
        .take(5)
        .collect();
    checks.push(check(
        "bytes_accounted",
        bad_accounting.is_empty(),
        if bad_accounting.is_empty() {
            format!("all {} frames fully accounted", frames.len())
        } else {
            bad_accounting.join("; ")
        },
    ));

    // 3. captured_len <= original_len
    let bad_len: Vec<String> = frames
        .iter()
        .filter(|p| p.meta.captured_len > p.meta.original_len)
        .map(|p| format!("frame {}", p.meta.number))
        .take(5)
        .collect();
    checks.push(check(
        "caplen_le_origlen",
        bad_len.is_empty(),
        if bad_len.is_empty() {
            "captured_len <= original_len for all frames".to_string()
        } else {
            format!("violations: {}", bad_len.join(", "))
        },
    ));

    // 4. Protocol layer byte ranges tile the frame contiguously.
    // The synthetic `frame` layer spans the whole frame (0..captured_len), so
    // it overlaps every protocol layer; only the protocol layers must tile.
    let mut bad_ranges = Vec::new();
    for p in frames {
        let cap = p.meta.captured_len as usize;
        let mut pos = 0usize;
        let mut bad = false;
        for l in p
            .layers
            .iter()
            .filter(|l| l.protocol != "frame" && !l.reassembled)
        {
            if l.start != pos || l.end < l.start || l.end > cap {
                bad_ranges.push(format!(
                    "frame {} layer {} range {}..{} (expected start {})",
                    p.meta.number, l.protocol, l.start, l.end, pos
                ));
                bad = true;
                break;
            }
            pos = l.end;
        }
        if !bad && pos != cap {
            bad_ranges.push(format!(
                "frame {} layers cover 0..{} of {} bytes",
                p.meta.number, pos, cap
            ));
        }
        if bad_ranges.len() >= 5 {
            break;
        }
    }
    checks.push(check(
        "layer_ranges_contiguous",
        bad_ranges.is_empty(),
        if bad_ranges.is_empty() {
            "all layer byte ranges contiguous".to_string()
        } else {
            bad_ranges.join("; ")
        },
    ));

    // 5. Reassembled layers (informational; excluded from byte-range tiling)
    let reassembled: usize = frames
        .iter()
        .map(|p| p.layers.iter().filter(|l| l.reassembled).count())
        .sum();
    checks.push(check(
        "reassembled_layers",
        true,
        format!("{reassembled} reassembled layers attached (informational)"),
    ));

    // 6. Reassembly coverage (informational; gaps do not fail the gate)
    let gaps = flows.total_gaps();
    checks.push(check(
        "reassembly_coverage",
        true,
        format!(
            "{} streams, {} reassembly gaps (informational)",
            flows.flows().len(),
            gaps
        ),
    ));

    let ok = checks.iter().all(|c| c.ok);
    InvariantReport { ok, checks }
}

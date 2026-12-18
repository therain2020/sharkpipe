use crate::dissect::{dissect_frame, DissectorState};
use crate::filter::CompiledFilter;
use crate::findings::{detect_findings, Finding};
use crate::flow::FlowTable;
use crate::invariants::{check_invariants, InvariantReport};
use crate::pcap::{read_frames, PcapError};
use crate::stream::dissect_streams;
use crate::summary::{summarize, Summary};
use crate::types::{Packet, RawFrame};
use sharkpipe_tlsdecrypt::KeyLog;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Clone, Default)]
pub struct CaptureOptions {
    /// Contents of an SSLKEYLOGFILE used to decrypt TLS 1.2/1.3 streams.
    pub keylog: Option<String>,
    /// PEM-encoded RSA private key for RSA key-exchange handshakes.
    pub key: Option<String>,
    /// Enable online reverse DNS resolution (non-deterministic, opt-in).
    pub resolve: bool,
    /// Schema-driven protocol definitions to apply to unknown (`data`) payloads.
    pub schemas: Vec<crate::schema::ProtoSchema>,
    /// Optional prefilter: when it references only L2–L4 fields, the stream
    /// post-pass can be skipped at open time (lazy full re-dissection).
    pub prefilter: Option<crate::filter::CompiledFilter>,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("capture parse error: {0}")]
    Pcap(#[from] PcapError),
    #[error("filter error: {0}")]
    Filter(String),
    #[error("invalid argument: {0}")]
    Argument(String),
}

pub struct Capture {
    pub source: String,
    pub raw: Vec<RawFrame>,
    pub frames: Vec<Packet>,
    pub flows: FlowTable,
    pub findings: Vec<Finding>,
    pub summary: Summary,
    pub invariants: InvariantReport,
}

impl Capture {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Capture, CaptureError> {
        Capture::from_file_with_options(path, &CaptureOptions::default())
    }

    pub fn from_file_with_options(
        path: impl AsRef<Path>,
        options: &CaptureOptions,
    ) -> Result<Capture, CaptureError> {
        let path = path.as_ref();
        let bytes = std::fs::read(path)?;
        Capture::from_bytes_with_options(&path.display().to_string(), &bytes, options)
    }

    pub fn from_bytes(source: &str, bytes: &[u8]) -> Result<Capture, CaptureError> {
        Capture::from_bytes_with_options(source, bytes, &CaptureOptions::default())
    }

    pub fn from_bytes_with_options(
        source: &str,
        bytes: &[u8],
        options: &CaptureOptions,
    ) -> Result<Capture, CaptureError> {
        let raw = read_frames(bytes)?;
        Ok(Capture::from_raw_with_options(
            source.to_string(),
            raw,
            options,
        ))
    }

    pub fn from_raw(source: String, raw: Vec<RawFrame>) -> Capture {
        Capture::from_raw_with_options(source, raw, &CaptureOptions::default())
    }

    pub fn from_raw_with_options(
        source: String,
        raw: Vec<RawFrame>,
        options: &CaptureOptions,
    ) -> Capture {
        let keylog = {
            let k = KeyLog::parse_with_key(options.keylog.as_deref(), options.key.as_deref());
            if k.is_empty() {
                None
            } else {
                Some(k)
            }
        };
        let mut state = DissectorState::default();
        state.keylog = keylog.clone();
        let mut frames = Vec::with_capacity(raw.len());
        for r in &raw {
            frames.push(dissect_frame(&mut state, r));
        }
        for note in state.pending_notes.drain(..) {
            if note.frame == 0 {
                continue;
            }
            if let Some(pkt) = frames.get_mut((note.frame - 1) as usize) {
                pkt.expert.push(crate::types::ExpertInfo {
                    severity: note.severity,
                    group: note.group,
                    message: note.message,
                });
            }
        }
        let flows = state.flows;
        // Filter pushdown: when a prefilter is set and it only references
        // L2–L4 fields (plus `frame.*` / `tcp.analysis.*`, all of which are
        // filled by the per-frame pass or by `tcpstat::annotate` below —
        // neither depends on the stream pass), the stream post-pass cannot
        // change the filter result. Skip it: TCP application payloads stay as
        // the `data` layers produced by the per-frame pass and no reassembled
        // application layers are attached. The capture remains a valid
        // Capture (invariants skip reassembled layers; none are present), and
        // any filter referencing application fields yields empty results
        // until a full (non-prefiltered) open.
        let skip_streams = options
            .prefilter
            .as_ref()
            .map(|f| f.analyze().is_l2_l4_only)
            .unwrap_or(false);
        if !skip_streams {
            dissect_streams(&mut frames, &flows, keylog.as_ref());
        }
        crate::names::annotate(&mut frames, options);
        crate::tcpstat::annotate(&mut frames, &flows);
        crate::schema::annotate(&mut frames, options);
        let findings = detect_findings(&frames, &flows);
        let summary = summarize(&frames, &flows, &findings);
        let invariants = check_invariants(&frames, &flows);
        Capture {
            source,
            raw,
            frames,
            flows,
            findings,
            summary,
            invariants,
        }
    }

    /// Recompute findings/summary/invariants after frames were modified in place
    /// (e.g. by the tshark bridge fallback).
    pub fn recompute_derived(&mut self) {
        self.findings = detect_findings(&self.frames, &self.flows);
        self.summary = summarize(&self.frames, &self.flows, &self.findings);
        self.invariants = check_invariants(&self.frames, &self.flows);
    }

    /// Look up a frame by its 1-based frame number.
    pub fn frame(&self, number: u32) -> Option<&Packet> {
        if number == 0 {
            return None;
        }
        self.frames.get((number - 1) as usize)
    }

    pub fn all_frame_ids(&self) -> Vec<u32> {
        self.frames.iter().map(|p| p.meta.number).collect()
    }

    pub fn frames_in(&self, selection: Option<&[u32]>) -> Vec<&Packet> {
        match selection {
            None => self.frames.iter().collect(),
            Some(ids) => ids.iter().filter_map(|id| self.frame(*id)).collect(),
        }
    }

    pub fn apply_filter(&self, filter: &CompiledFilter) -> Vec<u32> {
        self.frames
            .iter()
            .filter(|p| filter.matches(p))
            .map(|p| p.meta.number)
            .collect()
    }

    pub fn filter(&self, expr: &str) -> Result<Vec<u32>, CaptureError> {
        let compiled = CompiledFilter::compile(expr).map_err(|e| CaptureError::Filter(e.to_string()))?;
        Ok(self.apply_filter(&compiled))
    }
}

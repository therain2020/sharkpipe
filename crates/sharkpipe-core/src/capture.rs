use crate::dissect::{dissect_frame, DissectorState};
use crate::filter::CompiledFilter;
use crate::findings::{detect_findings, Finding};
use crate::flow::FlowTable;
use crate::invariants::{check_invariants, InvariantReport};
use crate::pcap::{read_frames, PcapError};
use crate::summary::{summarize, Summary};
use crate::types::{Packet, RawFrame};
use std::path::Path;
use thiserror::Error;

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
        let path = path.as_ref();
        let bytes = std::fs::read(path)?;
        Capture::from_bytes(&path.display().to_string(), &bytes)
    }

    pub fn from_bytes(source: &str, bytes: &[u8]) -> Result<Capture, CaptureError> {
        let raw = read_frames(bytes)?;
        Ok(Capture::from_raw(source.to_string(), raw))
    }

    pub fn from_raw(source: String, raw: Vec<RawFrame>) -> Capture {
        let mut state = DissectorState::default();
        let mut frames = Vec::with_capacity(raw.len());
        for r in &raw {
            frames.push(dissect_frame(&mut state, r));
        }
        let flows = state.flows;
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

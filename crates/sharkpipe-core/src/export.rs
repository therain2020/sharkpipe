use crate::capture::{Capture, CaptureError};
use crate::flow::FollowMode;
use crate::pcap::write_pcapng;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Pcapng,
    Stream,
    Json,
    Csv,
    Findings,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "pcapng" | "pcap" => Some(ExportFormat::Pcapng),
            "stream" | "text" => Some(ExportFormat::Stream),
            "json" => Some(ExportFormat::Json),
            "csv" => Some(ExportFormat::Csv),
            "findings" => Some(ExportFormat::Findings),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            ExportFormat::Pcapng => "pcapng",
            ExportFormat::Stream => "stream",
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Findings => "findings",
        }
    }
}

pub struct ExportRequest<'a> {
    pub format: ExportFormat,
    pub path: &'a str,
    pub selection: Option<&'a [u32]>,
    pub stream: Option<u32>,
    pub fields: Option<&'a [String]>,
    pub mode: FollowMode,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExportResult {
    pub path: String,
    pub bytes_written: usize,
}

const DEFAULT_FIELDS: &[&str] = &["frame.number", "frame.protocols", "frame.len", "info"];

fn field_display(packet: &crate::types::Packet, field: &str) -> String {
    match field {
        "frame" => packet.meta.number.to_string(),
        "info" => packet.info.clone(),
        _ => packet
            .fields(field)
            .map(|f| f.display.clone())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Build the export payload in memory (no filesystem access; wasm-friendly).
pub fn export_bytes(capture: &Capture, req: &ExportRequest) -> Result<Vec<u8>, CaptureError> {
    let data: Vec<u8> = match req.format {
        ExportFormat::Pcapng => {
            let selected: Vec<_> = match req.selection {
                None => capture.raw.iter().collect(),
                Some(ids) => ids
                    .iter()
                    .filter(|id| **id >= 1 && (**id as usize) <= capture.raw.len())
                    .map(|id| &capture.raw[(*id - 1) as usize])
                    .collect(),
            };
            write_pcapng(&selected.into_iter().cloned().collect::<Vec<_>>())
        }
        ExportFormat::Stream => {
            let stream = req
                .stream
                .ok_or_else(|| CaptureError::Argument("export stream requires a stream index".into()))?;
            let limit = req.limit.unwrap_or(65536);
            let follow = capture.flows.follow(stream, req.mode, limit).ok_or_else(|| {
                CaptureError::Argument(format!("stream {} not found", stream))
            })?;
            let mut text = String::new();
            for d in &follow.directions {
                text.push_str(&format!(
                    "# stream {} ({}) {} {} -> {} bytes={}{}\n",
                    follow.stream,
                    follow.transport,
                    d.label,
                    d.from,
                    d.to,
                    d.bytes,
                    if d.truncated { " (truncated)" } else { "" }
                ));
                text.push_str(&d.content);
                if !d.content.ends_with('\n') {
                    text.push('\n');
                }
            }
            text.into_bytes()
        }
        ExportFormat::Json => {
            let fields: Vec<String> = match req.fields {
                Some(f) if !f.is_empty() => f.to_vec(),
                _ => DEFAULT_FIELDS.iter().map(|s| s.to_string()).collect(),
            };
            let frames = capture.frames_in(req.selection);
            let mut rows = Vec::new();
            for p in frames {
                let mut obj = serde_json::Map::new();
                obj.insert("frame".to_string(), json!(p.meta.number));
                let mut fobj = serde_json::Map::new();
                for f in &fields {
                    fobj.insert(f.clone(), json!(field_display(p, f)));
                }
                obj.insert("fields".to_string(), serde_json::Value::Object(fobj));
                rows.push(serde_json::Value::Object(obj));
            }
            serde_json::to_string_pretty(&rows)
                .unwrap_or_else(|_| "[]".to_string())
                .into_bytes()
        }
        ExportFormat::Csv => {
            let fields: Vec<String> = match req.fields {
                Some(f) if !f.is_empty() => f.to_vec(),
                _ => DEFAULT_FIELDS.iter().map(|s| s.to_string()).collect(),
            };
            let mut out = String::new();
            out.push_str(&fields.join(","));
            out.push('\n');
            for p in capture.frames_in(req.selection) {
                let row: Vec<String> = fields
                    .iter()
                    .map(|f| csv_escape(&field_display(p, f)))
                    .collect();
                out.push_str(&row.join(","));
                out.push('\n');
            }
            out.into_bytes()
        }
        ExportFormat::Findings => {
            serde_json::to_string_pretty(&capture.findings)
                .unwrap_or_else(|_| "[]".to_string())
                .into_bytes()
        }
    };
    Ok(data)
}

pub fn export(capture: &Capture, req: &ExportRequest) -> Result<ExportResult, CaptureError> {
    let data = export_bytes(capture, req)?;
    std::fs::write(std::path::Path::new(req.path), &data)?;
    Ok(ExportResult {
        path: req.path.to_string(),
        bytes_written: data.len(),
    })
}

//! Optional tshark subprocess fallback for long-tail protocols.
//!
//! When `tshark` is on PATH, frames that sharkpipe could only label as `data`
//! are annotated with a reassembled layer built from tshark's dissection
//! (`frame.number`, `_ws.col.Protocol`, `_ws.col.Info`).

use sharkpipe_core::stream::refresh_frame_protocols;
use sharkpipe_core::{ExpertInfo, Field, FieldValue, Layer, Packet, Severity};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeStatus {
    Available { path: PathBuf, version: String },
    Unavailable,
}

fn tshark_cmd(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn find_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for exe in ["tshark.exe", "tshark"] {
            let cand = dir.join(exe);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn version_from_output(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

/// Locate a usable `tshark` binary on PATH.
pub fn probe() -> BridgeStatus {
    let Some(path) = find_on_path() else {
        return BridgeStatus::Unavailable;
    };
    let output = tshark_cmd(&path)
        .arg("-v")
        .stdin(Stdio::null())
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            match version_from_output(&stdout) {
                Some(version) => BridgeStatus::Available { path, version },
                None => BridgeStatus::Unavailable,
            }
        }
        _ => BridgeStatus::Unavailable,
    }
}

#[derive(Debug, Clone, Default)]
pub struct BridgeReport {
    pub available: bool,
    pub frames_annotated: usize,
    pub detail: String,
}

/// Parse `-T fields` output: one line per frame, tab-separated
/// `frame.number`, `_ws.col.Protocol`, `_ws.col.Info` (trailing fields may be
/// omitted). Garbage lines are skipped.
pub fn parse_field_output(text: &str) -> HashMap<u32, (String, String)> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let Some(num_part) = parts.next() else {
            continue;
        };
        let Ok(number) = num_part.trim().parse::<u32>() else {
            continue;
        };
        let protocol = parts.next().unwrap_or("").trim().to_string();
        let info = parts.next().unwrap_or("").trim().to_string();
        out.insert(number, (protocol, info));
    }
    out
}

/// Last whitespace-separated token of the Protocol column, ASCII-lowercased,
/// stripped of non-alphanumeric chars; `"tshark"` when nothing remains.
fn protocol_token(col_protocol: &str) -> String {
    let last = col_protocol.split_whitespace().last().unwrap_or("");
    let token: String = last
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if token.is_empty() {
        "tshark".to_string()
    } else {
        token
    }
}

fn annotate_frame(pkt: &mut Packet, col_protocol: &str, info: &str) {
    let proto = protocol_token(col_protocol);
    let expert = ExpertInfo {
        severity: Severity::Chat,
        group: "Bridge".to_string(),
        message: "Dissected via tshark bridge".to_string(),
    };
    let mk_field = |name: &str, label: &str, value: &str| Field {
        name: name.to_string(),
        label: label.to_string(),
        value: FieldValue::Str(value.to_string()),
        display: value.to_string(),
        protocol: proto.clone(),
    };
    let layer = Layer {
        protocol: proto.clone(),
        name: "tshark fallback".to_string(),
        start: 0,
        end: 0,
        reassembled: true,
        fields: vec![
            mk_field("tshark.protocol", "Protocol", col_protocol),
            mk_field("tshark.info", "Info", info),
        ],
        expert: vec![expert.clone()],
    };
    pkt.expert.push(expert);
    pkt.top_protocol = proto;
    if !info.is_empty() {
        pkt.info = info.to_string();
    }
    pkt.layers.push(layer);
    refresh_frame_protocols(pkt);
}

/// Apply tshark results to frames whose `top_protocol == "data"`.
fn apply_annotations(
    frames: &mut [Packet],
    parsed: &HashMap<u32, (String, String)>,
) -> usize {
    let mut annotated = 0usize;
    for pkt in frames.iter_mut() {
        if pkt.top_protocol != "data" {
            continue;
        }
        let Some((col_protocol, info)) = parsed.get(&pkt.meta.number) else {
            continue;
        };
        annotate_frame(pkt, col_protocol, info);
        annotated += 1;
    }
    annotated
}

/// Annotate frames whose `top_protocol == "data"` using tshark's dissection.
pub fn fallback_dissect(frames: &mut Vec<Packet>, capture_path: &Path) -> BridgeReport {
    let (tshark, version) = match probe() {
        BridgeStatus::Available { path, version } => (path, version),
        BridgeStatus::Unavailable => {
            return BridgeReport {
                available: false,
                frames_annotated: 0,
                detail: "tshark not available".to_string(),
            }
        }
    };
    // tshark's `-E separator=/t` selects a tab separator (its documented
    // escape; a literal "\t" would be taken as a backslash separator).
    let output = tshark_cmd(&tshark)
        .arg("-r")
        .arg(capture_path)
        .arg("-T")
        .arg("fields")
        .arg("-E")
        .arg("separator=/t")
        .arg("-e")
        .arg("frame.number")
        .arg("-e")
        .arg("_ws.col.Protocol")
        .arg("-e")
        .arg("_ws.col.Info")
        .arg("-n")
        .stdin(Stdio::null())
        .output();
    let out = match output {
        Ok(o) => o,
        Err(e) => {
            return BridgeReport {
                available: true,
                frames_annotated: 0,
                detail: format!("tshark {}: failed to run: {}", version, e),
            }
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let excerpt: String = stderr.trim().chars().take(200).collect();
        return BridgeReport {
            available: true,
            frames_annotated: 0,
            detail: format!(
                "tshark {}: exited with {}: {}",
                version, out.status, excerpt
            ),
        };
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_field_output(&stdout);
    let n = apply_annotations(frames, &parsed);
    BridgeReport {
        available: true,
        frames_annotated: n,
        detail: format!("tshark {}: {} frames annotated", version, n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sharkpipe_core::FrameMeta;

    fn data_packet(number: u32) -> Packet {
        let frame_layer = Layer {
            protocol: "frame".to_string(),
            name: "Frame".to_string(),
            start: 0,
            end: 0,
            reassembled: false,
            fields: vec![Field {
                name: "frame.protocols".to_string(),
                label: "Protocols".to_string(),
                value: FieldValue::Str("frame:eth:ip:tcp:data".to_string()),
                display: "frame:eth:ip:tcp:data".to_string(),
                protocol: "frame".to_string(),
            }],
            expert: vec![],
        };
        let data_layer = Layer {
            protocol: "data".to_string(),
            name: "Data".to_string(),
            start: 54,
            end: 60,
            reassembled: false,
            fields: vec![],
            expert: vec![],
        };
        Packet {
            meta: FrameMeta {
                number,
                ts_sec: 1_700_000_000,
                ts_nsec: 0,
                captured_len: 60,
                original_len: 60,
                link_type: 1,
                interface_id: 0,
            },
            layers: vec![frame_layer, data_layer],
            info: "Data".to_string(),
            expert: vec![],
            consumed: 60,
            top_protocol: "data".to_string(),
        }
    }

    #[test]
    fn parse_canned_output() {
        let canned = "1\tTCP\t443 -> 51234 [SYN] Seq=0\n\
      2\tBGP\tOPEN Message\n\
      3\tSMB2\n\
      \n\
      WARNING: some garbage line\n\
      4\t\n\
      5\tCQL\tRequest: QUERY\n";
        let parsed = parse_field_output(canned);
        assert_eq!(parsed.len(), 5);
        assert_eq!(
            parsed.get(&1),
            Some(&("TCP".to_string(), "443 -> 51234 [SYN] Seq=0".to_string()))
        );
        assert_eq!(parsed.get(&2), Some(&("BGP".to_string(), "OPEN Message".to_string())));
        assert_eq!(parsed.get(&3), Some(&("SMB2".to_string(), String::new())));
        assert_eq!(parsed.get(&4), Some(&(String::new(), String::new())));
        assert_eq!(
            parsed.get(&5),
            Some(&("CQL".to_string(), "Request: QUERY".to_string()))
        );
        assert!(parsed.get(&6).is_none());
    }

    #[test]
    fn protocol_tokens() {
        assert_eq!(protocol_token("BGP"), "bgp");
        assert_eq!(protocol_token("SMB2"), "smb2");
        assert_eq!(protocol_token("TCP"), "tcp");
        assert_eq!(protocol_token("TLSv1.3"), "tlsv13");
        assert_eq!(protocol_token(""), "tshark");
        assert_eq!(protocol_token("   "), "tshark");
        assert_eq!(protocol_token("---"), "tshark");
        assert_eq!(protocol_token("HTTP XML"), "xml");
    }

    #[test]
    fn annotations_only_touch_data_frames() {
        let mut frames = vec![data_packet(1), data_packet(2), data_packet(3)];
        frames[1].top_protocol = "tcp".to_string();
        let mut parsed = HashMap::new();
        parsed.insert(1u32, ("BGP".to_string(), "OPEN Message".to_string()));
        parsed.insert(2u32, ("TCP".to_string(), "should be ignored".to_string()));
        let n = apply_annotations(&mut frames, &parsed);
        assert_eq!(n, 1);

        let pkt = &frames[0];
        assert_eq!(pkt.top_protocol, "bgp");
        assert_eq!(pkt.info, "OPEN Message");
        assert_eq!(pkt.layers.len(), 3);
        let layer = pkt.layers.last().unwrap();
        assert_eq!(layer.protocol, "bgp");
        assert_eq!(layer.name, "tshark fallback");
        assert!(layer.reassembled);
        assert_eq!(layer.start, 0);
        assert_eq!(layer.end, 0);
        assert_eq!(layer.expert.len(), 1);
        assert_eq!(layer.expert[0].severity, Severity::Chat);
        assert_eq!(layer.expert[0].group, "Bridge");
        assert_eq!(layer.expert[0].message, "Dissected via tshark bridge");
        assert_eq!(pkt.expert.len(), 1);
        assert_eq!(pkt.display("tshark.protocol"), Some("BGP"));
        assert_eq!(pkt.display("tshark.info"), Some("OPEN Message"));
        assert_eq!(
            pkt.layer("bgp").unwrap().fields[0].protocol,
            "bgp".to_string()
        );
        // frame.protocols refreshed with the new layer (test packet only has frame + data).
        assert_eq!(pkt.display("frame.protocols"), Some("data:bgp"));

        // Frame 2 was non-data: untouched.
        assert_eq!(frames[1].top_protocol, "tcp");
        assert_eq!(frames[1].layers.len(), 2);
        // Frame 3 had no tshark result: untouched.
        assert_eq!(frames[2].top_protocol, "data");
        assert_eq!(frames[2].layers.len(), 2);
    }

    #[test]
    fn annotation_empty_info_keeps_packet_info() {
        let mut frames = vec![data_packet(1)];
        let mut parsed = HashMap::new();
        parsed.insert(1u32, ("SMB2".to_string(), String::new()));
        assert_eq!(apply_annotations(&mut frames, &parsed), 1);
        assert_eq!(frames[0].top_protocol, "smb2");
        assert_eq!(frames[0].info, "Data");
        assert_eq!(frames[0].display("tshark.info"), Some(""));
    }

    #[test]
    fn probe_does_not_panic() {
        match probe() {
            BridgeStatus::Available { path, version } => {
                assert!(!path.as_os_str().is_empty());
                assert!(!version.is_empty(), "version line should be non-empty");
                println!("tshark available: {} ({})", path.display(), version);
            }
            BridgeStatus::Unavailable => {
                println!("tshark not available on this machine");
            }
        }
    }

    #[test]
    fn fallback_without_tshark_or_with_tshark() {
        let mut frames = vec![data_packet(1)];
        // Nonexistent capture path: with tshark absent this must report unavailable.
        let report = fallback_dissect(&mut frames, Path::new("does-not-exist.pcap"));
        if matches!(probe(), BridgeStatus::Unavailable) {
            assert!(!report.available);
            assert_eq!(report.frames_annotated, 0);
            assert_eq!(report.detail, "tshark not available");
        } else {
            // tshark present but file missing: must not panic, reports available with 0.
            assert_eq!(report.frames_annotated, 0);
        }
    }

    #[test]
    #[ignore = "requires tshark on PATH and a real capture file"]
    fn fallback_real_capture() {
        let capture = std::env::var("SHARKPIPE_TEST_CAPTURE")
            .expect("set SHARKPIPE_TEST_CAPTURE to a capture file");
        let path = Path::new(&capture);
        let mut cap = sharkpipe_core::Capture::from_file(path).expect("read capture");
        let report = fallback_dissect(&mut cap.frames, path);
        assert!(report.available, "tshark must be available: {}", report.detail);
        assert!(report.frames_annotated > 0, "detail: {}", report.detail);
        println!("{}", report.detail);
    }
}

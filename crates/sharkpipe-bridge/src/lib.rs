//! Optional tshark subprocess fallback for long-tail protocols.
//!
//! When `tshark` is on PATH, frames that sharkpipe could only label as `data`
//! are annotated with a reassembled layer built from tshark's dissection
//! (`frame.number`, `_ws.col.Protocol`, `_ws.col.Info`). In addition a single
//! `-T ek` invocation collects tshark's full field dissection and merges up to
//! 32 of those fields per frame as `tshark.f.<field>` (field-level merge,
//! best effort).

use sharkpipe_core::stream::refresh_frame_protocols;
use sharkpipe_core::{ExpertInfo, Field, FieldValue, Layer, Packet, Severity};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Maximum number of field-level `tshark.f.*` fields merged per frame.
pub const MAX_EK_FIELDS: usize = 32;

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

fn json_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// tshark 5.x `-T ek` emits object keys as `<layer>_<field abbrev with dots
/// replaced by underscores>`, e.g. layer `bgp` key `bgp_bgp_type` for the
/// tshark field `bgp.type`, layer `ip` key `ip_ip_src` for `ip.src`.
///
/// Returns `None` for pseudo keys (`text`), frame metadata (`frame.*`) and
/// `_ws.*` column fields, which are dropped from the field-level merge.
fn ek_key_to_field_name(layer: &str, key: &str) -> Option<String> {
    if layer == "frame" || key.starts_with("_ws") {
        return None;
    }
    let rest = key.strip_prefix(layer)?.strip_prefix('_')?;
    if rest.is_empty() {
        return None;
    }
    let name = rest.replace('_', ".");
    if name == "text" || name.starts_with("frame.") || name.starts_with("_ws.") {
        return None;
    }
    Some(name)
}

/// Parse tshark `-T ek` output (Elasticsearch JSON lines) into per-frame
/// field lists: frame number -> sorted, deduplicated `(field_name, display)`
/// pairs. The `{"index": ...}` marker lines, `frame.*` metadata and
/// non-protocol pseudo keys (`text`) are skipped; multi-valued fields are
/// joined with `,`. Malformed lines are ignored.
pub fn parse_ek_output(text: &str) -> HashMap<u32, Vec<(String, String)>> {
    let mut out: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(layers) = doc.get("layers").and_then(|l| l.as_object()) else {
            continue;
        };
        let Some(number) = layers
            .get("frame")
            .and_then(|f| f.as_object())
            .and_then(|f| {
                f.get("frame_frame_number")
                    .or_else(|| f.get("frame.number"))
                    .or_else(|| f.get("number"))
            })
            .and_then(json_scalar_to_string)
            .and_then(|s| s.trim().parse::<u32>().ok())
        else {
            continue;
        };
        let mut fields: Vec<(String, String)> = Vec::new();
        for (layer, obj) in layers {
            if layer == "frame" {
                continue;
            }
            let Some(map) = obj.as_object() else {
                continue;
            };
            for (key, val) in map {
                let Some(name) = ek_key_to_field_name(layer, key) else {
                    continue;
                };
                let display = match val {
                    serde_json::Value::Array(items) => {
                        if items.is_empty() {
                            continue;
                        }
                        let joined = items
                            .iter()
                            .filter_map(json_scalar_to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        if joined.is_empty() {
                            continue;
                        }
                        joined
                    }
                    other => match json_scalar_to_string(other) {
                        Some(s) => s,
                        None => continue,
                    },
                };
                fields.push((name, display));
            }
        }
        if fields.is_empty() {
            continue;
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        fields.dedup_by(|a, b| a.0 == b.0);
        out.insert(number, fields);
    }
    out
}

fn annotate_frame(
    pkt: &mut Packet,
    col_protocol: &str,
    info: &str,
    ek_fields: &[(String, String)],
) {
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
    let mut fields = vec![
        mk_field("tshark.protocol", "Protocol", col_protocol),
        mk_field("tshark.info", "Info", info),
    ];
    // Field-level merge: deterministic (sorted by tshark field name, deduped)
    // and capped at MAX_EK_FIELDS per frame.
    let mut merged: Vec<(String, String)> = ek_fields.to_vec();
    merged.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    merged.dedup_by(|a, b| a.0 == b.0);
    for (name, value) in merged.into_iter().take(MAX_EK_FIELDS) {
        fields.push(Field {
            name: format!("tshark.f.{}", name.to_ascii_lowercase()),
            label: name,
            value: FieldValue::Str(value.clone()),
            display: value,
            protocol: proto.clone(),
        });
    }
    let layer = Layer {
        protocol: proto.clone(),
        name: "tshark fallback".to_string(),
        start: 0,
        end: 0,
        reassembled: true,
        fields,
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
#[allow(dead_code)] // kept for tests; fallback_dissect uses apply_annotations_with_fields
fn apply_annotations(
    frames: &mut [Packet],
    parsed: &HashMap<u32, (String, String)>,
) -> usize {
    apply_annotations_with_fields(frames, parsed, &HashMap::new())
}

/// Like [`apply_annotations`] but also merges `tshark.f.*` fields from a
/// `-T ek` dissection keyed by frame number.
fn apply_annotations_with_fields(
    frames: &mut [Packet],
    parsed: &HashMap<u32, (String, String)>,
    ek: &HashMap<u32, Vec<(String, String)>>,
) -> usize {
    let mut annotated = 0usize;
    const EMPTY: &[(String, String)] = &[];
    for pkt in frames.iter_mut() {
        if pkt.top_protocol != "data" {
            continue;
        }
        let Some((col_protocol, info)) = parsed.get(&pkt.meta.number) else {
            continue;
        };
        let ek_fields = ek.get(&pkt.meta.number).map(Vec::as_slice).unwrap_or(EMPTY);
        annotate_frame(pkt, col_protocol, info, ek_fields);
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
    // Best effort: one batch `-T ek` call for field-level merge on the frames
    // we are about to annotate. A failure here never blocks protocol/info.
    let ek_parsed = if frames
        .iter()
        .any(|p| p.top_protocol == "data" && parsed.contains_key(&p.meta.number))
    {
        match tshark_cmd(&tshark)
            .arg("-r")
            .arg(capture_path)
            .arg("-T")
            .arg("ek")
            .arg("-n")
            .stdin(Stdio::null())
            .output()
        {
            Ok(o) if o.status.success() => {
                parse_ek_output(&String::from_utf8_lossy(&o.stdout))
            }
            _ => HashMap::new(),
        }
    } else {
        HashMap::new()
    };
    let n = apply_annotations_with_fields(frames, &parsed, &ek_parsed);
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
    fn parse_ek_output_mock_lines() {
        // Shape captured from tshark 5.0.1 `-T ek -n`: a `{"index":...}`
        // marker line followed by one `{"timestamp":...,"layers":{...}}` line
        // per frame, keys prefixed by the layer name.
        let mock = concat!(
            "{\"index\":{\"_index\":\"packets-2023-11-15\"}}\n",
            "{\"timestamp\":\"1700000000001\",\"layers\":{",
            "\"frame\":{\"frame_frame_number\":\"1\",\"frame_frame_protocols\":\"eth:ethertype:bgp\"},",
            "\"bgp\":{\"bgp_bgp_type\":\"1\",\"bgp_bgp_marker\":\"ffffffff\"},",
            "\"eth\":{\"eth_eth_src\":\"02:00:00:00:00:01\",\"text\":\"ignored\"}}}\n",
            "{\"index\":{\"_index\":\"packets-2023-11-15\"}}\n",
            "{\"timestamp\":\"1700000000002\",\"layers\":{",
            "\"frame\":{\"frame_frame_number\":\"2\",\"frame_frame_protocols\":\"eth:ethertype:ip\"},",
            "\"ip\":{\"ip_ip_src\":\"10.0.0.1\",\"ip_ip_addr\":[\"10.0.0.1\",\"10.0.0.2\"],\"ip_ip_flags_df\":true}}}",
            "\n",
            "garbage line\n",
            "{\"timestamp\":\"1700000000003\",\"layers\":{\"frame\":{\"frame_frame_number\":\"3\"}}}\n",
        );
        let parsed = parse_ek_output(mock);
        assert_eq!(parsed.len(), 2, "frame 3 has no non-frame fields");

        let f1 = &parsed[&1];
        assert_eq!(
            f1,
            &vec![
                ("bgp.marker".to_string(), "ffffffff".to_string()),
                ("bgp.type".to_string(), "1".to_string()),
                ("eth.src".to_string(), "02:00:00:00:00:01".to_string()),
            ]
        );
        let names: Vec<&str> = f1.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.iter().all(|n| !n.starts_with("frame.")));
        assert!(names.iter().all(|n| !n.contains("text")));

        let f2 = &parsed[&2];
        assert_eq!(
            f2,
            &vec![
                ("ip.addr".to_string(), "10.0.0.1,10.0.0.2".to_string()),
                ("ip.flags.df".to_string(), "true".to_string()),
                ("ip.src".to_string(), "10.0.0.1".to_string()),
            ]
        );
        assert!(parsed.get(&3).is_none());
    }

    #[test]
    fn ek_merge_names_labels_and_dedup() {
        let mut frames = vec![data_packet(1)];
        let mut parsed = HashMap::new();
        parsed.insert(1u32, ("BGP".to_string(), "OPEN Message".to_string()));
        let mut ek: HashMap<u32, Vec<(String, String)>> = HashMap::new();
        ek.insert(
            1,
            vec![
                ("bgp.type".to_string(), "1".to_string()),
                ("bgp.marker".to_string(), "ffffffff".to_string()),
                ("bgp.type".to_string(), "1".to_string()),
                ("BGP.Case".to_string(), "X".to_string()),
            ],
        );
        assert_eq!(apply_annotations_with_fields(&mut frames, &parsed, &ek), 1);
        let pkt = &frames[0];
        let layer = pkt.layers.last().unwrap();
        let names: Vec<&str> = layer.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "tshark.protocol",
                "tshark.info",
                "tshark.f.bgp.case",
                "tshark.f.bgp.marker",
                "tshark.f.bgp.type",
            ]
        );
        let f = pkt.field("tshark.f.bgp.type").unwrap();
        assert_eq!(f.label, "bgp.type");
        assert_eq!(f.value, FieldValue::Str("1".to_string()));
        assert_eq!(f.display, "1");
        assert_eq!(f.protocol, "bgp");
        assert_eq!(pkt.display("tshark.f.bgp.marker"), Some("ffffffff"));
        let cased = pkt.field("tshark.f.bgp.case").unwrap();
        assert_eq!(cased.label, "BGP.Case");
    }

    #[test]
    fn ek_merge_caps_at_32_fields() {
        let mut frames = vec![data_packet(1)];
        let mut parsed = HashMap::new();
        parsed.insert(1u32, ("BGP".to_string(), "OPEN Message".to_string()));
        let ek_fields: Vec<(String, String)> = (0..40)
            .map(|i| (format!("bgp.f{:02}", i), i.to_string()))
            .collect();
        let mut ek: HashMap<u32, Vec<(String, String)>> = HashMap::new();
        ek.insert(1, ek_fields);
        assert_eq!(apply_annotations_with_fields(&mut frames, &parsed, &ek), 1);
        let layer = frames[0].layers.last().unwrap();
        assert_eq!(layer.fields.len(), 2 + MAX_EK_FIELDS);
        assert_eq!(layer.fields[2].name, "tshark.f.bgp.f00");
        assert_eq!(layer.fields[33].name, "tshark.f.bgp.f31");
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

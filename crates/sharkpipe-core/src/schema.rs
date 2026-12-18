//! Schema-driven protocol definitions for unknown payloads (M22).
//!
//! A `ProtoSchema` describes a binary layout (typed fields at fixed offsets,
//! length-prefixed strings, TLV repeats) and matching rules (ports, transport,
//! magic bytes). `annotate` applies matching schemas to frames whose top
//! protocol is still `data`, replacing the `data` layer with a schema-named
//! layer carrying the decoded fields.
//!
//! JSON shape (see design.md 12.2 M22):
//! ```json
//! {
//!   "name": "myproto",
//!   "label": "My Protocol",
//!   "match": {"ports": [9999], "proto": "udp", "magic": "deadbeef"},
//!   "fields": [
//!     {"name": "myproto.type", "label": "Type", "offset": 0, "size": 2,
//!      "endian": "big", "type": "u16"}
//!   ]
//! }
//! ```
//!
//! Field `type`s: `u8`/`u16`/`u32`/`u64`/`i8`/`i16`/`i32`/`i64`, `ipv4`,
//! `ipv6`, `mac`, `ascii`/`utf8` (fixed size), `hex` (fixed size → lowercase
//! hex string), `bytes` (fixed size → `FieldValue::Bytes`), `cstring` (offset
//! to NUL), `rest` (all remaining bytes), `pstring8`/`pstring16` (length
//! prefix then string), `tlv` (`tlv_type_size`, `tlv_len_size`,
//! `tlv_value_type`, `tlv_type_map`). Optional `mask` (hex, integer types),
//! optional `count` (repeat for fixed-size types), optional `endian`
//! (`big` default / `little`).

use crate::capture::CaptureOptions;
use crate::types::{Field, FieldValue, Layer, Packet};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of TLV entries decoded from one `tlv` field.
pub const TLV_MAX_ITERATIONS: usize = 1024;

const MAX_OFFSET: usize = 1 << 20;
const MAX_FIELD_SIZE: usize = 65_535;
const MAX_COUNT: usize = 1024;
const DISPLAY_MAX_BYTES: usize = 32;

/// Matching rules: all present conditions must hold (AND).
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct MatchRules {
    /// Source or destination port must match one of these (empty = any).
    pub ports: Vec<u16>,
    /// `"tcp"`, `"udp"` or `"any"` (default). Requires the matching transport layer.
    pub proto: Option<String>,
    /// Hex string; payload must start with these bytes.
    pub magic: Option<String>,
}

/// One field in a schema layout.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct FieldSpec {
    pub name: String,
    pub label: String,
    pub offset: Option<usize>,
    pub size: Option<usize>,
    /// `"big"` (default) or `"little"`.
    pub endian: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    /// Optional hex bit mask applied to integer types.
    pub mask: Option<String>,
    /// Optional repeat count for fixed-size fields.
    pub count: Option<usize>,
    // TLV options (only meaningful for `type: "tlv"`).
    pub tlv_type_size: Option<usize>,
    pub tlv_len_size: Option<usize>,
    pub tlv_value_type: Option<String>,
    pub tlv_type_map: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct ProtoSchema {
    pub name: String,
    pub label: String,
    #[serde(rename = "match")]
    pub match_rules: MatchRules,
    pub fields: Vec<FieldSpec>,
}

impl ProtoSchema {
    /// Validate the schema definition; returns a human-readable error on failure.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_proto_name(&self.name) {
            return Err(format!(
                "schema name '{}' is invalid: must be non-empty and match [a-z][a-z0-9_]*",
                self.name
            ));
        }
        if let Some(proto) = &self.match_rules.proto {
            let p = proto.trim();
            if !p.is_empty() && p != "tcp" && p != "udp" && p != "any" {
                return Err(format!(
                    "schema '{}': match.proto '{}' must be \"tcp\", \"udp\" or \"any\"",
                    self.name, proto
                ));
            }
        }
        if let Some(magic) = &self.match_rules.magic {
            if !magic.trim().is_empty() {
                let bytes = parse_hex_bytes(magic)
                    .map_err(|e| format!("schema '{}': match.magic: {}", self.name, e))?;
                if bytes.is_empty() {
                    return Err(format!(
                        "schema '{}': match.magic must not be empty",
                        self.name
                    ));
                }
            }
        }
        for f in &self.fields {
            self.validate_field(f)?;
        }
        Ok(())
    }

    /// All field names defined by this schema (fully qualified) plus the
    /// protocol name itself and all TLV target names, for filter allowlists and
    /// inspect docs. Deduplicated and sorted.
    pub fn field_names(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        if !self.name.is_empty() {
            set.insert(self.name.clone());
        }
        for f in &self.fields {
            if !f.name.is_empty() {
                set.insert(f.name.clone());
            }
            if let Some(map) = &f.tlv_type_map {
                for target in map.values() {
                    if !target.is_empty() {
                        set.insert(target.clone());
                    }
                }
            }
        }
        set.into_iter().collect()
    }

    fn validate_field(&self, f: &FieldSpec) -> Result<(), String> {
        if !valid_field_name(&f.name, &self.name) {
            return Err(format!(
                "schema '{}': field name '{}' must start with '{}.' and use lowercase letters, digits, '_' or '.'",
                self.name, f.name, self.name
            ));
        }
        let kind = parse_kind(&f.kind).ok_or_else(|| {
            format!(
                "schema '{}': field '{}': unknown type '{}'",
                self.name, f.name, f.kind
            )
        })?;
        if let Some(e) = &f.endian {
            let e = e.trim();
            if !e.is_empty() && e != "big" && e != "little" {
                return Err(format!(
                    "schema '{}': field '{}': endian '{}' must be \"big\" or \"little\"",
                    self.name, f.name, e
                ));
            }
        }
        fixed_size(f, kind).map_err(|e| format!("schema '{}': {}", self.name, e))?;
        let offset = f.offset.unwrap_or(0);
        if offset > MAX_OFFSET {
            return Err(format!(
                "schema '{}': field '{}': offset {} is out of range (max {})",
                self.name, f.name, offset, MAX_OFFSET
            ));
        }
        if let Some(mask) = &f.mask {
            if !mask.trim().is_empty() {
                if !kind.is_integer() {
                    return Err(format!(
                        "schema '{}': field '{}': mask is only valid for integer types, not '{}'",
                        self.name, f.name, f.kind
                    ));
                }
                parse_hex_mask(mask)
                    .map_err(|e| format!("schema '{}': field '{}': mask: {}", self.name, f.name, e))?;
            }
        }
        if let Some(count) = f.count {
            if count == 0 || count > MAX_COUNT {
                return Err(format!(
                    "schema '{}': field '{}': count {} out of range (must be 1..={})",
                    self.name, f.name, count, MAX_COUNT
                ));
            }
            if fixed_size(f, kind)
                .map_err(|e| format!("schema '{}': {}", self.name, e))?
                .is_none()
            {
                return Err(format!(
                    "schema '{}': field '{}': count is only valid for fixed-size types, not '{}'",
                    self.name, f.name, f.kind
                ));
            }
        }
        if kind == Kind::Tlv {
            self.tlv_config(f)?;
        }
        Ok(())
    }

    fn tlv_config(&self, f: &FieldSpec) -> Result<TlvConfig, String> {
        let type_size = f.tlv_type_size.unwrap_or(1);
        if type_size == 0 || type_size > 4 {
            return Err(format!(
                "schema '{}': field '{}': tlv_type_size {} out of range (must be 1..=4)",
                self.name, f.name, type_size
            ));
        }
        let len_size = f.tlv_len_size.unwrap_or(1);
        if len_size == 0 || len_size > 4 {
            return Err(format!(
                "schema '{}': field '{}': tlv_len_size {} out of range (must be 1..=4)",
                self.name, f.name, len_size
            ));
        }
        let vt = f
            .tlv_value_type
            .as_deref()
            .map(|s| s.trim())
            .unwrap_or("");
        let value_kind = match vt {
            "" | "bytes" => TlvValueKind::Bytes,
            "u8" => TlvValueKind::U8,
            "u16" => TlvValueKind::U16,
            "u32" => TlvValueKind::U32,
            "u64" => TlvValueKind::U64,
            "ipv4" => TlvValueKind::Ipv4,
            "str" => TlvValueKind::Str,
            "hex" => TlvValueKind::Hex,
            other => {
                return Err(format!(
                    "schema '{}': field '{}': unknown tlv_value_type '{}' (expected u8/u16/u32/u64/ipv4/str/hex/bytes)",
                    self.name, f.name, other
                ));
            }
        };
        let mut map = BTreeMap::new();
        if let Some(m) = &f.tlv_type_map {
            for (k, target) in m {
                let key = parse_tlv_key(k).ok_or_else(|| {
                    format!(
                        "schema '{}': field '{}': tlv_type_map key '{}' is not an unsigned integer",
                        self.name, f.name, k
                    )
                })?;
                if !valid_field_name(target, &self.name) {
                    return Err(format!(
                        "schema '{}': field '{}': tlv_type_map target '{}' must start with '{}.' and use lowercase letters, digits, '_' or '.'",
                        self.name, f.name, target, self.name
                    ));
                }
                map.insert(key, target.clone());
            }
        }
        Ok(TlvConfig {
            type_size,
            len_size,
            value_kind,
            map,
        })
    }
}

/// Parse a schema from JSON text.
pub fn parse_schema(json: &str) -> Result<ProtoSchema, String> {
    serde_json::from_str::<ProtoSchema>(json)
        .map_err(|e| format!("invalid schema JSON: {}", e))
}

/// Annotate frames whose top protocol is still `data` with schema-defined
/// layers. Fast no-op when `options.schemas` is empty.
pub fn annotate(frames: &mut [Packet], options: &CaptureOptions) {
    if options.schemas.is_empty() {
        return;
    }
    let prepared: Vec<PreparedSchema> = options
        .schemas
        .iter()
        .filter_map(|s| prepare(s).ok())
        .collect();
    if prepared.is_empty() {
        return;
    }
    for pkt in frames.iter_mut() {
        annotate_frame(pkt, &prepared);
    }
}

// ---------------------------------------------------------------------------
// Field types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    Ipv4,
    Ipv6,
    Mac,
    Ascii,
    Utf8,
    Hex,
    Bytes,
    CString,
    Rest,
    PString8,
    PString16,
    Tlv,
}

impl Kind {
    fn is_integer(self) -> bool {
        matches!(
            self,
            Kind::U8
                | Kind::U16
                | Kind::U32
                | Kind::U64
                | Kind::I8
                | Kind::I16
                | Kind::I32
                | Kind::I64
        )
    }
}

fn parse_kind(s: &str) -> Option<Kind> {
    Some(match s.trim() {
        "u8" => Kind::U8,
        "u16" => Kind::U16,
        "u32" => Kind::U32,
        "u64" => Kind::U64,
        "i8" => Kind::I8,
        "i16" => Kind::I16,
        "i32" => Kind::I32,
        "i64" => Kind::I64,
        "ipv4" => Kind::Ipv4,
        "ipv6" => Kind::Ipv6,
        "mac" => Kind::Mac,
        "ascii" => Kind::Ascii,
        "utf8" => Kind::Utf8,
        "hex" => Kind::Hex,
        "bytes" => Kind::Bytes,
        "cstring" => Kind::CString,
        "rest" => Kind::Rest,
        "pstring8" => Kind::PString8,
        "pstring16" => Kind::PString16,
        "tlv" => Kind::Tlv,
        _ => return None,
    })
}

fn kind_fixed_size(kind: Kind) -> Option<usize> {
    Some(match kind {
        Kind::U8 | Kind::I8 => 1,
        Kind::U16 | Kind::I16 => 2,
        Kind::U32 | Kind::I32 => 4,
        Kind::U64 | Kind::I64 => 8,
        Kind::Ipv4 => 4,
        Kind::Ipv6 => 16,
        Kind::Mac => 6,
        _ => return None,
    })
}

/// Byte width of a field; `Ok(None)` for variable-length types.
fn fixed_size(spec: &FieldSpec, kind: Kind) -> Result<Option<usize>, String> {
    if let Some(expected) = kind_fixed_size(kind) {
        if let Some(sz) = spec.size {
            if sz != expected {
                return Err(format!(
                    "field '{}': size {} does not match type '{}' (expected {})",
                    spec.name, sz, spec.kind, expected
                ));
            }
        }
        return Ok(Some(expected));
    }
    match kind {
        Kind::Ascii | Kind::Utf8 | Kind::Hex | Kind::Bytes => match spec.size {
            Some(sz) if sz >= 1 && sz <= MAX_FIELD_SIZE => Ok(Some(sz)),
            Some(sz) => Err(format!(
                "field '{}': size {} is invalid for type '{}' (must be 1..={})",
                spec.name, sz, spec.kind, MAX_FIELD_SIZE
            )),
            None => Err(format!(
                "field '{}': type '{}' requires a size",
                spec.name, spec.kind
            )),
        },
        _ => {
            if let Some(sz) = spec.size {
                if sz != 0 {
                    return Err(format!(
                        "field '{}': type '{}' is variable-length and does not take a size",
                        spec.name, spec.kind
                    ));
                }
            }
            Ok(None)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlvValueKind {
    U8,
    U16,
    U32,
    U64,
    Ipv4,
    Str,
    Hex,
    Bytes,
}

#[derive(Debug, Clone)]
struct TlvConfig {
    type_size: usize,
    len_size: usize,
    value_kind: TlvValueKind,
    map: BTreeMap<u64, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
    Any,
}

#[derive(Debug, Clone)]
struct PreparedField {
    name: String,
    label: String,
    offset: usize,
    size: Option<usize>,
    little: bool,
    kind: Kind,
    mask: Option<u64>,
    count: usize,
    tlv: Option<TlvConfig>,
}

#[derive(Debug, Clone)]
struct PreparedSchema {
    name: String,
    label: String,
    ports: Vec<u16>,
    transport: Transport,
    magic: Vec<u8>,
    fields: Vec<PreparedField>,
    /// declared field name -> label (used for TLV-mapped field labels).
    labels: BTreeMap<String, String>,
}

impl PreparedSchema {
    fn matches(&self, payload: &[u8], has_tcp: bool, has_udp: bool, ports: &[u64]) -> bool {
        match self.transport {
            Transport::Tcp => {
                if !has_tcp {
                    return false;
                }
            }
            Transport::Udp => {
                if !has_udp {
                    return false;
                }
            }
            Transport::Any => {}
        }
        if !self.ports.is_empty() {
            let any_match = ports.iter().any(|p| {
                u16::try_from(*p)
                    .map(|p16| self.ports.contains(&p16))
                    .unwrap_or(false)
            });
            if !any_match {
                return false;
            }
        }
        if !self.magic.is_empty() && !payload.starts_with(&self.magic) {
            return false;
        }
        true
    }
}

fn prepare(schema: &ProtoSchema) -> Result<PreparedSchema, String> {
    schema.validate()?;
    let transport = match schema.match_rules.proto.as_deref().map(|s| s.trim()) {
        Some("tcp") => Transport::Tcp,
        Some("udp") => Transport::Udp,
        _ => Transport::Any,
    };
    let magic = match &schema.match_rules.magic {
        Some(m) if !m.trim().is_empty() => parse_hex_bytes(m)?,
        _ => Vec::new(),
    };
    let mut fields = Vec::with_capacity(schema.fields.len());
    let mut labels = BTreeMap::new();
    for f in &schema.fields {
        let kind = parse_kind(&f.kind).ok_or_else(|| format!("unknown type '{}'", f.kind))?;
        let size = fixed_size(f, kind)?;
        let mask = match &f.mask {
            Some(m) if !m.trim().is_empty() => Some(parse_hex_mask(m)?),
            _ => None,
        };
        let tlv = if kind == Kind::Tlv {
            Some(schema.tlv_config(f)?)
        } else {
            None
        };
        let label = if f.label.is_empty() {
            f.name.clone()
        } else {
            f.label.clone()
        };
        labels.insert(f.name.clone(), label.clone());
        fields.push(PreparedField {
            name: f.name.clone(),
            label,
            offset: f.offset.unwrap_or(0),
            size,
            little: matches!(
                f.endian.as_deref().map(|s| s.trim()),
                Some("little")
            ),
            kind,
            mask,
            count: f.count.unwrap_or(1),
            tlv,
        });
    }
    Ok(PreparedSchema {
        name: schema.name.clone(),
        label: schema.label.clone(),
        ports: schema.match_rules.ports.clone(),
        transport,
        magic,
        fields,
        labels,
    })
}

// ---------------------------------------------------------------------------
// Annotation
// ---------------------------------------------------------------------------

fn annotate_frame(pkt: &mut Packet, schemas: &[PreparedSchema]) {
    let Some(idx) = pkt
        .layers
        .iter()
        .rposition(|l| l.protocol == "data" && !l.reassembled)
    else {
        return;
    };
    // Only annotate when `data` is still the top non-reassembled layer.
    if pkt.layers[idx + 1..].iter().any(|l| !l.reassembled) {
        return;
    }
    let payload = match pkt.layers[idx]
        .fields
        .iter()
        .find(|f| f.name == "data.data")
    {
        Some(Field {
            value: FieldValue::Bytes(b),
            ..
        }) => b.clone(),
        _ => return,
    };
    let has_tcp = pkt.layers.iter().any(|l| l.protocol == "tcp");
    let has_udp = pkt.layers.iter().any(|l| l.protocol == "udp");
    let ports: Vec<u64> = pkt
        .layers
        .iter()
        .filter(|l| l.protocol == "tcp" || l.protocol == "udp")
        .flat_map(|l| l.fields.iter())
        .filter(|f| {
            matches!(
                f.name.as_str(),
                "tcp.srcport" | "tcp.dstport" | "udp.srcport" | "udp.dstport"
            )
        })
        .filter_map(|f| match f.value {
            FieldValue::U64(v) => Some(v),
            _ => None,
        })
        .collect();

    for s in schemas {
        if !s.matches(&payload, has_tcp, has_udp, &ports) {
            continue;
        }
        let Ok(fields) = decode_schema(s, &payload) else {
            // Malformed/short payload for this schema: try the next match.
            continue;
        };
        let start = pkt.layers[idx].start;
        let end = pkt.layers[idx].end;
        let name = if s.label.is_empty() {
            s.name.clone()
        } else {
            s.label.clone()
        };
        pkt.layers[idx] = Layer {
            protocol: s.name.clone(),
            name,
            start,
            end,
            reassembled: false,
            fields,
            expert: Vec::new(),
        };
        crate::stream::refresh_frame_protocols(pkt);
        if pkt.top_protocol.is_empty() || pkt.top_protocol == "data" {
            pkt.top_protocol = s.name.clone();
        }
        return;
    }
}

// ---------------------------------------------------------------------------
// Payload decoding
// ---------------------------------------------------------------------------

fn decode_schema(schema: &PreparedSchema, payload: &[u8]) -> Result<Vec<Field>, String> {
    let mut out = Vec::new();
    for f in &schema.fields {
        match f.kind {
            Kind::CString => {
                if f.offset >= payload.len() {
                    return Err(format!(
                        "field '{}': offset {} beyond payload ({} bytes)",
                        f.name,
                        f.offset,
                        payload.len()
                    ));
                }
                let rel = payload[f.offset..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| format!("field '{}': unterminated cstring", f.name))?;
                let s = String::from_utf8_lossy(&payload[f.offset..f.offset + rel]).into_owned();
                let display = s.clone();
                out.push(Field {
                    name: f.name.clone(),
                    label: f.label.clone(),
                    value: FieldValue::Str(s),
                    display,
                    protocol: schema.name.clone(),
                });
            }
            Kind::Rest => {
                if f.offset > payload.len() {
                    return Err(format!(
                        "field '{}': offset {} beyond payload ({} bytes)",
                        f.name,
                        f.offset,
                        payload.len()
                    ));
                }
                let slice = &payload[f.offset..];
                out.push(Field {
                    name: f.name.clone(),
                    label: f.label.clone(),
                    value: FieldValue::Bytes(slice.to_vec()),
                    display: bytes_display(slice),
                    protocol: schema.name.clone(),
                });
            }
            Kind::PString8 | Kind::PString16 => {
                let prefix = if f.kind == Kind::PString8 { 1 } else { 2 };
                let start = f.offset;
                let Some(hend) = start.checked_add(prefix) else {
                    return Err(format!("field '{}': offset overflow", f.name));
                };
                if hend > payload.len() {
                    return Err(format!(
                        "field '{}': truncated string length prefix at offset {}",
                        f.name, start
                    ));
                }
                let n = read_uint(&payload[start..hend], f.little) as usize;
                let s0 = hend;
                let Some(s1) = s0.checked_add(n) else {
                    return Err(format!("field '{}': string length overflow", f.name));
                };
                if s1 > payload.len() {
                    return Err(format!(
                        "field '{}': string length {} exceeds payload ({} bytes)",
                        f.name,
                        n,
                        payload.len()
                    ));
                }
                let s = String::from_utf8_lossy(&payload[s0..s1]).into_owned();
                let display = s.clone();
                out.push(Field {
                    name: f.name.clone(),
                    label: f.label.clone(),
                    value: FieldValue::Str(s),
                    display,
                    protocol: schema.name.clone(),
                });
            }
            Kind::Tlv => {
                if let Some(cfg) = &f.tlv {
                    decode_tlv(schema, f, cfg, payload, &mut out)?;
                }
            }
            _ => {
                let size = f
                    .size
                    .ok_or_else(|| format!("field '{}': missing size", f.name))?;
                for i in 0..f.count {
                    let off = f.offset + i * size;
                    let end = off + size;
                    if end > payload.len() {
                        return Err(format!(
                            "field '{}': need bytes {}..{} but payload is {} bytes",
                            f.name,
                            off,
                            end,
                            payload.len()
                        ));
                    }
                    let (value, display) = decode_fixed(f, &payload[off..end]);
                    out.push(Field {
                        name: f.name.clone(),
                        label: f.label.clone(),
                        value,
                        display,
                        protocol: schema.name.clone(),
                    });
                }
            }
        }
    }
    Ok(out)
}

fn decode_fixed(f: &PreparedField, slice: &[u8]) -> (FieldValue, String) {
    match f.kind {
        Kind::U8
        | Kind::U16
        | Kind::U32
        | Kind::U64
        | Kind::I8
        | Kind::I16
        | Kind::I32
        | Kind::I64 => decode_int(f.kind, slice, f.little, f.mask),
        Kind::Ipv4 => {
            let s = crate::bytes::ipv4_str(slice);
            (FieldValue::Str(s.clone()), s)
        }
        Kind::Ipv6 => {
            let s = crate::bytes::ipv6_str(slice);
            (FieldValue::Str(s.clone()), s)
        }
        Kind::Mac => {
            let s = crate::bytes::mac_str(slice);
            (FieldValue::Str(s.clone()), s)
        }
        Kind::Ascii | Kind::Utf8 => {
            let s = String::from_utf8_lossy(slice).into_owned();
            (FieldValue::Str(s.clone()), s)
        }
        Kind::Hex => {
            let s = crate::bytes::hex(slice);
            (FieldValue::Str(s.clone()), s)
        }
        Kind::Bytes => (FieldValue::Bytes(slice.to_vec()), bytes_display(slice)),
        _ => (FieldValue::Bytes(slice.to_vec()), bytes_display(slice)),
    }
}

fn decode_int(kind: Kind, slice: &[u8], little: bool, mask: Option<u64>) -> (FieldValue, String) {
    let (value, display) = match kind {
        Kind::U8 => {
            let mut v = slice[0] as u64;
            if let Some(m) = mask {
                v &= m;
            }
            (FieldValue::U64(v), v.to_string())
        }
        Kind::U16 => {
            let raw = if little {
                u16::from_le_bytes([slice[0], slice[1]])
            } else {
                u16::from_be_bytes([slice[0], slice[1]])
            };
            let mut v = raw as u64;
            if let Some(m) = mask {
                v &= m;
            }
            (FieldValue::U64(v), v.to_string())
        }
        Kind::U32 => {
            let raw = if little {
                u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
            } else {
                u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
            };
            let mut v = raw as u64;
            if let Some(m) = mask {
                v &= m;
            }
            (FieldValue::U64(v), v.to_string())
        }
        Kind::U64 => {
            let raw = read_uint(slice, little);
            let mut v = raw;
            if let Some(m) = mask {
                v &= m;
            }
            (FieldValue::U64(v), v.to_string())
        }
        Kind::I8 => {
            let mut v = slice[0] as i8 as i64;
            if let Some(m) = mask {
                v = (v as u64 & m) as i64;
            }
            (FieldValue::I64(v), v.to_string())
        }
        Kind::I16 => {
            let raw = if little {
                i16::from_le_bytes([slice[0], slice[1]])
            } else {
                i16::from_be_bytes([slice[0], slice[1]])
            };
            let mut v = raw as i64;
            if let Some(m) = mask {
                v = (v as u64 & m) as i64;
            }
            (FieldValue::I64(v), v.to_string())
        }
        Kind::I32 => {
            let raw = if little {
                i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
            } else {
                i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
            };
            let mut v = raw as i64;
            if let Some(m) = mask {
                v = (v as u64 & m) as i64;
            }
            (FieldValue::I64(v), v.to_string())
        }
        Kind::I64 => {
            let raw = read_uint(slice, little) as i64;
            let mut v = raw;
            if let Some(m) = mask {
                v = (v as u64 & m) as i64;
            }
            (FieldValue::I64(v), v.to_string())
        }
        _ => (FieldValue::U64(0), "0".to_string()),
    };
    (value, display)
}

fn decode_tlv(
    schema: &PreparedSchema,
    f: &PreparedField,
    cfg: &TlvConfig,
    payload: &[u8],
    out: &mut Vec<Field>,
) -> Result<(), String> {
    let mut pos = f.offset;
    if pos > payload.len() {
        return Err(format!(
            "field '{}': offset {} beyond payload ({} bytes)",
            f.name,
            pos,
            payload.len()
        ));
    }
    let head = cfg.type_size + cfg.len_size;
    for _ in 0..TLV_MAX_ITERATIONS {
        if pos >= payload.len() {
            break;
        }
        if pos + head > payload.len() {
            return Err(format!(
                "field '{}': truncated TLV header at offset {}",
                f.name, pos
            ));
        }
        let tval = read_uint(&payload[pos..pos + cfg.type_size], f.little);
        let lval = read_uint(&payload[pos + cfg.type_size..pos + head], f.little);
        let vstart = pos + head;
        if lval > (payload.len() - vstart) as u64 {
            return Err(format!(
                "field '{}': TLV value length {} at offset {} exceeds payload",
                f.name, lval, pos
            ));
        }
        let vend = vstart + lval as usize;
        let value_bytes = &payload[vstart..vend];
        pos = vend;
        if let Some(target) = cfg.map.get(&tval) {
            let value = decode_tlv_value(cfg.value_kind, value_bytes, f.little).map_err(|e| {
                format!("field '{}' -> '{}': {}", f.name, target, e)
            })?;
            let display = value_display(&value);
            let label = schema
                .labels
                .get(target)
                .cloned()
                .unwrap_or_else(|| target.clone());
            out.push(Field {
                name: target.clone(),
                label,
                value,
                display,
                protocol: schema.name.clone(),
            });
        }
    }
    Ok(())
}

fn decode_tlv_value(
    kind: TlvValueKind,
    b: &[u8],
    little: bool,
) -> Result<FieldValue, String> {
    Ok(match kind {
        TlvValueKind::U8 => {
            if b.len() != 1 {
                return Err(format!("expected 1 byte for u8 TLV value, got {}", b.len()));
            }
            FieldValue::U64(b[0] as u64)
        }
        TlvValueKind::U16 => {
            if b.len() != 2 {
                return Err(format!("expected 2 bytes for u16 TLV value, got {}", b.len()));
            }
            FieldValue::U64(read_uint(b, little))
        }
        TlvValueKind::U32 => {
            if b.len() != 4 {
                return Err(format!("expected 4 bytes for u32 TLV value, got {}", b.len()));
            }
            FieldValue::U64(read_uint(b, little))
        }
        TlvValueKind::U64 => {
            if b.len() != 8 {
                return Err(format!("expected 8 bytes for u64 TLV value, got {}", b.len()));
            }
            FieldValue::U64(read_uint(b, little))
        }
        TlvValueKind::Ipv4 => {
            if b.len() != 4 {
                return Err(format!("expected 4 bytes for ipv4 TLV value, got {}", b.len()));
            }
            FieldValue::Str(crate::bytes::ipv4_str(b))
        }
        TlvValueKind::Str => FieldValue::Str(String::from_utf8_lossy(b).into_owned()),
        TlvValueKind::Hex => FieldValue::Str(crate::bytes::hex(b)),
        TlvValueKind::Bytes => FieldValue::Bytes(b.to_vec()),
    })
}

fn value_display(v: &FieldValue) -> String {
    match v {
        FieldValue::Bool(b) => b.to_string(),
        FieldValue::U64(n) => n.to_string(),
        FieldValue::I64(n) => n.to_string(),
        FieldValue::Float(f) => f.to_string(),
        FieldValue::Str(s) => s.clone(),
        FieldValue::Bytes(b) => bytes_display(b),
    }
}

fn bytes_display(d: &[u8]) -> String {
    if d.len() <= DISPLAY_MAX_BYTES {
        format!("{} bytes (0x{})", d.len(), crate::bytes::hex(d))
    } else {
        format!(
            "{} bytes (0x{}...)",
            d.len(),
            crate::bytes::hex(&d[..DISPLAY_MAX_BYTES])
        )
    }
}

fn read_uint(slice: &[u8], little: bool) -> u64 {
    let n = slice.len().min(8);
    let mut buf = [0u8; 8];
    if little {
        buf[..n].copy_from_slice(&slice[..n]);
        u64::from_le_bytes(buf)
    } else {
        buf[8 - n..].copy_from_slice(&slice[..n]);
        u64::from_be_bytes(buf)
    }
}

// ---------------------------------------------------------------------------
// Parsing / validation helpers
// ---------------------------------------------------------------------------

fn valid_proto_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn valid_field_name(name: &str, proto: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(proto)
        .and_then(|r| r.strip_prefix('.'))
    else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('.')
        && !rest.ends_with('.')
        && !rest.contains("..")
        && rest
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let clean: String = t
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if clean.len() % 2 != 0 {
        return Err(format!("hex string '{}' has an odd number of digits", s));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit '{}' in '{}'", bytes[i] as char, s))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit '{}' in '{}'", bytes[i + 1] as char, s))?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn parse_hex_mask(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if t.is_empty() {
        return Err("mask must not be empty".to_string());
    }
    if t.len() > 16 {
        return Err(format!("mask '{}' is wider than 64 bits", s));
    }
    u64::from_str_radix(t, 16).map_err(|_| format!("invalid hex mask '{}'", s))
}

fn parse_tlv_key(k: &str) -> Option<u64> {
    let t = k.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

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
//! optional `shift` (right shift applied after `mask`, integer types),
//! optional `count` (repeat for fixed-size types), optional `endian`
//! (`big` default / `little`).
//!
//! DDL v2 (all extra keys are optional; absent keys keep v1 semantics):
//! - `if`: `{"field": "<earlier field>", "op": "eq"|"ne"|"exists", "value": <number|string|bool>}`
//!   gates a field on a previously decoded field.
//! - `type: "switch"` with `switch_on`, `cases: {"<value>": {"fields": [...]}}`
//!   and optional `default: {"fields": [...]}` dispatches to a nested field
//!   list. Nested offsets are relative to the block start; nested fields
//!   without `offset` continue sequentially from the block cursor.
//! - `length_from` (bytes/ascii/utf8/hex) and `count_from` (fixed-size arrays)
//!   take the size / repeat count from an earlier numeric field.
//! - `enum_map`: `{"0": "Label"}` on integer fields; the numeric value is kept
//!   and the display string becomes the mapped label.
//! - `bits`: `[{"name": "flag", "lsb": 0, "len": 1}]` on integer fields; emits
//!   extra U64 fields named `<field>.<bitname>`.
//! - `type: "block"` with `fields: [...]` decodes a nested field list at the
//!   current offset.
//! - `type: "tlv_delta"` is a CoAP-style option stream: one byte with 4-bit
//!   delta / 4-bit length nibbles, 13/14 extension bytes, and `0xFF` (delta 15,
//!   len 15) as the payload marker. Keys: `value_field` (required),
//!   `value_type` (`str` default / `hex` / `bytes`), optional `payload_field`
//!   and `payload_type` for the bytes following the `0xFF` marker. Each entry
//!   emits the accumulated option number under the field's own name and the
//!   value under `value_field`.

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

/// One condition in a field's `"if"` clause.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct ConditionSpec {
    /// Name of an earlier field in the same schema.
    pub field: String,
    /// `"eq"`, `"ne"` or `"exists"`.
    pub op: String,
    /// Number, string or bool to compare against (`eq`/`ne`).
    pub value: Option<serde_json::Value>,
}

/// Nested field list selected by a `switch` case or its `default`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct CaseSpec {
    pub fields: Option<Vec<FieldSpec>>,
}

/// One bit slice extracted from an integer field.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct BitSpec {
    pub name: String,
    pub label: String,
    pub lsb: Option<u32>,
    pub len: Option<u32>,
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
    /// Optional right shift applied after `mask` (integer types).
    pub shift: Option<u32>,
    /// Optional repeat count for fixed-size fields.
    pub count: Option<usize>,
    // TLV options (only meaningful for `type: "tlv"`).
    pub tlv_type_size: Option<usize>,
    pub tlv_len_size: Option<usize>,
    pub tlv_value_type: Option<String>,
    pub tlv_type_map: Option<BTreeMap<String, String>>,
    // DDL v2 options.
    /// Conditional emission (`"if": {"field": ..., "op": ..., "value": ...}`).
    #[serde(rename = "if")]
    pub condition: Option<ConditionSpec>,
    /// `type: "switch"`: earlier field whose value selects a case.
    pub switch_on: Option<String>,
    /// `type: "switch"`: value → nested field list.
    pub cases: Option<BTreeMap<String, CaseSpec>>,
    /// `type: "switch"`: fallback nested field list.
    #[serde(rename = "default")]
    pub default_case: Option<CaseSpec>,
    /// `bytes`/`ascii`/`utf8`/`hex`: take the length from an earlier field.
    pub length_from: Option<String>,
    /// Fixed-size arrays: take the repeat count from an earlier field.
    pub count_from: Option<String>,
    /// Integer fields: numeric value → display label.
    pub enum_map: Option<BTreeMap<String, String>>,
    /// Integer fields: bit slices emitted as `<name>.<bit>` U64 fields.
    pub bits: Option<Vec<BitSpec>>,
    /// `type: "block"`: nested field list.
    pub fields: Option<Vec<FieldSpec>>,
    // `type: "tlv_delta"` options.
    pub value_field: Option<String>,
    pub value_type: Option<String>,
    pub payload_field: Option<String>,
    pub payload_type: Option<String>,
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
        let mut seen: BTreeMap<String, RefType> = BTreeMap::new();
        self.validate_fields(&self.fields, &mut seen)
    }

    /// All field names defined by this schema (fully qualified) plus the
    /// protocol name itself, TLV targets and nested/bit/delta names, for filter
    /// allowlists and inspect docs. Deduplicated and sorted.
    pub fn field_names(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        if !self.name.is_empty() {
            set.insert(self.name.clone());
        }
        collect_field_names(&self.fields, &mut set);
        set.into_iter().collect()
    }

    /// Validate a field list in declaration order, tracking the names of
    /// earlier fields that later fields/conditions may reference.
    fn validate_fields(
        &self,
        fields: &[FieldSpec],
        seen: &mut BTreeMap<String, RefType>,
    ) -> Result<(), String> {
        for f in fields {
            let kind = self.validate_field(f, seen)?;
            match kind {
                Kind::Block => {
                    let nested = f.fields.as_deref().unwrap_or(&[]);
                    let mut inner = seen.clone();
                    self.validate_fields(nested, &mut inner)?;
                    seen.extend(inner);
                }
                Kind::Switch => {
                    let mut added: BTreeMap<String, RefType> = BTreeMap::new();
                    let mut case_lists: Vec<&[FieldSpec]> = Vec::new();
                    if let Some(cases) = &f.cases {
                        for case in cases.values() {
                            if let Some(cf) = case.fields.as_deref() {
                                case_lists.push(cf);
                            }
                        }
                    }
                    if let Some(dc) = &f.default_case {
                        if let Some(cf) = dc.fields.as_deref() {
                            case_lists.push(cf);
                        }
                    }
                    for list in case_lists {
                        let mut inner = seen.clone();
                        self.validate_fields(list, &mut inner)?;
                        for (k, v) in inner {
                            if !seen.contains_key(&k) {
                                added.entry(k).or_insert(v);
                            }
                        }
                    }
                    seen.extend(added);
                }
                _ => {
                    self.register_names(f, kind, seen);
                }
            }
        }
        Ok(())
    }

    fn validate_field(
        &self,
        f: &FieldSpec,
        seen: &BTreeMap<String, RefType>,
    ) -> Result<Kind, String> {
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
        if let Some(shift) = f.shift {
            if !kind.is_integer() {
                return Err(format!(
                    "schema '{}': field '{}': shift is only valid for integer types, not '{}'",
                    self.name, f.name, f.kind
                ));
            }
            if shift >= 64 {
                return Err(format!(
                    "schema '{}': field '{}': shift {} out of range (must be 0..63)",
                    self.name, f.name, shift
                ));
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
        if f.count.is_some() && f.count_from.is_some() {
            return Err(format!(
                "schema '{}': field '{}': count and count_from are mutually exclusive",
                self.name, f.name
            ));
        }
        if let Some(cf) = &f.count_from {
            if fixed_size(f, kind)
                .map_err(|e| format!("schema '{}': {}", self.name, e))?
                .is_none()
            {
                return Err(format!(
                    "schema '{}': field '{}': count_from is only valid for fixed-size types, not '{}'",
                    self.name, f.name, f.kind
                ));
            }
            let rk = self.lookup_ref(cf, f, seen, "count_from")?;
            if !rk.is_integer() {
                return Err(format!(
                    "schema '{}': field '{}': count_from '{}' must reference an integer field",
                    self.name, f.name, cf
                ));
            }
        }
        if let Some(lf) = &f.length_from {
            if !matches!(kind, Kind::Ascii | Kind::Utf8 | Kind::Hex | Kind::Bytes) {
                return Err(format!(
                    "schema '{}': field '{}': length_from is only valid for bytes/ascii/utf8/hex, not '{}'",
                    self.name, f.name, f.kind
                ));
            }
            if f.size.is_some() {
                return Err(format!(
                    "schema '{}': field '{}': size and length_from are mutually exclusive",
                    self.name, f.name
                ));
            }
            let rk = self.lookup_ref(lf, f, seen, "length_from")?;
            if !rk.is_integer() {
                return Err(format!(
                    "schema '{}': field '{}': length_from '{}' must reference an integer field",
                    self.name, f.name, lf
                ));
            }
        }
        if let Some(cond) = &f.condition {
            self.validate_condition(f, cond, seen)?;
        }
        if let Some(map) = &f.enum_map {
            if !kind.is_integer() {
                return Err(format!(
                    "schema '{}': field '{}': enum_map is only valid for integer types, not '{}'",
                    self.name, f.name, f.kind
                ));
            }
            for (k, label) in map {
                if parse_enum_key(k, kind).is_none() {
                    return Err(format!(
                        "schema '{}': field '{}': enum_map key '{}' is not an integer",
                        self.name, f.name, k
                    ));
                }
                if label.is_empty() {
                    return Err(format!(
                        "schema '{}': field '{}': enum_map label for key '{}' must not be empty",
                        self.name, f.name, k
                    ));
                }
            }
        }
        if let Some(bits) = &f.bits {
            if !kind.is_integer() {
                return Err(format!(
                    "schema '{}': field '{}': bits is only valid for integer types, not '{}'",
                    self.name, f.name, f.kind
                ));
            }
            let mut names: BTreeSet<&str> = BTreeSet::new();
            for b in bits {
                if !valid_bit_name(&b.name) {
                    return Err(format!(
                        "schema '{}': field '{}': bit name '{}' must be non-empty and use lowercase letters, digits or '_'",
                        self.name, f.name, b.name
                    ));
                }
                if !names.insert(b.name.as_str()) {
                    return Err(format!(
                        "schema '{}': field '{}': duplicate bit name '{}'",
                        self.name, f.name, b.name
                    ));
                }
                let lsb = b.lsb.unwrap_or(0);
                let len = b.len.unwrap_or(1);
                if lsb >= 64 {
                    return Err(format!(
                        "schema '{}': field '{}': bit '{}': lsb {} out of range (must be 0..63)",
                        self.name, f.name, b.name, lsb
                    ));
                }
                if len == 0 || len > 64 {
                    return Err(format!(
                        "schema '{}': field '{}': bit '{}': len {} out of range (must be 1..=64)",
                        self.name, f.name, b.name, len
                    ));
                }
                if lsb + len > 64 {
                    return Err(format!(
                        "schema '{}': field '{}': bit '{}': lsb {} + len {} exceeds 64 bits",
                        self.name, f.name, b.name, lsb, len
                    ));
                }
            }
        }
        match kind {
            Kind::Tlv => {
                self.tlv_config(f)?;
            }
            Kind::Switch => {
                self.validate_switch(f, seen)?;
            }
            Kind::Block => {
                if f.fields.is_none() {
                    return Err(format!(
                        "schema '{}': field '{}': type 'block' requires a 'fields' list",
                        self.name, f.name
                    ));
                }
            }
            Kind::TlvDelta => {
                self.delta_config(f)?;
            }
            _ => {
                if f.switch_on.is_some() || f.cases.is_some() || f.default_case.is_some() {
                    return Err(format!(
                        "schema '{}': field '{}': switch_on/cases/default are only valid for type 'switch'",
                        self.name, f.name
                    ));
                }
                if f.fields.is_some() {
                    return Err(format!(
                        "schema '{}': field '{}': 'fields' is only valid for type 'block' or switch cases",
                        self.name, f.name
                    ));
                }
                if f.value_field.is_some()
                    || f.value_type.is_some()
                    || f.payload_field.is_some()
                    || f.payload_type.is_some()
                {
                    return Err(format!(
                        "schema '{}': field '{}': tlv_delta options are only valid for type 'tlv_delta'",
                        self.name, f.name
                    ));
                }
            }
        }
        Ok(kind)
    }

    fn lookup_ref(
        &self,
        name: &str,
        f: &FieldSpec,
        seen: &BTreeMap<String, RefType>,
        what: &str,
    ) -> Result<RefType, String> {
        seen.get(name).copied().ok_or_else(|| {
            format!(
                "schema '{}': field '{}': {} reference '{}' must name an earlier field in the same schema",
                self.name, f.name, what, name
            )
        })
    }

    fn validate_condition(
        &self,
        f: &FieldSpec,
        cond: &ConditionSpec,
        seen: &BTreeMap<String, RefType>,
    ) -> Result<(), String> {
        if cond.field.trim().is_empty() {
            return Err(format!(
                "schema '{}': field '{}': if.field must not be empty",
                self.name, f.name
            ));
        }
        self.lookup_ref(&cond.field, f, seen, "if.field")?;
        let op = cond.op.trim();
        match op {
            "eq" | "ne" => {
                let Some(v) = &cond.value else {
                    return Err(format!(
                        "schema '{}': field '{}': if op '{}' requires a 'value'",
                        self.name, f.name, op
                    ));
                };
                if !(v.is_number() || v.is_string() || v.is_boolean()) {
                    return Err(format!(
                        "schema '{}': field '{}': if.value must be a number, string or bool",
                        self.name, f.name
                    ));
                }
            }
            "exists" => {}
            other => {
                return Err(format!(
                    "schema '{}': field '{}': if.op '{}' is invalid (expected \"eq\", \"ne\" or \"exists\")",
                    self.name, f.name, other
                ));
            }
        }
        Ok(())
    }

    fn validate_switch(
        &self,
        f: &FieldSpec,
        seen: &BTreeMap<String, RefType>,
    ) -> Result<(), String> {
        let on = f.switch_on.as_deref().map(str::trim).unwrap_or("");
        if on.is_empty() {
            return Err(format!(
                "schema '{}': field '{}': type 'switch' requires 'switch_on'",
                self.name, f.name
            ));
        }
        let rk = self.lookup_ref(on, f, seen, "switch_on")?;
        if f.cases.is_none() && f.default_case.is_none() {
            return Err(format!(
                "schema '{}': field '{}': type 'switch' requires 'cases' (or a 'default')",
                self.name, f.name
            ));
        }
        if let Some(cases) = &f.cases {
            if cases.is_empty() {
                return Err(format!(
                    "schema '{}': field '{}': 'cases' must not be empty",
                    self.name, f.name
                ));
            }
            let mut uint_keys: BTreeSet<u64> = BTreeSet::new();
            let mut int_keys: BTreeSet<i64> = BTreeSet::new();
            for (key, case) in cases {
                if key.trim().is_empty() {
                    return Err(format!(
                        "schema '{}': field '{}': cases key must not be empty",
                        self.name, f.name
                    ));
                }
                match rk {
                    RefType::Unsigned => {
                        let Some(n) = parse_tlv_key(key) else {
                            return Err(format!(
                                "schema '{}': field '{}': cases key '{}' is not an unsigned integer for switch_on '{}'",
                                self.name, f.name, key, on
                            ));
                        };
                        if !uint_keys.insert(n) {
                            return Err(format!(
                                "schema '{}': field '{}': cases key '{}' duplicates another case",
                                self.name, f.name, key
                            ));
                        }
                    }
                    RefType::Signed => {
                        let Some(n) = parse_i64_key(key) else {
                            return Err(format!(
                                "schema '{}': field '{}': cases key '{}' is not an integer for switch_on '{}'",
                                self.name, f.name, key, on
                            ));
                        };
                        if !int_keys.insert(n) {
                            return Err(format!(
                                "schema '{}': field '{}': cases key '{}' duplicates another case",
                                self.name, f.name, key
                            ));
                        }
                    }
                    _ => {}
                }
                if case.fields.is_none() {
                    return Err(format!(
                        "schema '{}': field '{}': cases '{}' requires a 'fields' list",
                        self.name, f.name, key
                    ));
                }
            }
        }
        if let Some(dc) = &f.default_case {
            if dc.fields.is_none() {
                return Err(format!(
                    "schema '{}': field '{}': default requires a 'fields' list",
                    self.name, f.name
                ));
            }
        }
        Ok(())
    }

    fn register_names(&self, f: &FieldSpec, kind: Kind, seen: &mut BTreeMap<String, RefType>) {
        seen.insert(f.name.clone(), kind_ref(kind));
        if let Some(bits) = &f.bits {
            for b in bits {
                seen.insert(format!("{}.{}", f.name, b.name), RefType::Unsigned);
            }
        }
        if kind == Kind::Tlv {
            let target_ref = tlv_ref_type(f.tlv_value_type.as_deref());
            if let Some(map) = &f.tlv_type_map {
                for target in map.values() {
                    seen.insert(target.clone(), target_ref);
                }
            }
        }
        if kind == Kind::TlvDelta {
            if let Some(vf) = &f.value_field {
                seen.insert(
                    vf.trim().to_string(),
                    delta_ref_type(f.value_type.as_deref()),
                );
            }
            if let Some(pf) = &f.payload_field {
                seen.insert(
                    pf.trim().to_string(),
                    delta_ref_type(f.payload_type.as_deref()),
                );
            }
        }
    }

    fn delta_config(&self, f: &FieldSpec) -> Result<DeltaTlvConfig, String> {
        let vf = f.value_field.as_deref().map(str::trim).unwrap_or("");
        if vf.is_empty() {
            return Err(format!(
                "schema '{}': field '{}': type 'tlv_delta' requires 'value_field'",
                self.name, f.name
            ));
        }
        if !valid_field_name(vf, &self.name) {
            return Err(format!(
                "schema '{}': field '{}': value_field '{}' must start with '{}.' and use lowercase letters, digits, '_' or '.'",
                self.name, f.name, vf, self.name
            ));
        }
        let value_kind = parse_delta_kind(f.value_type.as_deref()).ok_or_else(|| {
            format!(
                "schema '{}': field '{}': unknown tlv_delta value_type '{}' (expected str/hex/bytes)",
                self.name,
                f.name,
                f.value_type.as_deref().unwrap_or("")
            )
        })?;
        let payload_field = f
            .payload_field
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let payload_kind = if let Some(pf) = &payload_field {
            if !valid_field_name(pf, &self.name) {
                return Err(format!(
                    "schema '{}': field '{}': payload_field '{}' must start with '{}.' and use lowercase letters, digits, '_' or '.'",
                    self.name, f.name, pf, self.name
                ));
            }
            Some(parse_delta_kind(f.payload_type.as_deref()).ok_or_else(|| {
                format!(
                    "schema '{}': field '{}': unknown tlv_delta payload_type '{}' (expected str/hex/bytes)",
                    self.name,
                    f.name,
                    f.payload_type.as_deref().unwrap_or("")
                )
            })?)
        } else {
            None
        };
        Ok(DeltaTlvConfig {
            value_field: vf.to_string(),
            value_kind,
            payload_field,
            payload_kind,
        })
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
    Switch,
    Block,
    TlvDelta,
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
        "switch" => Kind::Switch,
        "block" => Kind::Block,
        "tlv_delta" => Kind::TlvDelta,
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
        Kind::Ascii | Kind::Utf8 | Kind::Hex | Kind::Bytes => {
            if spec.size.is_some() && spec.length_from.is_some() {
                return Err(format!(
                    "field '{}': size and length_from are mutually exclusive",
                    spec.name
                ));
            }
            match spec.size {
                Some(sz) if sz >= 1 && sz <= MAX_FIELD_SIZE => Ok(Some(sz)),
                Some(sz) => Err(format!(
                    "field '{}': size {} is invalid for type '{}' (must be 1..={})",
                    spec.name, sz, spec.kind, MAX_FIELD_SIZE
                )),
                None if spec.length_from.is_some() => Ok(None),
                None => Err(format!(
                    "field '{}': type '{}' requires a size",
                    spec.name, spec.kind
                )),
            }
        }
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

/// Kind of a field referenced by name from a v2 construct (condition, switch,
/// `length_from`, `count_from`) or registered as a produced name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefType {
    Unsigned,
    Signed,
    Str,
    Other,
}

impl RefType {
    fn is_integer(self) -> bool {
        matches!(self, RefType::Unsigned | RefType::Signed)
    }
}

fn kind_ref(kind: Kind) -> RefType {
    match kind {
        Kind::U8 | Kind::U16 | Kind::U32 | Kind::U64 => RefType::Unsigned,
        Kind::I8 | Kind::I16 | Kind::I32 | Kind::I64 => RefType::Signed,
        Kind::Ascii
        | Kind::Utf8
        | Kind::Hex
        | Kind::CString
        | Kind::PString8
        | Kind::PString16
        | Kind::Ipv4
        | Kind::Ipv6
        | Kind::Mac => RefType::Str,
        _ => RefType::Other,
    }
}

fn tlv_ref_type(vt: Option<&str>) -> RefType {
    match vt.map(|s| s.trim()).unwrap_or("") {
        "u8" | "u16" | "u32" | "u64" => RefType::Unsigned,
        "str" | "hex" | "ipv4" => RefType::Str,
        _ => RefType::Other,
    }
}

fn delta_ref_type(t: Option<&str>) -> RefType {
    match t.map(|s| s.trim()).unwrap_or("") {
        "" | "str" | "string" | "utf8" | "hex" => RefType::Str,
        _ => RefType::Other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondOp {
    Eq,
    Ne,
    Exists,
}

#[derive(Debug, Clone)]
struct PreparedCondition {
    field: String,
    op: CondOp,
    value: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
struct PreparedBit {
    name: String,
    label: String,
    lsb: u32,
    len: u32,
}

#[derive(Debug, Clone)]
struct SwitchConfig {
    switch_on: String,
    cases: Vec<(String, Vec<PreparedField>)>,
    default: Option<Vec<PreparedField>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaValueKind {
    Str,
    Hex,
    Bytes,
}

#[derive(Debug, Clone)]
struct DeltaTlvConfig {
    value_field: String,
    value_kind: DeltaValueKind,
    payload_field: Option<String>,
    payload_kind: Option<DeltaValueKind>,
}

#[derive(Debug, Clone)]
struct PreparedField {
    name: String,
    label: String,
    /// `None` = use the running cursor (nested fields and v2 root constructs),
    /// except plain v1 root fields which keep the historical default 0.
    offset: Option<usize>,
    /// Root fields that use v2 constructs default to the running cursor when
    /// `offset` is omitted; plain v1 fields keep default offset 0.
    default_cursor: bool,
    size: Option<usize>,
    little: bool,
    kind: Kind,
    mask: Option<u64>,
    shift: u32,
    count: Option<usize>,
    count_from: Option<String>,
    length_from: Option<String>,
    tlv: Option<TlvConfig>,
    condition: Option<PreparedCondition>,
    enum_map: Option<BTreeMap<String, String>>,
    bits: Vec<PreparedBit>,
    fields: Vec<PreparedField>,
    switch: Option<SwitchConfig>,
    delta: Option<DeltaTlvConfig>,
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
    let mut labels = BTreeMap::new();
    collect_labels(&schema.fields, &mut labels);
    let mut fields = Vec::with_capacity(schema.fields.len());
    for f in &schema.fields {
        fields.push(prepare_field(schema, f, &labels)?);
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

/// Collect declared field name → label for every emitted field (recursing into
/// blocks and switch cases), used for TLV/bit/delta-derived labels.
fn collect_labels(fields: &[FieldSpec], out: &mut BTreeMap<String, String>) {
    for f in fields {
        match parse_kind(&f.kind) {
            Some(Kind::Block) => {
                if let Some(nested) = &f.fields {
                    collect_labels(nested, out);
                }
            }
            Some(Kind::Switch) => {
                if let Some(cases) = &f.cases {
                    for case in cases.values() {
                        if let Some(nested) = &case.fields {
                            collect_labels(nested, out);
                        }
                    }
                }
                if let Some(dc) = &f.default_case {
                    if let Some(nested) = &dc.fields {
                        collect_labels(nested, out);
                    }
                }
            }
            _ => {
                let label = if f.label.is_empty() {
                    f.name.clone()
                } else {
                    f.label.clone()
                };
                out.insert(f.name.clone(), label);
            }
        }
    }
}

fn collect_field_names(fields: &[FieldSpec], set: &mut BTreeSet<String>) {
    for f in fields {
        match parse_kind(&f.kind) {
            Some(Kind::Block) => {
                if let Some(nested) = &f.fields {
                    collect_field_names(nested, set);
                }
            }
            Some(Kind::Switch) => {
                if let Some(cases) = &f.cases {
                    for case in cases.values() {
                        if let Some(nested) = &case.fields {
                            collect_field_names(nested, set);
                        }
                    }
                }
                if let Some(dc) = &f.default_case {
                    if let Some(nested) = &dc.fields {
                        collect_field_names(nested, set);
                    }
                }
            }
            other => {
                if !f.name.is_empty() {
                    set.insert(f.name.clone());
                }
                if let Some(bits) = &f.bits {
                    for b in bits {
                        if !b.name.is_empty() {
                            set.insert(format!("{}.{}", f.name, b.name));
                        }
                    }
                }
                if let Some(map) = &f.tlv_type_map {
                    for target in map.values() {
                        if !target.is_empty() {
                            set.insert(target.clone());
                        }
                    }
                }
                if other == Some(Kind::TlvDelta) {
                    if let Some(vf) = &f.value_field {
                        let vf = vf.trim();
                        if !vf.is_empty() {
                            set.insert(vf.to_string());
                        }
                    }
                    if let Some(pf) = &f.payload_field {
                        let pf = pf.trim();
                        if !pf.is_empty() {
                            set.insert(pf.to_string());
                        }
                    }
                }
            }
        }
    }
}

fn prepare_field(
    schema: &ProtoSchema,
    f: &FieldSpec,
    labels: &BTreeMap<String, String>,
) -> Result<PreparedField, String> {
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
    let condition = f.condition.as_ref().map(|c| PreparedCondition {
        field: c.field.clone(),
        op: match c.op.trim() {
            "eq" => CondOp::Eq,
            "ne" => CondOp::Ne,
            _ => CondOp::Exists,
        },
        value: c.value.clone(),
    });
    let enum_map = f.enum_map.as_ref().map(|m| normalize_enum_map(kind, m));
    let bits: Vec<PreparedBit> = f
        .bits
        .as_ref()
        .map(|bs| {
            bs.iter()
                .map(|b| PreparedBit {
                    name: b.name.clone(),
                    label: if b.label.is_empty() {
                        b.name.clone()
                    } else {
                        b.label.clone()
                    },
                    lsb: b.lsb.unwrap_or(0),
                    len: b.len.unwrap_or(1),
                })
                .collect()
        })
        .unwrap_or_default();
    let fields = match &f.fields {
        Some(nested) if kind == Kind::Block => nested
            .iter()
            .map(|x| prepare_field(schema, x, labels))
            .collect::<Result<Vec<_>, String>>()?,
        _ => Vec::new(),
    };
    let switch = if kind == Kind::Switch {
        let on = f.switch_on.as_deref().map(str::trim).unwrap_or("").to_string();
        let mut cases = Vec::new();
        if let Some(cs) = &f.cases {
            for (key, case) in cs {
                let nested = case.fields.as_deref().unwrap_or(&[]);
                let prepared: Vec<PreparedField> = nested
                    .iter()
                    .map(|x| prepare_field(schema, x, labels))
                    .collect::<Result<Vec<_>, String>>()?;
                cases.push((key.clone(), prepared));
            }
        }
        let default = match &f.default_case {
            Some(dc) => {
                let nested = dc.fields.as_deref().unwrap_or(&[]);
                Some(
                    nested
                        .iter()
                        .map(|x| prepare_field(schema, x, labels))
                        .collect::<Result<Vec<_>, String>>()?,
                )
            }
            None => None,
        };
        Some(SwitchConfig {
            switch_on: on,
            cases,
            default,
        })
    } else {
        None
    };
    let delta = if kind == Kind::TlvDelta {
        Some(schema.delta_config(f)?)
    } else {
        None
    };
    let label = if f.label.is_empty() {
        f.name.clone()
    } else {
        f.label.clone()
    };
    let default_cursor = matches!(kind, Kind::Block | Kind::Switch)
        || condition.is_some()
        || f.length_from.is_some()
        || f.count_from.is_some();
    Ok(PreparedField {
        name: f.name.clone(),
        label,
        offset: f.offset,
        default_cursor,
        size,
        little: matches!(f.endian.as_deref().map(|s| s.trim()), Some("little")),
        kind,
        mask,
        shift: f.shift.unwrap_or(0),
        count: f.count,
        count_from: f.count_from.clone(),
        length_from: f.length_from.clone(),
        tlv,
        condition,
        enum_map,
        bits,
        fields,
        switch,
        delta,
    })
}

fn normalize_enum_map(kind: Kind, map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let signed = matches!(kind, Kind::I8 | Kind::I16 | Kind::I32 | Kind::I64);
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let nk = if signed {
            parse_i64_key(k)
                .map(|n| n.to_string())
                .unwrap_or_else(|| k.trim().to_string())
        } else {
            parse_tlv_key(k)
                .map(|n| n.to_string())
                .unwrap_or_else(|| k.trim().to_string())
        };
        out.insert(nk, v.clone());
    }
    out
}

fn parse_delta_kind(s: Option<&str>) -> Option<DeltaValueKind> {
    match s.map(str::trim).unwrap_or("") {
        "" | "str" | "string" | "utf8" => Some(DeltaValueKind::Str),
        "hex" => Some(DeltaValueKind::Hex),
        "bytes" => Some(DeltaValueKind::Bytes),
        _ => None,
    }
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
    decode_fields(schema, payload, &schema.fields, None, 0, &mut out)?;
    Ok(out)
}

/// Decode a field list. `scope_base` is `None` at the root and `Some(base)`
/// inside a block/switch case (nested offsets are relative to `base`). Returns
/// the updated cursor position (max end offset of decoded fields).
fn decode_fields(
    schema: &PreparedSchema,
    payload: &[u8],
    fields: &[PreparedField],
    scope_base: Option<usize>,
    mut cursor: usize,
    out: &mut Vec<Field>,
) -> Result<usize, String> {
    for f in fields {
        if let Some(cond) = &f.condition {
            if !cond_holds(cond, out) {
                continue;
            }
        }
        match f.kind {
            Kind::Switch => {
                let pos = resolve_pos(f, scope_base, cursor)?;
                if let Some(cfg) = &f.switch {
                    let case_idx: Option<usize> =
                        match out.iter().rev().find(|x| x.name == cfg.switch_on) {
                            Some(fld) => cfg
                                .cases
                                .iter()
                                .position(|(key, _)| switch_matches(&fld.value, key)),
                            None => None,
                        };
                    let chosen: Option<&[PreparedField]> = match case_idx {
                        Some(i) => Some(cfg.cases[i].1.as_slice()),
                        None => cfg.default.as_deref(),
                    };
                    if let Some(case_fields) = chosen {
                        let nc =
                            decode_fields(schema, payload, case_fields, Some(pos), pos, out)?;
                        cursor = cursor.max(nc);
                    }
                }
            }
            Kind::Block => {
                let pos = resolve_pos(f, scope_base, cursor)?;
                let nc = decode_fields(schema, payload, &f.fields, Some(pos), pos, out)?;
                cursor = cursor.max(nc);
            }
            Kind::Tlv => {
                let pos = resolve_pos(f, scope_base, cursor)?;
                if let Some(cfg) = &f.tlv {
                    let end = decode_tlv(schema, f, cfg, payload, pos, out)?;
                    cursor = cursor.max(end);
                }
            }
            Kind::TlvDelta => {
                let pos = resolve_pos(f, scope_base, cursor)?;
                if let Some(cfg) = &f.delta {
                    let end = decode_delta_tlv(schema, f, cfg, payload, pos, out)?;
                    cursor = cursor.max(end);
                }
            }
            _ => {
                let pos = resolve_pos(f, scope_base, cursor)?;
                let end = decode_regular(schema, f, payload, pos, out)?;
                cursor = cursor.max(end);
            }
        }
    }
    Ok(cursor)
}

fn resolve_pos(
    f: &PreparedField,
    scope_base: Option<usize>,
    cursor: usize,
) -> Result<usize, String> {
    let pos = match scope_base {
        Some(base) => match f.offset {
            Some(o) => base
                .checked_add(o)
                .ok_or_else(|| format!("field '{}': offset overflow", f.name))?,
            None => cursor,
        },
        None => match f.offset {
            Some(o) => o,
            None if f.default_cursor => cursor,
            None => 0,
        },
    };
    if pos > MAX_OFFSET {
        return Err(format!(
            "field '{}': offset {} is out of range (max {})",
            f.name, pos, MAX_OFFSET
        ));
    }
    Ok(pos)
}

fn decode_regular(
    schema: &PreparedSchema,
    f: &PreparedField,
    payload: &[u8],
    pos: usize,
    out: &mut Vec<Field>,
) -> Result<usize, String> {
    match f.kind {
        Kind::CString => {
            if pos >= payload.len() {
                return Err(format!(
                    "field '{}': offset {} beyond payload ({} bytes)",
                    f.name,
                    pos,
                    payload.len()
                ));
            }
            let rel = payload[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| format!("field '{}': unterminated cstring", f.name))?;
            let s = String::from_utf8_lossy(&payload[pos..pos + rel]).into_owned();
            let display = s.clone();
            out.push(Field {
                name: f.name.clone(),
                label: f.label.clone(),
                value: FieldValue::Str(s),
                display,
                protocol: schema.name.clone(),
            });
            Ok(pos + rel + 1)
        }
        Kind::Rest => {
            if pos > payload.len() {
                return Err(format!(
                    "field '{}': offset {} beyond payload ({} bytes)",
                    f.name,
                    pos,
                    payload.len()
                ));
            }
            let slice = &payload[pos..];
            out.push(Field {
                name: f.name.clone(),
                label: f.label.clone(),
                value: FieldValue::Bytes(slice.to_vec()),
                display: bytes_display(slice),
                protocol: schema.name.clone(),
            });
            Ok(payload.len())
        }
        Kind::PString8 | Kind::PString16 => {
            let prefix = if f.kind == Kind::PString8 { 1 } else { 2 };
            let start = pos;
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
            Ok(s1)
        }
        Kind::Switch | Kind::Block | Kind::Tlv | Kind::TlvDelta => Ok(pos),
        _ => {
            let size = match f.size {
                Some(sz) => sz,
                None => match &f.length_from {
                    Some(name) => resolve_length(name, f, out)?,
                    None => return Err(format!("field '{}': missing size", f.name)),
                },
            };
            let count = match (f.count, &f.count_from) {
                (Some(c), _) => c,
                (None, Some(name)) => resolve_count(name, f, out)?,
                (None, None) => 1,
            };
            let mut end_cursor = pos;
            for i in 0..count {
                let off = pos
                    .checked_add(
                        i.checked_mul(size)
                            .ok_or_else(|| format!("field '{}': offset overflow", f.name))?,
                    )
                    .ok_or_else(|| format!("field '{}': offset overflow", f.name))?;
                let end = off
                    .checked_add(size)
                    .ok_or_else(|| format!("field '{}': offset overflow", f.name))?;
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
                let bit_fields = bit_fields_for(f, &value, &schema.name);
                out.push(Field {
                    name: f.name.clone(),
                    label: f.label.clone(),
                    value,
                    display,
                    protocol: schema.name.clone(),
                });
                out.extend(bit_fields);
                end_cursor = end;
            }
            Ok(end_cursor)
        }
    }
}

fn numeric_value(v: &FieldValue) -> Option<i128> {
    match v {
        FieldValue::U64(n) => Some(*n as i128),
        FieldValue::I64(n) => Some(*n as i128),
        _ => None,
    }
}

fn resolve_length(name: &str, f: &PreparedField, out: &[Field]) -> Result<usize, String> {
    let v = out
        .iter()
        .rev()
        .find(|x| x.name == name)
        .ok_or_else(|| format!("field '{}': length_from '{}' has no decoded value", f.name, name))?;
    let n = numeric_value(&v.value).ok_or_else(|| {
        format!(
            "field '{}': length_from '{}' must reference a numeric field",
            f.name, name
        )
    })?;
    if n < 0 {
        return Err(format!(
            "field '{}': length_from '{}' is negative",
            f.name, name
        ));
    }
    if n > MAX_FIELD_SIZE as i128 {
        return Err(format!(
            "field '{}': length_from '{}' = {} exceeds max field size ({})",
            f.name, name, n, MAX_FIELD_SIZE
        ));
    }
    Ok(n as usize)
}

fn resolve_count(name: &str, f: &PreparedField, out: &[Field]) -> Result<usize, String> {
    let v = out
        .iter()
        .rev()
        .find(|x| x.name == name)
        .ok_or_else(|| format!("field '{}': count_from '{}' has no decoded value", f.name, name))?;
    let n = numeric_value(&v.value).ok_or_else(|| {
        format!(
            "field '{}': count_from '{}' must reference a numeric field",
            f.name, name
        )
    })?;
    if n < 0 {
        return Err(format!(
            "field '{}': count_from '{}' is negative",
            f.name, name
        ));
    }
    if n > MAX_COUNT as i128 {
        return Err(format!(
            "field '{}': count_from '{}' = {} exceeds max count ({})",
            f.name, name, n, MAX_COUNT
        ));
    }
    Ok(n as usize)
}

fn cond_holds(cond: &PreparedCondition, out: &[Field]) -> bool {
    let found = out.iter().rev().find(|f| f.name == cond.field);
    match cond.op {
        CondOp::Exists => found.is_some(),
        CondOp::Eq => found.map_or(false, |f| value_eq_json(&f.value, cond.value.as_ref())),
        CondOp::Ne => found.map_or(false, |f| !value_eq_json(&f.value, cond.value.as_ref())),
    }
}

fn value_eq_json(v: &FieldValue, j: Option<&serde_json::Value>) -> bool {
    let Some(j) = j else {
        return false;
    };
    match (v, j) {
        (FieldValue::Bool(a), serde_json::Value::Bool(b)) => a == b,
        (FieldValue::U64(a), serde_json::Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                *a == u
            } else if let Some(i) = n.as_i64() {
                i >= 0 && *a == i as u64
            } else if let Some(f) = n.as_f64() {
                *a as f64 == f
            } else {
                false
            }
        }
        (FieldValue::I64(a), serde_json::Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                *a == i
            } else if let Some(u) = n.as_u64() {
                *a >= 0 && *a as u64 == u
            } else if let Some(f) = n.as_f64() {
                *a as f64 == f
            } else {
                false
            }
        }
        (FieldValue::Float(a), serde_json::Value::Number(n)) => {
            n.as_f64().map_or(false, |b| *a == b)
        }
        (FieldValue::Str(a), serde_json::Value::String(s)) => a == s,
        _ => false,
    }
}

fn switch_matches(v: &FieldValue, key: &str) -> bool {
    let k = key.trim();
    match v {
        FieldValue::U64(n) => parse_tlv_key(k).map_or(false, |x| x == *n) || k == n.to_string(),
        FieldValue::I64(n) => parse_i64_key(k).map_or(false, |x| x == *n),
        FieldValue::Bool(b) => k == b.to_string(),
        FieldValue::Str(s) => key == s || k == s,
        FieldValue::Float(n) => k.parse::<f64>().map_or(false, |x| x == *n),
        FieldValue::Bytes(b) => {
            let lower = k.to_lowercase();
            let hex = lower.strip_prefix("0x").unwrap_or(&lower);
            crate::bytes::hex(b) == hex
        }
    }
}

fn bit_fields_for(f: &PreparedField, value: &FieldValue, proto: &str) -> Vec<Field> {
    if f.bits.is_empty() {
        return Vec::new();
    }
    let raw = match value {
        FieldValue::U64(v) => *v,
        FieldValue::I64(v) => *v as u64,
        _ => return Vec::new(),
    };
    let mut out = Vec::with_capacity(f.bits.len());
    for b in &f.bits {
        let mask = if b.len >= 64 {
            u64::MAX
        } else {
            (1u64 << b.len) - 1
        };
        let v = (raw >> b.lsb) & mask;
        out.push(Field {
            name: format!("{}.{}", f.name, b.name),
            label: b.label.clone(),
            value: FieldValue::U64(v),
            display: v.to_string(),
            protocol: proto.to_string(),
        });
    }
    out
}

fn decode_fixed(f: &PreparedField, slice: &[u8]) -> (FieldValue, String) {
    let (value, mut display) = match f.kind {
        Kind::U8
        | Kind::U16
        | Kind::U32
        | Kind::U64
        | Kind::I8
        | Kind::I16
        | Kind::I32
        | Kind::I64 => decode_int(f.kind, slice, f.little, f.mask, f.shift),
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
    };
    if let Some(map) = &f.enum_map {
        let key = match &value {
            FieldValue::U64(v) => Some(v.to_string()),
            FieldValue::I64(v) => Some(v.to_string()),
            _ => None,
        };
        if let Some(key) = key {
            if let Some(label) = map.get(&key) {
                display = label.clone();
            }
        }
    }
    (value, display)
}

fn decode_int(
    kind: Kind,
    slice: &[u8],
    little: bool,
    mask: Option<u64>,
    shift: u32,
) -> (FieldValue, String) {
    let (value, display) = match kind {
        Kind::U8 => {
            let mut v = slice[0] as u64;
            if let Some(m) = mask {
                v &= m;
            }
            if shift > 0 {
                v >>= shift.min(63);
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
            if shift > 0 {
                v >>= shift.min(63);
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
            if shift > 0 {
                v >>= shift.min(63);
            }
            (FieldValue::U64(v), v.to_string())
        }
        Kind::U64 => {
            let raw = read_uint(slice, little);
            let mut v = raw;
            if let Some(m) = mask {
                v &= m;
            }
            if shift > 0 {
                v >>= shift.min(63);
            }
            (FieldValue::U64(v), v.to_string())
        }
        Kind::I8 => {
            let mut v = slice[0] as i8 as i64;
            if let Some(m) = mask {
                v = (v as u64 & m) as i64;
            }
            if shift > 0 {
                v = ((v as u64) >> shift.min(63)) as i64;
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
            if shift > 0 {
                v = ((v as u64) >> shift.min(63)) as i64;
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
            if shift > 0 {
                v = ((v as u64) >> shift.min(63)) as i64;
            }
            (FieldValue::I64(v), v.to_string())
        }
        Kind::I64 => {
            let raw = read_uint(slice, little) as i64;
            let mut v = raw;
            if let Some(m) = mask {
                v = (v as u64 & m) as i64;
            }
            if shift > 0 {
                v = ((v as u64) >> shift.min(63)) as i64;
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
    start: usize,
    out: &mut Vec<Field>,
) -> Result<usize, String> {
    let mut pos = start;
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
    Ok(pos)
}

/// Decode a CoAP-style delta/length option stream starting at `start`:
/// one header byte per option (`delta` high nibble, `length` low nibble),
/// extension bytes for nibble 13 (+1 byte, offset 13) and 14 (+2 bytes,
/// big-endian, offset 269), and `0xFF` (delta 15, len 15) as the payload
/// marker. Option numbers accumulate from 0. Truncated options stop decoding
/// gracefully and keep the options decoded so far. Returns the end position.
fn decode_delta_tlv(
    schema: &PreparedSchema,
    f: &PreparedField,
    cfg: &DeltaTlvConfig,
    payload: &[u8],
    start: usize,
    out: &mut Vec<Field>,
) -> Result<usize, String> {
    let mut pos = start;
    if pos > payload.len() {
        return Err(format!(
            "field '{}': offset {} beyond payload ({} bytes)",
            f.name,
            pos,
            payload.len()
        ));
    }
    let mut prev_number: u64 = 0;
    let mut marker = false;
    for _ in 0..TLV_MAX_ITERATIONS {
        if pos >= payload.len() {
            break;
        }
        let b = payload[pos];
        let dn = b >> 4;
        let ln = b & 0x0f;
        if dn == 15 && ln == 15 {
            pos += 1;
            marker = true;
            break;
        }
        if dn == 15 || ln == 15 {
            // Reserved nibble value: stop decoding options.
            break;
        }
        pos += 1;
        let delta: u64 = match dn {
            0..=12 => dn as u64,
            13 => {
                let Some(ext) = payload.get(pos) else {
                    break;
                };
                pos += 1;
                *ext as u64 + 13
            }
            14 => {
                if pos + 2 > payload.len() {
                    break;
                }
                let ext = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as u64;
                pos += 2;
                ext + 269
            }
            _ => break,
        };
        let olen: usize = match ln {
            0..=12 => ln as usize,
            13 => {
                let Some(ext) = payload.get(pos) else {
                    break;
                };
                pos += 1;
                *ext as usize + 13
            }
            14 => {
                if pos + 2 > payload.len() {
                    break;
                }
                let ext = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
                pos += 2;
                ext + 269
            }
            _ => break,
        };
        // Bounds: oversized or truncated option value stops decoding (keeping
        // the options decoded so far) without advancing past the payload.
        if olen > MAX_FIELD_SIZE {
            break;
        }
        let Some(vend) = pos.checked_add(olen) else {
            break;
        };
        if vend > payload.len() {
            break;
        }
        let value_bytes = &payload[pos..vend];
        pos = vend;
        let Some(number) = prev_number.checked_add(delta) else {
            break;
        };
        prev_number = number;
        out.push(Field {
            name: f.name.clone(),
            label: f.label.clone(),
            value: FieldValue::U64(number),
            display: number.to_string(),
            protocol: schema.name.clone(),
        });
        let value = decode_delta_value(cfg.value_kind, value_bytes);
        let display = value_display(&value);
        let vlabel = schema
            .labels
            .get(&cfg.value_field)
            .cloned()
            .unwrap_or_else(|| cfg.value_field.clone());
        out.push(Field {
            name: cfg.value_field.clone(),
            label: vlabel,
            value,
            display,
            protocol: schema.name.clone(),
        });
    }
    if marker {
        if let (Some(pf), Some(pk)) = (&cfg.payload_field, cfg.payload_kind) {
            let rest = &payload[pos.min(payload.len())..];
            if !rest.is_empty() {
                let value = decode_delta_value(pk, rest);
                let display = value_display(&value);
                let plabel = schema
                    .labels
                    .get(pf)
                    .cloned()
                    .unwrap_or_else(|| pf.clone());
                out.push(Field {
                    name: pf.clone(),
                    label: plabel,
                    value,
                    display,
                    protocol: schema.name.clone(),
                });
                pos = payload.len();
            }
        }
    }
    Ok(pos)
}

fn decode_delta_value(kind: DeltaValueKind, b: &[u8]) -> FieldValue {
    match kind {
        DeltaValueKind::Str => FieldValue::Str(String::from_utf8_lossy(b).into_owned()),
        DeltaValueKind::Hex => FieldValue::Str(crate::bytes::hex(b)),
        DeltaValueKind::Bytes => FieldValue::Bytes(b.to_vec()),
    }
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

fn parse_i64_key(k: &str) -> Option<i64> {
    let t = k.trim();
    if let Some(rest) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        return u64::from_str_radix(rest, 16).ok().and_then(|v| {
            let n = i64::try_from(v).ok()?;
            n.checked_neg()
        });
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16)
            .ok()
            .and_then(|v| i64::try_from(v).ok());
    }
    t.parse::<i64>().ok()
}

fn parse_enum_key(k: &str, kind: Kind) -> Option<i64> {
    let signed = matches!(kind, Kind::I8 | Kind::I16 | Kind::I32 | Kind::I64);
    if signed {
        parse_i64_key(k)
    } else {
        parse_tlv_key(k).and_then(|v| i64::try_from(v).ok())
    }
}

fn valid_bit_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

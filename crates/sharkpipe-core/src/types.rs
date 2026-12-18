use serde::{Serialize, Serializer};

#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue {
    Bool(bool),
    U64(u64),
    I64(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
}

impl FieldValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            FieldValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            FieldValue::Bool(b) => *b,
            FieldValue::U64(v) => *v != 0,
            FieldValue::I64(v) => *v != 0,
            FieldValue::Float(v) => *v != 0.0,
            FieldValue::Str(s) => !s.is_empty(),
            FieldValue::Bytes(b) => !b.is_empty(),
        }
    }
}

impl Serialize for FieldValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            FieldValue::Bool(b) => serializer.serialize_bool(*b),
            FieldValue::U64(v) => serializer.serialize_u64(*v),
            FieldValue::I64(v) => serializer.serialize_i64(*v),
            FieldValue::Float(v) => serializer.serialize_f64(*v),
            FieldValue::Str(s) => serializer.serialize_str(s),
            FieldValue::Bytes(b) => serializer.serialize_str(&format!("0x{}", crate::bytes::hex(b))),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    #[serde(rename = "field")]
    pub name: String,
    pub label: String,
    pub value: FieldValue,
    pub display: String,
    #[serde(skip)]
    pub protocol: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Chat,
    Note,
    Warn,
    Error,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Chat => "chat",
            Severity::Note => "note",
            Severity::Warn => "warn",
            Severity::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExpertInfo {
    pub severity: Severity,
    pub group: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Layer {
    pub protocol: String,
    pub name: String,
    #[serde(skip)]
    pub start: usize,
    #[serde(skip)]
    pub end: usize,
    /// Attached by the stream-level post-pass (or fragment reassembly); the
    /// layer's fields were reconstructed from a reassembled stream and do not
    /// correspond to contiguous bytes of this frame.
    #[serde(skip)]
    pub reassembled: bool,
    pub fields: Vec<Field>,
    pub expert: Vec<ExpertInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrameMeta {
    pub number: u32,
    pub ts_sec: i64,
    pub ts_nsec: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub link_type: u16,
    pub interface_id: u32,
}

impl FrameMeta {
    pub fn ts_epoch(&self) -> f64 {
        self.ts_sec as f64 + self.ts_nsec as f64 / 1_000_000_000.0
    }
    pub fn ts_epoch_str(&self) -> String {
        format!("{}.{:09}", self.ts_sec, self.ts_nsec)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Packet {
    pub meta: FrameMeta,
    pub layers: Vec<Layer>,
    pub info: String,
    pub expert: Vec<ExpertInfo>,
    #[serde(skip)]
    pub consumed: usize,
    pub top_protocol: String,
}

impl Packet {
    pub fn fields<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a Field> + 'a {
        let name = name.to_string();
        self.layers
            .iter()
            .flat_map(|l| l.fields.iter())
            .filter(move |f| f.name == name)
    }

    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields(name).next()
    }

    pub fn display(&self, name: &str) -> Option<&str> {
        self.field(name).map(|f| f.display.as_str())
    }

    pub fn has_protocol(&self, proto: &str) -> bool {
        self.layers.iter().any(|l| l.protocol == proto)
    }

    pub fn layer(&self, proto: &str) -> Option<&Layer> {
        self.layers.iter().find(|l| l.protocol == proto)
    }

    pub fn is_truncated(&self) -> bool {
        self.meta.captured_len < self.meta.original_len
    }
}

#[derive(Debug, Clone)]
pub struct RawFrame {
    pub number: u32,
    pub ts_sec: i64,
    pub ts_nsec: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub link_type: u16,
    pub interface_id: u32,
    pub data: Vec<u8>,
}

impl RawFrame {
    pub fn meta(&self) -> FrameMeta {
        FrameMeta {
            number: self.number,
            ts_sec: self.ts_sec,
            ts_nsec: self.ts_nsec,
            captured_len: self.captured_len,
            original_len: self.original_len,
            link_type: self.link_type,
            interface_id: self.interface_id,
        }
    }
}

pub fn struct_field(name: &str, label: &str, value: FieldValue, display: String) -> Field {
    Field {
        name: name.to_string(),
        label: label.to_string(),
        value,
        display,
        protocol: String::new(),
    }
}

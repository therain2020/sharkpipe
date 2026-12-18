use super::{Ctx, PacketBuilder};
use crate::types::FieldValue;

/// Consume all remaining bytes as a `data` layer.
pub fn dissect(_ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end {
        return;
    }
    let payload = &frame[off..end];
    b.layer("data", "Data", off, end);
    b.field(
        "data.len",
        "Length",
        FieldValue::U64(payload.len() as u64),
        payload.len().to_string(),
    );
    b.field(
        "data.data",
        "Data",
        FieldValue::Bytes(payload.to_vec()),
        super::data_display(payload),
    );
}

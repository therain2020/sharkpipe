use super::{data, Ctx, PacketBuilder};
use crate::bytes::{be_u32, ipv4_str};
use crate::types::FieldValue;

const NTP_UNIX_OFFSET: u32 = 2_208_988_800;

fn mode_name(mode: u8) -> &'static str {
    match mode {
        0 => "unspecified",
        1 => "symmetric active",
        2 => "symmetric passive",
        3 => "client",
        4 => "server",
        5 => "broadcast",
        6 => "control",
        7 => "private",
        _ => "unspecified",
    }
}

fn fixed_16_16(v: u32) -> String {
    format!("{:.6}", v as f64 / 65536.0)
}

fn ntp_timestamp(secs: u32, frac: u32) -> String {
    let micros = ((frac as u64 * 1_000_000) >> 32) as u64;
    if secs >= NTP_UNIX_OFFSET {
        let unix = (secs - NTP_UNIX_OFFSET) as u64;
        format!("{}.{:06}", unix, micros)
    } else {
        format!("{}.{:06}", secs, micros)
    }
}

fn ts_field(ts: &[u8]) -> Option<String> {
    if ts.len() < 8 {
        return None;
    }
    let secs = be_u32(&ts[0..4])?;
    let frac = be_u32(&ts[4..8])?;
    Some(ntp_timestamp(secs, frac))
}

pub fn dissect(ctx: &mut Ctx, frame: &[u8], off: usize, b: &mut PacketBuilder) {
    let end = frame.len();
    if off >= end || end - off < 48 {
        data::dissect(ctx, frame, off, b);
        return;
    }
    let p = &frame[off..end];

    b.layer("ntp", "Network Time Protocol", off, end);

    let b0 = p[0];
    let version = (b0 >> 3) & 0x7;
    let mode = b0 & 0x7;
    let stratum = p[1];
    let poll = p[2] as i8;
    let precision = p[3] as i8;

    b.field(
        "ntp.flags.mode",
        "Mode",
        FieldValue::U64(mode as u64),
        mode_name(mode),
    );
    b.field(
        "ntp.flags.version",
        "Version",
        FieldValue::U64(version as u64),
        version.to_string(),
    );
    b.field(
        "ntp.stratum",
        "Stratum",
        FieldValue::U64(stratum as u64),
        stratum.to_string(),
    );
    b.field(
        "ntp.poll",
        "Poll",
        FieldValue::U64(p[2] as u64),
        poll.to_string(),
    );
    b.field(
        "ntp.ppoll",
        "Poll",
        FieldValue::U64(p[2] as u64),
        poll.to_string(),
    );
    b.field(
        "ntp.precision",
        "Precision",
        FieldValue::U64(p[3] as u64),
        precision.to_string(),
    );

    let rootdelay = be_u32(&p[4..8]).unwrap_or(0);
    let rd = fixed_16_16(rootdelay);
    b.field("ntp.rootdelay", "Root Delay", FieldValue::Str(rd.clone()), rd);

    let rootdisp = be_u32(&p[8..12]).unwrap_or(0);
    let rdp = fixed_16_16(rootdisp);
    b.field(
        "ntp.rootdispersion",
        "Root Dispersion",
        FieldValue::Str(rdp.clone()),
        rdp,
    );

    let refid_bytes = &p[12..16];
    let refid = if stratum == 1 {
        String::from_utf8_lossy(refid_bytes)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string()
    } else {
        ipv4_str(refid_bytes)
    };
    b.field("ntp.refid", "Reference ID", FieldValue::Str(refid.clone()), refid);

    for (name, label, slice) in [
        ("ntp.reftime", "Reference Timestamp", &p[16..24]),
        ("ntp.org", "Origin Timestamp", &p[24..32]),
        ("ntp.rec", "Receive Timestamp", &p[32..40]),
        ("ntp.xmt", "Transmit Timestamp", &p[40..48]),
    ] {
        if let Some(s) = ts_field(slice) {
            b.field(name, label, FieldValue::Str(s.clone()), s);
        }
    }

    b.set_info(format!("NTP Version {}, {}", version, mode_name(mode)));
}

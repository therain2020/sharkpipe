//! MQTT 3.1.1 stream dissection.

use super::data_display;
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};

const PROTO: &str = "mqtt";
const NAME: &str = "MQTT";

fn type_name(t: u64) -> &'static str {
    match t {
        1 => "CONNECT",
        2 => "CONNACK",
        3 => "PUBLISH",
        4 => "PUBACK",
        5 => "PUBREC",
        6 => "PUBREL",
        7 => "PUBCOMP",
        8 => "SUBSCRIBE",
        9 => "SUBACK",
        10 => "UNSUBSCRIBE",
        11 => "UNSUBACK",
        12 => "PINGREQ",
        13 => "PINGRESP",
        14 => "DISCONNECT",
        _ => "RESERVED",
    }
}

fn bstr(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_dir(c2s, out);
    dissect_dir(s2c, out);
}

fn emit_malformed(stream: &ByteStream, off: usize, out: &mut Vec<StreamEvent>) {
    let off = off.min(stream.len());
    if off == 0 {
        return;
    }
    let Some(frame) = stream.completing_frame(off) else {
        return;
    };
    let mut ev = StreamEvent::new(frame, PROTO, NAME);
    ev.expert(Severity::Note, "Malformed", "Malformed MQTT packet");
    out.push(ev);
}

struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.b.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        let s = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(String::from_utf8_lossy(s).into_owned())
    }
    fn rest(&self) -> &'a [u8] {
        self.b.get(self.pos..).unwrap_or(&[])
    }
}

fn dissect_dir(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let bytes = &stream.bytes;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let first = bytes[pos];
        let mtype = (first >> 4) as u64;
        let flags = first & 0x0f;

        // Variable-length remaining length (up to 4 bytes).
        let mut rem: usize = 0;
        let mut mult: usize = 1;
        let mut i = pos + 1;
        let mut len_ok = false;
        for _ in 0..4 {
            if i >= bytes.len() {
                return; // incomplete header
            }
            let b = bytes[i];
            i += 1;
            rem += ((b & 0x7f) as usize) * mult;
            mult *= 128;
            if b & 0x80 == 0 {
                len_ok = true;
                break;
            }
        }
        if !len_ok {
            emit_malformed(stream, i, out);
            return;
        }

        let body_start = i;
        let end = match body_start.checked_add(rem) {
            Some(e) if e <= bytes.len() => e,
            _ => return, // incomplete packet
        };
        let body = &bytes[body_start..end];
        let Some(frame) = stream.completing_frame(end) else {
            return;
        };

        if mtype == 0 || mtype > 14 {
            emit_malformed(stream, end, out);
            return;
        }

        let mut ev = StreamEvent::new(frame, PROTO, NAME);
        ev.field(
            "mqtt.type",
            "Message Type",
            FieldValue::U64(mtype),
            mtype.to_string(),
        );
        ev.field(
            "mqtt.remaining_len",
            "Remaining Length",
            FieldValue::U64(rem as u64),
            rem.to_string(),
        );

        let info = match mtype {
            1 => parse_connect(&mut ev, body),
            2 => parse_connack(&mut ev, body),
            3 => parse_publish(&mut ev, body, flags),
            4 | 5 | 6 | 7 | 10 | 11 => parse_msgid(&mut ev, body, mtype),
            8 => parse_subscribe(&mut ev, body),
            9 => parse_suback(&mut ev, body),
            12 | 13 | 14 => Some(type_name(mtype).to_string()),
            _ => None,
        };
        let Some(info) = info else {
            emit_malformed(stream, end, out);
            return;
        };
        ev.set_info(info);
        out.push(ev);
        pos = end;
    }
}

fn parse_connect(ev: &mut StreamEvent, body: &[u8]) -> Option<String> {
    let mut c = Cur { b: body, pos: 0 };
    let protocol = c.str()?;
    let version = c.u8()?;
    let flags = c.u8()?;
    let keep_alive = c.u16()?;
    let clientid = c.str()?;

    ev.field(
        "mqtt.protocol",
        "Protocol Name",
        FieldValue::Str(protocol.clone()),
        protocol,
    );
    ev.field(
        "mqtt.protocol_version",
        "Protocol Version",
        FieldValue::U64(version as u64),
        version.to_string(),
    );
    let clean = flags & 0x02 != 0;
    ev.field(
        "mqtt.flags.clean_session",
        "Clean Session",
        FieldValue::Bool(clean),
        bstr(clean),
    );
    ev.field(
        "mqtt.keep_alive",
        "Keep Alive",
        FieldValue::U64(keep_alive as u64),
        keep_alive.to_string(),
    );
    ev.field(
        "mqtt.clientid",
        "Client Identifier",
        FieldValue::Str(clientid.clone()),
        clientid.clone(),
    );
    Some(format!("CONNECT client={} keep_alive={}", clientid, keep_alive))
}

fn parse_connack(ev: &mut StreamEvent, body: &[u8]) -> Option<String> {
    let mut c = Cur { b: body, pos: 0 };
    let _session_present = c.u8()?;
    let rc = c.u8()?;
    ev.field(
        "mqtt.connack.rc",
        "Return Code",
        FieldValue::U64(rc as u64),
        rc.to_string(),
    );
    Some(format!("CONNACK rc={}", rc))
}

fn parse_publish(ev: &mut StreamEvent, body: &[u8], flags: u8) -> Option<String> {
    let dup = flags & 0x08 != 0;
    let qos = ((flags >> 1) & 0x03) as u64;
    let retain = flags & 0x01 != 0;
    let mut c = Cur { b: body, pos: 0 };
    let topic = c.str()?;
    let msgid = if qos > 0 { Some(c.u16()?) } else { None };
    let payload = c.rest();

    ev.field("mqtt.publish.dup", "DUP", FieldValue::Bool(dup), bstr(dup));
    ev.field(
        "mqtt.publish.qos",
        "QoS",
        FieldValue::U64(qos),
        qos.to_string(),
    );
    ev.field(
        "mqtt.publish.retain",
        "Retain",
        FieldValue::Bool(retain),
        bstr(retain),
    );
    ev.field(
        "mqtt.topic",
        "Topic",
        FieldValue::Str(topic.clone()),
        topic.clone(),
    );
    if let Some(id) = msgid {
        ev.field(
            "mqtt.msgid",
            "Message Identifier",
            FieldValue::U64(id as u64),
            id.to_string(),
        );
    }
    ev.field(
        "mqtt.payload.len",
        "Payload Length",
        FieldValue::U64(payload.len() as u64),
        payload.len().to_string(),
    );
    match std::str::from_utf8(payload) {
        Ok(s) => {
            let s = s.to_string();
            ev.field(
                "mqtt.payload",
                "Payload",
                FieldValue::Str(s.clone()),
                s,
            );
        }
        Err(_) => {
            ev.field(
                "mqtt.payload",
                "Payload",
                FieldValue::Bytes(payload.to_vec()),
                data_display(payload),
            );
        }
    }
    Some(format!(
        "PUBLISH topic={} qos={} len={}",
        topic,
        qos,
        payload.len()
    ))
}

fn parse_msgid(ev: &mut StreamEvent, body: &[u8], mtype: u64) -> Option<String> {
    let mut c = Cur { b: body, pos: 0 };
    let msgid = c.u16()?;
    ev.field(
        "mqtt.msgid",
        "Message Identifier",
        FieldValue::U64(msgid as u64),
        msgid.to_string(),
    );
    Some(format!("{} msgid={}", type_name(mtype), msgid))
}

fn parse_subscribe(ev: &mut StreamEvent, body: &[u8]) -> Option<String> {
    let mut c = Cur { b: body, pos: 0 };
    let msgid = c.u16()?;
    ev.field(
        "mqtt.msgid",
        "Message Identifier",
        FieldValue::U64(msgid as u64),
        msgid.to_string(),
    );
    let mut topics = Vec::new();
    while c.pos < body.len() {
        let t = c.str()?;
        let qos = c.u8()? & 0x03;
        ev.field(
            "mqtt.subscribe.topic",
            "Topic Filter",
            FieldValue::Str(t.clone()),
            t.clone(),
        );
        ev.field(
            "mqtt.subscribe.qos",
            "Subscription QoS",
            FieldValue::U64(qos as u64),
            qos.to_string(),
        );
        topics.push(t);
    }
    Some(format!("SUBSCRIBE msgid={} topics={}", msgid, topics.join(",")))
}

fn parse_suback(ev: &mut StreamEvent, body: &[u8]) -> Option<String> {
    let mut c = Cur { b: body, pos: 0 };
    let msgid = c.u16()?;
    ev.field(
        "mqtt.msgid",
        "Message Identifier",
        FieldValue::U64(msgid as u64),
        msgid.to_string(),
    );
    while let Some(rc) = c.u8() {
        ev.field(
            "mqtt.suback.rc",
            "Subscribe Return Code",
            FieldValue::U64(rc as u64),
            rc.to_string(),
        );
    }
    Some(format!("SUBACK msgid={}", msgid))
}

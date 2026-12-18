use crate::bytes::{le_u32, be_u32};
use crate::types::RawFrame;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PcapError {
    #[error("truncated capture file: {0}")]
    Truncated(String),
    #[error("unsupported or malformed capture: {0}")]
    Malformed(String),
}

const MAGIC_PCAP_LE_US: u32 = 0xa1b2_c3d4; // bytes d4 c3 b2 a1 read little-endian
const MAGIC_PCAP_BE_US: u32 = 0xd4c3_b2a1; // bytes a1 b2 c3 d4 read little-endian
const MAGIC_PCAP_LE_NS: u32 = 0xa1b2_3c4d;
const MAGIC_PCAP_BE_NS: u32 = 0x4d3c_b2a1;

pub fn is_pcapng(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == [0x0a, 0x0d, 0x0d, 0x0a]
}

/// Read a pcap or pcapng file into raw frames.
pub fn read_frames(bytes: &[u8]) -> Result<Vec<RawFrame>, PcapError> {
    if bytes.len() < 24 {
        return Err(PcapError::Truncated("file shorter than 24 bytes".into()));
    }
    if is_pcapng(bytes) {
        read_pcapng(bytes)
    } else {
        read_pcap(bytes)
    }
}

#[inline]
fn u32_at(b: &[u8], off: usize, big: bool) -> u32 {
    let arr = [b[off], b[off + 1], b[off + 2], b[off + 3]];
    if big {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

fn read_pcap(bytes: &[u8]) -> Result<Vec<RawFrame>, PcapError> {
    let magic = le_u32(bytes).unwrap();
    let (big_endian, nano) = match magic {
        MAGIC_PCAP_LE_US => (false, false),
        MAGIC_PCAP_BE_US => (true, false),
        MAGIC_PCAP_LE_NS => (false, true),
        MAGIC_PCAP_BE_NS => (true, true),
        _ => return Err(PcapError::Malformed(format!("unknown magic 0x{:08x}", magic))),
    };
    let link_type = u32_at(bytes, 20, big_endian) as u16;
    let mut off = 24usize;
    // Rough lower-bound estimate (~64 bytes per record) to cut reallocations.
    let mut frames = Vec::with_capacity((bytes.len() / 64).max(8));
    let mut number = 1u32;
    let len = bytes.len();
    while off < len {
        if off + 16 > len {
            return Err(PcapError::Truncated(format!(
                "packet header at offset {} out of range",
                off
            )));
        }
        let ts_sec = u32_at(bytes, off, big_endian) as i64;
        let ts_frac = u32_at(bytes, off + 4, big_endian);
        let incl_len = u32_at(bytes, off + 8, big_endian) as usize;
        let orig_len = u32_at(bytes, off + 12, big_endian);
        off += 16;
        if off + incl_len > len {
            return Err(PcapError::Truncated(format!(
                "packet data at offset {} out of range",
                off
            )));
        }
        let data = bytes[off..off + incl_len].to_vec();
        off += incl_len;
        let (ts_sec, ts_nsec) = if nano {
            (ts_sec, ts_frac)
        } else {
            (ts_sec, ts_frac.saturating_mul(1000))
        };
        frames.push(RawFrame {
            number,
            ts_sec,
            ts_nsec,
            captured_len: incl_len as u32,
            original_len: orig_len,
            link_type,
            interface_id: 0,
            data,
        });
        number += 1;
    }
    Ok(frames)
}

#[derive(Debug, Clone, Copy)]
enum TsResol {
    Decimal(u32),
    Binary(u32),
}

#[derive(Debug, Clone, Copy)]
struct Interface {
    link_type: u16,
    snaplen: u32,
    tsresol: TsResol,
}

impl Default for Interface {
    fn default() -> Self {
        Interface {
            link_type: 1,
            snaplen: 0,
            tsresol: TsResol::Decimal(6),
        }
    }
}

impl Interface {
    fn ts_to_epoch(&self, raw: u64) -> (i64, u32) {
        match self.tsresol {
            TsResol::Decimal(n) => {
                if n <= 9 {
                    let per_sec = 10u64.pow(n);
                    let sec = (raw / per_sec) as i64;
                    let frac = raw % per_sec;
                    let nsec = frac * 10u64.pow(9 - n);
                    (sec, nsec as u32)
                } else {
                    let per_sec = 10u64.pow(n);
                    let sec = (raw / per_sec) as i64;
                    let frac = raw % per_sec;
                    let nsec = (frac as u128 * 1_000_000_000u128 / per_sec as u128) as u32;
                    (sec, nsec)
                }
            }
            TsResol::Binary(n) => {
                let n = n.min(63);
                let denom = 1u128 << n;
                let total_ns = raw as u128 * 1_000_000_000u128 / denom;
                let sec = (total_ns / 1_000_000_000u128) as i64;
                let nsec = (total_ns % 1_000_000_000u128) as u32;
                (sec, nsec)
            }
        }
    }
}

fn read_pcapng(bytes: &[u8]) -> Result<Vec<RawFrame>, PcapError> {
    let mut off = 0usize;
    let mut big = false;
    let mut interfaces: Vec<Interface> = Vec::new();
    // Rough lower-bound estimate (~128 bytes per block) to cut reallocations.
    let mut frames = Vec::with_capacity((bytes.len() / 128).max(8));
    let mut number = 1u32;

    while off < bytes.len() {
        if off + 12 > bytes.len() {
            return Err(PcapError::Truncated(format!(
                "block header at offset {} out of range",
                off
            )));
        }
        // SHB type is endian-agnostic (0x0A0D0D0A).
        let is_shb = bytes[off..off + 4] == [0x0a, 0x0d, 0x0d, 0x0a];
        if is_shb {
            if off + 12 <= bytes.len() {
                let magic = be_u32(&bytes[off + 8..off + 12]).unwrap();
                big = match magic {
                    0x1a2b_3c4d => true,
                    0x4d3c_2b1a => false,
                    _ => {
                        return Err(PcapError::Malformed(format!(
                            "bad pcapng byte-order magic 0x{:08x}",
                            magic
                        )))
                    }
                };
            }
        }
        let rd = |b: &[u8]| -> u32 {
            if big {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        };
        let rd16 = |b: &[u8]| -> u16 {
            if big {
                u16::from_be_bytes([b[0], b[1]])
            } else {
                u16::from_le_bytes([b[0], b[1]])
            }
        };
        let block_type = rd(&bytes[off..off + 4]);
        let total_len = rd(&bytes[off + 4..off + 8]) as usize;
        if total_len < 12 || off + total_len > bytes.len() || total_len % 4 != 0 {
            return Err(PcapError::Malformed(format!(
                "bad block length {} at offset {}",
                total_len, off
            )));
        }
        let body = &bytes[off + 8..off + total_len - 4];
        match block_type {
            0x0a0d_0d0a => {
                // Section Header Block
                interfaces.clear();
            }
            1 => {
                // Interface Description Block
                if body.len() < 8 {
                    return Err(PcapError::Malformed("short IDB".into()));
                }
                let link_type = rd16(&body[0..2]);
                let snaplen = rd(&body[4..8]);
                let mut tsresol = TsResol::Decimal(6);
                if let Some(opts) = parse_options(&body[8..], &rd16) {
                    for (code, val) in opts {
                        if code == 9 && !val.is_empty() {
                            let v = val[0];
                            if v & 0x80 != 0 {
                                tsresol = TsResol::Binary((v & 0x7f) as u32);
                            } else {
                                tsresol = TsResol::Decimal(v as u32);
                            }
                        }
                    }
                }
                interfaces.push(Interface {
                    link_type,
                    snaplen,
                    tsresol,
                });
            }
            6 => {
                // Enhanced Packet Block
                if body.len() < 20 {
                    return Err(PcapError::Malformed("short EPB".into()));
                }
                let iface_id = rd(&body[0..4]) as usize;
                let ts_high = rd(&body[4..8]) as u64;
                let ts_low = rd(&body[8..12]) as u64;
                let cap_len = rd(&body[12..16]) as usize;
                let orig_len = rd(&body[16..20]);
                if 20 + cap_len > body.len() {
                    return Err(PcapError::Malformed("EPB packet data out of range".into()));
                }
                let iface = interfaces.get(iface_id).copied().unwrap_or_default();
                let (ts_sec, ts_nsec) = iface.ts_to_epoch((ts_high << 32) | ts_low);
                let data = body[20..20 + cap_len].to_vec();
                frames.push(RawFrame {
                    number,
                    ts_sec,
                    ts_nsec,
                    captured_len: cap_len as u32,
                    original_len: orig_len,
                    link_type: iface.link_type,
                    interface_id: iface_id as u32,
                    data,
                });
                number += 1;
            }
            3 => {
                // Simple Packet Block
                if body.len() < 4 {
                    return Err(PcapError::Malformed("short SPB".into()));
                }
                let orig_len = rd(&body[0..4]);
                let iface = interfaces.first().copied().unwrap_or_default();
                let avail = body.len() - 4;
                let cap_len = (orig_len as usize)
                    .min(if iface.snaplen > 0 { iface.snaplen as usize } else { usize::MAX })
                    .min(avail);
                let data = body[4..4 + cap_len].to_vec();
                frames.push(RawFrame {
                    number,
                    ts_sec: 0,
                    ts_nsec: 0,
                    captured_len: cap_len as u32,
                    original_len: orig_len,
                    link_type: iface.link_type,
                    interface_id: 0,
                    data,
                });
                number += 1;
            }
            _ => {}
        }
        off += total_len;
    }
    Ok(frames)
}

fn parse_options<'a>(
    data: &'a [u8],
    rd16: &impl Fn(&[u8]) -> u16,
) -> Option<Vec<(u16, &'a [u8])>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let opt_code = rd16(&data[off..off + 2]);
        let opt_len = rd16(&data[off + 2..off + 4]);
        off += 4;
        if opt_code == 0 {
            break;
        }
        let len = opt_len as usize;
        if off + len > data.len() {
            break;
        }
        out.push((opt_code, &data[off..off + len]));
        off += (len + 3) & !3;
    }
    Some(out)
}

fn write_block_be(out: &mut Vec<u8>, block_type: u32, body: &[u8], big: bool) {
    let total = (12 + body.len()) as u32;
    let enc32 = |v: u32| -> [u8; 4] {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    out.extend_from_slice(&enc32(block_type));
    out.extend_from_slice(&enc32(total));
    out.extend_from_slice(body);
    out.extend_from_slice(&enc32(total));
}

/// Serialize frames into a single-section pcapng file (little endian, nanosecond timestamps).
pub fn write_pcapng(frames: &[RawFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    // SHB
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // byte-order magic
    shb.extend_from_slice(&1u16.to_le_bytes()); // major
    shb.extend_from_slice(&0u16.to_le_bytes()); // minor
    shb.extend_from_slice(&(-1i64).to_le_bytes()); // section length
    write_block_be(&mut out, 0x0a0d_0d0a, &shb, false);

    // IDBs: one per distinct link type (order of first appearance)
    let mut link_types: Vec<u16> = Vec::new();
    for fr in frames {
        if !link_types.contains(&fr.link_type) {
            link_types.push(fr.link_type);
        }
    }
    if link_types.is_empty() {
        link_types.push(1);
    }
    for lt in &link_types {
        let mut body = Vec::new();
        body.extend_from_slice(&lt.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&262144u32.to_le_bytes()); // snaplen
        // if_tsresol = 9 (nanoseconds)
        body.extend_from_slice(&9u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.push(9);
        body.extend_from_slice(&[0, 0, 0]); // pad
        body.extend_from_slice(&0u16.to_le_bytes()); // opt_endofopt
        body.extend_from_slice(&0u16.to_le_bytes());
        write_block_be(&mut out, 1, &body, false);
    }

    for fr in frames {
        let iface = link_types
            .iter()
            .position(|lt| *lt == fr.link_type)
            .unwrap_or(0) as u32;
        let total_ns = fr.ts_sec.max(0) as u64 * 1_000_000_000u64 + fr.ts_nsec as u64;
        let mut body = Vec::new();
        body.extend_from_slice(&iface.to_le_bytes());
        body.extend_from_slice(&((total_ns >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&((total_ns & 0xffff_ffff) as u32).to_le_bytes());
        body.extend_from_slice(&(fr.data.len() as u32).to_le_bytes());
        body.extend_from_slice(&fr.original_len.to_le_bytes());
        body.extend_from_slice(&fr.data);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        write_block_be(&mut out, 6, &body, false);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(data: &[u8]) -> RawFrame {
        RawFrame {
            number: 1,
            ts_sec: 1_700_000_000,
            ts_nsec: 123_456_789,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            link_type: 1,
            interface_id: 0,
            data: data.to_vec(),
        }
    }

    #[test]
    fn pcapng_roundtrip() {
        let mut f1 = frame(&[1, 2, 3, 4, 5]);
        f1.number = 1;
        let mut f2 = frame(&[9, 8, 7]);
        f2.number = 2;
        f2.ts_sec = 1_700_000_001;
        f2.ts_nsec = 0;
        f2.original_len = 10;
        let bytes = write_pcapng(&[f1.clone(), f2.clone()]);
        let frames = read_frames(&bytes).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].data, f1.data);
        assert_eq!(frames[0].ts_sec, f1.ts_sec);
        assert_eq!(frames[0].ts_nsec, f1.ts_nsec);
        assert_eq!(frames[1].original_len, 10);
        assert_eq!(frames[1].ts_sec, f2.ts_sec);
    }

    #[test]
    fn legacy_pcap_roundtrip() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // thiszone
        bytes.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        bytes.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        bytes.extend_from_slice(&1u32.to_le_bytes()); // network (Ethernet)
        let payload = [1u8, 2, 3, 4];
        bytes.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        bytes.extend_from_slice(&500u32.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&payload);
        let frames = read_frames(&bytes).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].ts_nsec, 500_000);
        assert_eq!(frames[0].data, payload);
    }
}

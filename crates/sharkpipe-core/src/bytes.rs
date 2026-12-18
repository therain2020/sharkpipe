pub fn be_u16(d: &[u8]) -> Option<u16> {
    d.get(0..2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}
pub fn be_u32(d: &[u8]) -> Option<u32> {
    d.get(0..4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
pub fn be_u64(d: &[u8]) -> Option<u64> {
    d.get(0..8)
        .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}
pub fn le_u16(d: &[u8]) -> Option<u16> {
    d.get(0..2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
pub fn le_u32(d: &[u8]) -> Option<u32> {
    d.get(0..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
pub fn le_u64(d: &[u8]) -> Option<u64> {
    d.get(0..8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

pub fn hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hex_spaced(d: &[u8]) -> String {
    d.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")
}

pub fn mac_str(d: &[u8]) -> String {
    d.iter()
        .take(6)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn ipv4_str(d: &[u8]) -> String {
    if d.len() >= 4 {
        format!("{}.{}.{}.{}", d[0], d[1], d[2], d[3])
    } else {
        String::new()
    }
}

pub fn ipv6_str(d: &[u8]) -> String {
    if d.len() >= 16 {
        let segs: Vec<u16> = (0..8)
            .map(|i| u16::from_be_bytes([d[i * 2], d[i * 2 + 1]]))
            .collect();
        segs.iter()
            .map(|s| format!("{:x}", s))
            .collect::<Vec<_>>()
            .join(":")
    } else {
        String::new()
    }
}

/// Ones' complement internet checksum over `data` (returns 0 if data is empty).
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

//! Parser for NSS SSLKEYLOGFILE format: `<LABEL> <hex client_random> <hex secret>`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyLogEntry {
    pub client_random: Vec<u8>,
    /// TLS <= 1.2 master secret (`CLIENT_RANDOM` line).
    pub master_secret: Option<Vec<u8>>,
    pub client_handshake_secret: Option<Vec<u8>>,
    pub server_handshake_secret: Option<Vec<u8>>,
    pub client_traffic_secret_0: Option<Vec<u8>>,
    pub server_traffic_secret_0: Option<Vec<u8>>,
    pub exporter_secret: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct KeyLog {
    entries: BTreeMap<Vec<u8>, KeyLogEntry>,
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

impl KeyLog {
    /// Parse keylog text. Lines that are blank, `#` comments, or malformed are skipped.
    pub fn parse(text: &str) -> KeyLog {
        let mut log = KeyLog::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(label), Some(random_hex), Some(secret_hex)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Some(random), Some(secret)) = (hex_decode(random_hex), hex_decode(secret_hex))
            else {
                continue;
            };
            let entry = log.entries.entry(random.clone()).or_insert_with(|| KeyLogEntry {
                client_random: random.clone(),
                ..Default::default()
            });
            match label {
                "CLIENT_RANDOM" => entry.master_secret = Some(secret),
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => entry.client_handshake_secret = Some(secret),
                "SERVER_HANDSHAKE_TRAFFIC_SECRET" => entry.server_handshake_secret = Some(secret),
                "CLIENT_TRAFFIC_SECRET_0" => entry.client_traffic_secret_0 = Some(secret),
                "SERVER_TRAFFIC_SECRET_0" => entry.server_traffic_secret_0 = Some(secret),
                "EXPORTER_SECRET" => entry.exporter_secret = Some(secret),
                _ => {}
            }
        }
        log
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, client_random: &[u8]) -> Option<&KeyLogEntry> {
        self.entries.get(client_random)
    }

    pub fn entries(&self) -> impl Iterator<Item = &KeyLogEntry> {
        self.entries.values()
    }
}

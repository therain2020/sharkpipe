//! Zero-dependency TLS 1.2/1.3 record decryption from SSLKEYLOGFILE secrets.
//!
//! All cryptographic primitives (SHA-1, SHA-2, HMAC, HKDF, AES-CBC, AES-GCM,
//! ChaCha20-Poly1305, bigint/RSA) are implemented in this crate from scratch.

pub mod aes;
pub mod bigint;
pub mod cbc;
pub mod chacha20;
pub mod gcm;
pub mod hkdf;
pub mod hmac;
pub mod keylog;
pub mod md5;
pub mod poly1305;
pub mod prf;
pub mod rsa;
pub mod sha1;
pub mod sha2;

pub use cbc::MacAlg;
pub use hkdf::{hkdf_expand, hkdf_expand_label, hkdf_extract, quic_ku_secret, tls13_key_iv};
pub use hmac::{hmac, hmac_sha1};
pub use keylog::{KeyLog, KeyLogEntry};
pub use prf::{derive_tls12_cbc_keys, derive_tls12_key_iv, tls12_key_block, tls12_prf};
pub use rsa::RsaPrivateKey;
pub use sha2::{sha256, sha384};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    pub fn output_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => sha384(data).to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlg {
    pub fn key_len(&self) -> usize {
        match self {
            AeadAlg::Aes128Gcm => 16,
            AeadAlg::Aes256Gcm => 32,
            AeadAlg::ChaCha20Poly1305 => 32,
        }
    }

    /// Returns ciphertext || 16-byte tag.
    /// Returns an empty Vec if `key` is not the right length for this algorithm.
    pub fn seal(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        if key.len() != self.key_len() {
            return Vec::new();
        }
        match self {
            AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => {
                gcm::seal(key, nonce, aad, plaintext).unwrap_or_default()
            }
            AeadAlg::ChaCha20Poly1305 => chacha20::aead_seal(key, nonce, aad, plaintext),
        }
    }

    /// Input is ciphertext || 16-byte tag; verifies tag. Returns None on auth failure
    /// or if `key` is not the right length for this algorithm.
    pub fn open(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
        if key.len() != self.key_len() {
            return None;
        }
        match self {
            AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => gcm::open(key, nonce, aad, ct_and_tag),
            AeadAlg::ChaCha20Poly1305 => chacha20::aead_open(key, nonce, aad, ct_and_tag),
        }
    }
}

//! Lowercase hex and SHA-256, as they are written in files and requests.

use sha2::{Digest, Sha256};

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_lowercase_and_keeps_leading_zeros() {
        assert_eq!(hex(&[0x0a, 0xff]), "0aff");
        assert!(sha256_hex(b"").starts_with("e3b0c442"));
    }
}

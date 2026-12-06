//! Cipher suite code points the prober offers. Names, key exchange and status
//! for each code come from the registry in `clarypt_core::suite`.

use clarypt_core::suite::SUITES;

/// TLS 1.3 suites (RFC 8446). Key exchange is negotiated separately through groups.
pub const TLS13: &[u16] = &[0x1301, 0x1302, 0x1303, 0x1304, 0x1305];

/// Every TLS 1.2-and-earlier suite in the registry, strong ones first, so the
/// scanner can detect broken suites as well as good ones.
pub fn legacy() -> Vec<u16> {
    SUITES.iter().filter(|s| !s.is_tls13()).map(|s| s.code).collect()
}

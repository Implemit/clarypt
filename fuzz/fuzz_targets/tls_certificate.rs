//! Certificates as sent by hostile servers: summarising must never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = clarypt_tls::summarise(data) {
        assert_eq!(c.sha256.len(), 64);
    }
});

//! ServerKeyExchange bodies from hostile servers, parsed for every suite and
//! version: no panic, and measured sizes never exceed the input.
#![no_main]

use clarypt_core::TlsVersion;
use clarypt_core::suite::SUITES;
use clarypt_tls::ske::{KeyExchangeParams, parse_server_key_exchange};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let suite = &SUITES[usize::from(pick) % SUITES.len()];
    let version = if pick & 0x80 == 0 {
        TlsVersion::Tls12
    } else {
        TlsVersion::Tls10
    };
    if let Ok(Some(ske)) = parse_server_key_exchange(body, suite, version) {
        match ske.params {
            KeyExchangeParams::Dhe { prime_bits, .. } => assert!(prime_bits <= body.len() * 8),
            KeyExchangeParams::RsaExport { modulus_bits } => assert!(modulus_bits <= body.len() * 8),
            KeyExchangeParams::Ecdhe { point_len, .. } => assert!(point_len <= body.len()),
        }
    }
});

//! OpenID discovery documents and JWK Sets come from the provider being checked.
//! Parsing them must never panic, must keep to the key limit, and must never
//! carry a private member's value into the result.
#![no_main]

use clarypt_net::oidc::{parse_discovery, parse_jwks};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_discovery(data);
    if let Ok(keys) = parse_jwks(data) {
        assert!(keys.len() <= 100);
        for k in &keys {
            assert_eq!(k.active_use, "unknown");
            let _ = k.label();
        }
    }
});

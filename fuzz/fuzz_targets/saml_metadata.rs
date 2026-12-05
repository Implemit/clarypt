//! SAML metadata comes from the identity provider or federation being checked.
//! Parsing it must never panic, must refuse document type declarations, and
//! must keep to its entity and certificate limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qshift_net::saml::{parse_datetime, parse_metadata};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = parse_metadata(data) {
        assert!(!String::from_utf8_lossy(data).contains("<!DOCTYPE"));
        assert!(m.entities.len() <= 500 && m.keys.len() <= 1000);
        for k in &m.keys {
            let _ = k.label();
        }
    }
    let _ = parse_datetime(&String::from_utf8_lossy(data));
});

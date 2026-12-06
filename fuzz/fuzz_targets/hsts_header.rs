//! The Strict-Transport-Security header comes from the scanned server. Parsing
//! it must never panic, and a parsed header must have held a max-age directive.
#![no_main]

use clarypt_net::http::{age_text, parse_hsts};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(p) = parse_hsts(&text) {
        assert!(text.to_ascii_lowercase().contains("max-age"));
        let _ = age_text(p.max_age);
    }
});

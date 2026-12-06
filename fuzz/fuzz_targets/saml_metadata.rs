//! SAML metadata comes from the identity provider or federation being checked.
//! Parsing it must never panic, must refuse document type declarations, and
//! must keep to its entity and certificate limits.
#![no_main]

use clarypt_net::saml::{parse_datetime, parse_metadata};
use libfuzzer_sys::fuzz_target;
use quick_xml::Reader;
use quick_xml::events::Event;

/// Whether an XML reader meets a document type declaration before the input ends or
/// stops being well-formed. The text "<!DOCTYPE" inside a comment or a processing
/// instruction is not one.
fn declares_doctype(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let mut reader = Reader::from_str(text);
    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => return true,
            Ok(Event::Eof) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = parse_metadata(data) {
        assert!(!declares_doctype(data));
        assert!(m.entities.len() <= 500 && m.keys.len() <= 1000);
        for k in &m.keys {
            let _ = k.label();
        }
    }
    let _ = parse_datetime(&String::from_utf8_lossy(data));
});

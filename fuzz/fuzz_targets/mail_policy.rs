//! MTA-STS TXT records, MTA-STS policy files and TLS-RPT records come from the
//! scanned domain. Parsing them must never panic, and a parsed policy must keep
//! the limits RFC 8461 sets.
#![no_main]

use clarypt_net::mail::{StsMode, mx_matches, parse_sts_policy, parse_sts_record, parse_tls_rpt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let records: Vec<String> = text.split('\0').map(str::to_owned).collect();
    if let Ok(Some(id)) = parse_sts_record(&records) {
        assert!((1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric()));
    }
    let _ = parse_tls_rpt(&records);
    if let Ok(p) = parse_sts_policy(&text) {
        assert!(p.max_age <= 31_557_600);
        assert!(p.mode == StsMode::None || !p.mx.is_empty());
        for pattern in &p.mx {
            let _ = mx_matches(pattern, "mx.example.com");
        }
    }
});

//! IKE_SA_INIT replies come from the gateway being checked. Parsing one must
//! never panic, and must keep to its cookie and payload limits. The first eight
//! bytes double as the initiator SPI, so most inputs reach the payload parser.
#![no_main]

use clarypt_net::ike::{Reply, parse_reply};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut spi = [0u8; 8];
    for (s, d) in spi.iter_mut().zip(data) {
        *s = *d;
    }
    match parse_reply(&spi, data) {
        Ok(Reply::Cookie(c)) => assert!(!c.is_empty() && c.len() <= 64),
        Ok(Reply::Accepted(r)) => assert!(!r.proposal.is_empty() && r.notifies.len() <= 32),
        _ => {}
    }
});

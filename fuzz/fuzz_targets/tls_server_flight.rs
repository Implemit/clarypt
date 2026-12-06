//! Hostile server bytes must never panic the parser, and any accepted flight must
//! respect the size limits.
#![no_main]

use clarypt_tls::server_response::{MAX_CHAIN_CERTS, Parse, ServerResponse, parse_server_flight};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Parse::Done(ServerResponse::Hello {
        legacy: Some(flight), ..
    })) = parse_server_flight(data)
    {
        assert!(flight.certificates.len() <= MAX_CHAIN_CERTS);
        assert!(flight.certificates.iter().all(|c| !c.is_empty()));
    }
});

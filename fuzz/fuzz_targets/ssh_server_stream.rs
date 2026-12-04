//! Bytes from a hostile SSH server: banner lines, packets and KEXINIT must
//! never panic the parser, and accepted name-lists respect their limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qshift_net::ssh::{MAX_NAME_LIST, Parse, parse_server_stream};

fuzz_target!(|data: &[u8]| {
    if let Ok(Parse::Done { kexinit, .. }) = parse_server_stream(data) {
        assert!(!kexinit.kex.is_empty());
        assert!(kexinit.kex.iter().map(String::len).sum::<usize>() <= MAX_NAME_LIST);
    }
});

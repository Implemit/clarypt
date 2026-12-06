//! Address classification must never panic, and an IPv4 address must get the
//! same verdict whether it arrives bare or wrapped as IPv4-mapped IPv6.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use clarypt_egress::classify;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: [u8; 16]| {
    let v6 = Ipv6Addr::from(data);
    let _ = classify(IpAddr::V6(v6));

    let v4 = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
    let mapped = v4.to_ipv6_mapped();
    assert_eq!(classify(IpAddr::V4(v4)), classify(IpAddr::V6(mapped)));
});

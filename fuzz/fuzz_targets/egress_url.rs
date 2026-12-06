//! URL checks must never panic, and must never accept a URL whose host is an
//! IP literal that the address classifier refuses.
#![no_main]

use clarypt_egress::{Policy, check_url, classify};
use libfuzzer_sys::fuzz_target;
use url::{Host, Url};

fuzz_target!(|data: &str| {
    let Ok(url) = Url::parse(data) else { return };
    let policy = Policy::internet();
    let verdict = check_url(&policy, &url);
    let ip = match url.host() {
        Some(Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
        _ => None,
    };
    if let Some(ip) = ip
        && classify(ip).is_some()
    {
        assert!(verdict.is_err(), "accepted forbidden host {ip} in {url}");
    }
});

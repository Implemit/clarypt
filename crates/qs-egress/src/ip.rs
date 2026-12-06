//! Address classification. Written out by hand rather than relying on std's
//! unstable `is_global`, so the rules are visible and tested.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForbiddenReason {
    Unspecified,
    Loopback,
    Private,
    LinkLocal,
    /// 100.64.0.0/10 carrier-grade NAT.
    SharedAddressSpace,
    Documentation,
    Benchmarking,
    Multicast,
    Reserved,
    Broadcast,
    /// IPv6 transition forms that tunnel to an address we cannot see (Teredo, ORCHID).
    Tunnel,
    /// A public address, refused by a policy for internal probing only.
    Public,
}

impl fmt::Display for ForbiddenReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Unspecified => "unspecified address",
            Self::Loopback => "loopback address",
            Self::Private => "private address",
            Self::LinkLocal => "link-local or metadata address",
            Self::SharedAddressSpace => "shared address space (CGNAT)",
            Self::Documentation => "documentation range",
            Self::Benchmarking => "benchmarking range",
            Self::Multicast => "multicast address",
            Self::Reserved => "reserved range",
            Self::Broadcast => "broadcast address",
            Self::Tunnel => "tunnelled address",
            Self::Public => "public address outside the listed ranges",
        };
        f.write_str(s)
    }
}

/// `None` means the address is globally routable and allowed by default.
pub fn classify(ip: IpAddr) -> Option<ForbiddenReason> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn classify_v4(ip: Ipv4Addr) -> Option<ForbiddenReason> {
    use ForbiddenReason as R;
    let rules: &[([u8; 4], u8, ForbiddenReason)] = &[
        ([0, 0, 0, 0], 8, R::Unspecified),
        ([10, 0, 0, 0], 8, R::Private),
        ([100, 64, 0, 0], 10, R::SharedAddressSpace),
        ([127, 0, 0, 0], 8, R::Loopback),
        ([169, 254, 0, 0], 16, R::LinkLocal),
        ([172, 16, 0, 0], 12, R::Private),
        ([192, 0, 0, 0], 24, R::Reserved),
        ([192, 0, 2, 0], 24, R::Documentation),
        ([192, 88, 99, 0], 24, R::Reserved),
        ([192, 168, 0, 0], 16, R::Private),
        ([198, 18, 0, 0], 15, R::Benchmarking),
        ([198, 51, 100, 0], 24, R::Documentation),
        ([203, 0, 113, 0], 24, R::Documentation),
        ([224, 0, 0, 0], 4, R::Multicast),
        ([255, 255, 255, 255], 32, R::Broadcast),
        ([240, 0, 0, 0], 4, R::Reserved),
    ];
    rules
        .iter()
        .find(|(net, p, _)| in_v4(ip, *net, *p))
        .map(|(_, _, r)| *r)
}

fn in_v6(ip: Ipv6Addr, net: [u16; 8], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    (u128::from(ip) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

fn embedded_v4(ip: Ipv6Addr) -> Ipv4Addr {
    Ipv4Addr::from((u128::from(ip) & 0xffff_ffff) as u32)
}

fn classify_v6(ip: Ipv6Addr) -> Option<ForbiddenReason> {
    use ForbiddenReason as R;
    if ip.is_unspecified() {
        return Some(R::Unspecified);
    }
    if ip.is_loopback() {
        return Some(R::Loopback);
    }
    // ::ffff:0:0/96 IPv4-mapped and 64:ff9b::/96 NAT64: judge the embedded IPv4 address.
    if in_v6(ip, [0, 0, 0, 0, 0, 0xffff, 0, 0], 96) || in_v6(ip, [0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96) {
        return classify_v4(embedded_v4(ip));
    }
    // 2002::/16 6to4: the IPv4 address sits in bits 16..48.
    if in_v6(ip, [0x2002, 0, 0, 0, 0, 0, 0, 0], 16) {
        let s = ip.segments();
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return classify_v4(v4);
    }
    let rules: &[([u16; 8], u8, ForbiddenReason)] = &[
        ([0, 0, 0, 0, 0, 0, 0, 0], 96, R::Reserved), // deprecated IPv4-compatible
        ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48, R::Private), // local-use NAT64
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 64, R::Reserved), // discard-only
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32, R::Tunnel), // Teredo
        ([0x2001, 0x10, 0, 0, 0, 0, 0, 0], 28, R::Tunnel), // ORCHID
        ([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28, R::Tunnel), // ORCHIDv2
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32, R::Documentation),
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, R::Documentation),
        ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7, R::Private), // unique local, includes fd00:ec2::254
        ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10, R::LinkLocal),
        ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10, R::Reserved), // site-local
        ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8, R::Multicast),
    ];
    rules
        .iter()
        .find(|(net, p, _)| in_v6(ip, *net, *p))
        .map(|(_, _, r)| *r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Option<ForbiddenReason> {
        s.parse::<IpAddr>().ok().and_then(classify)
    }

    #[test]
    fn public_addresses_pass() {
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "104.16.0.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert_eq!(c(s), None, "{s}");
        }
    }

    #[test]
    fn v4_blocks() {
        use ForbiddenReason as R;
        let cases = [
            ("0.0.0.0", R::Unspecified),
            ("127.0.0.1", R::Loopback),
            ("10.0.0.1", R::Private),
            ("172.31.255.255", R::Private),
            ("192.168.1.1", R::Private),
            ("169.254.169.254", R::LinkLocal),
            ("100.64.0.1", R::SharedAddressSpace),
            ("100.127.255.255", R::SharedAddressSpace),
            ("192.0.2.1", R::Documentation),
            ("198.18.0.1", R::Benchmarking),
            ("224.0.0.1", R::Multicast),
            ("255.255.255.255", R::Broadcast),
            ("250.1.1.1", R::Reserved),
        ];
        for (s, r) in cases {
            assert_eq!(c(s), Some(r), "{s}");
        }
        assert_eq!(c("172.32.0.1"), None);
        assert_eq!(c("100.128.0.1"), None);
    }

    #[test]
    fn v6_blocks() {
        use ForbiddenReason as R;
        let cases = [
            ("::", R::Unspecified),
            ("::1", R::Loopback),
            ("fd00:ec2::254", R::Private),
            ("fe80::1", R::LinkLocal),
            ("ff02::1", R::Multicast),
            ("2001:db8::1", R::Documentation),
            ("2001:0:4136:e378::1", R::Tunnel),
            ("::ffff:127.0.0.1", R::Loopback),
            ("::ffff:169.254.169.254", R::LinkLocal),
            ("64:ff9b::a9fe:a9fe", R::LinkLocal),
            ("2002:7f00:1::1", R::Loopback),
            ("2002:a9fe:a9fe::", R::LinkLocal),
        ];
        for (s, r) in cases {
            assert_eq!(c(s), Some(r), "{s}");
        }
        assert_eq!(c("::ffff:1.1.1.1"), None);
        assert_eq!(c("2002:0101:0101::1"), None);
    }
}

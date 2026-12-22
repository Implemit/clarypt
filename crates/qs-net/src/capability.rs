//! What the scanner can show for each TLS group and SSH key exchange method.
//!
//! A raw probe shows what a server *selected*. A completed handshake with a
//! real client shows the server *completes* key exchange with that method.
//! A method no engine here can complete is reported as "selected, not
//! confirmed", never as a pass. `docs/scanner-capabilities.md` is made from
//! [`markdown`] and a test keeps the two the same.

use clarypt_core::QuantumStatus;
use clarypt_core::ssh::{SSH_ALGORITHMS, SshKind};
use clarypt_core::tls::GROUPS;
use serde::Serialize;

use crate::ssh_confirm::confirmable_kex;

/// One TLS group.
#[derive(Debug, Clone, Serialize)]
pub struct TlsGroup {
    pub code: String,
    pub name: &'static str,
    pub status: QuantumStatus,
    pub pre_standard: bool,
    /// Probed one at a time with an empty key share; the server's choice is read.
    pub selected: bool,
    /// A full TLS 1.3 handshake with rustls (aws-lc-rs) can complete it.
    pub rustls: bool,
    /// The OpenSSL engine (scanner nodes and release builds, OpenSSL 3.5 or
    /// later) offers it. If the linked OpenSSL cannot, the result is "not
    /// confirmed".
    pub openssl: bool,
}

/// One SSH key exchange method.
#[derive(Debug, Clone, Serialize)]
pub struct SshKex {
    pub name: &'static str,
    pub status: QuantumStatus,
    pub pre_standard: bool,
    /// Read from the server's KEXINIT list.
    pub advertised: bool,
    /// A full key exchange with russh can complete it.
    pub russh: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Matrix {
    pub tls_groups: Vec<TlsGroup>,
    pub ssh_kex: Vec<SshKex>,
    /// Checks the scanner does not make; results never cover them.
    pub not_assessed: &'static [&'static str],
}

pub const NOT_ASSESSED: &[&str] = &[
    "The TLS handshake in QUIC and HTTP/3, including key exchange and certificates: clarypt scan --quic lists only the QUIC versions a server offers",
    "The leg from a CDN or load balancer to the origin server, unless the origin is scanned itself",
    "Client certificate requests made after the handshake, such as TLS 1.3 post-handshake auth or TLS 1.2 renegotiation for one URL path",
    "Post-quantum SSH host keys: none are standard yet; host keys are read and listed",
];

pub fn matrix() -> Matrix {
    Matrix {
        tls_groups: GROUPS
            .iter()
            .map(|g| TlsGroup {
                code: format!("0x{:04X}", g.code),
                name: g.name,
                status: g.status,
                pre_standard: g.draft,
                selected: true,
                rustls: clarypt_tls::confirmable(g.code),
                openssl: clarypt_tls::confirm::openssl_name(g.code).is_some(),
            })
            .collect(),
        ssh_kex: SSH_ALGORITHMS
            .iter()
            .filter(|a| a.kind == SshKind::Kex)
            .map(|a| SshKex {
                name: a.name,
                status: a.status,
                pre_standard: a.pre_standard,
                advertised: true,
                russh: confirmable_kex(a.name),
            })
            .collect(),
        not_assessed: NOT_ASSESSED,
    }
}

const fn status_word(s: QuantumStatus) -> &'static str {
    match s {
        QuantumStatus::Hybrid => "Hybrid post-quantum",
        QuantumStatus::QuantumResistant => "Post-quantum",
        QuantumStatus::QuantumVulnerable => "Quantum-vulnerable",
        QuantumStatus::QuantumWeakened => "Weakened",
        QuantumStatus::ClassicallyBroken => "Broken today",
        QuantumStatus::Unknown => "Unknown",
    }
}

const fn yes(b: bool) -> &'static str {
    if b { "Yes" } else { "No" }
}

/// The matrix as the Markdown page in `docs/scanner-capabilities.md`.
pub fn markdown() -> String {
    use std::fmt::Write as _;
    let m = matrix();
    let mut s = String::from(
        "# Scanner capabilities\n\n\
         Made by `clarypt capabilities --markdown`. Do not edit by hand.\n\n\
         A raw probe shows what a server **selected**. A finished handshake with a real client shows it \
         **completes** key exchange with that method. A method that is selected but that no engine here can \
         complete is reported as \"selected, not confirmed\", never as a pass. Anything not listed is \
         reported as untested.\n\n\
         ## TLS key exchange groups\n\n\
         Each group is offered alone in TLS 1.3 with an empty key share, so the server names its choice \
         without any key being made. Scanner nodes and release builds then complete it with rustls \
         (aws-lc-rs) or, for groups rustls lacks, OpenSSL 3.5 or later.\n\n\
         | Group | Code | Status | Selected | rustls completes | OpenSSL completes |\n\
         |---|---|---|---|---|---|\n",
    );
    for g in &m.tls_groups {
        let draft = if g.pre_standard { " (pre-standard)" } else { "" };
        let _ = writeln!(
            s,
            "| {}{} | {} | {} | {} | {} | {} |",
            g.name,
            draft,
            g.code,
            status_word(g.status),
            yes(g.selected),
            yes(g.rustls),
            yes(g.openssl)
        );
    }
    s.push_str(
        "\nTLS 1.2 and earlier: versions SSLv3 to TLS 1.2, every cipher suite and the server's order are \
         enumerated, and the certificate chain and key exchange parameters are read from the plaintext \
         handshake.\n\n\
         ## Client certificates (mutual TLS)\n\n\
         Every TLS scan checks whether the server asks for a client certificate during the handshake. \
         TLS 1.2 and earlier send the request in plaintext, so it is read from the suite enumeration with no \
         extra connection. TLS 1.3 encrypts it, so one extra handshake with rustls records it and sends no \
         certificate. The result names the TLS version, the address, the client signature schemes the server \
         accepts and the CA names it lists. A server that requests a certificate and accepts SHA-1 or MD5 \
         client signatures is a finding to fix now. rustls passes on only the schemes TLS 1.3 allows, so \
         SHA-1 and MD5 are read from TLS 1.2 and earlier only. A request with no post-quantum client \
         signature scheme is tracked as blocked, not as a fix: the ML-DSA codes for TLS (0x0904 to 0x0906) come from draft-ietf-tls-mldsa, which \
         is not a published RFC yet. A handshake that fails before the request would arrive is reported as \
         not tested, never as a pass.\n\n\
         ## SSH key exchange\n\n\
         The server's KEXINIT list is read for every method. A key exchange is then completed with russh \
         where it supports the method, checking the server's signature with an Ed25519 or ECDSA host key.\n\n\
         | Method | Status | Advertised | russh completes |\n\
         |---|---|---|---|\n",
    );
    for k in &m.ssh_kex {
        let draft = if k.pre_standard { " (pre-standard)" } else { "" };
        let _ = writeln!(
            s,
            "| `{}`{} | {} | {} | {} |",
            k.name,
            draft,
            status_word(k.status),
            yes(k.advertised),
            yes(k.russh)
        );
    }
    s.push_str("\n## Not assessed\n\n");
    for n in m.not_assessed {
        let _ = writeln!(s, "- {n}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_post_quantum_group_can_be_completed() {
        // A standard post-quantum or hybrid group must have an engine that
        // completes it; otherwise the product could only ever say "selected".
        for g in matrix().tls_groups {
            if matches!(g.status, QuantumStatus::Hybrid | QuantumStatus::QuantumResistant) && !g.pre_standard
            {
                assert!(g.rustls || g.openssl, "{} has no engine", g.name);
            }
        }
    }

    #[test]
    fn the_published_page_matches_the_code() {
        // include_str! makes Cargo track the page, so a build reused from another checkout (the
        // engine export builds in a new temporary folder each time) is rebuilt, not left reading
        // a folder that no longer exists.
        let page = include_str!("../../../docs/scanner-capabilities.md");
        assert!(
            page == markdown(),
            "docs/scanner-capabilities.md is out of date. Run: cargo run -p clarypt -- capabilities --markdown > docs/scanner-capabilities.md"
        );
    }
}

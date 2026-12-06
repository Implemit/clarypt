//! Second confirmation engine: OpenSSL (vendored build, `openssl` feature).
//!
//! rustls cannot complete some groups, for example SecP384r1MLKEM1024 and
//! the FFDHE groups. This engine offers exactly one group in a TLS 1.3
//! handshake. A server may only pick from the groups the client offered, so
//! a finished handshake proves the server completes key exchange with that
//! group. OpenSSL checks the CertificateVerify signature against the leaf
//! key during the handshake; trust in the certificate is a separate check.
//!
//! No application data is sent. The connection is closed right after the
//! handshake.

use std::pin::Pin;
use std::time::{Duration, Instant};

use clarypt_core::{NamedGroup, TlsVersion};
use openssl::ssl::{Ssl, SslContext, SslMethod, SslVerifyMode, SslVersion};
use tokio::io::AsyncWriteExt;
use tokio_openssl::SslStream;

use crate::confirm::{ConfirmError, Confirmation};
use crate::enumerate::Target;
use crate::starttls::upgrade;

/// OpenSSL's name for a group, where it has one.
fn openssl_name(code: u16) -> Option<&'static str> {
    let g = NamedGroup::by_code(code)?;
    Some(match g.name {
        "x25519" => "X25519",
        "x448" => "X448",
        "secp256r1" => "P-256",
        "secp384r1" => "P-384",
        "secp521r1" => "P-521",
        // Pre-standard drafts were never in OpenSSL.
        "X25519Kyber768Draft00" | "SecP256r1Kyber768Draft00" => return None,
        other => other,
    })
}

fn context(group: &str) -> Result<SslContext, openssl::error::ErrorStack> {
    let mut b = SslContext::builder(SslMethod::tls_client())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    b.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    b.set_groups_list(group)?;
    // Capture only: the chain is recorded and trust is checked elsewhere.
    b.set_verify(SslVerifyMode::NONE);
    Ok(b.build())
}

/// Groups this engine can try. A group can still fail at run time if the
/// linked OpenSSL lacks it; that reports as not confirmed, never as a pass.
pub fn confirmable_openssl(group: u16) -> bool {
    openssl_name(group).is_some_and(|n| context(n).is_ok())
}

/// Run a TLS 1.3 handshake with OpenSSL offering only `group`.
pub async fn confirm_group_openssl(t: &Target<'_>, group: u16) -> Result<Confirmation, ConfirmError> {
    let name = openssl_name(group).ok_or(ConfirmError::Unsupported(group))?;
    let ctx = context(name).map_err(|_| ConfirmError::Unsupported(group))?;
    let mut ssl = Ssl::new(&ctx).map_err(|e| ConfirmError::Openssl(e.to_string()))?;
    if let Some(sni) = &t.server_name {
        ssl.set_hostname(sni)
            .map_err(|e| ConfirmError::Openssl(e.to_string()))?;
    }

    let start = Instant::now();
    let (mut stream, addr) = clarypt_egress::connect_tcp(t.policy, t.host, t.port, t.limits.connect).await?;
    let handshake = async {
        if let Some(proto) = t.starttls {
            upgrade(&mut stream, proto).await?;
        }
        let mut tls = SslStream::new(ssl, stream).map_err(|e| ConfirmError::Openssl(e.to_string()))?;
        Pin::new(&mut tls)
            .connect()
            .await
            .map_err(|e| ConfirmError::Openssl(e.to_string()))?;
        Ok::<_, ConfirmError>(tls)
    };
    let mut tls = tokio::time::timeout(t.limits.exchange, handshake)
        .await
        .map_err(|_| ConfirmError::Timeout)??;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let s = tls.ssl();
    let version = match s.version_str() {
        "TLSv1.3" => Some(TlsVersion::Tls13),
        _ => None,
    };
    let cipher_suite = s.current_cipher().map(|c| u16::from_be_bytes(c.protocol_id()));
    let chain = s
        .peer_cert_chain()
        .map(|c| c.iter().filter_map(|x| x.to_der().ok()).collect())
        .unwrap_or_default();
    // Best effort close_notify; the evidence is already in hand.
    let _ = tokio::time::timeout(Duration::from_secs(1), tls.shutdown()).await;

    Ok(Confirmation {
        addr,
        version,
        cipher_suite,
        // Only one group was offered, so a finished TLS 1.3 handshake used it.
        group: (version == Some(TlsVersion::Tls13)).then_some(group),
        chain,
        signature_scheme: None,
        // OpenSSL aborts the handshake if CertificateVerify does not verify.
        signature_verified: Some(true),
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssl_covers_what_rustls_cannot() {
        assert!(confirmable_openssl(0x11ED)); // SecP384r1MLKEM1024
        assert!(confirmable_openssl(0x0100)); // ffdhe2048
        assert!(confirmable_openssl(0x0017)); // P-256
        assert!(!confirmable_openssl(0x6399)); // draft Kyber
    }
}

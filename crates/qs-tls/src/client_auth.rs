//! Client certificate requests (mutual TLS) on TLS 1.3.
//!
//! TLS 1.3 encrypts the CertificateRequest, so a raw probe cannot read it. This
//! module runs one rustls handshake whose client certificate resolver records what
//! the server asked for and then sends no certificate. A server that requires one
//! ends the handshake with certificate_required. The request was seen by then, so
//! that is evidence, not a failure.
//!
//! rustls passes on only the signature schemes TLS 1.3 allows for a client's
//! signature, so SHA-1, MD5 and RSA PKCS#1 entries in a TLS 1.3 request are not
//! seen. A TLS 1.3 client never signs with them. TLS 1.2 and earlier requests are
//! plaintext and are read whole by the raw prober (see [`crate::SuiteScan`]).
//!
//! Requests made later, after the handshake (TLS 1.3 post-handshake auth or TLS 1.2
//! renegotiation, for example for one URL path), are not seen.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{ALL_KX_GROUPS, default_provider};
use rustls::pki_types::ServerName;
use rustls::sign::CertifiedKey;
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Name;

use crate::confirm::{Capture, ConfirmError};
use crate::enumerate::Target;
use crate::starttls::upgrade;

/// Most CA names kept from one request. Some servers list hundreds.
pub const MAX_CA_NAMES: usize = 64;

/// What a server asked for in its CertificateRequest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertRequest {
    /// Signature schemes the server accepts for the client's signature, as rustls
    /// passed them on.
    pub signature_schemes: Vec<u16>,
    /// DER distinguished names from certificate_authorities, at most [`MAX_CA_NAMES`].
    pub authorities: Vec<Vec<u8>>,
    /// How many CA names the server sent, including any past [`MAX_CA_NAMES`].
    pub authority_count: usize,
    /// The request listed no scheme TLS 1.3 allows, so rustls stopped before
    /// reading the rest of it.
    pub no_usable_scheme: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuthProbe {
    pub addr: SocketAddr,
    /// `None`: the handshake finished and the server did not ask for a client certificate.
    pub request: Option<CertRequest>,
    /// Why the handshake ended early after the request was seen, if it did.
    pub note: Option<String>,
}

/// Records the request and sends no certificate.
#[derive(Debug, Default)]
struct Recorder {
    seen: Mutex<Option<CertRequest>>,
}

impl ResolvesClientCert for Recorder {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(CertRequest {
                signature_schemes: sigschemes.iter().map(|s| u16::from(*s)).collect(),
                authorities: root_hint_subjects
                    .iter()
                    .take(MAX_CA_NAMES)
                    .map(|n| n.to_vec())
                    .collect(),
                authority_count: root_hint_subjects.len(),
                no_usable_scheme: false,
            });
        }
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// Run one TLS 1.3 handshake and report whether the server asked for a client
/// certificate. An `Err` means the handshake failed before any request could be
/// seen, so client certificates are untested.
pub async fn probe_client_auth_tls13(t: &Target<'_>) -> Result<ClientAuthProbe, ConfirmError> {
    let provider = CryptoProvider {
        kx_groups: ALL_KX_GROUPS.to_vec(),
        ..default_provider()
    };
    let verifier = Capture::new(provider.signature_verification_algorithms);
    let recorder = Arc::new(Recorder::default());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(recorder.clone());

    let name = match &t.server_name {
        Some(n) => ServerName::try_from(n.clone()),
        None => ServerName::try_from(t.host.to_owned()),
    }
    .map_err(|_| ConfirmError::Config(rustls::Error::General("bad server name".into())))?;

    let (mut stream, addr) = clarypt_egress::connect_tcp(t.policy, t.host, t.port, t.limits.connect).await?;
    let connector = TlsConnector::from(Arc::new(config));
    let handshake = async {
        if let Some(proto) = t.starttls {
            upgrade(&mut stream, proto).await?;
        }
        connector
            .connect(name, stream)
            .await
            .map_err(ConfirmError::Handshake)
    };
    let outcome = tokio::time::timeout(t.limits.exchange, handshake)
        .await
        .map_err(|_| ConfirmError::Timeout)
        .and_then(|r| r);
    let seen = recorder.seen.lock().ok().and_then(|s| s.clone());

    match outcome {
        Ok(mut tls) => {
            // Best effort close_notify; the evidence is already in hand.
            let _ = tokio::time::timeout(Duration::from_secs(1), tls.shutdown()).await;
            Ok(ClientAuthProbe {
                addr,
                request: seen,
                note: None,
            })
        }
        Err(e) if seen.is_some() => Ok(ClientAuthProbe {
            addr,
            request: seen,
            note: Some(format!("handshake ended after the request: {e}")),
        }),
        Err(ConfirmError::Handshake(io)) if no_usable_scheme(&io) => Ok(ClientAuthProbe {
            addr,
            request: Some(CertRequest {
                no_usable_scheme: true,
                ..CertRequest::default()
            }),
            note: Some("the request lists no signature scheme TLS 1.3 allows".to_owned()),
        }),
        Err(e) => Err(e),
    }
}

fn no_usable_scheme(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| {
            matches!(
                r,
                rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoCertificateRequestSignatureSchemesInCommon
                )
            )
        })
}

/// A DER distinguished name as text, such as `CN=Example Client CA, O=Example`.
/// `None` when it does not parse.
pub fn distinguished_name_text(der: &[u8]) -> Option<String> {
    match X509Name::from_der(der) {
        Ok(([], name)) => Some(name.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorder_keeps_the_request_and_sends_no_certificate() {
        let r = Recorder::default();
        let names: Vec<&[u8]> = vec![&[0x30, 0x00]];
        let picked = r.resolve(
            &names,
            &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
            ],
        );
        assert!(picked.is_none());
        assert!(!r.has_certs());
        let seen = r.seen.lock().ok().and_then(|s| s.clone());
        assert_eq!(
            seen,
            Some(CertRequest {
                signature_schemes: vec![0x0403, 0x0804],
                authorities: vec![vec![0x30, 0x00]],
                authority_count: 1,
                no_usable_scheme: false,
            })
        );
    }

    #[test]
    fn names_read_as_text() {
        // SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String "Test CA" } } }
        let der = [
            0x30, 0x12, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x07, b'T', b'e', b's',
            b't', b' ', b'C', b'A',
        ];
        assert_eq!(distinguished_name_text(&der).as_deref(), Some("CN=Test CA"));
        assert_eq!(distinguished_name_text(&[0xFF, 0x01]), None);
    }
}

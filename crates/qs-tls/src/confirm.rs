//! Completed-handshake confirmation with rustls (aws-lc-rs).
//!
//! A HelloRetryRequest shows a server *selected* a group. This module runs a
//! real TLS 1.3 handshake offering only that group, which proves the server
//! can *complete* key exchange with it. The handshake signature is checked
//! against the presented certificate's key, which shows the server holds that
//! key; trust in the certificate is a separate check against a named store.
//!
//! No application data is sent. The connection is closed right after the
//! handshake.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clarypt_core::TlsVersion;
use clarypt_egress::EgressError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{ALL_KX_GROUPS, default_provider};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use crate::enumerate::Target;
use crate::starttls::{StarttlsError, upgrade};

/// ML-DSA signature schemes (draft-ietf-tls-mldsa). Offered so servers with ML-DSA
/// certificates still complete; signatures with them are recorded as not verified.
const MLDSA_SCHEMES: [u16; 3] = [0x0904, 0x0905, 0x0906];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    pub addr: SocketAddr,
    pub version: Option<TlsVersion>,
    pub cipher_suite: Option<u16>,
    /// The group the completed handshake used.
    pub group: Option<u16>,
    /// DER chain as presented, leaf first.
    #[serde(skip)]
    pub chain: Vec<Vec<u8>>,
    pub signature_scheme: Option<u16>,
    /// `Some(true)`: the handshake signature verifies with the leaf key.
    /// `None`: the scheme cannot be checked here (for example ML-DSA).
    pub signature_verified: Option<bool>,
    pub elapsed_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfirmError {
    /// rustls has no implementation of this group. Report "selected, not confirmed".
    #[error("group {0:#06x} cannot be confirmed with rustls")]
    Unsupported(u16),
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("handshake did not finish within the time limit")]
    Timeout,
    #[error("handshake failed: {0}")]
    Handshake(std::io::Error),
    #[error("TLS configuration: {0}")]
    Config(#[from] rustls::Error),
    #[error("STARTTLS: {0}")]
    Starttls(#[from] StarttlsError),
    #[error("OpenSSL: {0}")]
    Openssl(String),
}

/// OpenSSL's name for a group, where it has one. The OpenSSL engine (the
/// `openssl` feature, OpenSSL 3.5 or later) can try exactly these groups.
pub fn openssl_name(code: u16) -> Option<&'static str> {
    let g = clarypt_core::NamedGroup::by_code(code)?;
    Some(match g.name {
        "x25519" => "X25519",
        "x448" => "X448",
        "secp256r1" => "P-256",
        "secp384r1" => "P-384",
        "secp521r1" => "P-521",
        // Pre-standard drafts were never in OpenSSL. OpenSSL allows
        // secp224r1 and secp192r1 only up to TLS 1.2, and this engine runs
        // TLS 1.3, so it could never complete them.
        "X25519Kyber768Draft00" | "SecP256r1Kyber768Draft00" | "secp224r1" | "secp192r1" => return None,
        other => other,
    })
}

/// Groups this module can complete.
pub fn confirmable(group: u16) -> bool {
    kx_group(group).is_some()
}

fn kx_group(code: u16) -> Option<&'static dyn SupportedKxGroup> {
    ALL_KX_GROUPS
        .iter()
        .copied()
        .find(|g| u16::from(g.name()) == code)
}

/// Run a TLS 1.3 handshake offering only `group` and report what was negotiated.
pub async fn confirm_group(t: &Target<'_>, group: u16) -> Result<Confirmation, ConfirmError> {
    let kx = kx_group(group).ok_or(ConfirmError::Unsupported(group))?;
    let provider = CryptoProvider {
        kx_groups: vec![kx],
        ..default_provider()
    };
    let capture = Capture::new(provider.signature_verification_algorithms);
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();

    // rustls sends no SNI for an IP address, which matches the raw prober.
    let name = match &t.server_name {
        Some(n) => ServerName::try_from(n.clone()),
        None => ServerName::try_from(t.host.to_owned()),
    }
    .map_err(|_| ConfirmError::Config(rustls::Error::General("bad server name".into())))?;

    let start = Instant::now();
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
    let mut tls = tokio::time::timeout(t.limits.exchange, handshake)
        .await
        .map_err(|_| ConfirmError::Timeout)??;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (_, conn) = tls.get_ref();
    let version = conn
        .protocol_version()
        .and_then(|v| TlsVersion::from_wire(u16::from(v)));
    let cipher_suite = conn.negotiated_cipher_suite().map(|s| u16::from(s.suite()));
    let negotiated = conn.negotiated_key_exchange_group().map(|g| u16::from(g.name()));
    // Best effort close_notify; the evidence is already in hand.
    let _ = tokio::time::timeout(Duration::from_secs(1), tls.shutdown()).await;

    let seen = capture.seen.lock().map(|s| s.clone()).unwrap_or_default();
    Ok(Confirmation {
        addr,
        version,
        cipher_suite,
        group: negotiated,
        chain: seen.chain,
        signature_scheme: seen.scheme,
        signature_verified: seen.verified,
        elapsed_ms,
    })
}

#[derive(Debug, Clone, Default)]
struct Seen {
    chain: Vec<Vec<u8>>,
    scheme: Option<u16>,
    verified: Option<bool>,
}

/// Records the chain and checks the handshake signature, but accepts any
/// certificate: this connection carries no data and exists only to gather evidence.
#[derive(Debug)]
pub(crate) struct Capture {
    algs: WebPkiSupportedAlgorithms,
    seen: Mutex<Seen>,
}

impl Capture {
    pub(crate) fn new(algs: WebPkiSupportedAlgorithms) -> Arc<Self> {
        Arc::new(Self {
            algs,
            seen: Mutex::new(Seen::default()),
        })
    }

    fn record_signature(&self, scheme: SignatureScheme, verified: Option<bool>) {
        if let Ok(mut s) = self.seen.lock() {
            s.scheme = Some(u16::from(scheme));
            s.verified = verified;
        }
    }

    fn checkable(&self, scheme: SignatureScheme) -> bool {
        self.algs.supported_schemes().contains(&scheme)
    }
}

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut s) = self.seen.lock() {
            s.chain = std::iter::once(end_entity)
                .chain(intermediates)
                .map(|c| c.as_ref().to_vec())
                .collect();
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let verified = self
            .checkable(dss.scheme)
            .then(|| rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs).is_ok());
        self.record_signature(dss.scheme, verified);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let verified = self
            .checkable(dss.scheme)
            .then(|| rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs).is_ok());
        self.record_signature(dss.scheme, verified);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.algs.supported_schemes();
        schemes.extend(MLDSA_SCHEMES.map(SignatureScheme::from));
        schemes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_groups_are_confirmable() {
        assert!(confirmable(0x11EC)); // X25519MLKEM768
        assert!(confirmable(0x11EB)); // SecP256r1MLKEM768
        assert!(confirmable(0x0201)); // MLKEM768
        assert!(confirmable(0x001D)); // x25519
        assert!(!confirmable(0x6399)); // draft Kyber: selection only
        assert!(!confirmable(0x0100)); // ffdhe2048
    }
}

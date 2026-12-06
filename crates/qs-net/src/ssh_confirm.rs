//! Negotiated SSH key exchange, confirmed with a real client (russh).
//!
//! A KEXINIT name-list shows what a server *advertises*. This module runs a
//! full key exchange offering one method only, so a finished exchange proves
//! the server *completes* it. russh checks the server's signature over the
//! exchange hash before the exchange counts as done.
//!
//! The connection closes right after key exchange: no user authentication is
//! attempted and no channel is opened.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clarypt_core::ssh::{SshAlgorithm, SshKind};
use clarypt_core::{EvidenceState, QuantumStatus};
use clarypt_egress::{EgressError, Policy};
use russh::client::{self, Handler, Session};
use russh::keys::{Algorithm, EcdsaCurve, PublicKeyOrCertificate};
use russh::{Disconnect, kex};
use serde::{Deserialize, Serialize};

use crate::ssh::SshServer;

/// What the finished key exchange used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfirmation {
    pub addr: SocketAddr,
    pub kex: String,
    pub host_key: String,
    pub cipher: String,
    pub mac: String,
    pub strict_kex: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum SshConfirmError {
    /// russh has no implementation of this method. Report "advertised, not confirmed".
    #[error("{0} cannot be confirmed with russh")]
    Unsupported(String),
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("key exchange did not finish within the time limit")]
    Timeout,
    #[error("key exchange failed: {0}")]
    Ssh(String),
}

/// Key exchange methods this module can complete.
pub fn confirmable_kex(name: &str) -> bool {
    kex_name(name).is_some()
}

fn kex_name(name: &str) -> Option<kex::Name> {
    kex::ALL_KEX_ALGORITHMS
        .iter()
        .find(|n| n.as_ref() == name)
        .map(|n| **n)
}

/// Host key types offered. RSA is left out: verifying it needs the `rsa`
/// crate, which has an open advisory. Servers with only RSA keys report a
/// failed confirmation, never a pass.
const HOST_KEYS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
];

#[derive(Debug, Default, Clone)]
struct Seen {
    host_key: Option<String>,
    names: Option<(String, String, String, bool)>,
}

struct Capture(Arc<Mutex<Seen>>);

impl Handler for Capture {
    type Error = russh::Error;

    /// Any host key is accepted: this connection carries no data and only
    /// gathers evidence. Trust in the key is a separate question.
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let name = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.algorithm().to_string(),
            PublicKeyOrCertificate::Certificate(c) => c.algorithm().to_string(),
        };
        if let Ok(mut s) = self.0.lock() {
            s.host_key = Some(name);
        }
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut s) = self.0.lock() {
            s.names = Some((
                names.kex.as_ref().to_owned(),
                names.cipher.as_ref().to_owned(),
                names.server_mac.as_ref().to_owned(),
                names.strict_kex(),
            ));
        }
        Ok(())
    }
}

/// Run a key exchange offering only `method` and report what was negotiated.
pub async fn confirm_kex(
    policy: &Policy,
    host: &str,
    port: u16,
    method: &str,
    connect: Duration,
    exchange: Duration,
) -> Result<SshConfirmation, SshConfirmError> {
    let name = kex_name(method).ok_or_else(|| SshConfirmError::Unsupported(method.to_owned()))?;
    let config = client::Config {
        preferred: russh::Preferred {
            kex: Cow::Owned(vec![
                name,
                kex::EXTENSION_SUPPORT_AS_CLIENT,
                kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ]),
            key: Cow::Borrowed(HOST_KEYS),
            ..russh::Preferred::default()
        },
        inactivity_timeout: Some(exchange),
        ..client::Config::default()
    };
    let seen = Arc::new(Mutex::new(Seen::default()));

    let start = Instant::now();
    let (stream, addr) = clarypt_egress::connect_tcp(policy, host, port, connect).await?;
    let handle = tokio::time::timeout(
        exchange,
        client::connect_stream(Arc::new(config), stream, Capture(seen.clone())),
    )
    .await
    .map_err(|_| SshConfirmError::Timeout)?
    .map_err(|e| SshConfirmError::Ssh(e.to_string()))?;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    // Best effort; the evidence is already in hand.
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        handle.disconnect(Disconnect::ByApplication, "", "en"),
    )
    .await;

    let seen = seen.lock().map(|s| s.clone()).unwrap_or_default();
    let (kex, cipher, mac, strict_kex) = seen
        .names
        .ok_or_else(|| SshConfirmError::Ssh("no key exchange result".into()))?;
    Ok(SshConfirmation {
        addr,
        kex,
        host_key: seen.host_key.unwrap_or_default(),
        cipher,
        mac,
        strict_kex,
        elapsed_ms,
    })
}

/// Evidence for one advertised key exchange method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KexEvidence {
    pub name: String,
    /// `Offered` (advertised only) or `Completed`.
    pub state: EvidenceState,
    /// Why an advertised method is not `Completed`.
    pub note: Option<String>,
}

/// Methods worth a full key exchange: post-quantum ones, to prove them, and
/// broken ones, to show they are really accepted.
fn worth_confirming(name: &str) -> bool {
    matches!(
        SshAlgorithm::status_of(SshKind::Kex, name),
        QuantumStatus::Hybrid | QuantumStatus::QuantumResistant | QuantumStatus::ClassicallyBroken
    )
}

/// Run a key exchange for each post-quantum and broken method the server
/// advertised, against the same address the KEXINIT came from.
pub async fn confirm_ssh(
    policy: &Policy,
    server: &SshServer,
    connect: Duration,
    exchange: Duration,
    pause: Duration,
) -> Vec<KexEvidence> {
    let host = server.addr.ip().to_string();
    let mut out = Vec::new();
    for name in server.kexinit.kex.iter().filter(|n| worth_confirming(n)) {
        let mut ev = KexEvidence {
            name: name.clone(),
            state: EvidenceState::Offered,
            note: None,
        };
        if confirmable_kex(name) {
            match confirm_kex(policy, &host, server.addr.port(), name, connect, exchange).await {
                Ok(c) if &c.kex == name => ev.state = EvidenceState::Completed,
                Ok(c) => ev.note = Some(format!("key exchange completed with {}", c.kex)),
                Err(e) => ev.note = Some(e.to_string()),
            }
            tokio::time::sleep(pause).await;
        } else {
            ev.note = Some("no second engine for this method yet".to_owned());
        }
        out.push(ev);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_kex_is_confirmable() {
        assert!(confirmable_kex("mlkem768x25519-sha256"));
        assert!(confirmable_kex("curve25519-sha256"));
        assert!(!confirmable_kex("sntrup761x25519-sha512"));
        assert!(!confirmable_kex("ext-info-s"));
    }
}

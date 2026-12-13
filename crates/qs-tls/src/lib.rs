//! TLS probing for Clarypt.
//!
//! `client_hello` builds exactly the offer a probe needs, `server_response`
//! parses the answer under hard size limits, and `probe` runs one exchange
//! through `qs-egress`, after a `starttls` opening when the port needs one. `enumerate` finds versions and suites, `ske` reads
//! TLS 1.2 key-exchange parameters and `cert` reads certificates. Raw probes
//! show what a server *selected*; `confirm` completes a real handshake with
//! rustls to show it can *complete* key exchange with a group. `client_auth`
//! reads a TLS 1.3 server's encrypted request for a client certificate.

pub mod cert;
pub mod client_auth;
pub mod client_hello;
pub mod codec;
pub mod confirm;
#[cfg(feature = "openssl")]
pub mod confirm_openssl;
pub mod dane;
pub mod enumerate;
pub mod probe;
pub mod server_response;
pub mod ske;
pub mod starttls;
pub mod suites;
pub mod trust;

pub use cert::{CertError, CertSummary, KeyInfo, SignatureInfo, summarise};
pub use client_auth::{CertRequest, ClientAuthProbe, distinguished_name_text, probe_client_auth_tls13};
pub use client_hello::{BuildError, ClientHelloSpec};
pub use confirm::{ConfirmError, Confirmation, confirm_group, confirmable};
#[cfg(feature = "openssl")]
pub use confirm_openssl::{confirm_group_openssl, confirmable_openssl};
pub use dane::DaneMatch;
pub use enumerate::{
    AcceptedSuite, Answer, GroupOutcome, GroupResult, Preference, Refusal, SuiteScan, Target, VersionResult,
    VersionSupport, enumerate_suites, probe_groups, probe_versions,
};
pub use probe::{Limits, ProbeError, ProbeResult, probe, probe_with};
pub use server_response::{Alert, LegacyFlight, Parse, ServerHello, ServerResponse, parse_server_flight};
pub use ske::{KeyExchangeParams, ServerKeyExchange, parse_server_key_exchange};
pub use starttls::{Starttls, StarttlsError};
pub use trust::{MOZILLA_STORE, TrustOutcome, TrustResult};

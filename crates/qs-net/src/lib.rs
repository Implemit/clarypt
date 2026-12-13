//! Network probers and host scans for Clarypt.
//!
//! `scan` runs a full TLS leg through `clarypt-tls`, `ssh` reads SSH servers,
//! and `findings` turns evidence into findings with fixed, reviewed wording.
//! Every connection goes through `qs-egress`, and every parser of server
//! bytes has hard size limits and a fuzz target.

pub mod capability;
pub mod cbom;
pub mod discover;
pub mod dnssec;
pub mod findings;
pub mod http;
pub mod ike;
pub mod mail;
pub mod mtls;
pub mod oidc;
pub mod probe;
pub mod quic;
pub mod saml;
pub mod scan;
pub mod ssh;
pub mod ssh_confirm;
pub mod sweep;

pub use findings::{
    Finding, dnssec_findings, hsts_findings, ike_findings, legs_findings, mail_findings, oidc_findings,
    saml_findings, ssh_findings, tls_findings,
};
pub use http::{HstsCheck, HstsPolicy, HstsResult, check_hsts};
pub use ike::{IkeOptions, IkeReport, scan_ike};
pub use scan::{
    CertEvidence, ChainEvidence, GroupEvidence, IpFamily, TlsOptions, TlsReport, scan_tls, scan_tls_legs,
};
pub use ssh::{Identification, KexInit, SshDecodeError, SshProbeError, SshServer, probe_ssh};
pub use ssh_confirm::{
    KexEvidence, SshConfirmError, SshConfirmation, confirm_kex, confirm_ssh, confirmable_kex,
};

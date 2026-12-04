//! Network probers and host scans for Implemit QShift.
//!
//! `scan` runs a full TLS leg through `qshift-tls`, `ssh` reads SSH servers,
//! and `findings` turns evidence into findings with fixed, reviewed wording.
//! Every connection goes through `qs-egress`, and every parser of server
//! bytes has hard size limits and a fuzz target.

pub mod cbom;
pub mod discover;
pub mod findings;
pub mod mail;
pub mod scan;
pub mod ssh;
pub mod ssh_confirm;

pub use findings::{Finding, legs_findings, mail_findings, ssh_findings, tls_findings};
pub use scan::{
    CertEvidence, ChainEvidence, GroupEvidence, IpFamily, TlsOptions, TlsReport, scan_tls, scan_tls_legs,
};
pub use ssh::{Identification, KexInit, SshDecodeError, SshProbeError, SshServer, probe_ssh};
pub use ssh_confirm::{
    KexEvidence, SshConfirmError, SshConfirmation, confirm_kex, confirm_ssh, confirmable_kex,
};

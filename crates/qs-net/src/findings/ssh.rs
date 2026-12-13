use clarypt_core::ssh::{KEX_PSEUDO, SshAlgorithm, SshKind};
use clarypt_core::{EvidenceState, FindingClass, QuantumStatus, Severity};

use crate::ssh::SshServer;
use crate::ssh_confirm::KexEvidence;

use super::{Finding, finding};

use EvidenceState::Offered;
use FindingClass::{EcosystemBlocked, FixNow};

/// `confirmed` holds full key exchange results from `confirm_ssh`; pass an
/// empty slice when only the KEXINIT was read.
pub fn ssh_findings(s: &SshServer, confirmed: &[KexEvidence]) -> Vec<Finding> {
    let mut out = Vec::new();
    let k = &s.kexinit;
    let kex: Vec<&String> = k
        .kex
        .iter()
        .filter(|n| !KEX_PSEUDO.contains(&n.as_str()))
        .collect();
    let pq_kex = kex
        .iter()
        .any(|n| SshAlgorithm::status_of(SshKind::Kex, n) == QuantumStatus::Hybrid);
    if !pq_kex {
        out.push(finding(
            "ssh.kex.no-pq",
            Severity::High,
            FixNow,
            Offered,
            "SSH sessions could be read later by a quantum computer",
            kex.iter().map(|n| (*n).clone()).collect(),
            "Upgrade to OpenSSH 9.9 or later and allow mlkem768x25519-sha256.",
        ));
    } else {
        let pq: Vec<&KexEvidence> = confirmed
            .iter()
            .filter(|e| SshAlgorithm::status_of(SshKind::Kex, &e.name) == QuantumStatus::Hybrid)
            .collect();
        if !pq.is_empty() && !pq.iter().any(|e| e.state == EvidenceState::Completed) {
            out.push(finding(
                "ssh.kex.pq-unconfirmed",
                Severity::Info,
                FixNow,
                Offered,
                "Post-quantum SSH offered but not confirmed",
                pq.iter()
                    .map(|e| format!("{}: {}", e.name, e.note.as_deref().unwrap_or("not confirmed")))
                    .collect(),
                "No action needed if the method is intended. A full key exchange check will run when a second engine supports it.",
            ));
        }
    }
    let broken = |kind: SshKind, names: &[String]| -> Vec<String> {
        names
            .iter()
            .filter(|n| SshAlgorithm::status_of(kind, n) == QuantumStatus::ClassicallyBroken)
            .cloned()
            .collect()
    };
    let checks = [
        (
            "ssh.kex.broken",
            SshKind::Kex,
            &k.kex,
            "SSH sets up sessions with broken methods",
            "Remove diffie-hellman-group1-sha1, group14-sha1 and group-exchange-sha1.",
        ),
        (
            "ssh.hostkey.broken",
            SshKind::HostKey,
            &k.host_key,
            "SSH server proves its identity with broken signatures",
            "Remove ssh-rsa and ssh-dss. Keep rsa-sha2-256, rsa-sha2-512 and ssh-ed25519.",
        ),
        (
            "ssh.cipher.broken",
            SshKind::Cipher,
            &k.ciphers_s2c,
            "SSH allows encryption that can be broken today",
            "Remove 3des-cbc, blowfish-cbc, cast128-cbc, arcfour and none.",
        ),
        (
            "ssh.mac.broken",
            SshKind::Mac,
            &k.macs_s2c,
            "SSH checks messages with broken MD5",
            "Remove hmac-md5 MACs.",
        ),
    ];
    for (control, kind, names, title, fix) in checks {
        let items = broken(kind, names);
        if !items.is_empty() {
            // A broken key exchange that completed is stronger evidence than one advertised.
            let completed = kind == SshKind::Kex
                && confirmed
                    .iter()
                    .any(|e| e.state == EvidenceState::Completed && items.contains(&e.name));
            let evidence = if completed {
                EvidenceState::Completed
            } else {
                Offered
            };
            out.push(finding(
                control,
                Severity::Medium,
                FixNow,
                evidence,
                title,
                items,
                fix,
            ));
        }
    }
    if !k.strict_kex() {
        out.push(finding(
            "ssh.kex.no-strict",
            Severity::Low,
            FixNow,
            Offered,
            "SSH is open to the Terrapin attack",
            Vec::new(),
            "Upgrade to OpenSSH 9.6 or later.",
        ));
    }
    if s.ident.protocol == "1.99" {
        out.push(finding(
            "ssh.protocol.v1",
            Severity::High,
            FixNow,
            Offered,
            "Server accepts SSH version 1, which is broken",
            vec![s.ident.software.clone()],
            "Turn off SSH protocol 1.",
        ));
    }
    let host_keys: Vec<String> = k
        .host_key
        .iter()
        .filter(|n| SshAlgorithm::status_of(SshKind::HostKey, n) == QuantumStatus::QuantumVulnerable)
        .cloned()
        .collect();
    if !host_keys.is_empty() {
        out.push(finding(
            "ssh.hostkey.quantum-vulnerable",
            Severity::Low,
            EcosystemBlocked,
            Offered,
            "SSH host keys can be broken by a quantum computer",
            host_keys,
            "Track only. SSH has no standard post-quantum host key yet.",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{Identification, KexInit};

    fn ssh(kex: &[&str], host_key: &[&str]) -> SshServer {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect();
        SshServer {
            addr: ([192, 0, 2, 1], 22).into(),
            ident: Identification {
                protocol: "2.0".into(),
                software: "OpenSSH_9.0".into(),
                comments: None,
                pre_banner_lines: 0,
            },
            kexinit: KexInit {
                kex: v(kex),
                host_key: v(host_key),
                ciphers_c2s: v(&["aes256-ctr"]),
                ciphers_s2c: v(&["aes256-ctr"]),
                macs_c2s: v(&["hmac-sha2-256"]),
                macs_s2c: v(&["hmac-sha2-256"]),
                compression_c2s: v(&["none"]),
                compression_s2c: v(&["none"]),
                first_kex_follows: false,
            },
        }
    }

    #[test]
    fn ssh_without_pq_is_high() {
        let f = ssh_findings(
            &ssh(
                &["curve25519-sha256", "diffie-hellman-group14-sha1"],
                &["ssh-rsa", "ssh-ed25519"],
            ),
            &[],
        );
        let controls: Vec<&str> = f.iter().map(|f| f.control).collect();
        assert!(controls.contains(&"ssh.kex.no-pq"));
        assert!(controls.contains(&"ssh.kex.broken"));
        assert!(controls.contains(&"ssh.hostkey.broken"));
        assert!(controls.contains(&"ssh.kex.no-strict"));
        assert!(
            f.iter()
                .any(|f| f.control == "ssh.hostkey.quantum-vulnerable" && f.class == EcosystemBlocked)
        );
    }

    #[test]
    fn ssh_with_mlkem_has_no_pq_finding() {
        let f = ssh_findings(
            &ssh(
                &[
                    "mlkem768x25519-sha256",
                    "curve25519-sha256",
                    "kex-strict-s-v00@openssh.com",
                ],
                &["ssh-ed25519"],
            ),
            &[],
        );
        assert!(
            !f.iter()
                .any(|f| f.control == "ssh.kex.no-pq" || f.control == "ssh.kex.no-strict")
        );
    }

    #[test]
    fn ssh_confirmation_changes_evidence() {
        let s = ssh(
            &[
                "mlkem768x25519-sha256",
                "diffie-hellman-group14-sha1",
                "kex-strict-s-v00@openssh.com",
            ],
            &["ssh-ed25519"],
        );
        let ev = |name: &str, state, note: Option<&str>| KexEvidence {
            name: name.into(),
            state,
            note: note.map(str::to_owned),
        };
        let done = [
            ev("mlkem768x25519-sha256", EvidenceState::Completed, None),
            ev("diffie-hellman-group14-sha1", EvidenceState::Completed, None),
        ];
        let f = ssh_findings(&s, &done);
        assert!(!f.iter().any(|f| f.control == "ssh.kex.pq-unconfirmed"));
        assert!(
            f.iter()
                .any(|f| f.control == "ssh.kex.broken" && f.evidence == EvidenceState::Completed)
        );

        let failed = [ev(
            "mlkem768x25519-sha256",
            EvidenceState::Offered,
            Some("key exchange failed: timeout"),
        )];
        let f = ssh_findings(&s, &failed);
        assert!(f.iter().any(|f| f.control == "ssh.kex.pq-unconfirmed"));
        assert!(
            f.iter()
                .any(|f| f.control == "ssh.kex.broken" && f.evidence == EvidenceState::Offered)
        );
    }
}

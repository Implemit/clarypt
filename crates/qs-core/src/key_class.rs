//! Which of NIST's transition dates a finding's algorithms fall under.
//!
//! NIST's timelines of 30 December 2026 give RSA, finite-field Diffie-Hellman
//! and curves of 384 bits or more a year longer than smaller curves. A finding
//! names its algorithms in its title and items, in the words of whatever read
//! them (`EC P-256`, `ecdsa-sha2-nistp256`, `ECC_NIST_P256`, `ECP-256`), so
//! this module reads those names. `docs/frameworks.md` has the reasoning.

/// Classes of quantum-vulnerable algorithm, soonest date first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyClass {
    /// DSA signatures, RSA and finite-field Diffie-Hellman under 2048 bits, and P-192.
    NotAllowed,
    /// Elliptic curves other than P-384, P-521 and Ed448. NIST names the curves
    /// under 384 bits and the binary ones. X25519, X448, secp256k1 and the
    /// brainpool curves are not in its table; the US joint statement of the same
    /// day asks for a quick move off every prime curve except P-384 and P-521.
    SmallCurve,
    /// RSA, finite-field Diffie-Hellman, P-384, P-521 and Ed448.
    Larger,
}

/// The class with the soonest date among the algorithms a finding names, or
/// `None` when it names none.
pub fn of_finding(control: &str, title: &str, items: &[String]) -> Option<KeyClass> {
    // Library findings list package names, which can hold an algorithm's name
    // without saying which algorithms are used.
    if control.contains(".library.") {
        return None;
    }
    // Certificate and file findings name the certificate or path first, so only
    // what follows the colon is an algorithm.
    let named_first = control.starts_with("tls.cert.") || control.starts_with("host.");
    let title = title.rsplit_once(": ").map(|(_, names)| names);
    title
        .into_iter()
        .chain(
            items
                .iter()
                .map(String::as_str)
                .filter(|i| !named_first || i.contains(": ")),
        )
        .filter_map(of_text)
        .min()
}

/// The class with the soonest date among the algorithms in one line of text.
fn of_text(text: &str) -> Option<KeyClass> {
    let text = text.rsplit_once(": ").map_or(text, |(_, rest)| rest);
    let text = text.rsplit_once('=').map_or(text, |(_, rest)| rest);
    let kept: Vec<&str> = text.split_whitespace().filter(|w| !is_place(w)).collect();
    kept.join(" ").split(',').filter_map(of_name).min()
}

/// A file path or a `file:line`, whose words say nothing about the algorithm.
fn is_place(word: &str) -> bool {
    word.contains(['/', '\\'])
        || word
            .rsplit_once(':')
            .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a key size NIST no longer allows follows an RSA or Diffie-Hellman name.
fn too_small(word: &str, after: &str) -> bool {
    // The size can be in the same word (`rsa1024`). `RSASHA256` holds a hash size.
    let same = ["rsa", "ffdhe"].iter().find_map(|name| word.strip_prefix(name));
    same.filter(|bits| !bits.is_empty())
        .unwrap_or(after)
        .parse()
        .is_ok_and(|n: u32| (256..2048).contains(&n))
}

/// The class of one algorithm name.
fn of_name(name: &str) -> Option<KeyClass> {
    use KeyClass::{Larger, NotAllowed, SmallCurve};
    let name = name.to_ascii_lowercase();
    let words: Vec<&str> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let mut found = Vec::new();
    let mut curve = false;
    for (i, w) in words.iter().enumerate() {
        let before = i
            .checked_sub(1)
            .and_then(|i| words.get(i))
            .copied()
            .unwrap_or_default();
        let after = words.get(i + 1).copied().unwrap_or_default();
        // A hybrid group's name holds its classical half: X25519MLKEM768.
        if ["mlkem", "kyber", "sntrup"].iter().any(|pq| w.contains(pq)) {
            continue;
        }
        let class = match (*w, after) {
            ("p192" | "nistp192" | "prime192v1" | "secp192r1", _) | ("p" | "ecp", "192") => Some(NotAllowed),
            ("p384" | "p521" | "nistp384" | "nistp521" | "secp384r1" | "secp521r1", _)
            | ("ed448" | "ecdsap384sha384", _)
            | ("p" | "ecp", "384" | "521") => Some(Larger),
            ("x25519" | "x448" | "curve25519" | "curve448" | "ed25519" | "edwards25519", _)
            | ("p224" | "p256" | "p256k1" | "nistp256" | "prime256v1", _)
            | ("sm2" | "sm2sm3" | "gost" | "gost12" | "ecdsap256sha256", _)
            | ("p" | "ecp", "224" | "256")
            | ("k" | "b", "233" | "283" | "409" | "571") => Some(SmallCurve),
            (w, _) if ["secp", "sect", "brainpool"].iter().any(|c| w.starts_with(c)) => Some(SmallCurve),
            _ => None,
        };
        if class.is_some() {
            curve = true;
            found.extend(class);
        } else if w.starts_with("rsa") || w.starts_with("ffdhe") || matches!(*w, "modp" | "dh" | "diffie") {
            found.push(if too_small(w, after) { NotAllowed } else { Larger });
        } else if matches!(*w, "dsa" | "dss") && !matches!(before, "ml" | "slh" | "ec") {
            found.push(NotAllowed);
        }
    }
    // An elliptic curve that isn't named: most are P-256 or X25519.
    if !curve
        && words
            .iter()
            .any(|w| matches!(*w, "ec" | "ecc" | "ecdsa" | "ecdh" | "ecdhe" | "eddsa" | "okp"))
    {
        found.push(SmallCurve);
    }
    found.into_iter().min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use KeyClass::{Larger, NotAllowed, SmallCurve};

    #[test]
    fn every_scanner_name_is_read() {
        for (name, class) in [
            ("P-256", Some(SmallCurve)),
            ("ECDSA P-256", Some(SmallCurve)),
            ("EC-P-256", Some(SmallCurve)),
            ("EC P-256", Some(SmallCurve)),
            ("ECC_NIST_P256", Some(SmallCurve)),
            ("ECDSA_P256", Some(SmallCurve)),
            ("secp256r1", Some(SmallCurve)),
            ("ECP-256", Some(SmallCurve)),
            ("ecdh-sha2-nistp256", Some(SmallCurve)),
            ("ecdsa_secp256r1_sha256", Some(SmallCurve)),
            ("ECDSAP256SHA256 (13)", Some(SmallCurve)),
            ("ECDSA P-224", Some(SmallCurve)),
            ("ECDSA secp256k1", Some(SmallCurve)),
            ("ECDSA brainpoolP384r1", Some(SmallCurve)),
            ("ECDSA K-571", Some(SmallCurve)),
            ("Ed25519", Some(SmallCurve)),
            ("ssh-ed25519", Some(SmallCurve)),
            ("ED25519 (15)", Some(SmallCurve)),
            ("x25519", Some(SmallCurve)),
            ("x448", Some(SmallCurve)),
            ("curve25519-sha256@libssh.org", Some(SmallCurve)),
            ("ECDSA", Some(SmallCurve)),
            ("EC unknown curve", Some(SmallCurve)),
            ("ECDSA P-384", Some(Larger)),
            ("EC_secp384r1", Some(Larger)),
            ("ECP-521", Some(Larger)),
            ("ecdsa-sha2-nistp521", Some(Larger)),
            ("ECDSAP384SHA384 (14)", Some(Larger)),
            ("Ed448", Some(Larger)),
            ("ED448 (16)", Some(Larger)),
            ("RSA-2048", Some(Larger)),
            ("RSA_4096", Some(Larger)),
            ("RSASHA256 (8)", Some(Larger)),
            ("rsa-sha2-512", Some(Larger)),
            ("rsa_pss_rsae_sha256", Some(Larger)),
            ("ffdhe2048", Some(Larger)),
            ("MODP-3072", Some(Larger)),
            ("diffie-hellman-group14-sha256", Some(Larger)),
            ("RSA-1024", Some(NotAllowed)),
            ("RSA 2048", Some(Larger)),
            ("rsa1024", Some(NotAllowed)),
            ("RSASHA1 (5)", Some(Larger)),
            ("MODP-1536", Some(NotAllowed)),
            ("ECDSA P-192", Some(NotAllowed)),
            ("secp192r1", Some(NotAllowed)),
            ("DSA", Some(NotAllowed)),
            ("ssh-dss", Some(NotAllowed)),
            ("ML-DSA-65", None),
            ("SLH-DSA-SHA2-128s", None),
            ("ML-KEM-768", None),
            ("X25519MLKEM768", None),
            ("SecP256r1MLKEM768", None),
            ("X25519Kyber768Draft00", None),
            ("mlkem768x25519-sha256", None),
            ("mlkem768nistp256-sha256", None),
            ("sntrup761x25519-sha512@openssh.com", None),
            ("AES-256", None),
        ] {
            assert_eq!(of_text(name), class, "{name}");
        }
    }

    #[test]
    fn a_finding_takes_its_soonest_algorithm() {
        let of = |control: &str, title: &str, items: &[&str]| {
            let items: Vec<String> = items.iter().map(|i| (*i).to_owned()).collect();
            of_finding(control, title, &items)
        };
        let kex = "Traffic could be read later by a quantum computer";
        assert_eq!(
            of("tls.kex.no-pq", kex, &["secp384r1", "x25519"]),
            Some(SmallCurve)
        );
        assert_eq!(
            of("tls.kex.no-pq", kex, &["secp384r1", "ffdhe2048"]),
            Some(Larger)
        );
        assert_eq!(of("tls.kex.no-pq", &format!("{kex}: TLS 1.3 is off"), &[]), None);
        assert_eq!(
            of("azure.frontdoor.no-pq", kex, &["Groups P-384, P-256"]),
            Some(SmallCurve)
        );
        let cert = "Certificate key can be broken by a quantum computer: ";
        assert_eq!(
            of(
                "tls.cert.quantum-vulnerable",
                &format!("{cert}RSA-2048"),
                &["CN=a.test: RSA-2048"]
            ),
            Some(Larger)
        );
        assert_eq!(
            of(
                "tls.cert.quantum-vulnerable",
                &format!("{cert}RSA-2048"),
                &["CN=a.test: RSA-2048", "CN=a.test: ECDSA P-256 (IPv6 only)"]
            ),
            Some(SmallCurve)
        );
        assert_eq!(
            of("aws.acm.quantum-vulnerable", &format!("{cert}EC-P-384"), &[]),
            Some(Larger)
        );
    }

    #[test]
    fn names_of_places_say_nothing() {
        let one = |control: &str, title: &str, item: &str| of_finding(control, title, &[item.to_owned()]);
        // Saved before items named the algorithm.
        assert_eq!(
            one(
                "tls.cert.quantum-vulnerable",
                "Certificate key can be broken by a quantum computer: RSA-2048",
                "ed25519.example.com"
            ),
            Some(Larger)
        );
        assert_eq!(
            one(
                "host.cert.quantum-vulnerable",
                "Certificates",
                "/etc/ec/x25519.pem"
            ),
            None
        );
        assert_eq!(
            one(
                "host.cert.quantum-vulnerable",
                "Certificates",
                "/etc/ec/x25519.pem: RSA-2048"
            ),
            Some(Larger)
        );
        assert_eq!(
            one(
                "code.signature.quantum-vulnerable",
                "Code",
                "src/ec/ed25519.rs:12 RSA"
            ),
            Some(Larger)
        );
        assert_eq!(
            one(
                "saml.keys.quantum-vulnerable",
                "Keys",
                "https://dsa.test/ec IdP (signing): RSA-2048"
            ),
            Some(Larger)
        );
        assert_eq!(
            one(
                "code.library.no-pq",
                "Encryption libraries with no post-quantum version: node-rsa",
                "a node-rsa"
            ),
            None
        );
    }
}

//! Algorithm names as code writes them ("SHA1withRSA", "des-ede3-cbc",
//! "prime256v1") turned into the names the CBOM uses.
//!
//! Only algorithms that need replacing, or that show post-quantum work, are
//! named. Strong symmetric ciphers and SHA-2 hashes are left out: they need no
//! change, and a key size the code does not show would make any level a guess.

/// What the call around a name does, so a bare "EC" or curve name can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    KeyPair,
    Signature,
    Cipher,
    Hash,
    Mac,
    KeyAgree,
}

impl Context {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "keypair" => Self::KeyPair,
            "signature" => Self::Signature,
            "cipher" => Self::Cipher,
            "hash" => Self::Hash,
            "mac" => Self::Mac,
            "key-agree" => Self::KeyAgree,
            _ => return None,
        })
    }
}

/// A CBOM algorithm: name, CycloneDX primitive and NIST quantum security level
/// (0 for anything a quantum computer or classical attack breaks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alg {
    pub name: &'static str,
    pub primitive: &'static str,
    pub level: u8,
}

const fn alg(name: &'static str, primitive: &'static str, level: u8) -> Alg {
    Alg {
        name,
        primitive,
        level,
    }
}

/// Look up a fixed algorithm by its CBOM name, as rule metadata gives it.
pub fn fixed(name: &str) -> Option<Alg> {
    FIXED.iter().copied().find(|a| a.name == name)
}

const FIXED: [Alg; 27] = [
    alg("RSA", "pke", 0),
    alg("DSA", "signature", 0),
    alg("EC", "signature", 0),
    alg("ECDSA", "signature", 0),
    alg("ECDH", "key-agree", 0),
    alg("DH", "key-agree", 0),
    alg("X25519", "key-agree", 0),
    alg("X448", "key-agree", 0),
    alg("Ed25519", "signature", 0),
    alg("Ed448", "signature", 0),
    alg("MD2", "hash", 0),
    alg("MD4", "hash", 0),
    alg("MD5", "hash", 0),
    alg("SHA-1", "hash", 0),
    alg("DES", "block-cipher", 0),
    alg("3DES", "block-cipher", 0),
    alg("RC2", "block-cipher", 0),
    alg("RC4", "stream-cipher", 0),
    alg("Blowfish", "block-cipher", 0),
    alg("ML-KEM-512", "kem", 1),
    alg("ML-KEM-768", "kem", 3),
    alg("ML-KEM-1024", "kem", 5),
    alg("X25519MLKEM768", "kem", 3),
    alg("ML-DSA-44", "signature", 2),
    alg("ML-DSA-65", "signature", 3),
    alg("ML-DSA-87", "signature", 5),
    alg("SLH-DSA", "signature", 1),
];

fn named(name: &str) -> Alg {
    // Every name passed here is in FIXED; the fallback only keeps this total.
    fixed(name).unwrap_or(alg("RSA", "pke", 0))
}

fn push(out: &mut Vec<Alg>, name: &str) {
    let a = named(name);
    if !out.contains(&a) {
        out.push(a);
    }
}

/// The algorithms a name written in code stands for. "SHA1withRSA" is two.
pub fn read(raw: &str, ctx: Context) -> Vec<Alg> {
    let n: String = raw
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '@'))
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let mut out = Vec::new();
    let has = |s: &str| n.contains(s);

    // Post-quantum first: their names contain DSA and KEM.
    if has("X25519MLKEM768") {
        push(&mut out, "X25519MLKEM768");
    } else if has("MLKEM") || has("KYBER") {
        push(
            &mut out,
            if has("1024") {
                "ML-KEM-1024"
            } else if has("512") {
                "ML-KEM-512"
            } else {
                "ML-KEM-768"
            },
        );
    }
    if has("MLDSA") || has("DILITHIUM") {
        push(
            &mut out,
            if has("87") {
                "ML-DSA-87"
            } else if has("44") {
                "ML-DSA-44"
            } else {
                "ML-DSA-65"
            },
        );
    }
    if has("SLHDSA") || has("SPHINCS") {
        push(&mut out, "SLH-DSA");
    }
    let pq = !out.is_empty();

    // Hashes, including the hash half of a signature or MAC name.
    for h in ["MD2", "MD4", "MD5"] {
        if has(h) {
            push(&mut out, h);
        }
    }
    if (has("SHA1") && !has("SHA12")) || n == "SHA" {
        push(&mut out, "SHA-1");
    }

    // Ciphers.
    if has("DESEDE") || has("3DES") || has("TRIPLEDES") || has("DES3") || has("DESEDE3") {
        push(&mut out, "3DES");
    } else if (has("DES") && !has("DESC")) || n == "DES" {
        push(&mut out, "DES");
    }
    if has("RC4") || has("ARCFOUR") {
        push(&mut out, "RC4");
    }
    if has("RC2") {
        push(&mut out, "RC2");
    }
    if has("BLOWFISH") {
        push(&mut out, "Blowfish");
    }

    // Public-key algorithms.
    if !pq {
        if has("ED25519") || has("EDDSA") {
            push(&mut out, "Ed25519");
        } else if has("X25519") {
            push(&mut out, "X25519");
        }
        if has("ED448") {
            push(&mut out, "Ed448");
        } else if has("X448") {
            push(&mut out, "X448");
        }
        if has("ECDSA") {
            push(&mut out, "ECDSA");
        } else if has("ECDH") {
            push(&mut out, "ECDH");
        } else if has("DSA") && !has("EDDSA") {
            push(&mut out, "DSA");
        }
        if has("RSA") {
            push(&mut out, "RSA");
        }
        if n == "DH" || has("DIFFIEHELLMAN") || has("MODP") || n == "DHE" {
            push(&mut out, "DH");
        }
        let curve = [
            "PRIME256V1",
            "SECP256",
            "SECP384",
            "SECP521",
            "SECP224",
            "PRIME192",
        ]
        .iter()
        .any(|c| has(c))
            || matches!(n.as_str(), "P256" | "P384" | "P521" | "P224");
        if n == "EC" || curve {
            push(
                &mut out,
                match ctx {
                    Context::KeyAgree => "ECDH",
                    Context::Signature => "ECDSA",
                    _ => "EC",
                },
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(raw: &str, ctx: Context) -> Vec<&'static str> {
        read(raw, ctx).iter().map(|a| a.name).collect()
    }

    #[test]
    fn names_written_in_code_are_read() {
        use Context::*;
        for (raw, ctx, want) in [
            ("\"RSA\"", KeyPair, vec!["RSA"]),
            ("\"SHA1withRSA\"", Signature, vec!["SHA-1", "RSA"]),
            ("\"SHA256withECDSA\"", Signature, vec!["ECDSA"]),
            ("\"EC\"", KeyPair, vec!["EC"]),
            ("'prime256v1'", KeyAgree, vec!["ECDH"]),
            ("\"des-ede3-cbc\"", Cipher, vec!["3DES"]),
            ("\"DESede/CBC/PKCS5Padding\"", Cipher, vec!["3DES"]),
            ("\"DES/ECB/NoPadding\"", Cipher, vec!["DES"]),
            ("\"AES/GCM/NoPadding\"", Cipher, vec![]),
            ("'md5'", Hash, vec!["MD5"]),
            ("\"HmacSHA1\"", Mac, vec!["SHA-1"]),
            ("\"SHA-256\"", Hash, vec![]),
            ("\"SHA-512\"", Hash, vec![]),
            ("\"rc4\"", Cipher, vec!["RC4"]),
            ("\"DiffieHellman\"", KeyAgree, vec!["DH"]),
            ("\"X25519\"", KeyAgree, vec!["X25519"]),
            ("'ed25519'", KeyPair, vec!["Ed25519"]),
            ("\"ML-KEM-768\"", KeyPair, vec!["ML-KEM-768"]),
            ("\"ML-DSA-87\"", Signature, vec!["ML-DSA-87"]),
            ("\"X25519MLKEM768\"", KeyAgree, vec!["X25519MLKEM768"]),
            ("\"RSA-OAEP\"", KeyPair, vec!["RSA"]),
            ("\"RSASSA-PKCS1-v1_5\"", KeyPair, vec!["RSA"]),
            ("\"ECDH\"", KeyPair, vec!["ECDH"]),
            ("\"AES\"", Cipher, vec![]),
            ("\"EdDSA\"", Signature, vec!["Ed25519"]),
        ] {
            assert_eq!(names(raw, ctx), want, "{raw}");
        }
    }

    #[test]
    fn every_fixed_name_is_found() {
        for a in FIXED {
            assert_eq!(fixed(a.name), Some(a));
        }
    }
}

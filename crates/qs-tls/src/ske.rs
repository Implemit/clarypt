//! ServerKeyExchange (TLS 1.2 and earlier, RFC 5246 section 7.4.3 and RFC 8422).
//!
//! It carries the server's ephemeral key-exchange parameters in plaintext:
//! the ECDHE curve, the DHE prime size or the export RSA key size, plus the
//! handshake signature scheme on TLS 1.2. These are the facts the scanner
//! needs; the key material itself is only measured, never kept.

use clarypt_core::{Auth, CipherSuite, Kex, TlsVersion};
use serde::{Deserialize, Serialize};

use crate::codec::{DecodeError, Reader};

/// The `named_curve` curve type. Explicit curves (1, 2) are reported as such.
const NAMED_CURVE: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeyExchangeParams {
    Ecdhe {
        /// Named group code, or `None` for explicit curve parameters.
        group: Option<u16>,
        point_len: usize,
    },
    Dhe {
        /// Bit length of the prime `p`.
        prime_bits: usize,
        generator: Vec<u8>,
        public_len: usize,
    },
    /// Temporary RSA key sent with export suites.
    RsaExport { modulus_bits: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerKeyExchange {
    pub params: KeyExchangeParams,
    /// TLS 1.2 SignatureScheme. `None` before TLS 1.2, where the scheme is implied.
    pub signature_scheme: Option<u16>,
    /// `false` for anonymous suites, which send no signature.
    pub signed: bool,
}

/// Parse a ServerKeyExchange body for `suite` on `version`.
/// Returns `Ok(None)` when the suite's key exchange sends no ServerKeyExchange.
pub fn parse_server_key_exchange(
    body: &[u8],
    suite: &CipherSuite,
    version: TlsVersion,
) -> Result<Option<ServerKeyExchange>, DecodeError> {
    let mut r = Reader::new(body);
    let params = match suite.kex {
        Kex::Ecdhe => {
            let curve_type = r.u8()?;
            let group = if curve_type == NAMED_CURVE {
                Some(r.u16()?)
            } else {
                // Explicit prime or char2 curves: too rare to decode; record that they were used.
                return Ok(Some(ServerKeyExchange {
                    params: KeyExchangeParams::Ecdhe {
                        group: None,
                        point_len: 0,
                    },
                    signature_scheme: None,
                    signed: !matches!(suite.auth, Auth::Anon),
                }));
            };
            let point = r.vec8()?;
            KeyExchangeParams::Ecdhe {
                group,
                point_len: point.remaining(),
            }
        }
        Kex::Dhe => {
            let p = r.vec16()?.rest();
            let g = r.vec16()?.rest();
            let ys = r.vec16()?.rest();
            if p.is_empty() || g.is_empty() || ys.is_empty() {
                return Err(DecodeError::Malformed("empty DH parameter"));
            }
            KeyExchangeParams::Dhe {
                prime_bits: bit_len(p),
                generator: g.iter().copied().skip_while(|b| *b == 0).collect(),
                public_len: ys.len(),
            }
        }
        Kex::Rsa if suite.export => {
            let modulus = r.vec16()?.rest();
            let exponent = r.vec16()?.rest();
            if modulus.is_empty() || exponent.is_empty() {
                return Err(DecodeError::Malformed("empty RSA parameter"));
            }
            KeyExchangeParams::RsaExport {
                modulus_bits: bit_len(modulus),
            }
        }
        Kex::Rsa | Kex::Dh | Kex::Ecdh | Kex::Negotiated => return Ok(None),
    };

    if matches!(suite.auth, Auth::Anon) {
        r.finish("anonymous ServerKeyExchange")?;
        return Ok(Some(ServerKeyExchange {
            params,
            signature_scheme: None,
            signed: false,
        }));
    }
    let signature_scheme = if version >= TlsVersion::Tls12 {
        Some(r.u16()?)
    } else {
        None
    };
    let signature = r.vec16()?;
    if signature.is_empty() {
        return Err(DecodeError::Malformed("empty signature"));
    }
    r.finish("ServerKeyExchange")?;
    Ok(Some(ServerKeyExchange {
        params,
        signature_scheme,
        signed: true,
    }))
}

/// Bit length of a big-endian unsigned integer, ignoring leading zero bytes.
pub fn bit_len(n: &[u8]) -> usize {
    let mut it = n.iter().skip_while(|b| **b == 0);
    match it.next() {
        None => 0,
        Some(first) => {
            let rest = it.count();
            rest * 8 + (8 - first.leading_zeros() as usize)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{put_u16, put_vec};

    fn suite(name: &str) -> Result<&'static CipherSuite, DecodeError> {
        CipherSuite::by_name(name).ok_or(DecodeError::Malformed("suite missing"))
    }

    #[test]
    fn ecdhe_curve_and_scheme() -> Result<(), DecodeError> {
        let mut b = vec![3];
        put_u16(&mut b, 0x0017);
        put_vec(&mut b, 1, &[4; 65]);
        put_u16(&mut b, 0x0804);
        put_vec(&mut b, 2, &[9; 256]);
        let s = suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")?;
        let ske = parse_server_key_exchange(&b, s, TlsVersion::Tls12)?;
        assert_eq!(
            ske,
            Some(ServerKeyExchange {
                params: KeyExchangeParams::Ecdhe {
                    group: Some(0x0017),
                    point_len: 65
                },
                signature_scheme: Some(0x0804),
                signed: true,
            })
        );
        Ok(())
    }

    #[test]
    fn dhe_prime_size_before_tls12() -> Result<(), DecodeError> {
        let mut p = vec![0x00, 0x80];
        p.extend_from_slice(&[0xFF; 127]); // 1024-bit prime with a leading zero byte
        let mut b = Vec::new();
        put_vec(&mut b, 2, &p);
        put_vec(&mut b, 2, &[2]);
        put_vec(&mut b, 2, &[7; 128]);
        put_vec(&mut b, 2, &[9; 128]);
        let s = suite("TLS_DHE_RSA_WITH_AES_128_CBC_SHA")?;
        let ske = parse_server_key_exchange(&b, s, TlsVersion::Tls10)?;
        match ske.map(|s| (s.params, s.signature_scheme)) {
            Some((
                KeyExchangeParams::Dhe {
                    prime_bits,
                    generator,
                    ..
                },
                None,
            )) => {
                assert_eq!(prime_bits, 1024);
                assert_eq!(generator, vec![2]);
            }
            other => panic!("unexpected {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn anonymous_has_no_signature() -> Result<(), DecodeError> {
        let mut b = Vec::new();
        put_vec(&mut b, 2, &[0xC0; 256]);
        put_vec(&mut b, 2, &[5]);
        put_vec(&mut b, 2, &[1; 256]);
        let s = suite("TLS_DH_anon_WITH_AES_128_CBC_SHA")?;
        let ske = parse_server_key_exchange(&b, s, TlsVersion::Tls12)?;
        assert!(ske.is_some_and(|s| !s.signed && s.signature_scheme.is_none()));
        Ok(())
    }

    #[test]
    fn rsa_transport_has_no_key_exchange_message() -> Result<(), DecodeError> {
        let s = suite("TLS_RSA_WITH_AES_128_GCM_SHA256")?;
        assert_eq!(parse_server_key_exchange(&[], s, TlsVersion::Tls12)?, None);
        Ok(())
    }

    #[test]
    fn truncated_and_trailing_input_fail() -> Result<(), DecodeError> {
        let s = suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")?;
        assert!(parse_server_key_exchange(&[3, 0, 0x17, 65], s, TlsVersion::Tls12).is_err());
        let mut b = vec![3, 0, 0x1D];
        put_vec(&mut b, 1, &[1; 32]);
        put_u16(&mut b, 0x0804);
        put_vec(&mut b, 2, &[1; 8]);
        b.push(0);
        assert!(parse_server_key_exchange(&b, s, TlsVersion::Tls12).is_err());
        Ok(())
    }

    #[test]
    fn bit_lengths() {
        assert_eq!(bit_len(&[]), 0);
        assert_eq!(bit_len(&[0, 0]), 0);
        assert_eq!(bit_len(&[1]), 1);
        assert_eq!(bit_len(&[0, 0x80, 0]), 16);
    }
}

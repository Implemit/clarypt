//! Parses what a server sends back after a ClientHello.
//!
//! Hostile-server limits: the flight is capped at [`MAX_FLIGHT_BYTES`], each
//! record at the TLS maximum plus expansion, and the certificate chain at
//! [`MAX_CHAIN_CERTS`]. Anything else is rejected, never trusted.

use clarypt_core::TlsVersion;

use crate::client_hello::ext;
use crate::codec::{DecodeError, Reader};

pub const MAX_FLIGHT_BYTES: usize = 128 * 1024;
pub const MAX_RECORD_BYTES: usize = (1 << 14) + 2048;
pub const MAX_CHAIN_CERTS: usize = 16;

const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CERTIFICATE_STATUS: u8 = 22;

/// SHA-256("HelloRetryRequest"), RFC 8446 section 4.1.3.
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2,
    0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// A TLS alert. `description` 40 is handshake_failure, 70 protocol_version, 47 illegal_parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    pub level: u8,
    pub description: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    /// From `supported_versions` when present, else the legacy field.
    pub version: Option<TlsVersion>,
    pub cipher_suite: u16,
    pub compression: u8,
    /// TLS 1.3: the group of the server's key share. HelloRetryRequest: the group it asks for.
    pub key_share_group: Option<u16>,
    /// Extension types in the order received.
    pub extensions: Vec<u16>,
    pub retry: bool,
}

/// Plaintext handshake messages a TLS 1.2-or-earlier server sends after its ServerHello.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyFlight {
    /// DER certificates, leaf first, as sent.
    pub certificates: Vec<Vec<u8>>,
    /// Raw ServerKeyExchange body; its layout depends on the suite's key exchange.
    pub server_key_exchange: Option<Vec<u8>>,
    /// Raw CertificateRequest body: the server asks for a client certificate.
    pub certificate_request: Option<Vec<u8>>,
    pub stapled_ocsp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerResponse {
    Alert(Alert),
    /// HelloRetryRequest. The server selected the group in `key_share_group`.
    Retry(ServerHello),
    /// ServerHello. For TLS 1.2 and earlier, `legacy` holds the rest of the plaintext flight.
    Hello {
        hello: ServerHello,
        legacy: Option<LegacyFlight>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse {
    /// More bytes are needed.
    Incomplete,
    Done(ServerResponse),
}

/// Parse the bytes received so far. Call again with more bytes on `Incomplete`.
pub fn parse_server_flight(input: &[u8]) -> Result<Parse, DecodeError> {
    if input.len() > MAX_FLIGHT_BYTES {
        return Err(DecodeError::TooLong(MAX_FLIGHT_BYTES));
    }
    let mut records = Reader::new(input);
    let mut handshake = Vec::new();
    let mut hello: Option<ServerHello> = None;
    let mut legacy = LegacyFlight::default();
    let mut consumed = 0;

    while records.remaining() >= 5 {
        let content = records.u8()?;
        let version = records.u16()?;
        let len = usize::from(records.u16()?);
        if version >> 8 != 0x03 {
            return Err(DecodeError::Malformed("not a TLS record"));
        }
        if len > MAX_RECORD_BYTES {
            return Err(DecodeError::TooLong(MAX_RECORD_BYTES));
        }
        if records.remaining() < len {
            return Ok(Parse::Incomplete);
        }
        let fragment = records.take(len)?;
        match content {
            CONTENT_ALERT if hello.is_none() => {
                let mut a = Reader::new(fragment);
                return Ok(Parse::Done(ServerResponse::Alert(Alert {
                    level: a.u8()?,
                    description: a.u8()?,
                })));
            }
            CONTENT_HANDSHAKE => handshake.extend_from_slice(fragment),
            // After a TLS 1.2 ServerHello only handshake records are expected in plaintext.
            _ if hello.is_some() => return Err(DecodeError::Malformed("unexpected record in flight")),
            _ => return Err(DecodeError::Malformed("unexpected first record")),
        }

        // Consume every complete handshake message accumulated so far.
        loop {
            let pending = &handshake[consumed..];
            if pending.len() < 4 {
                break;
            }
            let mut h = Reader::new(pending);
            let kind = h.u8()?;
            let body_len = h.u24()?;
            if body_len > MAX_FLIGHT_BYTES {
                return Err(DecodeError::TooLong(MAX_FLIGHT_BYTES));
            }
            if h.remaining() < body_len {
                break;
            }
            let body = h.take(body_len)?;
            consumed += 4 + body_len;

            match (kind, &hello) {
                (HS_SERVER_HELLO, None) => {
                    let sh = parse_server_hello(body)?;
                    if sh.retry {
                        return Ok(Parse::Done(ServerResponse::Retry(sh)));
                    }
                    if sh.version == Some(TlsVersion::Tls13) {
                        // Everything after this is encrypted.
                        return Ok(Parse::Done(ServerResponse::Hello {
                            hello: sh,
                            legacy: None,
                        }));
                    }
                    hello = Some(sh);
                }
                (_, None) => return Err(DecodeError::Malformed("first message is not ServerHello")),
                (HS_CERTIFICATE, Some(_)) => legacy.certificates = parse_certificates(body)?,
                (HS_SERVER_KEY_EXCHANGE, Some(_)) => legacy.server_key_exchange = Some(body.to_vec()),
                (HS_CERTIFICATE_REQUEST, Some(_)) => legacy.certificate_request = Some(body.to_vec()),
                (HS_CERTIFICATE_STATUS, Some(_)) => legacy.stapled_ocsp = true,
                (HS_SERVER_HELLO_DONE, Some(sh)) => {
                    return Ok(Parse::Done(ServerResponse::Hello {
                        hello: sh.clone(),
                        legacy: Some(legacy),
                    }));
                }
                (_, Some(_)) => return Err(DecodeError::Malformed("unexpected handshake message")),
            }
        }
    }
    Ok(Parse::Incomplete)
}

fn parse_server_hello(body: &[u8]) -> Result<ServerHello, DecodeError> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let random = r.take(32)?;
    let session_id = r.vec8()?;
    if session_id.remaining() > 32 {
        return Err(DecodeError::Malformed("session id too long"));
    }
    let cipher_suite = r.u16()?;
    let compression = r.u8()?;
    let retry = random == HRR_RANDOM;

    let mut extensions = Vec::new();
    let mut selected_version = None;
    let mut key_share_group = None;
    // TLS 1.2 and earlier servers may omit the extensions block entirely.
    if !r.is_empty() {
        let mut exts = r.vec16()?;
        r.finish("trailing bytes after ServerHello")?;
        while !exts.is_empty() {
            let kind = exts.u16()?;
            let mut data = exts.vec16()?;
            if extensions.contains(&kind) {
                return Err(DecodeError::Malformed("duplicate extension"));
            }
            extensions.push(kind);
            match kind {
                ext::SUPPORTED_VERSIONS => {
                    selected_version = Some(data.u16()?);
                    data.finish("supported_versions")?;
                }
                ext::KEY_SHARE => {
                    key_share_group = Some(data.u16()?);
                    if !retry {
                        data.vec16()?; // the server's public key; not needed for the result
                    }
                    data.finish("key_share")?;
                }
                _ => {}
            }
        }
    }
    let version = TlsVersion::from_wire(selected_version.unwrap_or(legacy_version));
    Ok(ServerHello {
        legacy_version,
        version,
        cipher_suite,
        compression,
        key_share_group,
        extensions,
        retry,
    })
}

fn parse_certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    let mut r = Reader::new(body);
    let mut list = r.vec24()?;
    r.finish("certificate message")?;
    let mut out = Vec::new();
    while !list.is_empty() {
        if out.len() == MAX_CHAIN_CERTS {
            return Err(DecodeError::TooLong(MAX_CHAIN_CERTS));
        }
        let cert = list.vec24()?.rest();
        if cert.is_empty() {
            return Err(DecodeError::Malformed("empty certificate"));
        }
        out.push(cert.to_vec());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{put_u16, put_vec};

    fn hello_body(random: [u8; 32], suite: u16, exts: &[(u16, Vec<u8>)], legacy: u16) -> Vec<u8> {
        let mut b = Vec::new();
        put_u16(&mut b, legacy);
        b.extend_from_slice(&random);
        put_vec(&mut b, 1, &[1; 32]);
        put_u16(&mut b, suite);
        b.push(0);
        if !exts.is_empty() {
            let mut e = Vec::new();
            for (k, d) in exts {
                put_u16(&mut e, *k);
                put_vec(&mut e, 2, d);
            }
            put_vec(&mut b, 2, &e);
        }
        b
    }

    fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut h = vec![kind];
        put_vec(&mut h, 3, body);
        h
    }

    fn record(content: u8, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![content];
        put_u16(&mut r, 0x0303);
        put_vec(&mut r, 2, payload);
        r
    }

    fn done(p: Parse) -> Option<ServerResponse> {
        match p {
            Parse::Done(r) => Some(r),
            Parse::Incomplete => None,
        }
    }

    #[test]
    fn hello_retry_request_names_the_group() -> Result<(), DecodeError> {
        let body = hello_body(
            HRR_RANDOM,
            0x1301,
            &[
                (ext::SUPPORTED_VERSIONS, vec![0x03, 0x04]),
                (ext::KEY_SHARE, vec![0x11, 0xEC]),
            ],
            0x0303,
        );
        let bytes = record(22, &handshake(2, &body));
        match done(parse_server_flight(&bytes)?) {
            Some(ServerResponse::Retry(sh)) => {
                assert_eq!(sh.key_share_group, Some(0x11EC));
                assert_eq!(sh.version, Some(TlsVersion::Tls13));
            }
            other => panic!("expected retry, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn tls13_hello_stops_at_server_hello() -> Result<(), DecodeError> {
        let mut share = vec![0x00, 0x1D];
        put_vec(&mut share, 2, &[5; 32]);
        let body = hello_body(
            [3; 32],
            0x1302,
            &[(ext::KEY_SHARE, share), (ext::SUPPORTED_VERSIONS, vec![3, 4])],
            0x0303,
        );
        let mut bytes = record(22, &handshake(2, &body));
        bytes.extend_from_slice(&record(23, &[0xAA; 40])); // encrypted, never parsed
        match done(parse_server_flight(&bytes)?) {
            Some(ServerResponse::Hello { hello, legacy: None }) => {
                assert_eq!(hello.key_share_group, Some(0x001D));
                assert_eq!(hello.cipher_suite, 0x1302);
            }
            other => panic!("expected TLS 1.3 hello, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn tls12_flight_captures_plaintext_chain_split_across_records() -> Result<(), DecodeError> {
        let sh = handshake(2, &hello_body([4; 32], 0xC02F, &[], 0x0303));
        let mut chain = Vec::new();
        put_vec(&mut chain, 3, &[0x30, 0x82, 0x01]);
        put_vec(&mut chain, 3, &[0x30, 0x82, 0x02]);
        let mut certs = Vec::new();
        put_vec(&mut certs, 3, &chain);
        let mut flight = sh;
        flight.extend_from_slice(&handshake(11, &certs));
        flight.extend_from_slice(&handshake(12, &[3, 0, 0x17, 1, 4]));
        flight.extend_from_slice(&handshake(13, &[1, 1, 0, 2, 0x02, 0x01, 0, 0]));
        flight.extend_from_slice(&handshake(14, &[]));
        let (a, b) = flight.split_at(flight.len() / 2);
        let mut bytes = record(22, a);
        bytes.extend_from_slice(&record(22, b));

        assert_eq!(parse_server_flight(&bytes[..bytes.len() - 3])?, Parse::Incomplete);
        match done(parse_server_flight(&bytes)?) {
            Some(ServerResponse::Hello {
                hello,
                legacy: Some(l),
            }) => {
                assert_eq!(hello.version, Some(TlsVersion::Tls12));
                assert_eq!(l.certificates.len(), 2);
                assert_eq!(l.server_key_exchange.as_deref(), Some(&[3, 0, 0x17, 1, 4][..]));
                assert_eq!(
                    l.certificate_request.as_deref(),
                    Some(&[1, 1, 0, 2, 0x02, 0x01, 0, 0][..])
                );
            }
            other => panic!("expected TLS 1.2 flight, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn alert_is_reported() -> Result<(), DecodeError> {
        let bytes = record(21, &[2, 40]);
        assert_eq!(
            done(parse_server_flight(&bytes)?),
            Some(ServerResponse::Alert(Alert {
                level: 2,
                description: 40
            }))
        );
        Ok(())
    }

    #[test]
    fn hostile_input_is_rejected() {
        assert!(parse_server_flight(b"HTTP/1.1 400 Bad Request\r\n").is_err());
        let mut huge = vec![22, 3, 3, 0xFF, 0xFF];
        huge.extend_from_slice(&[0; 16]);
        assert_eq!(
            parse_server_flight(&huge),
            Err(DecodeError::TooLong(MAX_RECORD_BYTES))
        );
        let dup = hello_body([1; 32], 0x1301, &[(43, vec![3, 4]), (43, vec![3, 4])], 0x0303);
        assert!(parse_server_flight(&record(22, &handshake(2, &dup))).is_err());
        assert!(parse_server_flight(&vec![0; MAX_FLIGHT_BYTES + 1]).is_err());
    }
}

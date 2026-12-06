//! SSH server facts from the identification string and the server's KEXINIT
//! (RFC 4253 sections 4.2, 6 and 7.1).
//!
//! The server sends its KEXINIT in plaintext right after the version exchange,
//! so its advertised algorithms are read without starting key exchange. This
//! is *advertised* evidence: which method a client actually negotiates is
//! confirmed separately with a real key exchange.
//!
//! Hostile-server limits: at most [`MAX_PRE_BANNER_LINES`] lines before the
//! identification string, 255 bytes per line, one packet of at most
//! [`MAX_PACKET`] bytes, and a few skipped IGNORE or DEBUG messages.

use std::net::SocketAddr;
use std::time::Duration;

use clarypt_egress::{EgressError, Policy};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What Clarypt sends as its own identification string.
pub const CLIENT_IDENT: &[u8] = b"SSH-2.0-Clarypt_0.1\r\n";

pub const MAX_LINE: usize = 255;
pub const MAX_PRE_BANNER_LINES: usize = 32;
/// RFC 4253 section 6.1 requires support for packets up to 35000 bytes.
pub const MAX_PACKET: usize = 35_000;
pub const MAX_NAME_LIST: usize = 8_192;
const MAX_SKIPPED: usize = 4;
const MAX_READ: usize = MAX_PRE_BANNER_LINES * MAX_LINE + MAX_PACKET * (MAX_SKIPPED + 1);

const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_DEBUG: u8 = 4;
const MSG_KEXINIT: u8 = 20;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SshDecodeError {
    #[error("malformed: {0}")]
    Malformed(&'static str),
    #[error("exceeds the {0}-byte limit")]
    TooLong(usize),
    #[error("server disconnected: code {code}, {description}")]
    Disconnect { code: u32, description: String },
    /// SSH 1.x only. Reported as a finding, not parsed further.
    #[error("server speaks SSH protocol {0} only")]
    Protocol1(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identification {
    /// `2.0`, or `1.99` for servers that also accept SSH 1.
    pub protocol: String,
    pub software: String,
    pub comments: Option<String>,
    /// Lines the server sent before its identification string.
    pub pre_banner_lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub ciphers_c2s: Vec<String>,
    pub ciphers_s2c: Vec<String>,
    pub macs_c2s: Vec<String>,
    pub macs_s2c: Vec<String>,
    pub compression_c2s: Vec<String>,
    pub compression_s2c: Vec<String>,
    pub first_kex_follows: bool,
}

impl KexInit {
    /// Strict key exchange (CVE-2023-48795 "Terrapin" countermeasure).
    pub fn strict_kex(&self) -> bool {
        self.kex.iter().any(|k| k == "kex-strict-s-v00@openssh.com")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse {
    Incomplete,
    Done {
        ident: Identification,
        kexinit: Box<KexInit>,
    },
}

/// Parse what the server has sent so far: optional pre-banner lines, the
/// identification string, then binary packets up to its KEXINIT.
pub fn parse_server_stream(input: &[u8]) -> Result<Parse, SshDecodeError> {
    if input.len() > MAX_READ {
        return Err(SshDecodeError::TooLong(MAX_READ));
    }
    let mut pos = 0;
    let mut pre = 0;
    let ident = loop {
        let rest = &input[pos..];
        let Some(nl) = rest.iter().take(MAX_LINE).position(|b| *b == b'\n') else {
            if rest.len() >= MAX_LINE {
                return Err(SshDecodeError::TooLong(MAX_LINE));
            }
            return Ok(Parse::Incomplete);
        };
        let line = &rest[..nl];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        pos += nl + 1;
        if let Some(id) = line.strip_prefix(b"SSH-") {
            break parse_identification(id, pre)?;
        }
        pre += 1;
        if pre > MAX_PRE_BANNER_LINES {
            return Err(SshDecodeError::TooLong(MAX_PRE_BANNER_LINES));
        }
    };

    let mut skipped = 0;
    loop {
        let rest = &input[pos..];
        if rest.len() < 4 {
            return Ok(Parse::Incomplete);
        }
        let packet_len = usize::try_from(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
            .map_err(|_| SshDecodeError::TooLong(MAX_PACKET))?;
        if packet_len > MAX_PACKET {
            return Err(SshDecodeError::TooLong(MAX_PACKET));
        }
        if packet_len < 5 {
            return Err(SshDecodeError::Malformed("packet too short"));
        }
        let Some(packet) = rest.get(4..4 + packet_len) else {
            return Ok(Parse::Incomplete);
        };
        pos += 4 + packet_len;
        let padding = usize::from(packet[0]);
        if padding < 4 || padding + 1 > packet_len {
            return Err(SshDecodeError::Malformed("bad padding length"));
        }
        let payload = &packet[1..packet_len - padding];
        match payload.first() {
            Some(&MSG_KEXINIT) => {
                return Ok(Parse::Done {
                    ident,
                    kexinit: Box::new(parse_kexinit(payload)?),
                });
            }
            Some(&MSG_DISCONNECT) => return Err(parse_disconnect(payload)),
            Some(&(MSG_IGNORE | MSG_DEBUG)) if skipped < MAX_SKIPPED => skipped += 1,
            _ => return Err(SshDecodeError::Malformed("expected KEXINIT")),
        }
    }
}

fn parse_identification(id: &[u8], pre_banner_lines: usize) -> Result<Identification, SshDecodeError> {
    let text =
        std::str::from_utf8(id).map_err(|_| SshDecodeError::Malformed("identification is not text"))?;
    if text.chars().any(|c| c.is_control()) {
        return Err(SshDecodeError::Malformed("control character in identification"));
    }
    let (protocol, rest) = text
        .split_once('-')
        .ok_or(SshDecodeError::Malformed("no software version"))?;
    if protocol.starts_with("1.") && protocol != "1.99" {
        return Err(SshDecodeError::Protocol1(protocol.to_owned()));
    }
    if protocol != "2.0" && protocol != "1.99" {
        return Err(SshDecodeError::Malformed("unknown protocol version"));
    }
    let (software, comments) = match rest.split_once(' ') {
        Some((s, c)) => (s, Some(c.to_owned())),
        None => (rest, None),
    };
    if software.is_empty() {
        return Err(SshDecodeError::Malformed("empty software version"));
    }
    Ok(Identification {
        protocol: protocol.to_owned(),
        software: software.to_owned(),
        comments,
        pre_banner_lines,
    })
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SshDecodeError> {
        if self.buf.len() < n {
            return Err(SshDecodeError::Malformed("truncated"));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32, SshDecodeError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self, max: usize) -> Result<&'a [u8], SshDecodeError> {
        let len = usize::try_from(self.u32()?).map_err(|_| SshDecodeError::TooLong(max))?;
        if len > max {
            return Err(SshDecodeError::TooLong(max));
        }
        self.take(len)
    }

    fn name_list(&mut self) -> Result<Vec<String>, SshDecodeError> {
        let raw = self.string(MAX_NAME_LIST)?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let text =
            std::str::from_utf8(raw).map_err(|_| SshDecodeError::Malformed("name-list is not ASCII"))?;
        text.split(',')
            .map(|n| {
                if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_graphic()) {
                    Err(SshDecodeError::Malformed("bad algorithm name"))
                } else {
                    Ok(n.to_owned())
                }
            })
            .collect()
    }
}

fn parse_kexinit(payload: &[u8]) -> Result<KexInit, SshDecodeError> {
    let mut c = Cursor { buf: payload };
    c.take(1)?; // message number
    c.take(16)?; // cookie
    let kex = c.name_list()?;
    let host_key = c.name_list()?;
    let ciphers_c2s = c.name_list()?;
    let ciphers_s2c = c.name_list()?;
    let macs_c2s = c.name_list()?;
    let macs_s2c = c.name_list()?;
    let compression_c2s = c.name_list()?;
    let compression_s2c = c.name_list()?;
    c.name_list()?; // languages client to server
    c.name_list()?; // languages server to client
    let first_kex_follows = c.take(1)?[0] != 0;
    c.u32()?; // reserved
    if kex.is_empty() || host_key.is_empty() {
        return Err(SshDecodeError::Malformed("empty KEX or host key list"));
    }
    Ok(KexInit {
        kex,
        host_key,
        ciphers_c2s,
        ciphers_s2c,
        macs_c2s,
        macs_s2c,
        compression_c2s,
        compression_s2c,
        first_kex_follows,
    })
}

fn parse_disconnect(payload: &[u8]) -> SshDecodeError {
    let mut c = Cursor { buf: payload };
    let parsed = (|| {
        c.take(1)?;
        let code = c.u32()?;
        let text = c.string(1024)?;
        Ok::<_, SshDecodeError>((code, String::from_utf8_lossy(text).into_owned()))
    })();
    match parsed {
        Ok((code, description)) => SshDecodeError::Disconnect { code, description },
        Err(e) => e,
    }
}

#[derive(Debug, Error)]
pub enum SshProbeError {
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("server did not send its KEXINIT within the time limit")]
    Timeout,
    #[error("connection closed after {received} bytes")]
    Closed { received: usize },
    #[error(transparent)]
    Decode(#[from] SshDecodeError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshServer {
    pub addr: SocketAddr,
    pub ident: Identification,
    pub kexinit: KexInit,
}

/// Connect, exchange identification strings and read the server's KEXINIT.
/// The connection is closed before key exchange starts.
pub async fn probe_ssh(
    policy: &Policy,
    host: &str,
    port: u16,
    connect: Duration,
    exchange: Duration,
) -> Result<SshServer, SshProbeError> {
    let (mut stream, addr) = clarypt_egress::connect_tcp(policy, host, port, connect).await?;
    let read = async {
        // Both sides may send their identification at once (RFC 4253 section 4.2).
        stream.write_all(CLIENT_IDENT).await?;
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(SshProbeError::Closed { received: buf.len() });
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Parse::Done { ident, kexinit } = parse_server_stream(&buf)? {
                return Ok((ident, *kexinit));
            }
        }
    };
    let (ident, kexinit) = tokio::time::timeout(exchange, read)
        .await
        .map_err(|_| SshProbeError::Timeout)??;
    Ok(SshServer { addr, ident, kexinit })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_list(out: &mut Vec<u8>, names: &str) {
        out.extend_from_slice(&u32::try_from(names.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(names.as_bytes());
    }

    fn kexinit_payload(kex: &str, host_key: &str) -> Vec<u8> {
        let mut p = vec![MSG_KEXINIT];
        p.extend_from_slice(&[7; 16]);
        name_list(&mut p, kex);
        name_list(&mut p, host_key);
        for _ in 0..2 {
            name_list(&mut p, "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com");
        }
        for _ in 0..2 {
            name_list(&mut p, "hmac-sha2-256-etm@openssh.com");
        }
        for _ in 0..2 {
            name_list(&mut p, "none,zlib@openssh.com");
        }
        name_list(&mut p, "");
        name_list(&mut p, "");
        p.push(0);
        p.extend_from_slice(&[0; 4]);
        p
    }

    fn packet(payload: &[u8]) -> Vec<u8> {
        let mut padding = 8 - (payload.len() + 5) % 8;
        if padding < 4 {
            padding += 8;
        }
        let len = u32::try_from(payload.len() + padding + 1).unwrap_or(0);
        let mut out = len.to_be_bytes().to_vec();
        out.push(u8::try_from(padding).unwrap_or(4));
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat_n(0, padding));
        out
    }

    #[test]
    fn reads_banner_and_kexinit() -> Result<(), SshDecodeError> {
        let mut s = b"Welcome\r\nSSH-2.0-OpenSSH_10.0 Ubuntu-1\r\n".to_vec();
        s.extend_from_slice(&packet(&[MSG_IGNORE, 0, 0, 0, 0]));
        s.extend_from_slice(&packet(&kexinit_payload(
            "mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
            "rsa-sha2-512,ssh-ed25519",
        )));
        assert_eq!(parse_server_stream(&s[..s.len() - 1])?, Parse::Incomplete);
        match parse_server_stream(&s)? {
            Parse::Done { ident, kexinit } => {
                assert_eq!(ident.software, "OpenSSH_10.0");
                assert_eq!(ident.comments.as_deref(), Some("Ubuntu-1"));
                assert_eq!(ident.pre_banner_lines, 1);
                assert_eq!(kexinit.kex[0], "mlkem768x25519-sha256");
                assert!(kexinit.strict_kex());
                assert_eq!(kexinit.compression_s2c, vec!["none", "zlib@openssh.com"]);
            }
            Parse::Incomplete => panic!("incomplete"),
        }
        Ok(())
    }

    #[test]
    fn ssh1_and_disconnect_are_reported() {
        assert_eq!(
            parse_server_stream(b"SSH-1.5-old\r\n"),
            Err(SshDecodeError::Protocol1("1.5".into()))
        );
        let mut s = b"SSH-2.0-x\r\n".to_vec();
        let mut d = vec![MSG_DISCONNECT, 0, 0, 0, 2];
        d.extend_from_slice(&[0, 0, 0, 3]);
        d.extend_from_slice(b"bye");
        d.extend_from_slice(&[0, 0, 0, 0]);
        s.extend_from_slice(&packet(&d));
        assert!(matches!(
            parse_server_stream(&s),
            Err(SshDecodeError::Disconnect { code: 2, .. })
        ));
    }

    #[test]
    fn hostile_input_is_bounded() {
        let long = vec![b'a'; MAX_LINE + 1];
        assert_eq!(parse_server_stream(&long), Err(SshDecodeError::TooLong(MAX_LINE)));
        let many = b"x\n".repeat(MAX_PRE_BANNER_LINES + 1);
        assert!(parse_server_stream(&many).is_err());
        let mut big = b"SSH-2.0-x\r\n".to_vec();
        big.extend_from_slice(&[0, 1, 0, 0, 4]);
        assert_eq!(
            parse_server_stream(&big),
            Err(SshDecodeError::TooLong(MAX_PACKET))
        );
        let mut bad_name = b"SSH-2.0-x\r\n".to_vec();
        bad_name.extend_from_slice(&packet(&kexinit_payload("a,,b", "ssh-ed25519")));
        assert!(parse_server_stream(&bad_name).is_err());
        assert!(parse_server_stream(b"SSH-2.0-x\x07y\r\n").is_err());
    }
}

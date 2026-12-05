//! Plaintext openings that switch a connection to TLS: SMTP, IMAP, POP3 and
//! FTP commands, LDAP's StartTLS extended operation, PostgreSQL's SSLRequest
//! and MySQL's SSLRequest after the server greeting. After `upgrade` returns, the next bytes on the stream are the
//! TLS handshake.
//!
//! Hostile-server limits: lines of at most [`MAX_LINE`] bytes, at most
//! [`MAX_LINES`] lines per reply and [`MAX_TOTAL`] bytes in all.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_LINE: usize = 1024;
pub const MAX_LINES: usize = 64;
pub const MAX_TOTAL: usize = 16 * 1024;

/// Name QShift gives in SMTP EHLO.
pub const EHLO_NAME: &str = "scanner.qshift.implemit.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Starttls {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    Postgres,
    /// MySQL and MariaDB.
    Mysql,
    /// RDP: X.224 negotiation, then TLS.
    Rdp,
}

impl Starttls {
    /// The usual plaintext port for this protocol.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Smtp => 25,
            Self::Imap => 143,
            Self::Pop3 => 110,
            Self::Ftp => 21,
            Self::Ldap => 389,
            Self::Postgres => 5432,
            Self::Mysql => 3306,
            Self::Rdp => 3389,
        }
    }
}

#[derive(Debug, Error)]
pub enum StarttlsError {
    #[error("server does not offer STARTTLS")]
    NotOffered,
    #[error("server refused the upgrade: {0}")]
    Refused(String),
    #[error("unexpected reply: {0}")]
    Malformed(&'static str),
    #[error("reply exceeds the {0}-byte limit")]
    TooLong(usize),
    #[error("connection closed during the plaintext opening")]
    Closed,
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

/// Run the opening for `proto` on a fresh connection.
pub async fn upgrade<S>(stream: &mut S, proto: Starttls) -> Result<(), StarttlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut r = LineReader::default();
    match proto {
        Starttls::Smtp => {
            r.expect_code(stream, "220").await?;
            stream
                .write_all(format!("EHLO {EHLO_NAME}\r\n").as_bytes())
                .await?;
            let caps = r.expect_code(stream, "250").await?;
            if !caps
                .iter()
                .any(|l| l.get(4..).is_some_and(|c| c.eq_ignore_ascii_case("STARTTLS")))
            {
                return Err(StarttlsError::NotOffered);
            }
            stream.write_all(b"STARTTLS\r\n").await?;
            r.expect_code(stream, "220").await?;
        }
        Starttls::Ftp => {
            r.expect_code(stream, "220").await?;
            stream.write_all(b"AUTH TLS\r\n").await?;
            r.expect_code(stream, "234").await?;
        }
        Starttls::Imap => {
            let greeting = r.line(stream).await?;
            if !greeting.starts_with("* OK") {
                return Err(StarttlsError::Refused(greeting));
            }
            stream.write_all(b"q1 STARTTLS\r\n").await?;
            loop {
                let line = r.line(stream).await?;
                if line.starts_with("q1 OK") {
                    break;
                }
                if line.starts_with("q1 ") {
                    return Err(StarttlsError::Refused(line));
                }
            }
        }
        Starttls::Pop3 => {
            let greeting = r.line(stream).await?;
            if !greeting.starts_with("+OK") {
                return Err(StarttlsError::Refused(greeting));
            }
            stream.write_all(b"STLS\r\n").await?;
            let reply = r.line(stream).await?;
            if !reply.starts_with("+OK") {
                return Err(StarttlsError::Refused(reply));
            }
        }
        Starttls::Ldap => ldap_start_tls(stream).await?,
        Starttls::Mysql => mysql_ssl_request(stream).await?,
        Starttls::Rdp => rdp_negotiate(stream).await?,
        Starttls::Postgres => {
            // SSLRequest: length 8, code 80877103.
            stream.write_all(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]).await?;
            let mut answer = [0u8; 1];
            if stream.read(&mut answer).await? == 0 {
                return Err(StarttlsError::Closed);
            }
            match answer[0] {
                b'S' => {}
                b'N' => return Err(StarttlsError::NotOffered),
                _ => return Err(StarttlsError::Malformed("SSLRequest answer")),
            }
        }
    }
    if !r.pending.is_empty() {
        // Bytes after the go-ahead would be read as TLS: refuse rather than misparse
        // (CVE-2011-0411 style injection on the server side).
        return Err(StarttlsError::Malformed("data after the upgrade reply"));
    }
    Ok(())
}

/// TPKT + X.224 Connection Request + RDP_NEG_REQ asking for TLS, CredSSP or
/// CredSSP with early user authorisation. Every one of them starts with TLS.
const RDP_CONNECTION_REQUEST: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, // TPKT version 3, length 19
    0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR, no cookie
    0x01, 0x00, 0x08, 0x00, 0x0B, 0x00, 0x00, 0x00, // RDP_NEG_REQ: SSL | HYBRID | HYBRID_EX
];

/// Send the Connection Request and read the Connection Confirm. TLS follows
/// when the server picks any protocol but standard RDP security.
async fn rdp_negotiate<S>(stream: &mut S) -> Result<(), StarttlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(&RDP_CONNECTION_REQUEST).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(eof)?;
    if head[0] != 3 {
        return Err(StarttlsError::Malformed("TPKT header"));
    }
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    // A Connection Confirm is 11 bytes, or 19 with negotiation data.
    if len > 64 {
        return Err(StarttlsError::TooLong(64));
    }
    let mut body = vec![0u8; len.saturating_sub(4)];
    stream.read_exact(&mut body).await.map_err(eof)?;
    rdp_selected(&body)
}

/// Read the X.224 Connection Confirm after the TPKT header.
fn rdp_selected(x224: &[u8]) -> Result<(), StarttlsError> {
    match x224.get(..2) {
        Some([li, code]) if code & 0xF0 == 0xD0 && usize::from(*li) + 1 == x224.len() => {}
        _ => return Err(StarttlsError::Malformed("X.224 Connection Confirm")),
    }
    // No negotiation data: the server only knows standard RDP security.
    let Some(neg) = x224.get(7..) else {
        return Err(StarttlsError::NotOffered);
    };
    if neg.is_empty() {
        return Err(StarttlsError::NotOffered);
    }
    let [kind, _flags, l0, l1, v0, v1, v2, v3] = *neg else {
        return Err(StarttlsError::Malformed("RDP negotiation data"));
    };
    if u16::from_le_bytes([l0, l1]) != 8 {
        return Err(StarttlsError::Malformed("RDP negotiation data"));
    }
    let value = u32::from_le_bytes([v0, v1, v2, v3]);
    match (kind, value) {
        // RDP_NEG_RSP with standard RDP security.
        (2, 0) => Err(StarttlsError::NotOffered),
        (2, _) => Ok(()),
        // RDP_NEG_FAILURE: TLS not allowed, or no certificate configured.
        (3, 2 | 3) => Err(StarttlsError::NotOffered),
        (3, code) => Err(StarttlsError::Refused(
            match code {
                1 => "server requires TLS",
                4 => "inconsistent flags",
                5 => "server requires CredSSP",
                6 => "server requires TLS with user authentication",
                _ => "negotiation failed",
            }
            .to_owned(),
        )),
        _ => Err(StarttlsError::Malformed("RDP negotiation data")),
    }
}

/// CLIENT_SSL in the low capability bytes of the MySQL greeting.
const MYSQL_CLIENT_SSL: u16 = 0x0800;

/// Read the MySQL greeting (protocol 10), then send SSLRequest. The server
/// answers nothing: its next bytes are the TLS handshake.
async fn mysql_ssl_request<S>(stream: &mut S) -> Result<(), StarttlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(eof)?;
    let len = usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
    if len > MAX_TOTAL {
        return Err(StarttlsError::TooLong(MAX_TOTAL));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(eof)?;
    if mysql_capabilities(&body)? & MYSQL_CLIENT_SSL == 0 {
        return Err(StarttlsError::NotOffered);
    }
    // Sequence 1, 32 bytes: CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION,
    // 16 MiB max packet, utf8mb4, 23 reserved zero bytes.
    let mut packet = vec![32, 0, 0, 1];
    packet.extend_from_slice(&0x0000_8A00u32.to_le_bytes());
    packet.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    packet.push(45);
    packet.extend_from_slice(&[0; 23]);
    stream.write_all(&packet).await?;
    Ok(())
}

/// Capability flags (low two bytes) from a greeting, or the server's error.
fn mysql_capabilities(body: &[u8]) -> Result<u16, StarttlsError> {
    match body.first() {
        Some(10) => {}
        // ERR packet: 0xFF, error code (2), optional "#" + SQLSTATE (5), message.
        Some(0xFF) => {
            let rest = body.get(3..).unwrap_or_default();
            let msg = match rest.strip_prefix(b"#") {
                Some(r) => r.get(5..).unwrap_or_default(),
                None => rest,
            };
            let text: String = String::from_utf8_lossy(msg).chars().take(200).collect();
            return Err(StarttlsError::Refused(text));
        }
        _ => return Err(StarttlsError::Malformed("MySQL greeting")),
    }
    let version_end = body
        .iter()
        .skip(1)
        .position(|b| *b == 0)
        .ok_or(StarttlsError::Malformed("MySQL server version"))?;
    // Version, NUL, connection id (4), auth data part 1 (8), filler (1).
    let at = 1 + version_end + 1 + 4 + 8 + 1;
    match body.get(at..at + 2) {
        Some(&[lo, hi]) => Ok(u16::from_le_bytes([lo, hi])),
        _ => Err(StarttlsError::Malformed("MySQL capabilities")),
    }
}

/// LDAPMessage { messageID 1, ExtendedRequest { requestName 1.3.6.1.4.1.1466.20037 } }.
const LDAP_START_TLS: &[u8] = &[
    0x30, 0x1D, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, b'1', b'.', b'3', b'.', b'6', b'.', b'1', b'.',
    b'4', b'.', b'1', b'.', b'1', b'4', b'6', b'6', b'.', b'2', b'0', b'0', b'3', b'7',
];

async fn ldap_start_tls<S>(stream: &mut S) -> Result<(), StarttlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(LDAP_START_TLS).await?;
    // Read one BER SEQUENCE with a short- or long-form length.
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.map_err(eof)?;
    if head[0] != 0x30 {
        return Err(StarttlsError::Malformed("LDAP reply is not a SEQUENCE"));
    }
    let len = if head[1] & 0x80 == 0 {
        usize::from(head[1])
    } else {
        let n = usize::from(head[1] & 0x7F);
        if n == 0 || n > 2 {
            return Err(StarttlsError::TooLong(MAX_TOTAL));
        }
        let mut b = [0u8; 2];
        stream.read_exact(&mut b[..n]).await.map_err(eof)?;
        b[..n].iter().fold(0usize, |acc, x| acc << 8 | usize::from(*x))
    };
    if len > MAX_TOTAL {
        return Err(StarttlsError::TooLong(MAX_TOTAL));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(eof)?;
    ldap_result_code(&body)
}

/// Find the ExtendedResponse (APPLICATION 24) and read its resultCode.
fn ldap_result_code(body: &[u8]) -> Result<(), StarttlsError> {
    // messageID INTEGER
    let rest = skip_tlv(body, 0x02)?;
    // [APPLICATION 24] ExtendedResponse, constructed
    let (tag, content, _) = tlv(rest)?;
    if tag != 0x78 {
        return Err(StarttlsError::Malformed("LDAP reply is not an ExtendedResponse"));
    }
    let (tag, code, _) = tlv(content)?;
    if tag != 0x0A || code.len() != 1 {
        return Err(StarttlsError::Malformed("LDAP resultCode"));
    }
    match code[0] {
        0 => Ok(()),
        2 => Err(StarttlsError::NotOffered), // protocolError: StartTLS not supported
        c => Err(StarttlsError::Refused(format!("LDAP result code {c}"))),
    }
}

fn tlv(b: &[u8]) -> Result<(u8, &[u8], &[u8]), StarttlsError> {
    let bad = StarttlsError::Malformed("LDAP BER");
    let (&tag, rest) = b.split_first().ok_or(StarttlsError::Malformed("LDAP BER"))?;
    let (&first, rest) = rest.split_first().ok_or(StarttlsError::Malformed("LDAP BER"))?;
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 2 || rest.len() < n {
            return Err(bad);
        }
        let len = rest[..n].iter().fold(0usize, |acc, x| acc << 8 | usize::from(*x));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(bad);
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn skip_tlv(b: &[u8], want: u8) -> Result<&[u8], StarttlsError> {
    let (tag, _, rest) = tlv(b)?;
    if tag != want {
        return Err(StarttlsError::Malformed("LDAP messageID"));
    }
    Ok(rest)
}

fn eof(e: std::io::Error) -> StarttlsError {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        StarttlsError::Closed
    } else {
        StarttlsError::Io(e)
    }
}

/// Reads CRLF lines under the limits, keeping any bytes past the last line.
#[derive(Debug, Default)]
struct LineReader {
    pending: Vec<u8>,
    total: usize,
}

impl LineReader {
    async fn line<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> Result<String, StarttlsError> {
        loop {
            if let Some(nl) = self.pending.iter().position(|b| *b == b'\n') {
                let raw: Vec<u8> = self.pending.drain(..=nl).collect();
                let raw = raw.strip_suffix(b"\n").unwrap_or(&raw);
                let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                return Ok(String::from_utf8_lossy(raw).into_owned());
            }
            if self.pending.len() > MAX_LINE {
                return Err(StarttlsError::TooLong(MAX_LINE));
            }
            let mut chunk = [0u8; 512];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(StarttlsError::Closed);
            }
            self.total += n;
            if self.total > MAX_TOTAL {
                return Err(StarttlsError::TooLong(MAX_TOTAL));
            }
            self.pending.extend_from_slice(&chunk[..n]);
        }
    }

    /// Read a reply in the SMTP/FTP style (`250-...` continues, `250 ...` ends)
    /// and require `code`.
    async fn expect_code<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        code: &str,
    ) -> Result<Vec<String>, StarttlsError> {
        let mut lines = Vec::new();
        loop {
            let line = self.line(stream).await?;
            if !line.starts_with(code) {
                return Err(StarttlsError::Refused(line));
            }
            let last = line.as_bytes().get(3) != Some(&b'-');
            lines.push(line);
            if last {
                return Ok(lines);
            }
            if lines.len() == MAX_LINES {
                return Err(StarttlsError::TooLong(MAX_LINES));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn run(proto: Starttls, server_says: &'static [u8]) -> Result<Vec<u8>, StarttlsError> {
        let (mut client, mut server) = duplex(64 * 1024);
        server.write_all(server_says).await?;
        // The client sees EOF once the scripted reply runs out, rather than waiting.
        server.shutdown().await?;
        let result = upgrade(&mut client, proto).await;
        drop(client);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await?;
        result.map(|()| sent)
    }

    #[tokio::test]
    async fn smtp_upgrade() -> Result<(), StarttlsError> {
        let sent = run(
            Starttls::Smtp,
            b"220-mx.example ESMTP\r\n220 ready\r\n250-mx.example\r\n250-SIZE 1000\r\n250 STARTTLS\r\n220 go ahead\r\n",
        )
        .await?;
        let sent = String::from_utf8_lossy(&sent);
        assert!(sent.starts_with("EHLO "));
        assert!(sent.ends_with("STARTTLS\r\n"));
        Ok(())
    }

    #[tokio::test]
    async fn smtp_without_starttls() {
        let r = run(Starttls::Smtp, b"220 hi\r\n250-mx\r\n250 8BITMIME\r\n").await;
        assert!(matches!(r, Err(StarttlsError::NotOffered)));
    }

    #[tokio::test]
    async fn injected_bytes_after_go_ahead_are_refused() {
        let r = run(Starttls::Pop3, b"+OK pop\r\n+OK begin\r\n\x16\x03\x03").await;
        assert!(matches!(r, Err(StarttlsError::Malformed(_))));
    }

    #[tokio::test]
    async fn imap_and_postgres() -> Result<(), StarttlsError> {
        run(
            Starttls::Imap,
            b"* OK IMAP ready\r\n* note\r\nq1 OK begin TLS\r\n",
        )
        .await?;
        run(Starttls::Postgres, b"S").await?;
        assert!(matches!(
            run(Starttls::Postgres, b"N").await,
            Err(StarttlsError::NotOffered)
        ));
        Ok(())
    }

    fn mysql_greeting(caps: u16) -> Vec<u8> {
        let mut body = vec![10];
        body.extend_from_slice(b"8.4.3\0");
        body.extend_from_slice(&[1, 0, 0, 0]);
        body.extend_from_slice(b"abcdefgh\0");
        body.extend_from_slice(&caps.to_le_bytes());
        body.extend_from_slice(&[45, 2, 0, 0xff, 0xdf]);
        let mut packet = vec![u8::try_from(body.len()).unwrap_or(0), 0, 0, 0];
        packet.extend(body);
        packet
    }

    #[tokio::test]
    async fn mysql_ssl_request_after_greeting() -> Result<(), StarttlsError> {
        let greeting: &'static [u8] = Box::leak(mysql_greeting(0xffff).into_boxed_slice());
        let sent = run(Starttls::Mysql, greeting).await?;
        assert_eq!(sent.len(), 36);
        assert_eq!(&sent[..4], &[32, 0, 0, 1]);
        assert_eq!(
            u32::from_le_bytes([sent[4], sent[5], sent[6], sent[7]]) & 0x0800,
            0x0800
        );
        let no_tls: &'static [u8] = Box::leak(mysql_greeting(0xf7ff).into_boxed_slice());
        assert!(matches!(
            run(Starttls::Mysql, no_tls).await,
            Err(StarttlsError::NotOffered)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn mysql_error_and_garbage() {
        let err = run(
            Starttls::Mysql,
            b"\x2d\0\0\0\xff\x6a\x04Host '192.0.2.1' is not allowed to connect",
        )
        .await;
        assert!(matches!(err, Err(StarttlsError::Refused(m)) if m.starts_with("Host '192.0.2.1'")));
        assert!(matches!(
            run(Starttls::Mysql, b"\x05\0\0\0\x0a8.0\0").await,
            Err(StarttlsError::Malformed(_) | StarttlsError::Closed)
        ));
        assert!(matches!(
            run(Starttls::Mysql, b"\xff\xff\xff\0").await,
            Err(StarttlsError::TooLong(_))
        ));
    }

    #[tokio::test]
    async fn rdp_negotiates_tls() -> Result<(), StarttlsError> {
        // Connection Confirm with RDP_NEG_RSP selecting CredSSP.
        let sent = run(
            Starttls::Rdp,
            b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0\x02\x1f\x08\0\x02\0\0\0",
        )
        .await?;
        assert_eq!(sent, RDP_CONNECTION_REQUEST);
        Ok(())
    }

    #[tokio::test]
    async fn rdp_without_tls_and_failures() {
        for (reply, not_offered) in [
            // Standard RDP security selected.
            (&b"\x03\0\0\x13\x0e\xd0\0\0\0\0\0\x02\0\x08\0\0\0\0\0"[..], true),
            // No negotiation data at all.
            (b"\x03\0\0\x0b\x06\xd0\0\0\0\0\0", true),
            // SSL_NOT_ALLOWED_BY_SERVER.
            (b"\x03\0\0\x13\x0e\xd0\0\0\0\0\0\x03\0\x08\0\x02\0\0\0", true),
            // HYBRID_REQUIRED_BY_SERVER cannot happen for this request; still a refusal.
            (b"\x03\0\0\x13\x0e\xd0\0\0\0\0\0\x03\0\x08\0\x05\0\0\0", false),
        ] {
            let r = run(Starttls::Rdp, reply).await;
            if not_offered {
                assert!(matches!(r, Err(StarttlsError::NotOffered)), "{r:?}");
            } else {
                assert!(matches!(r, Err(StarttlsError::Refused(_))), "{r:?}");
            }
        }
        for garbage in [
            &b"HTTP/1.1 400 Bad Request\r\n\r\n"[..],
            b"\x03\0\xff\xff",
            b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x02\0\x08\0\x01\0\0\0",
            b"\x03\0\0\x0f\x0a\xd0\0\0\0\0\0\x02\0\x08\0",
        ] {
            let r = run(Starttls::Rdp, garbage).await;
            assert!(
                matches!(
                    r,
                    Err(StarttlsError::Malformed(_) | StarttlsError::TooLong(_) | StarttlsError::Closed)
                ),
                "{r:?}"
            );
        }
    }

    #[tokio::test]
    async fn ldap_success_and_refusal() -> Result<(), StarttlsError> {
        // messageID 1, ExtendedResponse { resultCode success, matchedDN "", diagnosticMessage "" }
        run(
            Starttls::Ldap,
            &[
                0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ],
        )
        .await?;
        let refused = run(
            Starttls::Ldap,
            &[
                0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, 0x02, 0x04, 0x00, 0x04, 0x00,
            ],
        )
        .await;
        assert!(matches!(refused, Err(StarttlsError::NotOffered)));
        Ok(())
    }

    #[tokio::test]
    async fn endless_reply_is_cut_off() {
        static FLOOD: [u8; 20_000] = [b'a'; 20_000];
        let r = run(Starttls::Pop3, &FLOOD).await;
        assert!(matches!(r, Err(StarttlsError::TooLong(_))));
    }
}

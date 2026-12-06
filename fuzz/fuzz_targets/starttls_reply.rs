//! Bytes from a hostile mail, FTP, LDAP, PostgreSQL, MySQL or RDP server during the plaintext
//! opening must never panic or hang the STARTTLS code, and it must stop reading at
//! its byte limit. The first input byte picks the protocol and how the replies
//! are split into reads; the rest is what the server sends.
#![no_main]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use clarypt_tls::starttls::{MAX_TOTAL, Starttls, upgrade};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PROTOCOLS: [Starttls; 8] = [
    Starttls::Smtp,
    Starttls::Imap,
    Starttls::Pop3,
    Starttls::Ftp,
    Starttls::Ldap,
    Starttls::Postgres,
    Starttls::Mysql,
    Starttls::Rdp,
];

/// A server that sends `data` in reads of at most `chunk` bytes, then closes.
/// It accepts and discards whatever the client writes.
struct Replay<'a> {
    data: &'a [u8],
    chunk: usize,
    read: usize,
}

impl AsyncRead for Replay<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.data.len().min(self.chunk).min(buf.remaining());
        let (head, rest) = self.data.split_at(n);
        buf.put_slice(head);
        self.data = rest;
        self.read += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Replay<'_> {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, server)) = data.split_first() else {
        return;
    };
    let proto = PROTOCOLS[usize::from(pick) % PROTOCOLS.len()];
    let chunk = 1 + usize::from(pick / 8) * 16;
    let mut stream = Replay {
        data: server,
        chunk,
        read: 0,
    };
    // The replay never waits, so one poll finishes the opening.
    let mut opening = Box::pin(upgrade(&mut stream, proto));
    let Poll::Ready(result) = opening.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the opening waited on a stream that never blocks");
    };
    drop(opening);
    // One read past the limit is how the limit is noticed.
    assert!(stream.read <= MAX_TOTAL + 512, "read {} bytes", stream.read);
    if result.is_ok() {
        assert!(stream.read > 0, "upgraded without a reply");
    }
});

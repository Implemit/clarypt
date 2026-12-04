//! Bounds-checked reading and length-prefixed writing for TLS structures.
//!
//! Every read returns an error instead of panicking, because the input is
//! whatever a scanned server chose to send.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("input ended early")]
    Truncated,
    #[error("message exceeds the {0}-byte limit")]
    TooLong(usize),
    #[error("malformed: {0}")]
    Malformed(&'static str),
}

/// A cursor over untrusted bytes.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Result<usize, DecodeError> {
        let b = self.take(3)?;
        Ok(usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }

    /// A vector with a one-byte length prefix.
    pub fn vec8(&mut self) -> Result<Reader<'a>, DecodeError> {
        let n = usize::from(self.u8()?);
        Ok(Reader::new(self.take(n)?))
    }

    /// A vector with a two-byte length prefix.
    pub fn vec16(&mut self) -> Result<Reader<'a>, DecodeError> {
        let n = usize::from(self.u16()?);
        Ok(Reader::new(self.take(n)?))
    }

    /// A vector with a three-byte length prefix.
    pub fn vec24(&mut self) -> Result<Reader<'a>, DecodeError> {
        let n = self.u24()?;
        Ok(Reader::new(self.take(n)?))
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Fail if bytes are left over where a structure should have ended.
    pub fn finish(&self, what: &'static str) -> Result<(), DecodeError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Malformed(what))
        }
    }
}

/// Append a big-endian u16.
pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Write `body` with a length prefix of `width` bytes (1, 2 or 3).
/// Returns `None` if the body does not fit the prefix.
pub fn put_vec(out: &mut Vec<u8>, width: usize, body: &[u8]) -> Option<()> {
    let len = body.len();
    match width {
        1 => out.push(u8::try_from(len).ok()?),
        2 => put_u16(out, u16::try_from(len).ok()?),
        3 => {
            if len >= 1 << 24 {
                return None;
            }
            let b = u32::try_from(len).ok()?.to_be_bytes();
            out.extend_from_slice(&b[1..]);
        }
        _ => return None,
    }
    out.extend_from_slice(body);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounded() {
        let mut r = Reader::new(&[0x00, 0x05, 0xAA]);
        assert_eq!(r.vec16().err(), Some(DecodeError::Truncated));
        let mut r = Reader::new(&[0xFF]);
        assert_eq!(r.u16().err(), Some(DecodeError::Truncated));
        let mut r = Reader::new(&[]);
        assert_eq!(r.take(usize::MAX).err(), Some(DecodeError::Truncated));
    }

    #[test]
    fn vectors_round_trip() -> Result<(), DecodeError> {
        let mut out = Vec::new();
        put_vec(&mut out, 3, b"abc").ok_or(DecodeError::Malformed("write"))?;
        put_vec(&mut out, 1, b"").ok_or(DecodeError::Malformed("write"))?;
        let mut r = Reader::new(&out);
        assert_eq!(r.vec24()?.rest(), b"abc");
        assert!(r.vec8()?.is_empty());
        r.finish("trailing")
    }

    #[test]
    fn put_vec_rejects_oversize() {
        let mut out = Vec::new();
        assert!(put_vec(&mut out, 1, &[0; 256]).is_none());
        assert!(put_vec(&mut out, 4, b"x").is_none());
    }
}

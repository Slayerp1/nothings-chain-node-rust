//! Strict, canonical binary encoding. Decoding rejects anything that would
//! re-encode differently (non-minimal varints, trailing bytes).

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unexpected end of data")]
    Eof,
    #[error("non-canonical varint")]
    NonCanonicalVarint,
    #[error("length exceeds limit")]
    TooLarge,
    #[error("trailing bytes after object")]
    Trailing,
    #[error("valid bytes in a form that is not the one canonical encoding")]
    NonCanonical,
}

pub fn write_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0xfc => out.push(v as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(v as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

/// Room reserved up front for a decoded list is capped at this many bytes. A count
/// read from untrusted data is only checked against the bytes left, at the smallest
/// size an item can have on the wire, while the item in memory may be many times
/// larger (a `Transaction` is 80 bytes plus its heap data). Reserving `n` items at
/// once could therefore turn an 8 MB message into a 650 MB allocation. Past the cap
/// the vector grows as items are actually decoded, each of which consumes real bytes.
pub const MAX_PREALLOC_BYTES: usize = 64 * 1024;

/// An empty vector with room for `n` items, but never more than `MAX_PREALLOC_BYTES`.
pub fn prealloc<T>(n: usize) -> Vec<T> {
    Vec::with_capacity(n.min(MAX_PREALLOC_BYTES / std::mem::size_of::<T>().max(1)))
}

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

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        if self.remaining() < N {
            return Err(DecodeError::Eof);
        }
        let mut a = [0u8; N];
        a.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(a)
    }

    /// The next `n` bytes (the caller has already bounded `n`).
    pub fn bytes(&mut self, n: usize) -> Result<Vec<u8>, DecodeError> {
        if self.remaining() < n {
            return Err(DecodeError::Eof);
        }
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(v)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub fn varint(&mut self) -> Result<u64, DecodeError> {
        match self.u8()? {
            0xfd => {
                let v = u16::from_le_bytes(self.array()?) as u64;
                if v < 0xfd { Err(DecodeError::NonCanonicalVarint) } else { Ok(v) }
            }
            0xfe => {
                let v = u32::from_le_bytes(self.array()?) as u64;
                if v <= 0xffff { Err(DecodeError::NonCanonicalVarint) } else { Ok(v) }
            }
            0xff => {
                let v = u64::from_le_bytes(self.array()?);
                if v <= 0xffff_ffff { Err(DecodeError::NonCanonicalVarint) } else { Ok(v) }
            }
            n => Ok(n as u64),
        }
    }

    /// Read an element count, refusing counts that cannot possibly fit in the
    /// remaining bytes (prevents huge pre-allocations from hostile input).
    pub fn count(&mut self, min_item_size: usize) -> Result<usize, DecodeError> {
        let n = self.varint()?;
        let n = usize::try_from(n).map_err(|_| DecodeError::TooLarge)?;
        if n.checked_mul(min_item_size).is_none_or(|b| b > self.remaining()) {
            return Err(DecodeError::TooLarge);
        }
        Ok(n)
    }

    pub fn finish(self) -> Result<(), DecodeError> {
        if self.remaining() == 0 { Ok(()) } else { Err(DecodeError::Trailing) }
    }
}

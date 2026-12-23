//! A bounds-checked cursor that knows its absolute position.

use crate::error::{Error, ErrorKind, Result};

/// Byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

/// Where a fact came from: an absolute offset and a length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Span {
    /// Absolute offset of the first byte.
    pub offset: u64,
    /// Number of bytes.
    pub len: u64,
}

/// A cursor over untrusted bytes.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    base: u64,
    endian: Endian,
}

macro_rules! ints {
    ($($(#[$doc:meta])* $name:ident $ty:ty;)*) => {$(
        $(#[$doc])*
        pub fn $name(&mut self) -> Result<$ty> {
            let bytes = self.array()?;
            Ok(match self.endian {
                Endian::Little => <$ty>::from_le_bytes(bytes),
                Endian::Big => <$ty>::from_be_bytes(bytes),
            })
        }
    )*};
}

impl<'a> Reader<'a> {
    /// A little-endian reader starting at offset 0.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            base: 0,
            endian: Endian::Little,
        }
    }
    /// Sets the byte order.
    pub fn with_endian(mut self, endian: Endian) -> Self {
        self.endian = endian;
        self
    }
    /// Sets the absolute offset of the first byte, used in errors and spans.
    pub fn with_base(mut self, base: u64) -> Self {
        self.base = base;
        self
    }
    /// The current byte order.
    pub fn endian(&self) -> Endian {
        self.endian
    }
    /// Position relative to the start of this reader.
    pub fn position(&self) -> usize {
        self.pos
    }
    /// Absolute offset of the next byte.
    pub fn offset(&self) -> u64 {
        self.base.saturating_add(self.pos as u64)
    }
    /// Bytes left.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    /// True when nothing is left.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
    /// Moves to a position relative to the start. The end itself is allowed.
    pub fn seek(&mut self, pos: u64) -> Result<()> {
        match usize::try_from(pos) {
            Ok(p) if p <= self.data.len() => {
                self.pos = p;
                Ok(())
            }
            _ => Err(Error::new(
                ErrorKind::Truncated,
                self.base.saturating_add(pos),
                "seek past the end",
            )),
        }
    }
    /// Skips `n` bytes.
    pub fn skip(&mut self, n: u64) -> Result<()> {
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        self.take(n).map(|_| ())
    }
    /// Takes the next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Error::new(
                ErrorKind::Truncated,
                self.offset(),
                format!("needed {n} bytes, {} left", self.remaining()),
            ));
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    /// Looks at the next `n` bytes without moving.
    pub fn peek(&self, n: usize) -> Option<&'a [u8]> {
        self.data.get(self.pos..self.pos.checked_add(n)?)
    }
    /// Takes a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    /// A reader over `len` bytes at `pos`, keeping absolute offsets and order.
    pub fn sub(&self, pos: u64, len: u64) -> Result<Reader<'a>> {
        let fail = || {
            Error::new(
                ErrorKind::Truncated,
                self.base.saturating_add(pos),
                format!("range of {len} bytes is outside the data"),
            )
        };
        let start = usize::try_from(pos).map_err(|_| fail())?;
        let len = usize::try_from(len).map_err(|_| fail())?;
        let end = start.checked_add(len).ok_or_else(fail)?;
        let data = self.data.get(start..end).ok_or_else(fail)?;
        Ok(Reader {
            data,
            pos: 0,
            base: self.base.saturating_add(pos),
            endian: self.endian,
        })
    }
    /// Everything this reader covers, regardless of position.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }
    ints! {
        /// Reads a `u8`.
        u8 u8;
        /// Reads a `u16`.
        u16 u16;
        /// Reads a `u32`.
        u32 u32;
        /// Reads a `u64`.
        u64 u64;
        /// Reads an `i8`.
        i8 i8;
        /// Reads an `i16`.
        i16 i16;
        /// Reads an `i32`.
        i32 i32;
        /// Reads an `i64`.
        i64 i64;
    }
    /// Reads bytes up to a NUL, which is consumed but not returned.
    pub fn cstr(&mut self, max: usize) -> Result<&'a [u8]> {
        let rest = &self.data[self.pos..];
        match rest
            .iter()
            .take(max.saturating_add(1))
            .position(|&b| b == 0)
        {
            Some(n) => {
                self.pos += n + 1;
                Ok(&rest[..n])
            }
            None if rest.len() > max => Err(Error::limit(
                self.offset(),
                format!("string longer than {max} bytes"),
            )),
            None => Err(Error::new(
                ErrorKind::Truncated,
                self.offset(),
                "unterminated string",
            )),
        }
    }
    /// Reads an unsigned LEB128 number of at most `bits` bits (up to 64).
    pub fn uleb(&mut self, bits: u32) -> Result<u64> {
        let start = self.offset();
        let bits = bits.min(64);
        let (mut value, mut shift) = (0u64, 0u32);
        loop {
            let byte = self.u8()?;
            let low = u64::from(byte & 0x7f);
            let room = bits.saturating_sub(shift);
            if room == 0 || (room < 7 && low >> room != 0) {
                return Err(Error::malformed(
                    start,
                    format!("LEB128 wider than {bits} bits"),
                ));
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }
    /// Reads a signed LEB128 number of at most `bits` bits (up to 64).
    pub fn sleb(&mut self, bits: u32) -> Result<i64> {
        let start = self.offset();
        let bits = bits.clamp(1, 64);
        let (mut value, mut shift) = (0i128, 0u32);
        loop {
            let byte = self.u8()?;
            if shift >= bits {
                return Err(Error::malformed(
                    start,
                    format!("LEB128 wider than {bits} bits"),
                ));
            }
            value |= i128::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    value -= 1i128 << shift;
                }
                let limit = 1i128 << (bits - 1);
                if value < -limit || value >= limit {
                    return Err(Error::malformed(
                        start,
                        format!("LEB128 wider than {bits} bits"),
                    ));
                }
                return Ok(value as i64);
            }
        }
    }
}

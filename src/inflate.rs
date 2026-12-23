//! DEFLATE (RFC 1951), zlib (RFC 1950) and gzip (RFC 1952) decompression.
//!
//! Output never exceeds the limit given by the caller, so a small input
//! cannot expand into more memory than was agreed to.

use crate::error::{Error, ErrorKind, Result};
use crate::hash::{adler32, crc32};
use crate::reader::Reader;
use std::sync::OnceLock;

/// Decompressed data and how much input it used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inflated {
    /// The decompressed bytes.
    pub data: Vec<u8>,
    /// Input bytes consumed, including headers and trailers.
    pub consumed: usize,
}

const FAST: u32 = 10;
const MAX_BITS: usize = 15;
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    hold: u64,
    count: u32,
}

impl Bits<'_> {
    fn refill(&mut self) {
        while self.count <= 56 {
            let Some(&b) = self.data.get(self.pos) else {
                break;
            };
            self.hold |= u64::from(b) << self.count;
            self.count += 8;
            self.pos += 1;
        }
    }
    fn used(&self) -> usize {
        self.pos - (self.count / 8) as usize
    }
    fn truncated(&self) -> Error {
        Error::new(ErrorKind::Truncated, self.used() as u64, "compressed data")
    }
    fn drop(&mut self, n: u32) -> Result<()> {
        if n > self.count {
            return Err(self.truncated());
        }
        self.hold >>= n;
        self.count -= n;
        Ok(())
    }
    fn take(&mut self, n: u32) -> Result<u32> {
        if self.count < n {
            self.refill();
        }
        let v = (self.hold & ((1 << n) - 1)) as u32;
        self.drop(n)?;
        Ok(v)
    }
}

/// A canonical Huffman code: a direct table for short codes, counts for the rest.
struct Huffman {
    fast: Vec<u16>,
    count: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8], at: u64) -> Result<Self> {
        let mut count = [0u16; MAX_BITS + 1];
        for &l in lengths {
            count[usize::from(l)] += 1;
        }
        count[0] = 0;
        let used: u32 = count.iter().map(|&c| u32::from(c)).sum();
        let mut left = 1i32;
        for &c in &count[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(Error::malformed(at, "over-subscribed Huffman code"));
            }
        }
        // RFC 1951 allows an incomplete code only when it has at most one symbol.
        if left > 0 && !(used == 0 || (used == 1 && count[1] == 1)) {
            return Err(Error::malformed(at, "incomplete Huffman code"));
        }
        let mut next = [0u16; MAX_BITS + 2];
        let mut code = [0u32; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            next[len + 1] = next[len] + count[len];
            code[len + 1] = (code[len] + u32::from(count[len])) << 1;
        }
        let mut symbols = vec![0u16; used as usize];
        let mut fast = vec![0u16; 1 << FAST];
        for (sym, &l) in lengths.iter().enumerate() {
            let len = usize::from(l);
            if len == 0 {
                continue;
            }
            symbols[usize::from(next[len])] = sym as u16;
            next[len] += 1;
            let c = code[len];
            code[len] += 1;
            if len as u32 <= FAST {
                let mut i = (c.reverse_bits() >> (32 - len as u32)) as usize;
                while i < fast.len() {
                    fast[i] = (sym as u16) << 4 | len as u16;
                    i += 1 << len;
                }
            }
        }
        Ok(Self {
            fast,
            count,
            symbols,
        })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16> {
        if bits.count < MAX_BITS as u32 {
            bits.refill();
        }
        let entry = self.fast[(bits.hold & ((1 << FAST) - 1)) as usize];
        if entry != 0 {
            bits.drop(u32::from(entry & 15))?;
            return Ok(entry >> 4);
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAX_BITS {
            code |= (bits.hold >> (len - 1) & 1) as i32;
            let n = i32::from(self.count[len]);
            if code - n < first {
                bits.drop(len as u32)?;
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        if bits.count < MAX_BITS as u32 {
            return Err(bits.truncated());
        }
        Err(Error::malformed(bits.used() as u64, "invalid Huffman code"))
    }
}

fn dynamic(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman)> {
    let at = bits.used() as u64;
    let nlen = bits.take(5)? as usize + 257;
    let ndist = bits.take(5)? as usize + 1;
    let ncode = bits.take(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(Error::malformed(at, "too many Huffman symbols"));
    }
    let mut lengths = [0u8; 19];
    for &i in &ORDER[..ncode] {
        lengths[i] = bits.take(3)? as u8;
    }
    let meta = Huffman::new(&lengths, at)?;
    let mut lengths = [0u8; 286 + 30];
    let total = nlen + ndist;
    let mut i = 0;
    while i < total {
        let sym = meta.decode(bits)?;
        let (value, repeat) = match sym {
            0..=15 => (sym as u8, 1),
            16 if i == 0 => return Err(Error::malformed(at, "repeat with nothing before it")),
            16 => (lengths[i - 1], 3 + bits.take(2)? as usize),
            17 => (0, 3 + bits.take(3)? as usize),
            _ => (0, 11 + bits.take(7)? as usize),
        };
        if i + repeat > total {
            return Err(Error::malformed(at, "code lengths overflow the table"));
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return Err(Error::malformed(at, "block has no end code"));
    }
    Ok((
        Huffman::new(&lengths[..nlen], at)?,
        Huffman::new(&lengths[nlen..total], at)?,
    ))
}

/// The fixed codes are built once: a stream of tiny fixed blocks must stay cheap.
fn fixed() -> Result<&'static (Huffman, Huffman)> {
    static FIXED: OnceLock<Result<(Huffman, Huffman)>> = OnceLock::new();
    let built = FIXED.get_or_init(|| {
        let mut l = [8u8; 288];
        l[144..256].fill(9);
        l[256..280].fill(7);
        Ok((Huffman::new(&l, 0)?, Huffman::new(&[5; 32], 0)?))
    });
    built.as_ref().map_err(Clone::clone)
}

/// Decompresses a raw DEFLATE stream, producing at most `max_out` bytes.
///
/// Error offsets are relative to `data`.
pub fn inflate(data: &[u8], max_out: usize) -> Result<Inflated> {
    let mut bits = Bits {
        data,
        pos: 0,
        hold: 0,
        count: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    let too_big = |b: &Bits<'_>| {
        Error::limit(
            b.used() as u64,
            format!("decompressed data exceeds {max_out} bytes"),
        )
    };
    loop {
        let last = bits.take(1)? == 1;
        let built;
        let (lit, dist) = match bits.take(2)? {
            0 => {
                let partial = bits.count % 8;
                bits.drop(partial)?;
                let len = bits.take(16)? as usize;
                let check = bits.take(16)? as usize;
                if len != !check & 0xffff {
                    return Err(Error::malformed(bits.used() as u64, "stored block length"));
                }
                let start = bits.used();
                let block = data
                    .get(start..start + len)
                    .ok_or_else(|| bits.truncated())?;
                if len > max_out - out.len() {
                    return Err(too_big(&bits));
                }
                out.extend_from_slice(block);
                bits = Bits {
                    data,
                    pos: start + len,
                    hold: 0,
                    count: 0,
                };
                if last {
                    break;
                }
                continue;
            }
            1 => fixed()?,
            2 => {
                built = dynamic(&mut bits)?;
                &built
            }
            _ => return Err(Error::malformed(bits.used() as u64, "reserved block type")),
        };
        loop {
            let sym = usize::from(lit.decode(&mut bits)?);
            if sym < 256 {
                if out.len() == max_out {
                    return Err(too_big(&bits));
                }
                out.push(sym as u8);
                continue;
            }
            if sym == 256 {
                break;
            }
            let bad = |b: &Bits<'_>, what: &str| Error::malformed(b.used() as u64, what);
            let i = sym - 257;
            let base = *LEN_BASE.get(i).ok_or_else(|| bad(&bits, "length code"))?;
            let len = usize::from(base) + bits.take(u32::from(LEN_EXTRA[i]))? as usize;
            let i = usize::from(dist.decode(&mut bits)?);
            let base = *DIST_BASE
                .get(i)
                .ok_or_else(|| bad(&bits, "distance code"))?;
            let back = usize::from(base) + bits.take(u32::from(DIST_EXTRA[i]))? as usize;
            if back > out.len() {
                return Err(bad(&bits, "distance reaches before the start"));
            }
            if len > max_out - out.len() {
                return Err(too_big(&bits));
            }
            let from = out.len() - back;
            if back >= len {
                out.extend_from_within(from..from + len);
            } else {
                for k in 0..len {
                    out.push(out[from + k]);
                }
            }
        }
        if last {
            break;
        }
    }
    Ok(Inflated {
        data: out,
        consumed: bits.used(),
    })
}

fn shift(mut e: Error, by: usize) -> Error {
    e.offset += by as u64;
    e
}

/// Decompresses a zlib stream and checks its Adler-32.
pub fn zlib(data: &[u8], max_out: usize) -> Result<Inflated> {
    let mut r = Reader::new(data);
    let (cmf, flg) = (r.u8()?, r.u8()?);
    if cmf & 15 != 8 || cmf >> 4 > 7 || (u32::from(cmf) << 8 | u32::from(flg)) % 31 != 0 {
        return Err(Error::malformed(0, "zlib header"));
    }
    if flg & 0x20 != 0 {
        return Err(Error::unsupported(1, "zlib preset dictionary"));
    }
    let body = inflate(&data[2..], max_out).map_err(|e| shift(e, 2))?;
    let end = 2 + body.consumed;
    r.seek(end as u64)?;
    if u32::from_be_bytes(r.array()?) != adler32(&body.data) {
        return Err(Error::malformed(end as u64, "Adler-32 mismatch"));
    }
    Ok(Inflated {
        data: body.data,
        consumed: end + 4,
    })
}

/// Decompresses one gzip member and checks its CRC-32 and size.
pub fn gzip(data: &[u8], max_out: usize) -> Result<Inflated> {
    let mut r = Reader::new(data);
    if r.array()? != [0x1f, 0x8b, 8] {
        return Err(Error::malformed(0, "gzip header"));
    }
    let flags = r.u8()?;
    if flags & 0xe0 != 0 {
        return Err(Error::malformed(3, "reserved gzip flags"));
    }
    r.skip(6)?;
    if flags & 4 != 0 {
        let n = r.u16()?;
        r.skip(u64::from(n))?;
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            r.cstr(1 << 16)?;
        }
    }
    if flags & 2 != 0 {
        let end = r.position();
        if r.u16()? != crc32(&data[..end]) as u16 {
            return Err(Error::malformed(end as u64, "gzip header CRC mismatch"));
        }
    }
    let start = r.position();
    let body = inflate(&data[start..], max_out).map_err(|e| shift(e, start))?;
    let end = start + body.consumed;
    r.seek(end as u64)?;
    if r.u32()? != crc32(&body.data) {
        return Err(Error::malformed(end as u64, "CRC-32 mismatch"));
    }
    if r.u32()? != body.data.len() as u32 {
        return Err(Error::malformed(end as u64 + 4, "gzip size mismatch"));
    }
    Ok(Inflated {
        data: body.data,
        consumed: end + 8,
    })
}

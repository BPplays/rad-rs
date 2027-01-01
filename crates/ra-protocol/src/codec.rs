//! A small *bidirectional* codec toolkit.
//!
//! A wire layout is written **once**, as `fn code<C: Coder>(&mut self, c: &mut C)`.
//! Run with a [`Writer`] it serialises `self`; run with a [`Reader`] it fills `self`
//! in from bytes. Every primitive takes `&mut` so one call can either read from or
//! write into the field.
//!
//! Where a field needs a conversion the pattern is always: derive the raw wire
//! value, code it, then re-derive the field from the raw value. When writing, the
//! re-derivation is a no-op.
//!
//! # Extending
//! * New field type: `impl Wire for It` (blank value + one `code`).
//! * New option / message: see `wire.rs` (`ra_options!`) and [`Icmpv6Message`](crate::Icmpv6Message).
//! * New out-of-band decoding input (like the link-layer format): add a field to
//!   [`Context`]; layouts read it with `c.ctx()`.

use crate::link_layer_types::{AddressFormat, LinkLayerError};
use crate::units::ValueOutOfRange;
use std::fmt;
use std::net::Ipv6Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Ran out of bytes while decoding.
    Truncated,
    /// ICMPv6 type/code is not the message being decoded.
    WrongMessage { icmp_type: u8, code: u8 },
    /// ICMPv6 checksum did not match (only from the `decode_verified*` methods).
    BadChecksum,
    /// A number outside the range of its wire field (names the type).
    OutOfRange(&'static str),
    /// Structurally invalid data (either direction).
    Invalid(&'static str),
    /// From the link-layer address option codec.
    LinkLayer(LinkLayerError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated packet"),
            Error::WrongMessage { icmp_type, code } => {
                write!(f, "unexpected ICMPv6 message (type {icmp_type}, code {code})")
            }
            Error::BadChecksum => write!(f, "bad ICMPv6 checksum"),
            Error::OutOfRange(t) => write!(f, "value out of range for {t}"),
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::LinkLayer(e) => write!(f, "link-layer address option: {e}"),
        }
    }
}
impl std::error::Error for Error {}

impl From<LinkLayerError> for Error {
    fn from(e: LinkLayerError) -> Self {
        Error::LinkLayer(e)
    }
}
impl From<ValueOutOfRange> for Error {
    fn from(_: ValueOutOfRange) -> Self {
        Error::OutOfRange("field")
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn ensure(cond: bool, msg: &'static str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Error::Invalid(msg))
    }
}

/// Information the wire format can't supply but decoding needs.
///
/// Build with `Context::default().with_...`; the struct is `#[non_exhaustive]` so
/// fields can be added without breaking callers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Context {
    /// How to interpret Source Link-Layer Address options. An SLLA option does not
    /// say which link technology it carries, so this has to come from the interface.
    ///
    /// `None` decodes to [`LinkLayerAddress::Other`](crate::LinkLayerAddress::Other)
    /// holding the option's *entire* payload, padding included; that re-encodes
    /// byte-for-byte.
    pub link_format: Option<AddressFormat>,
}

impl Context {
    pub fn with_link_format(mut self, format: AddressFormat) -> Self {
        self.link_format = Some(format);
        self
    }
}

/// Either a [`Writer`] or a [`Reader`].
pub trait Coder: Sized {
    /// `true` for readers. Needed only where decoding must *construct* a value
    /// before coding its fields, or skip a check that only makes sense for values
    /// the caller supplied.
    const DECODING: bool;

    fn ctx(&self) -> &Context;

    /// Fixed-size bytes.
    fn array<const N: usize>(&mut self, v: &mut [u8; N]) -> Result<()>;
    /// Exactly `n` bytes (writer checks `v.len() == n`).
    fn vec(&mut self, v: &mut Vec<u8>, n: usize) -> Result<()>;
    /// Everything left in the current region.
    fn rest(&mut self, v: &mut Vec<u8>) -> Result<()>;
    /// `n` reserved bytes: zeros on write, ignored on read.
    fn skip(&mut self, n: usize) -> Result<()>;
    /// Bytes left in the current region (always 0 for writers).
    fn remaining(&self) -> usize;
    /// True if only zero bytes are left (always true for writers).
    fn only_zeros_remain(&self) -> bool;
    /// An NDP-style TLV: `type`, `length` (in 8-octet units, covering the whole
    /// option), body, zero padding to a multiple of 8. The closure codes the body;
    /// on read it sees a region bounded to this option.
    fn tlv(&mut self, ty: &mut u8, f: impl FnOnce(&mut Self, u8) -> Result<()>) -> Result<()>;

    fn u8(&mut self, v: &mut u8) -> Result<()> {
        let mut a = [*v];
        self.array(&mut a)?;
        *v = a[0];
        Ok(())
    }
    fn u16(&mut self, v: &mut u16) -> Result<()> {
        let mut a = v.to_be_bytes();
        self.array(&mut a)?;
        *v = u16::from_be_bytes(a);
        Ok(())
    }
    fn u32(&mut self, v: &mut u32) -> Result<()> {
        let mut a = v.to_be_bytes();
        self.array(&mut a)?;
        *v = u32::from_be_bytes(a);
        Ok(())
    }
}

/// A type with a wire layout, described once for both directions.
pub trait Wire: Sized {
    /// A placeholder value for the decoder to fill in.
    fn blank() -> Self;
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()>;
}

impl Wire for u8 {
    fn blank() -> Self {
        0
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        c.u8(self)
    }
}
impl Wire for u16 {
    fn blank() -> Self {
        0
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        c.u16(self)
    }
}
impl Wire for u32 {
    fn blank() -> Self {
        0
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        c.u32(self)
    }
}
impl Wire for Ipv6Addr {
    fn blank() -> Self {
        Ipv6Addr::UNSPECIFIED
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        let mut o = self.octets();
        c.array(&mut o)?;
        *self = Ipv6Addr::from(o);
        Ok(())
    }
}

/// Repeated items until the current region is used up.
impl<T: Wire> Wire for Vec<T> {
    fn blank() -> Self {
        Vec::new()
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        seq(c, self, T::blank, |c, t| t.code(c))
    }
}

// ---------------------------------------------------------------- Writer

#[derive(Default)]
pub struct Writer {
    pub buf: Vec<u8>,
    ctx: Context,
}

impl Coder for Writer {
    const DECODING: bool = false;

    fn ctx(&self) -> &Context {
        &self.ctx
    }
    fn array<const N: usize>(&mut self, v: &mut [u8; N]) -> Result<()> {
        self.buf.extend_from_slice(v);
        Ok(())
    }
    fn vec(&mut self, v: &mut Vec<u8>, n: usize) -> Result<()> {
        ensure(v.len() == n, "length mismatch")?;
        self.buf.extend_from_slice(v);
        Ok(())
    }
    fn rest(&mut self, v: &mut Vec<u8>) -> Result<()> {
        self.buf.extend_from_slice(v);
        Ok(())
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.buf.resize(self.buf.len() + n, 0);
        Ok(())
    }
    fn remaining(&self) -> usize {
        0
    }
    fn only_zeros_remain(&self) -> bool {
        true
    }
    fn tlv(&mut self, ty: &mut u8, f: impl FnOnce(&mut Self, u8) -> Result<()>) -> Result<()> {
        let start = self.buf.len();
        self.buf.extend_from_slice(&[*ty, 0]);
        f(self, *ty)?;
        while (self.buf.len() - start) % 8 != 0 {
            self.buf.push(0);
        }
        let units = (self.buf.len() - start) / 8;
        ensure(units <= 255, "option longer than 2040 octets")?;
        self.buf[start + 1] = units as u8;
        Ok(())
    }
}

// ---------------------------------------------------------------- Reader

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
    ctx: Context,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8], ctx: Context) -> Self {
        Reader { buf, pos: 0, end: buf.len(), ctx }
    }
}

impl Coder for Reader<'_> {
    const DECODING: bool = true;

    fn ctx(&self) -> &Context {
        &self.ctx
    }
    fn array<const N: usize>(&mut self, v: &mut [u8; N]) -> Result<()> {
        if self.end - self.pos < N {
            return Err(Error::Truncated);
        }
        v.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(())
    }
    fn vec(&mut self, v: &mut Vec<u8>, n: usize) -> Result<()> {
        if self.end - self.pos < n {
            return Err(Error::Truncated);
        }
        *v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(())
    }
    fn rest(&mut self, v: &mut Vec<u8>) -> Result<()> {
        *v = self.buf[self.pos..self.end].to_vec();
        self.pos = self.end;
        Ok(())
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        if self.end - self.pos < n {
            return Err(Error::Truncated);
        }
        self.pos += n;
        Ok(())
    }
    fn remaining(&self) -> usize {
        self.end - self.pos
    }
    fn only_zeros_remain(&self) -> bool {
        self.buf[self.pos..self.end].iter().all(|&b| b == 0)
    }
    fn tlv(&mut self, ty: &mut u8, f: impl FnOnce(&mut Self, u8) -> Result<()>) -> Result<()> {
        let start = self.pos;
        let mut hdr = [0u8; 2];
        self.array(&mut hdr)?;
        *ty = hdr[0];
        let total = hdr[1] as usize * 8;
        ensure(total != 0, "zero-length option")?;
        if self.end - start < total {
            return Err(Error::Truncated);
        }
        let outer_end = self.end;
        self.end = start + total; // the body may not see past its own option
        let r = f(self, hdr[0]);
        self.end = outer_end;
        self.pos = start + total;
        r
    }
}

// ---------------------------------------------------------------- sequences

fn seq_by<C: Coder, T>(
    c: &mut C,
    v: &mut Vec<T>,
    new: impl Fn() -> T,
    more: impl Fn(&C) -> bool,
    mut item: impl FnMut(&mut C, &mut T) -> Result<()>,
) -> Result<()> {
    if C::DECODING {
        v.clear();
        while more(c) {
            let mut t = new();
            item(c, &mut t)?;
            v.push(t);
        }
    } else {
        for t in v.iter_mut() {
            item(c, t)?;
        }
    }
    Ok(())
}

/// Repeat `item` until the region is exhausted.
pub fn seq<C: Coder, T>(
    c: &mut C,
    v: &mut Vec<T>,
    new: impl Fn() -> T,
    item: impl FnMut(&mut C, &mut T) -> Result<()>,
) -> Result<()> {
    seq_by(c, v, new, |c| c.remaining() > 0, item)
}

/// Like [`seq`], but trailing zero bytes count as padding, not as items.
pub fn seq_padded<C: Coder, T>(
    c: &mut C,
    v: &mut Vec<T>,
    new: impl Fn() -> T,
    item: impl FnMut(&mut C, &mut T) -> Result<()>,
) -> Result<()> {
    seq_by(c, v, new, |c| !c.only_zeros_remain(), item)
}

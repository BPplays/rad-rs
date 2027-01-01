use crate::codec::{Coder, Context, Error, Reader, Result, Writer};
use pnet_packet::icmpv6::{checksum, Icmpv6Packet};
use std::net::Ipv6Addr;

/// An ICMPv6 message: the 4-byte header (type, code, checksum) plus a body.
///
/// Implementors describe only the body; header, clone-for-encoding and checksum
/// handling are provided. (Router Solicitation, Neighbor Solicitation, ... would
/// each be a struct plus one `impl` of this trait, reusing the same option codecs.)
pub trait Icmpv6Message: Sized + Default + Clone {
    const TYPE: u8;
    const CODE: u8 = 0;

    /// Everything after the checksum field.
    fn code_body<C: Coder>(&mut self, c: &mut C) -> Result<()>;

    /// ICMPv6 message with the checksum field left zero.
    fn encode_unchecksummed(&self) -> Result<Vec<u8>> {
        let mut w = Writer::default();
        code_message(&mut self.clone(), &mut w)?; // clone: the shared layout takes `&mut`
        Ok(w.buf)
    }

    /// ICMPv6 message with a correct checksum for the given IPv6 addresses.
    fn encode(&self, src: Ipv6Addr, dst: Ipv6Addr) -> Result<Vec<u8>> {
        let mut buf = self.encode_unchecksummed()?;
        let sum = icmpv6_checksum(&buf, src, dst)?;
        buf[2..4].copy_from_slice(&sum.to_be_bytes());
        Ok(buf)
    }

    /// Parse a message; the checksum is not checked.
    fn decode(msg: &[u8]) -> Result<Self> {
        Self::decode_with(msg, &Context::default())
    }

    fn decode_with(msg: &[u8], ctx: &Context) -> Result<Self> {
        let mut m = Self::default();
        code_message(&mut m, &mut Reader::new(msg, ctx.clone()))?;
        Ok(m)
    }

    /// Parse and verify the checksum against the IPv6 source/destination.
    fn decode_verified(msg: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Result<Self> {
        Self::decode_verified_with(msg, src, dst, &Context::default())
    }

    fn decode_verified_with(msg: &[u8], src: Ipv6Addr, dst: Ipv6Addr, ctx: &Context) -> Result<Self> {
        let m = Self::decode_with(msg, ctx)?;
        if u16::from_be_bytes([msg[2], msg[3]]) != icmpv6_checksum(msg, src, dst)? {
            return Err(Error::BadChecksum);
        }
        Ok(m)
    }
}

fn code_message<M: Icmpv6Message, C: Coder>(m: &mut M, c: &mut C) -> Result<()> {
    let (mut ty, mut code) = (M::TYPE, M::CODE);
    c.u8(&mut ty)?;
    c.u8(&mut code)?;
    if ty != M::TYPE || code != M::CODE {
        return Err(Error::WrongMessage { icmp_type: ty, code });
    }
    c.skip(2)?; // checksum: filled in by `encode`, ignored by `decode`
    m.code_body(c)
}

fn icmpv6_checksum(msg: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Result<u16> {
    let pkt = Icmpv6Packet::new(msg).ok_or(Error::Truncated)?;
    Ok(checksum(&pkt, &src, &dst))
}

use crate::codec::{ensure, Coder, Context, Error, Reader, Result, Writer};
use pnet_packet::icmpv6::{checksum, Icmpv6Packet};
use std::net::Ipv6Addr;

/// What the IPv6 header says about a received packet. Neighbor Discovery messages
/// can't be judged (or answered) without it: the hop limit proves the sender is
/// on-link, and the source address is where a reply goes.
///
/// A raw ICMPv6 socket hands the ICMPv6 message over without its IP header, so fill
/// this from the socket's ancillary data (`IPV6_RECVHOPLIMIT`, `IPV6_PKTINFO`) and
/// `recvfrom`; or get it by parsing a whole packet with [`parse_ipv6`](Self::parse_ipv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub hop_limit: u8,
}

impl PacketInfo {
    /// Split an IPv6 packet into its addressing information and ICMPv6 payload.
    /// Bytes past the IPv6 payload length (e.g. link-layer padding) are ignored.
    /// Extension headers aren't supported: ND messages don't use them.
    pub fn parse_ipv6(packet: &[u8]) -> Result<(PacketInfo, &[u8])> {
        if packet.len() < 40 {
            return Err(Error::Truncated);
        }
        ensure(packet[0] >> 4 == 6, "not an IPv6 packet")?;
        ensure(packet[6] == 58, "next header is not ICMPv6 (extension headers are not supported)")?;
        let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
        let icmp = packet[40..].get(..payload_len).ok_or(Error::Truncated)?;
        let addr = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&packet[at..at + 16]).unwrap());
        Ok((PacketInfo { source: addr(8), destination: addr(24), hop_limit: packet[7] }, icmp))
    }
}

/// A message that passed the receiver-side validation of RFC 4861 section 6.1,
/// with the packet information it arrived with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received<M> {
    pub info: PacketInfo,
    pub message: M,
}

/// An ICMPv6 message: the 4-byte header (type, code, checksum) plus a body.
///
/// Implementors describe only the body; header, clone-for-encoding and checksum
/// handling are provided. ([`RouterSolicitation`](crate::RouterSolicitation) and
/// [`RouterAdvertisement`](crate::RouterAdvertisement) are the two so far; Neighbor
/// Solicitation and friends would each be a struct plus one `impl` of this trait.)
pub trait Icmpv6Message: Sized + Default + Clone {
    const TYPE: u8;
    const CODE: u8 = 0;

    /// Everything after the checksum field.
    fn code_body<C: Coder>(&mut self, c: &mut C) -> Result<()>;

    /// Checks specific to this message that a receiver must make on top of the ones
    /// every Neighbor Discovery message gets (hop limit, checksum, type and code,
    /// well-formed options). See RFC 4861 section 6.1. Runs inside [`receive`](Self::receive).
    fn check_received(&self, _info: &PacketInfo) -> Result<()> {
        Ok(())
    }

    /// Decode a message **as a receiver must**: reject it unless the hop limit is 255
    /// (so it cannot have been forwarded from off-link), the checksum is right, the
    /// type/code and options are well-formed, and the message's own rules hold
    /// ([`check_received`](Self::check_received)). `icmp` is the ICMPv6 message without
    /// its IP header.
    fn receive(icmp: &[u8], info: PacketInfo, ctx: &Context) -> Result<Received<Self>> {
        ensure(info.hop_limit == 255, "hop limit must be 255")?;
        let message = Self::decode_verified_with(icmp, info.source, info.destination, ctx)?;
        message.check_received(&info)?;
        Ok(Received { info, message })
    }

    /// [`receive`](Self::receive) for a complete IPv6 packet.
    fn receive_ipv6(packet: &[u8], ctx: &Context) -> Result<Received<Self>> {
        let (info, icmp) = PacketInfo::parse_ipv6(packet)?;
        Self::receive(icmp, info, ctx)
    }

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

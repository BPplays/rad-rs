//! Typed IPv6 Router Advertisements and Router Solicitations <-> ICMPv6 wire bytes.
//!
//! ```
//! use ra_protocol::*;
//! let ra = RouterAdvertisement {
//!     router_lifetime: RouterLifetime::from_secs(1800),
//!     options: vec![RaOption::Mtu(1500)],
//!     ..Default::default()
//! };
//! let (src, dst) = ("fe80::1".parse().unwrap(), "ff02::1".parse().unwrap());
//! let bytes = ra.encode(src, dst).unwrap();
//! assert_eq!(RouterAdvertisement::decode_verified(&bytes, src, dst).unwrap(), ra);
//! ```
//!
//! Receiving a Router Solicitation (a router's side). `receive_ipv6` checks what RFC 4861
//! section 6.1.1 requires (hop limit 255, checksum, well-formed options, no source
//! link-layer address from `::`) and hands back the addresses along with the message:
//!
//! ```
//! use ra_protocol::*;
//! # let (src, mac) = ("fe80::211:22ff:fe33:4455".parse().unwrap(), [0u8, 0x11, 0x22, 0x33, 0x44, 0x55]);
//! # let icmp = RouterSolicitation { options: vec![RsOption::SourceLinkLayerAddress(
//! #     LinkLayerAddress::Ethernet(mac.into()))] }.encode(src, ALL_ROUTERS).unwrap();
//! # let mut packet = vec![0x60, 0, 0, 0, 0, icmp.len() as u8, 58, 255];
//! # packet.extend_from_slice(&src.octets());
//! # packet.extend_from_slice(&ALL_ROUTERS.octets());
//! # packet.extend_from_slice(&icmp);
//! // `packet` is an IPv6 packet (or use `receive` with your own `PacketInfo`
//! // if your socket strips the IP header).
//! let ctx = Context::default().with_link_format(AddressFormat::Ethernet);
//! let rs = RouterSolicitation::receive_ipv6(&packet, &ctx).unwrap();
//! assert_eq!(rs.info.source, src); // where to send the solicited RA
//! assert!(rs.message.source_link_layer_address().is_some());
//! ```
//!
//! Layout of the crate:
//! * [`units`]: wire-range value types (`LifetimeU32`, `RouterLifetime`, ...)
//! * [`link_layer_types`]: link-layer address options
//! * `types`: `RouterAdvertisement`, `RouterSolicitation` and their option enums
//! * [`codec`]: the bidirectional codec (`Coder`, `Wire`, `Context`)
//! * `wire`: **every wire layout**, and the option tables
//! * `message`: ICMPv6 header, checksum and receive-side validation ([`Icmpv6Message`], [`PacketInfo`])

pub mod codec;
pub mod link_layer_types;
mod message;
mod types;
pub mod units;
mod wire;

pub use codec::{Context, Error, Result, Wire};
pub use link_layer_types::{AddressFormat, LinkLayerAddress};
pub use message::{Icmpv6Message, PacketInfo, Received};
pub use types::*;
pub use units::{
    FiniteSecondsNonZeroU32, LifetimeU32, Milliseconds32, RouterLifetime, ScaledLifetime,
    ValueOutOfRange,
};
pub use wire::{option_type, ICMPV6_ROUTER_ADVERT, ICMPV6_ROUTER_SOLICIT};

use std::net::Ipv6Addr;

/// `ff02::1`: every node on the link (where unsolicited RAs go).
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// `ff02::2`: every router on the link (where RSs go).
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

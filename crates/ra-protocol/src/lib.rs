//! Typed IPv6 Router Advertisements <-> ICMPv6 wire bytes.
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
//! Layout of the crate:
//! * [`units`]: wire-range value types (`LifetimeU32`, `RouterLifetime`, ...)
//! * [`link_layer_types`]: link-layer address options
//! * `types`: `RouterAdvertisement`, `RaOption`
//! * [`codec`]: the bidirectional codec (`Coder`, `Wire`, `Context`)
//! * `wire`: **every wire layout**, and the option table
//! * `message`: ICMPv6 header + checksum ([`Icmpv6Message`])

pub mod codec;
pub mod link_layer_types;
mod message;
mod types;
pub mod units;
mod wire;

pub use codec::{Context, Error, Result, Wire};
pub use link_layer_types::{AddressFormat, LinkLayerAddress};
pub use message::Icmpv6Message;
pub use types::*;
pub use units::{
    FiniteSecondsNonZeroU32, LifetimeU32, Milliseconds32, RouterLifetime, ScaledLifetime,
    ValueOutOfRange,
};
pub use wire::{option_type, ICMPV6_ROUTER_ADVERT};

use crate::link_layer_types::LinkLayerAddress;
use crate::units::{LifetimeU32, Milliseconds32, RouterLifetime, ScaledLifetime};
use ipnet::Ipv6Net;
use std::net::Ipv6Addr;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum RouterPreference {
    Low,
    #[default]
    Medium,
    High,
}

impl RouterPreference {
    /// RFC 4191 two-bit encoding.
    pub(crate) fn to_bits(self) -> u8 {
        match self {
            Self::High => 0b01,
            Self::Medium => 0b00,
            Self::Low => 0b11,
        }
    }
    /// Only the low two bits are looked at. The reserved value `0b10` reads as Medium.
    pub(crate) fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b01 => Self::High,
            0b11 => Self::Low,
            _ => Self::Medium,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouterAdvertisement {
    pub current_hop_limit: u8,
    pub managed: bool,
    pub other_config: bool,
    pub preference: RouterPreference,

    pub router_lifetime: RouterLifetime,
    pub reachable_time: Option<Milliseconds32>,
    pub retransmit_timer: Option<Milliseconds32>,

    pub options: Vec<RaOption>,
}

/// Prefix-carrying options hold an `Ipv6Net`. On the wire, bits beyond the prefix
/// length are zero (RFC 4861/4191/8781), so they are masked when encoding **and**
/// decoding; `decode(encode(x)) == x` therefore holds for canonical (`trunc`ated) nets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RaOption {
    /// Decoding needs [`Context::link_format`](crate::Context) to produce a typed address.
    SourceLinkLayerAddress(LinkLayerAddress),

    Mtu(u32),

    PrefixInformation {
        prefix: Ipv6Net,
        on_link: bool,
        autonomous: bool,
        valid_lifetime: LifetimeU32,
        preferred_lifetime: LifetimeU32,
    },

    RouteInformation {
        prefix: Ipv6Net,
        preference: RouterPreference,
        lifetime: LifetimeU32,
    },

    Rdnss {
        servers: Vec<Ipv6Addr>,
        lifetime: LifetimeU32,
    },

    Dnssl {
        domains: Vec<String>,
        lifetime: LifetimeU32,
    },

    /// RFC 8781. The prefix length must be 32, 40, 48, 56, 64 or 96.
    Pref64 {
        prefix: Ipv6Net,
        lifetime: ScaledLifetime,
    },

    /// Any option type without a variant above; `data` is everything after the
    /// two-octet header, padding included. Its type should be one that has no
    /// variant: a known type decodes to its variant, not to `Unknown`.
    Unknown {
        option_type: u8,
        data: Vec<u8>,
    },
}

/// RFC 4861 section 4.1. Everything a solicitation carries is its options; the four
/// reserved octets are zero on send and ignored on receipt, so there is nothing to keep.
///
/// A receiver (a router) mostly wants [`source_link_layer_address`](Self::source_link_layer_address),
/// plus the addresses the packet came with (see [`PacketInfo`](crate::PacketInfo)).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouterSolicitation {
    pub options: Vec<RsOption>,
}

impl RouterSolicitation {
    /// The first Source Link-Layer Address option, if any: where the host can be reached
    /// at layer 2. Decoding it needs [`Context::link_format`](crate::Context).
    pub fn source_link_layer_address(&self) -> Option<&LinkLayerAddress> {
        self.options.iter().find_map(|o| match o {
            RsOption::SourceLinkLayerAddress(a) => Some(a),
            _ => None,
        })
    }
}

/// Options in a Router Solicitation. Only one is defined for it; every other option
/// type, including ones that only make sense in an advertisement, is preserved as `Unknown`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RsOption {
    /// Decoding needs [`Context::link_format`](crate::Context) to produce a typed address.
    SourceLinkLayerAddress(LinkLayerAddress),

    /// Any option type without a variant above; `data` is everything after the
    /// two-octet header, padding included.
    Unknown {
        option_type: u8,
        data: Vec<u8>,
    },
}

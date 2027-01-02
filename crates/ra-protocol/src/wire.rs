//! The wire layouts of the Router Discovery messages and their options. **Each
//! format is described exactly once**, below; encoding and decoding are the same
//! functions run with a `Writer` or a `Reader` (see `codec.rs`).
//!
//! # Adding an option to an existing message
//! 1. Add a variant to the message's option enum in `types.rs` (plus any new field
//!    types, each an `impl Wire`, or a `bounded_int!` in `units.rs`).
//! 2. Add one entry to that enum's `nd_options!` table below. The compiler tells you
//!    if you forget: the generated `match`es are exhaustive over the enum.
//!
//! # Adding a message
//! A struct + option enum in `types.rs`, an `impl Icmpv6Message` (body layout and any
//! receive-side checks) and one `nd_options!` table, all below.

use crate::codec::*;
use crate::link_layer_types::*;
use crate::message::{Icmpv6Message, PacketInfo};
use crate::types::*;
use crate::units::*;
use ipnet::Ipv6Net;
use std::net::Ipv6Addr;

pub const ICMPV6_ROUTER_SOLICIT: u8 = 133;
pub const ICMPV6_ROUTER_ADVERT: u8 = 134;

/// NDP option type numbers (IANA "IPv6 Neighbor Discovery Option Formats").
pub mod option_type {
    pub const SOURCE_LL_ADDR: u8 = 1;
    pub const PREFIX_INFO: u8 = 3;
    pub const MTU: u8 = 5;
    pub const ROUTE_INFO: u8 = 24;
    pub const RDNSS: u8 = 25;
    pub const DNSSL: u8 = 31;
    pub const PREF64: u8 = 38;
}

// ------------------------------------------------------------ the RA itself

impl Icmpv6Message for RouterAdvertisement {
    const TYPE: u8 = ICMPV6_ROUTER_ADVERT;

    fn code_body<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        self.current_hop_limit.code(c)?;

        // M | O | H | Prf(2) | P | reserved(2)
        let mut flags = (self.managed as u8) << 7
            | (self.other_config as u8) << 6
            | self.preference.to_bits() << 3;
        flags.code(c)?;
        self.managed = flags & 0x80 != 0;
        self.other_config = flags & 0x40 != 0;
        self.preference = RouterPreference::from_bits(flags >> 3);

        self.router_lifetime.code(c)?;
        self.reachable_time.code(c)?;
        self.retransmit_timer.code(c)?;
        self.options.code(c)
    }

    /// RFC 4861 section 6.1.2: a router advertisement must come from a link-local address.
    fn check_received(&self, info: &PacketInfo) -> Result<()> {
        ensure(
            info.source.segments()[0] & 0xffc0 == 0xfe80,
            "router advertisement source must be link-local",
        )
    }
}

/// RFC 4861 section 4.1: four reserved octets (zero on send, ignored on receipt), then options.
impl Icmpv6Message for RouterSolicitation {
    const TYPE: u8 = ICMPV6_ROUTER_SOLICIT;

    fn code_body<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        c.skip(4)?;
        self.options.code(c)
    }

    /// RFC 4861 section 6.1.1: a Source Link-Layer Address option must not accompany
    /// the unspecified source address (the sender has no address to be answered at).
    fn check_received(&self, info: &PacketInfo) -> Result<()> {
        if info.source.is_unspecified() {
            ensure(
                !self.options.iter().any(|o| matches!(o, RsOption::SourceLinkLayerAddress(_))),
                "router solicitation from :: must not carry a source link-layer address",
            )?;
        }
        Ok(())
    }
}

// --------------------------------------------------- field types' wire forms

impl Wire for LifetimeU32 {
    fn blank() -> Self {
        Self::Withdraw
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        let mut raw = self.as_secs();
        raw.code(c)?;
        *self = Self::from_secs(raw); // every u32 is a valid lifetime
        Ok(())
    }
}

impl Wire for RouterLifetime {
    fn blank() -> Self {
        Self::NotDefaultRouter
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        let mut raw = self.as_secs();
        raw.code(c)?;
        *self = Self::from_secs(raw);
        Ok(())
    }
}

/// `0` on the wire means "unspecified".
impl Wire for Option<Milliseconds32> {
    fn blank() -> Self {
        None
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        let mut raw = self.map_or(0, Milliseconds32::get);
        raw.code(c)?;
        *self = Milliseconds32::new(raw); // 0 -> None
        Ok(())
    }
}

/// (`LinkLayerAddress` comes from `link_layer_types.rs`, which stays untouched; its
/// `Default` lives here.)
impl Default for LinkLayerAddress {
    fn default() -> Self {
        LinkLayerAddress::Other(Vec::new())
    }
}

/// The body of a Source Link-Layer Address option. Reuses the validation in
/// `link_layer_types`; this only adapts it to the shared TLV framing.
impl Wire for LinkLayerAddress {
    fn blank() -> Self {
        Self::default()
    }
    fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
        if C::DECODING {
            let mut payload = Vec::new();
            c.rest(&mut payload)?;
            *self = match c.ctx().link_format {
                None => LinkLayerAddress::Other(payload),
                Some(format) => {
                    let mut wire = vec![option_type::SOURCE_LL_ADDR, ((payload.len() + 2) / 8) as u8];
                    wire.extend_from_slice(&payload);
                    RawLinkLayerOption::from_owned(wire)?.decode_address(format)?.address
                }
            };
        } else {
            let mut payload = LinkLayerOption::source(self.clone()).encode()?.split_off(2);
            c.rest(&mut payload)?;
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ options

/// `blank!(field)` -> `Default::default()`; only here so a macro can repeat over field names.
/// (Every option field type therefore needs `Default`.)
macro_rules! blank {
    ($_field:ident) => {
        Default::default()
    };
}

/// One invocation per message's option enum:
///
/// ```text
/// nd_options! {
///     enum SomeOption {
///         Variant(a, b)        = option_type::X => |c| { ...code the body with `c`... },
///         Variant { a, b, .. } = option_type::X => |c| { ... },
///     }
/// }
/// ```
/// Inside a body every named field is a `&mut` to the field. The enum (defined in
/// `types.rs`) must also have `Unknown { option_type: u8, data: Vec<u8> }`, which
/// carries every option type without an entry, so nothing is ever dropped.
///
/// From the table this generates, for the enum: `type_code`, `Default`, and `Wire`
/// (the TLV framing plus the dispatch to the right body layout).
macro_rules! nd_options {
    (
        enum $Enum:ident {
            $(
                $(#[$m:meta])*
                $Variant:ident
                    $( ( $($t:ident),+ $(,)? ) )?
                    $( { $($f:ident),+ $(,)? } )?
                    = $code:path => |$c:ident| $body:block
            ),+ $(,)?
        }
    ) => {
        impl $Enum {
            /// The option type number this value is encoded with.
            pub fn type_code(&self) -> u8 {
                match self {
                    $( Self::$Variant { .. } => $code, )+
                    Self::Unknown { option_type, .. } => *option_type,
                }
            }

            /// An empty value of the variant for `ty`; decoding fills it in.
            fn blank_for(ty: u8) -> Self {
                match ty {
                    $( $code => Self::$Variant
                        $( ( $( blank!($t) ),+ ) )?
                        $( { $( $f: blank!($f) ),+ } )?
                    , )+
                    other => Self::Unknown { option_type: other, data: Vec::new() },
                }
            }

            fn code_body<C: Coder>(&mut self, coder: &mut C) -> Result<()> {
                match self {
                    $(
                        Self::$Variant $( ( $($t),+ ) )? $( { $($f),+ } )? => {
                            let $c = &mut *coder;
                            $body
                        }
                    )+
                    Self::Unknown { data, .. } => coder.rest(data),
                }
            }
        }

        impl Default for $Enum {
            fn default() -> Self {
                Self::Unknown { option_type: 0, data: Vec::new() }
            }
        }

        impl Wire for $Enum {
            fn blank() -> Self {
                Self::default()
            }
            fn code<C: Coder>(&mut self, c: &mut C) -> Result<()> {
                let mut ty = self.type_code();
                c.tlv(&mut ty, |c, ty| {
                    if C::DECODING {
                        *self = Self::blank_for(ty);
                    }
                    self.code_body(c)
                })
            }
        }
    };
}

nd_options! {
    enum RaOption {
        SourceLinkLayerAddress(address) = option_type::SOURCE_LL_ADDR => |c| {
            address.code(c)
        },

        Mtu(mtu) = option_type::MTU => |c| {
            c.skip(2)?;
            mtu.code(c)
        },

        PrefixInformation { prefix, on_link, autonomous, valid_lifetime, preferred_lifetime }
            = option_type::PREFIX_INFO => |c| {
            let mut plen = prefix.prefix_len();
            plen.code(c)?;
            let mut flags = (*on_link as u8) << 7 | (*autonomous as u8) << 6;
            flags.code(c)?;
            *on_link = flags & 0x80 != 0;
            *autonomous = flags & 0x40 != 0;
            valid_lifetime.code(c)?;
            preferred_lifetime.code(c)?;
            c.skip(4)?;
            let mut addr = prefix.trunc().addr();
            addr.code(c)?;
            *prefix = Ipv6Net::new(addr, plen)
                .map_err(|_| Error::Invalid("prefix length > 128"))?
                .trunc();
            Ok(())
        },

        RouteInformation { prefix, preference, lifetime } = option_type::ROUTE_INFO => |c| {
            let mut plen = prefix.prefix_len();
            plen.code(c)?;
            ensure(plen <= 128, "route prefix length > 128")?;
            let mut flags = preference.to_bits() << 3;
            flags.code(c)?;
            *preference = RouterPreference::from_bits(flags >> 3);
            lifetime.code(c)?;
            // Only as many prefix octets as the length needs (0, 8 or 16).
            let need = match plen {
                0 => 0,
                1..=64 => 8,
                _ => 16,
            };
            let mut raw = prefix.trunc().addr().octets()[..need].to_vec();
            c.rest(&mut raw)?;
            ensure(raw.len() >= need && raw.len() <= 16, "bad route info length")?;
            let mut oct = [0u8; 16];
            oct[..raw.len()].copy_from_slice(&raw);
            *prefix = Ipv6Net::new(Ipv6Addr::from(oct), plen)
                .map_err(|_| Error::Invalid("prefix length > 128"))?
                .trunc();
            Ok(())
        },

        Rdnss { servers, lifetime } = option_type::RDNSS => |c| {
            c.skip(2)?;
            lifetime.code(c)?;
            servers.code(c)?;
            ensure(!servers.is_empty(), "RDNSS needs at least one server")
        },

        Dnssl { domains, lifetime } = option_type::DNSSL => |c| {
            c.skip(2)?;
            lifetime.code(c)?;
            seq_padded(c, domains, String::new, domain)?;
            ensure(!domains.is_empty(), "DNSSL needs at least one domain")
        },

        Pref64 { prefix, lifetime } = option_type::PREF64 => |c| {
            let plc = pref64_plc(prefix.prefix_len());
            if !C::DECODING {
                ensure(plc.is_some(), "PREF64 prefix length must be 32, 40, 48, 56, 64 or 96")?;
            }
            // Scaled Lifetime (13 bits) | PLC (3 bits)
            let mut word = lifetime.get() << 3 | plc.unwrap_or(0);
            word.code(c)?;
            *lifetime = ScaledLifetime::new(word >> 3).ok_or(Error::OutOfRange("ScaledLifetime"))?;
            let len = pref64_len(word & 0b111).ok_or(Error::Invalid("reserved PREF64 prefix length code"))?;
            // Only the highest 96 bits of the prefix are sent.
            let mut top = [0u8; 12];
            top.copy_from_slice(&prefix.trunc().addr().octets()[..12]);
            c.array(&mut top)?;
            let mut oct = [0u8; 16];
            oct[..12].copy_from_slice(&top);
            *prefix = Ipv6Net::new(Ipv6Addr::from(oct), len)
                .map_err(|_| Error::Invalid("prefix length > 128"))?
                .trunc();
            Ok(())
        },
    }
}

nd_options! {
    enum RsOption {
        // RFC 4861 defines only this option for a Router Solicitation. Anything else a
        // sender includes is kept as `Unknown`, which is what a receiver is told to do
        // with options it doesn't recognise (ignore them) without losing them.
        SourceLinkLayerAddress(address) = option_type::SOURCE_LL_ADDR => |c| {
            address.code(c)
        },
    }
}

/// RFC 8781 Prefix Length Codes.
fn pref64_plc(len: u8) -> Option<u16> {
    Some(match len {
        96 => 0,
        64 => 1,
        56 => 2,
        48 => 3,
        40 => 4,
        32 => 5,
        _ => return None,
    })
}
fn pref64_len(plc: u16) -> Option<u8> {
    Some(match plc {
        0 => 96,
        1 => 64,
        2 => 56,
        3 => 48,
        4 => 40,
        5 => 32,
        _ => return None,
    })
}

/// A domain name as length-prefixed labels ending in a zero octet.
/// (The one place the two directions genuinely differ in shape.)
fn domain<C: Coder>(c: &mut C, name: &mut String) -> Result<()> {
    if C::DECODING {
        name.clear();
        loop {
            let mut len = 0u8;
            c.u8(&mut len)?;
            if len == 0 {
                break;
            }
            ensure(len <= 63, "DNS label longer than 63 octets")?;
            let mut label = Vec::new();
            c.vec(&mut label, len as usize)?;
            ensure(!label.contains(&b'.'), "'.' inside a DNS label")?;
            let label = String::from_utf8(label).map_err(|_| Error::Invalid("non-UTF-8 label"))?;
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&label);
        }
        ensure(!name.is_empty(), "empty domain name")
    } else {
        ensure(!name.is_empty(), "empty domain name")?;
        for label in name.split('.') {
            ensure(!label.is_empty(), "empty DNS label (trailing dot?)")?;
            ensure(label.len() <= 63, "DNS label longer than 63 octets")?;
            let mut len = label.len() as u8;
            c.u8(&mut len)?;
            c.vec(&mut label.as_bytes().to_vec(), label.len())?;
        }
        c.u8(&mut 0)
    }
}

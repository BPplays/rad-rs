//! Typed support for the ICMPv6 Neighbor Discovery Source/Target Link-Layer
//! Address options (option types 1 and 2 from RFC 4861).
//!
//! The module deliberately separates:
//!
//! - [`LinkLayerAddress`], a semantic representation of a known address;
//! - [`LinkLayerOption`], a typed option that can be encoded canonically; and
//! - [`RawLinkLayerOption`], an exact, lossless view of a received option.
//!
//! A raw option is the right representation when the link technology is not
//! known. Its address length cannot safely be inferred from the option length:
//! that field describes the *whole padded option*, not just the address.
//!
//! # Examples
//!
//! ```
//! use macaddr::MacAddr6;
//! use nd_link_layer::{LinkLayerAddress, LinkLayerOption};
//!
//! let address = LinkLayerAddress::Ethernet(MacAddr6::new(
//!     0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
//! ));
//! let option = LinkLayerOption::source(address);
//!
//! assert_eq!(
//!     option.encode().unwrap(),
//!     [1, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
//! );
//! ```
//!
//! # Standards
//!
//! - RFC 4861, section 4.6.1: option types, 8-octet length units.
//! - RFC 4944, section 8: IEEE 802.15.4 EUI-64 and short-address encodings.
//! - RFC 4391, sections 9.1.1 and 9.3: InfiniBand address and its two-octet
//!   leading pad in the ND option.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::convert::TryFrom;
use std::fmt;

use macaddr::{MacAddr6, MacAddr8};

/// ICMPv6 Neighbor Discovery link-layer address option type.
///
/// RFC 4861 assigns type 1 to Source Link-Layer Address and type 2 to Target
/// Link-Layer Address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LinkLayerOptionType {
    Source = 1,
    Target = 2,
}

impl TryFrom<u8> for LinkLayerOptionType {
    type Error = LinkLayerError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Source),
            2 => Ok(Self::Target),
            other => Err(LinkLayerError::InvalidOptionType(other)),
        }
    }
}

/// IEEE 802.15.4 16-bit short address.
///
/// The two octets are stored in the exact order in which they appear in the
/// SLLA/TLLA option. This type intentionally does not assume host byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ieee802154ShortAddress(pub [u8; 2]);

/// IP over InfiniBand (IPoIB) link-layer address as defined by RFC 4391
/// section 9.1.1.
///
/// The 20-octet address consists of a reserved octet, a 24-bit Queue Pair
/// Number (QPN), and a 16-octet GID. The reserved octet is set to zero when
/// constructing or serializing this typed value. It is ignored when decoding
/// a typed value, as RFC 4391 specifies for receivers.
///
/// The *two additional zero octets* required by RFC 4391 section 9.3 are not
/// part of this address. They are added by [`LinkLayerOption::encode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InfiniBandAddress {
    bytes: [u8; 20],
}

impl InfiniBandAddress {
    /// Largest value representable by the 24-bit QPN field.
    pub const MAX_QPN: u32 = 0x00ff_ffff;

    /// Creates an IPoIB address. The reserved octet is initialized to zero.
    pub fn new(qpn: u32, gid: [u8; 16]) -> Result<Self, LinkLayerError> {
        if qpn > Self::MAX_QPN {
            return Err(LinkLayerError::InvalidQpn(qpn));
        }

        let qpn_bytes = qpn.to_be_bytes();
        let mut bytes = [0u8; 20];
        // bytes[0] is the reserved octet and MUST be zero on transmission.
        bytes[1..4].copy_from_slice(&qpn_bytes[1..4]);
        bytes[4..20].copy_from_slice(&gid);

        Ok(Self { bytes })
    }

    /// Creates a typed address from its 20-octet wire representation.
    ///
    /// The reserved octet is ignored and normalized to zero. Use
    /// [`RawLinkLayerOption`] when the original wire bytes must be preserved
    /// exactly, including reserved fields.
    pub fn from_wire_bytes(mut bytes: [u8; 20]) -> Self {
        bytes[0] = 0;
        Self { bytes }
    }

    /// Returns the 24-bit Queue Pair Number.
    pub fn qpn(&self) -> u32 {
        u32::from_be_bytes([0, self.bytes[1], self.bytes[2], self.bytes[3]])
    }

    /// Returns the GID as its 16 wire-order octets.
    pub fn gid(&self) -> &[u8; 16] {
        // The slice has a statically known length due to the private fixed-size
        // backing array and the fixed range.
        self.bytes[4..20]
            .try_into()
            .expect("InfiniBand GID range is exactly 16 octets")
    }

    /// Returns the 20-octet IPoIB address, excluding the SLLA/TLLA prefix.
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.bytes
    }
}

/// Semantic representation of a link-layer address used by an ND option.
///
/// The `Ethernet` and `Eui48` variants have identical wire representations but
/// retain their distinct meanings for callers. Likewise, `Eui64` and
/// `Ieee802154Extended` both use an eight-octet EUI representation but identify
/// different link-layer contexts.
///
/// `Other` contains address octets only, not an already encoded ND option and
/// not its alignment padding. For a received unknown format, prefer
/// [`RawLinkLayerOption`] so the complete option is preserved losslessly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkLayerAddress {
    /// IEEE 802 Ethernet MAC-48 address.
    Ethernet(MacAddr6),

    /// Generic EUI-48 address.
    Eui48(MacAddr6),

    /// Generic EUI-64 address.
    Eui64(MacAddr8),

    /// IEEE 802.15.4 16-bit short address.
    Ieee802154Short(Ieee802154ShortAddress),

    /// IEEE 802.15.4 64-bit extended address.
    Ieee802154Extended(MacAddr8),

    /// IP over InfiniBand 20-octet address.
    InfiniBand(InfiniBandAddress),

    /// Address octets for another link technology.
    Other(Vec<u8>),
}

impl LinkLayerAddress {
    /// Returns the address octets without ND-option-specific prefix or
    /// alignment padding.
    ///
    /// The returned [`Cow`] is borrowed for every current variant. Returning
    /// `Cow` keeps the API able to accommodate future address representations
    /// that need a temporary serialized form without forcing allocations for
    /// ordinary MAC/EUI addresses.
    pub fn as_bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Ethernet(address) | Self::Eui48(address) => {
                Cow::Borrowed(address.as_bytes())
            }
            Self::Eui64(address) | Self::Ieee802154Extended(address) => {
                Cow::Borrowed(address.as_bytes())
            }
            Self::Ieee802154Short(address) => Cow::Borrowed(&address.0),
            Self::InfiniBand(address) => Cow::Borrowed(address.as_bytes()),
            Self::Other(address) => Cow::Borrowed(address.as_slice()),
        }
    }

    fn option_prefix_len(&self) -> usize {
        match self {
            // RFC 4391 section 9.3 requires two zero octets before the 20-octet
            // IPoIB address to make the option exactly 24 octets long.
            Self::InfiniBand(_) => 2,
            _ => 0,
        }
    }
}

/// The interpretation to apply to a received Source/Target Link-Layer Address
/// option.
///
/// The option itself does not identify its link technology. The caller must
/// obtain this information from the interface or link-layer context; address
/// length alone is not sufficient to identify the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFormat {
    Ethernet,
    Eui48,
    Eui64,
    Ieee802154Short,
    Ieee802154Extended,
    InfiniBand,
}

impl AddressFormat {
    fn address_len(self) -> usize {
        match self {
            Self::Ethernet | Self::Eui48 => 6,
            Self::Eui64 | Self::Ieee802154Extended => 8,
            Self::Ieee802154Short => 2,
            Self::InfiniBand => 20,
        }
    }

    fn prefix_len(self) -> usize {
        match self {
            Self::InfiniBand => 2,
            _ => 0,
        }
    }

    fn expected_option_len(self) -> usize {
        let unpadded = 2 + self.prefix_len() + self.address_len();
        align_to_eight(unpadded)
    }
}

/// A typed Source/Target Link-Layer Address option.
///
/// Encoding produces canonical zero padding. For a received option that must
/// be retained byte-for-byte, use [`RawLinkLayerOption`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkLayerOption {
    pub option_type: LinkLayerOptionType,
    pub address: LinkLayerAddress,
}

impl LinkLayerOption {
    pub fn new(option_type: LinkLayerOptionType, address: LinkLayerAddress) -> Self {
        Self {
            option_type,
            address,
        }
    }

    pub fn source(address: LinkLayerAddress) -> Self {
        Self::new(LinkLayerOptionType::Source, address)
    }

    pub fn target(address: LinkLayerAddress) -> Self {
        Self::new(LinkLayerOptionType::Target, address)
    }

    /// Returns the encoded option length in octets, including the two-octet
    /// option header and any required padding.
    pub fn encoded_len(&self) -> Result<usize, LinkLayerError> {
        let address = self.address.as_bytes();
        if address.is_empty() {
            return Err(LinkLayerError::EmptyAddress);
        }

        let unpadded_len = 2usize
            .checked_add(self.address.option_prefix_len())
            .and_then(|length| length.checked_add(address.len()))
            .ok_or(LinkLayerError::AddressTooLong)?;

        let padded_len = unpadded_len
            .checked_add(7)
            .ok_or(LinkLayerError::AddressTooLong)?
            / 8
            * 8;

        if padded_len / 8 > usize::from(u8::MAX) {
            return Err(LinkLayerError::AddressTooLong);
        }

        Ok(padded_len)
    }

    /// Encodes the option, including its 8-octet alignment padding.
    ///
    /// Padding bytes are zero. The option length field is expressed in units
    /// of eight octets, as required by RFC 4861 section 4.6.
    pub fn encode(&self) -> Result<Vec<u8>, LinkLayerError> {
        let address = self.address.as_bytes();
        let total_len = self.encoded_len()?;
        let prefix_len = self.address.option_prefix_len();
        let address_start = 2 + prefix_len;
        let address_end = address_start + address.len();

        let mut output = vec![0u8; total_len];
        output[0] = self.option_type as u8;
        output[1] = (total_len / 8) as u8;
        output[address_start..address_end].copy_from_slice(address.as_ref());

        // The output was zero-initialized, so this also supplies the
        // InfiniBand two-octet leading prefix and any trailing alignment pad.
        Ok(output)
    }

    /// Decodes one complete option using a caller-supplied link-layer format.
    pub fn decode(
        input: &[u8],
        format: AddressFormat,
    ) -> Result<Self, LinkLayerError> {
        RawLinkLayerOption::parse(input)?.decode_address(format)
    }
}

/// A lossless representation of a received Source/Target Link-Layer Address
/// option.
///
/// The complete original option is retained, including its header and all
/// payload/padding octets. Parsing from a slice borrows the input and performs
/// no allocation. Calling [`RawLinkLayerOption::encode`] returns those exact
/// bytes without normalizing reserved fields or padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLinkLayerOption<'a> {
    option_type: LinkLayerOptionType,
    wire: Cow<'a, [u8]>,
}

impl<'a> RawLinkLayerOption<'a> {
    /// Parses exactly one complete option from `input`.
    ///
    /// Any bytes after that option are rejected. Use [`Self::parse_prefix`]
    /// when parsing a sequence of ND options.
    pub fn parse(input: &'a [u8]) -> Result<Self, LinkLayerError> {
        let (option, remaining) = Self::parse_prefix(input)?;
        if !remaining.is_empty() {
            return Err(LinkLayerError::TrailingBytes {
                remaining: remaining.len(),
            });
        }
        Ok(option)
    }

    /// Parses the first option in `input` and returns the unconsumed suffix.
    ///
    /// This is useful when walking the option area of an ICMPv6 ND message.
    /// The returned option borrows its exact wire bytes from `input`.
    pub fn parse_prefix(
        input: &'a [u8],
    ) -> Result<(Self, &'a [u8]), LinkLayerError> {
        if input.len() < 2 {
            return Err(LinkLayerError::TruncatedHeader {
                actual: input.len(),
            });
        }

        let option_type = LinkLayerOptionType::try_from(input[0])?;
        let length_units = input[1];
        if length_units == 0 {
            return Err(LinkLayerError::ZeroLengthOption);
        }

        // The length field is one octet, so this multiplication cannot
        // overflow usize on supported Rust targets.
        let total_len = usize::from(length_units) * 8;
        if input.len() < total_len {
            return Err(LinkLayerError::TruncatedOption {
                expected: total_len,
                actual: input.len(),
            });
        }

        let (wire, remaining) = input.split_at(total_len);
        Ok((
            Self {
                option_type,
                wire: Cow::Borrowed(wire),
            },
            remaining,
        ))
    }

    /// Takes ownership of a complete encoded option.
    pub fn from_owned(wire: Vec<u8>) -> Result<RawLinkLayerOption<'static>, LinkLayerError> {
        // Validate without creating a temporary borrow tied to this impl's
        // lifetime parameter.
        let option_type = validate_complete_option(&wire)?;
        Ok(RawLinkLayerOption {
            option_type,
            wire: Cow::Owned(wire),
        })
    }

    /// Converts this option into an owned form.
    pub fn into_owned(self) -> RawLinkLayerOption<'static> {
        RawLinkLayerOption {
            option_type: self.option_type,
            wire: Cow::Owned(self.wire.into_owned()),
        }
    }

    pub const fn option_type(&self) -> LinkLayerOptionType {
        self.option_type
    }

    /// Returns the complete original option bytes, including type, length,
    /// address data, and padding.
    pub fn as_bytes(&self) -> &[u8] {
        self.wire.as_ref()
    }

    /// Returns the exact original option bytes. This is intentionally a
    /// borrowed slice: raw re-encoding must not normalize anything.
    pub fn encode(&self) -> &[u8] {
        self.as_bytes()
    }

    /// Copies the exact original option bytes into a new vector.
    pub fn to_vec(&self) -> Vec<u8> {
        self.wire.to_vec()
    }

    /// Returns the option payload after the two-octet header. The payload
    /// includes any link-specific prefix and alignment padding.
    pub fn padded_payload(&self) -> &[u8] {
        &self.wire[2..]
    }

    /// Interprets this raw option using a known link-layer format.
    ///
    /// The option length must match the canonical length for `format`, and
    /// any alignment padding must be zero. The InfiniBand prefix must also be
    /// zero. The InfiniBand reserved byte inside the 20-octet address is
    /// ignored on receive and normalized to zero in the typed value, as
    /// required by RFC 4391.
    pub fn decode_address(
        &self,
        format: AddressFormat,
    ) -> Result<LinkLayerOption, LinkLayerError> {
        let expected_len = format.expected_option_len();
        if self.wire.len() != expected_len {
            return Err(LinkLayerError::InvalidLengthForAddressFormat {
                format,
                expected: expected_len,
                actual: self.wire.len(),
            });
        }

        let prefix_len = format.prefix_len();
        let address_len = format.address_len();
        let address_start = 2 + prefix_len;
        let address_end = address_start + address_len;

        if format == AddressFormat::InfiniBand && self.wire[2..4] != [0, 0] {
            return Err(LinkLayerError::InvalidInfiniBandPrefix {
                first: self.wire[2],
                second: self.wire[3],
            });
        }

        let padding = &self.wire[address_end..];
        if padding.iter().any(|&octet| octet != 0) {
            return Err(LinkLayerError::NonZeroPadding);
        }

        let bytes = &self.wire[address_start..address_end];
        let address = match format {
            AddressFormat::Ethernet => {
                let bytes: [u8; 6] = bytes
                    .try_into()
                    .map_err(|_| LinkLayerError::InternalLengthInvariant)?;
                LinkLayerAddress::Ethernet(MacAddr6::from(bytes))
            }
            AddressFormat::Eui48 => {
                let bytes: [u8; 6] = bytes
                    .try_into()
                    .map_err(|_| LinkLayerError::InternalLengthInvariant)?;
                LinkLayerAddress::Eui48(MacAddr6::from(bytes))
            }
            AddressFormat::Eui64 => {
                let bytes: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| LinkLayerError::InternalLengthInvariant)?;
                LinkLayerAddress::Eui64(MacAddr8::from(bytes))
            }
            AddressFormat::Ieee802154Short => {
                let bytes: [u8; 2] = bytes
                    .try_into()
                    .map_err(|_| LinkLayerError::InternalLengthInvariant)?;
                LinkLayerAddress::Ieee802154Short(Ieee802154ShortAddress(bytes))
            }
            AddressFormat::Ieee802154Extended => {
                let bytes: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| LinkLayerError::InternalLengthInvariant)?;
                LinkLayerAddress::Ieee802154Extended(MacAddr8::from(bytes))
            }
            AddressFormat::InfiniBand => {
                let bytes: [u8; 20] = bytes
                    .try_into()
                    .map_err(|_| LinkLayerError::InternalLengthInvariant)?;
                LinkLayerAddress::InfiniBand(InfiniBandAddress::from_wire_bytes(bytes))
            }
        };

        Ok(LinkLayerOption::new(self.option_type, address))
    }
}


fn validate_complete_option(input: &[u8]) -> Result<LinkLayerOptionType, LinkLayerError> {
    if input.len() < 2 {
        return Err(LinkLayerError::TruncatedHeader {
            actual: input.len(),
        });
    }

    let option_type = LinkLayerOptionType::try_from(input[0])?;
    let length_units = input[1];
    if length_units == 0 {
        return Err(LinkLayerError::ZeroLengthOption);
    }

    let expected = usize::from(length_units) * 8;
    if input.len() < expected {
        return Err(LinkLayerError::TruncatedOption {
            expected,
            actual: input.len(),
        });
    }
    if input.len() > expected {
        return Err(LinkLayerError::TrailingBytes {
            remaining: input.len() - expected,
        });
    }

    Ok(option_type)
}

fn align_to_eight(length: usize) -> usize {
    // All callers use small, fixed protocol lengths, so this cannot overflow.
    (length + 7) / 8 * 8
}

/// Errors produced while parsing, validating, or encoding an ND link-layer
/// address option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkLayerError {
    InvalidOptionType(u8),
    TruncatedHeader { actual: usize },
    ZeroLengthOption,
    TruncatedOption { expected: usize, actual: usize },
    TrailingBytes { remaining: usize },
    EmptyAddress,
    AddressTooLong,
    InvalidLengthForAddressFormat {
        format: AddressFormat,
        expected: usize,
        actual: usize,
    },
    NonZeroPadding,
    InvalidInfiniBandPrefix { first: u8, second: u8 },
    InvalidQpn(u32),
    InternalLengthInvariant,
}

impl fmt::Display for LinkLayerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOptionType(value) => {
                write!(f, "not a Source/Target Link-Layer Address option: type {value}")
            }
            Self::TruncatedHeader { actual } => {
                write!(f, "truncated ND option header: got {actual} octets, need 2")
            }
            Self::ZeroLengthOption => write!(f, "ND option length field is zero"),
            Self::TruncatedOption { expected, actual } => write!(
                f,
                "truncated ND option: length field requires {expected} octets, got {actual}"
            ),
            Self::TrailingBytes { remaining } => {
                write!(f, "unexpected {remaining} trailing octets after ND option")
            }
            Self::EmptyAddress => write!(f, "link-layer address must not be empty"),
            Self::AddressTooLong => {
                write!(f, "link-layer address does not fit in the ND option length field")
            }
            Self::InvalidLengthForAddressFormat {
                format,
                expected,
                actual,
            } => write!(
                f,
                "invalid option length for {format:?}: expected {expected} octets, got {actual}"
            ),
            Self::NonZeroPadding => write!(f, "ND option alignment padding is not zero"),
            Self::InvalidInfiniBandPrefix { first, second } => write!(
                f,
                "InfiniBand ND option prefix must be 00:00, got {first:02x}:{second:02x}"
            ),
            Self::InvalidQpn(qpn) => {
                write!(f, "InfiniBand QPN 0x{qpn:x} does not fit in 24 bits")
            }
            Self::InternalLengthInvariant => {
                write!(f, "internal address-length invariant was violated")
            }
        }
    }
}

impl std::error::Error for LinkLayerError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac6() -> MacAddr6 {
        MacAddr6::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55)
    }

    fn mac8() -> MacAddr8 {
        MacAddr8::new(
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        )
    }

    #[test]
    fn ethernet_slla_encodes_to_one_unit() {
        let option = LinkLayerOption::source(LinkLayerAddress::Ethernet(mac6()));
        assert_eq!(
            option.encode().unwrap(),
            [1, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
        );
    }

    #[test]
    fn ethernet_tlla_uses_type_two() {
        let option = LinkLayerOption::target(LinkLayerAddress::Ethernet(mac6()));
        assert_eq!(option.encode().unwrap()[0], 2);
    }

    #[test]
    fn eui48_has_same_wire_layout_as_ethernet() {
        let ethernet = LinkLayerOption::source(LinkLayerAddress::Ethernet(mac6()));
        let eui48 = LinkLayerOption::source(LinkLayerAddress::Eui48(mac6()));
        assert_eq!(ethernet.encode().unwrap(), eui48.encode().unwrap());
    }

    #[test]
    fn ieee802154_short_address_is_padded_to_one_unit() {
        let option = LinkLayerOption::source(LinkLayerAddress::Ieee802154Short(
            Ieee802154ShortAddress([0x12, 0x34]),
        ));
        assert_eq!(option.encode().unwrap(), [1, 1, 0x12, 0x34, 0, 0, 0, 0]);
    }

    #[test]
    fn ieee802154_extended_address_is_two_units() {
        let option = LinkLayerOption::source(LinkLayerAddress::Ieee802154Extended(mac8()));
        let encoded = option.encode().unwrap();

        assert_eq!(encoded.len(), 16);
        assert_eq!(&encoded[..2], &[1, 2]);
        assert_eq!(&encoded[2..10], mac8().as_bytes());
        assert!(encoded[10..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn generic_eui64_is_two_units() {
        let option = LinkLayerOption::source(LinkLayerAddress::Eui64(mac8()));
        assert_eq!(option.encode().unwrap().len(), 16);
    }

    #[test]
    fn infiniband_has_two_leading_zero_octets_and_24_octet_option() {
        let address = InfiniBandAddress::new(0x12_34_56, [0xaa; 16]).unwrap();
        let option = LinkLayerOption::source(LinkLayerAddress::InfiniBand(address));
        let encoded = option.encode().unwrap();

        assert_eq!(encoded.len(), 24);
        assert_eq!(&encoded[..2], &[1, 3]);
        assert_eq!(&encoded[2..4], &[0, 0]);
        assert_eq!(&encoded[4..8], &[0, 0x12, 0x34, 0x56]);
        assert_eq!(&encoded[8..24], &[0xaa; 16]);
    }

    #[test]
    fn infiniband_qpn_must_fit_in_24_bits() {
        assert!(matches!(
            InfiniBandAddress::new(0x0100_0000, [0; 16]),
            Err(LinkLayerError::InvalidQpn(_))
        ));
    }

    #[test]
    fn infiniband_reserved_octet_is_ignored_and_normalized_on_typed_decode() {
        let mut wire = LinkLayerOption::source(LinkLayerAddress::InfiniBand(
            InfiniBandAddress::new(0x12_34_56, [0xab; 16]).unwrap(),
        ))
        .encode()
        .unwrap();

        // Reserved byte is byte 4 of the option (2-byte option header,
        // 2-byte IPoIB prefix, then the 20-byte IPoIB address).
        wire[4] = 0x7f;

        let raw = RawLinkLayerOption::parse(&wire).unwrap();
        let decoded = raw.decode_address(AddressFormat::InfiniBand).unwrap();
        let canonical = decoded.encode().unwrap();

        assert_eq!(canonical[4], 0);
        assert_eq!(&canonical[5..], &wire[5..]);
        // Raw encoding, unlike typed re-encoding, preserves the original bit.
        assert_eq!(raw.encode(), wire.as_slice());
    }

    #[test]
    fn mac_address_byte_access_is_borrowed() {
        let ethernet = LinkLayerAddress::Ethernet(mac6());
        let eui64 = LinkLayerAddress::Eui64(mac8());
        let infiniband = LinkLayerAddress::InfiniBand(
            InfiniBandAddress::new(1, [0; 16]).unwrap(),
        );

        assert!(matches!(ethernet.as_bytes(), Cow::Borrowed(_)));
        assert!(matches!(eui64.as_bytes(), Cow::Borrowed(_)));
        assert!(matches!(infiniband.as_bytes(), Cow::Borrowed(_)));
    }

    #[test]
    fn raw_option_borrows_and_re_emits_exact_bytes() {
        // The final byte is deliberately non-zero. Raw parsing preserves it;
        // typed decoding as Ethernet would reject it as non-zero padding.
        let wire = [1, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x99];
        let raw = RawLinkLayerOption::parse(&wire).unwrap();

        assert_eq!(raw.as_bytes(), wire.as_slice());
        assert_eq!(raw.encode(), wire.as_slice());
        assert!(matches!(raw.wire, Cow::Borrowed(_)));
        assert_eq!(
            raw.decode_address(AddressFormat::Ethernet),
            Err(LinkLayerError::NonZeroPadding)
        );
    }

    #[test]
    fn raw_owned_option_preserves_exact_bytes() {
        let wire = vec![1, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x99];
        let raw = RawLinkLayerOption::from_owned(wire.clone()).unwrap();

        assert_eq!(raw.encode(), wire.as_slice());
        assert!(matches!(raw.wire, Cow::Owned(_)));
    }

    #[test]
    fn decode_known_ethernet_option_round_trips() {
        let original = LinkLayerOption::source(LinkLayerAddress::Ethernet(mac6()));
        let wire = original.encode().unwrap();
        let decoded = LinkLayerOption::decode(&wire, AddressFormat::Ethernet).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_known_802154_short_option_round_trips() {
        let original = LinkLayerOption::source(LinkLayerAddress::Ieee802154Short(
            Ieee802154ShortAddress([0x34, 0x12]),
        ));
        let wire = original.encode().unwrap();
        let decoded = LinkLayerOption::decode(
            &wire,
            AddressFormat::Ieee802154Short,
        )
        .unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn parse_prefix_consumes_only_one_option() {
        let first = LinkLayerOption::source(LinkLayerAddress::Ethernet(mac6()))
            .encode()
            .unwrap();
        let second = LinkLayerOption::target(LinkLayerAddress::Ethernet(mac6()))
            .encode()
            .unwrap();
        let mut joined = first.clone();
        joined.extend_from_slice(&second);

        let (parsed_first, remaining) = RawLinkLayerOption::parse_prefix(&joined).unwrap();
        assert_eq!(parsed_first.encode(), first);
        assert_eq!(remaining, second.as_slice());

        let (parsed_second, remaining) = RawLinkLayerOption::parse_prefix(remaining).unwrap();
        assert_eq!(parsed_second.option_type(), LinkLayerOptionType::Target);
        assert!(remaining.is_empty());
    }

    #[test]
    fn other_address_uses_zero_alignment_padding() {
        let option = LinkLayerOption::source(LinkLayerAddress::Other(vec![0xaa, 0xbb, 0xcc]));
        assert_eq!(option.encode().unwrap(), [1, 1, 0xaa, 0xbb, 0xcc, 0, 0, 0]);
    }

    #[test]
    fn rejects_empty_other_address() {
        let option = LinkLayerOption::source(LinkLayerAddress::Other(Vec::new()));
        assert_eq!(option.encode(), Err(LinkLayerError::EmptyAddress));
    }

    #[test]
    fn rejects_address_that_exceeds_option_length_field() {
        let option = LinkLayerOption::source(LinkLayerAddress::Other(vec![0; 2039]));
        assert_eq!(option.encode(), Err(LinkLayerError::AddressTooLong));
    }

    #[test]
    fn rejects_zero_length_option() {
        assert_eq!(
            RawLinkLayerOption::parse(&[1, 0]),
            Err(LinkLayerError::ZeroLengthOption)
        );
    }

    #[test]
    fn rejects_truncated_option() {
        assert_eq!(
            RawLinkLayerOption::parse(&[1, 2, 0, 0, 0, 0, 0, 0]),
            Err(LinkLayerError::TruncatedOption {
                expected: 16,
                actual: 8,
            })
        );
    }

    #[test]
    fn rejects_extra_full_padding_unit_for_known_format() {
        // Ethernet SLLA is exactly one 8-octet unit, not two.
        let wire = [1, 2, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
                    0, 0, 0, 0, 0, 0, 0, 0];
        let raw = RawLinkLayerOption::parse(&wire).unwrap();
        assert!(matches!(
            raw.decode_address(AddressFormat::Ethernet),
            Err(LinkLayerError::InvalidLengthForAddressFormat { .. })
        ));
    }

    #[test]
    fn rejects_nonzero_infiniBand_option_prefix() {
        let address = InfiniBandAddress::new(1, [0; 16]).unwrap();
        let mut wire = LinkLayerOption::source(LinkLayerAddress::InfiniBand(address))
            .encode()
            .unwrap();
        wire[2] = 1;

        let raw = RawLinkLayerOption::parse(&wire).unwrap();
        assert!(matches!(
            raw.decode_address(AddressFormat::InfiniBand),
            Err(LinkLayerError::InvalidInfiniBandPrefix { .. })
        ));
    }
}

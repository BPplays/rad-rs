//! Wire-range value types.
//!
//! Each type here can represent **exactly** the values its wire field can carry
//! (no more, no fewer), so a value that exists can always be encoded. Policy
//! limits from the RFCs (e.g. "router lifetime <= 9000 s") are deliberately *not*
//! enforced here: they are rules for senders, and a decoder has to cope with
//! packets that break them.
//!
//! Converting from a [`Duration`] **rounds up** to the next whole unit, so a
//! lifetime is never silently shortened, and fails if the result is out of range.
//!
//! # Adding a new unit type
//! One [`bounded_int!`] invocation. It also implements [`Wire`](crate::codec::Wire),
//! coding the integer in its own width and rejecting out-of-range values on decode.

use std::fmt;
use std::num::NonZeroU16;
use std::time::Duration;

/// A value (or [`Duration`]) that does not fit the wire field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValueOutOfRange;

impl fmt::Display for ValueOutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "value out of range for this field")
    }
}
impl std::error::Error for ValueOutOfRange {}

/// Defines `struct Name(int)`, restricted to `min..=max`, where one unit of the
/// integer is `unit` of time (the integer type must be at most 32 bits wide).
macro_rules! bounded_int {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident($ty:ty) {
            min: $min:expr,
            max: $max:expr,
            unit: $unit:expr $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        $vis struct $name($ty);

        impl $name {
            pub const MIN: Self = Self($min);
            pub const MAX: Self = Self($max);
            /// How long one unit of this type lasts.
            pub const UNIT: Duration = $unit;

            #[allow(unused_comparisons)]
            pub const fn new(value: $ty) -> Option<Self> {
                if value < $min || value > $max { None } else { Some(Self(value)) }
            }

            pub const fn get(self) -> $ty {
                self.0
            }
        }

        /// The smallest value.
        impl Default for $name {
            fn default() -> Self {
                Self::MIN
            }
        }

        impl TryFrom<$ty> for $name {
            type Error = ValueOutOfRange;
            fn try_from(value: $ty) -> Result<Self, Self::Error> {
                Self::new(value).ok_or(ValueOutOfRange)
            }
        }

        /// Rounds **up** to a whole number of units.
        impl TryFrom<Duration> for $name {
            type Error = ValueOutOfRange;
            fn try_from(d: Duration) -> Result<Self, Self::Error> {
                let unit = Self::UNIT.as_nanos();
                let units = d.as_nanos().div_ceil(unit);
                let raw = <$ty>::try_from(units).map_err(|_| ValueOutOfRange)?;
                Self::new(raw).ok_or(ValueOutOfRange)
            }
        }

        impl From<$name> for Duration {
            fn from(v: $name) -> Duration {
                $name::UNIT.saturating_mul(v.0 as u32)
            }
        }

        impl $crate::codec::Wire for $name {
            fn blank() -> Self {
                Self::MIN
            }
            fn code<C: $crate::codec::Coder>(&mut self, c: &mut C) -> $crate::codec::Result<()> {
                let mut raw = self.0;
                $crate::codec::Wire::code(&mut raw, c)?;
                *self = Self::new(raw)
                    .ok_or($crate::codec::Error::OutOfRange(stringify!($name)))?;
                Ok(())
            }
        }
    };
}

bounded_int! {
    /// A finite, nonzero lifetime in whole seconds (`1 ..= u32::MAX - 1`).
    /// `0` and `u32::MAX` are [`LifetimeU32::Withdraw`] / [`LifetimeU32::Infinite`].
    pub struct FiniteSecondsNonZeroU32(u32) {
        min: 1,
        max: u32::MAX - 1,
        unit: Duration::from_secs(1),
    }
}

bounded_int! {
    /// Nonzero milliseconds. "Unspecified" is `None` in an `Option<Milliseconds32>`;
    /// the wire's `0` maps to that, so `Some(0)` cannot exist.
    pub struct Milliseconds32(u32) {
        min: 1,
        max: u32::MAX,
        unit: Duration::from_millis(1),
    }
}

bounded_int! {
    /// PREF64 (RFC 8781) lifetime: a 13-bit count of 8-second units, i.e. up to 65 528 s.
    pub struct ScaledLifetime(u16) {
        min: 0,
        max: 8191,
        unit: Duration::from_secs(8),
    }
}

/// A 32-bit lifetime in seconds, as used by Prefix Information, Route Information,
/// RDNSS and DNSSL.
///
/// The derived ordering is the natural one: `Withdraw < Finite(_) < Infinite`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LifetimeU32 {
    /// Wire value `0`: the prefix / route / server is no longer valid.
    #[default]
    Withdraw,
    Finite(FiniteSecondsNonZeroU32),
    /// Wire value `0xFFFF_FFFF`.
    Infinite,
}

impl LifetimeU32 {
    /// Every `u32` is a valid lifetime: `0` withdraws, `u32::MAX` is infinite.
    pub const fn from_secs(secs: u32) -> Self {
        match secs {
            0 => Self::Withdraw,
            u32::MAX => Self::Infinite,
            s => Self::Finite(FiniteSecondsNonZeroU32(s)),
        }
    }

    /// The wire value.
    pub const fn as_secs(self) -> u32 {
        match self {
            Self::Withdraw => 0,
            Self::Finite(s) => s.get(),
            Self::Infinite => u32::MAX,
        }
    }

    /// `None` for [`Infinite`](Self::Infinite), which is not a finite `Duration`.
    pub fn to_duration(self) -> Option<Duration> {
        match self {
            Self::Infinite => None,
            other => Some(Duration::from_secs(u64::from(other.as_secs()))),
        }
    }

    pub const fn is_infinite(self) -> bool {
        matches!(self, Self::Infinite)
    }
}

impl From<FiniteSecondsNonZeroU32> for LifetimeU32 {
    fn from(s: FiniteSecondsNonZeroU32) -> Self {
        Self::Finite(s)
    }
}

/// `Duration::ZERO` is [`Withdraw`](LifetimeU32::Withdraw); anything else rounds up
/// to a finite value. Never yields `Infinite` (say so explicitly).
impl TryFrom<Duration> for LifetimeU32 {
    type Error = ValueOutOfRange;
    fn try_from(d: Duration) -> Result<Self, ValueOutOfRange> {
        if d.is_zero() {
            Ok(Self::Withdraw)
        } else {
            FiniteSecondsNonZeroU32::try_from(d).map(Self::Finite)
        }
    }
}

/// The RA header's 16-bit router lifetime: zero disables default-router status.
/// Every nonzero `u16` is finite.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RouterLifetime {
    #[default]
    NotDefaultRouter,
    Finite(NonZeroU16),
}

impl RouterLifetime {
    pub const fn from_secs(secs: u16) -> Self {
        match NonZeroU16::new(secs) {
            Some(n) => Self::Finite(n),
            None => Self::NotDefaultRouter,
        }
    }

    pub const fn as_secs(self) -> u16 {
        match self {
            Self::NotDefaultRouter => 0,
            Self::Finite(n) => n.get(),
        }
    }
}

/// Rounds up to whole seconds.
impl TryFrom<Duration> for RouterLifetime {
    type Error = ValueOutOfRange;
    fn try_from(d: Duration) -> Result<Self, ValueOutOfRange> {
        let secs = u128::from(d.as_secs()) + u128::from(d.subsec_nanos() != 0);
        u16::try_from(secs).map(Self::from_secs).map_err(|_| ValueOutOfRange)
    }
}

impl From<RouterLifetime> for Duration {
    fn from(l: RouterLifetime) -> Duration {
        Duration::from_secs(u64::from(l.as_secs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn durations_round_up_never_down() {
        assert_eq!(FiniteSecondsNonZeroU32::try_from(ms(1)).unwrap().get(), 1);
        assert_eq!(FiniteSecondsNonZeroU32::try_from(ms(1000)).unwrap().get(), 1);
        assert_eq!(FiniteSecondsNonZeroU32::try_from(ms(1001)).unwrap().get(), 2);
        assert_eq!(Milliseconds32::try_from(Duration::from_nanos(1)).unwrap().get(), 1);
        assert_eq!(Milliseconds32::try_from(Duration::from_micros(1001)).unwrap().get(), 2);
    }

    #[test]
    fn scaled_lifetime_has_8_second_units_and_13_bits() {
        let s = |secs| ScaledLifetime::try_from(Duration::from_secs(secs)).map(ScaledLifetime::get);
        assert_eq!(s(0), Ok(0));
        assert_eq!(s(1), Ok(1));
        assert_eq!(s(8), Ok(1));
        assert_eq!(ScaledLifetime::try_from(ms(8001)).unwrap().get(), 2);
        assert_eq!(s(16), Ok(2));
        assert_eq!(s(8191 * 8), Ok(8191));
        assert_eq!(s(8191 * 8 + 1), Err(ValueOutOfRange));
        assert_eq!(Duration::from(ScaledLifetime::MAX), Duration::from_secs(65528));
        assert!(ScaledLifetime::new(8192).is_none());
    }

    #[test]
    fn range_limits() {
        assert!(FiniteSecondsNonZeroU32::new(0).is_none());
        assert!(FiniteSecondsNonZeroU32::new(u32::MAX).is_none());
        assert!(FiniteSecondsNonZeroU32::new(u32::MAX - 1).is_some());
        assert!(Milliseconds32::new(0).is_none());
        assert!(FiniteSecondsNonZeroU32::try_from(Duration::from_secs(u32::MAX as u64)).is_err());
        assert!(Milliseconds32::try_from(Duration::MAX).is_err());
    }

    #[test]
    fn lifetime_u32_covers_every_wire_value() {
        assert_eq!(LifetimeU32::from_secs(0), LifetimeU32::Withdraw);
        assert_eq!(LifetimeU32::from_secs(u32::MAX), LifetimeU32::Infinite);
        for s in [1, 2, 1000, u32::MAX - 1] {
            assert!(matches!(LifetimeU32::from_secs(s), LifetimeU32::Finite(_)));
            assert_eq!(LifetimeU32::from_secs(s).as_secs(), s);
        }
        assert_eq!(LifetimeU32::Infinite.to_duration(), None);
        assert_eq!(LifetimeU32::Withdraw.to_duration(), Some(Duration::ZERO));
    }

    #[test]
    fn lifetime_ordering_puts_infinity_last() {
        let (w, f, i) = (LifetimeU32::Withdraw, LifetimeU32::from_secs(5), LifetimeU32::Infinite);
        assert!(w < f && f < i);
        assert!(LifetimeU32::from_secs(5) < LifetimeU32::from_secs(6));
    }

    #[test]
    fn lifetime_from_duration() {
        assert_eq!(LifetimeU32::try_from(Duration::ZERO), Ok(LifetimeU32::Withdraw));
        assert_eq!(LifetimeU32::try_from(ms(1)), Ok(LifetimeU32::from_secs(1)));
        // Infinity must be asked for by name; a huge Duration is an error, not "forever".
        assert!(LifetimeU32::try_from(Duration::MAX).is_err());
    }

    #[test]
    fn router_lifetime() {
        assert_eq!(RouterLifetime::from_secs(0), RouterLifetime::NotDefaultRouter);
        assert_eq!(RouterLifetime::from_secs(65535).as_secs(), 65535);
        assert_eq!(RouterLifetime::try_from(ms(1500)).unwrap().as_secs(), 2);
        assert_eq!(RouterLifetime::try_from(Duration::from_secs(65535)).unwrap().as_secs(), 65535);
        assert!(RouterLifetime::try_from(Duration::from_secs(65536)).is_err());
        assert!(RouterLifetime::try_from(Duration::MAX).is_err());
    }
}

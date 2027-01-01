pub mod link_layer_types;


use std::net::Ipv6Addr;
use std::time::Duration;
use std::num::NonZeroU32;
use ipnet::Ipv6Net;
use std::num::{NonZeroU16};


pub struct ValueOutOfRange;

macro_rules! bounded_int {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident($ty:ty) {
            min: $min:expr,
            max: $max:expr,
            to_units: $to_units:expr,
            from_units: $from_units:expr,
            round_up: $round_up:expr $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        $vis struct $name($ty);

        impl $name {
            pub const MIN: Self = Self($min);
            pub const MAX: Self = Self($max);

            pub const fn new(value: $ty) -> Option<Self> {
                if value < $min || value > $max {
                    None
                } else {
                    Some(Self(value))
                }
            }

            pub const fn get(self) -> $ty {
                self.0
            }
        }

        impl TryFrom<$ty> for $name {
            type Error = ValueOutOfRange;

            fn try_from(value: $ty) -> Result<Self, Self::Error> {
                Self::new(value).ok_or(ValueOutOfRange)
            }
        }

        impl TryFrom<Duration> for $name {
            type Error = ValueOutOfRange;

            fn try_from(duration: Duration) -> Result<Self, Self::Error> {
                let units: u64 = ($to_units)(duration);

                let units = units
                    .checked_add(u64::from(($round_up)(duration)))
                    .ok_or(ValueOutOfRange)?;

                let value = <$ty>::try_from(units)
                    .map_err(|_| ValueOutOfRange)?;

                Self::try_from(value)
            }
        }

        impl From<$name> for Duration {
            fn from(value: $name) -> Self {
                ($from_units)(value.0)
            }
        }
    };
}

bounded_int! {
    /// A finite, nonzero lifetime in seconds.
    pub struct FiniteSecondsNonZeroU32(u32) {
        min: 1,
        max: u32::MAX - 1,
        to_units: |d: Duration| d.as_secs(),
        from_units: |v: u32| Duration::from_secs(u64::from(v)),
        round_up: |d: Duration| d.subsec_nanos() != 0,
    }
}

bounded_int! {
    pub struct Milliseconds32(u32) {
        min: 1,
        max: u32::MAX,
        to_units: |d: Duration| d.as_millis().min(u64::MAX as u128) as u64,
        from_units: |v: u32| Duration::from_millis(u64::from(v)),
        round_up: |d: Duration| d.subsec_nanos() % 1_000_000 != 0,
    }
}


#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LifetimeU32 {
    Withdraw,
    Finite(FiniteSecondsNonZeroU32),
    Infinite,
}

/// Router lifetime: zero disables default-router status.
/// All nonzero u16 values are finite.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RouterLifetime {
    NotDefaultRouter,
    Finite(NonZeroU16),
}

/// PREF64 lifetime in units of 8 seconds.
/// The encoded value must be between 0 and 8191.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ScaledLifetime(u16);



#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RouterPreference {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Eq, PartialEq)]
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RaOption {
    SourceLinkLayerAddress(link_layer_types::LinkLayerAddress),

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

    Pref64 {
        prefix: Ipv6Net,
        lifetime: LifetimeU32,
    },

    Unknown {
        option_type: u8,
        data: Vec<u8>,
    },
}

pub fn duration_to_scaled_lifetime(d: Duration, scale: u32) -> u32 {
    assert!(scale != 0, "lifetime scale must be nonzero");

    let scale_nanos = u128::from(scale) * 1_000_000_000;
    let nanos = d.as_nanos();

    let units =
        nanos / scale_nanos
        + if nanos % scale_nanos != 0 { 1 } else { 0 };

    units.min(u128::from(u32::MAX)) as u32
}
#[cfg(test)]
mod tests {
    use super::duration_to_scaled_lifetime;
    use std::time::Duration;

    #[test]
    fn rounds_up_at_scale_boundaries() {
        assert_eq!(duration_to_scaled_lifetime(Duration::ZERO, 8), 0);
        assert_eq!(duration_to_scaled_lifetime(Duration::from_nanos(1), 8), 1);
        assert_eq!(duration_to_scaled_lifetime(Duration::from_secs(8), 8), 1);
        assert_eq!(duration_to_scaled_lifetime(Duration::from_millis(8001), 8), 2);
        assert_eq!(duration_to_scaled_lifetime(Duration::from_secs(16), 8), 2);
    }
}


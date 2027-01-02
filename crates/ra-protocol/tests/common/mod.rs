#![allow(dead_code)]
use ipnet::Ipv6Net;
use macaddr::{MacAddr6, MacAddr8};
use ra_protocol::link_layer_types::*;
use ra_protocol::*;
use std::net::Ipv6Addr;

pub const SRC: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4455);
pub const DST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// An RA plus the decoding context needed to read it back.
#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub ra: RouterAdvertisement,
    pub ctx: Context,
}

/// Tiny deterministic PRNG so the suite needs no dependencies and failures reproduce.
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(&self.bytes(N));
        a
    }
    pub fn addr(&mut self) -> Ipv6Addr {
        Ipv6Addr::from(self.array::<16>())
    }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

// ------------------------------------------------------------ small builders

pub fn life(secs: u32) -> LifetimeU32 {
    LifetimeU32::from_secs(secs)
}
pub fn ms(n: u32) -> Option<Milliseconds32> {
    Milliseconds32::new(n)
}
pub fn net(s: &str) -> Ipv6Net {
    s.parse().unwrap()
}
pub fn masked(a: Ipv6Addr, len: u8) -> Ipv6Net {
    Ipv6Net::new(a, len).unwrap().trunc()
}

pub const FORMATS: [AddressFormat; 6] = [
    AddressFormat::Ethernet,
    AddressFormat::Eui48,
    AddressFormat::Eui64,
    AddressFormat::Ieee802154Short,
    AddressFormat::Ieee802154Extended,
    AddressFormat::InfiniBand,
];

pub fn ll_addr(r: &mut Rng, f: AddressFormat) -> LinkLayerAddress {
    match f {
        AddressFormat::Ethernet => LinkLayerAddress::Ethernet(MacAddr6::from(r.array::<6>())),
        AddressFormat::Eui48 => LinkLayerAddress::Eui48(MacAddr6::from(r.array::<6>())),
        AddressFormat::Eui64 => LinkLayerAddress::Eui64(MacAddr8::from(r.array::<8>())),
        AddressFormat::Ieee802154Short => {
            LinkLayerAddress::Ieee802154Short(Ieee802154ShortAddress(r.array::<2>()))
        }
        AddressFormat::Ieee802154Extended => {
            LinkLayerAddress::Ieee802154Extended(MacAddr8::from(r.array::<8>()))
        }
        AddressFormat::InfiniBand => LinkLayerAddress::InfiniBand(
            InfiniBandAddress::new(r.below(0x100_0000) as u32, r.array::<16>()).unwrap(),
        ),
    }
}

// ----------------------------------------------------------------- generators

fn pref(r: &mut Rng) -> RouterPreference {
    *r.pick(&[RouterPreference::Low, RouterPreference::Medium, RouterPreference::High])
}

/// Every kind of lifetime, edge values included.
fn gen_life(r: &mut Rng) -> LifetimeU32 {
    match r.below(7) {
        0 => LifetimeU32::Withdraw,
        1 => LifetimeU32::Infinite,
        2 => life(1),
        3 => life(u32::MAX - 1),
        _ => life(r.range(1, 1_000_000) as u32),
    }
}

/// A lifetime that is <= `valid` (for a PIO preferred lifetime).
fn gen_life_le(r: &mut Rng, valid: LifetimeU32) -> LifetimeU32 {
    match valid {
        LifetimeU32::Withdraw => LifetimeU32::Withdraw,
        LifetimeU32::Infinite => gen_life(r),
        LifetimeU32::Finite(v) => life(r.range(0, v.get() as u64) as u32),
    }
}

fn label(r: &mut Rng) -> String {
    let pool = ["example", "corp", "lan", "home", "a", "x-y", "sub1", "internal", "k8s"];
    r.pick(&pool).to_string()
}

pub fn gen_option(r: &mut Rng, fmt: AddressFormat) -> RaOption {
    match r.below(8) {
        0 => RaOption::SourceLinkLayerAddress(ll_addr(r, fmt)),
        1 => RaOption::Mtu(r.range(1280, 9000) as u32),
        2 => {
            let len = *r.pick(&[64u8, 64, 64, 48, 56, 96, 128, 1, 0]);
            let valid = gen_life(r);
            RaOption::PrefixInformation {
                prefix: masked(r.addr(), len),
                on_link: r.chance(50),
                autonomous: r.chance(50),
                valid_lifetime: valid,
                preferred_lifetime: gen_life_le(r, valid),
            }
        }
        3 => {
            let len = *r.pick(&[0u8, 8, 16, 32, 48, 64, 65, 96, 120, 128]);
            RaOption::RouteInformation { prefix: masked(r.addr(), len), preference: pref(r), lifetime: gen_life(r) }
        }
        4 => RaOption::Rdnss { servers: (0..r.range(1, 4)).map(|_| r.addr()).collect(), lifetime: gen_life(r) },
        5 => RaOption::Dnssl {
            domains: (0..r.range(1, 3))
                .map(|_| (0..r.range(1, 4)).map(|_| label(r)).collect::<Vec<_>>().join("."))
                .collect(),
            lifetime: gen_life(r),
        },
        6 => {
            let len = *r.pick(&[32u8, 40, 48, 56, 64, 96]);
            let any = r.range(0, 8191) as u16;
            RaOption::Pref64 {
                prefix: masked(r.addr(), len),
                lifetime: ScaledLifetime::new(*r.pick(&[0u16, 1, 8191, any])).unwrap(),
            }
        }
        _ => {
            // Types that nobody dissects (2, 4, 9 ... are real NDP options with their own
            // structure, so random bodies there are rightly rejected by Wireshark).
            let ty = *r.pick(&[100u8, 150, 200, 254]);
            let units = r.range(1, 4) as usize;
            RaOption::Unknown { option_type: ty, data: r.bytes(units * 8 - 2) }
        }
    }
}

pub fn gen_case(r: &mut Rng, name: String) -> Case {
    let fmt = *r.pick(&FORMATS);
    let (any_reach, any_retrans) = (r.range(1, 3_600_000) as u32, r.range(1, 10_000) as u32);
    let retrans = *r.pick(&[1u32, u32::MAX, any_retrans]);
    let ra = RouterAdvertisement {
        current_hop_limit: r.below(256) as u8,
        managed: r.chance(50),
        other_config: r.chance(50),
        preference: pref(r),
        router_lifetime: RouterLifetime::from_secs(*r.pick(&[0u16, 1, 1800, 9000, 65535])),
        reachable_time: r.chance(50).then(|| ms(any_reach).unwrap()),
        retransmit_timer: r.chance(50).then(|| ms(retrans).unwrap()),
        options: (0..r.below(8)).map(|_| gen_option(r, fmt)).collect(),
    };
    Case { name, ra, ctx: Context::default().with_link_format(fmt) }
}

/// Hand-written cases that target edges the generator might not hit.
pub fn fixed_cases() -> Vec<Case> {
    let eth = Context::default().with_link_format(AddressFormat::Ethernet);
    let mac = LinkLayerAddress::Ethernet(MacAddr6::new(0, 0x11, 0x22, 0x33, 0x44, 0x55));
    let mut v = vec![
        Case { name: "empty".into(), ra: RouterAdvertisement::default(), ctx: Context::default() },
        Case {
            name: "typical home router".into(),
            ctx: eth.clone(),
            ra: RouterAdvertisement {
                current_hop_limit: 64,
                other_config: true,
                preference: RouterPreference::High,
                router_lifetime: RouterLifetime::from_secs(1800),
                options: vec![
                    RaOption::SourceLinkLayerAddress(mac.clone()),
                    RaOption::Mtu(1500),
                    RaOption::PrefixInformation {
                        prefix: net("2001:db8:1::/64"),
                        on_link: true,
                        autonomous: true,
                        valid_lifetime: life(86400),
                        preferred_lifetime: life(14400),
                    },
                    RaOption::Rdnss { servers: vec!["2001:db8::53".parse().unwrap()], lifetime: life(600) },
                    RaOption::Dnssl { domains: vec!["home.example.com".into()], lifetime: life(600) },
                    RaOption::Pref64 { prefix: net("64:ff9b::/96"), lifetime: ScaledLifetime::new(75).unwrap() },
                ],
                ..Default::default()
            },
        },
        Case {
            name: "withdrawn / infinite lifetimes, low preference".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                preference: RouterPreference::Low,
                options: vec![
                    RaOption::PrefixInformation {
                        prefix: net("fd00::/8"),
                        on_link: false,
                        autonomous: false,
                        valid_lifetime: LifetimeU32::Infinite,
                        preferred_lifetime: LifetimeU32::Infinite,
                    },
                    RaOption::PrefixInformation {
                        prefix: net("2001:db8:2::/64"),
                        on_link: true,
                        autonomous: true,
                        valid_lifetime: LifetimeU32::Withdraw,
                        preferred_lifetime: LifetimeU32::Withdraw,
                    },
                    RaOption::Rdnss { servers: vec!["2001:db8::1".parse().unwrap()], lifetime: LifetimeU32::Withdraw },
                ],
                ..Default::default()
            },
        },
        Case {
            name: "route info at every prefix-length size class".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                options: [0u8, 1, 64, 65, 128]
                    .iter()
                    .map(|&l| RaOption::RouteInformation {
                        prefix: masked("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff".parse().unwrap(), l),
                        preference: RouterPreference::Medium,
                        lifetime: life(3600),
                    })
                    .collect(),
                ..Default::default()
            },
        },
        Case {
            name: "pref64 at every prefix length, min and max lifetime".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                options: [(32u8, 0u16), (40, 1), (48, 100), (56, 4000), (64, 8190), (96, 8191)]
                    .iter()
                    .map(|&(l, s)| RaOption::Pref64 {
                        prefix: masked("2001:db8:aaaa:bbbb:cccc:dddd::".parse().unwrap(), l),
                        lifetime: ScaledLifetime::new(s).unwrap(),
                    })
                    .collect(),
                ..Default::default()
            },
        },
        Case {
            name: "dnssl padding boundaries".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                options: vec![
                    RaOption::Dnssl { domains: vec!["a".into()], lifetime: life(1) },
                    RaOption::Dnssl { domains: vec!["abcde.fg".into()], lifetime: life(1) },
                    RaOption::Dnssl { domains: vec!["a.b".into(), "c.d.e".into(), "example.org".into()], lifetime: life(1) },
                ],
                ..Default::default()
            },
        },
        Case {
            name: "maximum header values".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                current_hop_limit: 255,
                managed: true,
                other_config: true,
                router_lifetime: RouterLifetime::from_secs(65535),
                reachable_time: Milliseconds32::new(u32::MAX),
                retransmit_timer: Milliseconds32::new(u32::MAX),
                ..Default::default()
            },
        },
        Case {
            name: "many rdnss servers".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                options: vec![RaOption::Rdnss {
                    servers: (1..=8).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)).collect(),
                    lifetime: life(60),
                }],
                ..Default::default()
            },
        },
        Case {
            name: "unknown option, 3 units".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                options: vec![RaOption::Unknown { option_type: 200, data: (0..22).collect() }],
                ..Default::default()
            },
        },
        Case {
            // With no format supplied, the whole padded payload comes back as `Other`.
            name: "SLLA decoded without a known link format".into(),
            ctx: Context::default(),
            ra: RouterAdvertisement {
                options: vec![RaOption::SourceLinkLayerAddress(LinkLayerAddress::Other((1..=22).collect()))],
                ..Default::default()
            },
        },
    ];
    // one SLLA case per link technology
    let mut r = Rng::new(5);
    for f in FORMATS {
        v.push(Case {
            name: format!("SLLA as {f:?}"),
            ctx: Context::default().with_link_format(f),
            ra: RouterAdvertisement {
                options: vec![RaOption::SourceLinkLayerAddress(ll_addr(&mut r, f))],
                ..Default::default()
            },
        });
    }
    v
}

/// IPv6 header (hop limit 255, next header ICMPv6) + payload.
pub fn ipv6_frame(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    p.extend_from_slice(&[58, 255]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(icmp);
    p
}

/// Classic pcap, LINKTYPE_RAW (101): each record is a bare IP packet.
pub fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    f.extend_from_slice(&2u16.to_le_bytes());
    f.extend_from_slice(&4u16.to_le_bytes());
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&65535u32.to_le_bytes());
    f.extend_from_slice(&101u32.to_le_bytes());
    for (i, p) in packets.iter().enumerate() {
        f.extend_from_slice(&(i as u32).to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&(p.len() as u32).to_le_bytes());
        f.extend_from_slice(&(p.len() as u32).to_le_bytes());
        f.extend_from_slice(p);
    }
    f
}

/// Packets that Wireshark flags as malformed; we must reject them too.
pub fn malformed_packets() -> Vec<(&'static str, Vec<u8>)> {
    use pnet_packet::icmpv6::{checksum, Icmpv6Packet};
    let fix = |mut m: Vec<u8>| {
        let s = checksum(&Icmpv6Packet::new(&m).unwrap(), &SRC, &DST);
        m[2..4].copy_from_slice(&s.to_be_bytes());
        m
    };
    let base = RouterAdvertisement {
        options: vec![
            RaOption::Mtu(1500),
            RaOption::Rdnss { servers: vec!["2001:db8::1".parse().unwrap()], lifetime: life(5) },
        ],
        ..Default::default()
    }
    .encode(SRC, DST)
    .unwrap();
    let pio = RouterAdvertisement {
        options: vec![RaOption::PrefixInformation {
            prefix: net("2001:db8::/64"),
            on_link: true,
            autonomous: true,
            valid_lifetime: life(10),
            preferred_lifetime: life(5),
        }],
        ..Default::default()
    }
    .encode(SRC, DST)
    .unwrap();
    let mut v = vec![];
    v.push(("truncated mid-option", fix(base[..base.len() - 4].to_vec())));
    let mut b = base.clone();
    b[17] = 0;
    v.push(("zero-length option", fix(b)));
    let mut b = base.clone();
    b[17] = 9;
    v.push(("option longer than packet", fix(b)));
    let mut b = base.clone();
    b[25] = 2;
    v.push(("RDNSS with even length", fix(b)));
    let mut b = pio.clone();
    b[17] = 3;
    v.push(("PIO with wrong length", fix(b)));
    v
}

// ===================================================== Router Solicitation

/// Seed from the clock, like the other randomised tests. Tests `println!` it, so a
/// failure (which shows captured output) can be replayed with `Rng::new(<seed>)`.
pub fn clock_seed() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
}

/// An RS, the decoding context for it, and the address it is sent from.
/// (`::` is only legal without a source link-layer address option.)
#[derive(Clone, Debug)]
pub struct RsCase {
    pub name: String,
    pub rs: RouterSolicitation,
    pub ctx: Context,
    pub src: Ipv6Addr,
}

pub fn gen_rs_case(r: &mut Rng, name: String) -> RsCase {
    let fmt = *r.pick(&FORMATS);
    let options: Vec<RsOption> = (0..r.below(4))
        .map(|_| {
            if r.chance(60) {
                RsOption::SourceLinkLayerAddress(ll_addr(r, fmt))
            } else {
                let ty = *r.pick(&[100u8, 150, 200, 254]);
                let units = r.range(1, 3) as usize;
                RsOption::Unknown { option_type: ty, data: r.bytes(units * 8 - 2) }
            }
        })
        .collect();
    let has_slla = options.iter().any(|o| matches!(o, RsOption::SourceLinkLayerAddress(_)));
    let src = if !has_slla && r.chance(50) { Ipv6Addr::UNSPECIFIED } else { SRC };
    RsCase { name, rs: RouterSolicitation { options }, ctx: Context::default().with_link_format(fmt), src }
}

pub fn fixed_rs_cases() -> Vec<RsCase> {
    let mac = LinkLayerAddress::Ethernet(MacAddr6::new(0, 0x11, 0x22, 0x33, 0x44, 0x55));
    let eth = Context::default().with_link_format(AddressFormat::Ethernet);
    // A real Prefix Information body: an option type that only belongs in an RA.
    let pio_bytes = RouterAdvertisement {
        options: vec![RaOption::PrefixInformation {
            prefix: net("2001:db8:1::/64"),
            on_link: true,
            autonomous: true,
            valid_lifetime: life(86400),
            preferred_lifetime: life(14400),
        }],
        ..Default::default()
    }
    .encode_unchecksummed()
    .unwrap();
    let mut v = vec![
        RsCase { name: "bare, from ::".into(), rs: RouterSolicitation::default(), ctx: Context::default(), src: Ipv6Addr::UNSPECIFIED },
        RsCase { name: "bare, from link-local".into(), rs: RouterSolicitation::default(), ctx: Context::default(), src: SRC },
        RsCase {
            name: "with an Ethernet source link-layer address".into(),
            rs: RouterSolicitation { options: vec![RsOption::SourceLinkLayerAddress(mac.clone())] },
            ctx: eth.clone(),
            src: SRC,
        },
        RsCase {
            name: "an RA-only option is preserved as Unknown".into(),
            rs: RouterSolicitation {
                options: vec![
                    RsOption::SourceLinkLayerAddress(mac),
                    RsOption::Unknown { option_type: 3, data: pio_bytes[18..32].to_vec() },
                    RsOption::Unknown { option_type: 200, data: (0..22).collect() },
                ],
            },
            ctx: eth,
            src: SRC,
        },
        RsCase {
            name: "SLLA decoded without a known link format".into(),
            rs: RouterSolicitation {
                options: vec![RsOption::SourceLinkLayerAddress(LinkLayerAddress::Other((1..=22).collect()))],
            },
            ctx: Context::default(),
            src: SRC,
        },
    ];
    let mut r = Rng::new(11);
    for f in FORMATS {
        v.push(RsCase {
            name: format!("SLLA as {f:?}"),
            rs: RouterSolicitation { options: vec![RsOption::SourceLinkLayerAddress(ll_addr(&mut r, f))] },
            ctx: Context::default().with_link_format(f),
            src: SRC,
        });
    }
    v
}

/// Malformed solicitations (sent from `SRC` to `ALL_ROUTERS`, checksums fixed up) that
/// Wireshark flags; we must reject them too.
pub fn malformed_rs_packets() -> Vec<(&'static str, Vec<u8>)> {
    use pnet_packet::icmpv6::{checksum, Icmpv6Packet};
    let fix = |mut m: Vec<u8>| {
        let s = checksum(&Icmpv6Packet::new(&m).unwrap(), &SRC, &ALL_ROUTERS);
        m[2..4].copy_from_slice(&s.to_be_bytes());
        m
    };
    let base = RouterSolicitation {
        options: vec![RsOption::SourceLinkLayerAddress(LinkLayerAddress::Ethernet(MacAddr6::new(1, 2, 3, 4, 5, 6)))],
    }
    .encode(SRC, ALL_ROUTERS)
    .unwrap();
    let mut v = vec![("truncated mid-option", fix(base[..base.len() - 3].to_vec()))];
    let mut b = base.clone();
    b[9] = 0;
    v.push(("zero-length option", fix(b)));
    let mut b = base.clone();
    b[9] = 5;
    v.push(("option longer than packet", fix(b)));
    v
}

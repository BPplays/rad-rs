//! Pure-Rust tests: no Wireshark needed.
mod common;
use common::*;
use ipnet::Ipv6Net;
use macaddr::MacAddr6;
use ra_protocol::link_layer_types::*;
use ra_protocol::*;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};


fn roundtrip(case: &Case) {
    let bytes = case.ra.encode(SRC, DST).unwrap_or_else(|e| panic!("{}: encode: {e}", case.name));
    let back = RouterAdvertisement::decode_verified_with(&bytes, SRC, DST, &case.ctx)
        .unwrap_or_else(|e| panic!("{}: {e}\n{:#?}", case.name, case.ra));
    assert_eq!(back, case.ra, "{}", case.name);
    // wire -> struct -> wire is stable
    assert_eq!(back.encode(SRC, DST).unwrap(), bytes, "{}: re-encode differs", case.name);
}

#[test]
fn fixed_cases_roundtrip() {
    for case in fixed_cases() {
        roundtrip(&case);
    }
}

#[test]
fn random_cases_roundtrip() {
    let ns_since_epoch: i128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock is before Unix epoch")
        .as_nanos() as i128;

    // let mut rng = Rng::new(0xC0FFEE);
    let mut rng = Rng::new(ns_since_epoch as u64);
    for i in 0..50000 {
        roundtrip(&gen_case(&mut rng, format!("random #{i}")));
    }
}

/// Independently hand-assembled bytes (not produced by our encoder), so a symmetric
/// bug in the shared layout can't hide.
#[test]
fn decodes_hand_written_bytes() {
    #[rustfmt::skip]
    let wire: Vec<u8> = vec![
        134, 0, 0, 0,             // type, code, checksum (unchecked)
        64,                       // cur hop limit
        0b0100_1000,              // M=0 O=1 H=0 Prf=01(High) P=0
        0x07, 0x08,               // router lifetime 1800
        0, 0, 0, 0,               // reachable: unspecified
        0, 0, 0x03, 0xe8,         // retrans: 1000 ms
        // Source link-layer address 00:11:22:33:44:55
        1, 1,  0x00,0x11,0x22,0x33,0x44,0x55,
        // MTU option
        5, 1, 0, 0,  0, 0, 0x05, 0xdc,
        // Prefix information 2001:db8:1::/64 L=1 A=1 valid=86400 preferred=14400
        3, 4, 64, 0xc0,  0, 1, 0x51, 0x80,  0, 0, 0x38, 0x40,  0, 0, 0, 0,
        0x20,1,0x0d,0xb8, 0,1,0,0, 0,0,0,0, 0,0,0,0,
        // Route information 2001:db8::/32 Prf=High lifetime infinite
        24, 2, 32, 0b0000_1000,  0xff,0xff,0xff,0xff,
        0x20,1,0x0d,0xb8, 0,0,0,0,
        // RDNSS 2001:db8::53 lifetime 600
        25, 3, 0, 0,  0, 0, 0x02, 0x58,
        0x20,1,0x0d,0xb8, 0,0,0,0, 0,0,0,0, 0,0,0,0x53,
        // DNSSL "a.bc" lifetime 0 (withdraw), padded
        31, 2, 0, 0,  0, 0, 0, 0,
        1, b'a', 2, b'b', b'c', 0, 0, 0,
        // PREF64 64:ff9b::/96, scaled lifetime 75 (= 600 s), PLC 0   (0x0258 = 75 << 3)
        38, 2,  0x02, 0x58,
        0x00,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0,
    ];
    let ctx = Context::default().with_link_format(AddressFormat::Ethernet);
    let ra = RouterAdvertisement::decode_with(&wire, &ctx).unwrap();
    assert_eq!(ra.current_hop_limit, 64);
    assert!(!ra.managed && ra.other_config);
    assert_eq!(ra.preference, RouterPreference::High);
    assert_eq!(ra.router_lifetime, RouterLifetime::from_secs(1800));
    assert_eq!(ra.reachable_time, None);
    assert_eq!(ra.retransmit_timer, Milliseconds32::new(1000));
    assert_eq!(
        ra.options,
        vec![
            RaOption::SourceLinkLayerAddress(LinkLayerAddress::Ethernet(MacAddr6::new(0, 0x11, 0x22, 0x33, 0x44, 0x55))),
            RaOption::Mtu(1500),
            RaOption::PrefixInformation {
                prefix: net("2001:db8:1::/64"),
                on_link: true,
                autonomous: true,
                valid_lifetime: life(86400),
                preferred_lifetime: life(14400),
            },
            RaOption::RouteInformation {
                prefix: net("2001:db8::/32"),
                preference: RouterPreference::High,
                lifetime: LifetimeU32::Infinite,
            },
            RaOption::Rdnss { servers: vec!["2001:db8::53".parse().unwrap()], lifetime: life(600) },
            RaOption::Dnssl { domains: vec!["a.bc".into()], lifetime: LifetimeU32::Withdraw },
            RaOption::Pref64 { prefix: net("64:ff9b::/96"), lifetime: ScaledLifetime::new(75).unwrap() },
        ]
    );
    assert_eq!(Duration::from(ScaledLifetime::new(75).unwrap()), Duration::from_secs(600));
    // and the encoder reproduces those bytes exactly (apart from the checksum field)
    let mut again = ra.encode_unchecksummed().unwrap();
    again[2..4].copy_from_slice(&wire[2..4]);
    assert_eq!(again, wire);
}

/// Our decoder against pnet's: same header fields, same option framing.
#[test]
fn agrees_with_pnet_on_framing() {
    use pnet_packet::icmpv6::ndp::RouterAdvertPacket;
    let mut rng = Rng::new(7);
    for i in 0..500 {
        let ra = gen_case(&mut rng, String::new()).ra;
        let bytes = ra.encode(SRC, DST).unwrap();
        let p = RouterAdvertPacket::new(&bytes).unwrap();
        assert_eq!(p.get_hop_limit(), ra.current_hop_limit, "{i}");
        assert_eq!(p.get_lifetime(), ra.router_lifetime.as_secs(), "{i}");
        assert_eq!(p.get_reachable_time(), ra.reachable_time.map_or(0, |d| d.get()), "{i}");
        assert_eq!(p.get_retrans_time(), ra.retransmit_timer.map_or(0, |d| d.get()), "{i}");
        let opts = p.get_options();
        assert_eq!(opts.len(), ra.options.len(), "{i}");
        let types: Vec<u8> = opts.iter().map(|o| o.option_type.0).collect();
        assert_eq!(types, ra.options.iter().map(RaOption::type_code).collect::<Vec<_>>(), "{i}");
        let total: usize = opts.iter().map(|o| o.length as usize * 8).sum();
        assert_eq!(total, bytes.len() - 16, "{i}");
    }
}

#[test]
fn normalisations_are_the_documented_ones() {
    // Reserved preference value 0b10 reads as Medium (RFC 4191).
    let mut bytes = RouterAdvertisement::default().encode_unchecksummed().unwrap();
    bytes[5] = 0b0001_0000;
    assert_eq!(RouterAdvertisement::decode(&bytes).unwrap().preference, RouterPreference::Medium);

    // Host bits in prefixes are masked on the way out *and* on the way in.
    let dirty: Ipv6Net = "2001:db8:1:2:3:4:5:6/64".parse().unwrap();
    let ra = RouterAdvertisement {
        options: vec![
            RaOption::PrefixInformation {
                prefix: dirty,
                on_link: true,
                autonomous: true,
                valid_lifetime: life(10),
                preferred_lifetime: life(5),
            },
            RaOption::RouteInformation { prefix: dirty, preference: RouterPreference::Low, lifetime: life(1) },
            RaOption::Pref64 { prefix: "2001:db8:1:2:3:4:5:6/56".parse().unwrap(), lifetime: ScaledLifetime::MIN },
        ],
        ..Default::default()
    };
    let back = RouterAdvertisement::decode(&ra.encode_unchecksummed().unwrap()).unwrap();
    let want = ["2001:db8:1:2::/64", "2001:db8:1:2::/64", "2001:db8:1:0::/56"];
    let got: Vec<Ipv6Net> = back
        .options
        .iter()
        .map(|o| match o {
            RaOption::PrefixInformation { prefix, .. }
            | RaOption::RouteInformation { prefix, .. }
            | RaOption::Pref64 { prefix, .. } => *prefix,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(got, want.map(net));

    // Unknown-format address payloads are zero-padded to whole options, and the padding
    // is part of what `Other` holds on the way back (no format => no way to strip it).
    let short = LinkLayerAddress::Other(vec![1, 2, 3]);
    let ra = RouterAdvertisement { options: vec![RaOption::SourceLinkLayerAddress(short)], ..Default::default() };
    let back = RouterAdvertisement::decode(&ra.encode_unchecksummed().unwrap()).unwrap();
    assert_eq!(back.options, vec![RaOption::SourceLinkLayerAddress(LinkLayerAddress::Other(vec![1, 2, 3, 0, 0, 0]))]);
}

#[test]
fn link_format_decides_how_an_slla_is_read() {
    let mac = LinkLayerAddress::Ethernet(MacAddr6::new(2, 0, 0, 0, 0, 1));
    let ra = RouterAdvertisement { options: vec![RaOption::SourceLinkLayerAddress(mac.clone())], ..Default::default() };
    let bytes = ra.encode_unchecksummed().unwrap();
    let with = |f| RouterAdvertisement::decode_with(&bytes, &Context::default().with_link_format(f));

    assert_eq!(with(AddressFormat::Ethernet).unwrap(), ra);
    // Same bytes, different meaning: Ethernet and EUI-48 share a wire format...
    assert!(matches!(
        with(AddressFormat::Eui48).unwrap().options[0],
        RaOption::SourceLinkLayerAddress(LinkLayerAddress::Eui48(_))
    ));
    // ...but the wrong technology is an error rather than a silent misparse.
    assert!(matches!(with(AddressFormat::Eui64), Err(Error::LinkLayer(_))));
    assert!(matches!(with(AddressFormat::InfiniBand), Err(Error::LinkLayer(_))));
}

#[test]
fn encoder_rejects_unrepresentable_values() {
    let one = |o| RouterAdvertisement { options: vec![o], ..Default::default() };
    let l = life(1);
    for bad in [
        RaOption::Rdnss { servers: vec![], lifetime: l },
        RaOption::Dnssl { domains: vec![], lifetime: l },
        RaOption::Dnssl { domains: vec!["".into()], lifetime: l },
        RaOption::Dnssl { domains: vec!["example.com.".into()], lifetime: l },
        RaOption::Dnssl { domains: vec!["a..b".into()], lifetime: l },
        RaOption::Dnssl { domains: vec!["x".repeat(64)], lifetime: l },
        RaOption::Pref64 { prefix: net("2001:db8::/60"), lifetime: ScaledLifetime::MIN },
        RaOption::Pref64 { prefix: net("2001:db8::/128"), lifetime: ScaledLifetime::MIN },
        RaOption::SourceLinkLayerAddress(LinkLayerAddress::Other(vec![])),
        RaOption::Unknown { option_type: 99, data: vec![0; 3000] },
    ] {
        assert!(one(bad.clone()).encode(SRC, DST).is_err(), "{bad:?}");
    }
}

#[test]
fn rejects_malformed_packets() {
    for (name, m) in malformed_packets() {
        assert!(RouterAdvertisement::decode(&m).is_err(), "{name} was accepted");
    }
    assert_eq!(RouterAdvertisement::decode(&[]), Err(Error::Truncated));
    assert_eq!(
        RouterAdvertisement::decode(&[135, 0, 0, 0]),
        Err(Error::WrongMessage { icmp_type: 135, code: 0 })
    );
    let ra = RouterAdvertisement { options: vec![RaOption::Mtu(1280)], ..Default::default() };
    let mut bytes = ra.encode(SRC, DST).unwrap();
    bytes[19] ^= 1;
    assert_eq!(RouterAdvertisement::decode_verified(&bytes, SRC, DST), Err(Error::BadChecksum));

    // reserved PREF64 prefix-length codes
    let pref64 = |word: u16| {
        let mut b = vec![134, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 38, 2];
        b.extend_from_slice(&word.to_be_bytes());
        b.extend_from_slice(&[0; 12]);
        b
    };
    assert!(RouterAdvertisement::decode(&pref64(0)).is_ok());
    for plc in [6u16, 7] {
        assert!(RouterAdvertisement::decode(&pref64(plc)).is_err(), "PLC {plc}");
    }
}

/// Garbage in must never panic, and anything we accept must survive a round trip.
#[test]
fn fuzz_decode_never_panics() {
    // let mut rng = Rng::new(99);


    let ns_since_epoch: i128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock is before Unix epoch")
        .as_nanos() as i128;

    let mut rng = Rng::new(ns_since_epoch as u64);

    for _ in 0..70_000 {
        let case = gen_case(&mut rng, String::new());
        let mut bytes = case.ra.encode_unchecksummed().unwrap();
        for _ in 0..rng.range(1, 4) {
            let i = rng.below(bytes.len() as u64) as usize;
            bytes[i] = rng.next() as u8;
        }
        if rng.chance(30) {
            let n = rng.below(bytes.len() as u64 + 1) as usize;
            bytes.truncate(n);
        }
        let ctx = if rng.chance(50) { case.ctx } else { Context::default() };
        if let Ok(ra) = RouterAdvertisement::decode_with(&bytes, &ctx) {
            if let Ok(re) = ra.encode_unchecksummed() {
                assert!(RouterAdvertisement::decode_with(&re, &ctx).is_ok(), "{bytes:?}");
            }
        }
    }
    for _ in 0..70_000 {
        let n = rng.below(80) as usize;
        let mut bytes = rng.bytes(n);
        if n >= 2 && rng.chance(80) {
            bytes[0] = 134;
            bytes[1] = 0;
        }
        let _ = RouterAdvertisement::decode(&bytes);
    }
}

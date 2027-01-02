//! Router Solicitation: encoding, decoding, and the receiver-side rules. No Wireshark needed.
mod common;
use common::*;
use macaddr::MacAddr6;
use ra_protocol::link_layer_types::*;
use ra_protocol::*;

fn roundtrip(case: &RsCase) {
    let bytes = case.rs.encode(case.src, ALL_ROUTERS).unwrap_or_else(|e| panic!("{}: encode: {e}", case.name));
    let back = RouterSolicitation::decode_verified_with(&bytes, case.src, ALL_ROUTERS, &case.ctx)
        .unwrap_or_else(|e| panic!("{}: {e}\n{:#?}", case.name, case.rs));
    assert_eq!(back, case.rs, "{}", case.name);
    // wire -> struct -> wire is stable
    assert_eq!(back.encode(case.src, ALL_ROUTERS).unwrap(), bytes, "{}: re-encode differs", case.name);

    // and through the receiver path, from a whole IPv6 packet
    let packet = ipv6_frame(case.src, ALL_ROUTERS, &bytes);
    let got = RouterSolicitation::receive_ipv6(&packet, &case.ctx)
        .unwrap_or_else(|e| panic!("{}: receive: {e}", case.name));
    assert_eq!(got.message, case.rs, "{}", case.name);
    assert_eq!(
        got.info,
        PacketInfo { source: case.src, destination: ALL_ROUTERS, hop_limit: 255 },
        "{}",
        case.name
    );
}

#[test]
fn fixed_cases_roundtrip() {
    for case in fixed_rs_cases() {
        roundtrip(&case);
    }
}

#[test]
fn random_cases_roundtrip() {
    let seed = clock_seed();
    println!("seed = {seed}");
    let mut rng = Rng::new(seed);
    for i in 0..20_000 {
        roundtrip(&gen_rs_case(&mut rng, format!("random #{i}")));
    }
}

/// Independently hand-assembled bytes, so a symmetric bug in the layout can't hide.
#[test]
fn decodes_hand_written_bytes() {
    #[rustfmt::skip]
    let wire: Vec<u8> = vec![
        133, 0, 0, 0,                   // type, code, checksum (unchecked)
        0, 0, 0, 0,                     // reserved
        1, 1, 0x00,0x11,0x22,0x33,0x44,0x55,   // source link-layer address
    ];
    let eth = Context::default().with_link_format(AddressFormat::Ethernet);
    let rs = RouterSolicitation::decode_with(&wire, &eth).unwrap();
    let mac = LinkLayerAddress::Ethernet(MacAddr6::new(0, 0x11, 0x22, 0x33, 0x44, 0x55));
    assert_eq!(rs.options, vec![RsOption::SourceLinkLayerAddress(mac.clone())]);
    assert_eq!(rs.source_link_layer_address(), Some(&mac));

    let mut again = rs.encode_unchecksummed().unwrap();
    again[2..4].copy_from_slice(&wire[2..4]);
    assert_eq!(again, wire);

    // The reserved octets are ignored on receipt, whatever a sender put there.
    let mut noisy = wire.clone();
    noisy[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(RouterSolicitation::decode_with(&noisy, &eth).unwrap(), rs);

    // No options at all is a valid, 8-byte solicitation.
    let bare = RouterSolicitation::decode(&wire[..8]).unwrap();
    assert_eq!(bare, RouterSolicitation::default());
    assert_eq!(bare.source_link_layer_address(), None);
}

/// Option types that only mean something in an RA are not dropped from an RS.
#[test]
fn unrecognised_options_are_preserved_byte_for_byte() {
    let case = fixed_rs_cases().into_iter().find(|c| c.name.starts_with("an RA-only")).unwrap();
    let bytes = case.rs.encode_unchecksummed().unwrap();
    let back = RouterSolicitation::decode_with(&bytes, &case.ctx).unwrap();
    assert!(matches!(back.options[1], RsOption::Unknown { option_type: 3, .. }));
    assert_eq!(back.encode_unchecksummed().unwrap(), bytes);
    // A solicitation is not an advertisement: the same bytes are rejected as an RA.
    assert_eq!(
        RouterAdvertisement::decode(&bytes),
        Err(Error::WrongMessage { icmp_type: 133, code: 0 })
    );
}

#[test]
fn agrees_with_pnet_on_framing() {
    use pnet_packet::icmpv6::ndp::RouterSolicitPacket;
    let seed = clock_seed();
    println!("seed = {seed}");
    let mut rng = Rng::new(seed);
    for i in 0..500 {
        let case = gen_rs_case(&mut rng, String::new());
        let bytes = case.rs.encode(case.src, ALL_ROUTERS).unwrap();
        let p = RouterSolicitPacket::new(&bytes).unwrap();
        assert_eq!(p.get_reserved(), 0, "{i}");
        let opts = p.get_options();
        let types: Vec<u8> = opts.iter().map(|o| o.option_type.0).collect();
        assert_eq!(types, case.rs.options.iter().map(RsOption::type_code).collect::<Vec<_>>(), "{i}");
        let total: usize = opts.iter().map(|o| o.length as usize * 8).sum();
        assert_eq!(total, bytes.len() - 8, "{i}");
    }
}

#[test]
fn link_format_decides_how_an_slla_is_read() {
    let mac = LinkLayerAddress::Ethernet(MacAddr6::new(2, 0, 0, 0, 0, 1));
    let rs = RouterSolicitation { options: vec![RsOption::SourceLinkLayerAddress(mac.clone())] };
    let bytes = rs.encode_unchecksummed().unwrap();
    let with = |f| RouterSolicitation::decode_with(&bytes, &Context::default().with_link_format(f));
    assert_eq!(with(AddressFormat::Ethernet).unwrap(), rs);
    assert!(matches!(
        with(AddressFormat::Eui48).unwrap().options[0],
        RsOption::SourceLinkLayerAddress(LinkLayerAddress::Eui48(_))
    ));
    assert!(matches!(with(AddressFormat::Eui64), Err(Error::LinkLayer(_))));
    // with no format at all, the payload comes back as opaque bytes
    let opaque = RouterSolicitation::decode(&bytes).unwrap();
    assert_eq!(
        opaque.options,
        vec![RsOption::SourceLinkLayerAddress(LinkLayerAddress::Other(bytes[10..16].to_vec()))]
    );
}

// ------------------------------------------------- receiver rules (RFC 4861 6.1.1)

fn solicitation(src: std::net::Ipv6Addr, with_slla: bool) -> (RouterSolicitation, Vec<u8>) {
    let mac = LinkLayerAddress::Ethernet(MacAddr6::new(0, 0x11, 0x22, 0x33, 0x44, 0x55));
    let rs = RouterSolicitation {
        options: if with_slla { vec![RsOption::SourceLinkLayerAddress(mac)] } else { vec![] },
    };
    let icmp = rs.encode(src, ALL_ROUTERS).unwrap();
    (rs, ipv6_frame(src, ALL_ROUTERS, &icmp))
}

fn eth() -> Context {
    Context::default().with_link_format(AddressFormat::Ethernet)
}

#[test]
fn receiver_exposes_everything_a_router_needs() {
    let (rs, packet) = solicitation(SRC, true);
    let got = RouterSolicitation::receive_ipv6(&packet, &eth()).unwrap();
    assert_eq!(got.info.source, SRC); // where to send the solicited RA
    assert_eq!(got.info.destination, ALL_ROUTERS);
    assert_eq!(got.info.hop_limit, 255);
    assert_eq!(got.message, rs);
    assert_eq!(
        got.message.source_link_layer_address(),
        Some(&LinkLayerAddress::Ethernet(MacAddr6::new(0, 0x11, 0x22, 0x33, 0x44, 0x55)))
    );
}

#[test]
fn receiver_from_a_socket_supplies_the_info_itself() {
    // A raw ICMPv6 socket gives the message without its IP header; the caller fills `PacketInfo`.
    let (rs, packet) = solicitation(SRC, true);
    let (info, icmp) = PacketInfo::parse_ipv6(&packet).unwrap();
    assert_eq!(RouterSolicitation::receive(icmp, info, &eth()).unwrap().message, rs);
}

#[test]
fn rejects_solicitations_that_did_not_come_from_on_link() {
    let (_, mut packet) = solicitation(SRC, true);
    for hop_limit in [0u8, 1, 64, 254] {
        packet[7] = hop_limit;
        assert_eq!(
            RouterSolicitation::receive_ipv6(&packet, &eth()),
            Err(Error::Invalid("hop limit must be 255")),
            "hop limit {hop_limit}"
        );
    }
}

#[test]
fn rejects_a_bad_checksum() {
    let (_, mut packet) = solicitation(SRC, true);
    packet[40 + 3] ^= 0x01;
    assert_eq!(RouterSolicitation::receive_ipv6(&packet, &eth()), Err(Error::BadChecksum));
    // also if the packet claims a different source than the checksum was computed for
    let (_, mut packet) = solicitation(SRC, true);
    packet[23] ^= 0x01;
    assert_eq!(RouterSolicitation::receive_ipv6(&packet, &eth()), Err(Error::BadChecksum));
}

#[test]
fn source_link_layer_address_is_forbidden_from_the_unspecified_address() {
    let (_, packet) = solicitation(std::net::Ipv6Addr::UNSPECIFIED, true);
    assert!(matches!(RouterSolicitation::receive_ipv6(&packet, &eth()), Err(Error::Invalid(_))));
    // ...but a bare solicitation from :: is the normal way to ask before you have an address
    let (rs, packet) = solicitation(std::net::Ipv6Addr::UNSPECIFIED, false);
    let got = RouterSolicitation::receive_ipv6(&packet, &eth()).unwrap();
    assert_eq!(got.message, rs);
    assert!(got.info.source.is_unspecified());
}

#[test]
fn rejects_wrong_type_code_and_short_messages() {
    let (_, packet) = solicitation(SRC, false);
    let mut icmp = packet[40..].to_vec();
    icmp[1] = 1; // code must be 0
    assert_eq!(RouterSolicitation::decode(&icmp), Err(Error::WrongMessage { icmp_type: 133, code: 1 }));
    // an RA is not an RS
    let ra = RouterAdvertisement::default().encode(SRC, ALL_NODES).unwrap();
    assert_eq!(RouterSolicitation::decode(&ra), Err(Error::WrongMessage { icmp_type: 134, code: 0 }));
    // ICMP length must be >= 8
    for n in 0..8 {
        assert!(RouterSolicitation::decode(&packet[40..40 + n]).is_err(), "{n} bytes");
    }
}

#[test]
fn rejects_malformed_options() {
    for (name, m) in malformed_rs_packets() {
        assert!(RouterSolicitation::decode(&m).is_err(), "{name} was accepted");
        assert!(
            RouterSolicitation::receive_ipv6(&ipv6_frame(SRC, ALL_ROUTERS, &m), &eth()).is_err(),
            "{name} was received"
        );
    }
}

#[test]
fn ipv6_packet_parsing() {
    let (_, packet) = solicitation(SRC, false);
    let (info, icmp) = PacketInfo::parse_ipv6(&packet).unwrap();
    assert_eq!((info.source, info.destination, info.hop_limit), (SRC, ALL_ROUTERS, 255));
    assert_eq!(icmp, &packet[40..]);

    // link-layer padding after the IPv6 payload is ignored
    let mut padded = packet.clone();
    padded.extend_from_slice(&[0; 6]);
    assert_eq!(PacketInfo::parse_ipv6(&padded).unwrap().1, icmp);

    let mut v4 = packet.clone();
    v4[0] = 0x45;
    assert!(PacketInfo::parse_ipv6(&v4).is_err());
    let mut other = packet.clone();
    other[6] = 6; // TCP
    assert!(PacketInfo::parse_ipv6(&other).is_err());
    assert_eq!(PacketInfo::parse_ipv6(&packet[..packet.len() - 1]), Err(Error::Truncated));
    assert_eq!(PacketInfo::parse_ipv6(&packet[..39]), Err(Error::Truncated));
}

/// The same receive rules apply to advertisements: on-link only, from a link-local address.
#[test]
fn router_advertisements_are_validated_on_receipt_too() {
    let ra = RouterAdvertisement { router_lifetime: RouterLifetime::from_secs(1800), ..Default::default() };
    let ok = ipv6_frame(SRC, ALL_NODES, &ra.encode(SRC, ALL_NODES).unwrap());
    assert_eq!(RouterAdvertisement::receive_ipv6(&ok, &Context::default()).unwrap().message, ra);

    let global: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let bad_src = ipv6_frame(global, ALL_NODES, &ra.encode(global, ALL_NODES).unwrap());
    assert!(matches!(RouterAdvertisement::receive_ipv6(&bad_src, &Context::default()), Err(Error::Invalid(_))));

    let mut forwarded = ok.clone();
    forwarded[7] = 64;
    assert!(matches!(RouterAdvertisement::receive_ipv6(&forwarded, &Context::default()), Err(Error::Invalid(_))));
}

/// Garbage in must never panic, and anything we accept must survive a round trip.
#[test]
fn fuzz_decode_never_panics() {
    let seed = clock_seed();
    println!("seed = {seed}");
    let mut rng = Rng::new(seed);
    for _ in 0..50_000 {
        let case = gen_rs_case(&mut rng, String::new());
        let mut bytes = case.rs.encode_unchecksummed().unwrap();
        for _ in 0..rng.range(1, 4) {
            let i = rng.below(bytes.len() as u64) as usize;
            bytes[i] = rng.next() as u8;
        }
        if rng.chance(30) {
            let n = rng.below(bytes.len() as u64 + 1) as usize;
            bytes.truncate(n);
        }
        let ctx = if rng.chance(50) { case.ctx } else { Context::default() };
        if let Ok(rs) = RouterSolicitation::decode_with(&bytes, &ctx) {
            if let Ok(re) = rs.encode_unchecksummed() {
                assert!(RouterSolicitation::decode_with(&re, &ctx).is_ok(), "{bytes:?}");
            }
        }
        let _ = PacketInfo::parse_ipv6(&bytes);
    }
    for _ in 0..50_000 {
        let n = rng.below(80) as usize;
        let mut bytes = rng.bytes(n);
        if n >= 2 && rng.chance(80) {
            bytes[0] = 133;
            bytes[1] = 0;
        }
        let _ = RouterSolicitation::decode(&bytes);
        let _ = PacketInfo::parse_ipv6(&bytes);
    }
}

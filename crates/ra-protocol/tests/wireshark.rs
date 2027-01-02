//! Wireshark (tshark) as an independent oracle.
//!
//! Needs `tshark` on PATH (or `TSHARK=/path/to/tshark`). If it is missing the
//! tests fail, unless `NO_REQUIRE_TSHARK=1`, in which case they print a notice and pass.
//!
//! Every case is: struct -> our encoder -> IPv6 packet -> one pcap -> tshark.
//! Wireshark must (a) find nothing malformed / no warning-level expert info and
//! a good checksum, (b) *independently decode the same values* we encoded, and
//! we must (c) decode those very same bytes back to the original struct.
mod common;
use common::*;
use ra_protocol::link_layer_types::*;
use ra_protocol::*;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::process::Command;

const WARN: u64 = 0x0060_0000; // Wireshark expert severity "Warning"; Error is higher.

const FIELDS: &[&str] = &[
    "frame.number",
    "_ws.malformed",
    "icmpv6.type",
    "icmpv6.checksum.status",
    "_ws.expert.severity",
    "_ws.expert.message",
    "icmpv6.opt.type",
    "icmpv6.nd.ra.cur_hop_limit",
    "icmpv6.nd.ra.flag.m",
    "icmpv6.nd.ra.flag.o",
    "icmpv6.nd.ra.flag.prf",
    "icmpv6.nd.ra.router_lifetime",
    "icmpv6.nd.ra.reachable_time",
    "icmpv6.nd.ra.retrans_timer",
    "icmpv6.opt.linkaddr",
    "icmpv6.opt.mtu",
    "icmpv6.opt.prefix",
    "icmpv6.opt.prefix.length",
    "icmpv6.opt.prefix.flag.l",
    "icmpv6.opt.prefix.flag.a",
    "icmpv6.opt.prefix.valid_lifetime",
    "icmpv6.opt.prefix.preferred_lifetime",
    "icmpv6.opt.route_info.flag.route_preference",
    "icmpv6.opt.route_lifetime",
    "icmpv6.opt.rdnss",
    "icmpv6.opt.rdnss.lifetime",
    "icmpv6.opt.dnssl",
    "icmpv6.opt.dnssl.lifetime",
    "icmpv6.opt.pref64.scaled_lifetime",
    "icmpv6.opt.pref64.plc",
    "icmpv6.opt.pref64.prefix",
];

type Row = HashMap<&'static str, Vec<String>>;

fn tshark() -> Option<String> {
    let exe = std::env::var("TSHARK").unwrap_or_else(|_| "tshark".into());
    match Command::new(&exe).arg("--version").output() {
        Ok(o) if o.status.success() => Some(exe),
        _ if !std::env::var("NO_REQUIRE_TSHARK").is_ok() => panic!("tshark not found and NO_REQUIRE_TSHARK is not set (NO_REQUIRE_TSHARK=1 to skip)"),
        _ => {
            eprintln!("NOTE: tshark not found; skipping Wireshark checks (NO_REQUIRE_TSHARK)");
            None
        }
    }
}

fn run_tshark(exe: &str, tag: &str, icmp_msgs: &[Vec<u8>]) -> Vec<Row> {
    let frames: Vec<Vec<u8>> = icmp_msgs.iter().map(|m| ipv6_frame(SRC, DST, m)).collect();
    run_tshark_frames(exe, tag, &frames)
}

/// Like [`run_tshark`], for complete IPv6 packets (so the source/destination can vary).
fn run_tshark_frames(exe: &str, tag: &str, frames: &[Vec<u8>]) -> Vec<Row> {
    let path = std::env::temp_dir().join(format!("ra_wire_{}_{}.pcap", tag, std::process::id()));
    std::fs::write(&path, pcap(frames)).unwrap();
    let mut cmd = Command::new(exe);
    cmd.args(["-r", path.to_str().unwrap(), "-T", "fields"])
        .args(["-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=;"]);
    for f in FIELDS {
        cmd.args(["-e", f]);
    }
    let out = cmd.output().expect("run tshark");
    if !std::env::var("NO_DELETE_PCAP").is_ok() {
        let _ = std::fs::remove_file(&path);
    } else {
        println!("pcap at {}", path.display())
    }
    assert!(out.status.success(), "tshark failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<Row> = text
        .lines()
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), FIELDS.len(), "unexpected tshark output: {line:?}");
            FIELDS
                .iter()
                .zip(cells)
                .map(|(f, c)| (*f, if c.is_empty() { vec![] } else { c.split(';').map(str::to_owned).collect() }))
                .collect()
        })
        .collect();
    assert_eq!(rows.len(), frames.len(), "tshark dissected a different number of packets");
    rows
}

fn flagged(row: &Row) -> Option<String> {
    let mut problems = vec![];
    if !row["_ws.malformed"].is_empty() {
        problems.push("malformed packet".to_string());
    }
    if row["icmpv6.checksum.status"] != ["1"] {
        problems.push(format!("checksum status {:?}", row["icmpv6.checksum.status"]));
    }
    for (sev, msg) in row["_ws.expert.severity"].iter().zip(&row["_ws.expert.message"]) {
        if sev.parse::<u64>().unwrap_or(0) >= WARN {
            problems.push(format!("expert: {msg}"));
        }
    }
    (!problems.is_empty()).then(|| problems.join("; "))
}

// ---- expected values, derived from our struct, in Wireshark's formats

fn prf(p: RouterPreference) -> u8 {
    match p {
        RouterPreference::Medium => 0,
        RouterPreference::High => 1,
        RouterPreference::Low => 3,
    }
}
fn plc(len: u8) -> u8 {
    match len {
        96 => 0,
        64 => 1,
        56 => 2,
        48 => 3,
        40 => 4,
        32 => 5,
        _ => unreachable!(),
    }
}
fn b(v: bool) -> String {
    if v { "True" } else { "False" }.into()
}
fn strs<T: ToString>(xs: impl IntoIterator<Item = T>) -> Vec<String> {
    xs.into_iter().map(|x| x.to_string()).collect()
}
fn addrs(cells: &[String]) -> Vec<Ipv6Addr> {
    cells.iter().map(|c| c.parse().unwrap_or_else(|_| panic!("bad address {c:?}"))).collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What Wireshark shows for the link-layer address of an SLLA, ignoring ':' separators.
/// The payload comes from `link_layer_types`' own encoder, independent of our option layout.
/// Wireshark shows the first 8 octets only for a 2-unit (EUI-64 sized) option.
fn slla_hex(a: &LinkLayerAddress) -> String {
    let payload = LinkLayerOption::source(a.clone()).encode().unwrap()[2..].to_vec();
    hex(if payload.len() == 14 { &payload[..8] } else { &payload })
}

/// Everything Wireshark should have decoded, compared field by field.
fn check_values(row: &Row, ra: &RouterAdvertisement) -> Vec<String> {
    let mut errs = vec![];
    let mut eq = |name: &str, got: Vec<String>, want: Vec<String>| {
        if got != want {
            errs.push(format!("{name}: wireshark={got:?} ours={want:?}"));
        }
    };
    let g = |f: &str| row[f].clone();

    eq("type", g("icmpv6.type"), strs([134]));
    eq("hop limit", g("icmpv6.nd.ra.cur_hop_limit"), strs([ra.current_hop_limit]));
    eq("M", g("icmpv6.nd.ra.flag.m"), vec![b(ra.managed)]);
    eq("O", g("icmpv6.nd.ra.flag.o"), vec![b(ra.other_config)]);
    eq("Prf", g("icmpv6.nd.ra.flag.prf"), strs([prf(ra.preference)]));
    eq("router lifetime", g("icmpv6.nd.ra.router_lifetime"), strs([ra.router_lifetime.as_secs()]));
    eq("reachable", g("icmpv6.nd.ra.reachable_time"), strs([ra.reachable_time.map_or(0, |d| d.get())]));
    eq("retrans", g("icmpv6.nd.ra.retrans_timer"), strs([ra.retransmit_timer.map_or(0, |d| d.get())]));
    eq("option types", g("icmpv6.opt.type"), strs(ra.options.iter().map(RaOption::type_code)));

    let (mut mtu, mut ll) = (vec![], vec![]);
    let (mut pfx, mut pfx_len, mut l, mut a, mut valid, mut pref) = (vec![], vec![], vec![], vec![], vec![], vec![]);
    let (mut rprf, mut rlife) = (vec![], vec![]);
    let (mut dns, mut dns_life, mut sl, mut sl_life) = (vec![], vec![], vec![], vec![]);
    let (mut p64_life, mut p64_plc, mut p64_pfx) = (vec![], vec![], vec![]);
    for o in &ra.options {
        match o {
            RaOption::SourceLinkLayerAddress(x) => ll.push(slla_hex(x)),
            RaOption::Mtu(m) => mtu.push(m.to_string()),
            RaOption::PrefixInformation { prefix, on_link, autonomous, valid_lifetime, preferred_lifetime } => {
                pfx.push(prefix.addr());
                pfx_len.push(prefix.prefix_len().to_string());
                l.push(b(*on_link));
                a.push(b(*autonomous));
                valid.push(valid_lifetime.as_secs().to_string());
                pref.push(preferred_lifetime.as_secs().to_string());
            }
            // Wireshark reuses the prefix fields for Route Information.
            RaOption::RouteInformation { prefix, preference, lifetime } => {
                if prefix.prefix_len() > 0 {
                    // a /0 route carries no prefix octets, so Wireshark shows no prefix
                    pfx.push(prefix.addr());
                }
                pfx_len.push(prefix.prefix_len().to_string());
                rprf.push(prf(*preference).to_string());
                rlife.push(lifetime.as_secs().to_string());
            }
            RaOption::Rdnss { servers, lifetime } => {
                dns.extend(servers.iter().copied());
                dns_life.push(lifetime.as_secs().to_string());
            }
            RaOption::Dnssl { domains, lifetime } => {
                sl.extend(domains.iter().cloned());
                sl_life.push(lifetime.as_secs().to_string());
            }
            RaOption::Pref64 { prefix, lifetime } => {
                p64_life.push(lifetime.get().to_string());
                p64_plc.push(plc(prefix.prefix_len()));
                p64_pfx.push(prefix.addr());
            }
            RaOption::Unknown { .. } => {}
        }
    }
    eq("mtu", g("icmpv6.opt.mtu"), mtu);
    // linkaddr: separators differ by length, so compare the hex digits only
    eq("link-layer addr", g("icmpv6.opt.linkaddr").iter().map(|s| s.replace(':', "")).collect(), ll);
    eq("prefixes", strs(addrs(&row["icmpv6.opt.prefix"])), strs(pfx));
    eq("prefix length", g("icmpv6.opt.prefix.length"), pfx_len);
    eq("L flag", g("icmpv6.opt.prefix.flag.l"), l);
    eq("A flag", g("icmpv6.opt.prefix.flag.a"), a);
    eq("valid lifetime", g("icmpv6.opt.prefix.valid_lifetime"), valid);
    eq("preferred lifetime", g("icmpv6.opt.prefix.preferred_lifetime"), pref);
    eq("route preference", g("icmpv6.opt.route_info.flag.route_preference"), rprf);
    eq("route lifetime", g("icmpv6.opt.route_lifetime"), rlife);
    eq("rdnss", strs(addrs(&row["icmpv6.opt.rdnss"])), strs(dns));
    eq("rdnss lifetime", g("icmpv6.opt.rdnss.lifetime"), dns_life);
    eq("dnssl", g("icmpv6.opt.dnssl"), sl);
    eq("dnssl lifetime", g("icmpv6.opt.dnssl.lifetime"), sl_life);
    eq("pref64 scaled lifetime", g("icmpv6.opt.pref64.scaled_lifetime"), p64_life);
    let got_plc: Vec<String> = row["icmpv6.opt.pref64.plc"]
        .iter()
        .map(|s| u8::from_str_radix(s.trim_start_matches("0x"), 16).unwrap().to_string())
        .collect();
    eq("pref64 plc", got_plc, strs(p64_plc));
    eq("pref64 prefix", strs(addrs(&row["icmpv6.opt.pref64.prefix"])), strs(p64_pfx));
    errs
}

#[test]
fn wireshark_accepts_and_agrees_with_everything_we_encode() {
    let Some(exe) = tshark() else { return };

    let mut cases = fixed_cases();
    let mut rng = Rng::new(0xDEADBEEF);
    for i in 0..1500 {
        cases.push(gen_case(&mut rng, format!("random #{i}")));
    }

    let wire: Vec<Vec<u8>> = cases.iter().map(|c| c.ra.encode(SRC, DST).unwrap()).collect();
    let rows = run_tshark(&exe, "good", &wire);

    let mut failures = vec![];
    for ((case, bytes), row) in cases.iter().zip(&wire).zip(&rows) {
        let (name, ra) = (&case.name, &case.ra);
        // (a) Wireshark finds nothing wrong
        if let Some(p) = flagged(row) {
            failures.push(format!("{name}: wireshark flagged it: {p}\n  {ra:?}"));
            continue;
        }
        // (b) Wireshark decodes the same values we encoded
        for e in check_values(row, ra) {
            failures.push(format!("{name}: {e}\n  {ra:?}"));
        }
        // (c) we decode those same bytes back to the original struct
        match RouterAdvertisement::decode_verified_with(bytes, SRC, DST, &case.ctx) {
            Ok(back) if back == *ra => {}
            Ok(back) => failures.push(format!("{name}: roundtrip differs\n  in:  {ra:?}\n  out: {back:?}")),
            Err(e) => failures.push(format!("{name}: our decoder rejected our own output: {e}")),
        }
    }
    assert!(failures.is_empty(), "{} of {} cases failed:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// Make sure the harness can actually fail: Wireshark must flag these, and so must we.
#[test]
fn wireshark_flags_malformed_packets() {
    let Some(exe) = tshark() else { return };

    let mut bad = malformed_packets();
    let good = RouterAdvertisement { options: vec![RaOption::Mtu(1500)], ..Default::default() };
    let mut wrong_sum = good.encode(SRC, DST).unwrap();
    wrong_sum[3] ^= 0xff;
    bad.push(("bad checksum", wrong_sum));

    let msgs: Vec<Vec<u8>> = bad.iter().map(|(_, m)| m.clone()).collect();
    let rows = run_tshark(&exe, "bad", &msgs);
    for ((name, m), row) in bad.iter().zip(&rows) {
        assert!(flagged(row).is_some(), "wireshark did NOT flag '{name}'");
        assert!(
            RouterAdvertisement::decode_verified(m, SRC, DST).is_err(),
            "our decoder accepted '{name}'"
        );
    }
}

// ============================================================ Router Solicitation

/// Wireshark's view of an RS: type 133, the option types, and each link-layer address.
fn check_rs_values(row: &Row, rs: &RouterSolicitation) -> Vec<String> {
    let mut errs = vec![];
    let mut eq = |name: &str, got: Vec<String>, want: Vec<String>| {
        if got != want {
            errs.push(format!("{name}: wireshark={got:?} ours={want:?}"));
        }
    };
    eq("type", row["icmpv6.type"].clone(), strs([133]));
    eq("option types", row["icmpv6.opt.type"].clone(), strs(rs.options.iter().map(RsOption::type_code)));
    let ll: Vec<String> = rs
        .options
        .iter()
        .filter_map(|o| match o {
            RsOption::SourceLinkLayerAddress(a) => Some(slla_hex(a)),
            _ => None,
        })
        .collect();
    eq("link-layer addr", row["icmpv6.opt.linkaddr"].iter().map(|s| s.replace(':', "")).collect(), ll);
    errs
}

#[test]
fn wireshark_accepts_and_agrees_with_every_solicitation_we_encode() {
    let Some(exe) = tshark() else { return };

    let mut cases = fixed_rs_cases();
    let mut rng = Rng::new(0xFACADE);
    for i in 0..1500 {
        cases.push(gen_rs_case(&mut rng, format!("random #{i}")));
    }

    let wire: Vec<Vec<u8>> = cases.iter().map(|c| c.rs.encode(c.src, ALL_ROUTERS).unwrap()).collect();
    let frames: Vec<Vec<u8>> = cases.iter().zip(&wire).map(|(c, w)| ipv6_frame(c.src, ALL_ROUTERS, w)).collect();
    let rows = run_tshark_frames(&exe, "rs_good", &frames);

    let mut failures = vec![];
    for (((case, bytes), frame), row) in cases.iter().zip(&wire).zip(&frames).zip(&rows) {
        let (name, rs) = (&case.name, &case.rs);
        // (a) Wireshark finds nothing wrong
        if let Some(p) = flagged(row) {
            failures.push(format!("{name}: wireshark flagged it: {p}\n  {rs:?}"));
            continue;
        }
        // (b) Wireshark decodes the same values we encoded
        for e in check_rs_values(row, rs) {
            failures.push(format!("{name}: {e}\n  {rs:?}"));
        }
        // (c) we decode those same bytes back to the original struct, and a receiver
        //     accepts the whole packet and reports the addresses it came with
        match RouterSolicitation::decode_verified_with(bytes, case.src, ALL_ROUTERS, &case.ctx) {
            Ok(back) if back == *rs => {}
            Ok(back) => failures.push(format!("{name}: roundtrip differs\n  in:  {rs:?}\n  out: {back:?}")),
            Err(e) => failures.push(format!("{name}: our decoder rejected our own output: {e}")),
        }
        match RouterSolicitation::receive_ipv6(frame, &case.ctx) {
            Ok(r) if r.message == *rs && r.info.source == case.src && r.info.destination == ALL_ROUTERS => {}
            other => failures.push(format!("{name}: receive_ipv6 gave {other:?}")),
        }
    }
    assert!(failures.is_empty(), "{} of {} cases failed:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// Make sure the harness can actually fail: Wireshark must flag these, and so must we.
#[test]
fn wireshark_flags_malformed_solicitations() {
    let Some(exe) = tshark() else { return };

    let mut bad = malformed_rs_packets();
    let good = RouterSolicitation::default();
    let mut wrong_sum = good.encode(SRC, ALL_ROUTERS).unwrap();
    wrong_sum[3] ^= 0xff;
    bad.push(("bad checksum", wrong_sum));

    let frames: Vec<Vec<u8>> = bad.iter().map(|(_, m)| ipv6_frame(SRC, ALL_ROUTERS, m)).collect();
    let rows = run_tshark_frames(&exe, "rs_bad", &frames);
    for (((name, m), frame), row) in bad.iter().zip(&frames).zip(&rows) {
        assert!(flagged(row).is_some(), "wireshark did NOT flag '{name}'");
        assert!(
            RouterSolicitation::decode_verified(m, SRC, ALL_ROUTERS).is_err(),
            "our decoder accepted '{name}'"
        );
        assert!(
            RouterSolicitation::receive_ipv6(frame, &Context::default()).is_err(),
            "our receiver accepted '{name}'"
        );
    }
}

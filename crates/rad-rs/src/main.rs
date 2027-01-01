use std::net::Ipv6Addr;
use anyhow::{Result as aresult, anyhow};
use clap::arg;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddrV6;



use ra_protocol::{
    Icmpv6Message,
    RaOption,
    RouterAdvertisement,

    RouterLifetime,
    LifetimeU32,
    ScaledLifetime,
};

use nlink::netlink::{Connection, Route};

struct RaPackage<'s, 'd, 'i> {
    ra: RouterAdvertisement,
    sources: &'s [Option<Ipv6Addr>],
    dests: &'d [Ipv6Addr],
    interface: &'i str,
}

pub async fn ifindex_by_name(
    name: &str,
    conn: Option<&Connection<Route>>,
) -> nlink::Result<u32> {
    let conn = match conn {
        Some(c) => {c}
        None => {
            &Connection::<Route>::new()?
        }
    };

    conn.get_link_by_name(name)
        .await?
        .map(|link| link.ifindex())
        .ok_or_else(|| nlink::Error::interface_not_found(name))
}

async fn send_single_ra(
    ra: &RouterAdvertisement,
    source: Option<Ipv6Addr>,
    dest: Ipv6Addr,
    interface: &str,
) -> aresult<()> {
    let bytes = ra.encode_unchecksummed()?;
    let if_index: u32 = ifindex_by_name(interface, None).await?;

    let socket = Socket::new(
        Domain::IPV6,
        Type::RAW,
        Some(Protocol::ICMPV6),
    )?;

    match source {
        None => {}
        Some(s) => {
            socket.bind(
                &SocketAddrV6::new(s, 0, 0, if_index).into()
            )?;
        }
    }

    let destination = SocketAddrV6::new(
        dest,
        0,
        0,
        if_index,
    );

    socket.send_to(
        bytes.as_slice(),
        &destination.into(),
    )?;

    Ok(())
}

async fn send_ra_package(ra_package: RaPackage<'_, '_, '_>) -> aresult<()> {
    for src in ra_package.sources {
        for dest in ra_package.dests {
            send_single_ra(
                &ra_package.ra,
                src.clone(),
                dest.clone(),
                ra_package.interface,
            ).await?;
        };
    };

    Ok(())
}

#[tokio::main]
async fn main() {
    let ra = RouterAdvertisement {
        router_lifetime: RouterLifetime::from_secs(0),
        options: vec![
            RaOption::Mtu(1500),
            RaOption::Dnssl {
                domains: vec![
                    "example.com".to_string(),
                ],
                lifetime: LifetimeU32::from_secs(10)
            },
        ],
        ..Default::default()
    };

    let (
        _fe80_1,
        mcast,
    ) = (
        "fe80::1".parse::<Ipv6Addr>().unwrap(),
        "ff02::1".parse::<Ipv6Addr>().unwrap(),
    );

    let pkg = RaPackage {
        ra: ra,
        sources: &vec![None],
        dests: &vec![mcast],
        interface: "eth4"
    };

    match send_ra_package(pkg).await {
        Ok(_) => {}
        Err(e) => {
            println!("{}", e)
        }
    };
}

use crate::types::*;
use crate::interface::*;


use anyhow::{Result as aresult, anyhow};


use rtrb::Producer;

use icmp_socket3::{IcmpSocket, IcmpSocket6};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{SocketAddr, IpAddr, Ipv6Addr};

use ra_protocol::{
	Icmpv6Message,
	RaOption,
	RouterAdvertisement,
	RouterSolicitation,

	RouterLifetime,
	LifetimeU32,
	ScaledLifetime,
};

// Assumed to be your existing types:
// use crate::{RsPackage, RouterSolicitation};


pub fn rs_receiver(
	interface_name: String,
	interface_index: u32,
	mut producer: Producer<RsPackage>,
) -> aresult<()> {
	let mut socket6 = IcmpSocket6::new()?;
	socket6.set_allowed_types(&[ICMP6_ROUTER_SOLICITATION])?;
	socket6.set_read_buffer_size(u16::MAX as usize);
	socket6.bind_device(&interface_name)?;

	socket6.join_multicast_v6(
		&ALL_ROUTERS,
		interface_index,
	)?;

	println!("starting");
	loop {
		let (packet, peer): (Vec<u8>, SockAddr) = match socket6.rcv_bytes_from() {
			Ok(result) => result,
			Err(e) => {
				println!("packet error: {}", e);
				continue
			},
		};

		let source = peer.as_socket_ipv6();
		match (packet, source) {
			(packet, Some(source)) if packet.len() > 0 => {
				println!("{:#?}", source);
				let rs = RouterSolicitation::decode(&packet)?;
				println!("{:#?}", rs);
				println!("")

			}
			(_, _) => {}
		}
	}
}

pub async fn start_rs_receiver(
    interface_name: String,
    producer: Producer<RsPackage>,
) -> aresult<tokio::task::JoinHandle<aresult<()>>> {
    let interface_index = ifindex_by_name(&interface_name, None).await?;

    Ok(tokio::task::spawn_blocking(move || {
        rs_receiver(interface_name, interface_index, producer)
    }))
}



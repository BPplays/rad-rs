use crate::types::*;
use crate::interface::*;


use anyhow::{Result as aresult, anyhow};


use rtrb::Producer;

use icmp_socket3::{IcmpSocket, IcmpSocket6};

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
		let pkt = socket6.rcv_from();
		match pkt {
			Ok((msg, addr)) => {
				println!("{:#?} | {:#?}", msg, addr);
				let rs = RouterSolicitation::decode(&msg.get_bytes(false))?;
				println!("{:#?}", rs);
				println!("")

			}
			Err(error) => {
				println!("packet error: {}", error);
			}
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



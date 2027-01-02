use crate::types::*;




use std::{
	net::Ipv6Addr,
};

use anyhow::{anyhow, bail, Context, Result};

use pnet::{
	datalink::{self, Channel, DataLinkReceiver},
	packet::{
		ethernet::{EtherTypes, EthernetPacket},
		ipv6::Ipv6Packet,
		icmpv6::{Icmpv6Packet, Icmpv6Types, ndp::RouterSolicitPacket},
		FromPacket,
		Packet,
	},
};

use rtrb::Producer;
use icmp_socket3::{IcmpSocket, IcmpSocket6};

// Assumed to be your existing types:
// use crate::{RsPackage, RouterSolicitation};

pub fn start_rs_receiver(
	interface_name: String,
	mut producer: Producer<RsPackage>,
) -> tokio::task::JoinHandle<Result<()>> {
	tokio::task::spawn_blocking(move || {

		let mut socket6 = IcmpSocket6::new()?;
		socket6.set_allowed_types(&[ICMP6_ROUTER_SOLICITATION])?;
		socket6.set_read_buffer_size(2048);
		socket6.bind_device(&interface_name)?;

		loop {
			let pkt = socket6.rcv_from();
			println!("{:#?}", pkt.unwrap());
			// match pkt.unwrap() {
			//
			// }
		}
	})
}

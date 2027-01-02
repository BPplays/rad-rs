use std::net::Ipv6Addr;
use ra_protocol::{
	RouterAdvertisement,
	RouterSolicitation,
};

pub const ALL_ROUTERS: Ipv6Addr =
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

pub const ICMP6_ROUTER_SOLICITATION: u8 = 133;

pub struct RaPackage<'s, 'd, 'i> {
	pub ra: RouterAdvertisement,
	pub sources: &'s [Option<Ipv6Addr>],
	pub dests: &'d [Ipv6Addr],
	pub interface: &'i str,
}

pub struct RsPackage {
	pub rs: RouterSolicitation,
	pub source: Ipv6Addr,
	pub dest: Ipv6Addr,
	pub interface: String,
}

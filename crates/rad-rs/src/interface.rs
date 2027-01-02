use nlink::netlink::{Connection, Route};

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

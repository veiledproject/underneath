//! Address zones: which addresses are private, and which can be connected
//! to at all.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// How far from this machine an address is, ordered nearest first.
///
/// The zone decides whether a connection goes directly, and as which
/// exposure, or through Tor. An application that follows one address to the
/// next, as a redirect does, can compare zones to make sure it never moves
/// closer to this machine.
///
/// The set of zones is closed on purpose, and the enum is not
/// `#[non_exhaustive]`. A new zone would change what reaches the network
/// outside Tor, so it is a breaking change that makes every caller's match
/// decide how to treat it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Zone {
    /// This machine: loopback addresses and `localhost`.
    Loopback,
    /// The local network: RFC 1918, link-local and IPv6 unique local
    /// addresses. Traffic to them goes on the wire, and a VPN or gateway can
    /// carry it further.
    ///
    /// A link-local address is in this zone whatever interface it is scoped
    /// to, including the loopback interface. Only the system knows which
    /// interface a scope ID names, and the crate does not ask, so it picks
    /// the farther zone. A session that refuses the local network therefore
    /// never lets such an address through as loopback.
    LocalNetwork,
    /// Everywhere else, reached through Tor.
    Tor,
}

impl Zone {
    /// Returns the zone of `address`.
    ///
    /// Only the IP address counts; the interface an IPv6 address is scoped
    /// to does not.
    pub fn of(address: SocketAddr) -> Self {
        zone_of(address)
    }

    /// Returns the zone of an IP address that is not scoped to an
    /// interface.
    pub fn of_ip(address: IpAddr) -> Self {
        zone(address)
    }
}

/// Returns the zone of an address. Anything but [`Zone::Tor`] is reached
/// directly.
pub(crate) fn zone(address: IpAddr) -> Zone {
    match canonical(address) {
        IpAddr::V4(v4) if v4.is_loopback() => Zone::Loopback,
        IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => Zone::LocalNetwork,
        IpAddr::V6(v6) if v6.is_loopback() => Zone::Loopback,
        IpAddr::V6(v6) if v6.is_unique_local() || v6.is_unicast_link_local() => Zone::LocalNetwork,
        _ => Zone::Tor,
    }
}

/// Returns the zone of a socket address, from its IP address alone.
///
/// The scope of an IPv6 address changes nothing: a link-local address is on
/// the local network whatever its interface, as [`Zone::LocalNetwork`]
/// explains.
pub(crate) fn zone_of(address: SocketAddr) -> Zone {
    zone(address.ip())
}

/// Returns whether an address is in a range that is reached directly:
/// loopback, RFC 1918, link-local or IPv6 unique local.
#[cfg(test)]
fn is_private(address: IpAddr) -> bool {
    zone(address) != Zone::Tor
}

/// Returns whether an address can be the destination of a connection.
///
/// The unspecified address, multicast and broadcast addresses are not
/// destinations. Neither is an IPv6 address that embeds a private IPv4
/// address, or one that is not a destination, using one of these
/// translation or tunnelling formats: IPv4-compatible (`::a.b.c.d`),
/// IPv4-translated (`::ffff:0:a.b.c.d`), NAT64's well-known prefix
/// (`64:ff9b::/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`) and ISATAP
/// (`…:0:5efe:a.b.c.d`, with either of its flag bits set). No address under
/// NAT64's prefix for local use, `64:ff9b:1::/48`, is a destination: it
/// names a host behind a translator of some network's own, and a network
/// may place the IPv4 address at any of several points in it, so what it
/// embeds cannot be read.
///
/// These rules judge an address that would go through Tor. One that is
/// itself on this machine or its local network, such as the unique-local
/// `fd00::5efe:10.0.0.1` or a link-local address, is judged as such: it is
/// a destination, reached directly through the gate, whatever it embeds.
///
/// Such an address names a host on some private network behind a
/// translator or tunnel. It is not reached directly, because nothing says
/// that network is this one. It is not reached through Tor either, because
/// the exit relay would learn a private address and could only use it to
/// reach a host on its own network. An IPv6 address that embeds a public
/// IPv4 address is a public IPv6 address and goes through Tor.
pub fn is_destination(address: IpAddr) -> bool {
    match canonical(address) {
        IpAddr::V4(v4) => is_destination_v4(v4),
        IpAddr::V6(v6) => {
            !(v6.is_unspecified()
                || v6.is_multicast()
                || matches!(v6.segments(), [0x64, 0xff9b, 1, ..])
                || (zone(address) == Zone::Tor
                    && wrapped(v6)
                        .into_iter()
                        .flatten()
                        .any(|v4| !is_destination_v4(v4) || zone(IpAddr::V4(v4)) != Zone::Tor)))
        }
    }
}

/// Returns whether `address` is one that a server on the Internet can have:
/// a destination that is on neither this machine nor its network, and not in
/// a block kept for a use of its own, such as the addresses shared behind a
/// carrier's translator, which overlay networks use as well.
///
/// The block for testing networks counts as public, since private Tor networks
/// are built in it: [`is_for_testing`] tells it apart.
pub(crate) fn is_public(address: IpAddr) -> bool {
    if !is_destination(address) || zone(address) != Zone::Tor {
        return false;
    }
    match canonical(address) {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 240..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _]
        ),
        // The site-local block, which was given up for the unique local one.
        IpAddr::V6(v6) => {
            !matches!(v6.segments(), [0xfec0..=0xfeff, ..])
                && wrapped(v6)
                    .into_iter()
                    .flatten()
                    .all(|v4| is_public(v4.into()))
        }
    }
}

/// Returns whether `address` is in the block for testing networks,
/// 198.18.0.0/15 (RFC 2544), in which no server on the Internet is.
pub(crate) fn is_for_testing(address: IpAddr) -> bool {
    matches!(canonical(address), IpAddr::V4(v4) if matches!(v4.octets(), [198, 18..=19, ..]))
}

fn is_destination_v4(v4: Ipv4Addr) -> bool {
    !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast())
}

/// Returns the IPv4 addresses embedded in `v6`, if it uses a format that
/// embeds one.
///
/// Teredo embeds two: the server's address and the client's, inverted.
/// Loopback and the unspecified address embed nothing. An IPv4-mapped
/// address is not handled here, because it is judged as the IPv4 address
/// itself.
fn wrapped(v6: Ipv6Addr) -> [Option<Ipv4Addr>; 2] {
    let segments = v6.segments();
    let [.., a, b, c, d] = v6.octets();
    let last = Ipv4Addr::new(a, b, c, d);
    match segments {
        // IPv4-compatible, `::a.b.c.d`, except `::` and `::1`.
        [0, 0, 0, 0, 0, 0, high, low] if high != 0 || low > 1 => [Some(last), None],
        // IPv4-translated, `::ffff:0:a.b.c.d`.
        [0, 0, 0, 0, 0xffff, 0, _, _] => [Some(last), None],
        // NAT64's well-known prefix, with the address last. Its prefix for
        // local use is no destination at all.
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => [Some(last), None],
        // 6to4: the address follows the prefix.
        [0x2002, high, low, ..] => [Some(joined(high, low)), None],
        // Teredo: the server, then flags and a port, then the client with
        // every bit inverted.
        [0x2001, 0, high, low, ..] => {
            [Some(joined(high, low)), Some(Ipv4Addr::new(!a, !b, !c, !d))]
        }
        // ISATAP: an interface identifier of `0:5efe` followed by the
        // address, under any prefix, with the universal/local and
        // individual/group bits (RFC 5214) either way: `100:5efe`,
        // `200:5efe` and `300:5efe` too.
        [_, _, _, _, 0 | 0x100 | 0x200 | 0x300, 0x5efe, _, _] => [Some(last), None],
        _ => [None, None],
    }
}

/// Joins two segments of an IPv6 address into an IPv4 address.
fn joined(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// Returns `address` in the form it is handed to Tor.
///
/// An IPv4-mapped IPv6 address becomes plain IPv4, so the exit relay sees
/// the same form every client sends and is chosen for IPv4.
pub(crate) fn in_one_form(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical(address.ip()), address.port())
}

/// Returns whether `name` is `localhost` or a name under it, which is
/// always this machine and never looked up.
///
/// Matching ignores case and accepts one trailing dot.
pub fn is_localhost(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost")
}

/// Returns whether `host` is a valid onion address, or a name under one.
///
/// Only the last two labels count, as Tor reads it, and the checksum and
/// version must be correct. Matching ignores case and accepts one trailing
/// dot, as [`is_localhost`] does. The check is made offline.
pub fn is_onion_address(host: &str) -> bool {
    crate::arti::is_onion_address(host.strip_suffix('.').unwrap_or(host))
}

/// Returns the addresses of `localhost` and `*.localhost`, IPv6 first, so
/// it is tried first, or `None` for any other name.
pub(crate) fn localhost(name: &str) -> Option<Vec<IpAddr>> {
    is_localhost(name).then(|| {
        vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ]
    })
}

/// Converts an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to IPv4, so it is
/// judged as one.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn private_ranges() {
        for private in [
            "127.0.0.1",
            "127.255.0.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.10",
            "169.254.3.4",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_private(ip(private)), "{private}");
        }
    }

    #[test]
    fn loopback_is_told_from_the_local_network() {
        for (address, expected) in [
            ("127.0.0.1", Zone::Loopback),
            ("127.255.255.255", Zone::Loopback),
            ("::1", Zone::Loopback),
            ("::ffff:127.0.0.1", Zone::Loopback),
            ("10.0.0.1", Zone::LocalNetwork),
            ("172.16.0.1", Zone::LocalNetwork),
            ("192.168.1.1", Zone::LocalNetwork),
            ("169.254.169.254", Zone::LocalNetwork),
            ("fd00::1", Zone::LocalNetwork),
            ("fe80::1", Zone::LocalNetwork),
            ("::ffff:192.168.1.1", Zone::LocalNetwork),
            ("8.8.8.8", Zone::Tor),
            ("100.64.0.1", Zone::Tor),
            ("::127.0.0.1", Zone::Tor),
        ] {
            assert_eq!(zone(ip(address)), expected, "{address}");
        }
        assert!(Zone::Loopback < Zone::LocalNetwork && Zone::LocalNetwork < Zone::Tor);
    }

    /// Only the system knows which interface a scope ID names, so a
    /// link-local address is on the local network, the farther zone, on
    /// every interface, including the first, which is often loopback.
    #[test]
    fn a_link_local_address_is_of_the_local_network_on_any_interface() {
        let scoped = |address: &str, scope| {
            Zone::of(SocketAddr::V6(std::net::SocketAddrV6::new(
                address.parse().unwrap(),
                80,
                0,
                scope,
            )))
        };
        for scope in [0, 1, 2, 4, u32::MAX] {
            assert_eq!(scoped("fe80::1", scope), Zone::LocalNetwork, "{scope}");
            // A scope changes nothing for other addresses either.
            assert_eq!(scoped("fd00::1", scope), Zone::LocalNetwork, "{scope}");
            assert_eq!(scoped("2001:db8::1", scope), Zone::Tor, "{scope}");
            assert_eq!(scoped("::1", scope), Zone::Loopback, "{scope}");
        }
        assert_eq!(
            Zone::of("[fe80::1%1]:80".parse().unwrap()),
            Zone::LocalNetwork
        );
        assert_eq!(Zone::of_ip(ip("169.254.1.1")), Zone::LocalNetwork);
    }

    #[test]
    fn public_and_other_ranges() {
        for public in [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "192.0.2.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_private(ip(public)), "{public}");
        }
    }

    #[test]
    fn the_block_for_testing_networks_is_told_apart() {
        for (address, testing) in [
            ("198.18.0.0", true),
            ("198.19.255.255", true),
            ("::ffff:198.18.0.1", true),
            ("198.17.255.255", false),
            ("198.20.0.0", false),
            ("2001:4860::8", false),
        ] {
            assert_eq!(is_for_testing(ip(address)), testing, "{address}");
        }
    }

    #[test]
    fn impossible_destinations() {
        for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
            assert!(!is_destination(ip(bad)), "{bad}");
        }
        assert!(is_destination(ip("192.168.1.1")));
    }

    /// Checks each private range at its first and last address, and the
    /// addresses just outside it, which go through Tor.
    #[test]
    fn private_ranges_end_where_they_end() {
        for (first, last, before, after) in [
            (
                "127.0.0.0",
                "127.255.255.255",
                "126.255.255.255",
                "128.0.0.0",
            ),
            ("10.0.0.0", "10.255.255.255", "9.255.255.255", "11.0.0.0"),
            (
                "172.16.0.0",
                "172.31.255.255",
                "172.15.255.255",
                "172.32.0.0",
            ),
            (
                "192.168.0.0",
                "192.168.255.255",
                "192.167.255.255",
                "192.169.0.0",
            ),
            (
                "169.254.0.0",
                "169.254.255.255",
                "169.253.255.255",
                "169.255.0.0",
            ),
            ("::1", "::1", "::2", "::1:0"),
            (
                "fc00::",
                "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fe00::",
            ),
            (
                "fe80::",
                "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fec0::",
            ),
        ] {
            assert!(is_private(ip(first)), "{first}");
            assert!(is_private(ip(last)), "{last}");
            assert!(!is_private(ip(before)), "{before}");
            assert!(!is_private(ip(after)), "{after}");
        }
        // An IPv4-mapped IPv6 address is judged as the IPv4 address.
        for (mapped, private) in [
            ("::ffff:127.0.0.1", true),
            ("::ffff:10.255.255.255", true),
            ("::ffff:172.31.255.255", true),
            ("::ffff:169.254.0.1", true),
            ("::ffff:172.32.0.0", false),
            ("::ffff:11.0.0.0", false),
            ("::ffff:100.64.0.1", false),
        ] {
            assert_eq!(is_private(ip(mapped)), private, "{mapped}");
        }
    }

    /// A private IPv4 address embedded in another kind of IPv6 address is
    /// on the far side of someone's translator or tunnel, not on this
    /// network, so it is never reached directly. Nor is it a destination
    /// through Tor, as the next test checks. The carrier-grade NAT range is
    /// not private either.
    #[test]
    fn private_addresses_wrapped_in_ipv6_are_not_private() {
        for wrapped in [
            // NAT64, 64:ff9b::/96.
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::c0a8:101",
            // 6to4, 2002::/16.
            "2002:7f00:1::",
            "2002:a00:1::1",
            "2002:c0a8:101::1",
            // Teredo, 2001::/32, whose last bits are the client inverted.
            "2001:0:7f00:1::",
            "2001::f5ff:fffe",
            "2001:0:a00:1:0:0:3f57:fefe",
            // IPv4-compatible, ::a.b.c.d.
            "::127.0.0.1",
            "::10.0.0.1",
            "::192.168.1.1",
            "::169.254.1.1",
            // Carrier-grade NAT, 100.64.0.0/10, at both ends and just
            // outside.
            "100.64.0.0",
            "100.127.255.255",
            "100.63.255.255",
            "100.128.0.0",
        ] {
            assert!(!is_private(ip(wrapped)), "{wrapped}");
        }
    }

    /// An IPv6 address that embeds a private IPv4 address, or one that is
    /// not a destination, is not a destination itself: not directly, and
    /// not through Tor, whose exit relay would learn the private address.
    /// One that embeds a public address is a public IPv6 address, reached
    /// through Tor.
    #[test]
    fn an_address_that_wraps_a_private_one_is_no_destination() {
        for (wrapping, what) in [
            // IPv4-compatible, ::a.b.c.d.
            ("::127.0.0.1", "loopback"),
            ("::10.0.0.1", "private"),
            ("::172.16.0.1", "private"),
            ("::192.168.1.1", "private"),
            ("::169.254.169.254", "link-local"),
            ("::224.0.0.1", "multicast"),
            ("::255.255.255.255", "broadcast"),
            // IPv4-translated, ::ffff:0:a.b.c.d.
            ("::ffff:0:127.0.0.1", "loopback"),
            ("::ffff:0:10.0.0.1", "private"),
            ("::ffff:0:192.168.1.1", "private"),
            ("::ffff:0:0.0.0.0", "unspecified"),
            // NAT64, 64:ff9b::/96; and local-use, 64:ff9b:1::/48, whatever
            // it embeds, in any layout.
            ("64:ff9b::7f00:1", "loopback"),
            ("64:ff9b::a00:1", "private"),
            ("64:ff9b::c0a8:101", "private"),
            ("64:ff9b::a9fe:a9fe", "link-local"),
            ("64:ff9b::", "unspecified"),
            ("64:ff9b:1::a00:1", "private"),
            ("64:ff9b:1:abcd::c0a8:101", "private"),
            ("64:ff9b:1::5db8:d70e", "public, last"),
            ("64:ff9b:1:0:a00:1:0:0", "private, in the /64 layout"),
            ("64:ff9b:1:0:5db8:d7:e00:0", "public, in the /64 layout"),
            // 6to4, 2002::/16.
            ("2002:7f00:1::", "loopback"),
            ("2002:a00:1::1", "private"),
            ("2002:c0a8:101::1", "private"),
            ("2002:ac10:1:5::9", "private"),
            ("2002::1", "unspecified"),
            // Teredo, 2001::/32: the server, or the client inverted.
            ("2001:0:7f00:1::", "loopback server"),
            ("2001:0:a00:1:0:0:3f57:fefe", "private server"),
            ("2001:0:5db8:d70e:0:0:f5ff:fffe", "private client, 10.0.0.1"),
            (
                "2001:0:5db8:d70e:0:0:3f57:fefe",
                "private client, 192.168.1.1",
            ),
            ("2001:0:5db8:d70e::", "broadcast client"),
            // ISATAP, under a public prefix.
            ("2001:db8::5efe:10.0.0.1", "private"),
            ("2001:db8:1:2:200:5efe:192.168.1.1", "private"),
            ("2001:db8:1:2:100:5efe:10.0.0.1", "private"),
            ("2001:db8:1:2:300:5efe:192.168.1.1", "private"),
            ("2001:db8::5efe:127.0.0.1", "loopback"),
        ] {
            let address = ip(wrapping);
            assert!(!is_destination(address), "{wrapping}, {what}");
            // Never direct, whatever it embeds.
            assert_eq!(zone(address), Zone::Tor, "{wrapping}");
        }
        for (wrapping, what) in [
            ("::93.184.215.14", "IPv4-compatible"),
            ("::ffff:0:93.184.215.14", "IPv4-translated"),
            ("64:ff9b::5db8:d70e", "NAT64"),
            ("2002:5db8:d70e::1", "6to4"),
            ("2001:0:5db8:d70e:0:0:a247:28f1", "Teredo, of 93.184.215.14"),
            ("2001:db8::5efe:93.184.215.14", "ISATAP"),
            // Formats that embed nothing.
            (
                "2001:db8::a00:1",
                "a public address that ends as 10.0.0.1 does",
            ),
            ("2001:1::a00:1", "beside Teredo's prefix"),
            ("2003:a00:1::1", "beside 6to4's prefix"),
            ("64:ff9b:2::a00:1", "beside NAT64's prefixes"),
            ("2001:db8::1:5efe:a00:1", "beside ISATAP's identifier"),
        ] {
            let address = ip(wrapping);
            assert!(is_destination(address), "{wrapping}, {what}");
            // An embedded public address is never reached directly either.
            assert_eq!(zone(address), Zone::Tor, "{wrapping}");
        }
        // Loopback and local-network prefixes keep their own zones.
        for (address, expected) in [
            ("::1", Zone::Loopback),
            ("fe80::5efe:10.0.0.1", Zone::LocalNetwork),
            ("fe80::200:5efe:192.168.1.1", Zone::LocalNetwork),
            ("fd00::5efe:10.0.0.1", Zone::LocalNetwork),
        ] {
            assert!(is_destination(ip(address)), "{address}");
            assert_eq!(zone(ip(address)), expected, "{address}");
        }
    }

    #[test]
    fn an_address_goes_to_tor_in_one_form() {
        for (given, handed) in [
            ("[::ffff:93.184.215.14]:80", "93.184.215.14:80"),
            ("[::ffff:5db8:d70e]:443", "93.184.215.14:443"),
            ("93.184.215.14:80", "93.184.215.14:80"),
            ("[2001:db8::1]:80", "[2001:db8::1]:80"),
            // Only the mapped form is converted to IPv4.
            ("[::93.184.215.14]:80", "[::5db8:d70e]:80"),
            ("[64:ff9b::5db8:d70e]:80", "[64:ff9b::5db8:d70e]:80"),
        ] {
            assert_eq!(
                in_one_form(given.parse().unwrap()),
                handed.parse::<SocketAddr>().unwrap(),
                "{given}"
            );
        }
    }

    #[test]
    fn nothing_connects_to_no_address_or_to_many() {
        for bad in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.0",
            "239.255.255.255",
            "::ffff:224.0.0.1",
            "255.255.255.255",
            "::ffff:255.255.255.255",
            "ff00::",
            "ff02::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(!is_destination(ip(bad)), "{bad}");
            assert!(!is_private(ip(bad)), "{bad}");
        }
        for good in [
            "223.255.255.255",
            "240.0.0.1",
            "0.0.0.1",
            "feff::1",
            "::1",
            "127.0.0.1",
        ] {
            assert!(is_destination(ip(good)), "{good}");
        }
    }

    #[test]
    fn localhost_names() {
        assert!(localhost("localhost").is_some());
        assert!(localhost("LOCALHOST.").is_some());
        assert!(localhost("app.localhost").is_some());
        assert!(localhost("App.LocalHost.").is_some());
        // One trailing dot is accepted, and no more.
        assert!(localhost("localhost..").is_none());
        assert!(localhost("localhost.localdomain").is_none());
        assert!(localhost("localhost.example").is_none());
        assert!(localhost("notlocalhost").is_none());
        assert!(is_localhost("App.LocalHost."));
        assert!(!is_localhost("localhost.example"));
    }
}

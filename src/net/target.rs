//! Connection targets, parsed as the standard `ToSocketAddrs` parses them
//! but without asking a resolver: a name stays a name, for a Tor exit relay
//! to look up.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub(crate) use sealed::Target;

/// Returns whether `name` is an onion name, one whose last label is
/// `onion`, in any case and with or without a trailing dot.
///
/// Tor finds an onion service by such a name. An exit relay never looks it
/// up, no address book or file answers it, and it has no IP address. The
/// bare name `onion` is not under `.onion`: it is a single-label name, local
/// like any other. Every part of the crate that needs to know whether a name
/// is an onion name calls this function.
pub(crate) fn names_onion(name: &str) -> bool {
    name.strip_suffix('.')
        .unwrap_or(name)
        .rsplit_once('.')
        .is_some_and(|(under, last)| !under.is_empty() && last.eq_ignore_ascii_case("onion"))
}

/// Validates `host`, which the standard library does not parse as an
/// address, and returns it as a host name without a trailing dot.
///
/// Dropping the dot (`example.com.` becomes `example.com`) means every rule
/// for names, and Tor, sees the name in one form.
///
/// A host name consists of ASCII letters, digits, `-` and `_`, in labels of
/// 1 to 63 bytes separated by dots, and is at most 253 bytes long. Nothing
/// is decoded: `%` is not allowed, and neither is any non-ASCII character.
/// This keeps a full stop from another script, such as `。`, which some
/// resolvers treat as a dot, from reaching an exit relay inside what looks
/// like a single label here. A name in another script must be given in its
/// ASCII form, `xn--…`.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` for anything that is not a host
/// name, and for a name whose last label is a number, in decimal or after
/// `0x`. No Internet name ends in one. Such a string is an IPv4 address in
/// a form the standard library does not parse but a system's own parser
/// would: `127.1`, `0x7f.0.0.1`, `017700000001`, `2130706433`, `010.0.0.1`,
/// or a typo such as `192.168.1.300`. An exit relay is never asked to look
/// up the numbers of the user's own network as if they were a name.
pub(crate) fn host_name(host: &str) -> std::io::Result<&str> {
    let name = host.strip_suffix('.').unwrap_or(host);
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if name.len() > 253 || !name.split('.').all(label) {
        return Err(invalid("invalid host name"));
    }
    let last = name.rsplit('.').next().unwrap_or(name);
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if digits(last) || hex {
        return Err(invalid(
            "an address in a form that is not read: an IPv4 address is written as four \
             decimal numbers, without leading zeros",
        ));
    }
    Ok(name)
}

/// A value that names one or more connection targets, for the types of
/// [`net`](super).
///
/// It accepts the same forms as `tokio::net::ToSocketAddrs`: a socket
/// address, an IP address and port, a host and port, `"host:port"`, or a
/// slice of socket addresses, and an [`OnionAddr`](crate::onion::OnionAddr)
/// too. Unlike tokio's trait, nothing is looked up on this machine.
/// `localhost` and `*.localhost` mean loopback, the application's own names
/// resolve to the addresses it gave, and any other name goes to a Tor exit
/// relay unless it is local by its form.
///
/// A host is either an address the standard library parses or a host name
/// made of ASCII letters, digits, `-`, `_` and dots. A trailing dot is
/// dropped. Nothing else is accepted: percent-encoding is not decoded,
/// non-ASCII characters are rejected (a name in another script must be
/// given as `xn--…`), and an IPv4 address in a form the standard library
/// does not parse, such as `127.1`, `0x7f.0.0.1`, `2130706433` or
/// `010.0.0.1`, is refused with `io::ErrorKind::InvalidInput` rather than
/// sent to an exit relay as a name.
///
/// This trait is sealed and has no methods, as tokio's has none: only the
/// crate implements it, so no address can reach it from a resolver.
/// [`lookup_host`](super::lookup_host) gives the addresses it names.
///
/// A slice of more than 1024 addresses is refused with
/// `io::ErrorKind::InvalidInput`.
///
/// Errors for malformed input match the standard trait's (a missing or
/// invalid port is `io::ErrorKind::InvalidInput`), and addresses come in the
/// same order.
pub trait ToSocketAddrs: Targets {}

use sealed::Targets;

pub(crate) mod sealed {
    use std::net::SocketAddr;

    /// Where a connection should go: an address, or a name and a port.
    ///
    /// It is public only inside this private module, so that the sealed
    /// trait can name it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Target {
        /// An address.
        Address(SocketAddr),
        /// A name, not yet looked up, and a port.
        Name(String, u16),
        /// A name and an address the application gave for it.
        Given(String, SocketAddr),
    }

    /// A value that names connection targets.
    pub trait Targets {
        /// Returns the targets, in order.
        ///
        /// # Errors
        ///
        /// Returns `io::ErrorKind::InvalidInput` for an address that cannot
        /// be parsed.
        fn targets(&self) -> std::io::Result<Vec<Target>>;
    }
}

impl<T: ToSocketAddrs + ?Sized> ToSocketAddrs for &T {}
impl<T: Targets + ?Sized> Targets for &T {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        (**self).targets()
    }
}

impl ToSocketAddrs for crate::onion::OnionAddr {}
impl Targets for crate::onion::OnionAddr {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        Ok(vec![Target::Name(self.host().to_owned(), self.port())])
    }
}

impl ToSocketAddrs for SocketAddr {}
impl Targets for SocketAddr {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        Ok(vec![Target::Address(*self)])
    }
}

impl ToSocketAddrs for SocketAddrV4 {}
impl Targets for SocketAddrV4 {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        SocketAddr::V4(*self).targets()
    }
}

impl ToSocketAddrs for SocketAddrV6 {}
impl Targets for SocketAddrV6 {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        SocketAddr::V6(*self).targets()
    }
}

impl ToSocketAddrs for (IpAddr, u16) {}
impl Targets for (IpAddr, u16) {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        SocketAddr::new(self.0, self.1).targets()
    }
}

impl ToSocketAddrs for (Ipv4Addr, u16) {}
impl Targets for (Ipv4Addr, u16) {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        SocketAddr::new(IpAddr::V4(self.0), self.1).targets()
    }
}

impl ToSocketAddrs for (Ipv6Addr, u16) {}
impl Targets for (Ipv6Addr, u16) {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        SocketAddr::new(IpAddr::V6(self.0), self.1).targets()
    }
}

impl ToSocketAddrs for (&str, u16) {}
impl Targets for (&str, u16) {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        host_and_port(self.0, self.1)
    }
}

impl ToSocketAddrs for (String, u16) {}
impl Targets for (String, u16) {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        host_and_port(&self.0, self.1)
    }
}

impl ToSocketAddrs for str {}
impl Targets for str {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        // No host name with its port, and no address with its port, is
        // longer: judged before anything parses it.
        if self.len() > LONGEST_HOST + ":65535".len() {
            return Err(invalid("invalid socket address"));
        }
        if let Ok(address) = self.parse::<SocketAddr>() {
            return Ok(vec![Target::Address(address)]);
        }
        let (host, port) = self
            .rsplit_once(':')
            .ok_or_else(|| invalid("invalid socket address"))?;
        let port = port.parse().map_err(|_| invalid("invalid port value"))?;
        host_and_port(host, port)
    }
}

impl ToSocketAddrs for String {}
impl Targets for String {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        self.as_str().targets()
    }
}

impl ToSocketAddrs for [SocketAddr] {}
impl Targets for [SocketAddr] {
    fn targets(&self) -> std::io::Result<Vec<Target>> {
        // Each is a connection attempt in turn.
        if self.len() > MOST_TARGETS {
            return Err(invalid("more than 1024 socket addresses"));
        }
        Ok(self.iter().copied().map(Target::Address).collect())
    }
}

/// The longest host name with its final dot, in bytes; every address in
/// its written form is shorter.
const LONGEST_HOST: usize = 254;

/// The most addresses one call takes from a slice.
const MOST_TARGETS: usize = 1024;

/// Returns the target for `host`, an address or a name, at `port`.
fn host_and_port(host: &str, port: u16) -> std::io::Result<Vec<Target>> {
    if host.len() > LONGEST_HOST {
        return Err(invalid("invalid host name"));
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![Target::Address(SocketAddr::new(address, port))]);
    }
    Ok(vec![Target::Name(host_name(host)?.to_owned(), port)])
}

fn invalid(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> Target {
        Target::Address(text.parse().unwrap())
    }

    #[test]
    fn the_standard_forms_are_read_and_no_name_is_looked_up() {
        assert_eq!("10.0.0.1:80".targets().unwrap(), [address("10.0.0.1:80")]);
        assert_eq!("[::1]:443".targets().unwrap(), [address("[::1]:443")]);
        assert_eq!(
            "example.com:443".targets().unwrap(),
            [Target::Name("example.com".to_owned(), 443)]
        );
        assert_eq!(
            ("example.com", 80).targets().unwrap(),
            [Target::Name("example.com".to_owned(), 80)]
        );
        assert_eq!(
            ("192.168.0.1", 8).targets().unwrap(),
            [address("192.168.0.1:8")]
        );
        assert_eq!(
            (Ipv4Addr::LOCALHOST, 9).targets().unwrap(),
            [address("127.0.0.1:9")]
        );
        let two: [SocketAddr; 2] = ["1.2.3.4:1".parse().unwrap(), "[::1]:2".parse().unwrap()];
        assert_eq!(two[..].targets().unwrap().len(), 2);
        assert_eq!(String::from("a.onion:80").targets().unwrap().len(), 1);
    }

    /// Checks the forms that std's `ToSocketAddrs` parses without a
    /// resolver, and their errors: an address with its port, as std parses
    /// it, and `io::ErrorKind::InvalidInput` for a missing or invalid port.
    /// std's resolver must not be called, even in a test.
    #[test]
    fn the_forms_and_errors_are_stds() {
        use crate::net::blocking::ToSocketAddrs as _;
        let session = crate::Session::new(
            crate::Config::new("test")
                .keep(crate::Keep::Nothing)
                .without_hosts_file(),
        )
        .unwrap();
        let net = session.net();
        let ours = |found: std::io::Result<std::vec::IntoIter<SocketAddr>>| {
            found
                .map(Iterator::collect::<Vec<_>>)
                .map_err(|error| error.kind())
        };
        for text in [
            "127.0.0.1:80",
            "[::1]:443",
            "0.0.0.0:0",
            "[2001:db8::1]:65535",
        ] {
            let parsed: SocketAddr = text.parse().unwrap();
            assert_eq!(ours(text.to_socket_addrs(&net)), Ok(vec![parsed]), "{text}");
        }
        for text in [
            "127.0.0.1",
            "127.0.0.1:",
            "127.0.0.1:99999",
            "[::1]",
            "example.com",
            "example.com:",
            "example.com:99999",
            "",
        ] {
            assert_eq!(
                ours(text.to_socket_addrs(&net)),
                Err(std::io::ErrorKind::InvalidInput),
                "{text:?}"
            );
        }
        for (host, port) in [("127.0.0.1", 80), ("::1", 443), ("10.1.2.3", 0)] {
            let parsed = SocketAddr::new(host.parse().unwrap(), port);
            assert_eq!(ours((host, port).to_socket_addrs(&net)), Ok(vec![parsed]));
        }
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            ours((ip, 7).to_socket_addrs(&net)),
            Ok(vec![SocketAddr::new(ip, 7)])
        );
        let slice: [SocketAddr; 2] = ["127.0.0.1:1".parse().unwrap(), "[::1]:2".parse().unwrap()];
        assert_eq!(ours(slice[..].to_socket_addrs(&net)), Ok(slice.to_vec()));
    }

    #[test]
    fn localhost_is_a_name_the_session_answers() {
        // The session's name step answers it as loopback, under the gate's
        // rules.
        assert_eq!(
            "localhost:8080".targets().unwrap(),
            [Target::Name("localhost".to_owned(), 8080)]
        );
    }

    #[test]
    fn a_name_written_in_full_loses_its_final_dot() {
        for (written, name) in [
            ("example.com.", "example.com"),
            ("EXAMPLE.com.", "EXAMPLE.com"),
            ("localhost.", "localhost"),
            ("printer.", "printer"),
            ("foo.local.", "foo.local"),
            ("x.onion.", "x.onion"),
            ("xn--bcher-kva.example.", "xn--bcher-kva.example"),
            ("_dmarc.example.com", "_dmarc.example.com"),
        ] {
            assert_eq!(
                (written, 80).targets().unwrap(),
                [Target::Name(name.to_owned(), 80)],
                "{written}"
            );
            assert_eq!(
                format!("{written}:80").targets().unwrap(),
                [Target::Name(name.to_owned(), 80)],
                "{written}"
            );
        }
        // One trailing dot is dropped; more leave an empty label, which is
        // invalid anywhere in a name.
        for bad in [
            "example.com..",
            "example..com",
            ".example.com",
            ".",
            "..",
            "localhost..",
            "x.onion..",
        ] {
            assert_eq!(
                (bad, 80).targets().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{bad}"
            );
        }
        let long = "a".repeat(64);
        assert!(
            (format!("{long}.example.com").as_str(), 80)
                .targets()
                .is_err()
        );
        assert!(
            (format!("{}.example.com", &long[..63]).as_str(), 80)
                .targets()
                .is_ok()
        );
        let many = ["abcdefgh"; 29].join(".");
        assert_eq!(many.len(), 260);
        assert!((many.as_str(), 80).targets().is_err());
    }

    /// An IPv4 address in a form the standard library does not parse is not
    /// a name to send to an exit relay: other tools read it as an address,
    /// often one on this machine or its network.
    #[test]
    fn an_address_in_a_form_that_is_not_read_is_no_name() {
        for number in [
            "127.1",
            "10.0.5",
            "0x7f.0.0.1",
            "0x7f.1",
            "0X7F.0.0.1",
            "1.0x7f",
            "0x7f000001",
            "0x",
            "017700000001",
            "2130706433",
            "010.0.0.1",
            "127.000.000.001",
            "192.168.1.300",
            "192.168.1",
            "1.2.3.4.5",
            "0",
            "1",
            "00",
            // Still an address with a trailing dot.
            "127.0.0.1.",
            "127.1.",
            "2130706433.",
            "0x7f.0.0.1.",
            // Under a name, where the last label decides.
            "example.com.1",
            "printer.0x10",
            "a.b.c.7",
        ] {
            let failed = (number, 80).targets().unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput, "{number}");
            assert!(
                failed.to_string().contains("an address"),
                "{number}: {failed}"
            );
            assert_eq!(
                format!("{number}:80").targets().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{number}"
            );
        }
        // A number elsewhere in a name is part of the name, and a label
        // that only starts with digits is not a number.
        for name in [
            "1.example.com",
            "127.0.0.1.example.com",
            "0x7f.example.com",
            "example.0xg",
            "example.x0",
            "example.1a",
            "example.a1",
            "3com.com",
            "0xdeadbeef.net",
        ] {
            assert_eq!(
                (name, 80).targets().unwrap(),
                [Target::Name(name.to_owned(), 80)],
                "{name}"
            );
        }
        // What the standard library parses is still an address.
        assert_eq!(
            ("127.0.0.1", 80).targets().unwrap(),
            [address("127.0.0.1:80")]
        );
    }

    /// Nothing is decoded, and no non-ASCII character is part of a name, so
    /// a full stop from another script, which some resolvers treat as a
    /// dot, never reaches an exit relay inside what looks like one label.
    #[test]
    fn nothing_but_a_plain_name_is_a_name() {
        for bad in [
            "exam%70le.com",
            "example%2ecom",
            "%6c%6f%63%61%6c%68%6f%73%74",
            "127%2e0%2e0%2e1",
            "printer。lan",
            "printer．lan",
            "printer｡lan",
            "127。0。0。1",
            "１２７.0.0.1",
            "exämple.com",
            "example.com\u{200b}",
            "example.com\0",
            "example.com\n",
            "example.com ",
            " example.com",
            "exam ple.com",
            "user@example.com",
            "example.com/path",
            "example.com?x",
            "example.com#x",
            "[example.com]",
            "[::1]",
            "fe80::1%eth0",
            "fe80::1%1",
            "",
        ] {
            assert_eq!(
                (bad, 80).targets().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        assert!("example%2ecom:80".targets().is_err());
        assert!("printer。lan:80".targets().is_err());
    }

    #[test]
    fn an_onion_name_is_told_in_one_place() {
        let service = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
        for onion in [
            format!("{service}.onion"),
            format!("{service}.ONION"),
            format!("{service}.Onion."),
            format!("www.{service}.onion"),
            "x.onion".to_owned(),
            "not-a-key.onion.".to_owned(),
        ] {
            assert!(names_onion(&onion), "{onion}");
        }
        for other in [
            // A single label: an ordinary name, local by its form.
            "onion",
            "onion.",
            "ONION",
            ".onion",
            "",
            "onion.example.com",
            "example.onion.com",
            "example.onions",
            "example.xonion",
            "exampleonion",
            "example.onion..",
            "example.onion。",
        ] {
            assert!(!names_onion(other), "{other}");
        }
    }

    #[test]
    fn what_is_no_address_is_refused() {
        for bad in [
            "example.com",
            "example.com:",
            "example.com:99999",
            ":80",
            "a b:80",
            "a/b:80",
        ] {
            assert_eq!(
                bad.targets().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{bad}"
            );
        }
    }
}

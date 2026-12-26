//! TCP, UDP and Unix sockets, Windows named pipes and name lookups, in the
//! shape of `tokio::net`, with every connection through Tor except those
//! to this machine and its local network.
//!
//! This module has the items of `tokio::net`, at the same paths, with the
//! same names, generic parameters, arguments, return types and traits, and
//! the same meaning, so code written for tokio's behaves the same here. The
//! differences, each documented where it occurs, are these:
//!
//! - Every constructor that reaches the network or the machine takes the
//!   session's handle, a [`Net`], as its first argument, so nothing
//!   starts Tor or reaches the network behind the application's back.
//!   One that reaches nothing, such as `UnixStream::pair` on Unix, keeps
//!   tokio's signature.
//! - Addresses go through this module's [`ToSocketAddrs`], which accepts
//!   tokio's forms, and onion addresses too, but asks no resolver: a name
//!   goes to a Tor exit relay, which looks it up when the stream opens, and
//!   `localhost` is loopback.
//! - Anything Tor cannot carry, or that a stream through Tor cannot answer,
//!   fails with `io::ErrorKind::Unsupported`: a datagram to a public
//!   address, a listener on one, or the local address of a stream through
//!   Tor. Anything the gate refuses fails with
//!   `io::ErrorKind::PermissionDenied`.
//! - Tor cannot close one direction of a stream. Shutting down a stream
//!   through Tor sends what was written and accepts no more writes; the
//!   peer sees the stream end when it is dropped, as [`TcpStream`]
//!   explains.
//! - A few methods are added where a capability of Tor needs them. Each type
//!   lists its own under "Additions".
//! - [`blocking`] has the items of `std::net`, for code without an async
//!   runtime, with the same boundary and gate.
//!
//! Everything else the crate adds is in modules of its own:
//! [`names`](crate::names) for lookups, [`gate`](crate::gate) for the
//! exposures and address zones, [`onion`](crate::onion) for onion services,
//! and [`local`](crate::local) for what only connections outside Tor have.
//!
//! A socket handed out as a standard library type, by `into_std` or by its
//! file descriptor, belongs to the application from then on: this crate
//! neither sees nor checks what is done with it.

pub mod blocking;
pub(crate) mod handle;
mod listener;
pub(crate) mod lookup;
mod pipe_name;
pub(crate) mod socket;
pub(crate) mod target;
pub mod tcp;
pub(crate) mod udp;
#[cfg(unix)]
#[cfg_attr(docsrs, doc(cfg(unix)))]
pub mod unix;
#[cfg(windows)]
#[cfg_attr(docsrs, doc(cfg(windows)))]
pub mod windows;
pub(crate) mod zone;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};

pub use listener::TcpListener;
pub use socket::TcpSocket;
pub use target::ToSocketAddrs;
pub(crate) use target::{host_name, names_onion};
pub use tcp::stream::TcpStream;
pub use udp::UdpSocket;
#[cfg(unix)]
#[cfg_attr(docsrs, doc(cfg(unix)))]
pub use unix::datagram::UnixDatagram;
#[cfg(unix)]
#[cfg_attr(docsrs, doc(cfg(unix)))]
pub use unix::listener::UnixListener;
#[cfg(unix)]
#[cfg_attr(docsrs, doc(cfg(unix)))]
pub use unix::socket::UnixSocket;
#[cfg(unix)]
#[cfg_attr(docsrs, doc(cfg(unix)))]
pub use unix::stream::UnixStream;
pub(crate) use zone::{Zone, is_destination, localhost};

use crate::Net;
use crate::client::Opens;
use crate::gate::Exposure;
use handle::Circuit;
use target::Target;

/// The destination of a connection through Tor: an address, a name for the
/// exit relay to look up, or an onion service for Tor to find.
pub(crate) enum TorTarget {
    Address(SocketAddr),
    Host(String, u16),
    /// A public address the application gave for a name, connected to by
    /// address on the name's circuit.
    Given(String, SocketAddr),
}

impl TorTarget {
    /// Returns the isolation key for a connection to this target: its host,
    /// so streams to one host share circuits and streams to different hosts
    /// never do.
    pub(crate) fn isolation(&self) -> String {
        match self {
            Self::Address(address) => address.ip().to_string(),
            Self::Host(host, _) | Self::Given(host, _) => host.to_ascii_lowercase(),
        }
    }

    /// Connects to this target through Tor, on the circuit of `isolation`,
    /// and returns the stream as `opens` says where it leaves through an
    /// exit relay, on a circuit not chosen anew to be kept.
    pub(crate) async fn connect(
        &self,
        net: &Net,
        isolation: &str,
        opens: Opens,
    ) -> std::io::Result<crate::Stream> {
        // Refused before the client is started for it.
        if let Circuit::WithPorts(ports) = &net.circuit
            && ports.len() > handle::MOST_PORTS
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "an exit relay is asked to allow more than 64 ports",
            ));
        }
        let client = net.client().await?;
        // A handle's key is held only while a connection to its service is
        // being made.
        let _lease = match (self, net.client_key.as_deref()) {
            (Self::Host(host, _), Some(key))
                if crate::onion::service_of_host(host).as_deref() == Some(key.service()) =>
            {
                Some(
                    net.shared
                        .lease_client_key(&client, key)
                        .map_err(std::io::Error::from)?,
                )
            }
            _ => None,
        };
        let stream = match self {
            Self::Address(address) | Self::Given(_, address) => match &net.circuit {
                Circuit::Own => client.connect(isolation, *address, opens).await,
                Circuit::WithPorts(ports) => {
                    client.connect_with_ports(isolation, *address, ports).await
                }
                Circuit::Beside => client.connect_beside(isolation, *address, opens).await,
                Circuit::Keep => client.connect_keeping(isolation, *address, opens).await,
            },
            Self::Host(host, port) => match &net.circuit {
                Circuit::Keep => {
                    client
                        .connect_host_keeping(isolation, host, *port, net.version, opens)
                        .await
                }
                Circuit::Own | Circuit::WithPorts(_) | Circuit::Beside => {
                    client
                        .connect_host(isolation, host, *port, net.version, opens)
                        .await
                }
            },
        };
        stream.map_err(std::io::Error::from)
    }
}

/// How a connection reaches its target: through Tor, or directly to a
/// private address as the given exposure.
pub(crate) enum Route {
    Tor(TorTarget),
    Direct(SocketAddr, Exposure),
}

/// Decides how a connection reaches `target`.
///
/// An address that cannot be a destination is refused: the unspecified
/// address, a multicast or broadcast address, or an IPv6 address that embeds
/// a private one. Addresses go to Tor in one form, with an IPv4-mapped IPv6
/// address converted to plain IPv4.
pub(crate) fn route(target: Target) -> std::io::Result<Route> {
    match target {
        Target::Address(address) => {
            if !is_destination(address.ip()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{address} is no address to connect to"),
                ));
            }
            Ok(match Exposure::of(zone::zone_of(address)) {
                Some(exposure) => Route::Direct(address, exposure),
                None => Route::Tor(TorTarget::Address(zone::in_one_form(address))),
            })
        }
        Target::Name(host, port) => Ok(Route::Tor(TorTarget::Host(host, port))),
        Target::Given(name, address) => {
            if !is_destination(address.ip()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{address}, given for {name}, is no address to connect to"),
                ));
            }
            Ok(match Exposure::of(zone::zone_of(address)) {
                Some(exposure) => Route::Direct(address, exposure),
                None => Route::Tor(TorTarget::Given(name, zone::in_one_form(address))),
            })
        }
    }
}

/// Returns the exposure of a listener or datagram socket bound to
/// `address`.
///
/// Such a socket accepts whatever arrives at its address. Binding to the
/// unspecified address is refused, because it would accept traffic on every
/// interface, including public ones, and so is binding to a public address,
/// which Tor cannot carry.
pub(crate) fn bound_exposure(address: SocketAddr, what: &str) -> std::io::Result<Exposure> {
    if address.ip().is_unspecified() {
        return Err(unsupported(&format!(
            "{what} on {address}, on every interface, public ones too, outside Tor,"
        )));
    }
    Exposure::of(zone::zone_of(address)).ok_or_else(|| {
        unsupported(&format!(
            "{what} on {address}, a public address, outside Tor,"
        ))
    })
}

/// Returns the error for an operation Tor cannot perform, naming it.
pub(crate) fn unsupported(what: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("{what} cannot be done through Tor"),
    )
}

/// Looks up the socket addresses of `host`, never on this machine.
///
/// It takes the same input as `tokio::net::lookup_host`. An address is
/// returned as is, and a name is looked up as
/// [`names::lookup`](crate::names::lookup) does: `localhost` as loopback,
/// the application's own names as it gave them, within the gate's rules,
/// and any other name by a Tor exit relay, with private answers dropped.
///
/// # Errors
///
/// Fails as [`names::lookup`](crate::names::lookup) does, and with
/// `io::ErrorKind::InvalidInput` for an address that cannot be parsed. A
/// name whose every answer was dropped fails as a name with no addresses
/// does, with [`ErrorKind::NameNotFound`](crate::ErrorKind::NameNotFound).
pub async fn lookup_host<T>(
    net: &Net,
    host: T,
) -> std::io::Result<impl Iterator<Item = SocketAddr> + use<T>>
where
    T: ToSocketAddrs,
{
    let mut found = Vec::new();
    let mut kept = lookup::Kept::default();
    let named = target::sealed::Targets::targets(&host)?;
    for target in net.placed(named).await? {
        match target {
            // The application's own addresses, including private ones;
            // those it knows of a name only of the handle's IP version.
            Target::Address(address) => found.push(address),
            Target::Given(name, address) => {
                if kept.note(net, &name, address) {
                    found.push(address);
                }
            }
            Target::Name(name, port) => {
                found.extend(lookup::through_tor_at(net, &name, port).await?);
            }
        }
    }
    kept.check()?;
    Ok(found.into_iter())
}

/// Returns whether an address from an exit relay may be used: it must be a
/// destination, and one reached through Tor.
pub(crate) fn is_public_destination(address: IpAddr) -> bool {
    is_destination(address) && zone::zone(address) == Zone::Tor
}

/// Calls `attempt` on each target of `addresses` in turn until one
/// succeeds, and returns the last error if none does.
pub(crate) async fn each<T, F, Fut>(
    net: &Net,
    addresses: impl ToSocketAddrs,
    mut attempt: F,
) -> std::io::Result<T>
where
    F: FnMut(Target) -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    let mut last = None;
    let named = target::sealed::Targets::targets(&addresses)?;
    for target in net.placed(named).await? {
        match attempt(target).await {
            Ok(done) => return Ok(done),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::names::{Source, lookup};

    #[test]
    fn what_comes_from_a_public_address_outside_tor_is_dropped_and_reported() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events = Arc::clone(&seen);
        let session = crate::Session::new(
            crate::Config::new("test")
                .on_event(move |event| events.lock().unwrap().push(event.clone())),
        )
        .unwrap();
        let net = session.net();
        assert!(net.takes_from("127.0.0.1:5000".parse().unwrap()));
        assert!(net.takes_from("192.168.1.7:5000".parse().unwrap()));
        assert!(net.takes_from("[fe80::1]:5000".parse().unwrap()));
        assert!(!net.takes_from("203.0.113.9:5000".parse().unwrap()));
        assert!(!net.takes_from("[2001:db8::9]:5000".parse().unwrap()));
        assert_eq!(
            *seen.lock().unwrap(),
            [
                crate::Event::Dropped {
                    from: "203.0.113.9:5000".parse().unwrap()
                },
                crate::Event::Dropped {
                    from: "[2001:db8::9]:5000".parse().unwrap()
                },
            ]
        );
        // A source already reported, from any port, is dropped quietly.
        assert!(!net.takes_from("203.0.113.9:6000".parse().unwrap()));
        assert_eq!(seen.lock().unwrap().len(), 2);
        // A flood from made-up sources reports no more than the budget.
        for low in 0..1000_u32 {
            let from = SocketAddr::from((std::net::Ipv4Addr::from(0xcb00_7100 + low), 9));
            assert!(!net.takes_from(from));
        }
        assert_eq!(seen.lock().unwrap().len(), 256);
    }

    #[test]
    fn a_name_is_no_target_while_the_hosts_file_cannot_be_read() {
        // A folder exists at the path and cannot be read as a file.
        let dir = std::env::temp_dir().join(format!("underneath-targets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let session = crate::Session::new(crate::Config::new("test").hosts_file(&dir)).unwrap();
        let net = session.net();
        assert!(net.targets("intranet.corp:80").is_err());
        // An address and `localhost` need no file.
        assert_eq!(net.targets("10.1.2.3:80").unwrap().len(), 1);
        assert_eq!(net.targets("localhost:80").unwrap().len(), 2);
        // Nor does an onion address, for which no file is read.
        let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        assert_eq!(
            net.targets(&format!("{onion}:80")).unwrap(),
            [Target::Name(onion.to_owned(), 80)]
        );
        // A handle that skips the hosts file reads none.
        assert_eq!(
            net.without_hosts_file()
                .targets("intranet.example.com:80")
                .unwrap(),
            [Target::Name("intranet.example.com".to_owned(), 80)]
        );
        let _ = std::fs::remove_dir_all(&dir);
        // A missing hosts file lists nothing: the name goes to Tor, but a
        // local name goes nowhere.
        assert_eq!(
            net.targets("intranet.example.com:80").unwrap(),
            [Target::Name("intranet.example.com".to_owned(), 80)]
        );
        assert_eq!(
            net.targets("intranet.corp:80").unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn an_exit_relay_cannot_lead_a_lookup_to_this_machine_or_its_network() {
        for (address, kept) in [
            ("93.184.215.14", true),
            ("2606:2800:21f:cb07:6820:80da:af6b:8b2c", true),
            ("127.0.0.1", false),
            ("::1", false),
            ("10.0.0.1", false),
            ("192.168.1.1", false),
            ("fe80::1", false),
            ("fd00::1", false),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(is_public_destination(address), kept, "{address}");
        }
    }

    #[test]
    fn private_addresses_go_directly_and_everything_else_through_tor() {
        let routed = |text: &str| route(Target::Address(text.parse().unwrap()));
        assert!(matches!(
            routed("127.0.0.1:80"),
            Ok(Route::Direct(_, Exposure::Loopback))
        ));
        assert!(matches!(
            routed("[::1]:80"),
            Ok(Route::Direct(_, Exposure::Loopback))
        ));
        assert!(matches!(
            routed("192.168.1.2:80"),
            Ok(Route::Direct(_, Exposure::LocalNetwork))
        ));
        assert!(matches!(routed("93.184.215.14:80"), Ok(Route::Tor(_))));
        assert!(matches!(routed("[2001:db8::1]:80"), Ok(Route::Tor(_))));
        for nowhere in [
            "0.0.0.0:80",
            "[::]:80",
            "224.0.0.1:80",
            "255.255.255.255:80",
        ] {
            assert_eq!(
                routed(nowhere).err().map(|error| error.kind()),
                Some(std::io::ErrorKind::InvalidInput),
                "{nowhere}"
            );
        }
        // `route` sends every name to Tor, even one that looks local: local
        // names are refused before this, when the name is looked up.
        assert!(matches!(
            route(Target::Name("router.lan".to_owned(), 80)),
            Ok(Route::Tor(TorTarget::Host(..)))
        ));
    }

    #[test]
    fn an_address_is_handed_to_tor_in_one_form() {
        let public: SocketAddr = "93.184.215.14:80".parse().unwrap();
        // An IPv4-mapped IPv6 address becomes plain IPv4, so the exit relay
        // sees the form every client sends.
        let mapped: SocketAddr = "[::ffff:93.184.215.14]:80".parse().unwrap();
        assert!(matches!(
            route(Target::Address(mapped)),
            Ok(Route::Tor(TorTarget::Address(handed))) if handed == public
        ));
        assert!(matches!(
            route(Target::Given("pinned.example".to_owned(), mapped)),
            Ok(Route::Tor(TorTarget::Given(name, handed)))
                if handed == public && name == "pinned.example"
        ));
        // It also shares the circuits of the plain address.
        assert_eq!(
            TorTarget::Address(zone::in_one_form(mapped)).isolation(),
            TorTarget::Address(public).isolation()
        );
        // A mapped private address is that private address: direct, through
        // the gate.
        for (mapped, exposure) in [
            ("[::ffff:127.0.0.1]:80", Exposure::Loopback),
            ("[::ffff:192.168.1.2]:80", Exposure::LocalNetwork),
            ("[::ffff:169.254.169.254]:80", Exposure::LocalNetwork),
        ] {
            assert!(
                matches!(
                    route(Target::Address(mapped.parse().unwrap())),
                    Ok(Route::Direct(_, found)) if found == exposure
                ),
                "{mapped}"
            );
        }
    }

    /// A private address embedded in an IPv6 translation or tunnelling
    /// format goes nowhere: not directly, and not to an exit relay.
    #[test]
    fn an_address_that_wraps_a_private_one_is_routed_nowhere() {
        for wrapping in [
            "[::127.0.0.1]:80",
            "[::192.168.1.1]:80",
            "[::ffff:0:10.0.0.1]:80",
            "[64:ff9b::a00:1]:80",
            "[64:ff9b:1::c0a8:101]:80",
            "[2002:c0a8:101::1]:80",
            "[2001:0:5db8:d70e:0:0:f5ff:fffe]:80",
            "[2001:db8::5efe:10.0.0.1]:80",
        ] {
            let address: SocketAddr = wrapping.parse().unwrap();
            for target in [
                Target::Address(address),
                Target::Given("pinned.example".to_owned(), address),
            ] {
                assert_eq!(
                    route(target).err().map(|error| error.kind()),
                    Some(std::io::ErrorKind::InvalidInput),
                    "{wrapping}"
                );
            }
            assert!(!is_public_destination(address.ip()), "{wrapping}");
        }
        // One that embeds a public address is a public IPv6 address.
        for wrapping in ["[64:ff9b::5db8:d70e]:80", "[2002:5db8:d70e::1]:80"] {
            let address: SocketAddr = wrapping.parse().unwrap();
            assert!(
                matches!(route(Target::Address(address)), Ok(Route::Tor(TorTarget::Address(handed))) if handed == address),
                "{wrapping}"
            );
            assert!(is_public_destination(address.ip()), "{wrapping}");
        }
    }

    #[test]
    fn a_link_local_address_goes_to_the_local_network_whatever_its_scope() {
        for scoped in ["[fe80::1%1]:80", "[fe80::1%2]:80", "[fe80::1]:80"] {
            assert!(
                matches!(
                    route(Target::Address(scoped.parse().unwrap())),
                    Ok(Route::Direct(_, Exposure::LocalNetwork))
                ),
                "{scoped}"
            );
        }
        let session = crate::Session::new(
            crate::Config::new("test")
                .keep(crate::Keep::Nothing)
                .refuse(Exposure::LocalNetwork),
        )
        .unwrap();
        // A session that refuses the local network lets no link-local
        // address through as loopback, outgoing or incoming.
        assert!(session.net().refuses(Exposure::LocalNetwork));
        assert_eq!(
            bound_exposure("[fe80::1%1]:0".parse().unwrap(), "listening").unwrap(),
            Exposure::LocalNetwork
        );
    }

    #[test]
    fn names_are_read_one_way_before_anything_is_asked() {
        let session = crate::Session::new(
            crate::Config::new("test")
                .keep(crate::Keep::Nothing)
                .without_hosts_file()
                .resolve("printer.lan", ["10.0.0.9".parse().unwrap()]),
        )
        .unwrap();
        let net = session.net();
        let kind = |text: &str| net.targets(text).unwrap_err().kind();
        // A trailing dot does not get around any rule.
        assert_eq!(net.targets("localhost.:80").unwrap().len(), 2);
        assert_eq!(net.targets("app.LOCALHOST.:80").unwrap().len(), 2);
        assert_eq!(
            net.targets("Printer.LAN.:80").unwrap(),
            [Target::Given(
                "Printer.LAN".to_owned(),
                "10.0.0.9:80".parse().unwrap()
            )]
        );
        for local in [
            "foo.local.:80",
            "nas.:80",
            "x.home.arpa.:80",
            "onion:80",
            "ONION.:80",
        ] {
            let failed = net.targets(local).unwrap_err();
            assert_eq!(
                crate::Error::of(&failed).map(crate::Error::kind),
                Some(crate::ErrorKind::LocalName),
                "{local}"
            );
        }
        assert_eq!(
            net.targets("x.onion.:80").unwrap(),
            [Target::Name("x.onion".to_owned(), 80)]
        );
        assert_eq!(
            net.targets("example.com.:80").unwrap(),
            [Target::Name("example.com".to_owned(), 80)]
        );
        // An address in a form that is not parsed is neither a name for an
        // exit relay nor a local name: it is refused as an address.
        for number in [
            "127.1:80",
            "0x7f.0.0.1:80",
            "017700000001:80",
            "2130706433:80",
            "192.168.1.300:80",
            "10.0.5:22",
            "010.0.0.1:80",
            "127.0.0.1.:80",
        ] {
            assert_eq!(kind(number), std::io::ErrorKind::InvalidInput, "{number}");
        }
        // Nothing is decoded, and a full stop from another script is not a
        // dot.
        for bad in [
            "printer%2elan:80",
            "printer。lan:80",
            "printer．lan:80",
            "printer｡lan:80",
        ] {
            assert_eq!(kind(bad), std::io::ErrorKind::InvalidInput, "{bad}");
        }
        assert!(!session.is_started());
    }

    #[tokio::test]
    async fn an_onion_name_has_no_address_and_starts_nothing() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events = Arc::clone(&seen);
        let session = crate::Session::new(
            crate::Config::new("test")
                .keep(crate::Keep::Nothing)
                .without_hosts_file()
                .on_event(move |event| events.lock().unwrap().push(event.clone())),
        )
        .unwrap();
        let net = session.net();
        let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        for name in [
            format!("{onion}:80"),
            format!("{}.:80", onion.to_ascii_uppercase()),
            format!("www.{onion}:80"),
            "not-a-key.onion:80".to_owned(),
        ] {
            let failed = lookup_host(&net, name.as_str())
                .await
                .map(Iterator::count)
                .unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput, "{name}");
            assert!(failed.to_string().contains("no IP address"), "{failed}");
        }
        let failed = lookup::through_tor(&net, onion).await.unwrap_err();
        assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
        assert!(lookup(&net, onion).await.is_err());
        assert!(!session.is_started());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_handle_that_refuses_a_transport_starts_no_client_with_one() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events = Arc::clone(&seen);
        let transport = crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["obfs4"]).unwrap();
        let session = crate::Session::new(
            crate::Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .without_hosts_file()
                .transport(transport)
                .on_event(move |event| events.lock().unwrap().push(event.clone())),
        )
        .unwrap();
        let net = session.net();
        let own = Arc::new(std::sync::Mutex::new(Vec::new()));
        let told = Arc::clone(&own);
        let observed = net.observed(move |event| told.lock().unwrap().push(event.clone()));
        for handle in [
            observed.strict(),
            observed.refusing(Exposure::Transport),
            observed
                .refusing(Exposure::Loopback)
                .strict()
                .isolated("task"),
        ] {
            let failed = handle.start().await.unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::PermissionDenied);
            let why = crate::Error::of(&failed).unwrap();
            assert_eq!(why.kind(), crate::ErrorKind::Refused(Exposure::Transport));
            assert_eq!(
                why.endpoint(),
                Some(&crate::gate::Endpoint::Program(
                    crate::bridge::A_PROGRAM.into()
                ))
            );
            // Every call that needs the client is refused the same way.
            let failed = TcpStream::connect(&handle, "93.184.215.14:80")
                .await
                .unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::PermissionDenied);
            let failed = lookup(&handle, "example.com").await.unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::PermissionDenied);
        }
        // Nothing was started or reported, so no program runs.
        assert!(!session.is_started());
        assert!(seen.lock().unwrap().is_empty());
        assert!(own.lock().unwrap().is_empty());
        // A handle that refuses other things may start the client: on a
        // stopped session it fails as any start does.
        session.stop();
        let failed = net
            .refusing(Exposure::LocalNetwork)
            .start()
            .await
            .unwrap_err();
        assert_eq!(
            crate::Error::of(&failed).map(crate::Error::kind),
            Some(crate::ErrorKind::Stopped)
        );
        // Without a transport, a strict handle starts the client like any
        // other.
        let plain =
            crate::Session::new(crate::Config::new("underneath-test").keep(crate::Keep::Nothing))
                .unwrap();
        plain.stop();
        let failed = plain.net().strict().start().await.unwrap_err();
        assert_eq!(
            crate::Error::of(&failed).map(crate::Error::kind),
            Some(crate::ErrorKind::Stopped)
        );
    }

    #[tokio::test]
    async fn a_configuration_whose_names_cannot_be_used_makes_no_session() {
        for config in [
            crate::Config::new("test")
                .resolve("nas.example.com:445", ["10.0.0.5".parse().unwrap()]),
            crate::Config::new("test").resolve("10.0.0.5", ["10.0.0.5".parse().unwrap()]),
            crate::Config::new("test").resolve("näs.example.com", ["10.0.0.5".parse().unwrap()]),
            crate::Config::new("test").hosts_file("hosts"),
            crate::Config::new("test").hosts_file("./etc/hosts"),
        ] {
            let failed = crate::Session::new(config.keep(crate::Keep::Nothing)).unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                crate::Error::of(&failed).map(crate::Error::kind),
                Some(crate::ErrorKind::InvalidConfig)
            );
        }
        // A session refuses such a name later too, and stays unchanged.
        let session = crate::Session::new(
            crate::Config::new("test")
                .keep(crate::Keep::Nothing)
                .without_hosts_file(),
        )
        .unwrap();
        let failed = session
            .resolve("nas.example.com:445", ["10.0.0.5".parse().unwrap()])
            .unwrap_err();
        assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
        session
            .resolve("nas.example.com.", ["10.0.0.5".parse().unwrap()])
            .unwrap();
        assert_eq!(
            session.net().targets("NAS.example.com:445").unwrap(),
            [Target::Given(
                "NAS.example.com".to_owned(),
                "10.0.0.5:445".parse().unwrap()
            )]
        );
    }

    /// The async calls read the hosts file on a blocking thread and answer
    /// as the blocking calls do.
    #[test]
    fn the_async_calls_read_the_hosts_file_as_the_blocking_ones_do() {
        let dir = std::env::temp_dir().join(format!("underneath-placed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(
            &hosts,
            "\u{feff}10.0.0.9 printer.lan\nfe80::1%eth0 router.example.net\n",
        )
        .unwrap();
        let session = crate::Session::new(
            crate::Config::new("test")
                .keep(crate::Keep::Nothing)
                .hosts_file(&hosts),
        )
        .unwrap();
        let net = session.net();
        let blocking = net.targets("printer.lan:80").unwrap();
        assert_eq!(
            blocking,
            [Target::Given(
                "printer.lan".to_owned(),
                "10.0.0.9:80".parse().unwrap()
            )]
        );
        // A name listed with an unreadable address belongs to the user and
        // must not go to an exit relay.
        assert_eq!(
            net.targets("router.example.net:80").unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        for runtime in [
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap(),
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .build()
                .unwrap(),
        ] {
            runtime.block_on(async {
                let named = target::sealed::Targets::targets("printer.lan:80").unwrap();
                assert_eq!(net.placed(named).await.unwrap(), blocking);
                let found: Vec<SocketAddr> = lookup_host(&net, "PRINTER.lan.:80")
                    .await
                    .unwrap()
                    .collect();
                assert_eq!(found, ["10.0.0.9:80".parse().unwrap()]);
                assert_eq!(
                    lookup(&net, "printer.lan").await.unwrap().source(),
                    Source::HostsFile
                );
                for call in [
                    lookup(&net, "router.example.net").await.map(|_| ()),
                    lookup_host(&net, "router.example.net:80").await.map(|_| ()),
                    TcpStream::connect(&net, "router.example.net:80")
                        .await
                        .map(|_| ()),
                ] {
                    assert_eq!(call.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
                }
            });
        }
        assert!(!session.is_started());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_unspecified_address_mapped_into_ipv6_is_no_place_to_listen() {
        for refused in [
            "[::ffff:0.0.0.0]:0",
            "[::ffff:93.184.215.14]:0",
            "[64:ff9b::a00:1]:0",
        ] {
            assert_eq!(
                bound_exposure(refused.parse().unwrap(), "listening")
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::Unsupported,
                "{refused}"
            );
        }
    }

    #[test]
    fn a_public_address_is_no_place_to_listen_and_neither_is_every_interface() {
        let bound = |text: &str| bound_exposure(text.parse().unwrap(), "listening");
        assert_eq!(bound("127.0.0.1:0").unwrap(), Exposure::Loopback);
        assert_eq!(bound("10.1.1.1:0").unwrap(), Exposure::LocalNetwork);
        for refused in ["0.0.0.0:0", "[::]:0", "93.184.215.14:80"] {
            assert_eq!(
                bound(refused).unwrap_err().kind(),
                std::io::ErrorKind::Unsupported,
                "{refused}"
            );
        }
    }
}

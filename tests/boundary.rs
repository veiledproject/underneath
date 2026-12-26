//! Offline tests of the network boundary, through the crate's public
//! interface: what is reached directly (only this machine and its local
//! network), what the gate reports and refuses, and what never leaves the
//! machine at all. Nothing here reaches a public address or starts the Tor
//! client; every case that would do so ends before it does.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use underneath::gate::{Endpoint, Exposure};
use underneath::net::{TcpListener, TcpSocket, TcpStream, UdpSocket, lookup_host};
use underneath::{Config, Event, Keep, Session};

/// Returns a session that keeps nothing, and the events it reports.
fn session(config: Config) -> (Session, Arc<Mutex<Vec<Event>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let config = config
        .keep(Keep::Nothing)
        .on_event(move |event| seen.lock().unwrap().push(event.clone()));
    (Session::new(config).unwrap(), events)
}

fn exposed(events: &Mutex<Vec<Event>>) -> Vec<Exposure> {
    events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            Event::Exposed { exposure, .. } => Some(*exposure),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_connection_to_loopback_goes_directly_and_is_reported() {
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepting = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"hello").await.unwrap();
    });
    let mut stream = TcpStream::connect(&net, address).await.unwrap();
    let mut read = String::new();
    stream.read_to_string(&mut read).await.unwrap();
    accepting.await.unwrap();
    assert_eq!(read, "hello");
    assert_eq!(stream.peer_addr().unwrap(), address);
    assert_eq!(exposed(&events), [Exposure::Loopback, Exposure::Loopback]);
    // A direct stream has no exit relay to go beside, and nothing is tried.
    let beside = stream.connect_beside(address).await.unwrap_err();
    assert_eq!(beside.kind(), ErrorKind::Unsupported);
    assert_eq!(exposed(&events).len(), 2);
    // The Tor client was not started for it.
    assert!(!session.is_started());
}

#[tokio::test]
async fn an_early_connection_to_loopback_is_direct_admitted_and_already_made() {
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stream = TcpStream::connect_early(&net, address).await.unwrap();
    stream.connected().await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), address);
    assert_eq!(exposed(&events), [Exposure::Loopback, Exposure::Loopback]);
    drop(listener);
    // Nothing listens any more, which it finds before it returns.
    let refused = TcpStream::connect_early(&net, address).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    let strict = TcpStream::connect_early(&net.strict(), address)
        .await
        .unwrap_err();
    assert_eq!(strict.kind(), ErrorKind::PermissionDenied);
    assert!(!session.is_started());
}

#[tokio::test]
async fn localhost_is_loopback_and_never_looked_up() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let found: Vec<SocketAddr> = lookup_host(&net, "localhost:80").await.unwrap().collect();
    assert_eq!(
        found,
        ["[::1]:80".parse().unwrap(), "127.0.0.1:80".parse().unwrap()]
    );
    let given: Vec<SocketAddr> = lookup_host(&net, "93.184.215.14:443")
        .await
        .unwrap()
        .collect();
    assert_eq!(given, ["93.184.215.14:443".parse().unwrap()]);
    assert!(!session.is_started());
}

#[tokio::test]
async fn strict_mode_refuses_every_direct_connection() {
    let (open, _) = session(Config::new("test"));
    let listener = TcpListener::bind(&open.net(), "127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let (strict, events) = session(Config::new("test").strict());
    let net = strict.net();
    for refused in [
        TcpStream::connect(&net, address).await.err(),
        TcpListener::bind(&net, "127.0.0.1:0").await.err(),
        UdpSocket::bind(&net, "127.0.0.1:0").await.err(),
        TcpStream::connect(&net, "192.168.1.1:80").await.err(),
    ] {
        assert_eq!(
            refused.map(|error| error.kind()),
            Some(ErrorKind::PermissionDenied)
        );
    }
    assert_eq!(exposed(&events), Vec::<Exposure>::new());
}

#[tokio::test]
async fn each_exposure_is_refused_on_its_own() {
    let (session, events) = session(Config::new("test").refuse(Exposure::LocalNetwork));
    let net = session.net();
    let refused = TcpStream::connect(&net, "10.0.0.1:80").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    assert!(refused.to_string().contains("10.0.0.1:80"), "{refused}");
    assert!(TcpListener::bind(&net, "127.0.0.1:0").await.is_ok());
    assert_eq!(exposed(&events), [Exposure::Loopback]);
}

#[tokio::test]
async fn nothing_listens_where_the_public_could_reach_it() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    for (address, kind) in [
        ("0.0.0.0:0", ErrorKind::Unsupported),
        ("[::]:0", ErrorKind::Unsupported),
        ("93.184.215.14:80", ErrorKind::Unsupported),
        ("example.com:80", ErrorKind::Unsupported),
    ] {
        let error = TcpListener::bind(&net, address).await.unwrap_err();
        assert_eq!(error.kind(), kind, "{address}: {error}");
    }
}

/// A link-local destination is reached from a local address on the same
/// interface, which can be bound only with its scope. On macOS, the
/// loopback interface, the first, has the link-local address `fe80::1`.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_socket_for_a_link_local_destination_keeps_its_interface() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let to: SocketAddr = "[fe80::1%1]:9".parse().unwrap();
    let socket = underneath::local::udp_socket_for(&net, to).await.unwrap();
    let SocketAddr::V6(local) = socket.local_addr().unwrap() else {
        panic!("an IPv4 socket for an IPv6 destination");
    };
    assert_eq!(
        (*local.ip(), local.scope_id()),
        ("fe80::1".parse().unwrap(), 1)
    );
    let socket = underneath::local::blocking::udp_socket_for(&net, to).unwrap();
    let SocketAddr::V6(local) = socket.local_addr().unwrap() else {
        panic!("an IPv4 socket for an IPv6 destination");
    };
    assert_eq!(local.scope_id(), 1);
}

#[tokio::test]
async fn datagrams_reach_this_machine_and_its_network_only() {
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let receiver = UdpSocket::bind(&net, "127.0.0.1:0").await.unwrap();
    let to = receiver.local_addr().unwrap();
    // Binding to every interface would accept datagrams from public
    // networks, so the sender binds to the local address that reaches the
    // receiver instead.
    assert_eq!(
        UdpSocket::bind(&net, "0.0.0.0:0").await.unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    let sender = underneath::local::udp_socket_for(&net, to).await.unwrap();
    assert!(sender.local_addr().unwrap().ip().is_loopback());
    sender.send_to(b"ping", to).await.unwrap();
    sender.send_to(b"ping", to).await.unwrap();
    let mut buf = [0; 8];
    let (read, _) = receiver.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..read], b"ping");
    // Another port on the same host is the same exposure.
    let other = SocketAddr::new(to.ip(), to.port().wrapping_add(1).max(1));
    sender.send_to(b"ping", other).await.unwrap();
    // One exposure for the receiver bound to loopback, and one for the
    // sender's destination, reported once under the address it was made
    // for.
    assert_eq!(exposed(&events), [Exposure::Loopback; 2]);
    assert!(events.lock().unwrap().iter().any(
        |event| matches!(event, Event::Exposed { to: named, .. } if named.to_string() == to.to_string())
    ),);

    for public in [
        "93.184.215.14:53",
        "[2001:4860:4860::8888]:53",
        "example.com:53",
    ] {
        let error = sender.send_to(b"x", public).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{public}: {error}");
    }
    for everyone in ["255.255.255.255:9", "224.0.0.251:5353", "[ff02::fb]:5353"] {
        let error = sender.send_to(b"x", everyone).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{everyone}: {error}");
    }
    assert_eq!(
        sender.set_broadcast(true).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert!(sender.set_broadcast(false).is_ok());
    assert_eq!(
        sender
            .join_multicast_v4("224.0.0.251".parse().unwrap(), "0.0.0.0".parse().unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        sender.connect("93.184.215.14:53").await.unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        UdpSocket::bind(&net, "93.184.215.14:0")
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_datagram_socket_taken_in_reaches_no_whole_network() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    // A socket the application made itself. Broadcast is turned off when
    // the crate takes such a socket in, as the unit tests in `direct.rs`
    // show, and nothing here may turn it back on.
    let made = UdpSocket::bind(&net, "127.0.0.1:0")
        .await
        .unwrap()
        .into_std()
        .unwrap();
    let taken = UdpSocket::from_std(&net, made).unwrap();
    assert!(!taken.broadcast().unwrap());
    for everyone in ["255.255.255.255:9", "224.0.0.251:5353", "[ff02::fb]:5353"] {
        let error = taken.send_to(b"x", everyone).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{everyone}: {error}");
        let target: SocketAddr = everyone.parse().unwrap();
        let error = taken.try_send_to(b"x", target).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{everyone}: {error}");
        let error = taken.connect(target).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{everyone}: {error}");
    }
    // A handle that refuses loopback does not take in a socket bound to it.
    let strict = net.strict();
    let made = UdpSocket::bind(&net, "127.0.0.1:0")
        .await
        .unwrap()
        .into_std()
        .unwrap();
    assert_eq!(
        UdpSocket::from_std(&strict, made).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_socket_tuned_on_this_machine_carries_no_stream_through_tor() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let socket = TcpSocket::new_v4(&net).unwrap();
    socket.set_nodelay(true).unwrap();
    let error = socket
        .connect("93.184.215.14:80".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    let socket = TcpSocket::new_v4(&net).unwrap();
    assert_eq!(
        socket
            .bind("93.184.215.14:0".parse().unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_strict_handle_uses_no_client_that_reaches_a_private_bridge() {
    let bridge: underneath::bridge::Bridge =
        "127.0.0.1:9001 4352E58420E68F5E40BF7C74FADDCCD9D1349413"
            .parse()
            .unwrap();
    let (session, _) = session(Config::new("test").bridge(bridge));
    let error = TcpStream::connect(&session.net().strict(), "93.184.215.14:80")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_socket_reaches_no_address_of_the_other_ip_version_through_tor() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    for (v6, addr) in [
        (false, "[2606:2800:21f:cb07::1]:80"),
        (true, "93.184.215.14:80"),
        (true, "[::ffff:93.184.215.14]:80"),
    ] {
        let socket = if v6 {
            TcpSocket::new_v6(&net)
        } else {
            TcpSocket::new_v4(&net)
        }
        .unwrap();
        let error = socket.connect(addr.parse().unwrap()).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{addr}");
    }
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_stopped_session_starts_nothing_again() {
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    session.stop();
    let error = TcpStream::connect(&net, "93.184.215.14:80")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotConnected);
    assert!(!session.is_started());
    assert_eq!(*events.lock().unwrap(), Vec::<Event>::new());
}

#[tokio::test]
async fn what_is_no_destination_is_refused_before_anything_is_tried() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    for nowhere in [
        "0.0.0.0:80",
        "[::]:80",
        "255.255.255.255:80",
        "224.0.0.1:80",
    ] {
        let error = TcpStream::connect(&net, nowhere).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{nowhere}");
    }
    assert!(!session.is_started());
}

/// An IPv6 translation or tunnelling address that wraps a private address
/// names a host on some private network. It is reached neither directly
/// nor through Tor, which would reveal it to the exit relay.
#[tokio::test]
async fn an_address_that_wraps_a_private_one_goes_nowhere() {
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    for wrapping in [
        "[::127.0.0.1]:80",
        "[::10.0.0.1]:80",
        "[::ffff:0:192.168.1.1]:80",
        "[64:ff9b::7f00:1]:80",
        "[64:ff9b::a00:1]:80",
        "[64:ff9b:1::c0a8:101]:80",
        "[2002:7f00:1::]:80",
        "[2002:c0a8:101::1]:80",
        "[2001:0:a00:1:0:0:3f57:fefe]:80",
        "[2001:0:5db8:d70e:0:0:f5ff:fffe]:80",
        "[2001:db8::5efe:10.0.0.1]:80",
    ] {
        let error = TcpStream::connect(&net, wrapping).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{wrapping}");
        let error = underneath::local::udp_socket_for(&net, wrapping)
            .await
            .unwrap_err();
        assert_ne!(error.kind(), ErrorKind::PermissionDenied, "{wrapping}");
    }
    assert_eq!(exposed(&events), Vec::new());
    assert!(!session.is_started());
}

/// Only the system knows which interface a scope number names, so a
/// link-local address belongs to the local network whatever its scope,
/// including the first. A session that refuses the local network lets none
/// through as loopback.
#[tokio::test]
async fn a_link_local_address_is_of_the_local_network_whatever_its_scope() {
    let (session, events) = session(Config::new("test").refuse(Exposure::LocalNetwork));
    let net = session.net();
    for scoped in ["[fe80::1%1]:9", "[fe80::1%2]:9", "[fe80::1]:9"] {
        let error = TcpStream::connect(&net, scoped).await.unwrap_err();
        assert_eq!(
            underneath::Error::of(&error).unwrap().kind(),
            underneath::ErrorKind::Refused(Exposure::LocalNetwork),
            "{scoped}"
        );
        let error = TcpListener::bind(&net, scoped).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{scoped}");
    }
    assert_eq!(
        underneath::gate::Zone::of("[fe80::1%1]:9".parse().unwrap()),
        underneath::gate::Zone::LocalNetwork
    );
    assert_eq!(exposed(&events), Vec::new());
}

#[cfg(unix)]
#[tokio::test]
async fn a_unix_socket_is_an_exposure_of_its_own() {
    use underneath::net::{UnixListener, UnixStream};
    let dir = std::env::temp_dir().join(format!("underneath-unix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("s");

    let (strict, _) = session(Config::new("test").refuse(Exposure::UnixSocket));
    assert_eq!(
        UnixListener::bind(&strict.net(), &path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );

    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let listener = UnixListener::bind(&net, &path).unwrap();
    let accepting = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
    let _stream = UnixStream::connect(&net, &path).await.unwrap();
    accepting.await.unwrap().unwrap();
    assert_eq!(
        exposed(&events),
        [Exposure::UnixSocket, Exposure::UnixSocket]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_blocking_types_keep_the_same_boundary() {
    use std::io::{Read as _, Write as _};
    use underneath::net::blocking;

    let (open, events) = session(Config::new("test"));
    let net = open.net();
    let listener = blocking::TcpListener::bind(&net, "127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serving = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(b"hello").unwrap();
    });
    let mut stream = blocking::TcpStream::connect(&net, address).unwrap();
    let mut read = String::new();
    stream.read_to_string(&mut read).unwrap();
    serving.join().unwrap();
    assert_eq!(read, "hello");
    assert_eq!(exposed(&events), [Exposure::Loopback, Exposure::Loopback]);

    assert_eq!(
        blocking::UdpSocket::bind(&net, "0.0.0.0:0")
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    let socket = underneath::local::blocking::udp_socket_for(&net, "127.0.0.1:9").unwrap();
    assert_eq!(
        socket.send_to(b"x", "93.184.215.14:53").unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        socket.set_broadcast(true).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        blocking::TcpListener::bind(&net, "0.0.0.0:0")
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    let found: Vec<SocketAddr> = blocking::ToSocketAddrs::to_socket_addrs("localhost:1", &net)
        .unwrap()
        .collect();
    assert_eq!(found.len(), 2);
    assert!(!open.is_started());

    // The standard library's forms and messages.
    let none: &[SocketAddr] = &[];
    for failed in [
        blocking::TcpStream::connect(&net, none).map(|_| ()),
        blocking::TcpListener::bind(&net, none).map(|_| ()),
        blocking::UdpSocket::bind(&net, none).map(|_| ()),
        socket.connect(none),
    ] {
        let failed = failed.unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::InvalidInput);
        assert_eq!(failed.to_string(), "could not resolve to any addresses");
    }
    let refused: SocketAddr = "93.184.215.14:53".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:9".parse().unwrap();
    socket.connect(&[refused, local][..]).unwrap();
    assert_eq!(socket.peer_addr().unwrap(), local);
    let listener = blocking::TcpListener::bind(&net, "127.0.0.1:0").unwrap();
    #[expect(deprecated, reason = "the standard library's call, kept for its shape")]
    {
        assert_eq!(
            listener.set_only_v6(false).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        // Where this machine has IPv6, a listener on it takes in IPv6 only.
        if let Ok(v6) = blocking::TcpListener::bind(&net, "[::1]:0") {
            assert!(v6.only_v6().unwrap());
        }
    }
    let mut incoming = listener.incoming().fuse();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        incoming.next().unwrap().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    let (strict, _) = session(Config::new("test").strict());
    assert_eq!(
        blocking::TcpStream::connect(&strict.net(), address)
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn a_blocking_call_inside_an_async_runtime_says_so_rather_than_blocking_it() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    session.stop();
    let error =
        underneath::net::blocking::TcpStream::connect(&net, "93.184.215.14:80").unwrap_err();
    assert!(
        error.to_string().contains("inside an async runtime"),
        "{error}"
    );
}

#[tokio::test]
async fn a_name_the_application_gives_goes_where_it_says_and_nothing_is_looked_up() {
    let (open, _) = session(Config::new("test"));
    let listener = TcpListener::bind(&open.net(), "127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepting = tokio::spawn(async move { listener.accept().await.map(|_| ()) });

    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let (session, events) = session(Config::new("test").resolve("printer.lan", [loopback]));
    let net = session.net();
    let stream = TcpStream::connect(&net, ("printer.lan", port))
        .await
        .unwrap();
    accepting.await.unwrap().unwrap();
    assert_eq!(stream.peer_addr().unwrap().port(), port);
    assert_eq!(exposed(&events), [Exposure::Loopback]);
    let found: Vec<SocketAddr> = lookup_host(&net, ("PRINTER.lan.", port))
        .await
        .unwrap()
        .collect();
    assert_eq!(found, [SocketAddr::new(loopback, port)]);

    // Once forgotten, the name is local by its form and fails at once, so
    // no exit relay sees it. A public name goes to Tor, which the stopped
    // session cannot start. Either way, nothing is looked up on this
    // machine.
    assert!(session.forget_name("Printer.lan"));
    assert!(!session.forget_name("printer.lan"));
    let error = TcpStream::connect(&net, ("printer.lan", port))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    session.stop();
    let error = TcpStream::connect(&net, ("printer.example.com", port))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotConnected);
}

#[tokio::test]
async fn a_hosts_file_is_read_as_a_file_only_when_named() {
    let dir = std::env::temp_dir().join(format!("underneath-hosts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let hosts = dir.join("hosts");
    std::fs::write(&hosts, "127.0.0.1 dev.test\n10.9.9.9 printer.lan\n").unwrap();

    let (session, _) = session(
        Config::new("test")
            .hosts_file(&hosts)
            .refuse(Exposure::LocalNetwork),
    );
    let net = session.net();
    let found: Vec<SocketAddr> = lookup_host(&net, "dev.test:80").await.unwrap().collect();
    assert_eq!(found, ["127.0.0.1:80".parse().unwrap()]);
    // An address from the hosts file is still subject to the gate.
    let refused = TcpStream::connect(&net, "printer.lan:9100")
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    // A datagram can go to a private address from the hosts file, when the
    // gate admits it.
    let socket = underneath::local::udp_socket_for(&net, "dev.test:9")
        .await
        .unwrap();
    assert!(socket.send_to(b"x", "dev.test:9").await.is_ok());
    assert!(!session.is_started());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An IPv4 address in a form the standard library rejects but the system's
/// parser would accept is not treated as a name, so no exit relay is asked
/// about addresses of the user's network.
#[tokio::test]
async fn an_address_in_a_form_that_is_not_read_is_asked_of_no_one() {
    let (session, events) = session(Config::new("test").without_hosts_file());
    let net = session.net();
    for number in [
        "127.1",
        "10.0.5",
        "0x7f.0.0.1",
        "0X7F.1",
        "0x7f000001",
        "017700000001",
        "2130706433",
        "010.0.0.1",
        "127.000.000.001",
        "192.168.1.300",
        "127.0.0.1.",
        "127.1.",
        "printer.1",
    ] {
        let error = TcpStream::connect(&net, (number, 80)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}");
        assert!(
            error.to_string().contains("an address"),
            "{number}: {error}"
        );
        let with_port = format!("{number}:80");
        let error = lookup_host(&net, with_port.as_str())
            .await
            .map(Iterator::count)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}");
        let error = underneath::names::lookup(&net, number).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}");
        let error = underneath::local::udp_socket_for(&net, (number, 9))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}");
    }
    // Nothing was sent anywhere, directly or through Tor.
    assert_eq!(exposed(&events), Vec::new());
    assert!(!session.is_started());
}

/// No other way of writing a name gets around the rules for names: a
/// trailing dot, letter case, percent-encoding (which is never decoded), or
/// a full stop from another script, which some resolvers treat as a dot.
#[tokio::test]
async fn a_name_written_another_way_dodges_no_rule() {
    let (session, events) = session(Config::new("test").without_hosts_file());
    let net = session.net();
    // `localhost` is loopback however it is written.
    for localhost in ["localhost.", "LOCALHOST", "App.LocalHost."] {
        let found: Vec<SocketAddr> = lookup_host(&net, (localhost, 80)).await.unwrap().collect();
        assert_eq!(
            found,
            ["[::1]:80".parse().unwrap(), "127.0.0.1:80".parse().unwrap()],
            "{localhost}"
        );
    }
    let strict = net.strict();
    for localhost in ["localhost.", "LOCALHOST", "App.LocalHost."] {
        let error = TcpStream::connect(&strict, (localhost, 80))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{localhost}");
    }
    // A local name is never sent to an exit relay.
    for local in [
        "printer.",
        "PRINTER",
        "foo.local.",
        "Foo.LOCAL",
        "nas.Home.Arpa.",
        "wiki.INTERNAL.",
        "1.0.0.10.in-addr.arpa.",
        "stats.i2p",
        "example.com.relay.exit.",
        "onion",
        "Onion.",
    ] {
        let error = TcpStream::connect(&net, (local, 80)).await.unwrap_err();
        assert_eq!(
            underneath::Error::of(&error).map(underneath::Error::kind),
            Some(underneath::ErrorKind::LocalName),
            "{local}"
        );
    }
    // Anything that is not a plain name is rejected: nothing is decoded,
    // and nothing outside ASCII is accepted.
    for bad in [
        "localhost..",
        "printer..",
        "foo..local",
        "%6c%6f%63%61%6c%68%6f%73%74",
        "foo%2elocal",
        "127%2e0%2e0%2e1",
        "printer。lan",
        "printer．lan",
        "printer｡lan",
        "127。0。0。1",
        "example。com",
        "x.onion。",
        "exämple.com",
    ] {
        let error = TcpStream::connect(&net, (bad, 80)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{bad}");
        let error = underneath::names::lookup_known(&net, bad).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{bad}");
    }
    assert_eq!(exposed(&events), Vec::new());
    assert!(!session.is_started());
    // A public name with a trailing dot is the same name and goes to Tor,
    // which the stopped session cannot start.
    session.stop();
    let error = TcpStream::connect(&net, "example.com.:80")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotConnected);
}

/// An onion address has no IP address, so looking one up fails before the
/// Tor client is started.
#[tokio::test]
async fn an_onion_address_is_looked_up_by_no_one() {
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    for name in [
        onion.to_owned(),
        format!("{onion}."),
        onion.to_ascii_uppercase(),
        format!("www.{onion}"),
        "no-key.onion".to_owned(),
    ] {
        let error = lookup_host(&net, (name.as_str(), 80))
            .await
            .map(Iterator::count)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name}");
        let error = underneath::names::lookup(&net, &name).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name}");
        assert!(
            underneath::names::lookup_known(&net, &name).is_err(),
            "{name}"
        );
    }
    assert!(!session.is_started());
    assert!(events.lock().unwrap().is_empty());
}

/// A name listed in the hosts file belongs to the user, whatever its line
/// looks like. A name after a byte-order mark is read, and a name whose
/// line has an unusable address fails without being sent to an exit relay.
#[tokio::test]
async fn a_name_the_hosts_file_lists_is_asked_of_no_exit_relay() {
    let dir = std::env::temp_dir().join(format!("underneath-listed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let hosts = dir.join("hosts");
    std::fs::write(
        &hosts,
        "\u{feff}127.0.0.1 git.corp-example.com\r\n\
         fe80::1%eth0 router.example.net\n\
         10.0.0.300 typo.example.net\n\
         0.0.0.0 ads.example.net\n",
    )
    .unwrap();
    let (session, _) = session(Config::new("test").hosts_file(&hosts));
    let net = session.net();
    let found: Vec<SocketAddr> = lookup_host(&net, "git.corp-example.com:80")
        .await
        .unwrap()
        .collect();
    assert_eq!(found, ["127.0.0.1:80".parse().unwrap()]);
    for unusable in ["router.example.net", "Typo.Example.Net."] {
        let error = TcpStream::connect(&net, (unusable, 80)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{unusable}");
        let error = underneath::names::lookup(&net, unusable).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{unusable}");
        assert!(underneath::names::lookup_known(&net, unusable).is_err());
    }
    // A name blocked with the unspecified address goes nowhere either.
    assert!(
        TcpStream::connect(&net, "ads.example.net:80")
            .await
            .is_err()
    );
    // A changed file is read again.
    std::fs::write(
        &hosts,
        "127.0.0.1 router.example.net and.more.example.net\n",
    )
    .unwrap();
    let found: Vec<SocketAddr> = lookup_host(&net, "router.example.net:80")
        .await
        .unwrap()
        .collect();
    assert_eq!(found, ["127.0.0.1:80".parse().unwrap()]);
    // A hosts file path that is not a file fails every name, rather than
    // letting it go to an exit relay.
    let (unreadable, _) = crate::session(Config::new("test").hosts_file(&dir));
    let error = TcpStream::connect(&unreadable.net(), "name.example.net:80")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(!session.is_started());
    assert!(!unreadable.is_started());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A mistake in the configured names never sends a name to an exit relay:
/// no session is made with it.
#[tokio::test]
async fn a_configuration_whose_names_cannot_be_used_makes_no_session() {
    let address: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    for config in [
        Config::new("test").resolve("nas.example.com:445", [address]),
        Config::new("test").resolve("smb://nas.example.com", [address]),
        Config::new("test").resolve("10.0.0.5", [address]),
        Config::new("test").resolve("näs.example.com", [address]),
        Config::new("test").resolve("localhost", [address]),
        Config::new("test").hosts_file("hosts"),
    ] {
        let error = Session::new(config).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            underneath::Error::of(&error).map(underneath::Error::kind),
            Some(underneath::ErrorKind::InvalidConfig)
        );
    }
    let (session, _) = session(Config::new("test").without_hosts_file());
    assert_eq!(
        session
            .resolve("nas.example.com:445", [address])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    session.resolve("nas.example.com", [address]).unwrap();
}

#[tokio::test]
async fn an_onion_address_is_listened_on_only_with_its_key() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let key = underneath::onion::OnionKey::generate().unwrap();
    // Without its key, the address does not belong to the session, and Tor
    // is not started for it.
    let error = TcpListener::bind(&net, key.onion_addr(80))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AddrNotAvailable, "{error}");
    assert!(!session.is_started());
    let error = TcpListener::bind(&net, "example.onion:80")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
}

#[tokio::test]
async fn a_session_that_keeps_nothing_keeps_no_onion_key() {
    let (session, _) = session(Config::new("test"));
    let error = session.keep_onion_key("web").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
    let error = session.wipe_onion_key("web").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
}

#[tokio::test]
async fn a_listener_on_a_private_address_is_reachable_at_once() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    listener.reachable().await.unwrap();
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_handle_of_a_tasks_own_hears_only_its_own_calls() {
    let (session, everything) = session(Config::new("test"));
    let net = session.net();
    let mine = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&mine);
    let observed = net.observed(move |event| heard.lock().unwrap().push(event.clone()));

    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let open = listener.local_addr().unwrap();
    // A port nothing listens on: a test cannot bind it without privilege,
    // and the system never gives it out for another test's listener.
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();

    TcpStream::connect(&observed, open).await.unwrap();
    let error = TcpStream::connect(&observed, closed).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error}");
    // A call on another handle is not reported to this one.
    TcpStream::connect(&net, open).await.unwrap();

    let mine = mine.lock().unwrap().clone();
    assert_eq!(mine.len(), 3, "{mine:?}");
    assert!(matches!(
        &mine[0],
        Event::Exposed { exposure: Exposure::Loopback, to: Endpoint::Inet(to), .. } if *to == open
    ));
    assert!(matches!(&mine[1], Event::Exposed { to: Endpoint::Inet(to), .. } if *to == closed));
    match &mine[2] {
        Event::ConnectFailed { to, from, .. } => {
            assert_eq!(*to, closed);
            // Windows keeps no local address for a socket whose connection
            // failed, which the event allows: `from` is given only where
            // the system assigned one.
            if cfg!(windows) {
                assert!(from.is_none_or(|from| from.ip().is_loopback()), "{from:?}");
            } else {
                assert!(from.is_some_and(|from| from.ip().is_loopback()), "{from:?}");
            }
        }
        other => panic!("{other:?}"),
    }
    // The session's observer hears every call, including the listener's.
    assert_eq!(exposed(&everything).len(), 4);
    assert!(!session.is_started());
}

#[tokio::test]
async fn a_refusal_says_what_it_refused() {
    let (session, _) = session(Config::new("test").refuse(Exposure::Loopback));
    let net = session.net();
    let error = TcpStream::connect(&net, "127.0.0.1:9").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    let refused = underneath::Error::of(&error).unwrap();
    assert_eq!(
        refused.kind(),
        underneath::ErrorKind::Refused(Exposure::Loopback)
    );
    assert_eq!(
        refused.endpoint().map(ToString::to_string).as_deref(),
        Some("127.0.0.1:9")
    );
    // An error from the system is not a refusal by the gate.
    let other = std::io::Error::from(ErrorKind::PermissionDenied);
    assert!(underneath::Error::of(&other).is_none());
}

#[tokio::test]
async fn a_socket_bound_to_an_interface_leaves_by_it_or_fails() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4(&net).unwrap();
    let bound = underneath::local::bind_to_interface(&socket, std::num::NonZeroU32::new(1));
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        // Index 1 is loopback's on these systems.
        bound.unwrap();
        socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        // An index no interface has is an error, never an unbound socket.
        let socket = TcpSocket::new_v4(&net).unwrap();
        assert!(
            underneath::local::bind_to_interface(&socket, std::num::NonZeroU32::new(u32::MAX))
                .is_err()
        );
        // Removing the binding is always allowed.
        underneath::local::bind_to_interface(&socket, None).unwrap();
    } else if cfg!(windows) {
        assert_eq!(bound.unwrap_err().kind(), ErrorKind::Unsupported);
    }
    // A socket bound to an interface is configured, and carries no stream
    // through Tor.
    let socket = TcpSocket::new_v4(&net).unwrap();
    let _ = underneath::local::bind_to_interface(&socket, None);
    let error = socket
        .connect("192.0.2.1:80".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
}

#[tokio::test]
async fn a_socket_probes_and_opens_as_it_is_asked() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4(&net).unwrap();
    underneath::local::set_keepalive_probes(
        &socket,
        underneath::local::Keepalive::new(std::time::Duration::from_secs(30))
            .with_interval(std::time::Duration::from_secs(5))
            .with_retries(3),
    )
    .unwrap();
    // What is left unset keeps the system's default.
    underneath::local::set_keepalive_probes(
        &socket,
        underneath::local::Keepalive::new(std::time::Duration::from_secs(30)),
    )
    .unwrap();
    assert!(socket.keepalive().unwrap());
    socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    // A tuned socket cannot carry a stream through Tor.
    let socket = TcpSocket::new_v4(&net).unwrap();
    socket.set_nodelay(true).unwrap();
    let error = socket
        .connect("192.0.2.1:80".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        underneath::local::multipath_v4(&net).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert!(!session.is_started());
}

#[test]
fn what_connects_can_be_spawned() {
    fn spawnable<T: Send>(_: &T) {}
    let (session, _) = session(Config::new("test"));
    let net = session.net().observed(|_| {});
    let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
    spawnable(&TcpStream::connect(&net, address));
    spawnable(&TcpSocket::new_v4(&net).unwrap().connect(address));
    spawnable(&TcpListener::bind(&net, address));
    spawnable(&lookup_host(&net, "example.com:80"));
}

#[tokio::test]
async fn a_handle_refuses_more_than_its_session_never_less() {
    let (session, _) = session(Config::new("test").refuse(Exposure::LocalNetwork));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let open = listener.local_addr().unwrap();
    let strict = net.refusing(Exposure::Loopback);
    let error = TcpStream::connect(&strict, open).await.unwrap_err();
    assert_eq!(
        underneath::Error::of(&error).unwrap().kind(),
        underneath::ErrorKind::Refused(Exposure::Loopback)
    );
    // The handle also refuses what the session refuses.
    let error = TcpStream::connect(&strict, "10.0.0.1:9").await.unwrap_err();
    assert_eq!(
        underneath::Error::of(&error).unwrap().kind(),
        underneath::ErrorKind::Refused(Exposure::LocalNetwork)
    );
    // An observed handle made from it refuses the same; the session's other
    // handles do not.
    let observed = strict.observed(|_| {});
    assert!(TcpStream::connect(&observed, open).await.is_err());
    TcpStream::connect(&net, open).await.unwrap();
}

#[tokio::test]
async fn the_options_of_tors_circuits_leave_direct_connections_as_they_are() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    for handle in [
        net.isolated("some host"),
        net.with_ip_version(underneath::IpVersion::V6),
        net.exit_allowing(&[1024, 65535]),
        net.isolated("some host").sharing_exit(),
    ] {
        TcpStream::connect(&handle, address).await.unwrap();
        let found: Vec<SocketAddr> = lookup_host(&handle, address).await.unwrap().collect();
        assert_eq!(found, [address]);
    }
    assert!(!session.is_started());
}

#[tokio::test]
async fn an_application_name_that_names_no_folder_makes_no_session() {
    let error = Session::new(Config::new("../elsewhere").keep(Keep::Nothing)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(
        underneath::Error::of(&error).map(underneath::Error::kind),
        Some(underneath::ErrorKind::InvalidConfig)
    );
    // Nothing is kept under such a name, so there is nothing to purge.
    let error = underneath::purge("../elsewhere").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[tokio::test]
async fn a_strict_handle_reaches_nothing_but_through_tor() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let error = TcpStream::connect(&net.strict(), listener.local_addr().unwrap())
        .await
        .unwrap_err();
    assert_eq!(
        underneath::Error::of(&error).unwrap().kind(),
        underneath::ErrorKind::Refused(Exposure::Loopback)
    );
    TcpStream::connect(&net, listener.local_addr().unwrap())
        .await
        .unwrap();
    assert!(!session.is_started());
}

/// A pluggable transport is a program that reaches the network itself, so a
/// handle that refuses transports does not start a Tor client that would
/// run one.
#[tokio::test]
async fn a_handle_that_refuses_a_transport_starts_no_program() {
    let program = if cfg!(windows) {
        r"C:\Tor\lyrebird.exe"
    } else {
        "/usr/bin/lyrebird"
    };
    let transport = underneath::bridge::Transport::new(program, ["obfs4"]).unwrap();
    let (session, events) = session(Config::new("underneath-test").transport(transport));
    let net = session.net();
    for handle in [net.strict(), net.refusing(Exposure::Transport)] {
        let error = handle.start().await.unwrap_err();
        let why = underneath::Error::of(&error).unwrap();
        assert_eq!(
            why.kind(),
            underneath::ErrorKind::Refused(Exposure::Transport)
        );
        assert_eq!(
            why.endpoint(),
            Some(&Endpoint::Program(std::path::PathBuf::from(program)))
        );
        // A stream or a lookup through Tor would start it too.
        let error = TcpStream::connect(&handle, "93.184.215.14:80")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        let error = lookup_host(&handle, "example.com:80")
            .await
            .map(Iterator::count)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }
    assert!(!session.is_started());
    assert!(events.lock().unwrap().is_empty());
}

#[test]
fn strict_mode_refuses_every_exposure_there_is() {
    // Each exposure is listed once, with a distinct name.
    let mut names: Vec<String> = Exposure::ALL.iter().map(ToString::to_string).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), Exposure::ALL.len());
    assert!(Exposure::ALL.contains(&Exposure::Multipath));
    assert!(Exposure::Multipath.to_string().contains("Multipath TCP"));
    // A strict session, and a strict handle on a session that refuses
    // nothing, both refuse each kind of direct connection.
    let (strict, _) = session(Config::new("test").strict());
    let (open, _) = session(Config::new("test"));
    for net in [strict.net(), open.net().strict()] {
        for (to, exposure) in [
            ("127.0.0.1:9", Exposure::Loopback),
            ("10.0.0.1:9", Exposure::LocalNetwork),
        ] {
            let error = underneath::net::blocking::TcpStream::connect(&net, to).unwrap_err();
            assert_eq!(
                underneath::Error::of(&error).unwrap().kind(),
                underneath::ErrorKind::Refused(exposure)
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_unix_stream_splits_as_tokios_does() {
    let (one, mut two) = underneath::net::UnixStream::pair().unwrap();
    let (mut read, write) = one.into_split();
    {
        let (_, mut borrowed) = two.split();
        borrowed.write_all(b"ping").await.unwrap();
    }
    let mut got = [0; 4];
    read.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    // Halves of two streams do not join; those of one give it back.
    let (other_read, other_write) = two.into_split();
    let underneath::net::unix::ReuniteError(read, other_write) =
        read.reunite(other_write).unwrap_err();
    let mut one: underneath::net::UnixStream = read.reunite(write).unwrap();
    let mut two = other_read.reunite(other_write).unwrap();
    one.write_all(b"pong").await.unwrap();
    two.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"pong");
}

#[cfg(unix)]
#[tokio::test]
async fn a_unix_streams_halves_are_of_the_stream_and_its_write_half_shuts_down() {
    let (one, mut two) = underneath::net::UnixStream::pair().unwrap();
    let (read, write) = one.into_split();
    let held: &underneath::net::UnixStream = read.as_ref();
    assert!(std::ptr::eq(held, write.as_ref()));
    // Dropping the write half ends what the other end reads.
    drop(write);
    let mut rest = Vec::new();
    two.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, Vec::<u8>::new());
    // Forgetting it shuts nothing down.
    let (one, mut two) = underneath::net::UnixStream::pair().unwrap();
    let (read, write) = one.into_split();
    write.forget();
    read.as_ref().try_write(b"ping").unwrap();
    let mut got = [0; 4];
    two.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
}

#[cfg(unix)]
#[tokio::test]
async fn a_unix_socket_binds_and_connects_as_the_gate_admits() {
    use underneath::net::{UnixDatagram, UnixSocket};
    let dir = std::env::temp_dir().join(format!("underneath-socket-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("s");

    let (refusing, _) = session(Config::new("test").refuse(Exposure::UnixSocket));
    let socket = UnixSocket::new_stream(&refusing.net()).unwrap();
    assert_eq!(
        socket.bind(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(!path.exists());
    let socket = UnixSocket::new_stream(&refusing.net()).unwrap();
    assert_eq!(
        socket.connect(&path).await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );

    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let socket = UnixSocket::new_stream(&net).unwrap();
    socket.bind(&path).unwrap();
    let listener = socket.listen(16).unwrap();
    let accepting = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
    let stream = UnixSocket::new_stream(&net)
        .unwrap()
        .connect(&path)
        .await
        .unwrap();
    accepting.await.unwrap().unwrap();
    drop(stream);
    assert_eq!(
        exposed(&events),
        [Exposure::UnixSocket, Exposure::UnixSocket]
    );
    // A datagram socket made of one sends only where the gate admits.
    let datagram: UnixDatagram = UnixSocket::new_datagram(&net.strict())
        .unwrap()
        .datagram()
        .unwrap();
    assert_eq!(
        datagram.send_to(b"x", &path).await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(UnixSocket::new_stream(&net).unwrap().datagram().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn a_unix_datagram_socket_taken_in_is_admitted_by_where_it_sends() {
    let dir = std::env::temp_dir().join(format!("underneath-dgram-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let peer = dir.join("peer");
    let (made, _) = session(Config::new("test"));
    let _listening = underneath::net::UnixDatagram::bind(&made.net(), &peer).unwrap();
    let connected = underneath::net::UnixDatagram::unbound(&made.net()).unwrap();
    connected.connect(&peer).unwrap();
    let connected = connected.into_std().unwrap();
    let (session, events) = session(Config::new("test"));
    let _taken = underneath::net::UnixDatagram::from_std(&session.net(), connected).unwrap();
    let told = events.lock().unwrap().clone();
    assert!(
        told.iter().any(|event| matches!(
            event,
            Event::Exposed { to: Endpoint::Unix(path), .. } if *path == peer
        )),
        "{told:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_named_pipe_is_an_exposure_strict_mode_refuses() {
    assert!(Exposure::ALL.contains(&Exposure::NamedPipe));
    assert_eq!(Exposure::NamedPipe.to_string(), "a named pipe");
    assert_eq!(
        Endpoint::NamedPipe(r"\\.\pipe\name".to_owned()).to_string(),
        r"\\.\pipe\name"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn a_named_pipe_of_this_machine_alone_is_opened_as_the_gate_admits() {
    use underneath::net::windows::named_pipe::{ClientOptions, ServerOptions};

    let name = format!(r"\\.\pipe\underneath-test-{}", std::process::id());
    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let server = ServerOptions::new().create(&net, &name).unwrap();
    let connecting = tokio::spawn(async move {
        server.connect().await.unwrap();
        server
    });
    let mut client = ClientOptions::new().open(&net, &name).unwrap();
    let mut server = connecting.await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut got = [0; 4];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    assert_eq!(exposed(&events), [Exposure::NamedPipe, Exposure::NamedPipe]);

    for remote in [r"\\server\pipe\name", r"\\localhost\pipe\name"] {
        assert_eq!(
            ClientOptions::new().open(&net, remote).unwrap_err().kind(),
            ErrorKind::Unsupported,
            "{remote}"
        );
    }
    assert_eq!(
        ClientOptions::new()
            .open(&net, r"\\.\pipe\..\UNC\server\share")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    let (strict, _) = crate::session(Config::new("test").strict());
    let error = ClientOptions::new().open(&strict.net(), &name).unwrap_err();
    assert_eq!(
        underneath::Error::of(&error).unwrap().kind(),
        underneath::ErrorKind::Refused(Exposure::NamedPipe)
    );
    assert!(!session.is_started());
}

#[cfg(windows)]
#[tokio::test]
async fn a_pipe_admits_only_the_accounts_it_names_and_says_who_connected() {
    use underneath::net::windows::named_pipe::{Account, ClientOptions, ServerOptions};

    let name = format!(r"\\.\pipe\underneath-admit-{}", std::process::id());
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let me = Account::of_this_process().unwrap();
    assert!(me.sid().starts_with("S-1-"), "{me}");
    // Another account named: this process is still admitted, as the owner.
    let other = Account::parse("S-1-5-21-1-2-3-1001").unwrap();
    let server = ServerOptions::new()
        .admit(other.clone())
        .admit(other)
        .create(&net, &name)
        .unwrap();
    let connecting = tokio::spawn(async move {
        server.connect().await.unwrap();
        server
    });
    let mut client = ClientOptions::new().open(&net, &name).unwrap();
    let mut server = connecting.await.unwrap();
    assert_eq!(server.client_account().unwrap(), me);
    client.write_all(b"ping").await.unwrap();
    let mut got = [0; 4];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");

    // A name, text that would add to the list, and too many accounts.
    for refused in ["Everyone", "WD", "S-1-5-18)(A;;GA;;;WD", "", "S-1-1-0 "] {
        assert_eq!(
            Account::parse(refused).unwrap_err().kind(),
            ErrorKind::InvalidInput,
            "{refused}"
        );
    }
    let mut many = ServerOptions::new();
    for number in 0..65 {
        many.admit(Account::parse(&format!("S-1-5-21-1-2-3-{}", 2000 + number)).unwrap());
    }
    let crowded = format!(r"\\.\pipe\underneath-crowded-{}", std::process::id());
    assert_eq!(
        many.create(&net, &crowded).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_fifo_is_opened_as_the_gate_admits_and_refused_in_strict_mode() {
    use underneath::net::unix::pipe::OpenOptions;

    let dir = std::env::temp_dir().join(format!("underneath-fifo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fifo");
    // The system's `mkfifo` makes a FIFO without unsafe code.
    let made = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(made.success());

    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let mut receiver = OpenOptions::new().open_receiver(&net, &path).unwrap();
    let mut sender = OpenOptions::new().open_sender(&net, &path).unwrap();
    sender.write_all(b"through a fifo").await.unwrap();
    // The length is known: macOS does not report the end of a FIFO's data
    // to a reader that waits for it.
    let mut read = [0; 14];
    receiver.read_exact(&mut read).await.unwrap();
    assert_eq!(&read, b"through a fifo");
    assert_eq!(exposed(&events), [Exposure::NamedPipe, Exposure::NamedPipe]);
    assert!(events.lock().unwrap().iter().any(|event| matches!(
        event,
        Event::Exposed { to: Endpoint::Fifo(to), .. } if *to == path
    )));
    assert_eq!(
        Endpoint::Fifo(path.clone()).to_string(),
        path.display().to_string()
    );

    let (strict, _) = crate::session(Config::new("test").strict());
    for error in [
        OpenOptions::new()
            .open_receiver(&strict.net(), &path)
            .unwrap_err(),
        OpenOptions::new()
            .unchecked(true)
            .open_sender(&session.net().strict(), &path)
            .unwrap_err(),
    ] {
        assert_eq!(
            underneath::Error::of(&error).unwrap().kind(),
            underneath::ErrorKind::Refused(Exposure::NamedPipe)
        );
    }
    assert!(!session.is_started());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn a_socket_is_never_taken_in_as_a_pipe() {
    use underneath::net::unix::pipe::{Receiver, Sender};

    for unchecked in [false, true] {
        let (one, two) = underneath::net::UnixStream::pair().unwrap();
        let (one, two) = (one.into_std().unwrap(), two.into_std().unwrap());
        let error = if unchecked {
            Receiver::from_owned_fd_unchecked(one.into()).unwrap_err()
        } else {
            Receiver::from_owned_fd(one.into()).unwrap_err()
        };
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
        let error = if unchecked {
            Sender::from_owned_fd_unchecked(two.into()).unwrap_err()
        } else {
            Sender::from_owned_fd(two.into()).unwrap_err()
        };
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
    }

    // A pipe end given back as a descriptor is taken in again.
    let (sender, receiver) = underneath::net::unix::pipe::pipe().unwrap();
    let mut sender = Sender::from_owned_fd(sender.into_nonblocking_fd().unwrap()).unwrap();
    let mut receiver = Receiver::from_owned_fd(receiver.into_nonblocking_fd().unwrap()).unwrap();
    sender.write_all(b"again").await.unwrap();
    drop(sender);
    let mut read = String::new();
    receiver.read_to_string(&mut read).await.unwrap();
    assert_eq!(read, "again");
}

#[tokio::test]
async fn multipath_tcp_is_an_exposure_of_its_own_that_strict_mode_refuses() {
    assert!(Exposure::ALL.contains(&Exposure::Multipath));
    let (open, events) = session(Config::new("test"));
    let net = open.net();
    // A session or handle refuses it before any socket is made, on every
    // system, including those where none could be made.
    let (strict, _) = session(Config::new("test").strict());
    for refusing in [
        strict.net(),
        net.strict(),
        net.refusing(Exposure::Multipath),
    ] {
        for refused in [
            underneath::local::multipath_v4(&refusing).unwrap_err(),
            underneath::local::multipath_v6(&refusing).unwrap_err(),
        ] {
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{refused}");
            assert_eq!(
                underneath::Error::of(&refused).unwrap().kind(),
                underneath::ErrorKind::Refused(Exposure::Multipath)
            );
        }
    }
    // A handle that refuses only the local network does not refuse it.
    let made = underneath::local::multipath_v4(&net.refusing(Exposure::LocalNetwork));
    // Reported only where a socket was made: on Linux, with a kernel that
    // supports Multipath TCP.
    let told = exposed(&events).contains(&Exposure::Multipath);
    assert_eq!(told, made.is_ok());
    #[cfg(not(target_os = "linux"))]
    assert_eq!(made.unwrap_err().kind(), ErrorKind::Unsupported);
    assert!(!open.is_started());
}

#[tokio::test]
async fn a_blocking_socket_of_the_applications_is_taken_in_and_does_not_block() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    // Blocking sockets, as the standard library makes them.
    let listener = TcpListener::bind(&net, "127.0.0.1:0")
        .await
        .unwrap()
        .into_std()
        .unwrap();
    listener.set_nonblocking(false).unwrap();
    let address = listener.local_addr().unwrap();
    let listener = TcpListener::from_std(&net, listener).unwrap();
    let stream = TcpStream::connect(&net, address)
        .await
        .unwrap()
        .into_std()
        .unwrap();
    stream.set_nonblocking(false).unwrap();
    let mut stream = TcpStream::from_std(&net, stream).unwrap();
    // There is nothing to read and no second connection to accept, so each
    // wait yields to the timer on this single thread.
    let waiting = std::time::Duration::from_millis(50);
    assert!(
        tokio::time::timeout(waiting, stream.read_u8())
            .await
            .is_err()
    );
    let (mut accepted, _) = listener.accept().await.unwrap();
    assert!(
        tokio::time::timeout(waiting, listener.accept())
            .await
            .is_err()
    );
    accepted.write_all(b"k").await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'k');

    let datagrams = UdpSocket::bind(&net, "127.0.0.1:0")
        .await
        .unwrap()
        .into_std()
        .unwrap();
    datagrams.set_nonblocking(false).unwrap();
    let datagrams = UdpSocket::from_std(&net, datagrams).unwrap();
    assert!(
        tokio::time::timeout(waiting, datagrams.recv_from(&mut [0; 8]))
            .await
            .is_err()
    );

    let made = TcpStream::connect(&net, address)
        .await
        .unwrap()
        .into_std()
        .unwrap();
    made.set_nonblocking(false).unwrap();
    let _socket = TcpSocket::from_std_stream(&net, made);

    #[cfg(unix)]
    {
        use underneath::net::{UnixDatagram, UnixStream};
        let (one, _two) = UnixStream::pair().unwrap();
        let one = one.into_std().unwrap();
        one.set_nonblocking(false).unwrap();
        let mut one = UnixStream::from_std(&net, one).unwrap();
        assert!(tokio::time::timeout(waiting, one.read_u8()).await.is_err());
        let (one, _two) = UnixDatagram::pair().unwrap();
        let one = one.into_std().unwrap();
        one.set_nonblocking(false).unwrap();
        let one = UnixDatagram::from_std(&net, one).unwrap();
        assert!(
            tokio::time::timeout(waiting, one.recv(&mut [0; 8]))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn each_task_that_waits_on_a_listener_takes_a_connection() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = Arc::new(TcpListener::bind(&net, "127.0.0.1:0").await.unwrap());
    let address = listener.local_addr().unwrap();
    // Two tasks wait, and each keeps the connection it accepts.
    let waiting: Vec<_> = (0..2)
        .map(|_| {
            let listener = Arc::clone(&listener);
            tokio::spawn(async move { listener.accept().await.map(|(stream, _)| stream) })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let _first = TcpStream::connect(&net, address).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let _second = TcpStream::connect(&net, address).await.unwrap();
    for task in waiting {
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("each task was woken for a connection")
            .unwrap()
            .unwrap();
    }
}

#[test]
fn outside_a_runtime_a_socket_of_the_async_types_is_an_error_and_no_panic() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let made = std::thread::spawn(move || {
        #[cfg(unix)]
        assert!(underneath::net::UnixStream::pair().is_err());
        let socket = TcpSocket::new_v4(&net).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket.listen(8).map(|_| ())
    })
    .join()
    .expect("no panic");
    assert!(made.is_err());
}

#[test]
fn a_blocking_datagram_socket_keeps_the_timeout_it_was_given() {
    use underneath::net::blocking;
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let socket = blocking::UdpSocket::bind(&net, "127.0.0.1:0").unwrap();
    assert_eq!(socket.read_timeout().unwrap(), None);
    let limit = std::time::Duration::from_millis(50);
    socket.set_read_timeout(Some(limit)).unwrap();
    assert_eq!(socket.read_timeout().unwrap(), Some(limit));
    assert_eq!(
        socket.try_clone().unwrap().read_timeout().unwrap(),
        Some(limit)
    );
    let started = std::time::Instant::now();
    let timed = socket.recv_from(&mut [0; 8]).unwrap_err();
    assert!(
        matches!(timed.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "{timed}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(
        socket
            .set_read_timeout(Some(std::time::Duration::ZERO))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(socket.read_timeout().unwrap(), Some(limit));
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        socket.recv_from(&mut [0; 8]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn every_form_of_sending_a_datagram_refuses_the_public_and_everyone() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let socket = UdpSocket::bind(&net, "127.0.0.1:0").await.unwrap();
    for nowhere in [
        "192.0.2.1:9",
        "255.255.255.255:9",
        "224.0.0.251:5353",
        "[ff02::fb]:5353",
    ] {
        let target: SocketAddr = nowhere.parse().unwrap();
        let polled = std::future::poll_fn(|cx| socket.poll_send_to(cx, b"x", target)).await;
        let error = polled.unwrap_err();
        assert!(
            matches!(
                error.kind(),
                ErrorKind::Unsupported | ErrorKind::InvalidInput
            ),
            "{nowhere}: {error}"
        );
        assert_eq!(
            socket.try_send_to(b"x", target).unwrap_err().kind(),
            error.kind(),
            "{nowhere}"
        );
    }
    assert!(!session.is_started());
}

#[cfg(unix)]
#[tokio::test]
async fn a_socket_of_a_pair_sends_only_to_its_other_end() {
    use underneath::net::UnixDatagram;

    let scratch = std::env::temp_dir().join(format!("underneath-pair-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir(&scratch).unwrap();
    let path = scratch.join("elsewhere.sock");
    let (one, two) = UnixDatagram::pair().unwrap();
    for error in [
        one.send_to(b"x", &path).await.unwrap_err(),
        one.try_send_to(b"x", &path).unwrap_err(),
        std::future::poll_fn(|cx| one.poll_send_to(cx, b"x", &path))
            .await
            .unwrap_err(),
        one.connect(&path).unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}");
    }
    // Its other end it reaches.
    one.send(b"pair").await.unwrap();
    let mut buf = [0; 8];
    let read = two.recv(&mut buf).await.unwrap();
    assert_eq!(&buf[..read], b"pair");
    // A socket of a strict handle sends to no path, by any form.
    let (session, _) = session(Config::new("test"));
    let strict = session.net().strict();
    let socket = UnixDatagram::unbound(&strict).unwrap();
    for error in [
        socket.try_send_to(b"x", &path).unwrap_err(),
        std::future::poll_fn(|cx| socket.poll_send_to(cx, b"x", &path))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}");
    }
    let _ = std::fs::remove_dir_all(&scratch);
}

/// A socket's descriptor can be opened by a path, such as `/dev/fd/N`,
/// and so reach a pipe's constructors by path, which tokio checks only
/// when it is not told to skip its check.
#[cfg(unix)]
#[tokio::test]
async fn a_socket_opened_by_its_path_is_never_taken_in_as_a_pipe() {
    use std::os::fd::AsRawFd as _;
    use underneath::net::unix::pipe::OpenOptions;

    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let (one, two) = underneath::net::UnixStream::pair().unwrap();
    let (one, two) = (one.into_std().unwrap(), two.into_std().unwrap());
    for unchecked in [false, true] {
        let read = format!("/dev/fd/{}", one.as_raw_fd());
        let write = format!("/dev/fd/{}", two.as_raw_fd());
        let mut options = OpenOptions::new();
        options.unchecked(unchecked);
        if let Err(error) = options.open_receiver(&net, &read) {
            assert_ne!(error.kind(), ErrorKind::NotFound, "{read}: {error}");
        } else {
            panic!("a socket was taken in as a pipe's reading end");
        }
        if let Err(error) = options.open_sender(&net, &write) {
            assert_ne!(error.kind(), ErrorKind::NotFound, "{write}: {error}");
        } else {
            panic!("a socket was taken in as a pipe's writing end");
        }
    }
}

#[test]
fn a_configuration_shows_no_secret_it_holds() {
    let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
    let bridge: underneath::bridge::Bridge = format!("obfs4 192.0.2.7:443 {fingerprint} cert=abc")
        .parse()
        .unwrap();
    let onion = underneath::onion::OnionKey::generate().unwrap();
    let client = underneath::onion::ClientKey::generate(onion.address()).unwrap();
    let config = Config::new("test")
        .bridge(bridge)
        .client_key(client)
        .onion_key(onion);
    let shown = format!("{config:?}");
    for secret in ["192.0.2.7", fingerprint, "cert=abc"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

#[tokio::test]
async fn a_handle_observed_twice_tells_both_observers_in_order() {
    let (session, _) = session(Config::new("test"));
    let order = Arc::new(Mutex::new(Vec::new()));
    let (first, second) = (Arc::clone(&order), Arc::clone(&order));
    let net = session
        .net()
        .observed(move |event| {
            if matches!(event, Event::Exposed { .. }) {
                first.lock().unwrap().push("earlier");
            }
        })
        .observed(move |event| {
            if matches!(event, Event::Exposed { .. }) {
                second.lock().unwrap().push("later");
            }
        });
    let _listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    assert_eq!(*order.lock().unwrap(), ["earlier", "later"]);
}

/// An abstract name, which only Linux and Android have, is a Unix socket
/// the gate admits and reports by its name, and strict mode refuses.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_abstract_unix_name_goes_through_the_gate() {
    use std::os::linux::net::SocketAddrExt as _;
    use underneath::net::{UnixListener, UnixStream};

    let (session, events) = session(Config::new("test"));
    let net = session.net();
    let name = format!("underneath-test-{}", std::process::id());
    let address = std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap();
    let address = underneath::net::unix::SocketAddr::from(address);
    let listener = UnixListener::bind_addr(&net, &address).unwrap();
    let (client, accepted) =
        tokio::join!(UnixStream::connect_addr(&net, &address), listener.accept());
    let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
    client.write_all(b"abstract").await.unwrap();
    drop(client);
    let mut got = String::new();
    server.read_to_string(&mut got).await.unwrap();
    assert_eq!(got, "abstract");
    let named = Endpoint::Abstract(name.as_bytes().to_vec());
    let reported: Vec<Endpoint> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            Event::Exposed { to, .. } => Some(to.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(reported, [named.clone(), named]);
    assert_eq!(exposed(&events), [Exposure::UnixSocket; 2]);
    let strict = net.strict();
    assert_eq!(
        UnixStream::connect_addr(&strict, &address)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
}

/// A lookup by address takes the application's names first, in the same
/// order as a lookup by name, and never sends an address of this machine or
/// its network to an exit relay.
#[tokio::test]
async fn an_address_is_named_by_the_application_first_and_a_private_one_by_no_one_else() {
    use std::net::IpAddr;

    use underneath::names::{Source, blocking, lookup_addr, lookup_addr_known};

    let dir = std::env::temp_dir().join(format!("underneath-reverse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let hosts = dir.join("hosts");
    std::fs::write(
        &hosts,
        "10.1.2.3 nas.example.net\n10.1.2.3 Files.Example.Net. nas.example.net\n10.9.9.9 other.example.net\n\
         10.5.5.5 * good.example.net\n10.6.6.6 *\n",
    )
    .unwrap();
    let book: IpAddr = "10.4.4.4".parse().unwrap();
    let (session, _) = session(
        Config::new("test")
            .resolve("printer.example.net", [book])
            .resolve("scanner.example.net", [book])
            .hosts_file(&hosts),
    );
    let net = session.net();

    let found = lookup_addr(&net, "127.0.0.1".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(found.source(), Source::Localhost);
    assert_eq!(found.names(), ["localhost"]);
    let found = lookup_addr(&net, "::1".parse().unwrap()).await.unwrap();
    assert_eq!(found.names(), ["localhost"]);
    // An IPv4-mapped address is the IPv4 address.
    let found = lookup_addr(&net, "::ffff:127.0.0.1".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(found.names(), ["localhost"]);

    let found = lookup_addr(&net, book).await.unwrap();
    assert_eq!(found.source(), Source::AddressBook);
    assert_eq!(
        found.names(),
        ["printer.example.net", "scanner.example.net"]
    );

    let found = lookup_addr(&net, "10.1.2.3".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(found.source(), Source::HostsFile);
    // In the file's order, each name once: the first name on the first
    // line is the canonical one.
    assert_eq!(found.names(), ["nas.example.net", "files.example.net"]);
    assert_eq!(
        blocking::lookup_addr(&net, "10.1.2.3".parse().unwrap()).unwrap(),
        found
    );
    assert_eq!(
        lookup_addr_known(&net, "::ffff:10.1.2.3".parse().unwrap())
            .unwrap()
            .unwrap(),
        found
    );
    // A word that is not a host name is left out.
    let found = lookup_addr(&net, "10.5.5.5".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(found.names(), ["good.example.net"]);

    // A private address that nothing names is answered by no one.
    // Nor is one that the client would refuse to look up, such as one of
    // the shared address space (RFC 6598), or one whose every name was
    // left out.
    for unnamed in [
        "10.200.0.1",
        "192.168.1.1",
        "fd00::1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:100.64.0.1",
        "10.6.6.6",
    ] {
        let address: IpAddr = unnamed.parse().unwrap();
        let error = lookup_addr(&net, address).await.unwrap_err();
        assert_eq!(
            underneath::Error::of(&error).map(underneath::Error::kind),
            Some(underneath::ErrorKind::NameNotFound),
            "{unnamed}"
        );
        assert!(lookup_addr_known(&net, address).is_err(), "{unnamed}");
    }
    // Only a public address is left for Tor, and nothing asked it yet.
    assert!(
        lookup_addr_known(&net, "192.0.2.1".parse().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(!session.is_started());

    // A handle that skips the hosts file does not read it for addresses
    // either.
    let skipping = net.without_hosts_file();
    assert!(
        lookup_addr(&skipping, "10.1.2.3".parse().unwrap())
            .await
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stream handed over as a socket of the system's own carries what the
/// stream carries, both ways, and the far end's end reaches the
/// application. On Unix the application may shut down its writing side and
/// still read the answer; on Windows, where a loopback pair cannot tell a
/// half-close from a close, the end of its input ends the stream, so it
/// reads before it closes.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_carries_both_ways_through_a_system_socket() {
    use std::io::{Read as _, Write as _};

    const ASKED: &[u8] = b"through the system socket";

    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stream = TcpStream::connect(&net, address).await.unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();
    let mut socket = underneath::io::system_socket(stream).unwrap();

    let written = tokio::task::spawn_blocking(move || {
        socket.write_all(ASKED).unwrap();
        #[cfg(unix)]
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        socket.read_to_string(&mut answer).unwrap();
        answer
    });
    let mut asked = vec![0; ASKED.len()];
    accepted.read_exact(&mut asked).await.unwrap();
    assert_eq!(asked, ASKED);
    accepted.write_all(b"and back").await.unwrap();
    accepted.shutdown().await.unwrap();
    assert_eq!(written.await.unwrap(), "and back");
}

/// Circuit addresses are an onion listener's alone: a listener on a private
/// address ignores the setting, and says so, in both forms.
#[tokio::test(flavor = "multi_thread")]
async fn a_listener_on_a_private_address_reports_no_circuits() {
    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    listener.set_circuit_addresses(true);
    assert!(!listener.circuit_addresses());
    let blocking = tokio::task::spawn_blocking(move || {
        let listener = underneath::net::blocking::TcpListener::bind(&net, "127.0.0.1:0").unwrap();
        listener.set_circuit_addresses(true);
        listener.circuit_addresses()
    });
    assert!(!blocking.await.unwrap());
}

/// When the application closes its system socket and the far end stays
/// silent, the stream is closed within a bounded time.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_system_socket_closes_its_stream() {
    use tokio::io::AsyncReadExt as _;

    let (session, _) = session(Config::new("test"));
    let net = session.net();
    let listener = TcpListener::bind(&net, "127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stream = TcpStream::connect(&net, address).await.unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();
    drop(underneath::io::system_socket(stream).unwrap());
    let mut byte = [0; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(10), accepted.read(&mut byte))
        .await
        .expect("the stream stayed open")
        .unwrap();
    assert_eq!(read, 0);
}

/// What the options for a host can get wrong is a mistake in the
/// configuration, found before anything starts.
#[test]
fn the_options_for_a_host_refuse_what_they_cannot_use() {
    let invalid = |config: Config| {
        let error = Session::new(config).unwrap_err();
        assert_eq!(
            underneath::Error::of(&error).map(underneath::Error::kind),
            Some(underneath::ErrorKind::InvalidConfig),
            "{error}"
        );
    };
    invalid(Config::new("test").identity(vec![1; 15]));
    invalid(Config::new("test").identity(vec![1; 1025]));
    invalid(Config::new("test").working_folder("relative/work"));
    // A path that is absolute on the system the test runs on, so that the
    // transport itself is valid and only the sandbox refuses it.
    let program = if cfg!(windows) {
        r"C:\Tor\obfs4proxy.exe"
    } else {
        "/usr/bin/obfs4proxy"
    };
    let transport = underneath::bridge::Transport::new(program, ["obfs4"]).unwrap();
    invalid(Config::new("test").sandboxed().transport(transport));
    // The shortest and longest identities are taken.
    for length in [16, 1024] {
        assert!(Session::new(Config::new("test").identity(vec![1; length])).is_ok());
    }
    // The identity is never shown.
    let shown = format!(
        "{:?}",
        Config::new("test").identity(b"a secret of the host".to_vec())
    );
    assert!(!shown.contains("secret"), "{shown}");
}

/// An onion key kept for an identity the application gives opens wherever
/// its folder is copied, for that identity and application, and for no
/// other identity. Keeping a key reaches no network.
#[test]
fn a_kept_onion_key_opens_for_its_identity_wherever_it_is_copied() {
    let scratch = std::env::temp_dir().join(format!("underneath-kept-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    let (here, there) = (scratch.join("here"), scratch.join("there"));
    let identity = b"a secret the host keeps for this app".to_vec();
    let session = |base: &std::path::Path, identity: &[u8]| {
        Session::new(
            Config::new("myapp")
                .state_folder(base)
                .identity(identity.to_vec()),
        )
        .unwrap()
    };
    let key = session(&here, &identity).keep_onion_key("web").unwrap();
    assert_eq!(
        session(&here, &identity)
            .keep_onion_key("web")
            .unwrap()
            .address(),
        key.address()
    );

    // The folder copied elsewhere, as to another machine.
    std::fs::create_dir_all(&there).unwrap();
    let (from, to) = (here.join("myapp"), there.join("myapp"));
    std::fs::create_dir(&to).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for entry in std::fs::read_dir(&from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    let copied = std::fs::read(to.join("onion-keys")).unwrap();
    assert_eq!(
        session(&there, &identity)
            .keep_onion_key("web")
            .unwrap()
            .address(),
        key.address()
    );

    // Another identity cannot read it, and leaves it as it is.
    let error = session(&there, b"another secret of another host")
        .keep_onion_key("web")
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
    assert_eq!(std::fs::read(to.join("onion-keys")).unwrap(), copied);

    underneath::purge_in(&here, "myapp").unwrap();
    underneath::purge_in(&there, "myapp").unwrap();
    assert!(!from.exists() && !to.exists());
    let _ = std::fs::remove_dir_all(&scratch);
}

/// An application's name is folded to lower case, so names that differ
/// only in case are one application on every system, whatever its file
/// system does with case.
#[test]
fn names_that_differ_only_in_case_are_one_application() {
    let base = std::env::temp_dir().join(format!("underneath-case-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    let keep = |name: &str| {
        let session = Session::new(Config::new(name).state_folder(&base)).unwrap();
        session
            .keep_onion_key("service")
            .unwrap()
            .address()
            .to_owned()
    };
    let first = keep("MyApp");
    assert_eq!(keep("myapp"), first);
    assert_eq!(keep("MYAPP"), first);
    assert!(base.join("myapp").is_dir());
    assert!(!base.join("MyApp").exists() || cfg!(any(target_os = "macos", windows)));
    underneath::purge_in(&base, "MyApp").unwrap();
    assert!(!base.join("myapp").exists());
    let _ = std::fs::remove_dir_all(&base);
}

/// An interface is found by its name without a socket, and a name no
/// interface can have is refused before anything is asked.
#[test]
fn an_interface_is_found_by_its_name_and_a_bad_name_is_refused() {
    use underneath::local::interface_index;
    let loopback = if cfg!(windows) {
        "Loopback Pseudo-Interface 1"
    } else if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };
    // Wine, which the MinGW check runs the Windows tests under, gives its
    // loopback interface no alias; Windows itself does.
    let under_wine = std::env::var_os("UNDERNEATH_UNDER_WINE").is_some();
    if cfg!(any(windows, target_os = "linux", target_vendor = "apple")) && !under_wine {
        assert!(interface_index(loopback).unwrap() > 0);
    }
    if cfg!(any(windows, target_os = "linux", target_vendor = "apple")) {
        let missing = interface_index("no-such-if").unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
    }
    let long = "x".repeat(128 * 1024);
    for refused in ["", "a\0b", long.as_str()] {
        let error = interface_index(refused).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{refused:.20}");
    }
    if cfg!(unix) {
        for refused in [".", "..", "../lo", "sixteen-bytes-xx"] {
            let error = interface_index(refused).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{refused}");
        }
    }
}

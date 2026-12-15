//! The same code, compiled against `std::net` and against
//! `underneath::net::blocking`.
//!
//! `mirror!` expands one body twice: once with `std::net` and once with
//! `underneath::net::blocking`. The only difference between the two
//! expansions is how a constructor is called: `plain!` calls it with its own
//! arguments, as the standard library has it, and `with_handle!` puts the
//! session's handle first, as the crate has it. Every other line is the
//! same text.
//!
//! The body uses every stable public item of `std::net`, the way a program
//! would: every type and every method of each, with arguments of the exact
//! types the standard library takes and each result bound to the exact
//! type it returns, each `io::Result` taken apart with `?`; `incoming()` as
//! an iterator; every address form `ToSocketAddrs` accepts, and its
//! `to_socket_addrs`; the address types, which must be the standard
//! library's own; the traits each type implements (`Read` and `Write` for
//! a stream and for a reference to one, `Debug`, `Send` and `Sync`,
//! `Iterator` and `FusedIterator` for `Incoming`, and the descriptor traits
//! of `UdpSocket` on Unix); and the deprecated `only_v6` and `set_only_v6`
//! of `TcpListener`, each under `expect(deprecated)`, so that a method
//! deprecated on only one side fails too.
//!
//! The body follows the standard library's documentation of the release in
//! `rust-toolchain.toml`, checked against that release's compiler. Left out as unstable there: `TcpStream::set_linger` and
//! `linger` (`tcp_linger`), `TcpStream::set_keepalive` and `keepalive`
//! (`tcp_keepalive`), `TcpListener::into_incoming` and `IntoIncoming`
//! (`tcplistener_into_incoming`), `Ipv6MulticastScope` and the unstable
//! methods of the address types (`ip`), and `hostname` (`gethostname`).
//!
//! The body is a compile check: the functions that make sockets are built
//! and never run, except `echo`, which sends a few bytes over loopback on each side.
//!
//! When the crate renames an item, changes the type of an argument or of a
//! result, drops a trait implementation, or moves an item to another path,
//! the expansion for `underneath::net::blocking` fails to compile, and this
//! test with it. What the crate must lack by design (the descriptor traits of
//! `TcpStream` and `TcpListener`, and making any type from a descriptor) is
//! not used here.

use std::sync::LazyLock;

use underneath::{Config, Keep, Net, Session};

/// The handle of a session that keeps nothing, for the crate's expansion.
static NET: LazyLock<Net> = LazyLock::new(|| {
    Session::new(Config::new("mirror").keep(Keep::Nothing))
        .unwrap()
        .net()
});

/// Calls a constructor with its own arguments, as the standard library has
/// it.
macro_rules! plain {
    ($($path:ident)::+ ($($arg:expr),* $(,)?)) => {
        $($path)::+($($arg),*)
    };
    ($receiver:ident . $method:ident ($($arg:expr),* $(,)?)) => {
        $receiver.$method($($arg),*)
    };
}

/// Calls a constructor with the session's handle first, as the crate has
/// it.
macro_rules! with_handle {
    ($($path:ident)::+ ($($arg:expr),* $(,)?)) => {
        $($path)::+(&crate::NET, $($arg),*)
    };
    ($receiver:ident . $method:ident ($($arg:expr),* $(,)?)) => {
        $receiver.$method(&crate::NET, $($arg),*)
    };
}

/// Expands the body, with `net` standing for `$net` and `$new!` calling
/// each constructor.
macro_rules! mirror {
    ($($net:ident)::+, $new:ident) => {
        use std::fmt::Debug;
        use std::io::{self, Read, Write};
        use std::iter::FusedIterator;
        use std::time::Duration;

        use $($net)::+ as net;
        use net::ToSocketAddrs as _;

        fn is_debug<T: Debug>() {}
        fn is_send_sync<T: Send + Sync>() {}
        fn is_read_write<T: Read + Write>() {}
        fn is_incoming<'a, T: Iterator<Item = io::Result<net::TcpStream>> + FusedIterator + Debug + 'a>(_: T) {}
        fn is_addresses<T: net::ToSocketAddrs>(_: T) {}
        fn is_addresses_unsized<T: net::ToSocketAddrs + ?Sized>() {}
        fn is_iterator_of_addresses(_: impl Iterator<Item = net::SocketAddr>) {}

        /// Sends a few bytes over loopback and returns what came back.
        pub(crate) fn echo() -> io::Result<Vec<u8>> {
            let listener: net::TcpListener = $new!(net::TcpListener::bind("127.0.0.1:0"))?;
            let address: net::SocketAddr = listener.local_addr()?;
            let mut client: net::TcpStream = $new!(net::TcpStream::connect(address))?;
            let (mut server, peer): (net::TcpStream, net::SocketAddr) = listener.accept()?;
            assert_eq!(peer, client.local_addr()?);
            client.write_all(b"mirror")?;
            let mut read = [0; 6];
            server.read_exact(&mut read)?;
            server.write_all(&read)?;
            drop(server);
            let mut back = Vec::new();
            client.read_to_end(&mut back)?;
            Ok(back)
        }

        pub(crate) fn traits() {
            is_debug::<net::TcpListener>();
            is_debug::<net::TcpStream>();
            is_debug::<net::UdpSocket>();
            is_debug::<net::Incoming<'static>>();
            is_send_sync::<net::TcpListener>();
            is_send_sync::<net::TcpStream>();
            is_send_sync::<net::UdpSocket>();
            is_send_sync::<net::Incoming<'static>>();
            is_read_write::<net::TcpStream>();
            is_read_write::<&net::TcpStream>();
            #[cfg(unix)]
            {
                use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
                fn is_fd<T: AsFd + AsRawFd + IntoRawFd>() {}
                is_fd::<net::UdpSocket>();
            }
        }

        /// The address types are the standard library's own.
        pub(crate) fn values() -> Result<(), net::AddrParseError> {
            let v4: std::net::Ipv4Addr = net::Ipv4Addr::LOCALHOST;
            let v6: std::net::Ipv6Addr = net::Ipv6Addr::LOCALHOST;
            let ip: std::net::IpAddr = net::IpAddr::V4(v4);
            let _: std::net::SocketAddr = net::SocketAddr::new(ip, 80);
            let _: std::net::SocketAddrV4 = net::SocketAddrV4::new(v4, 80);
            let _: std::net::SocketAddrV6 = net::SocketAddrV6::new(v6, 80, 0, 0);
            let _: std::net::Shutdown = net::Shutdown::Both;
            let _: net::IpAddr = "::1".parse()?;
            let error: std::net::AddrParseError = "x".parse::<net::IpAddr>().unwrap_err();
            let _: net::AddrParseError = error;
            Ok(())
        }

        pub(crate) fn addresses() {
            let v4 = net::Ipv4Addr::LOCALHOST;
            let v6 = net::Ipv6Addr::LOCALHOST;
            let address = net::SocketAddr::new(net::IpAddr::V4(v4), 80);
            let list = [address];
            is_addresses(address);
            is_addresses(net::SocketAddrV4::new(v4, 80));
            is_addresses(net::SocketAddrV6::new(v6, 80, 0, 0));
            is_addresses((net::IpAddr::V6(v6), 80));
            is_addresses((v4, 80));
            is_addresses((v6, 80));
            is_addresses(&list[..]);
            is_addresses("localhost:80");
            is_addresses(("localhost", 80));
            is_addresses((String::from("localhost"), 80));
            is_addresses(String::from("localhost:80"));
            is_addresses(&String::from("localhost:80"));
            is_addresses(&&address);
            is_addresses_unsized::<str>();
        }

        pub(crate) fn lookups() -> io::Result<()> {
            let address = net::SocketAddr::from(([127, 0, 0, 1], 80));
            let name = "localhost:80";
            let pair = ("localhost", 80);
            is_iterator_of_addresses($new!(address.to_socket_addrs())?);
            is_iterator_of_addresses($new!(name.to_socket_addrs())?);
            is_iterator_of_addresses($new!(pair.to_socket_addrs())?);
            Ok(())
        }

        pub(crate) fn tcp_listener() -> io::Result<()> {
            let listener: net::TcpListener = $new!(net::TcpListener::bind("127.0.0.1:0"))?;
            let _: net::TcpListener = $new!(net::TcpListener::bind(("127.0.0.1", 0)))?;
            let _: net::TcpListener =
                $new!(net::TcpListener::bind(net::SocketAddr::from(([127, 0, 0, 1], 0))))?;
            let _: net::SocketAddr = listener.local_addr()?;
            let _: net::TcpListener = listener.try_clone()?;
            let _: (net::TcpStream, net::SocketAddr) = listener.accept()?;
            let incoming: net::Incoming<'_> = listener.incoming();
            for stream in incoming.take(1) {
                let _: net::TcpStream = stream?;
            }
            is_incoming(listener.incoming());
            let ttl: u32 = listener.ttl()?;
            let (): () = listener.set_ttl(ttl)?;
            #[expect(deprecated)]
            let only: bool = listener.only_v6()?;
            #[expect(deprecated)]
            let (): () = listener.set_only_v6(only)?;
            let _: Option<io::Error> = listener.take_error()?;
            let (): () = listener.set_nonblocking(true)?;
            Ok(())
        }

        pub(crate) fn tcp_stream() -> io::Result<()> {
            let address = net::SocketAddr::from(([127, 0, 0, 1], 80));
            let mut stream: net::TcpStream = $new!(net::TcpStream::connect("127.0.0.1:80"))?;
            let _: net::TcpStream = $new!(net::TcpStream::connect(("127.0.0.1", 80)))?;
            let _: net::TcpStream = $new!(net::TcpStream::connect(address))?;
            let _: net::TcpStream = $new!(net::TcpStream::connect(&[address][..]))?;
            let timeout: Duration = Duration::from_secs(1);
            let _: net::TcpStream = $new!(net::TcpStream::connect_timeout(&address, timeout))?;
            let _: net::SocketAddr = stream.peer_addr()?;
            let _: net::SocketAddr = stream.local_addr()?;
            let (): () = stream.shutdown(net::Shutdown::Write)?;
            let _: net::TcpStream = stream.try_clone()?;
            let timeout: Option<Duration> = stream.read_timeout()?;
            let (): () = stream.set_read_timeout(timeout)?;
            let timeout: Option<Duration> = stream.write_timeout()?;
            let (): () = stream.set_write_timeout(timeout)?;
            let mut bytes = [0; 8];
            let _: usize = stream.peek(&mut bytes)?;
            let on: bool = stream.nodelay()?;
            let (): () = stream.set_nodelay(on)?;
            let ttl: u32 = stream.ttl()?;
            let (): () = stream.set_ttl(ttl)?;
            let _: Option<io::Error> = stream.take_error()?;
            let (): () = stream.set_nonblocking(false)?;
            let _: usize = stream.read(&mut bytes)?;
            let _: usize = stream.write(b"x")?;
            let (): () = stream.flush()?;
            let mut shared: &net::TcpStream = &stream;
            let _: usize = shared.read(&mut bytes)?;
            let _: usize = shared.write(b"x")?;
            let (): () = shared.flush()?;
            Ok(())
        }

        pub(crate) fn udp_socket() -> io::Result<()> {
            let socket: net::UdpSocket = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            let _: net::UdpSocket = $new!(net::UdpSocket::bind(("127.0.0.1", 0)))?;
            let address: net::SocketAddr = socket.local_addr()?;
            let mut bytes = [0; 8];
            let _: (usize, net::SocketAddr) = socket.recv_from(&mut bytes)?;
            let _: (usize, net::SocketAddr) = socket.peek_from(&mut bytes)?;
            let _: usize = socket.send_to(b"x", address)?;
            let _: usize = socket.send_to(b"x", "127.0.0.1:9")?;
            let (): () = socket.connect(address)?;
            let (): () = socket.connect("127.0.0.1:9")?;
            let _: net::SocketAddr = socket.peer_addr()?;
            let _: net::UdpSocket = socket.try_clone()?;
            let timeout: Option<Duration> = socket.read_timeout()?;
            let (): () = socket.set_read_timeout(timeout)?;
            let timeout: Option<Duration> = socket.write_timeout()?;
            let (): () = socket.set_write_timeout(timeout)?;
            let on: bool = socket.broadcast()?;
            let (): () = socket.set_broadcast(on)?;
            let on: bool = socket.multicast_loop_v4()?;
            let (): () = socket.set_multicast_loop_v4(on)?;
            let ttl: u32 = socket.multicast_ttl_v4()?;
            let (): () = socket.set_multicast_ttl_v4(ttl)?;
            let on: bool = socket.multicast_loop_v6()?;
            let (): () = socket.set_multicast_loop_v6(on)?;
            let ttl: u32 = socket.ttl()?;
            let (): () = socket.set_ttl(ttl)?;
            let group = net::Ipv4Addr::new(224, 0, 0, 1);
            let interface = net::Ipv4Addr::UNSPECIFIED;
            let (): () = socket.join_multicast_v4(&group, &interface)?;
            let (): () = socket.leave_multicast_v4(&group, &interface)?;
            let group6 = net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
            let index: u32 = 0;
            let (): () = socket.join_multicast_v6(&group6, index)?;
            let (): () = socket.leave_multicast_v6(&group6, index)?;
            let _: Option<io::Error> = socket.take_error()?;
            let _: usize = socket.send(b"x")?;
            let _: usize = socket.recv(&mut bytes)?;
            let _: usize = socket.peek(&mut bytes)?;
            let (): () = socket.set_nonblocking(true)?;
            Ok(())
        }
    };
}

/// The standard library's side, which makes calls the crate bans
/// everywhere but in its direct module: here, on loopback only.
#[expect(
    clippy::disallowed_methods,
    reason = "the side the crate is compared with calls its own sockets"
)]
mod std_side {
    mirror!(std::net, plain);
}

/// The crate's side, which stays under the ban.
mod underneath_side {
    mirror!(underneath::net::blocking, with_handle);
}

#[test]
fn both_expansions_compile() {
    std_side::traits();
    underneath_side::traits();
    std_side::addresses();
    underneath_side::addresses();
    std_side::values().unwrap();
    underneath_side::values().unwrap();
    // Built, never run: each would reach for a peer that is not there.
    let _ = (
        std_side::lookups,
        underneath_side::lookups,
        std_side::tcp_listener,
        underneath_side::tcp_listener,
        std_side::tcp_stream,
        underneath_side::tcp_stream,
        std_side::udp_socket,
        underneath_side::udp_socket,
    );
}

#[test]
fn both_expansions_carry_bytes_over_loopback() {
    assert_eq!(std_side::echo().unwrap(), b"mirror");
    assert_eq!(underneath_side::echo().unwrap(), b"mirror");
}

//! The same programs, run through `std::net` and through
//! `underneath::net::blocking`, and what each observes compared.
//!
//! `scenarios!` expands one body twice, as `mirror_std` does: once with
//! `std::net` and once with `underneath::net::blocking`, on a session that
//! keeps nothing. Each scenario runs on loopback and writes down what a program
//! can observe: the bytes it receives, each `io::ErrorKind`, the message
//! where the standard library's is its own fixed text, timeouts, blocking
//! and non-blocking calls, and how addresses relate. A test runs a scenario
//! on both sides and requires the two records to be equal.
//!
//! Where the crate differs by design, because of the gate, a test asserts
//! the difference explicitly, so that it cannot drift either: those tests
//! are named after what the crate does differently.

use std::io::ErrorKind;
use std::sync::LazyLock;

use underneath::{Config, Keep, Net, Session};

/// The handle of a session that keeps nothing, for the crate's expansion.
static NET: LazyLock<Net> = LazyLock::new(|| {
    Session::new(Config::new("differential").keep(Keep::Nothing))
        .unwrap()
        .net()
});

/// Writes an outcome down: `Ok` with its value, or the error's kind.
fn outcome<T: std::fmt::Debug>(result: &std::io::Result<T>) -> String {
    match result {
        Ok(value) => format!("Ok({value:?})"),
        Err(error) => format!("Err({:?})", error.kind()),
    }
}

/// Writes an error down with its message, for errors whose text the
/// standard library fixes.
fn with_message<T>(result: &std::io::Result<T>) -> String {
    match result {
        Ok(_) => "Ok".to_owned(),
        Err(error) => format!("Err({:?}, {error})", error.kind()),
    }
}

/// Calls a constructor with its own arguments, as the standard library has
/// it.
macro_rules! plain {
    ($($path:ident)::+ ($($arg:expr),* $(,)?)) => {
        $($path)::+($($arg),*)
    };
}

/// Calls a constructor with the session's handle first, as the crate has
/// it.
macro_rules! with_handle {
    ($($path:ident)::+ ($($arg:expr),* $(,)?)) => {
        $($path)::+(&crate::NET, $($arg),*)
    };
}

/// Expands the scenarios, with `net` standing for `$net` and `$new!`
/// calling each constructor.
macro_rules! scenarios {
    ($($net:ident)::+, $new:ident) => {
        use std::io::{self, Read as _, Write as _};
        use std::time::Duration;

        use crate::{outcome, with_message};
        use $($net)::+ as net;

        /// Returns two ends of a TCP connection on loopback.
        fn pair() -> io::Result<(net::TcpStream, net::TcpStream, net::TcpListener)> {
            let listener = $new!(net::TcpListener::bind("127.0.0.1:0"))?;
            let client = $new!(net::TcpStream::connect(listener.local_addr()?))?;
            let (server, _) = listener.accept()?;
            Ok((client, server, listener))
        }

        /// Waits long enough for loopback to deliver what was sent.
        fn settle() {
            std::thread::sleep(Duration::from_millis(50));
        }

        pub(crate) fn bytes() -> io::Result<Vec<String>> {
            let (mut client, mut server, _listener) = pair()?;
            let sent: Vec<u8> = (0..=255_u8).cycle().take(1 << 20).collect();
            let received = std::thread::scope(|scope| {
                let writing = scope.spawn(|| {
                    client.write_all(&sent)?;
                    client.shutdown(net::Shutdown::Write)
                });
                let mut received = Vec::new();
                server.read_to_end(&mut received)?;
                writing.join().unwrap()?;
                Ok::<_, io::Error>(received)
            })?;
            Ok(vec![
                format!("received {} bytes", received.len()),
                format!("as sent: {}", received == sent),
            ])
        }

        pub(crate) fn peek() -> io::Result<Vec<String>> {
            let (mut client, mut server, _listener) = pair()?;
            client.write_all(b"hello")?;
            settle();
            let mut seen = Vec::new();
            let mut buf = [0; 16];
            let peeked = server.peek(&mut buf)?;
            seen.push(format!("peeked {:?}", &buf[..peeked]));
            let again = server.peek(&mut buf)?;
            seen.push(format!("peeked again {:?}", &buf[..again]));
            let read = server.read(&mut buf)?;
            seen.push(format!("read {:?}", &buf[..read]));
            Ok(seen)
        }

        pub(crate) fn shutdown() -> io::Result<Vec<String>> {
            let mut seen = Vec::new();
            let mut buf = [0; 8];
            let (mut client, mut server, _listener) = pair()?;
            client.write_all(b"question")?;
            client.shutdown(net::Shutdown::Write)?;
            let mut question = Vec::new();
            server.read_to_end(&mut question)?;
            seen.push(format!("server read {question:?} then the end"));
            seen.push(format!("write after shutting down writing: {}", outcome(&client.write(b"late"))));
            server.write_all(b"answer")?;
            let read = client.read(&mut buf)?;
            seen.push(format!("client still reads {:?}", &buf[..read]));
            let (mut client, mut server, _listener) = pair()?;
            client.shutdown(net::Shutdown::Read)?;
            seen.push(format!("read after shutting down reading: {}", outcome(&client.read(&mut buf))));
            seen.push(format!("write after shutting down reading: {}", outcome(&client.write(b"still"))));
            let read = server.read(&mut buf)?;
            seen.push(format!("server read {:?}", &buf[..read]));
            let (mut client, mut server, _listener) = pair()?;
            client.shutdown(net::Shutdown::Both)?;
            seen.push(format!("read after shutting down both: {}", outcome(&client.read(&mut buf))));
            seen.push(format!("write after shutting down both: {}", outcome(&client.write(b"x"))));
            seen.push(format!("the peer reads: {}", outcome(&server.read(&mut buf))));
            seen.push(format!("shut down twice: {}", outcome(&client.shutdown(net::Shutdown::Both))));
            Ok(seen)
        }

        pub(crate) fn without_blocking() -> io::Result<Vec<String>> {
            let mut seen = Vec::new();
            let mut buf = [0; 8];
            let (mut client, mut server, listener) = pair()?;
            listener.set_nonblocking(true)?;
            seen.push(format!("accept with no one waiting: {}", outcome(&listener.accept().map(|_| ()))));
            let mut incoming = listener.incoming();
            seen.push(format!("incoming with no one waiting: {}", outcome(&incoming.next().unwrap().map(|_| ()))));
            server.set_nonblocking(true)?;
            seen.push(format!("read with nothing sent: {}", outcome(&server.read(&mut buf))));
            seen.push(format!("peek with nothing sent: {}", outcome(&server.peek(&mut buf))));
            client.write_all(b"now")?;
            settle();
            seen.push(format!("read once sent: {}", outcome(&server.read(&mut buf))));
            drop(client);
            settle();
            seen.push(format!("read after the peer closed: {}", outcome(&server.read(&mut buf))));
            server.set_nonblocking(false)?;
            Ok(seen)
        }

        pub(crate) fn timeouts() -> io::Result<Vec<String>> {
            let mut seen = Vec::new();
            let mut buf = [0; 8];
            let (mut client, _server, listener) = pair()?;
            seen.push(format!("no read timeout: {}", outcome(&client.read_timeout())));
            client.set_read_timeout(Some(Duration::from_millis(50)))?;
            seen.push(format!("read timeout: {}", outcome(&client.read_timeout())));
            seen.push(format!("read that times out: {}", outcome(&client.read(&mut buf))));
            seen.push(format!("a zero read timeout: {}", with_message(&client.set_read_timeout(Some(Duration::ZERO)))));
            seen.push(format!("a zero write timeout: {}", with_message(&client.set_write_timeout(Some(Duration::ZERO)))));
            client.set_write_timeout(Some(Duration::from_secs(5)))?;
            seen.push(format!("write timeout: {}", outcome(&client.write_timeout())));
            client.set_read_timeout(None)?;
            seen.push(format!("read timeout cleared: {}", outcome(&client.read_timeout())));
            let at = listener.local_addr()?;
            seen.push(format!(
                "connect with a zero timeout: {}",
                with_message(&$new!(net::TcpStream::connect_timeout(&at, Duration::ZERO)))
            ));
            let connected = $new!(net::TcpStream::connect_timeout(&at, Duration::from_secs(5)))?;
            seen.push(format!("connect within a timeout: {}", connected.peer_addr()? == at));
            // Nothing listens on port 1, which the system never gives a listener asking for port 0.
            let closed: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            seen.push(format!(
                "connect to a closed port within a timeout: {}",
                outcome(&$new!(net::TcpStream::connect_timeout(&closed, Duration::from_secs(5))).map(|_| ()))
            ));
            let socket = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            socket.set_read_timeout(Some(Duration::from_millis(50)))?;
            seen.push(format!("datagram read timeout: {}", outcome(&socket.read_timeout())));
            seen.push(format!("receive that times out: {}", outcome(&socket.recv_from(&mut buf).map(|_| ()))));
            seen.push(format!("a zero datagram timeout: {}", with_message(&socket.set_read_timeout(Some(Duration::ZERO)))));
            seen.push(format!("a zero datagram write timeout: {}", with_message(&socket.set_write_timeout(Some(Duration::ZERO)))));
            seen.push(format!("datagram write timeout: {}", outcome(&socket.write_timeout())));
            Ok(seen)
        }

        pub(crate) fn incoming() -> io::Result<Vec<String>> {
            let listener = $new!(net::TcpListener::bind("127.0.0.1:0"))?;
            let at = listener.local_addr()?;
            let mut clients = Vec::new();
            for _ in 0..3 {
                clients.push($new!(net::TcpStream::connect(at))?);
            }
            let mut seen = Vec::new();
            for (stream, client) in listener.incoming().take(3).zip(&clients) {
                let stream = stream?;
                seen.push(format!("accepted the client: {}", stream.peer_addr()? == client.local_addr()?));
            }
            Ok(seen)
        }

        pub(crate) fn clones() -> io::Result<Vec<String>> {
            let (client, mut server, listener) = pair()?;
            let mut seen = Vec::new();
            let mut clone = client.try_clone()?;
            clone.write_all(b"from a clone")?;
            let mut shared: &net::TcpStream = &client;
            shared.write_all(b" and a reference")?;
            client.shutdown(net::Shutdown::Write)?;
            let mut got = String::new();
            server.read_to_string(&mut got)?;
            seen.push(format!("read {got:?}"));
            let listener = listener.try_clone()?;
            seen.push(format!("listener clone at the same address: {}", listener.local_addr()? == server.local_addr()?));
            let socket = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            let clone = socket.try_clone()?;
            seen.push(format!("datagram clone at the same address: {}", clone.local_addr()? == socket.local_addr()?));
            Ok(seen)
        }

        pub(crate) fn misuse() -> io::Result<Vec<String>> {
            let mut seen = Vec::new();
            // Nothing listens on port 1, which the system never gives a listener asking for port 0.
            let closed: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            seen.push(format!("connect to a closed port: {}", outcome(&$new!(net::TcpStream::connect(closed)).map(|_| ()))));
            let listener = $new!(net::TcpListener::bind("127.0.0.1:0"))?;
            let taken = listener.local_addr()?;
            seen.push(format!("bind a port taken: {}", outcome(&$new!(net::TcpListener::bind(taken)).map(|_| ()))));
            let none: &[net::SocketAddr] = &[];
            seen.push(format!("connect to no address: {}", with_message(&$new!(net::TcpStream::connect(none)))));
            seen.push(format!("bind no address: {}", with_message(&$new!(net::TcpListener::bind(none)))));
            seen.push(format!("udp bind no address: {}", with_message(&$new!(net::UdpSocket::bind(none)))));
            seen.push(format!("a ttl out of range: {}", outcome(&listener.set_ttl(256))));
            seen.push(format!("listener take_error: {}", outcome(&listener.take_error().map(|error| error.is_some()))));
            let (stream, _server, _listener) = pair()?;
            seen.push(format!("stream ttl out of range: {}", outcome(&stream.set_ttl(256))));
            seen.push(format!("take_error: {}", outcome(&stream.take_error().map(|error| error.is_some()))));
            Ok(seen)
        }

        pub(crate) fn options() -> io::Result<Vec<String>> {
            let (stream, _server, listener) = pair()?;
            let mut seen = Vec::new();
            stream.set_nodelay(true)?;
            seen.push(format!("nodelay: {}", outcome(&stream.nodelay())));
            stream.set_ttl(17)?;
            seen.push(format!("ttl: {}", outcome(&stream.ttl())));
            listener.set_ttl(18)?;
            seen.push(format!("listener ttl: {}", outcome(&listener.ttl())));
            #[expect(deprecated)]
            let only = listener.only_v6();
            seen.push(format!("only_v6 of an IPv4 listener: {}", outcome(&only)));
            Ok(seen)
        }

        pub(crate) fn addresses() -> io::Result<Vec<String>> {
            let (client, server, listener) = pair()?;
            let mut seen = Vec::new();
            let at = listener.local_addr()?;
            seen.push(format!("listener on loopback: {}", at.ip().is_loopback()));
            seen.push(format!("client's peer is the listener: {}", client.peer_addr()? == at));
            seen.push(format!("server's peer is the client: {}", server.peer_addr()? == client.local_addr()?));
            seen.push(format!("server's local is the listener: {}", server.local_addr()? == at));
            let listener = $new!(net::TcpListener::bind("[::1]:0"))?;
            let at = listener.local_addr()?;
            let client = $new!(net::TcpStream::connect(at))?;
            seen.push(format!("over IPv6: {}", client.peer_addr()?.is_ipv6() && client.local_addr()?.ip().is_loopback()));
            Ok(seen)
        }

        pub(crate) fn datagrams() -> io::Result<Vec<String>> {
            let one = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            let two = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            let three = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            let (one_at, two_at) = (one.local_addr()?, two.local_addr()?);
            let mut seen = Vec::new();
            let mut buf = [0; 16];
            seen.push(format!("peer of an unconnected socket: {}", outcome(&one.peer_addr())));
            seen.push(format!("send on an unconnected socket: {}", outcome(&one.send(b"x"))));
            let none: &[net::SocketAddr] = &[];
            seen.push(format!("send_to no address: {}", with_message(&one.send_to(b"x", none))));
            seen.push(format!("send_to: {}", outcome(&one.send_to(b"first", two_at))));
            let (peeked, from) = two.peek_from(&mut buf)?;
            seen.push(format!("peeked {:?} from the sender: {}", &buf[..peeked], from == one_at));
            let (read, from) = two.recv_from(&mut buf)?;
            seen.push(format!("received {:?} from the sender: {}", &buf[..read], from == one_at));
            one.connect(two_at)?;
            seen.push(format!("peer once connected: {}", one.peer_addr()? == two_at));
            seen.push(format!("send once connected: {}", outcome(&one.send(b"second"))));
            let peeked = two.peek(&mut buf)?;
            seen.push(format!("peeked {:?}", &buf[..peeked]));
            let read = two.recv(&mut buf)?;
            seen.push(format!("received {:?}", &buf[..read]));
            // A connected socket takes datagrams from its peer alone.
            three.send_to(b"stranger", one_at)?;
            two.send_to(b"peer", one_at)?;
            settle();
            let read = one.recv(&mut buf)?;
            seen.push(format!("connected socket received {:?}", &buf[..read]));
            one.set_nonblocking(true)?;
            seen.push(format!("then: {}", outcome(&one.recv(&mut buf))));
            // A datagram to a port where no one listens is sent all the same.
            let nobody = {
                let socket = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
                socket.local_addr()?
            };
            seen.push(format!("send_to nobody: {}", outcome(&three.send_to(b"x", nobody))));
            seen.push(format!("take_error: {}", outcome(&three.take_error().map(|error| error.is_some()))));
            three.set_ttl(9)?;
            seen.push(format!("ttl: {}", outcome(&three.ttl())));
            seen.push(format!("a ttl out of range: {}", outcome(&three.set_ttl(256))));
            seen.push(format!("broadcast off: {}", outcome(&three.broadcast())));
            seen.push(format!("multicast loop: {}", outcome(&three.multicast_loop_v4())));
            seen.push(format!("multicast ttl: {}", outcome(&three.multicast_ttl_v4())));
            Ok(seen)
        }

        /// Turns broadcast on and off on a socket bound to loopback, which
        /// sends nothing.
        pub(crate) fn broadcast() -> io::Result<Vec<String>> {
            let socket = $new!(net::UdpSocket::bind("127.0.0.1:0"))?;
            Ok(vec![
                format!("on: {}", outcome(&socket.set_broadcast(true))),
                format!("off: {}", outcome(&socket.set_broadcast(false))),
            ])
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
    scenarios!(std::net, plain);
}

/// The crate's side, which stays under the ban.
mod underneath_side {
    scenarios!(underneath::net::blocking, with_handle);
}

/// Runs a scenario on both sides and requires the same record.
macro_rules! compare {
    ($($scenario:ident),* $(,)?) => {
        $(
            #[test]
            fn $scenario() {
                let std = std_side::$scenario().unwrap();
                let underneath = underneath_side::$scenario().unwrap();
                assert_eq!(underneath, std);
            }
        )*
    };
}

mod the_same_as_std {
    use super::{std_side, underneath_side};

    compare!(
        bytes,
        peek,
        shutdown,
        without_blocking,
        timeouts,
        incoming,
        clones,
        misuse,
        options,
        addresses,
        datagrams,
    );
}

// Where the crate differs by design. The standard library's side of these
// is not run: it would listen on every interface or send to a public
// address.

#[test]
fn the_crate_listens_on_no_unspecified_address() {
    for address in ["0.0.0.0:0", "[::]:0"] {
        let listener = underneath::net::blocking::TcpListener::bind(&NET, address);
        assert_eq!(listener.unwrap_err().kind(), ErrorKind::Unsupported);
        let socket = underneath::net::blocking::UdpSocket::bind(&NET, address);
        assert_eq!(socket.unwrap_err().kind(), ErrorKind::Unsupported);
    }
}

#[test]
fn the_crate_sends_no_datagram_to_a_public_address() {
    let socket = underneath::net::blocking::UdpSocket::bind(&NET, "127.0.0.1:0").unwrap();
    let error = socket.send_to(b"x", "192.0.2.1:9").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
    let error = socket.connect("192.0.2.1:9").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
}

#[test]
fn the_crate_refuses_broadcast_that_std_turns_on() {
    let std = std_side::broadcast().unwrap();
    let underneath = underneath_side::broadcast().unwrap();
    assert_eq!(std, ["on: Ok(())", "off: Ok(())"]);
    assert_eq!(underneath, ["on: Err(Unsupported)", "off: Ok(())"]);
}

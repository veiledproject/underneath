//! The same programs, run through `tokio::net` and through
//! `underneath::net`, and what each observes compared.
//!
//! `scenarios!` expands one body twice, as `mirror_tokio` does: once with
//! `tokio::net` and once with `underneath::net`, on a session that keeps
//! nothing. Each scenario runs on loopback, or in a scratch folder for the
//! Unix ones, and writes down what a program can observe: the bytes it
//! receives, each `io::ErrorKind`, the message where tokio's is its own
//! fixed text, readiness, and how addresses relate. A test runs a scenario
//! on both sides and requires the two records to be equal.
//!
//! Where the crate differs by design, because of the gate, a test asserts
//! the difference explicitly, so that it cannot drift either: those tests
//! are named after what the crate does differently.

use std::io::ErrorKind;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::LazyLock;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};

use underneath::{Config, Keep, Net, Session};

/// The handle of a session that keeps nothing, for the crate's expansion.
static NET: LazyLock<Net> = LazyLock::new(|| {
    Session::new(Config::new("differential").keep(Keep::Nothing))
        .unwrap()
        .net()
});

/// A new, empty folder for one scenario, removed when dropped, with a
/// short name so that a Unix socket's path in it stays within the system's
/// limit.
#[cfg(unix)]
struct Scratch(PathBuf);

#[cfg(unix)]
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("uh-diff-{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

#[cfg(unix)]
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes an outcome down: `Ok` with its value, or the error's kind.
fn outcome<T: std::fmt::Debug>(result: &std::io::Result<T>) -> String {
    match result {
        Ok(value) => format!("Ok({value:?})"),
        Err(error) => format!("Err({:?})", error.kind()),
    }
}

/// Writes an error down with its message, for errors whose text tokio
/// fixes.
fn with_message<T>(result: &std::io::Result<T>) -> String {
    match result {
        Ok(_) => "Ok".to_owned(),
        Err(error) => format!("Err({:?}, {error})", error.kind()),
    }
}

/// Calls a constructor with its own arguments, as tokio has it.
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

/// Expands the scenarios, with `net` standing for `$net` and `$new!`
/// calling each constructor.
macro_rules! scenarios {
    ($($net:ident)::+, $new:ident) => {
        use std::io;
        use std::net::SocketAddr;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, Interest};

        use crate::{outcome, with_message};
        use $($net)::+ as net;

        /// Returns two ends of a TCP connection on loopback.
        async fn pair() -> io::Result<(net::TcpStream, net::TcpStream, net::TcpListener)> {
            let listener = $new!(net::TcpListener::bind("127.0.0.1:0")).await?;
            let address = listener.local_addr()?;
            let (client, accepted) = tokio::join!(
                $new!(net::TcpStream::connect(address)),
                listener.accept()
            );
            Ok((client?, accepted?.0, listener))
        }

        /// Waits long enough for loopback to deliver what was sent.
        async fn settle() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        pub(crate) async fn bytes() -> io::Result<Vec<String>> {
            let (mut client, mut server, _listener) = pair().await?;
            let sent: Vec<u8> = (0..=255_u8).cycle().take(1 << 20).collect();
            let writing = async {
                client.write_all(&sent).await?;
                client.shutdown().await?;
                Ok::<_, io::Error>(client)
            };
            let reading = async {
                let mut received = Vec::new();
                server.read_to_end(&mut received).await?;
                Ok::<_, io::Error>(received)
            };
            let (_client, received) = tokio::try_join!(writing, reading)?;
            Ok(vec![
                format!("received {} bytes", received.len()),
                format!("as sent: {}", received == sent),
            ])
        }

        pub(crate) async fn peek() -> io::Result<Vec<String>> {
            let (mut client, mut server, _listener) = pair().await?;
            client.write_all(b"hello").await?;
            settle().await;
            let mut seen = Vec::new();
            let mut buf = [0; 16];
            let peeked = server.peek(&mut buf).await?;
            seen.push(format!("peeked {:?}", &buf[..peeked]));
            let again = server.peek(&mut buf).await?;
            seen.push(format!("peeked again {:?}", &buf[..again]));
            let read = server.read(&mut buf).await?;
            seen.push(format!("read {:?}", &buf[..read]));
            seen.push(outcome(&server.try_read(&mut buf)));
            let (mut read_half, _write_half) = server.split();
            client.write_all(b"half").await?;
            settle().await;
            let peeked = read_half.peek(&mut buf).await?;
            seen.push(format!("half peeked {:?}", &buf[..peeked]));
            Ok(seen)
        }

        pub(crate) async fn half_close() -> io::Result<Vec<String>> {
            let (mut client, mut server, _listener) = pair().await?;
            let mut seen = Vec::new();
            client.write_all(b"question").await?;
            client.shutdown().await?;
            let mut question = Vec::new();
            server.read_to_end(&mut question).await?;
            seen.push(format!("server read {:?} then the end", String::from_utf8_lossy(&question)));
            server.write_all(b"answer").await?;
            server.shutdown().await?;
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await?;
            seen.push(format!("client read {:?} after its shutdown", String::from_utf8_lossy(&answer)));
            seen.push(format!("write after shutdown: {}", outcome(&client.write(b"late").await)));
            let mut buf = [0; 4];
            seen.push(format!("read after the end: {}", outcome(&client.read(&mut buf).await)));
            Ok(seen)
        }

        pub(crate) async fn half_close_of_halves() -> io::Result<Vec<String>> {
            let (client, mut server, _listener) = pair().await?;
            let (mut read, mut write) = client.into_split();
            let mut seen = Vec::new();
            write.write_all(b"one").await?;
            write.shutdown().await?;
            let mut got = Vec::new();
            server.read_to_end(&mut got).await?;
            seen.push(format!("server read {got:?}"));
            server.write_all(b"two").await?;
            drop(server);
            let mut back = Vec::new();
            read.read_to_end(&mut back).await?;
            seen.push(format!("read half read {back:?}"));
            // Dropping an owned write half shuts its direction down too.
            let (client, mut server, _listener) = pair().await?;
            let (_read, write) = client.into_split();
            drop(write);
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await?;
            seen.push(format!("after the write half was dropped: {rest:?}"));
            Ok(seen)
        }

        pub(crate) async fn without_waiting() -> io::Result<Vec<String>> {
            let (client, server, _listener) = pair().await?;
            let mut seen = Vec::new();
            let mut buf = [0; 8];
            seen.push(format!("try_read with nothing sent: {}", outcome(&server.try_read(&mut buf))));
            let mut vec: Vec<u8> = Vec::with_capacity(8);
            seen.push(format!("try_read_buf: {}", outcome(&server.try_read_buf(&mut vec))));
            seen.push(format!(
                "try_read_vectored: {}",
                outcome(&server.try_read_vectored(&mut [io::IoSliceMut::new(&mut buf)]))
            ));
            client.writable().await?;
            seen.push(format!("try_write: {}", outcome(&client.try_write(b"abc"))));
            seen.push(format!(
                "try_write_vectored: {}",
                outcome(&client.try_write_vectored(&[io::IoSlice::new(b"de")]))
            ));
            server.readable().await?;
            settle().await;
            seen.push(format!("try_read once sent: {}", outcome(&server.try_read(&mut buf))));
            seen.push(format!("read {:?}", &buf[..5]));
            seen.push(format!(
                "try_io that would block: {}",
                outcome(&server.try_io(Interest::READABLE, || Err::<(), _>(io::ErrorKind::WouldBlock.into())))
            ));
            Ok(seen)
        }

        pub(crate) async fn readiness_after_the_peer_closes() -> io::Result<Vec<String>> {
            let (client, mut server, _listener) = pair().await?;
            let mut seen = Vec::new();
            let ready = client.ready(Interest::WRITABLE).await?;
            seen.push(format!(
                "open: writable {}, read closed {}, write closed {}",
                ready.is_writable(),
                ready.is_read_closed(),
                ready.is_write_closed()
            ));
            drop(client);
            // Whether the first readiness after the close already says the
            // read side is closed depends on when the system delivers the
            // close, on either side, so only readability is compared; the
            // reads below show the end of the stream.
            let ready = server.ready(Interest::READABLE).await?;
            seen.push(format!("peer closed: readable {}", ready.is_readable()));
            let mut buf = [0; 4];
            seen.push(format!("read: {}", outcome(&server.read(&mut buf).await)));
            seen.push(format!("try_read: {}", outcome(&server.try_read(&mut buf))));
            Ok(seen)
        }

        pub(crate) async fn reunite() -> io::Result<Vec<String>> {
            let (one, _one_server, _one_listener) = pair().await?;
            let (other, _other_server, _other_listener) = pair().await?;
            let mut seen = Vec::new();
            let (one_read, one_write) = one.into_split();
            let (other_read, other_write) = other.into_split();
            match one_read.reunite(other_write) {
                Ok(_) => seen.push("mismatched halves reunited".to_owned()),
                Err(error) => {
                    seen.push(format!("mismatched: {error}"));
                    seen.push(format!("mismatched, as an error: {:?}", std::error::Error::source(&error).is_none()));
                    let net::tcp::ReuniteError(read, write) = error;
                    seen.push(format!("the read half given back reunites with its own: {}", read.reunite(one_write).is_ok()));
                    drop(write);
                }
            }
            seen.push(format!("matching halves: {}", other_write_back(other_read).await));
            Ok(seen)
        }

        async fn other_write_back(read: net::tcp::OwnedReadHalf) -> bool {
            let (client, _server, _listener) = pair().await.unwrap();
            let (mine, theirs) = client.into_split();
            drop(read);
            mine.reunite(theirs).is_ok()
        }

        pub(crate) async fn misuse() -> io::Result<Vec<String>> {
            let mut seen = Vec::new();
            // Nothing listens on port 1, which the system never gives a listener asking for port 0.
            let closed: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            seen.push(format!("connect to a closed port: {}", outcome(&$new!(net::TcpStream::connect(closed)).await.map(|_| ()))));
            let listener = $new!(net::TcpListener::bind("127.0.0.1:0")).await?;
            let taken = listener.local_addr()?;
            seen.push(format!("bind a port taken: {}", outcome(&$new!(net::TcpListener::bind(taken)).await.map(|_| ()))));
            let none: &[SocketAddr] = &[];
            seen.push(format!("connect to no address: {}", with_message(&$new!(net::TcpStream::connect(none)).await)));
            seen.push(format!("bind no address: {}", with_message(&$new!(net::TcpListener::bind(none)).await)));
            seen.push(format!("udp bind no address: {}", with_message(&$new!(net::UdpSocket::bind(none)).await)));
            seen.push(format!("a ttl out of range: {}", outcome(&listener.set_ttl(256))));
            seen.push(format!("listener take_error: {}", outcome(&listener.take_error().map(|error| error.is_some()))));
            let (stream, _server, _listener) = pair().await?;
            seen.push(format!("stream ttl out of range: {}", outcome(&stream.set_ttl(256))));
            seen.push(format!("take_error: {}", outcome(&stream.take_error().map(|error| error.map(|error| error.kind())))));
            Ok(seen)
        }

        pub(crate) async fn options() -> io::Result<Vec<String>> {
            let (stream, _server, _listener) = pair().await?;
            let mut seen = Vec::new();
            stream.set_nodelay(true)?;
            seen.push(format!("nodelay: {}", outcome(&stream.nodelay())));
            stream.set_ttl(17)?;
            seen.push(format!("ttl: {}", outcome(&stream.ttl())));
            stream.set_zero_linger()?;
            seen.push(format!("linger: {}", outcome(&stream.linger())));
            let socket = $new!(net::TcpSocket::new_v4())?;
            socket.set_reuseaddr(true)?;
            socket.set_keepalive(true)?;
            socket.set_nodelay(true)?;
            seen.push(format!(
                "socket: reuseaddr {}, keepalive {}, nodelay {}",
                outcome(&socket.reuseaddr()),
                outcome(&socket.keepalive()),
                outcome(&socket.nodelay())
            ));
            seen.push(format!("socket take_error: {}", outcome(&socket.take_error().map(|error| error.is_some()))));
            socket.bind("127.0.0.1:0".parse().unwrap())?;
            seen.push(format!("socket bound to loopback: {}", socket.local_addr()?.ip().is_loopback()));
            let listener = socket.listen(16)?;
            let address = listener.local_addr()?;
            let socket = $new!(net::TcpSocket::new_v4())?;
            let (stream, accepted) = tokio::join!(socket.connect(address), listener.accept());
            seen.push(format!("socket connected: {}", stream?.peer_addr()? == address));
            seen.push(format!("accepted: {}", accepted.is_ok()));
            Ok(seen)
        }

        pub(crate) async fn addresses() -> io::Result<Vec<String>> {
            let (client, server, listener) = pair().await?;
            let mut seen = Vec::new();
            let at = listener.local_addr()?;
            seen.push(format!("listener on loopback: {}", at.ip().is_loopback()));
            seen.push(format!("client's peer is the listener: {}", client.peer_addr()? == at));
            seen.push(format!("server's peer is the client: {}", server.peer_addr()? == client.local_addr()?));
            seen.push(format!("server's local is the listener: {}", server.local_addr()? == at));
            let (read, write) = client.into_split();
            seen.push(format!("halves agree: {}", read.local_addr()? == write.local_addr()? && read.peer_addr()? == at));
            let listener = $new!(net::TcpListener::bind("[::1]:0")).await?;
            let at = listener.local_addr()?;
            let client = $new!(net::TcpStream::connect(at)).await?;
            seen.push(format!("over IPv6: {}", client.peer_addr()?.is_ipv6() && client.local_addr()?.ip().is_loopback()));
            let found: Vec<SocketAddr> = $new!(net::lookup_host("127.0.0.1:80")).await?.collect();
            seen.push(format!("lookup of an address: {found:?}"));
            let found: Vec<SocketAddr> = $new!(net::lookup_host(("::1", 80))).await?.collect();
            seen.push(format!("lookup of a pair: {found:?}"));
            Ok(seen)
        }

        pub(crate) async fn datagrams() -> io::Result<Vec<String>> {
            let one = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
            let two = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
            let three = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
            let (one_at, two_at) = (one.local_addr()?, two.local_addr()?);
            let mut seen = Vec::new();
            let mut buf = [0; 16];
            seen.push(format!("peer of an unconnected socket: {}", outcome(&one.peer_addr())));
            seen.push(format!("send on an unconnected socket: {}", outcome(&one.send(b"x").await)));
            seen.push(format!("try_recv with nothing sent: {}", outcome(&one.try_recv(&mut buf))));
            let none: &[SocketAddr] = &[];
            seen.push(format!("send_to no address: {}", with_message(&one.send_to(b"x", none).await)));
            seen.push(format!("send_to: {}", outcome(&one.send_to(b"first", two_at).await)));
            let (peeked, from) = two.peek_from(&mut buf).await?;
            seen.push(format!("peeked {:?} from the sender: {}", &buf[..peeked], from == one_at));
            seen.push(format!("peek_sender is the sender: {}", two.peek_sender().await? == one_at));
            let (read, from) = two.recv_from(&mut buf).await?;
            seen.push(format!("received {:?} from the sender: {}", &buf[..read], from == one_at));
            one.connect(two_at).await?;
            seen.push(format!("peer once connected: {}", one.peer_addr()? == two_at));
            seen.push(format!("send once connected: {}", outcome(&one.send(b"second").await)));
            let read = two.recv(&mut buf).await?;
            seen.push(format!("received {:?}", &buf[..read]));
            // A connected socket takes datagrams from its peer alone.
            three.send_to(b"stranger", one_at).await?;
            two.send_to(b"peer", one_at).await?;
            settle().await;
            let read = one.recv(&mut buf).await?;
            seen.push(format!("connected socket received {:?}", &buf[..read]));
            seen.push(format!("then: {}", outcome(&one.try_recv(&mut buf))));
            // A datagram to a port where no one listens is sent all the same.
            let nobody = {
                let socket = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
                socket.local_addr()?
            };
            seen.push(format!("send_to nobody: {}", outcome(&three.send_to(b"x", nobody).await)));
            let waited = tokio::time::timeout(Duration::from_millis(50), three.recv(&mut buf)).await;
            seen.push(format!("recv with a timeout: {}", waited.is_err()));
            seen.push(format!("take_error: {}", outcome(&three.take_error().map(|error| error.is_some()))));
            three.set_ttl(9)?;
            seen.push(format!("ttl: {}", outcome(&three.ttl())));
            seen.push(format!("a ttl out of range: {}", outcome(&three.set_ttl(256))));
            seen.push(format!("broadcast off: {}", outcome(&three.broadcast())));
            // The BufMut forms receive into the buffer's next chunk: a
            // datagram longer than it is cut short, and an empty one is
            // received as such.
            let long = [7_u8; 100];
            let four = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
            let four_at = four.local_addr()?;
            for (form, room) in [("recv_buf_from", 16), ("recv_buf", 0), ("try_recv_buf_from", 16), ("try_recv_buf", 0)] {
                three.send_to(&long, four_at).await?;
                settle().await;
                let mut into: Vec<u8> = Vec::with_capacity(room);
                let read = match form {
                    "recv_buf_from" => four.recv_buf_from(&mut into).await.map(|(read, _)| read),
                    "recv_buf" => four.recv_buf(&mut into).await,
                    "try_recv_buf_from" => four.try_recv_buf_from(&mut into).map(|(read, _)| read),
                    _ => four.try_recv_buf(&mut into),
                };
                seen.push(format!("{form} of 100 bytes into room for {room}: {} into {}", outcome(&read), into.len()));
            }
            three.send_to(&[], four_at).await?;
            let mut into: Vec<u8> = Vec::new();
            seen.push(format!("recv_buf of an empty datagram: {}", outcome(&four.recv_buf(&mut into).await)));
            Ok(seen)
        }

        /// Turns broadcast on and off on a socket bound to loopback, which
        /// sends nothing.
        pub(crate) async fn broadcast() -> io::Result<Vec<String>> {
            let socket = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
            Ok(vec![
                format!("on: {}", outcome(&socket.set_broadcast(true))),
                format!("off: {}", outcome(&socket.set_broadcast(false))),
            ])
        }

        /// The halves of a Unix stream: owned and borrowed, writing,
        /// vectored writes, flushing, shutting down, readiness and the
        /// calls that do not wait, and a dropped write half.
        #[cfg(unix)]
        pub(crate) async fn unix_halves() -> io::Result<Vec<String>> {
            let mut seen = Vec::new();
            let (one, mut two) = net::UnixStream::pair()?;
            let (mut read, mut write) = one.into_split();
            write.write_all(b"one").await?;
            let written = write.write_vectored(&[io::IoSlice::new(b"tw"), io::IoSlice::new(b"o")]).await?;
            seen.push(format!("vectored write took {written}"));
            write.flush().await?;
            seen.push(format!("write half's peer unnamed: {}", write.peer_addr()?.is_unnamed()));
            seen.push(format!("read half's own address unnamed: {}", read.local_addr()?.is_unnamed()));
            write.shutdown().await?;
            seen.push(format!("write after shutdown: {}", outcome(&write.write(b"late").await)));
            let mut got = Vec::new();
            two.read_to_end(&mut got).await?;
            seen.push(format!("peer read {:?}", String::from_utf8_lossy(&got)));
            let mut buf = [0; 8];
            seen.push(format!("try_read with nothing sent: {}", outcome(&read.try_read(&mut buf))));
            two.write_all(b"back").await?;
            let ready = read.ready(Interest::READABLE).await?;
            seen.push(format!("read half readable: {}", ready.is_readable()));
            settle().await;
            seen.push(format!("try_read once sent: {}", outcome(&read.try_read(&mut buf))));
            drop(two);
            let mut rest = Vec::new();
            read.read_to_end(&mut rest).await?;
            seen.push(format!("then to the end: {rest:?}"));

            // Borrowed halves, and a write half that does not wait.
            let (mut one, mut two) = net::UnixStream::pair()?;
            {
                let (_read, mut write) = one.split();
                write.writable().await?;
                seen.push(format!("try_write: {}", outcome(&write.try_write(b"abc"))));
                write.shutdown().await?;
            }
            let mut got = Vec::new();
            two.read_to_end(&mut got).await?;
            seen.push(format!("borrowed half wrote {got:?}"));

            // Dropping an owned write half shuts its direction down too.
            let (one, mut two) = net::UnixStream::pair()?;
            let (_read, write) = one.into_split();
            drop(write);
            let mut rest = Vec::new();
            two.read_to_end(&mut rest).await?;
            seen.push(format!("after the write half was dropped: {rest:?}"));
            Ok(seen)
        }

        #[cfg(unix)]
        pub(crate) async fn unix_streams() -> io::Result<Vec<String>> {
            let scratch = crate::Scratch::new();
            let mut seen = Vec::new();
            let (mut one, mut two) = net::UnixStream::pair()?;
            one.write_all(b"over a pair").await?;
            one.shutdown().await?;
            let mut got = Vec::new();
            two.read_to_end(&mut got).await?;
            seen.push(format!("pair carried {:?}", String::from_utf8_lossy(&got)));
            two.write_all(b"back").await?;
            drop(two);
            let mut back = Vec::new();
            one.read_to_end(&mut back).await?;
            seen.push(format!("and back {back:?}"));
            seen.push(format!("write after shutdown: {}", outcome(&one.write(b"late").await)));
            let path = scratch.join("listener");
            let listener = $new!(net::UnixListener::bind(&path))?;
            seen.push(format!("listener at its path: {}", listener.local_addr()?.as_pathname() == Some(path.as_path())));
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::unix::fs::PermissionsExt;
                let private = scratch.join("private");
                let socket = $new!(net::UnixSocket::new_stream())?;
                let owner_only = net::unix::Permissions::from_mode(0o600);
                socket.set_permissions(owner_only)?;
                socket.bind(&private)?;
                let mode = std::fs::metadata(&private)?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
                seen.push(format!("permissions once bound: {}", with_message(&socket.set_permissions(owner_only))));
            }
            seen.push(format!("binding the same path again: {}", outcome(&$new!(net::UnixListener::bind(&path)).map(|_| ()))));
            let (client, accepted) = tokio::join!($new!(net::UnixStream::connect(&path)), listener.accept());
            let (client, (server, from)) = (client?, accepted?);
            seen.push(format!("client's own address unnamed: {}", client.local_addr()?.is_unnamed()));
            seen.push(format!("accepted from an unnamed address: {}", from.is_unnamed()));
            seen.push(format!("client's peer is the path: {}", client.peer_addr()?.as_pathname() == Some(path.as_path())));
            seen.push(format!("same user both ends: {}", client.peer_cred()?.uid() == server.peer_cred()?.uid()));
            let ready = client.ready(Interest::WRITABLE).await?;
            seen.push(format!("writable: {}", ready.is_writable()));
            drop(server);
            // As for TCP, only readability is compared: the read-closed flag
            // may come with the first readiness or after it.
            let ready = client.ready(Interest::READABLE).await?;
            seen.push(format!("peer closed: readable {}", ready.is_readable()));
            let mut buf = [0; 4];
            seen.push(format!("try_read: {}", outcome(&client.try_read(&mut buf))));
            seen.push(format!("connect to nothing: {}", outcome(&$new!(net::UnixStream::connect(scratch.join("nothing"))).await.map(|_| ()))));
            let (one, two) = net::UnixStream::pair()?;
            let (three, four) = net::UnixStream::pair()?;
            let (one_read, _one_write) = one.into_split();
            let (_three_read, three_write) = three.into_split();
            match one_read.reunite(three_write) {
                Ok(_) => seen.push("mismatched halves reunited".to_owned()),
                Err(error) => seen.push(format!("mismatched: {error}")),
            }
            drop((two, four, listener));
            Ok(seen)
        }

        #[cfg(unix)]
        pub(crate) async fn unix_datagrams() -> io::Result<Vec<String>> {
            let scratch = crate::Scratch::new();
            let mut seen = Vec::new();
            let mut buf = [0; 16];
            let (one, two) = net::UnixDatagram::pair()?;
            one.send(b"paired").await?;
            let read = two.recv(&mut buf).await?;
            seen.push(format!("pair carried {:?}", &buf[..read]));
            seen.push(format!("try_recv with nothing sent: {}", outcome(&two.try_recv(&mut buf))));
            let path = scratch.join("bound");
            let bound = $new!(net::UnixDatagram::bind(&path))?;
            let sender_path = scratch.join("sender");
            let sender = $new!(net::UnixDatagram::bind(&sender_path))?;
            seen.push(format!("send_to a path: {}", outcome(&sender.send_to(b"to a path", &path).await)));
            let (read, from) = bound.recv_from(&mut buf).await?;
            seen.push(format!("received {:?} from the sender's path: {}", &buf[..read], from.as_pathname() == Some(sender_path.as_path())));
            let unbound = $new!(net::UnixDatagram::unbound())?;
            unbound.send_to(b"anonymous", &path).await?;
            let (read, from) = bound.recv_from(&mut buf).await?;
            seen.push(format!("received {:?}, from no name: {}", &buf[..read], from.is_unnamed()));
            seen.push(format!("peer of an unconnected socket: {}", outcome(&unbound.peer_addr().map(|_| ()))));
            unbound.connect(&path)?;
            seen.push(format!("send once connected: {}", outcome(&unbound.send(b"connected").await)));
            let read = bound.recv(&mut buf).await?;
            seen.push(format!("received {:?}", &buf[..read]));
            seen.push(format!("send_to nothing: {}", outcome(&sender.send_to(b"x", scratch.join("nothing")).await)));
            one.shutdown(std::net::Shutdown::Write)?;
            seen.push(format!("send after shutdown: {}", outcome(&one.send(b"x").await)));
            seen.push(format!("take_error: {}", outcome(&bound.take_error().map(|error| error.is_some()))));
            Ok(seen)
        }

        #[cfg(unix)]
        pub(crate) async fn unix_pipes() -> io::Result<Vec<String>> {
            let scratch = crate::Scratch::new();
            let mut seen = Vec::new();
            let (mut sender, mut receiver) = net::unix::pipe::pipe()?;
            sender.write_all(b"through a pipe").await?;
            let mut buf = [0; 32];
            let read = receiver.read(&mut buf).await?;
            seen.push(format!("pipe carried {:?}", &buf[..read]));
            seen.push(format!("try_read with nothing sent: {}", outcome(&receiver.try_read(&mut buf))));
            drop(sender);
            seen.push(format!("read after the sender closed: {}", outcome(&receiver.read(&mut buf).await)));
            let (mut sender, mut receiver) = net::unix::pipe::pipe()?;
            sender.shutdown().await?;
            seen.push(format!("read after the sender shut down: {}", outcome(&receiver.read(&mut buf).await)));
            seen.push(format!("write after shutdown: {}", with_message(&sender.write(b"late").await)));
            seen.push(format!("descriptor after shutdown: {}", with_message(&sender.into_blocking_fd().map(|_| ()))));
            let file = scratch.join("file");
            std::fs::write(&file, b"no pipe")?;
            let options = net::unix::pipe::OpenOptions::new();
            seen.push(format!("open_receiver of a file: {}", with_message(&$new!(options.open_receiver(&file)))));
            seen.push(format!("open_sender of a file: {}", with_message(&$new!(options.open_sender(&file)))));
            seen.push(format!("open_receiver of nothing: {}", outcome(&$new!(options.open_receiver(scratch.join("nothing"))).map(|_| ()))));
            Ok(seen)
        }
    };
}

/// tokio's side, which makes calls the crate bans everywhere but in its
/// direct module: here, on loopback and in a scratch folder only.
#[expect(
    clippy::disallowed_methods,
    reason = "the side the crate is compared with calls its own sockets"
)]
mod tokio_side {
    scenarios!(tokio::net, plain);
}

/// The crate's side, which stays under the ban.
mod underneath_side {
    scenarios!(underneath::net, with_handle);
}

/// Runs a scenario on both sides and requires the same record.
macro_rules! compare {
    ($($scenario:ident),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $scenario() {
                let tokio = tokio_side::$scenario().await.unwrap();
                let underneath = underneath_side::$scenario().await.unwrap();
                assert_eq!(underneath, tokio);
            }
        )*
    };
}

mod the_same_as_tokio {
    use super::{tokio_side, underneath_side};

    compare!(
        bytes,
        peek,
        half_close,
        half_close_of_halves,
        without_waiting,
        readiness_after_the_peer_closes,
        reunite,
        misuse,
        options,
        addresses,
        datagrams,
    );

    #[cfg(unix)]
    compare!(unix_streams, unix_halves, unix_datagrams, unix_pipes);
}

// Where the crate differs by design. tokio's side of these is not run: it
// would listen on every interface or send to a public address.

#[tokio::test]
async fn the_crate_listens_on_no_unspecified_address() {
    for address in ["0.0.0.0:0", "[::]:0"] {
        let listener = underneath::net::TcpListener::bind(&NET, address).await;
        assert_eq!(listener.unwrap_err().kind(), ErrorKind::Unsupported);
        let socket = underneath::net::UdpSocket::bind(&NET, address).await;
        assert_eq!(socket.unwrap_err().kind(), ErrorKind::Unsupported);
    }
    let socket = underneath::net::TcpSocket::new_v4(&NET).unwrap();
    socket.bind("0.0.0.0:0".parse().unwrap()).unwrap();
    assert_eq!(
        socket.listen(16).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
}

#[tokio::test]
async fn the_crate_sends_no_datagram_to_a_public_address() {
    let socket = underneath::net::UdpSocket::bind(&NET, "127.0.0.1:0")
        .await
        .unwrap();
    let error = socket.send_to(b"x", "192.0.2.1:9").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
    let error = socket.connect("192.0.2.1:9").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error}");
    let error = socket.try_send_to(b"x", "192.0.2.1:9".parse().unwrap());
    assert_eq!(error.unwrap_err().kind(), ErrorKind::Unsupported);
}

#[tokio::test]
async fn the_crate_refuses_broadcast_that_tokio_turns_on() {
    let tokio = tokio_side::broadcast().await.unwrap();
    let underneath = underneath_side::broadcast().await.unwrap();
    assert_eq!(tokio, ["on: Ok(())", "off: Ok(())"]);
    assert_eq!(underneath, ["on: Err(Unsupported)", "off: Ok(())"]);
}

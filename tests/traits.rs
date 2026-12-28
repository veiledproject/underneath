//! The auto traits of the public interface, checked when the tests are
//! built: every public type is `Send`, `Sync` and `Unpin`, the types that
//! hold no lock across a panic are `UnwindSafe` and `RefUnwindSafe`, and the
//! future of every public `async fn` is `Send`. Nothing here does any work
//! at run time.

use std::panic::{RefUnwindSafe, UnwindSafe};

use underneath::Net;
use underneath::net;
use underneath::net::blocking;

/// Holds for a type that can be shared and moved between threads.
fn shared<T: Send + Sync + Unpin>() {}

/// Holds for a type that also stays sound to use after a panic.
fn unwind_safe<T: Send + Sync + Unpin + UnwindSafe + RefUnwindSafe>() {}

/// Holds for a future that can be moved to another thread.
fn sent<F: Future + Send>(_future: F) {}

#[test]
fn every_public_type_can_cross_threads() {
    // Values and errors.
    unwind_safe::<underneath::bridge::Bridge>();
    unwind_safe::<underneath::bridge::BridgeError>();
    unwind_safe::<underneath::bridge::Transport>();
    unwind_safe::<underneath::bridge::TransportError>();
    unwind_safe::<underneath::Keep>();
    unwind_safe::<underneath::bridge::Relay>();
    unwind_safe::<underneath::ErrorKind>();
    unwind_safe::<underneath::gate::Endpoint>();
    unwind_safe::<underneath::gate::Exposure>();
    unwind_safe::<underneath::onion::Circuit>();
    unwind_safe::<underneath::onion::ClientKey>();
    unwind_safe::<underneath::onion::ClientPublicKey>();
    unwind_safe::<underneath::onion::Defences>();
    unwind_safe::<underneath::onion::KeyError>();
    unwind_safe::<underneath::onion::KeyFileError>();
    unwind_safe::<underneath::onion::OnionAddr>();
    unwind_safe::<underneath::onion::OnionAddrError>();
    unwind_safe::<underneath::onion::OnionKey>();
    unwind_safe::<underneath::onion::NotPrivate>();
    unwind_safe::<underneath::Automatic>();
    unwind_safe::<underneath::Reach>();
    unwind_safe::<underneath::Way>();
    unwind_safe::<underneath::Blockage>();
    unwind_safe::<underneath::Condition>();
    unwind_safe::<underneath::Metrics>();
    unwind_safe::<underneath::Event>();
    unwind_safe::<underneath::IpVersion>();
    unwind_safe::<underneath::local::Keepalive>();
    unwind_safe::<underneath::names::Lookup>();
    unwind_safe::<underneath::names::NameLookup>();
    unwind_safe::<underneath::io::SystemSocket>();
    unwind_safe::<underneath::names::Source>();
    unwind_safe::<underneath::gate::Zone>();
    unwind_safe::<net::tcp::ReuniteError>();
    #[cfg(feature = "private-network")]
    {
        unwind_safe::<underneath::private_network::AuthorityError>();
        unwind_safe::<underneath::private_network::DirectoryAuthority>();
    }

    // The runtime.
    unwind_safe::<underneath::runtime::Runtime>();
    unwind_safe::<underneath::runtime::Handle>();
    unwind_safe::<underneath::runtime::JoinHandle<()>>();
    // The builder holds tokio's hooks, and the error a task's panic, which
    // are not unwind-safe, as tokio's own types are not.
    shared::<underneath::runtime::Builder>();
    shared::<underneath::runtime::JoinError>();

    // The session, its configuration and its handle.
    unwind_safe::<underneath::Config>();
    unwind_safe::<underneath::Session>();
    unwind_safe::<Net>();

    // Errors that carry the system's error, which is not unwind-safe.
    shared::<underneath::Error>();

    // The I/O types.
    unwind_safe::<net::TcpStream>();
    unwind_safe::<net::TcpListener>();
    unwind_safe::<net::TcpSocket>();
    unwind_safe::<net::UdpSocket>();
    unwind_safe::<net::tcp::ReadHalf<'static>>();
    unwind_safe::<net::tcp::WriteHalf<'static>>();
    unwind_safe::<net::tcp::OwnedReadHalf>();
    unwind_safe::<net::tcp::OwnedWriteHalf>();
    unwind_safe::<blocking::TcpStream>();
    unwind_safe::<blocking::TcpListener>();
    unwind_safe::<blocking::Incoming<'static>>();
    unwind_safe::<blocking::UdpSocket>();
    #[cfg(unix)]
    {
        unwind_safe::<net::UnixStream>();
        unwind_safe::<net::UnixListener>();
        unwind_safe::<net::UnixDatagram>();
        unwind_safe::<net::UnixSocket>();
        unwind_safe::<net::unix::ReadHalf<'static>>();
        unwind_safe::<net::unix::WriteHalf<'static>>();
        unwind_safe::<net::unix::OwnedReadHalf>();
        unwind_safe::<net::unix::OwnedWriteHalf>();
        unwind_safe::<net::unix::ReuniteError>();
        unwind_safe::<net::unix::pipe::OpenOptions>();
        unwind_safe::<net::unix::pipe::Sender>();
        unwind_safe::<net::unix::pipe::Receiver>();
    }
    #[cfg(windows)]
    {
        use net::windows::named_pipe;
        shared::<named_pipe::NamedPipeServer>();
        shared::<named_pipe::NamedPipeClient>();
        shared::<named_pipe::ServerOptions>();
        shared::<named_pipe::ClientOptions>();
        shared::<named_pipe::Account>();
    }
}

/// Builds the future of every public `async fn`, which is never polled:
/// this function is only compiled, never called.
#[expect(dead_code, reason = "it only has to compile")]
#[expect(clippy::too_many_arguments, reason = "one value of each type")]
fn every_public_future_can_cross_threads(
    session: &underneath::Session,
    net: &Net,
    stream: &mut net::TcpStream,
    listener: &net::TcpListener,
    socket: net::TcpSocket,
    udp: &net::UdpSocket,
    read: &mut net::tcp::OwnedReadHalf,
    write: &net::tcp::OwnedWriteHalf,
) {
    let mut buf = [0; 4];
    let mut grown = Vec::new();
    let address: std::net::SocketAddr = ([127, 0, 0, 1], 80).into();
    sent(session.start());
    sent(session.reconnect());
    sent(net.start());
    sent(underneath::runtime::spawn(async {}));
    sent(underneath::names::lookup(net, "example.com"));
    sent(underneath::names::lookup_addr(net, address.ip()));
    sent(net::lookup_host(net, "example.com:80"));
    sent(net::TcpStream::connect(net, "example.com:80"));
    sent(net::TcpStream::connect_early(net, "example.com:80"));
    sent(stream.ready(underneath::io::Interest::READABLE));
    sent(stream.connected());
    sent(stream.readable());
    sent(stream.writable());
    sent(stream.async_io(underneath::io::Interest::READABLE, || Ok(())));
    sent(stream.peek(&mut buf));
    sent(net::TcpListener::bind(net, "127.0.0.1:0"));
    sent(listener.accept());
    sent(listener.reachable());
    sent(socket.connect(address));
    sent(net::UdpSocket::bind(net, "127.0.0.1:0"));
    sent(underneath::local::udp_socket_for(net, "127.0.0.1:9"));
    sent(udp.connect("127.0.0.1:9"));
    sent(udp.send_to(b"x", "127.0.0.1:9"));
    sent(udp.ready(underneath::io::Interest::READABLE));
    sent(udp.writable());
    sent(udp.readable());
    sent(udp.send(b"x"));
    sent(udp.recv(&mut buf));
    sent(udp.recv_buf(&mut grown));
    sent(udp.recv_buf_from(&mut grown));
    sent(udp.recv_from(&mut buf));
    sent(udp.peek(&mut buf));
    sent(udp.peek_from(&mut buf));
    sent(udp.peek_sender());
    sent(udp.async_io(underneath::io::Interest::READABLE, || Ok(())));
    sent(read.peek(&mut buf));
    sent(read.ready(underneath::io::Interest::READABLE));
    sent(read.readable());
    sent(write.ready(underneath::io::Interest::WRITABLE));
    sent(write.writable());
    #[cfg(windows)]
    if let Ok(server) = net::windows::named_pipe::ServerOptions::new().create(net, r"\\.\pipe\x") {
        sent(server.connect());
    }
    #[cfg(unix)]
    {
        let Ok((stream, _)) = net::UnixStream::pair() else {
            return;
        };
        let Ok((datagram, _)) = net::UnixDatagram::pair() else {
            return;
        };
        let address = stream.local_addr();
        sent(net::UnixStream::connect(net, "/nowhere"));
        if let Ok(address) = &address {
            sent(net::UnixStream::connect_addr(net, address));
        }
        sent(stream.ready(underneath::io::Interest::READABLE));
        sent(stream.readable());
        sent(stream.writable());
        sent(stream.async_io(underneath::io::Interest::READABLE, || Ok(())));
        let (read, write) = stream.into_split();
        sent(read.ready(underneath::io::Interest::READABLE));
        sent(read.readable());
        sent(write.ready(underneath::io::Interest::WRITABLE));
        sent(write.writable());
        if let Ok(listener) = net::UnixListener::bind(net, "/nowhere") {
            sent(listener.accept());
        }
        sent(datagram.send_to(b"x", "/nowhere"));
        sent(datagram.ready(underneath::io::Interest::READABLE));
        sent(datagram.writable());
        sent(datagram.readable());
        sent(datagram.send(b"x"));
        sent(datagram.recv(&mut buf));
        sent(datagram.recv_buf_from(&mut grown));
        sent(datagram.recv_buf(&mut grown));
        sent(datagram.recv_from(&mut buf));
        sent(datagram.async_io(underneath::io::Interest::READABLE, || Ok(())));
        if let Ok(socket) = net::UnixSocket::new_stream(net) {
            sent(socket.connect("/nowhere"));
        }
        if let Ok((sender, receiver)) = net::unix::pipe::pipe() {
            sent(sender.ready(underneath::io::Interest::WRITABLE));
            sent(sender.writable());
            sent(receiver.ready(underneath::io::Interest::READABLE));
            sent(receiver.readable());
        }
    }
}

//! The same code, compiled against `tokio::net` and against
//! `underneath::net`.
//!
//! `mirror!` expands one body twice: once with `tokio::net` and once with
//! `underneath::net`. The only difference between the two expansions is
//! how a constructor is called: `plain!` calls it with its own arguments,
//! as tokio has it, and `with_handle!` puts the session's handle first, as
//! the crate has it. Every other line is the same text.
//!
//! The body uses every public item of `tokio::net` on the system it is
//! built for, the way a program would: every type and every method of each,
//! with arguments of the exact types tokio takes and each result bound to
//! the exact type tokio returns; each future awaited and each `io::Result`
//! taken apart with `?`; the halves of a split stream and their
//! `reunite`; every address form `ToSocketAddrs` accepts; the traits each
//! type implements; deprecated methods, each under `expect(deprecated)` so
//! that a method deprecated on only one side fails too; and the Unix
//! items, `net::unix::pipe` among them. tokio's Windows named pipes
//! (`net::windows`) are not covered.
//!
//! The body is a compile check: the functions that make sockets are built
//! and never run, except `echo`, which sends a few bytes over loopback on each side to
//! show the expansion is real code.
//!
//! When the crate renames an item, changes the type of an argument or of a
//! result, drops a trait implementation, or moves an item to another path,
//! the expansion for `underneath::net` fails to compile, and this test with
//! it. The constructors that take the handle are the ones `with_handle!`
//! is used for; one that gains or loses the handle fails to compile too.
//! What the crate must lack by design (`AsFd` and `AsRawFd` on `TcpStream`
//! and `TcpListener`, `FromRawFd`, and `TryFrom` of the standard library's
//! sockets) is not used here.

use std::sync::LazyLock;

use underneath::{Config, Keep, Net, Session};

/// The handle of a session that keeps nothing, for the crate's expansion.
static NET: LazyLock<Net> = LazyLock::new(|| {
    Session::new(Config::new("mirror").keep(Keep::Nothing))
        .unwrap()
        .net()
});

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

/// Expands the body, with `net` standing for `$net` and `$new!` calling
/// each constructor.
macro_rules! mirror {
    ($($net:ident)::+, $new:ident) => {
        use std::fmt::Debug;
        use std::io::{self, IoSlice, IoSliceMut};
        #[cfg(unix)]
        use std::net::Shutdown;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
        use std::task::{Context, Poll, Waker};
        use std::time::Duration;

        use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
        use tokio::io::{Interest, ReadBuf, Ready};

        use $($net)::+ as net;

        fn context() -> Context<'static> {
            Context::from_waker(Waker::noop())
        }

        fn is_debug<T: Debug>() {}
        fn is_send_sync<T: Send + Sync>() {}
        fn is_unpin<T: Unpin>() {}
        fn is_async_read<T: AsyncRead>() {}
        fn is_async_write<T: AsyncWrite>() {}
        fn is_error<T: std::error::Error>() {}
        fn is_addresses<T: net::ToSocketAddrs>(_: T) {}
        fn is_addresses_unsized<T: net::ToSocketAddrs + ?Sized>() {}
        fn is_iterator_of_addresses(_: impl Iterator<Item = SocketAddr>) {}

        /// Sends a few bytes over loopback and returns what came back.
        pub(crate) async fn echo() -> io::Result<Vec<u8>> {
            let listener: net::TcpListener = $new!(net::TcpListener::bind("127.0.0.1:0")).await?;
            let address: SocketAddr = listener.local_addr()?;
            let mut client: net::TcpStream = $new!(net::TcpStream::connect(address)).await?;
            let (mut server, peer): (net::TcpStream, SocketAddr) = listener.accept().await?;
            assert_eq!(peer, client.local_addr()?);
            client.write_all(b"mirror").await?;
            let mut read = [0; 6];
            server.read_exact(&mut read).await?;
            server.write_all(&read).await?;
            drop(server);
            let mut back = Vec::new();
            client.read_to_end(&mut back).await?;
            Ok(back)
        }

        pub(crate) fn traits() {
            is_debug::<net::TcpListener>();
            is_debug::<net::TcpSocket>();
            is_debug::<net::TcpStream>();
            is_debug::<net::UdpSocket>();
            is_debug::<net::tcp::ReadHalf<'static>>();
            is_debug::<net::tcp::WriteHalf<'static>>();
            is_debug::<net::tcp::OwnedReadHalf>();
            is_debug::<net::tcp::OwnedWriteHalf>();
            is_debug::<net::tcp::ReuniteError>();
            is_error::<net::tcp::ReuniteError>();
            is_send_sync::<net::TcpListener>();
            is_send_sync::<net::TcpSocket>();
            is_send_sync::<net::TcpStream>();
            is_send_sync::<net::UdpSocket>();
            is_send_sync::<net::tcp::ReadHalf<'static>>();
            is_send_sync::<net::tcp::WriteHalf<'static>>();
            is_send_sync::<net::tcp::OwnedReadHalf>();
            is_send_sync::<net::tcp::OwnedWriteHalf>();
            is_send_sync::<net::tcp::ReuniteError>();
            is_unpin::<net::TcpStream>();
            is_async_read::<net::TcpStream>();
            is_async_write::<net::TcpStream>();
            is_async_read::<net::tcp::ReadHalf<'static>>();
            is_async_write::<net::tcp::WriteHalf<'static>>();
            is_async_read::<net::tcp::OwnedReadHalf>();
            is_async_write::<net::tcp::OwnedWriteHalf>();
            #[cfg(unix)]
            {
                use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
                fn is_fd<T: AsFd + AsRawFd>() {}
                fn is_into_raw_fd<T: IntoRawFd>() {}
                is_fd::<net::TcpSocket>();
                is_fd::<net::UdpSocket>();
                is_into_raw_fd::<net::TcpSocket>();
            }
        }

        pub(crate) fn addresses() {
            let v4 = Ipv4Addr::LOCALHOST;
            let v6 = Ipv6Addr::LOCALHOST;
            let address = SocketAddr::new(IpAddr::V4(v4), 80);
            let list = [address];
            is_addresses(address);
            is_addresses(SocketAddrV4::new(v4, 80));
            is_addresses(SocketAddrV6::new(v6, 80, 0, 0));
            is_addresses((IpAddr::V6(v6), 80));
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

        pub(crate) async fn lookups() -> io::Result<()> {
            is_iterator_of_addresses($new!(net::lookup_host("localhost:80")).await?);
            is_iterator_of_addresses($new!(net::lookup_host(("localhost", 80))).await?);
            is_iterator_of_addresses($new!(net::lookup_host(String::from("localhost:80"))).await?);
            Ok(())
        }

        pub(crate) async fn tcp_listener() -> io::Result<()> {
            let listener: net::TcpListener = $new!(net::TcpListener::bind("127.0.0.1:0")).await?;
            let _: net::TcpListener = $new!(net::TcpListener::bind(("127.0.0.1", 0))).await?;
            let _: net::TcpListener =
                $new!(net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))).await?;
            let accepted: (net::TcpStream, SocketAddr) = listener.accept().await?;
            drop(accepted);
            let polled: Poll<io::Result<(net::TcpStream, SocketAddr)>> =
                listener.poll_accept(&mut context());
            drop(polled);
            let _: SocketAddr = listener.local_addr()?;
            let ttl: u32 = listener.ttl()?;
            let (): () = listener.set_ttl(ttl)?;
            let _: Option<io::Error> = listener.take_error()?;
            let standard: std::net::TcpListener = listener.into_std()?;
            let _: net::TcpListener = $new!(net::TcpListener::from_std(standard))?;
            Ok(())
        }

        pub(crate) async fn tcp_socket() -> io::Result<()> {
            let socket: net::TcpSocket = $new!(net::TcpSocket::new_v4())?;
            let _: net::TcpSocket = $new!(net::TcpSocket::new_v6())?;
            let on: bool = socket.keepalive()?;
            let (): () = socket.set_keepalive(on)?;
            let on: bool = socket.reuseaddr()?;
            let (): () = socket.set_reuseaddr(on)?;
            #[cfg(all(
                unix,
                not(target_os = "solaris"),
                not(target_os = "illumos"),
                not(target_os = "cygwin"),
                not(target_os = "nuttx"),
            ))]
            {
                let on: bool = socket.reuseport()?;
                let (): () = socket.set_reuseport(on)?;
            }
            let size: u32 = socket.send_buffer_size()?;
            let (): () = socket.set_send_buffer_size(size)?;
            let size: u32 = socket.recv_buffer_size()?;
            let (): () = socket.set_recv_buffer_size(size)?;
            let linger: Option<Duration> = socket.linger()?;
            #[expect(deprecated)]
            let (): () = socket.set_linger(linger)?;
            let (): () = socket.set_zero_linger()?;
            let on: bool = socket.nodelay()?;
            let (): () = socket.set_nodelay(on)?;
            #[cfg(any(
                target_os = "android",
                target_os = "dragonfly",
                target_os = "freebsd",
                target_os = "fuchsia",
                target_os = "linux",
                target_os = "macos",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "cygwin",
            ))]
            {
                let class: u32 = socket.tclass_v6()?;
                let (): () = socket.set_tclass_v6(class)?;
            }
            #[cfg(not(any(
                target_os = "fuchsia",
                target_os = "redox",
                target_os = "solaris",
                target_os = "illumos",
                target_os = "haiku",
                target_os = "wasi",
            )))]
            {
                let tos: u32 = socket.tos_v4()?;
                let (): () = socket.set_tos_v4(tos)?;
                #[expect(deprecated)]
                let tos: u32 = socket.tos()?;
                #[expect(deprecated)]
                let (): () = socket.set_tos(tos)?;
            }
            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            {
                let device: Option<Vec<u8>> = socket.device()?;
                let (): () = socket.bind_device(device.as_deref())?;
            }
            let address: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 0));
            let (): () = socket.bind(address)?;
            let _: SocketAddr = socket.local_addr()?;
            let _: Option<io::Error> = socket.take_error()?;
            let backlog: u32 = 128;
            let _: net::TcpListener = socket.listen(backlog)?;
            let socket: net::TcpSocket = $new!(net::TcpSocket::new_v4())?;
            let stream: net::TcpStream = socket.connect(address).await?;
            let standard: std::net::TcpStream = stream.into_std()?;
            let _: net::TcpSocket = $new!(net::TcpSocket::from_std_stream(standard));
            Ok(())
        }

        pub(crate) async fn tcp_stream() -> io::Result<()> {
            let mut stream: net::TcpStream = $new!(net::TcpStream::connect("127.0.0.1:80")).await?;
            let _: net::TcpStream = $new!(net::TcpStream::connect(("127.0.0.1", 80))).await?;
            let _: net::TcpStream =
                $new!(net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], 80)))).await?;
            let _: &net::TcpStream = stream.as_ref();
            let _: SocketAddr = stream.local_addr()?;
            let _: SocketAddr = stream.peer_addr()?;
            let _: Option<io::Error> = stream.take_error()?;
            let mut cx = context();
            let mut bytes = [0; 8];
            let mut buf = ReadBuf::new(&mut bytes);
            let _: Poll<io::Result<usize>> = stream.poll_peek(&mut cx, &mut buf);
            let _: Poll<io::Result<()>> = stream.poll_read_ready(&mut cx);
            let _: Poll<io::Result<()>> = stream.poll_write_ready(&mut cx);
            let _: Ready = stream.ready(Interest::READABLE | Interest::WRITABLE).await?;
            let (): () = stream.readable().await?;
            let (): () = stream.writable().await?;
            let _: usize = stream.peek(&mut bytes).await?;
            let _: usize = stream.try_read(&mut bytes)?;
            let _: usize = stream.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
            let mut vec: Vec<u8> = Vec::with_capacity(8);
            let _: usize = stream.try_read_buf(&mut vec)?;
            let _: usize = stream.try_write(b"x")?;
            let _: usize = stream.try_write_vectored(&[IoSlice::new(b"x")])?;
            let _: usize = stream.try_io(Interest::READABLE, || Ok(0_usize))?;
            let _: usize = stream.async_io(Interest::READABLE, || Ok(0_usize)).await?;
            let on: bool = stream.nodelay()?;
            let (): () = stream.set_nodelay(on)?;
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "fuchsia",
                target_os = "cygwin",
            ))]
            {
                let on: bool = stream.quickack()?;
                let (): () = stream.set_quickack(on)?;
            }
            let linger: Option<Duration> = stream.linger()?;
            #[expect(deprecated)]
            let (): () = stream.set_linger(linger)?;
            let (): () = stream.set_zero_linger()?;
            let ttl: u32 = stream.ttl()?;
            let (): () = stream.set_ttl(ttl)?;
            {
                let (read, write): (net::tcp::ReadHalf<'_>, net::tcp::WriteHalf<'_>) =
                    stream.split();
                tcp_borrowed_halves(read, write).await?;
            }
            let (read, write): (net::tcp::OwnedReadHalf, net::tcp::OwnedWriteHalf) =
                stream.into_split();
            let stream: net::TcpStream = tcp_owned_halves(read, write).await?;
            let standard: std::net::TcpStream = stream.into_std()?;
            let _: net::TcpStream = $new!(net::TcpStream::from_std(standard))?;
            Ok(())
        }

        async fn tcp_borrowed_halves(
            mut read: net::tcp::ReadHalf<'_>,
            write: net::tcp::WriteHalf<'_>,
        ) -> io::Result<()> {
            let mut bytes = [0; 8];
            let mut buf = ReadBuf::new(&mut bytes);
            let mut cx = context();
            let _: &net::TcpStream = read.as_ref();
            let _: &net::TcpStream = write.as_ref();
            let _: Poll<io::Result<usize>> = read.poll_peek(&mut cx, &mut buf);
            let _: usize = read.peek(&mut bytes).await?;
            let _: Ready = read.ready(Interest::READABLE).await?;
            let (): () = read.readable().await?;
            let _: usize = read.try_read(&mut bytes)?;
            let _: usize = read.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
            let mut vec: Vec<u8> = Vec::new();
            let _: usize = read.try_read_buf(&mut vec)?;
            let _: SocketAddr = read.local_addr()?;
            let _: SocketAddr = read.peer_addr()?;
            let _: Ready = write.ready(Interest::WRITABLE).await?;
            let (): () = write.writable().await?;
            let _: usize = write.try_write(b"x")?;
            let _: usize = write.try_write_vectored(&[IoSlice::new(b"x")])?;
            let _: SocketAddr = write.local_addr()?;
            let _: SocketAddr = write.peer_addr()?;
            Ok(())
        }

        async fn tcp_owned_halves(
            mut read: net::tcp::OwnedReadHalf,
            write: net::tcp::OwnedWriteHalf,
        ) -> io::Result<net::TcpStream> {
            let mut bytes = [0; 8];
            let mut buf = ReadBuf::new(&mut bytes);
            let mut cx = context();
            let _: &net::TcpStream = read.as_ref();
            let _: &net::TcpStream = write.as_ref();
            let _: Poll<io::Result<usize>> = read.poll_peek(&mut cx, &mut buf);
            let _: usize = read.peek(&mut bytes).await?;
            let _: Ready = read.ready(Interest::READABLE).await?;
            let (): () = read.readable().await?;
            let _: usize = read.try_read(&mut bytes)?;
            let _: usize = read.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
            let mut vec: Vec<u8> = Vec::new();
            let _: usize = read.try_read_buf(&mut vec)?;
            let _: SocketAddr = read.local_addr()?;
            let _: SocketAddr = read.peer_addr()?;
            let _: Ready = write.ready(Interest::WRITABLE).await?;
            let (): () = write.writable().await?;
            let _: usize = write.try_write(b"x")?;
            let _: usize = write.try_write_vectored(&[IoSlice::new(b"x")])?;
            let _: SocketAddr = write.local_addr()?;
            let _: SocketAddr = write.peer_addr()?;
            let joined: Result<net::TcpStream, net::tcp::ReuniteError> = read.reunite(write);
            let stream = match joined {
                Ok(stream) => stream,
                Err(net::tcp::ReuniteError(read, write)) => {
                    let _: net::tcp::OwnedReadHalf = read;
                    let (): () = write.forget();
                    return Err(io::ErrorKind::Other.into());
                }
            };
            let (read, write) = stream.into_split();
            let joined: Result<net::TcpStream, net::tcp::ReuniteError> = write.reunite(read);
            joined.map_err(io::Error::other)
        }

        pub(crate) async fn udp_socket() -> io::Result<()> {
            let socket: net::UdpSocket = $new!(net::UdpSocket::bind("127.0.0.1:0")).await?;
            let _: net::UdpSocket = $new!(net::UdpSocket::bind(("127.0.0.1", 0))).await?;
            let address: SocketAddr = socket.local_addr()?;
            let (): () = socket.connect(address).await?;
            let (): () = socket.connect("127.0.0.1:9").await?;
            let _: SocketAddr = socket.peer_addr()?;
            let _: Option<io::Error> = socket.take_error()?;
            let mut bytes = [0; 8];
            let mut vec: Vec<u8> = Vec::new();
            let mut cx = context();
            let _: Ready = socket.ready(Interest::READABLE).await?;
            let (): () = socket.readable().await?;
            let (): () = socket.writable().await?;
            let _: Poll<io::Result<()>> = socket.poll_recv_ready(&mut cx);
            let _: Poll<io::Result<()>> = socket.poll_send_ready(&mut cx);
            let _: usize = socket.send(b"x").await?;
            let _: usize = socket.try_send(b"x")?;
            let _: Poll<io::Result<usize>> = socket.poll_send(&mut cx, b"x");
            let _: usize = socket.send_to(b"x", address).await?;
            let _: usize = socket.send_to(b"x", "127.0.0.1:9").await?;
            let _: usize = socket.try_send_to(b"x", address)?;
            let _: Poll<io::Result<usize>> = socket.poll_send_to(&mut cx, b"x", address);
            let _: usize = socket.recv(&mut bytes).await?;
            let _: usize = socket.try_recv(&mut bytes)?;
            let _: usize = socket.recv_buf(&mut vec).await?;
            let _: usize = socket.try_recv_buf(&mut vec)?;
            let _: (usize, SocketAddr) = socket.recv_from(&mut bytes).await?;
            let _: (usize, SocketAddr) = socket.try_recv_from(&mut bytes)?;
            let _: (usize, SocketAddr) = socket.recv_buf_from(&mut vec).await?;
            let _: (usize, SocketAddr) = socket.try_recv_buf_from(&mut vec)?;
            let _: usize = socket.peek(&mut bytes).await?;
            let _: usize = socket.try_peek(&mut bytes)?;
            let _: (usize, SocketAddr) = socket.peek_from(&mut bytes).await?;
            let _: (usize, SocketAddr) = socket.try_peek_from(&mut bytes)?;
            let _: SocketAddr = socket.peek_sender().await?;
            let _: SocketAddr = socket.try_peek_sender()?;
            {
                let mut buf = ReadBuf::new(&mut bytes);
                let _: Poll<io::Result<()>> = socket.poll_recv(&mut cx, &mut buf);
                let _: Poll<io::Result<SocketAddr>> = socket.poll_recv_from(&mut cx, &mut buf);
                let _: Poll<io::Result<()>> = socket.poll_peek(&mut cx, &mut buf);
                let _: Poll<io::Result<SocketAddr>> = socket.poll_peek_from(&mut cx, &mut buf);
            }
            let _: Poll<io::Result<SocketAddr>> = socket.poll_peek_sender(&mut cx);
            let _: usize = socket.try_io(Interest::READABLE, || Ok(0_usize))?;
            let _: usize = socket.async_io(Interest::READABLE, || Ok(0_usize)).await?;
            let on: bool = socket.broadcast()?;
            let (): () = socket.set_broadcast(on)?;
            let on: bool = socket.multicast_loop_v4()?;
            let (): () = socket.set_multicast_loop_v4(on)?;
            let on: bool = socket.multicast_loop_v6()?;
            let (): () = socket.set_multicast_loop_v6(on)?;
            let ttl: u32 = socket.multicast_ttl_v4()?;
            let (): () = socket.set_multicast_ttl_v4(ttl)?;
            let ttl: u32 = socket.ttl()?;
            let (): () = socket.set_ttl(ttl)?;
            let group = Ipv4Addr::new(224, 0, 0, 1);
            let interface = Ipv4Addr::UNSPECIFIED;
            let (): () = socket.join_multicast_v4(group, interface)?;
            let (): () = socket.leave_multicast_v4(group, interface)?;
            let group6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
            let index: u32 = 0;
            let (): () = socket.join_multicast_v6(&group6, index)?;
            let (): () = socket.leave_multicast_v6(&group6, index)?;
            #[cfg(any(
                target_os = "android",
                target_os = "dragonfly",
                target_os = "freebsd",
                target_os = "fuchsia",
                target_os = "linux",
                target_os = "macos",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "cygwin",
            ))]
            {
                let class: u32 = socket.tclass_v6()?;
                let (): () = socket.set_tclass_v6(class)?;
            }
            #[cfg(not(any(
                target_os = "fuchsia",
                target_os = "redox",
                target_os = "solaris",
                target_os = "illumos",
                target_os = "haiku",
                target_os = "wasi",
            )))]
            {
                let tos: u32 = socket.tos_v4()?;
                let (): () = socket.set_tos_v4(tos)?;
                #[expect(deprecated)]
                let tos: u32 = socket.tos()?;
                #[expect(deprecated)]
                let (): () = socket.set_tos(tos)?;
            }
            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            {
                let device: Option<Vec<u8>> = socket.device()?;
                let (): () = socket.bind_device(device.as_deref())?;
            }
            let standard: std::net::UdpSocket = socket.into_std()?;
            let _: net::UdpSocket = $new!(net::UdpSocket::from_std(standard))?;
            Ok(())
        }

        #[cfg(unix)]
        pub(crate) fn unix_traits() {
            use std::hash::Hash;
            use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
            fn is_fd<T: AsFd + AsRawFd>() {}
            fn is_into_raw_fd<T: IntoRawFd>() {}
            fn is_value<T: Clone + Copy + Debug + Eq + Hash + PartialEq>() {}
            fn is_options<T: Clone + Debug + Default>() {}
            is_debug::<net::UnixDatagram>();
            is_debug::<net::UnixListener>();
            is_debug::<net::UnixSocket>();
            is_debug::<net::UnixStream>();
            is_debug::<net::unix::ReadHalf<'static>>();
            is_debug::<net::unix::WriteHalf<'static>>();
            is_debug::<net::unix::OwnedReadHalf>();
            is_debug::<net::unix::OwnedWriteHalf>();
            is_debug::<net::unix::ReuniteError>();
            is_debug::<net::unix::SocketAddr>();
            is_debug::<net::unix::pipe::Sender>();
            is_debug::<net::unix::pipe::Receiver>();
            is_error::<net::unix::ReuniteError>();
            is_send_sync::<net::UnixDatagram>();
            is_send_sync::<net::UnixListener>();
            is_send_sync::<net::UnixSocket>();
            is_send_sync::<net::UnixStream>();
            is_send_sync::<net::unix::OwnedReadHalf>();
            is_send_sync::<net::unix::OwnedWriteHalf>();
            is_send_sync::<net::unix::pipe::Sender>();
            is_send_sync::<net::unix::pipe::Receiver>();
            is_fd::<net::UnixDatagram>();
            is_fd::<net::UnixListener>();
            is_fd::<net::UnixSocket>();
            is_fd::<net::UnixStream>();
            is_fd::<net::unix::pipe::Sender>();
            is_fd::<net::unix::pipe::Receiver>();
            is_into_raw_fd::<net::UnixSocket>();
            is_async_read::<net::UnixStream>();
            is_async_write::<net::UnixStream>();
            is_async_read::<net::unix::ReadHalf<'static>>();
            is_async_write::<net::unix::WriteHalf<'static>>();
            is_async_read::<net::unix::OwnedReadHalf>();
            is_async_write::<net::unix::OwnedWriteHalf>();
            is_async_read::<net::unix::pipe::Receiver>();
            is_async_write::<net::unix::pipe::Sender>();
            is_value::<net::unix::Permissions>();
            is_value::<net::unix::UCred>();
            is_options::<net::unix::pipe::OpenOptions>();
            let _: net::unix::uid_t = 0_u32;
            let _: net::unix::gid_t = 0_u32;
            let _: net::unix::pid_t = 0_i32;
        }

        #[cfg(unix)]
        pub(crate) async fn unix_stream(path: &std::path::Path) -> io::Result<()> {
            let (one, _other): (net::UnixStream, net::UnixStream) = net::UnixStream::pair()?;
            let mut stream: net::UnixStream = $new!(net::UnixStream::connect(path)).await?;
            let address: net::unix::SocketAddr = stream.peer_addr()?;
            let _: net::UnixStream = $new!(net::UnixStream::connect_addr(&address)).await?;
            let _: &net::UnixStream = stream.as_ref();
            let _: net::unix::SocketAddr = stream.local_addr()?;
            let credentials: net::unix::UCred = stream.peer_cred()?;
            let _: net::unix::uid_t = credentials.uid();
            let _: net::unix::gid_t = credentials.gid();
            let _: Option<net::unix::pid_t> = credentials.pid();
            let _: Option<io::Error> = stream.take_error()?;
            let mut cx = context();
            let mut bytes = [0; 8];
            let mut vec: Vec<u8> = Vec::new();
            let _: Poll<io::Result<()>> = stream.poll_read_ready(&mut cx);
            let _: Poll<io::Result<()>> = stream.poll_write_ready(&mut cx);
            let _: Ready = stream.ready(Interest::READABLE).await?;
            let (): () = stream.readable().await?;
            let (): () = stream.writable().await?;
            let _: usize = stream.try_read(&mut bytes)?;
            let _: usize = stream.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
            let _: usize = stream.try_read_buf(&mut vec)?;
            let _: usize = stream.try_write(b"x")?;
            let _: usize = stream.try_write_vectored(&[IoSlice::new(b"x")])?;
            let _: usize = stream.try_io(Interest::READABLE, || Ok(0_usize))?;
            let _: usize = stream.async_io(Interest::READABLE, || Ok(0_usize)).await?;
            {
                let (read, write): (net::unix::ReadHalf<'_>, net::unix::WriteHalf<'_>) =
                    stream.split();
                let _: &net::UnixStream = read.as_ref();
                let _: &net::UnixStream = write.as_ref();
                let _: Ready = read.ready(Interest::READABLE).await?;
                let (): () = read.readable().await?;
                let _: usize = read.try_read(&mut bytes)?;
                let _: usize = read.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
                let _: usize = read.try_read_buf(&mut vec)?;
                let _: net::unix::SocketAddr = read.local_addr()?;
                let _: net::unix::SocketAddr = read.peer_addr()?;
                let _: Ready = write.ready(Interest::WRITABLE).await?;
                let (): () = write.writable().await?;
                let _: usize = write.try_write(b"x")?;
                let _: usize = write.try_write_vectored(&[IoSlice::new(b"x")])?;
                let _: net::unix::SocketAddr = write.local_addr()?;
                let _: net::unix::SocketAddr = write.peer_addr()?;
            }
            let (read, write): (net::unix::OwnedReadHalf, net::unix::OwnedWriteHalf) =
                stream.into_split();
            let _: &net::UnixStream = read.as_ref();
            let _: &net::UnixStream = write.as_ref();
            let _: Ready = read.ready(Interest::READABLE).await?;
            let (): () = read.readable().await?;
            let _: usize = read.try_read(&mut bytes)?;
            let _: usize = read.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
            let _: usize = read.try_read_buf(&mut vec)?;
            let _: net::unix::SocketAddr = read.local_addr()?;
            let _: net::unix::SocketAddr = read.peer_addr()?;
            let _: Ready = write.ready(Interest::WRITABLE).await?;
            let (): () = write.writable().await?;
            let _: usize = write.try_write(b"x")?;
            let _: usize = write.try_write_vectored(&[IoSlice::new(b"x")])?;
            let _: net::unix::SocketAddr = write.local_addr()?;
            let _: net::unix::SocketAddr = write.peer_addr()?;
            let joined: Result<net::UnixStream, net::unix::ReuniteError> = read.reunite(write);
            let stream = match joined {
                Ok(stream) => stream,
                Err(net::unix::ReuniteError(read, write)) => {
                    let _: net::unix::OwnedReadHalf = read;
                    let (): () = write.forget();
                    return Err(io::ErrorKind::Other.into());
                }
            };
            let (read, write) = stream.into_split();
            let joined: Result<net::UnixStream, net::unix::ReuniteError> = write.reunite(read);
            let stream = joined.map_err(io::Error::other)?;
            let standard: std::os::unix::net::UnixStream = stream.into_std()?;
            let _: net::UnixStream = $new!(net::UnixStream::from_std(standard))?;
            drop(one);
            Ok(())
        }

        #[cfg(unix)]
        pub(crate) async fn unix_listener(path: &std::path::Path) -> io::Result<()> {
            let listener: net::UnixListener = $new!(net::UnixListener::bind(path))?;
            let _: net::UnixListener = $new!(net::UnixListener::bind(path.to_owned()))?;
            let address: net::unix::SocketAddr = listener.local_addr()?;
            let _: Option<&std::path::Path> = address.as_pathname();
            let _: bool = address.is_unnamed();
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let _: Option<&[u8]> = address.as_abstract_name();
            let standard_address: std::os::unix::net::SocketAddr = address.clone().into();
            let _: net::unix::SocketAddr = standard_address.into();
            let _: net::UnixListener = $new!(net::UnixListener::bind_addr(&address))?;
            let _: (net::UnixStream, net::unix::SocketAddr) = listener.accept().await?;
            let _: Poll<io::Result<(net::UnixStream, net::unix::SocketAddr)>> =
                listener.poll_accept(&mut context());
            let _: Option<io::Error> = listener.take_error()?;
            let standard: std::os::unix::net::UnixListener = listener.into_std()?;
            let _: net::UnixListener = $new!(net::UnixListener::from_std(standard))?;
            Ok(())
        }

        #[cfg(unix)]
        pub(crate) async fn unix_socket(path: &std::path::Path) -> io::Result<()> {
            let socket: net::UnixSocket = $new!(net::UnixSocket::new_stream())?;
            let mode: net::unix::mode_t = 0o600;
            let permissions: net::unix::Permissions = net::unix::Permissions::from_mode(mode);
            let _: net::unix::mode_t = permissions.mode();
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let (): () = socket.set_permissions(permissions)?;
            let (): () = socket.bind(path)?;
            let backlog: u32 = 128;
            let _: net::UnixListener = socket.listen(backlog)?;
            let socket: net::UnixSocket = $new!(net::UnixSocket::new_stream())?;
            let _: net::UnixStream = socket.connect(path).await?;
            let socket: net::UnixSocket = $new!(net::UnixSocket::new_datagram())?;
            let _: net::UnixDatagram = socket.datagram()?;
            Ok(())
        }

        #[cfg(unix)]
        pub(crate) async fn unix_datagram(path: &std::path::Path) -> io::Result<()> {
            let (one, _other): (net::UnixDatagram, net::UnixDatagram) = net::UnixDatagram::pair()?;
            let socket: net::UnixDatagram = $new!(net::UnixDatagram::bind(path))?;
            let _: net::UnixDatagram = $new!(net::UnixDatagram::unbound())?;
            let (): () = socket.connect(path)?;
            let _: net::unix::SocketAddr = socket.local_addr()?;
            let _: net::unix::SocketAddr = socket.peer_addr()?;
            let _: Option<io::Error> = socket.take_error()?;
            let (): () = socket.shutdown(Shutdown::Both)?;
            let mut bytes = [0; 8];
            let mut vec: Vec<u8> = Vec::new();
            let mut cx = context();
            let _: Ready = socket.ready(Interest::READABLE).await?;
            let (): () = socket.readable().await?;
            let (): () = socket.writable().await?;
            let _: Poll<io::Result<()>> = socket.poll_recv_ready(&mut cx);
            let _: Poll<io::Result<()>> = socket.poll_send_ready(&mut cx);
            let _: usize = socket.send(b"x").await?;
            let _: usize = socket.try_send(b"x")?;
            let _: Poll<io::Result<usize>> = socket.poll_send(&mut cx, b"x");
            let _: usize = socket.send_to(b"x", path).await?;
            let _: usize = socket.try_send_to(b"x", path)?;
            let _: Poll<io::Result<usize>> = socket.poll_send_to(&mut cx, b"x", path);
            let _: usize = socket.recv(&mut bytes).await?;
            let _: usize = socket.try_recv(&mut bytes)?;
            let _: usize = socket.recv_buf(&mut vec).await?;
            let _: usize = socket.try_recv_buf(&mut vec)?;
            let _: (usize, net::unix::SocketAddr) = socket.recv_from(&mut bytes).await?;
            let _: (usize, net::unix::SocketAddr) = socket.try_recv_from(&mut bytes)?;
            let _: (usize, net::unix::SocketAddr) = socket.recv_buf_from(&mut vec).await?;
            let _: (usize, net::unix::SocketAddr) = socket.try_recv_buf_from(&mut vec)?;
            {
                let mut buf = ReadBuf::new(&mut bytes);
                let _: Poll<io::Result<()>> = socket.poll_recv(&mut cx, &mut buf);
                let _: Poll<io::Result<net::unix::SocketAddr>> =
                    socket.poll_recv_from(&mut cx, &mut buf);
            }
            let _: usize = socket.try_io(Interest::READABLE, || Ok(0_usize))?;
            let _: usize = socket.async_io(Interest::READABLE, || Ok(0_usize)).await?;
            let standard: std::os::unix::net::UnixDatagram = socket.into_std()?;
            let _: net::UnixDatagram = $new!(net::UnixDatagram::from_std(standard))?;
            drop(one);
            Ok(())
        }

        #[cfg(unix)]
        pub(crate) async fn unix_pipe(path: &std::path::Path) -> io::Result<()> {
            use net::unix::pipe;

            let (sender, receiver): (pipe::Sender, pipe::Receiver) = pipe::pipe()?;
            let mut options: pipe::OpenOptions = pipe::OpenOptions::new();
            let _: pipe::OpenOptions = pipe::OpenOptions::default();
            let _: &mut pipe::OpenOptions = options.unchecked(true);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let _: &mut pipe::OpenOptions = options.read_write(true);
            let _: pipe::Receiver = $new!(options.open_receiver(path))?;
            let _: pipe::Sender = $new!(options.open_sender(path))?;
            let mut cx = context();
            let mut bytes = [0; 8];
            let mut vec: Vec<u8> = Vec::new();
            let _: Ready = sender.ready(Interest::WRITABLE).await?;
            let (): () = sender.writable().await?;
            let _: Poll<io::Result<()>> = sender.poll_write_ready(&mut cx);
            let _: usize = sender.try_write(b"x")?;
            let _: usize = sender.try_write_vectored(&[IoSlice::new(b"x")])?;
            let _: usize = sender.try_io(|| Ok(0_usize))?;
            let _: Ready = receiver.ready(Interest::READABLE).await?;
            let (): () = receiver.readable().await?;
            let _: Poll<io::Result<()>> = receiver.poll_read_ready(&mut cx);
            let _: usize = receiver.try_read(&mut bytes)?;
            let _: usize = receiver.try_read_vectored(&mut [IoSliceMut::new(&mut bytes)])?;
            let _: usize = receiver.try_read_buf(&mut vec)?;
            let _: usize = receiver.try_io(|| Ok(0_usize))?;
            let fd = sender.into_blocking_fd()?;
            let sender: pipe::Sender = pipe::Sender::from_owned_fd(fd)?;
            let fd = sender.into_nonblocking_fd()?;
            let sender: pipe::Sender = pipe::Sender::from_owned_fd_unchecked(fd)?;
            let fd = receiver.into_blocking_fd()?;
            let receiver: pipe::Receiver = pipe::Receiver::from_owned_fd(fd)?;
            let fd = receiver.into_nonblocking_fd()?;
            let receiver: pipe::Receiver = pipe::Receiver::from_owned_fd_unchecked(fd)?;
            let file = std::fs::File::open(path)?;
            let _: pipe::Sender = pipe::Sender::from_file(file.try_clone()?)?;
            let _: pipe::Sender = pipe::Sender::from_file_unchecked(file.try_clone()?)?;
            let _: pipe::Receiver = pipe::Receiver::from_file(file.try_clone()?)?;
            let _: pipe::Receiver = pipe::Receiver::from_file_unchecked(file)?;
            drop((sender, receiver));
            Ok(())
        }
    };
}

/// tokio's side, which makes calls the crate bans everywhere but in
/// its direct module: here, on loopback and in a scratch folder only.
#[expect(
    clippy::disallowed_methods,
    reason = "the side the crate is compared with calls its own sockets"
)]
mod tokio_side {
    mirror!(tokio::net, plain);
}

/// The crate's side, which stays under the ban.
mod underneath_side {
    mirror!(underneath::net, with_handle);
}

#[test]
fn both_expansions_compile() {
    tokio_side::traits();
    underneath_side::traits();
    tokio_side::addresses();
    underneath_side::addresses();
    // Built, never run: each would reach for a peer that is not there.
    let _ = (
        tokio_side::lookups,
        underneath_side::lookups,
        tokio_side::tcp_listener,
        underneath_side::tcp_listener,
        tokio_side::tcp_socket,
        underneath_side::tcp_socket,
        tokio_side::tcp_stream,
        underneath_side::tcp_stream,
        tokio_side::udp_socket,
        underneath_side::udp_socket,
    );
    #[cfg(unix)]
    {
        tokio_side::unix_traits();
        underneath_side::unix_traits();
        let _ = (
            tokio_side::unix_stream,
            underneath_side::unix_stream,
            tokio_side::unix_listener,
            underneath_side::unix_listener,
            tokio_side::unix_socket,
            underneath_side::unix_socket,
            tokio_side::unix_datagram,
            underneath_side::unix_datagram,
            tokio_side::unix_pipe,
            underneath_side::unix_pipe,
        );
    }
}

#[tokio::test]
async fn both_expansions_carry_bytes_over_loopback() {
    assert_eq!(tokio_side::echo().await.unwrap(), b"mirror");
    assert_eq!(underneath_side::echo().await.unwrap(), b"mirror");
}

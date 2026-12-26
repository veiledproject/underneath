//! Blocking networking through Tor, in the shape of `std::net`.
//!
//! This module has the items of `std::net`, with the same names, generic
//! parameters, arguments, return types and traits, and the same meaning, so
//! code written for the standard library's behaves the same here. It keeps
//! the same boundary and gate as [`net`](crate::net): every connection goes
//! through Tor, except connections to private addresses the application
//! gives, which go directly once the gate admits them. Every constructor
//! that reaches the network takes the session's handle, a
//! [`Net`], as its first argument, and addresses go through
//! this module's [`ToSocketAddrs`], which asks no resolver.
//!
//! A direct socket is a standard library socket. A stream through Tor is
//! driven by the crate's own runtime, which starts the first time one is
//! needed, so the application does not need a runtime of its own. A call
//! that goes through Tor fails if it is made from inside an async runtime,
//! because it would block that runtime's thread; use [`net`](crate::net)
//! there. A call on a direct socket made there blocks the thread, as the
//! standard library's does.
//!
//! A [`TcpStream`] may be one through Tor, and a [`TcpListener`] may be on
//! an onion address, neither of which has a socket on this machine, so
//! neither has a file descriptor. No type here can be made from a file
//! descriptor: `FromRawFd` needs unsafe code, which this crate forbids, and
//! `From<OwnedFd>` would take in a socket the gate never saw.
//!
//! This module has no blocking Unix sockets; use the async Unix socket
//! types of [`net`](crate::net) instead.

use std::future::Future;
use std::io::{Read, Write};
use std::iter::FusedIterator;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The standard library's address types, re-exported unchanged so they work
/// with any code that takes them. They are plain values and reach nothing.
pub use std::net::{
    AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6,
};

use crate::Net;
use crate::client::Opens;
use crate::net::target::Target;
use crate::net::target::sealed::Targets;
use crate::net::{Route, TorTarget, unsupported};

/// A value that names one or more socket addresses, for the types of this
/// module, in the shape of `std::net::ToSocketAddrs`.
///
/// It accepts every form the standard trait accepts, and an
/// [`OnionAddr`](crate::onion::OnionAddr) too: every type that implements
/// [`net::ToSocketAddrs`](crate::net::ToSocketAddrs) implements it.
/// Unlike the standard trait, nothing is looked up on this machine: an
/// address is returned as it is, and a name is looked up on `net`, as
/// [`net::lookup_host`](crate::net::lookup_host) describes, blocking the
/// current thread.
///
/// This trait is sealed: only the crate implements it, so no address can
/// reach the types of this module from a resolver.
pub trait ToSocketAddrs: Targets {
    /// The addresses returned.
    type Iter: Iterator<Item = SocketAddr>;

    /// Returns the socket addresses `self` names, blocking the current
    /// thread.
    ///
    /// # Errors
    ///
    /// Fails as [`net::lookup_host`](crate::net::lookup_host) does, and if
    /// a name must be looked up from inside an async runtime.
    fn to_socket_addrs(&self, net: &Net) -> std::io::Result<Self::Iter>;
}

impl<T: crate::net::ToSocketAddrs + ?Sized> ToSocketAddrs for T {
    type Iter = std::vec::IntoIter<SocketAddr>;

    fn to_socket_addrs(&self, net: &Net) -> std::io::Result<Self::Iter> {
        let mut found = Vec::new();
        let mut kept = crate::net::lookup::Kept::default();
        for target in net.targets(self)? {
            match target {
                Target::Address(address) => found.push(address),
                // Those known of a name only of the handle's IP version, as
                // `net::lookup_host` gives them.
                Target::Given(name, address) => {
                    if kept.note(net, &name, address) {
                        found.push(address);
                    }
                }
                Target::Name(name, port) => found
                    .extend(net.block_on(crate::net::lookup::through_tor_at(net, &name, port))??),
            }
        }
        kept.check()?;
        Ok(found.into_iter())
    }
}

/// Returns the error for a call given no address, in the standard library's
/// words.
fn no_addresses() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "could not resolve to any addresses",
    )
}

/// Returns the error of a blocking call whose timeout ran out, as the
/// system reports it for a socket.
fn timed_out() -> std::io::Error {
    std::io::Error::from(if cfg!(windows) {
        std::io::ErrorKind::TimedOut
    } else {
        std::io::ErrorKind::WouldBlock
    })
}

/// Returns the error of a call that would wait on a non-blocking stream or
/// listener through Tor.
fn would_block() -> std::io::Error {
    std::io::ErrorKind::WouldBlock.into()
}

/// A stream through Tor with a lock for each direction.
///
/// One thread may read while another writes, and threads reading, or
/// writing, take turns.
struct TorHalves {
    stream: crate::Stream,
    reading: crate::Turn,
    writing: crate::Turn,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
    /// Whether calls return at once, as last set through any handle.
    at_once: AtomicBool,
}

enum Inner {
    Tor(Arc<TorHalves>, Net),
    Direct(std::net::TcpStream),
}

/// A blocking TCP stream, through Tor or directly to a private address the
/// gate admitted.
///
/// A stream through Tor has no socket on this machine, so methods that
/// inspect or configure a socket fail with `io::ErrorKind::Unsupported`,
/// and it has no file descriptor.
///
/// Data written to a stream through Tor is sent as it is written, without
/// a flush. After the stream is dropped, the crate's own runtime keeps
/// delivering unsent data for up to thirty seconds if the peer does not
/// take it. The peer sees the stream end when the last handle on it is
/// dropped; see [`TcpStream::shutdown`]. A write timeout also limits a
/// flush and a write shutdown, and any timeout includes the time spent
/// waiting for another thread reading or writing the same stream.
///
/// # Additions
///
/// [`TcpStream::onion_circuit`], [`TcpStream::connect_beside`],
/// [`TcpStream::connect_early`] and [`TcpStream::connected`], as the async
/// [`TcpStream`](crate::net::TcpStream) has them.
pub struct TcpStream {
    inner: Inner,
}

impl std::fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            Inner::Tor(..) => f.write_str("TcpStream { through Tor }"),
            Inner::Direct(stream) => stream.fmt(f),
        }
    }
}

/// Returns the error for a zero timeout, which the standard library also
/// refuses.
fn zero_timeout() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "cannot set a 0 duration timeout",
    )
}

/// Runs `future` within `limit`, if one is set, failing as a blocking
/// socket's timeout does.
///
/// The wait for the stream's turn counts against the limit, so a thread
/// with a timeout never waits indefinitely behind another.
async fn limited<T>(
    limit: Option<Duration>,
    future: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, future)
            .await
            .unwrap_or_else(|_| Err(timed_out())),
        None => future.await,
    }
}

impl TcpStream {
    /// Opens a TCP connection to `addr`, through Tor or directly to a
    /// private address once the gate admits it.
    ///
    /// If `addr` yields several addresses, each is tried in turn until one
    /// connects.
    ///
    /// # Errors
    ///
    /// Returns the error from the last address tried.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the standard library's signature, which takes the addresses by value"
    )]
    pub fn connect<A: ToSocketAddrs>(net: &Net, addr: A) -> std::io::Result<TcpStream> {
        Self::open(net, &addr, Opens::Confirmed)
    }

    /// Opens a TCP connection to `addr`, and returns a stream through Tor
    /// before its connection is confirmed, so the first data leaves with the
    /// request to connect, as the async
    /// [`TcpStream::connect_early`](crate::net::TcpStream::connect_early)
    /// does. See there what it saves and what it costs.
    ///
    /// # Errors
    ///
    /// Fails as the async `connect_early` does.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the same signature as `connect`, which takes the addresses by value"
    )]
    pub fn connect_early<A: ToSocketAddrs>(net: &Net, addr: A) -> std::io::Result<TcpStream> {
        Self::open(net, &addr, Opens::Early)
    }

    /// Blocks until the stream is connected, as the async
    /// [`TcpStream::connected`](crate::net::TcpStream::connected) waits for
    /// it: at once, unless the stream is one of
    /// [`TcpStream::connect_early`]. The read timeout does not apply.
    ///
    /// # Errors
    ///
    /// Fails as the async `connected` does, and if called from inside an
    /// async runtime.
    pub fn connected(&self) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(halves, net) => net.block_on(halves.stream.connected())?,
            Inner::Direct(_) => Ok(()),
        }
    }

    /// Opens a connection to `addr`, trying each address in turn, and
    /// returns a stream through Tor as `opens` says.
    fn open(net: &Net, addr: &impl ToSocketAddrs, opens: Opens) -> std::io::Result<TcpStream> {
        let mut last = None;
        for target in net.targets(addr)? {
            match Self::to(net, target, None, opens) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(no_addresses))
    }

    /// Opens a TCP connection to `addr` with a timeout.
    ///
    /// Through Tor, the time includes starting the Tor client, if it has
    /// not started, and building a circuit, which can take far longer than
    /// the connection itself. Start the client first with
    /// [`Session::blocking_start`](crate::Session::blocking_start)
    /// for a timeout that covers the connection alone.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::TimedOut` if the connection takes longer
    /// than `timeout`, and `io::ErrorKind::InvalidInput` for a zero
    /// timeout. Otherwise fails as [`TcpStream::connect`] does.
    pub fn connect_timeout(
        net: &Net,
        addr: &SocketAddr,
        timeout: Duration,
    ) -> std::io::Result<TcpStream> {
        if timeout.is_zero() {
            return Err(zero_timeout());
        }
        Self::to(net, Target::Address(*addr), Some(timeout), Opens::Confirmed)
    }

    fn to(
        net: &Net,
        target: Target,
        timeout: Option<Duration>,
        opens: Opens,
    ) -> std::io::Result<Self> {
        match crate::net::route(target)? {
            Route::Direct(address, exposure) => {
                net.admit(exposure, address)?;
                crate::direct::std_connect(address, timeout)
                    .map(|stream| Self {
                        inner: Inner::Direct(stream),
                    })
                    .map_err(|error| net.failed(address, (error, None)))
            }
            Route::Tor(target) => {
                let isolation = net.isolation_of(&target);
                let connecting = target.connect(net, &isolation, opens);
                let stream = net.block_on(async {
                    match timeout {
                        Some(timeout) => tokio::time::timeout(timeout, connecting)
                            .await
                            .unwrap_or_else(|_| {
                                Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
                            }),
                        None => connecting.await,
                    }
                })??;
                Ok(Self::opened(net, &target, stream))
            }
        }
    }

    /// Wraps `stream`, opened through Tor to `target`, with the address it
    /// was opened to, if it was opened to one.
    fn opened(net: &Net, target: &TorTarget, stream: crate::Stream) -> Self {
        if let TorTarget::Address(peer) | TorTarget::Given(_, peer) = target {
            stream.opened_to(*peer);
        }
        Self::through_tor(net, stream)
    }

    /// Wraps `stream`, a stream through Tor, as a blocking stream.
    pub(crate) fn through_tor(net: &Net, stream: crate::Stream) -> Self {
        Self {
            inner: Inner::Tor(
                Arc::new(TorHalves {
                    stream,
                    reading: crate::Turn::default(),
                    writing: crate::Turn::default(),
                    read_timeout: Mutex::default(),
                    write_timeout: Mutex::default(),
                    at_once: AtomicBool::new(false),
                }),
                net.clone(),
            ),
        }
    }

    /// Returns the remote address of the stream, as the async
    /// [`TcpStream::peer_addr`](crate::net::TcpStream::peer_addr) does.
    ///
    /// For a stream through Tor this is the address it was opened to, or
    /// the address the application gave for the name it was opened to.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor opened
    /// to a name an exit relay looked up or an onion address, or accepted
    /// on an onion address by a listener that does not report its clients'
    /// circuits
    /// ([`TcpListener::set_circuit_addresses`](crate::net::blocking::TcpListener::set_circuit_addresses)).
    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.inner {
            Inner::Tor(halves, _) => halves
                .stream
                .peer()
                .ok_or_else(|| unsupported("the remote address")),
            Inner::Direct(stream) => stream.peer_addr(),
        }
    }

    /// Returns the client circuit the stream came on, for a stream accepted
    /// on an onion address, as the async
    /// [`TcpStream::onion_circuit`](crate::net::TcpStream::onion_circuit)
    /// does, and `None` for any other.
    #[must_use]
    pub fn onion_circuit(&self) -> Option<crate::onion::Circuit> {
        match &self.inner {
            Inner::Tor(halves, _) => halves.stream.circuit().map(crate::onion::Circuit::new),
            Inner::Direct(_) => None,
        }
    }

    /// Opens a connection to `address` through Tor, on the path this
    /// stream was opened on, through the same exit relay, as the async
    /// [`TcpStream::connect_beside`](crate::net::TcpStream::connect_beside)
    /// does, blocking until it is open.
    ///
    /// # Errors
    ///
    /// Fails as the async `connect_beside` does.
    pub fn connect_beside(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        let Inner::Tor(halves, net) = &self.inner else {
            return Err(unsupported("a connection beside a direct stream"));
        };
        let Some(exit) = halves.stream.exit() else {
            return Err(unsupported(
                "a connection beside a stream that leaves through no exit relay",
            ));
        };
        let opened = net
            .block_on(exit.connect(address))?
            .map_err(std::io::Error::from)?;
        opened.opened_to(address);
        Ok(Self::through_tor(net, opened))
    }

    /// Returns the local address of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.inner {
            Inner::Tor(..) => Err(unsupported("a local address")),
            Inner::Direct(stream) => stream.local_addr(),
        }
    }

    /// Shuts down the read, write, or both halves of the stream, for every
    /// handle on it.
    ///
    /// Tor cannot close one direction of a stream, so a stream through Tor
    /// is shut down on this side only and the peer is told nothing. After a
    /// write shutdown, pending data is sent and every later write fails with
    /// `io::ErrorKind::BrokenPipe`; the peer's replies can still be read.
    /// After a read shutdown, unread data is discarded and every later read
    /// returns end of stream. After a write or read shutdown alone, the peer
    /// sees the stream end only when the last handle on it is dropped, so a
    /// protocol whose server waits for the end of the request before it
    /// replies gets no reply through Tor. Shutting down both sends what was
    /// written and then ends the stream for every handle on it, which the
    /// peer sees at once.
    ///
    /// # Errors
    ///
    /// Returns any error from sending the pending data. For a stream through
    /// Tor, fails as a timeout does if the write timeout runs out first; the
    /// write half is then not shut down, and pending data is still sent as
    /// the peer takes it.
    pub fn shutdown(&self, how: Shutdown) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(halves, net) => {
                if how == Shutdown::Read {
                    halves.stream.shutdown_reading();
                    return Ok(());
                }
                let limit = *crate::locked(&halves.write_timeout);
                // Reading is shut down inside the call, so a call that
                // cannot block, inside an async runtime, changes nothing.
                net.block_on(limited(limit, async {
                    if how == Shutdown::Both {
                        halves.stream.shutdown_reading();
                    }
                    let _turn = halves.writing.take().await;
                    halves.stream.clone().shutdown().await?;
                    if how == Shutdown::Both {
                        halves.stream.end();
                    }
                    Ok(())
                }))?
            }
            Inner::Direct(stream) => stream.shutdown(how),
        }
    }

    /// Creates a new handle to the same stream.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            inner: match &self.inner {
                Inner::Tor(halves, net) => Inner::Tor(Arc::clone(halves), net.clone()),
                Inner::Direct(stream) => Inner::Direct(stream.try_clone()?),
            },
        })
    }

    /// Sets the read timeout, or `None` for no limit.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` for a zero duration.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        if dur.is_some_and(|dur| dur.is_zero()) {
            return Err(zero_timeout());
        }
        match &self.inner {
            Inner::Tor(halves, _) => {
                *crate::locked(&halves.read_timeout) = dur;
                Ok(())
            }
            Inner::Direct(stream) => stream.set_read_timeout(dur),
        }
    }

    /// Sets the write timeout, or `None` for no limit.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` for a zero duration.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        if dur.is_some_and(|dur| dur.is_zero()) {
            return Err(zero_timeout());
        }
        match &self.inner {
            Inner::Tor(halves, _) => {
                *crate::locked(&halves.write_timeout) = dur;
                Ok(())
            }
            Inner::Direct(stream) => stream.set_write_timeout(dur),
        }
    }

    /// Returns the read timeout.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn read_timeout(&self) -> std::io::Result<Option<Duration>> {
        match &self.inner {
            Inner::Tor(halves, _) => Ok(*crate::locked(&halves.read_timeout)),
            Inner::Direct(stream) => stream.read_timeout(),
        }
    }

    /// Returns the write timeout.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn write_timeout(&self) -> std::io::Result<Option<Duration>> {
        match &self.inner {
            Inner::Tor(halves, _) => Ok(*crate::locked(&halves.write_timeout)),
            Inner::Direct(stream) => stream.write_timeout(),
        }
    }

    /// Reads data without removing it from the queue.
    ///
    /// # Errors
    ///
    /// Fails as a timeout does if the read timeout runs out, and with
    /// `io::ErrorKind::WouldBlock` on a non-blocking stream with nothing to
    /// read. Other errors from the system or the Tor client are passed on.
    pub fn peek(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(..) if buf.is_empty() => Ok(0),
            Inner::Tor(halves, _) if halves.at_once.load(Ordering::Relaxed) => {
                let _turn = halves.reading.try_take().ok_or_else(would_block)?;
                halves.stream.try_peek(buf)
            }
            Inner::Tor(halves, net) => {
                let limit = *crate::locked(&halves.read_timeout);
                net.block_on(limited(limit, async {
                    let _turn = halves.reading.take().await;
                    halves.stream.peek(buf).await
                }))?
            }
            Inner::Direct(stream) => stream.peek(buf),
        }
    }

    /// Sets the value of the `TCP_NODELAY` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn set_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(..) => Err(unsupported("TCP_NODELAY")),
            Inner::Direct(stream) => stream.set_nodelay(nodelay),
        }
    }

    /// Gets the value of the `TCP_NODELAY` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn nodelay(&self) -> std::io::Result<bool> {
        match &self.inner {
            Inner::Tor(..) => Err(unsupported("TCP_NODELAY")),
            Inner::Direct(stream) => stream.nodelay(),
        }
    }

    /// Sets the value of the `IP_TTL` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn set_ttl(&self, ttl: u32) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(..) => Err(unsupported("IP_TTL")),
            Inner::Direct(stream) => stream.set_ttl(ttl),
        }
    }

    /// Gets the value of the `IP_TTL` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn ttl(&self) -> std::io::Result<u32> {
        match &self.inner {
            Inner::Tor(..) => Err(unsupported("IP_TTL")),
            Inner::Direct(stream) => stream.ttl(),
        }
    }

    /// Returns the value of the `SO_ERROR` option of a direct stream's
    /// socket.
    ///
    /// A stream through Tor has no socket and always returns `None`.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>> {
        match &self.inner {
            Inner::Tor(..) => Ok(None),
            Inner::Direct(stream) => stream.take_error(),
        }
    }

    /// Moves the stream into or out of non-blocking mode, for every handle
    /// on it.
    ///
    /// On a non-blocking stream through Tor, reads, writes, peeks and
    /// flushes return `io::ErrorKind::WouldBlock` at once rather than wait,
    /// as they do on a direct one. A shutdown still waits for what was
    /// written to be sent, within the write timeout.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(halves, _) => {
                halves.at_once.store(nonblocking, Ordering::Relaxed);
                Ok(())
            }
            Inner::Direct(stream) => stream.set_nonblocking(nonblocking),
        }
    }
}

impl Read for &TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(halves, _) if halves.at_once.load(Ordering::Relaxed) => {
                let _turn = halves.reading.try_take().ok_or_else(would_block)?;
                halves.stream.try_read(buf)
            }
            Inner::Tor(halves, net) => {
                let limit = *crate::locked(&halves.read_timeout);
                net.block_on(limited(limit, async {
                    let _turn = halves.reading.take().await;
                    halves.stream.clone().read(buf).await
                }))?
            }
            Inner::Direct(stream) => (&*stream).read(buf),
        }
    }

    fn read_vectored(&mut self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(..) => match bufs.iter_mut().find(|buf| !buf.is_empty()) {
                Some(buf) => self.read(buf),
                None => Ok(0),
            },
            Inner::Direct(stream) => (&*stream).read_vectored(bufs),
        }
    }
}

impl Write for &TcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(halves, _) if halves.at_once.load(Ordering::Relaxed) => {
                let _turn = halves.writing.try_take().ok_or_else(would_block)?;
                halves.stream.try_write(buf)
            }
            Inner::Tor(halves, net) => {
                let limit = *crate::locked(&halves.write_timeout);
                net.block_on(limited(limit, async {
                    let _turn = halves.writing.take().await;
                    halves.stream.clone().write(buf).await
                }))?
            }
            Inner::Direct(stream) => (&*stream).write(buf),
        }
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(..) => match bufs.iter().find(|buf| !buf.is_empty()) {
                Some(buf) => self.write(buf),
                None => Ok(0),
            },
            Inner::Direct(stream) => (&*stream).write_vectored(bufs),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(halves, _) if halves.at_once.load(Ordering::Relaxed) => {
                let _turn = halves.writing.try_take().ok_or_else(would_block)?;
                halves.stream.try_flush()
            }
            Inner::Tor(halves, net) => {
                let limit = *crate::locked(&halves.write_timeout);
                net.block_on(limited(limit, async {
                    let _turn = halves.writing.take().await;
                    halves.stream.clone().flush().await
                }))?
            }
            Inner::Direct(stream) => (&*stream).flush(),
        }
    }
}

impl Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&*self).read(buf)
    }

    fn read_vectored(&mut self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize> {
        (&*self).read_vectored(bufs)
    }
}

impl Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&*self).write(buf)
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        (&*self).write_vectored(bufs)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        (&*self).flush()
    }
}

/// What a blocking listener listens on.
enum ListenerInner {
    /// An onion address, driven by the crate's own runtime.
    Onion(Arc<crate::net::TcpListener>),
    /// A private address of this machine.
    Direct(std::net::TcpListener),
}

/// A blocking TCP listener, on one of the session's onion addresses whose
/// key the session holds, or on a private address the gate admitted.
///
/// A listener on an onion address has no socket on this machine, so it has
/// no file descriptor, and methods that inspect or configure a socket fail
/// with `io::ErrorKind::Unsupported`.
///
/// # Additions
///
/// [`TcpListener::onion_addr`], [`TcpListener::reachable`],
/// [`TcpListener::set_circuit_addresses`] and
/// [`TcpListener::circuit_addresses`], which only a listener on an onion
/// address answers, as the async [`TcpListener`](crate::net::TcpListener)
/// has them.
pub struct TcpListener {
    inner: ListenerInner,
    net: Net,
    /// Whether `accept` is non-blocking, as last set through any handle on
    /// the listener.
    at_once: Arc<AtomicBool>,
}

impl std::fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            ListenerInner::Onion(listener) => listener.fmt(f),
            ListenerInner::Direct(listener) => listener.fmt(f),
        }
    }
}

/// Checks that `address` may be listened on, and passes it through the
/// gate.
fn admit_listening(net: &Net, address: SocketAddr) -> std::io::Result<()> {
    let exposure = crate::net::bound_exposure(address, "listening")?;
    net.admit(exposure, address)
}

/// Returns the error for an operation that has no meaning on an onion
/// address.
fn on_an_onion(what: &str) -> std::io::Error {
    unsupported(&format!("{what} of a listener on an onion address"))
}

impl TcpListener {
    /// Creates a listener bound to `addr`, as the async
    /// [`TcpListener::bind`](crate::net::TcpListener::bind) does.
    ///
    /// `addr` is one of the session's onion addresses and a port, a private
    /// address, or `localhost`. A listener on an IPv6 address accepts IPv6
    /// only, whatever the system's default.
    ///
    /// # Errors
    ///
    /// Fails as the async
    /// [`TcpListener::bind`](crate::net::TcpListener::bind) does.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the standard library's signature, which takes the addresses by value"
    )]
    pub fn bind<A: ToSocketAddrs>(net: &Net, addr: A) -> std::io::Result<TcpListener> {
        let mut last = None;
        for target in net.targets(&addr)? {
            let bound = match target {
                Target::Address(address) | Target::Given(_, address) => {
                    admit_listening(net, address)
                        .and_then(|()| crate::direct::std_listen(address))
                        .map(|listener| Self {
                            inner: ListenerInner::Direct(listener),
                            net: net.clone(),
                            at_once: Arc::default(),
                        })
                }
                Target::Name(name, port) => net
                    .block_on(crate::net::TcpListener::bind(net, (name.as_str(), port)))
                    .and_then(|bound| bound)
                    .map(|listener| Self {
                        inner: ListenerInner::Onion(Arc::new(listener)),
                        net: net.clone(),
                        at_once: Arc::default(),
                    }),
            };
            match bound {
                Ok(listener) => return Ok(listener),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(no_addresses))
    }

    /// Returns the local address of a listener on a private address.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address; use [`TcpListener::onion_addr`] for those. System errors are
    /// passed on.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.inner {
            ListenerInner::Onion(_) => Err(on_an_onion("a local address")),
            ListenerInner::Direct(listener) => listener.local_addr(),
        }
    }

    /// Makes a listener on an onion address report each client's circuit
    /// as the peer address of the streams it accepts from now on, or stops
    /// it, as the async
    /// [`TcpListener::set_circuit_addresses`](crate::net::TcpListener::set_circuit_addresses)
    /// does, where it says why it is off by default. It has no effect on a
    /// listener on a private address.
    pub fn set_circuit_addresses(&self, on: bool) {
        if let ListenerInner::Onion(listener) = &self.inner {
            listener.set_circuit_addresses(on);
        }
    }

    /// Returns whether the listener reports its clients' circuits as their
    /// peer addresses, as the async
    /// [`TcpListener::circuit_addresses`](crate::net::TcpListener::circuit_addresses)
    /// does; always `false` on a private address.
    #[must_use]
    pub fn circuit_addresses(&self) -> bool {
        match &self.inner {
            ListenerInner::Onion(listener) => listener.circuit_addresses(),
            ListenerInner::Direct(_) => false,
        }
    }

    /// Returns the onion address and port the listener is bound to.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on a private
    /// address.
    pub fn onion_addr(&self) -> std::io::Result<crate::onion::OnionAddr> {
        match &self.inner {
            ListenerInner::Onion(listener) => listener.onion_addr(),
            ListenerInner::Direct(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a listener on a private address has no onion address",
            )),
        }
    }

    /// Waits until the listener can be reached, as the async
    /// [`TcpListener::reachable`](crate::net::TcpListener::reachable) does.
    ///
    /// It fails with
    /// [`ErrorKind::NotPublished`](crate::ErrorKind::NotPublished) once the
    /// Tor client has given up publishing the address, and so does every
    /// later call, at once.
    ///
    /// # Errors
    ///
    /// Fails as the async
    /// [`TcpListener::reachable`](crate::net::TcpListener::reachable) does.
    pub fn reachable(&self) -> std::io::Result<()> {
        match &self.inner {
            ListenerInner::Onion(listener) => self.net.block_on(listener.reachable())?,
            ListenerInner::Direct(_) => Ok(()),
        }
    }

    /// Creates a new handle to the same listener.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            inner: match &self.inner {
                ListenerInner::Onion(listener) => ListenerInner::Onion(Arc::clone(listener)),
                ListenerInner::Direct(listener) => ListenerInner::Direct(listener.try_clone()?),
            },
            net: self.net.clone(),
            at_once: Arc::clone(&self.at_once),
        })
    }

    /// Accepts a new incoming connection and returns it with the peer's
    /// address, as the async
    /// [`TcpListener::accept`](crate::net::TcpListener::accept) does.
    ///
    /// On an onion address the peer address is the unspecified address,
    /// `0.0.0.0:0`, because a stream through Tor has none, unless the
    /// listener reports its clients' circuits
    /// ([`TcpListener::set_circuit_addresses`]). On a private address,
    /// connections from public addresses are dropped.
    ///
    /// # Errors
    ///
    /// On a non-blocking listener, returns `io::ErrorKind::WouldBlock` if no
    /// connection is waiting, or, on a private address, once 64 connections
    /// from public addresses have been dropped, even if more are waiting.
    /// On an onion address, fails once the Tor client has ended, with the
    /// final errors the async
    /// [`TcpListener::accept`](crate::net::TcpListener::accept) lists.
    /// Other errors from the system are passed on.
    pub fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        let (stream, from) = match &self.inner {
            ListenerInner::Onion(listener) if self.at_once.load(Ordering::Relaxed) => {
                listener.try_accept()?
            }
            ListenerInner::Onion(listener) => self.net.block_on(listener.accept())??,
            ListenerInner::Direct(listener) => {
                let at_once = self.at_once.load(Ordering::Relaxed);
                let (stream, from) = crate::direct::std_accept(listener, &self.net, at_once)?;
                return Ok((
                    TcpStream {
                        inner: Inner::Direct(stream),
                    },
                    from,
                ));
            }
        };
        let stream = stream
            .into_tor()
            .map_err(|_| std::io::Error::other("a stream through Tor was expected"))?;
        Ok((TcpStream::through_tor(&self.net, stream), from))
    }

    /// Returns an iterator over the connections being received on this
    /// listener.
    pub fn incoming(&self) -> Incoming<'_> {
        Incoming { listener: self }
    }

    /// Sets the value of the `IP_TTL` option for a listener on a private
    /// address.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address.
    pub fn set_ttl(&self, ttl: u32) -> std::io::Result<()> {
        match &self.inner {
            ListenerInner::Onion(_) => Err(on_an_onion("IP_TTL")),
            ListenerInner::Direct(listener) => listener.set_ttl(ttl),
        }
    }

    /// Gets the value of the `IP_TTL` option for a listener on a private
    /// address.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address.
    pub fn ttl(&self) -> std::io::Result<u32> {
        match &self.inner {
            ListenerInner::Onion(_) => Err(on_an_onion("IP_TTL")),
            ListenerInner::Direct(listener) => listener.ttl(),
        }
    }

    /// Returns the value of the `SO_ERROR` option.
    ///
    /// A listener on an onion address has no socket and always returns
    /// `None`.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>> {
        match &self.inner {
            ListenerInner::Onion(_) => Ok(None),
            ListenerInner::Direct(listener) => listener.take_error(),
        }
    }

    /// Moves the listener into or out of non-blocking mode, for every handle
    /// on it.
    ///
    /// On a non-blocking listener, [`TcpListener::accept`] returns
    /// `io::ErrorKind::WouldBlock` at once if no connection is waiting, on
    /// an onion address as on a private one.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        if let ListenerInner::Direct(listener) = &self.inner {
            listener.set_nonblocking(nonblocking)?;
        }
        self.at_once.store(nonblocking, Ordering::Relaxed);
        Ok(())
    }

    /// Sets the value of the `IPV6_V6ONLY` option, which may only be on.
    ///
    /// The crate keeps every listener on an IPv6 address IPv6-only.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for `false`, and for a listener
    /// on an onion address. System errors are passed on.
    #[deprecated(
        since = "1.16.0",
        note = "this option can only be set before the socket is bound"
    )]
    pub fn set_only_v6(&self, only_v6: bool) -> std::io::Result<()> {
        match &self.inner {
            ListenerInner::Onion(_) => Err(on_an_onion("IPV6_V6ONLY")),
            ListenerInner::Direct(_) if !only_v6 => Err(both_versions()),
            ListenerInner::Direct(listener) => crate::direct::std_listener_only_v6(listener),
        }
    }

    /// Gets the value of the `IPV6_V6ONLY` option.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address. System errors are passed on.
    #[deprecated(
        since = "1.16.0",
        note = "this option can only be set before the socket is bound"
    )]
    pub fn only_v6(&self) -> std::io::Result<bool> {
        match &self.inner {
            ListenerInner::Onion(_) => Err(on_an_onion("IPV6_V6ONLY")),
            #[expect(deprecated, reason = "the same call, kept for the same shape")]
            ListenerInner::Direct(listener) => listener.only_v6(),
        }
    }
}

/// Returns the error for a socket of IPv6 that would take in IPv4 too,
/// under addresses the zone rules were never asked about.
fn both_versions() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "a socket of IPv6 that takes in IPv4 too is not made: the crate keeps IPv6 sockets IPv6-only",
    )
}

/// An iterator that infinitely accepts connections on a [`TcpListener`].
#[derive(Debug)]
pub struct Incoming<'a> {
    listener: &'a TcpListener,
}

impl Iterator for Incoming<'_> {
    type Item = std::io::Result<TcpStream>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(self.listener.accept().map(|(stream, _)| stream))
    }
}

impl FusedIterator for Incoming<'_> {}

/// A blocking UDP socket on a private address.
///
/// It sends only to private addresses, each admitted by the gate, and never
/// to a public address, a broadcast address or a multicast group.
/// Admitted destinations are reported, and datagrams from public addresses
/// are dropped, as described for the async
/// [`UdpSocket`](crate::net::UdpSocket).
///
/// A read timeout covers a whole receive, however many datagrams from
/// public addresses it drops. A non-blocking socket fails with
/// `io::ErrorKind::WouldBlock` once it has dropped 64 of them. The timeout
/// and the blocking mode are tracked as set through this type; if they are
/// changed on the socket through its file descriptor, that change is the
/// application's own and is not seen here.
pub struct UdpSocket {
    inner: std::net::UdpSocket,
    net: Net,
    /// The hosts reported, shared with every clone of the socket, which is
    /// the same socket.
    admitted: Arc<Mutex<crate::net::udp::Admitted>>,
    /// How receives wait, as last set through any handle on the socket.
    waits: Arc<Waiting>,
}

/// How a blocking datagram socket waits to receive.
#[derive(Default)]
struct Waiting {
    at_once: AtomicBool,
    read_timeout: Mutex<Option<Duration>>,
}

impl std::fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

/// Returns the error for `what`, which reaches every machine on a
/// network and is never done.
fn refused_to_all(what: &str) -> std::io::Error {
    unsupported(&format!(
        "{what}, which reaches every machine on a network,"
    ))
}

macro_rules! delegate {
    ($($(#[$doc:meta])* fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty;)*) => {$(
        $(#[$doc])*
        ///
        /// # Errors
        ///
        /// Returns any error from the system.
        pub fn $name(&self $(, $arg: $ty)*) -> $ret {
            self.inner.$name($($arg),*)
        }
    )*};
}

impl UdpSocket {
    /// Creates a UDP socket bound to `addr`.
    ///
    /// `addr` must be a private address or `localhost`. If it yields several
    /// addresses, the first one that can be bound is used. A socket on an
    /// IPv6 address takes in IPv6 only, whatever the system's default.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a public address, the
    /// unspecified address (every interface) or a name, and
    /// `io::ErrorKind::PermissionDenied` if the gate refuses the address.
    /// System errors are passed on.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the standard library's signature, which takes the addresses by value"
    )]
    pub fn bind<A: ToSocketAddrs>(net: &Net, addr: A) -> std::io::Result<UdpSocket> {
        let mut last = None;
        for target in net.targets(&addr)? {
            let bound = match target {
                Target::Address(address) | Target::Given(_, address) => {
                    crate::net::bound_exposure(address, "a datagram socket")
                        .and_then(|exposure| net.admit(exposure, address))
                        .and_then(|()| crate::direct::std_udp_bind(address))
                }
                Target::Name(name, _) => Err(unsupported(&format!(
                    "a datagram socket on {name}, a name, which is never looked up here,"
                ))),
            };
            match bound {
                Ok(inner) => return Ok(Self::of(net, inner)),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(no_addresses))
    }

    /// Returns the system socket, which the application takes over.
    pub(crate) fn into_inner(self) -> std::net::UdpSocket {
        self.inner
    }

    pub(crate) fn of(net: &Net, inner: std::net::UdpSocket) -> Self {
        Self {
            inner,
            net: net.clone(),
            admitted: Arc::new(Mutex::new(crate::net::udp::Admitted::new())),
            waits: Arc::default(),
        }
    }

    /// Checks that `target` is a private address a datagram may go to, and
    /// passes it through the gate.
    fn destination(&self, target: Target) -> std::io::Result<SocketAddr> {
        match crate::net::route(target)? {
            Route::Direct(address, exposure) => {
                crate::net::udp::admit(&self.net, &self.admitted, exposure, address)?;
                Ok(address)
            }
            Route::Tor(TorTarget::Address(address)) => Err(unsupported(&format!(
                "a datagram to {address}, as Tor carries none,"
            ))),
            Route::Tor(TorTarget::Host(host, port)) => Err(unsupported(&format!(
                "a datagram to {host}:{port}, as Tor carries none,"
            ))),
            Route::Tor(TorTarget::Given(host, address)) => Err(unsupported(&format!(
                "a datagram to {address}, given for {host}, as Tor carries none,"
            ))),
        }
    }

    /// Sends `buf` to `addr`, a private address the gate admits.
    ///
    /// If `addr` yields several addresses, the datagram goes to the first.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a public address or a name,
    /// and `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// address. System errors are passed on.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the standard library's signature, which takes the addresses by value"
    )]
    pub fn send_to<A: ToSocketAddrs>(&self, buf: &[u8], addr: A) -> std::io::Result<usize> {
        let target = self.net.targets(&addr)?.into_iter().next().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no addresses to send data to",
            )
        })?;
        let address = self.destination(target)?;
        crate::direct::std_udp_send_to(&self.inner, buf, address)
    }

    /// Connects the socket to `addr`, a private address the gate admits.
    ///
    /// If `addr` yields several addresses, each is tried in turn until one
    /// connects.
    ///
    /// # Errors
    ///
    /// Fails as [`UdpSocket::send_to`] does, with the error from the last
    /// address tried.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the standard library's signature, which takes the addresses by value"
    )]
    pub fn connect<A: ToSocketAddrs>(&self, addr: A) -> std::io::Result<()> {
        let mut last = None;
        for target in self.net.targets(&addr)? {
            let connected = self
                .destination(target)
                .and_then(|address| crate::direct::std_udp_connect(&self.inner, address));
            match connected {
                Ok(()) => return Ok(()),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(no_addresses))
    }

    /// Creates a new handle to the same socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
            net: self.net.clone(),
            admitted: Arc::clone(&self.admitted),
            waits: Arc::clone(&self.waits),
        })
    }

    /// Remembers that the gate admitted datagrams to `destination`.
    pub(crate) fn admitted(&self, destination: SocketAddr) {
        crate::locked(&self.admitted).remember(crate::net::udp::host_of(destination));
    }

    /// Returns how a receive on this socket waits.
    fn waits(&self) -> crate::direct::Waits<'_> {
        crate::direct::Waits {
            at_once: self.waits.at_once.load(Ordering::Relaxed),
            read_timeout: *crate::locked(&self.waits.read_timeout),
            setting: Some(&self.waits.read_timeout),
        }
    }

    /// Receives a datagram and its sender, dropping any from public
    /// addresses, which came from outside Tor.
    ///
    /// # Errors
    ///
    /// Returns any error from the system, including the read timeout
    /// running out, which covers the whole call.
    pub fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        crate::direct::std_udp_receive(&self.inner, &self.net, self.waits(), buf, false)
    }

    /// Receives a datagram and its sender without removing it from the
    /// queue, first dropping any from public addresses.
    ///
    /// A datagram from a public address is dropped by receiving it. If
    /// another thread receives from the same socket at that moment, the
    /// datagram after it may be dropped instead, unread: a datagram is lost,
    /// but none of the bytes of a dropped datagram ever reach `buf`.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn peek_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        crate::direct::std_udp_receive(&self.inner, &self.net, self.waits(), buf, true)
    }

    /// Receives a datagram from the socket, dropping any from public
    /// addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_from(buf).map(|(read, _)| read)
    }

    /// Receives a datagram without removing it from the queue, first
    /// dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn peek(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.peek_from(buf).map(|(read, _)| read)
    }

    /// Sets the value of the `SO_BROADCAST` option, which may only be off.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for `true`. System errors are
    /// passed on.
    pub fn set_broadcast(&self, broadcast: bool) -> std::io::Result<()> {
        if broadcast {
            return Err(refused_to_all("broadcast"));
        }
        crate::direct::std_udp_no_broadcast(&self.inner)
    }

    /// Refuses to join an IPv4 multicast group.
    ///
    /// Multicast reaches every machine in the group, outside Tor.
    ///
    /// # Errors
    ///
    /// Always returns `io::ErrorKind::Unsupported`.
    pub fn join_multicast_v4(
        &self,
        multiaddr: &Ipv4Addr,
        interface: &Ipv4Addr,
    ) -> std::io::Result<()> {
        let _ = (multiaddr, interface);
        Err(refused_to_all("multicast"))
    }

    /// Refuses to join an IPv6 multicast group.
    ///
    /// Multicast reaches every machine in the group, outside Tor.
    ///
    /// # Errors
    ///
    /// Always returns `io::ErrorKind::Unsupported`.
    pub fn join_multicast_v6(&self, multiaddr: &Ipv6Addr, interface: u32) -> std::io::Result<()> {
        let _ = (multiaddr, interface);
        Err(refused_to_all("multicast"))
    }

    /// Sets the read timeout, or `None` for no limit.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` for a zero duration. System
    /// errors are passed on.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        // Set under the lock that a receive puts the setting back under.
        let mut setting = crate::locked(&self.waits.read_timeout);
        self.inner.set_read_timeout(dur)?;
        *setting = dur;
        Ok(())
    }

    /// Returns the read timeout, as set through this type.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` matches the standard library's signature.
    pub fn read_timeout(&self) -> std::io::Result<Option<Duration>> {
        Ok(*crate::locked(&self.waits.read_timeout))
    }

    /// Moves the socket into or out of non-blocking mode.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.inner.set_nonblocking(nonblocking)?;
        self.waits.at_once.store(nonblocking, Ordering::Relaxed);
        Ok(())
    }

    /// Leaves an IPv4 multicast group.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn leave_multicast_v4(
        &self,
        multiaddr: &Ipv4Addr,
        interface: &Ipv4Addr,
    ) -> std::io::Result<()> {
        crate::direct::std_udp_leave_multicast_v4(&self.inner, *multiaddr, *interface)
    }

    /// Leaves an IPv6 multicast group.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn leave_multicast_v6(&self, multiaddr: &Ipv6Addr, interface: u32) -> std::io::Result<()> {
        crate::direct::std_udp_leave_multicast_v6(&self.inner, multiaddr, interface)
    }

    delegate! {
        /// Returns the address the socket is connected to.
        fn peer_addr(&self) -> std::io::Result<SocketAddr>;
        /// Returns the local address the socket is bound to.
        fn local_addr(&self) -> std::io::Result<SocketAddr>;
        /// Sets the write timeout, or `None` for no limit.
        fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()>;
        /// Returns the write timeout.
        fn write_timeout(&self) -> std::io::Result<Option<Duration>>;
        /// Gets the value of the `SO_BROADCAST` option, which this crate
        /// never turns on.
        fn broadcast(&self) -> std::io::Result<bool>;
        /// Sets the value of the `IP_MULTICAST_LOOP` option.
        fn set_multicast_loop_v4(&self, multicast_loop_v4: bool) -> std::io::Result<()>;
        /// Gets the value of the `IP_MULTICAST_LOOP` option.
        fn multicast_loop_v4(&self) -> std::io::Result<bool>;
        /// Sets the value of the `IP_MULTICAST_TTL` option.
        fn set_multicast_ttl_v4(&self, multicast_ttl_v4: u32) -> std::io::Result<()>;
        /// Gets the value of the `IP_MULTICAST_TTL` option.
        fn multicast_ttl_v4(&self) -> std::io::Result<u32>;
        /// Sets the value of the `IPV6_MULTICAST_LOOP` option.
        fn set_multicast_loop_v6(&self, multicast_loop_v6: bool) -> std::io::Result<()>;
        /// Gets the value of the `IPV6_MULTICAST_LOOP` option.
        fn multicast_loop_v6(&self) -> std::io::Result<bool>;
        /// Sets the value of the `IP_TTL` option.
        fn set_ttl(&self, ttl: u32) -> std::io::Result<()>;
        /// Gets the value of the `IP_TTL` option.
        fn ttl(&self) -> std::io::Result<u32>;
        /// Returns the value of the `SO_ERROR` option.
        fn take_error(&self) -> std::io::Result<Option<std::io::Error>>;
        /// Sends `buf` to the address the socket is connected to, which the
        /// gate admitted.
        fn send(&self, buf: &[u8]) -> std::io::Result<usize>;
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for UdpSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for UdpSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for UdpSocket {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.inner.as_socket()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for UdpSocket {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        self.inner.as_raw_socket()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns a session, and a blocking stream through Tor on it, whose far
    /// end the test holds.
    fn through_tor(target: &TorTarget) -> (crate::Session, TcpStream, tokio::io::DuplexStream) {
        let session = crate::Session::new(crate::Config::new("test")).unwrap();
        let net = session.net();
        let (near, far) = tokio::io::duplex(64);
        let stream = net.block_on(async { crate::Stream::new(near) }).unwrap();
        let stream = TcpStream::opened(&net, target, stream);
        (session, stream, far)
    }

    #[test]
    fn a_stream_through_tor_knows_the_address_it_was_opened_to() {
        let peer: SocketAddr = "192.0.2.80:443".parse().unwrap();
        for target in [
            TorTarget::Address(peer),
            TorTarget::Given("pinned.example".to_owned(), peer),
        ] {
            let (_session, stream, _far) = through_tor(&target);
            assert_eq!(stream.peer_addr().unwrap(), peer);
            assert_eq!(stream.try_clone().unwrap().peer_addr().unwrap(), peer);
        }
        let named = TorTarget::Host("example.com".to_owned(), 443);
        let (_session, stream, _far) = through_tor(&named);
        assert_eq!(
            stream.peer_addr().unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn a_shutdown_refused_inside_a_runtime_changes_nothing() {
        use std::io::{Read as _, Write as _};
        let peer: SocketAddr = "192.0.2.80:443".parse().unwrap();
        let (session, mut stream, mut far) = through_tor(&TorTarget::Address(peer));
        let net = session.net();
        net.block_on(async { tokio::io::AsyncWriteExt::write_all(&mut far, b"held").await })
            .unwrap()
            .unwrap();
        let inside = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        inside.block_on(async {
            assert!(stream.shutdown(Shutdown::Both).is_err());
        });
        drop(inside);
        // Neither side was shut down by the refused call.
        let mut held = [0; 4];
        stream.read_exact(&mut held).unwrap();
        assert_eq!(&held, b"held");
        stream.write_all(b"more").unwrap();
    }

    #[test]
    fn a_stream_through_tor_that_does_not_wait_answers_at_once() {
        let (session, stream, mut far) =
            through_tor(&TorTarget::Address("192.0.2.80:443".parse().unwrap()));
        assert_eq!(stream.peek(&mut []).unwrap(), 0);
        stream.set_nonblocking(true).unwrap();
        let other = stream.try_clone().unwrap();
        let mut got = [0; 4];
        assert_eq!(
            (&other).read(&mut got).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            stream.peek(&mut got).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!((&stream).write(b"ping").unwrap(), 4);
        (&stream).flush().unwrap();
        let net = session.net();
        net.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut said = [0; 4];
            far.read_exact(&mut said).await.unwrap();
            assert_eq!(&said, b"ping");
            far.write_all(b"pong").await.unwrap();
        })
        .unwrap();
        let waited = std::time::Instant::now();
        let read = loop {
            match stream.peek(&mut got) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(waited.elapsed().as_secs() < 5, "nothing arrived");
                    std::thread::yield_now();
                }
                read => break read.unwrap(),
            }
        };
        assert_eq!(&got[..read], &b"pong"[..read]);
        stream.set_nonblocking(false).unwrap();
        let mut all = [0; 4];
        (&stream).read_exact(&mut all).unwrap();
        assert_eq!(&all, b"pong");
    }

    #[test]
    fn a_read_timeout_through_tor_fails_as_a_sockets_does() {
        let (_session, stream, _far) =
            through_tor(&TorTarget::Address("192.0.2.80:443".parse().unwrap()));
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let expected = if cfg!(windows) {
            std::io::ErrorKind::TimedOut
        } else {
            std::io::ErrorKind::WouldBlock
        };
        assert_eq!((&stream).read(&mut [0; 4]).unwrap_err().kind(), expected);
    }

    #[test]
    fn shutting_down_both_ends_a_stream_through_tor_for_every_handle() {
        let (session, stream, mut far) =
            through_tor(&TorTarget::Address("192.0.2.80:443".parse().unwrap()));
        let other = stream.try_clone().unwrap();
        (&stream).write_all(b"QUIT\r\n").unwrap();
        stream.shutdown(Shutdown::Both).unwrap();
        let said = session
            .net()
            .block_on(async {
                use tokio::io::AsyncReadExt as _;
                let mut said = Vec::new();
                far.read_to_end(&mut said).await.unwrap();
                said
            })
            .unwrap();
        assert_eq!(said, b"QUIT\r\n");
        assert_eq!((&other).read(&mut [0; 4]).unwrap(), 0);
        assert_eq!(
            (&other).write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }
}

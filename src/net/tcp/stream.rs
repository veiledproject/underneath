//! TCP streams, through Tor or directly to a private address.

use std::io::{IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};

use super::split::{OwnedReadHalf, OwnedWriteHalf, ReadHalf, WriteHalf};
use crate::Net;
use crate::client::Opens;
use crate::net::{Route, TorTarget, unsupported};

/// The kind of stream: through Tor, or direct to a private address.
enum Inner {
    Tor(crate::Stream),
    Direct(tokio::net::TcpStream),
}

/// A TCP stream, through Tor or directly to a private address the gate
/// admitted.
///
/// It is read and written like any other async stream. A stream through
/// Tor supports readiness, non-blocking reads and writes, and peeking like
/// any stream, and `try_io` and `async_io` run on it through its own
/// `try_read` and `try_write`. It has no socket on this machine, so methods
/// that inspect or configure a socket fail with
/// `io::ErrorKind::Unsupported`. Its peer address is the address it was
/// opened to, if it was opened to an address.
///
/// Data written to a stream through Tor is sent as it is written, without
/// a flush. After the stream is dropped, unsent data is still delivered for
/// up to thirty seconds; if the peer has not taken it by then, the stream
/// is closed with the rest, at most one cell, unsent.
///
/// Unlike TCP, Tor cannot close one direction of a stream. Shutting down a
/// stream through Tor, as `AsyncWriteExt::shutdown` does, sends what was
/// written and makes every later write fail with
/// `io::ErrorKind::BrokenPipe`, but tells the peer nothing, so its replies
/// can still be read. The peer sees the stream end when the stream, or the
/// last of its halves, is dropped. A protocol whose server waits for the
/// end of the request before it replies gets no reply through Tor.
///
/// When a read or write on a stream through Tor fails, the error carries
/// the crate's [`Error`](crate::Error), with the closest matching
/// `io::ErrorKind`.
///
/// A stream may be one through Tor, so the type has no file descriptor and
/// does not implement `AsFd` or `AsRawFd`. It does not implement `TryFrom`
/// the standard library's stream either, since taking one in needs the
/// session's handle: [`TcpStream::from_std`] takes it.
///
/// # Additions
///
/// - [`TcpStream::onion_circuit`] returns the client circuit a stream
///   accepted on an onion address came on, which such a stream has in
///   place of a peer address.
/// - [`TcpStream::connect_beside`] opens another connection through the
///   exit relay a stream leaves through, on the same circuit, for a
///   protocol whose server accepts a second connection only from the
///   address of the first, such as FTP's data connections.
/// - [`TcpStream::connect_early`] returns a stream through Tor that can be
///   written before its connection is confirmed, which saves a round trip,
///   and [`TcpStream::connected`] waits for the outcome.
pub struct TcpStream {
    inner: Inner,
}

impl std::fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            Inner::Tor(_) => f.write_str("TcpStream { through Tor }"),
            Inner::Direct(stream) => stream.fmt(f),
        }
    }
}

/// Returns the error for an operation a stream through Tor cannot perform.
fn through_tor(what: &str) -> std::io::Error {
    unsupported(what)
}

impl TcpStream {
    pub(crate) fn tor(stream: crate::Stream) -> Self {
        Self {
            inner: Inner::Tor(stream),
        }
    }

    /// Returns the inner stream through Tor, or `self` for a direct stream.
    pub(crate) fn into_tor(self) -> Result<crate::Stream, Self> {
        match self.inner {
            Inner::Tor(stream) => Ok(stream),
            inner @ Inner::Direct(_) => Err(Self { inner }),
        }
    }

    pub(crate) fn direct(stream: tokio::net::TcpStream) -> Self {
        Self {
            inner: Inner::Direct(stream),
        }
    }

    /// Opens a TCP connection to `addr`, through Tor or directly to a
    /// private address once the gate admits it.
    ///
    /// If `addr` yields several addresses, each is tried in turn until one
    /// connects. On a handle without an isolation key, streams to the same
    /// host share circuits, and streams to different hosts never do; on a
    /// handle with one, the key's streams share its circuits.
    ///
    /// Through Tor, an exit relay that fails the connection or does not answer
    /// is gone round: the connection to an address is tried on other circuits,
    /// up to four in all, not counting those that are lost under it, and
    /// through other exit relays where enough allow the port. The destination
    /// may then see more than one connection, of which all but the one returned
    /// close at once. If the destination refuses, no other is tried.
    ///
    /// # Errors
    ///
    /// Returns the error from the last address tried.
    pub async fn connect<A: crate::net::ToSocketAddrs>(
        net: &Net,
        addr: A,
    ) -> std::io::Result<TcpStream> {
        Self::open(net, addr, Opens::Confirmed).await
    }

    /// Opens a TCP connection to `addr` as [`TcpStream::connect`] does, but
    /// returns a stream through Tor before its connection is confirmed, so
    /// the first data leaves with the request to connect.
    ///
    /// This saves about one round trip through Tor, for a protocol whose
    /// client speaks first, such as TLS. The cost is that the destination
    /// may not have been reached when this returns:
    ///
    /// - [`TcpStream::connected`] waits for the outcome. A failure that
    ///   `connect` would have returned is returned there, and by every read
    ///   and write once it is known.
    /// - Data written to a connection that then fails is lost, and the
    ///   program cannot tell how much of it arrived. Write only what is
    ///   safe to send again until the connection is confirmed.
    /// - Once an address was asked for, no other is tried. If `addr` yields
    ///   several, the next is tried only if the one before failed on this
    ///   side.
    /// - On a handle of [`Net::keeping_exit`] or [`Net::sharing_exit`], a
    ///   kept exit relay that refuses the port fails the connection, where
    ///   `connect` takes another path.
    ///
    /// A stream may also be connected already when this returns it. It
    /// always is to an onion service or a private address, and to an address,
    /// not a name, on a handle of [`Net::exit_allowing`], and it is where a
    /// connection sets up the path that a handle of [`Net::keeping_exit`]
    /// keeps.
    ///
    /// # Errors
    ///
    /// Returns what failed before the exit relay was asked, as
    /// [`TcpStream::connect`] says, and for the streams it waits for, all
    /// that `connect` returns.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::io::AsyncWriteExt as _;
    /// use underneath::net::TcpStream;
    /// use underneath::{Config, Session};
    ///
    /// # async fn connect() -> std::io::Result<()> {
    /// let session = Session::new(Config::new("myapp"))?;
    /// let mut stream = TcpStream::connect_early(&session.net(), "example.com:80").await?;
    /// stream.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
    /// // Whether example.com was reached.
    /// stream.connected().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect_early<A: crate::net::ToSocketAddrs>(
        net: &Net,
        addr: A,
    ) -> std::io::Result<TcpStream> {
        Self::open(net, addr, Opens::Early).await
    }

    /// Waits until the stream is connected.
    ///
    /// A stream of [`TcpStream::connect_early`] may not be when it is
    /// returned. Any other stream is, and this returns at once. It can be
    /// called at any time, by several tasks and again after it returned,
    /// and dropping it before it returns loses nothing. Data that arrives
    /// meanwhile is kept for the next read.
    ///
    /// The outcome is that of making the connection, and does not change
    /// when the connection ends later.
    ///
    /// # Errors
    ///
    /// Returns the error [`TcpStream::connect`] would have returned for the
    /// connection, such as one of
    /// [`ErrorKind::ConnectionRefused`](crate::ErrorKind::ConnectionRefused),
    /// or of [`ErrorKind::TimedOut`](crate::ErrorKind::TimedOut) if no
    /// answer came in time. If the session stops first, this fails as a
    /// read of an open stream then does.
    pub async fn connected(&self) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(tor) => tor.connected().await,
            Inner::Direct(_) => Ok(()),
        }
    }

    /// Opens a connection to `addr`, trying each address in turn, and
    /// returns a stream through Tor as `opens` says.
    async fn open<A: crate::net::ToSocketAddrs>(
        net: &Net,
        addr: A,
        opens: Opens,
    ) -> std::io::Result<TcpStream> {
        crate::net::each(net, addr, |target| async {
            match crate::net::route(target)? {
                Route::Direct(address, exposure) => {
                    net.admit(exposure, address)?;
                    crate::direct::connect(address)
                        .await
                        .map(Self::direct)
                        .map_err(|failed| net.failed(address, failed))
                }
                Route::Tor(target) => {
                    let isolation = net.isolation_of(&target);
                    Self::through(net, &target, &isolation, opens).await
                }
            }
        })
        .await
    }

    pub(crate) async fn through(
        net: &Net,
        target: &TorTarget,
        isolation: &str,
        opens: Opens,
    ) -> std::io::Result<Self> {
        let stream = target.connect(net, isolation, opens).await?;
        if let TorTarget::Address(peer) | TorTarget::Given(_, peer) = target {
            stream.opened_to(*peer);
        }
        Ok(Self::tor(stream))
    }

    /// Creates a stream from a standard library stream the application
    /// connected to a private address.
    ///
    /// The gate admits it as it would a stream this crate made, and it is
    /// set to non-blocking mode. A Multipath TCP stream is also an
    /// [`Exposure::Multipath`](crate::gate::Exposure::Multipath), as
    /// [`local::multipath_v4`](crate::local::multipath_v4)
    /// explains.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the stream is connected
    /// to a public address, outside Tor, or if the gate refuses it. Also
    /// fails if called outside a runtime.
    pub fn from_std(net: &Net, stream: std::net::TcpStream) -> std::io::Result<TcpStream> {
        let peer = stream.peer_addr()?;
        match crate::gate::Exposure::of(crate::net::zone::zone_of(peer)) {
            Some(exposure) => net.admit(exposure, peer)?,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{peer} is a public address, reached outside Tor"),
                ));
            }
        }
        if crate::direct::is_multipath(&stream) {
            net.admit(crate::gate::Exposure::Multipath, peer)?;
        }
        crate::direct::tcp_stream_of(stream).map(Self::direct)
    }

    /// Converts a direct stream into a standard library stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn into_std(self) -> std::io::Result<std::net::TcpStream> {
        match self.inner {
            Inner::Tor(_) => Err(through_tor("a standard stream of a stream through Tor")),
            Inner::Direct(stream) => stream.into_std(),
        }
    }

    /// Returns the local address of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor, which
    /// has no local address on this machine.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("a local address")),
            Inner::Direct(stream) => stream.local_addr(),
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
            Inner::Tor(_) => Ok(None),
            Inner::Direct(stream) => stream.take_error(),
        }
    }

    /// Returns the remote address of the stream.
    ///
    /// For a direct stream this is the system's peer address. For a stream
    /// through Tor it is the address the stream was opened to.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor opened
    /// to a name or an onion address, or accepted by a listener on an onion
    /// address that does not report its clients' circuits: only the exit
    /// relay knows the address, or no one does. A listener on an onion
    /// address can report its client's circuit in its place, with
    /// [`TcpListener::set_circuit_addresses`](crate::net::TcpListener::set_circuit_addresses).
    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.inner {
            Inner::Tor(tor) => tor.peer().ok_or_else(|| through_tor("the remote address")),
            Inner::Direct(stream) => stream.peer_addr(),
        }
    }

    /// Opens a connection to `address` through Tor, on the path (circuit)
    /// this stream was opened on, so that it leaves through the same exit
    /// relay and the server sees it come from the same address.
    ///
    /// This is for a protocol that opens a second connection to a port the
    /// server names, which the server accepts only from the address the
    /// first came from, such as FTP's passive data connections. Nothing is
    /// chosen anew: if this stream's path cannot carry the connection, the
    /// call fails, and the application decides what to do.
    ///
    /// # Errors
    ///
    /// Returns an error of [`ErrorKind::ExitRefused`](crate::ErrorKind::ExitRefused)
    /// if the exit relay's policy refuses the port or the address;
    /// [`ErrorKind::Closed`](crate::ErrorKind::Closed) once the path has
    /// closed, which it does when no stream uses it any longer;
    /// [`ErrorKind::InvalidAddress`](crate::ErrorKind::InvalidAddress) for
    /// an address of this machine or its network, which no exit relay is
    /// asked for; `io::ErrorKind::Unsupported` for a direct stream or one
    /// to an onion service, which leave through no exit relay; and what
    /// else the exit relay answers, as [`TcpStream::connect`] says.
    pub async fn connect_beside(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        let Inner::Tor(stream) = &self.inner else {
            return Err(unsupported("a connection beside a direct stream"));
        };
        let Some(exit) = stream.exit() else {
            return Err(unsupported(
                "a connection beside a stream that leaves through no exit relay",
            ));
        };
        let opened = crate::runtime::on_own(exit.connect(address))
            .await?
            .map_err(std::io::Error::from)?;
        opened.opened_to(address);
        Ok(Self::tor(opened))
    }

    /// Returns the client circuit the stream came on, for a stream accepted
    /// on an onion address, and `None` for any other.
    ///
    /// Every stream a client opens on one circuit has the same
    /// [`Circuit`](crate::onion::Circuit), which says nothing about the
    /// client: see there what it is and is not.
    #[must_use]
    pub fn onion_circuit(&self) -> Option<crate::onion::Circuit> {
        match &self.inner {
            Inner::Tor(tor) => tor.circuit().map(crate::onion::Circuit::new),
            Inner::Direct(_) => None,
        }
    }

    /// Polls to read data without removing it from the queue.
    pub fn poll_peek(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<usize>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_peek(cx, buf),
            Inner::Direct(stream) => stream.poll_peek(cx, buf),
        }
    }

    /// Waits for any of the requested ready states.
    ///
    /// A stream through Tor has readiness for reading, writing and errors
    /// only. As with a socket, readiness may be reported when an operation
    /// then finds nothing to do.
    ///
    /// # Errors
    ///
    /// Returns any error from the system or the Tor client. On a stream
    /// through Tor, an interest with none of reading, writing or errors,
    /// such as priority data alone, fails at once with
    /// `io::ErrorKind::Unsupported`.
    pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
        match &self.inner {
            Inner::Tor(tor) => tor.ready(interest).await,
            Inner::Direct(stream) => stream.ready(interest).await,
        }
    }

    /// Waits for the stream to become readable.
    ///
    /// # Errors
    ///
    /// Returns any error from the system or the Tor client.
    pub async fn readable(&self) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(tor) => tor.readable().await,
            Inner::Direct(stream) => stream.readable().await,
        }
    }

    /// Polls for read readiness.
    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_read_ready(cx),
            Inner::Direct(stream) => stream.poll_read_ready(cx),
        }
    }

    /// Tries to read data into `buf` without waiting.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no data is available. Other
    /// errors from the system or the Tor client are passed on.
    pub fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(tor) => tor.try_read(buf),
            Inner::Direct(stream) => stream.try_read(buf),
        }
    }

    /// Tries to read data into several buffers without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`TcpStream::try_read`] does.
    pub fn try_read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(tor) => tor.try_read_vectored(bufs),
            Inner::Direct(stream) => stream.try_read_vectored(bufs),
        }
    }

    /// Tries to read data into a `BufMut` without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`TcpStream::try_read`] does.
    pub fn try_read_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(tor) => tor.try_read_buf(buf),
            Inner::Direct(stream) => stream.try_read_buf(buf),
        }
    }

    /// Waits for the stream to become writable.
    ///
    /// # Errors
    ///
    /// Returns any error from the system or the Tor client.
    pub async fn writable(&self) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(tor) => tor.writable().await,
            Inner::Direct(stream) => stream.writable().await,
        }
    }

    /// Polls for write readiness.
    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_write_ready(cx),
            Inner::Direct(stream) => stream.poll_write_ready(cx),
        }
    }

    /// Tries to write `buf` without waiting.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if the stream cannot accept data
    /// now. Other errors from the system or the Tor client are passed on.
    pub fn try_write(&self, buf: &[u8]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(tor) => tor.try_write(buf),
            Inner::Direct(stream) => stream.try_write(buf),
        }
    }

    /// Tries to write several buffers without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`TcpStream::try_write`] does.
    pub fn try_write_vectored(&self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(tor) => tor.try_write_vectored(bufs),
            Inner::Direct(stream) => stream.try_write_vectored(bufs),
        }
    }

    /// Calls `f` if the stream is ready for `interest`.
    ///
    /// The two routes differ. On a direct stream this is tokio's `try_io`:
    /// `f` works on the socket itself and must not call the stream's own
    /// `try_read` or `try_write`, and since the stream lends no descriptor,
    /// only code that holds the socket some other way can use it. A stream
    /// through Tor has no socket, so there `f` uses the stream's own
    /// `try_read` and `try_write`. Code meant for both routes waits with
    /// [`TcpStream::readable`] or [`TcpStream::writable`] and calls
    /// `try_read` or `try_write`, which keep readiness right on either.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if the stream is not ready, and
    /// otherwise whatever `f` returns.
    pub fn try_io<R>(
        &self,
        interest: Interest,
        f: impl FnOnce() -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        match &self.inner {
            Inner::Tor(tor) => {
                if tor.is_ready(interest)? {
                    f()
                } else {
                    Err(std::io::ErrorKind::WouldBlock.into())
                }
            }
            Inner::Direct(stream) => stream.try_io(interest, f),
        }
    }

    /// Waits for the stream to be ready for `interest` and calls `f`,
    /// repeating until `f` does not return `io::ErrorKind::WouldBlock`.
    ///
    /// `f` is called as with [`TcpStream::try_io`]. On a stream through Tor,
    /// an `f` that returns `io::ErrorKind::WouldBlock` while the stream is
    /// ready, as one that ignores the stream may, is called again each time
    /// the task runs, which keeps it busy; the stream's own `try_read` and
    /// `try_write` never do so.
    ///
    /// # Errors
    ///
    /// Returns any error from `f` other than `io::ErrorKind::WouldBlock`.
    pub async fn async_io<R>(
        &self,
        interest: Interest,
        mut f: impl FnMut() -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        match &self.inner {
            Inner::Tor(tor) => loop {
                tor.ready(interest).await?;
                match f() {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        // Ready but still blocked: yield to other tasks,
                        // because the stream reports nothing new until its
                        // state changes.
                        tokio::task::yield_now().await;
                    }
                    done => break done,
                }
            },
            Inner::Direct(stream) => stream.async_io(interest, f).await,
        }
    }

    /// Reads data without removing it from the queue.
    ///
    /// # Errors
    ///
    /// Returns any error from the system or the Tor client.
    pub async fn peek(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &self.inner {
            Inner::Tor(tor) => tor.peek(buf).await,
            Inner::Direct(stream) => stream.peek(buf).await,
        }
    }

    /// Gets the value of the `TCP_NODELAY` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn nodelay(&self) -> std::io::Result<bool> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("TCP_NODELAY")),
            Inner::Direct(stream) => stream.nodelay(),
        }
    }

    /// Sets the value of the `TCP_NODELAY` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn set_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("TCP_NODELAY")),
            Inner::Direct(stream) => stream.set_nodelay(nodelay),
        }
    }

    /// Gets the value of the `TCP_QUICKACK` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "fuchsia",
        target_os = "cygwin"
    ))]
    pub fn quickack(&self) -> std::io::Result<bool> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("TCP_QUICKACK")),
            Inner::Direct(stream) => stream.quickack(),
        }
    }

    /// Sets the value of the `TCP_QUICKACK` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "fuchsia",
        target_os = "cygwin"
    ))]
    pub fn set_quickack(&self, quickack: bool) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("TCP_QUICKACK")),
            Inner::Direct(stream) => stream.set_quickack(quickack),
        }
    }

    /// Reads the linger duration of a direct stream (`SO_LINGER`).
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn linger(&self) -> std::io::Result<Option<Duration>> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("SO_LINGER")),
            Inner::Direct(stream) => stream.linger(),
        }
    }

    /// Sets the linger duration of a direct stream (`SO_LINGER`).
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    #[deprecated(
        since = "0.1.0",
        note = "`SO_LINGER` causes the socket to block the thread on drop"
    )]
    pub fn set_linger(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("SO_LINGER")),
            #[expect(deprecated, reason = "the same call, kept for the same shape")]
            Inner::Direct(stream) => stream.set_linger(dur),
        }
    }

    /// Sets a linger duration of zero on a direct stream, so the connection
    /// is reset when it is dropped.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn set_zero_linger(&self) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("SO_LINGER")),
            Inner::Direct(stream) => stream.set_zero_linger(),
        }
    }

    /// Gets the value of the `IP_TTL` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn ttl(&self) -> std::io::Result<u32> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("IP_TTL")),
            Inner::Direct(stream) => stream.ttl(),
        }
    }

    /// Sets the value of the `IP_TTL` option of a direct stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a stream through Tor.
    pub fn set_ttl(&self, ttl: u32) -> std::io::Result<()> {
        match &self.inner {
            Inner::Tor(_) => Err(through_tor("IP_TTL")),
            Inner::Direct(stream) => stream.set_ttl(ttl),
        }
    }

    /// Splits the stream into a borrowed read half and write half.
    ///
    /// The halves can read and write at the same time from one task, and
    /// cost nothing more than the stream. [`TcpStream::into_split`] gives
    /// halves that can be moved to different tasks.
    pub fn split(&mut self) -> (ReadHalf<'_>, WriteHalf<'_>) {
        super::split::split(self)
    }

    /// Splits the stream into an owned read half and write half, which can
    /// be moved to different tasks.
    ///
    /// [`OwnedReadHalf::reunite`] joins them back into a stream. Dropping
    /// the write half shuts down writing, as
    /// [`OwnedWriteHalf`] describes.
    pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
        super::split::into_split(Arc::new(self))
    }

    /// Polls to read into `buf`, for a half, which holds the stream shared.
    pub(crate) fn poll_read_priv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_read_shared(cx, buf),
            Inner::Direct(stream) => loop {
                ready!(stream.poll_read_ready(cx))?;
                match stream.try_read(buf.initialize_unfilled()) {
                    Ok(read) => {
                        buf.advance(read);
                        return Poll::Ready(Ok(()));
                    }
                    // A wake-up that found nothing clears the readiness, so
                    // the next poll waits for the socket again.
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => return Poll::Ready(Err(error)),
                }
            },
        }
    }

    /// Polls to write `buf`, for a half, which holds the stream shared.
    pub(crate) fn poll_write_priv(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_write_shared(cx, buf),
            Inner::Direct(stream) => loop {
                ready!(stream.poll_write_ready(cx))?;
                match stream.try_write(buf) {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    written => return Poll::Ready(written),
                }
            },
        }
    }

    /// Polls to write `bufs`, for a half, which holds the stream shared.
    pub(crate) fn poll_write_vectored_priv(
        &self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match &self.inner {
            Inner::Tor(tor) => match bufs.iter().find(|buf| !buf.is_empty()) {
                Some(buf) => tor.poll_write_shared(cx, buf),
                None => Poll::Ready(Ok(0)),
            },
            Inner::Direct(stream) => loop {
                ready!(stream.poll_write_ready(cx))?;
                match stream.try_write_vectored(bufs) {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    written => return Poll::Ready(written),
                }
            },
        }
    }

    /// Returns whether a half writes several buffers at once.
    pub(crate) fn is_write_vectored_priv(&self) -> bool {
        match &self.inner {
            Inner::Tor(stream) => stream.is_write_vectored(),
            Inner::Direct(stream) => stream.is_write_vectored(),
        }
    }

    /// Polls to flush what a half wrote. A direct stream holds nothing.
    pub(crate) fn poll_flush_priv(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_flush_shared(cx),
            Inner::Direct(_) => Poll::Ready(Ok(())),
        }
    }

    /// Polls to shut down writing, for a write half.
    pub(crate) fn poll_shutdown_priv(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &self.inner {
            Inner::Tor(tor) => tor.poll_shutdown_shared(cx),
            Inner::Direct(stream) => Poll::Ready(crate::direct::shutdown_write_half(stream)),
        }
    }

    /// Shuts down writing without waiting, for a write half that is
    /// dropped.
    ///
    /// Through Tor, every later write fails, and what was written is still
    /// sent, as [`TcpStream`] describes for a shutdown.
    pub(crate) fn shutdown_write_now(&self) {
        match &self.inner {
            Inner::Tor(tor) => tor.shut_now(),
            Inner::Direct(stream) => {
                let _ = crate::direct::shutdown(stream, std::net::Shutdown::Write);
            }
        }
    }
}

impl AsRef<Self> for TcpStream {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            Inner::Tor(stream) => Pin::new(stream).poll_read(cx, buf),
            Inner::Direct(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.inner {
            Inner::Tor(stream) => Pin::new(stream).poll_write(cx, buf),
            Inner::Direct(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.inner {
            Inner::Tor(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Inner::Direct(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.inner {
            Inner::Tor(stream) => stream.is_write_vectored(),
            Inner::Direct(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            Inner::Tor(stream) => Pin::new(stream).poll_flush(cx),
            Inner::Direct(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            Inner::Tor(stream) => Pin::new(stream).poll_shutdown(cx),
            Inner::Direct(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt as _;

    use super::*;

    #[tokio::test]
    async fn a_stream_through_tor_runs_its_io_on_readiness_and_knows_its_address() {
        let (near, mut far) = tokio::io::duplex(64);
        let tor = crate::Stream::new(near);
        let peer: SocketAddr = "192.0.2.80:443".parse().unwrap();
        tor.opened_to(peer);
        let stream = TcpStream::tor(tor);
        assert_eq!(stream.peer_addr().unwrap(), peer);
        let mut got = [0; 4];
        assert_eq!(
            stream
                .try_io(Interest::READABLE, || stream.try_read(&mut got))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        far.write_all(b"pong").await.unwrap();
        let read = stream
            .async_io(Interest::READABLE, || stream.try_read(&mut got))
            .await
            .unwrap();
        assert_eq!(&got[..read], b"pong");
        let written = stream
            .try_io(Interest::WRITABLE, || stream.try_write(b"ok"))
            .unwrap();
        assert_eq!(written, 2);
        let (read, _) = stream.into_split();
        assert_eq!(read.peer_addr().unwrap(), peer);
    }

    #[tokio::test]
    async fn a_stream_through_tor_to_no_address_says_it_has_none() {
        let (near, _far) = tokio::io::duplex(64);
        let stream = TcpStream::tor(crate::Stream::new(near));
        assert_eq!(
            stream.peer_addr().unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
    }
}

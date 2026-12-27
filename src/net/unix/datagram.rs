//! Unix datagram sockets, outside Tor, which send only where the gate
//! admits.

use std::net::Shutdown;
use std::path::Path;
use std::task::{Context, Poll};

use bytes::BufMut;
use tokio::io::{Interest, ReadBuf, Ready};

use super::{SocketAddr, named_std};
use crate::Net;
use crate::gate::Exposure;

/// A Unix datagram socket, which sends only to sockets the gate admits.
///
/// It does not implement `TryFrom` the standard library's socket, since
/// taking one in needs the session's handle: [`UnixDatagram::from_std`]
/// takes it.
pub struct UnixDatagram {
    inner: tokio::net::UnixDatagram,
    net: Option<Net>,
}

impl std::fmt::Debug for UnixDatagram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl UnixDatagram {
    pub(crate) fn of(net: &Net, inner: tokio::net::UnixDatagram) -> Self {
        Self {
            inner,
            net: Some(net.clone()),
        }
    }

    /// Creates a datagram socket bound to `path`, once the gate admits it.
    ///
    /// The socket's file is created, and can be sent to, as
    /// [`UnixListener::bind`](crate::net::UnixListener::bind) describes for
    /// a listener's file: by whoever the process's umask and the folders
    /// above it allow, from the moment it exists. The sources of received
    /// datagrams are not checked.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// socket. Also fails if called outside a runtime. System errors
    /// are passed on.
    pub fn bind<P>(net: &Net, path: P) -> std::io::Result<UnixDatagram>
    where
        P: AsRef<Path>,
    {
        let path = path.as_ref();
        net.admit(Exposure::UnixSocket, path)?;
        Ok(Self::of(net, crate::direct::unix_datagram_bind(path)?))
    }

    /// Creates an unnamed pair of connected sockets, which reach nothing
    /// else.
    ///
    /// # Errors
    ///
    /// Returns any error from the system, and fails outside a tokio runtime.
    pub fn pair() -> std::io::Result<(UnixDatagram, UnixDatagram)> {
        let (one, two) = crate::direct::unix_datagram_pair()?;
        Ok((
            Self {
                inner: one,
                net: None,
            },
            Self {
                inner: two,
                net: None,
            },
        ))
    }

    /// Creates a datagram socket that is not bound to any address.
    ///
    /// It sends only to sockets the gate admits.
    ///
    /// # Errors
    ///
    /// Returns any error from the system, and fails outside a tokio runtime.
    pub fn unbound(net: &Net) -> std::io::Result<UnixDatagram> {
        Ok(Self::of(net, crate::direct::unix_datagram_unbound()?))
    }

    /// Creates a datagram socket from a standard library socket the
    /// application made, once the gate admits it.
    ///
    /// The gate admits the socket it is connected to, if it is connected,
    /// and otherwise its own address. The socket is set to non-blocking
    /// mode.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixDatagram::bind`] does.
    pub fn from_std(
        net: &Net,
        datagram: std::os::unix::net::UnixDatagram,
    ) -> std::io::Result<UnixDatagram> {
        let address = match datagram.peer_addr() {
            Ok(peer) => peer,
            Err(_) => datagram.local_addr()?,
        };
        net.admit(Exposure::UnixSocket, named_std(address))?;
        Ok(Self::of(net, crate::direct::unix_datagram_of(datagram)?))
    }

    /// Converts the socket into a standard library socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_std(self) -> std::io::Result<std::os::unix::net::UnixDatagram> {
        self.inner.into_std()
    }

    /// Passes a send to `path` through the gate.
    ///
    /// A socket from a pair reaches only its other end, so every other
    /// destination is refused.
    fn admit(&self, path: &Path) -> std::io::Result<()> {
        match &self.net {
            Some(net) => net.admit(Exposure::UnixSocket, path),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "a socket of a pair reaches only its other end",
            )),
        }
    }

    /// Connects the socket to the Unix socket at `path`, once the gate
    /// admits it.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// socket, or if this socket is one of a pair. System errors are passed
    /// on.
    pub fn connect<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let path = path.as_ref();
        self.admit(path)?;
        crate::direct::unix_datagram_connect(&self.inner, path)
    }

    /// Sends `buf` to the Unix socket at `target`, once the gate admits it.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixDatagram::connect`] does.
    pub async fn send_to<P>(&self, buf: &[u8], target: P) -> std::io::Result<usize>
    where
        P: AsRef<Path>,
    {
        let target = target.as_ref();
        self.admit(target)?;
        crate::direct::unix_datagram_send_to(&self.inner, buf, target).await
    }

    /// Tries to send `buf` to the Unix socket at `target` without waiting,
    /// once the gate admits it.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixDatagram::connect`] does, and returns
    /// `io::ErrorKind::WouldBlock` if the socket is not ready to send.
    pub fn try_send_to<P>(&self, buf: &[u8], target: P) -> std::io::Result<usize>
    where
        P: AsRef<Path>,
    {
        let target = target.as_ref();
        self.admit(target)?;
        crate::direct::unix_datagram_try_send_to(&self.inner, buf, target)
    }

    /// Polls to send `buf` to the Unix socket at `target`, once the gate
    /// admits it.
    pub fn poll_send_to<P>(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: P,
    ) -> Poll<std::io::Result<usize>>
    where
        P: AsRef<Path>,
    {
        let target = target.as_ref();
        if let Err(error) = self.admit(target) {
            return Poll::Ready(Err(error));
        }
        crate::direct::unix_datagram_poll_send_to(&self.inner, cx, buf, target)
    }

    /// Polls to send `buf` to the socket this one is connected to.
    pub fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.inner.poll_send(cx, buf)
    }

    /// Polls to receive a datagram.
    pub fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.poll_recv(cx, buf)
    }

    /// Polls to receive a datagram and its sender.
    pub fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        self.inner.poll_recv_from(cx, buf)
    }

    /// Polls for write readiness.
    pub fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    /// Polls for read readiness.
    pub fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_recv_ready(cx)
    }

    /// Calls `f` if the socket is ready for `interest`.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if the socket is not ready, and
    /// otherwise whatever `f` returns.
    pub fn try_io<R>(
        &self,
        interest: Interest,
        f: impl FnOnce() -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        self.inner.try_io(interest, f)
    }

    /// Waits for the socket to be ready for `interest` and calls `f`,
    /// repeating until `f` does not return `io::ErrorKind::WouldBlock`.
    ///
    /// # Errors
    ///
    /// Returns any error from `f` other than `io::ErrorKind::WouldBlock`.
    pub async fn async_io<R>(
        &self,
        interest: Interest,
        f: impl FnMut() -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        self.inner.async_io(interest, f).await
    }

    delegate! {
        /// Waits for any of the requested ready states.
        pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready>;
        /// Waits for the socket to become writable.
        pub async fn writable(&self) -> std::io::Result<()>;
        /// Waits for the socket to become readable.
        pub async fn readable(&self) -> std::io::Result<()>;
        /// Sends `buf` to the socket this one is connected to, which the
        /// gate admitted.
        pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize>;
        /// Tries to send `buf` to the connected socket without waiting.
        pub fn try_send(&self, buf: &[u8]) -> std::io::Result<usize>;
        /// Receives a datagram from the socket.
        pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;
        /// Tries to receive a datagram without waiting.
        pub fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;
        /// Tries to receive a datagram and its sender into a `BufMut`
        /// without waiting.
        pub fn try_recv_buf_from<B: BufMut>(&self, buf: &mut B) -> std::io::Result<(usize, SocketAddr)>;
        /// Receives a datagram and its sender into a `BufMut`.
        pub async fn recv_buf_from<B: BufMut>(&self, buf: &mut B) -> std::io::Result<(usize, SocketAddr)>;
        /// Tries to receive a datagram into a `BufMut` without waiting.
        pub fn try_recv_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize>;
        /// Receives a datagram into a `BufMut`.
        pub async fn recv_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize>;
        /// Receives a datagram and its sender.
        pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
        /// Tries to receive a datagram and its sender without waiting.
        pub fn try_recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
        /// Returns the local address of the socket.
        pub fn local_addr(&self) -> std::io::Result<SocketAddr>;
        /// Returns the address of the socket this one is connected to.
        pub fn peer_addr(&self) -> std::io::Result<SocketAddr>;
        /// Returns the value of the `SO_ERROR` option.
        pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>>;
        /// Shuts down the read, write, or both halves of the socket.
        pub fn shutdown(&self, how: Shutdown) -> std::io::Result<()>;
    }
}

as_fd!(UnixDatagram);

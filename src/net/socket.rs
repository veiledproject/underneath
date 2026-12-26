//! TCP sockets that are configured before they connect or listen.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{Route, TcpListener, TcpStream, unsupported};
use crate::Net;
use crate::client::Opens;
use crate::gate::Exposure;

/// A TCP socket that has not yet been converted to a [`TcpStream`] or
/// [`TcpListener`].
///
/// Its options and binding apply on this machine, so they take effect for
/// a direct connection to a private address or a listener on one. A stream
/// through Tor would not honour them, so a socket that has been bound or
/// had an option set cannot connect through Tor and fails with an error
/// saying so. A socket left as created connects through Tor as
/// [`TcpStream::connect`] does.
///
/// A socket for one of Tor's own connections to its relays, as passed to
/// [`Config::on_relay_socket`](crate::Config::on_relay_socket), may be bound to
/// any address of this machine, because those connections leave it for the
/// Tor network. The crate connects such a socket itself.
///
/// It does not implement `FromRawFd`, as tokio's does: that conversion
/// needs unsafe code, which this crate forbids, and would take in a socket
/// the gate never saw. [`TcpSocket::from_std_stream`] takes one the
/// application made.
pub struct TcpSocket {
    inner: tokio::net::TcpSocket,
    /// The session's network, or `None` for a relay's socket.
    net: Option<Net>,
    /// Whether the socket has been bound or had an option set.
    touched: AtomicBool,
    /// Whether this is a Multipath TCP socket the application made itself,
    /// which the gate is asked about when it connects or listens.
    multipath: bool,
    /// Whether the socket is for IPv6, which then reaches no IPv4 address,
    /// written either way, through Tor as directly.
    v6: bool,
    /// The kind of the error with which the system refused to make a
    /// socket the application gave non-blocking, which its first use
    /// fails with.
    blocking: Option<std::io::ErrorKind>,
}

impl std::fmt::Debug for TcpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl TcpSocket {
    /// Creates a new socket configured for IPv4.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn new_v4(net: &Net) -> std::io::Result<TcpSocket> {
        crate::direct::tcp_socket(false).map(|inner| Self::of(net, inner, false))
    }

    /// Creates a new socket configured for IPv6 only.
    ///
    /// Whatever the system's default, the socket neither accepts nor reaches
    /// IPv4-mapped addresses; use an IPv4 socket for those.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn new_v6(net: &Net) -> std::io::Result<TcpSocket> {
        crate::direct::tcp_socket(true).map(|inner| Self::of(net, inner, true))
    }

    /// Creates a Multipath TCP socket once the gate admits it.
    ///
    /// The event and the refusal name the socket by its address at that
    /// point, which is still unspecified.
    pub(crate) fn multipath(net: &Net, v6: bool) -> std::io::Result<Self> {
        let unbound = if v6 {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
        };
        // Check the refusal first, so a refusing handle creates no socket;
        // the event is sent only for a socket that was created.
        if net.refuses(Exposure::Multipath) {
            return Err(crate::gate::refusal(Exposure::Multipath, &unbound.into()));
        }
        let socket = Self::of(net, crate::direct::multipath(v6)?, v6);
        net.admit(Exposure::Multipath, unbound)?;
        socket.touch();
        Ok(socket)
    }

    fn of(net: &Net, inner: tokio::net::TcpSocket, v6: bool) -> Self {
        Self {
            inner,
            net: Some(net.clone()),
            touched: AtomicBool::new(false),
            multipath: false,
            v6,
            blocking: None,
        }
    }

    /// Wraps the socket of a relay connection for the application to set
    /// up.
    pub(crate) fn for_relay(inner: tokio::net::TcpSocket) -> Self {
        Self {
            inner,
            net: None,
            touched: AtomicBool::new(false),
            multipath: false,
            v6: false,
            blocking: None,
        }
    }

    /// Returns the system socket, to set an option the crate sets itself.
    pub(crate) fn inner(&self) -> &tokio::net::TcpSocket {
        &self.inner
    }

    /// Returns the system socket once the application has set it up.
    pub(crate) fn into_inner(self) -> tokio::net::TcpSocket {
        self.inner
    }

    /// Returns the session's network, which a relay's socket does not have.
    fn net(&self) -> std::io::Result<&Net> {
        self.net
            .as_ref()
            .ok_or_else(|| unsupported("a relay's socket, which the crate connects,"))
    }

    /// Records that the socket was bound or had an option set, so it
    /// connects through Tor no more.
    pub(crate) fn touch(&self) {
        self.touched.store(true, Ordering::Relaxed);
    }

    /// Sets the value of the `SO_KEEPALIVE` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_keepalive(&self, keepalive: bool) -> std::io::Result<()> {
        self.touch();
        self.inner.set_keepalive(keepalive)
    }

    /// Gets the value of the `SO_KEEPALIVE` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn keepalive(&self) -> std::io::Result<bool> {
        self.inner.keepalive()
    }

    /// Allows the socket to bind to an in-use address (`SO_REUSEADDR`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_reuseaddr(&self, reuseaddr: bool) -> std::io::Result<()> {
        self.touch();
        self.inner.set_reuseaddr(reuseaddr)
    }

    /// Gets the value of the `SO_REUSEADDR` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn reuseaddr(&self) -> std::io::Result<bool> {
        self.inner.reuseaddr()
    }

    /// Allows the socket to bind to an in-use port (`SO_REUSEPORT`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(all(
        unix,
        not(target_os = "solaris"),
        not(target_os = "illumos"),
        not(target_os = "cygwin"),
        not(target_os = "nuttx"),
    ))]
    pub fn set_reuseport(&self, reuseport: bool) -> std::io::Result<()> {
        self.touch();
        self.inner.set_reuseport(reuseport)
    }

    /// Gets the value of the `SO_REUSEPORT` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(all(
        unix,
        not(target_os = "solaris"),
        not(target_os = "illumos"),
        not(target_os = "cygwin"),
        not(target_os = "nuttx"),
    ))]
    pub fn reuseport(&self) -> std::io::Result<bool> {
        self.inner.reuseport()
    }

    /// Sets the size of the TCP send buffer (`SO_SNDBUF`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_send_buffer_size(&self, size: u32) -> std::io::Result<()> {
        self.touch();
        self.inner.set_send_buffer_size(size)
    }

    /// Returns the size of the TCP send buffer (`SO_SNDBUF`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn send_buffer_size(&self) -> std::io::Result<u32> {
        self.inner.send_buffer_size()
    }

    /// Sets the size of the TCP receive buffer (`SO_RCVBUF`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_recv_buffer_size(&self, size: u32) -> std::io::Result<()> {
        self.touch();
        self.inner.set_recv_buffer_size(size)
    }

    /// Returns the size of the TCP receive buffer (`SO_RCVBUF`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn recv_buffer_size(&self) -> std::io::Result<u32> {
        self.inner.recv_buffer_size()
    }

    /// Sets the linger duration of this socket (`SO_LINGER`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[deprecated(
        since = "0.1.0",
        note = "`SO_LINGER` causes the socket to block the thread on drop"
    )]
    pub fn set_linger(&self, dur: Option<Duration>) -> std::io::Result<()> {
        self.touch();
        #[expect(deprecated, reason = "the same call, kept for the same shape")]
        self.inner.set_linger(dur)
    }

    /// Sets a linger duration of zero, so the connection is reset when it is
    /// dropped.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_zero_linger(&self) -> std::io::Result<()> {
        self.touch();
        self.inner.set_zero_linger()
    }

    /// Reads the linger duration of this socket (`SO_LINGER`).
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn linger(&self) -> std::io::Result<Option<Duration>> {
        self.inner.linger()
    }

    /// Sets the value of the `TCP_NODELAY` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        self.touch();
        self.inner.set_nodelay(nodelay)
    }

    /// Gets the value of the `TCP_NODELAY` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn nodelay(&self) -> std::io::Result<bool> {
        self.inner.nodelay()
    }

    /// Gets the value of the `IPV6_TCLASS` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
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
    pub fn tclass_v6(&self) -> std::io::Result<u32> {
        self.inner.tclass_v6()
    }

    /// Sets the value of the `IPV6_TCLASS` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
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
    pub fn set_tclass_v6(&self, tclass: u32) -> std::io::Result<()> {
        self.touch();
        self.inner.set_tclass_v6(tclass)
    }

    /// Gets the value of the `IP_TOS` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(not(any(
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "wasi",
    )))]
    pub fn tos_v4(&self) -> std::io::Result<u32> {
        self.inner.tos_v4()
    }

    /// Sets the value of the `IP_TOS` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(not(any(
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "wasi",
    )))]
    pub fn set_tos_v4(&self, tos: u32) -> std::io::Result<()> {
        self.touch();
        self.inner.set_tos_v4(tos)
    }

    /// Gets the value of the `IP_TOS` option, as [`TcpSocket::tos_v4`]
    /// does.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[deprecated(
        since = "0.1.0",
        note = "`tos` related methods have been renamed `tos_v4` since they are IPv4-specific."
    )]
    #[doc(hidden)]
    #[cfg(not(any(
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "wasi",
    )))]
    pub fn tos(&self) -> std::io::Result<u32> {
        self.tos_v4()
    }

    /// Sets the value of the `IP_TOS` option, as [`TcpSocket::set_tos_v4`]
    /// does.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[deprecated(
        since = "0.1.0",
        note = "`tos` related methods have been renamed `tos_v4` since they are IPv4-specific."
    )]
    #[doc(hidden)]
    #[cfg(not(any(
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "wasi",
    )))]
    pub fn set_tos(&self, tos: u32) -> std::io::Result<()> {
        self.set_tos_v4(tos)
    }

    /// Sets the priority of the socket's packets (`SO_PRIORITY`), for
    /// [`local::set_priority`](crate::local::set_priority).
    #[cfg(target_os = "linux")]
    pub(crate) fn set_priority(&self, priority: u32) -> std::io::Result<()> {
        self.touch();
        socket2::SockRef::from(&self.inner).set_priority(priority)
    }

    /// Gets the value of the `SO_BINDTODEVICE` option on this socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    pub fn device(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.device()
    }

    /// Binds the socket to a network interface by name (`SO_BINDTODEVICE`).
    ///
    /// Packets then leave through that interface, whatever network it is
    /// on. The gate judges a connection by its address alone, so a private
    /// address reached through an interface that leads elsewhere, such as a
    /// VPN's, is still reported as the local network.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    pub fn bind_device(&self, interface: Option<&[u8]>) -> std::io::Result<()> {
        self.touch();
        crate::direct::tcp_bind_device(&self.inner, interface)
    }

    /// Returns the local address this socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Returns the value of the `SO_ERROR` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>> {
        self.inner.take_error()
    }

    /// Binds the socket to `addr`, which must be private or unspecified.
    ///
    /// A socket bound to the unspecified address may connect from it, but
    /// [`TcpSocket::listen`] refuses it.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a public address, which
    /// would be reached outside Tor. System errors are passed on.
    pub fn bind(&self, addr: SocketAddr) -> std::io::Result<()> {
        // A relay connection leaves for the Tor network from any address of
        // this machine; any other connection leaves from a private one.
        if self.net.is_some() && !addr.ip().is_unspecified() {
            super::bound_exposure(addr, "binding")?;
        }
        self.touch();
        crate::direct::tcp_bind(&self.inner, addr)
    }

    /// Establishes a TCP connection to `addr`, consuming the socket.
    ///
    /// A private address is connected to directly once the gate admits it.
    /// Any other address is reached through Tor, which only a socket that
    /// has not been bound or configured can do.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a public address if the
    /// socket has been bound or configured, `io::ErrorKind::InvalidInput`
    /// for a public address of the other IP version than the socket's (an
    /// IPv4 address written as an IPv6 one counts as IPv4), and
    /// `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// connection. Errors from the connection are passed on.
    pub async fn connect(self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        self.non_blocking()?;
        let net = self.net()?.clone();
        match super::route(super::target::Target::Address(addr))? {
            Route::Direct(address, exposure) => {
                net.admit(exposure, address)?;
                if self.multipath {
                    net.admit(Exposure::Multipath, address)?;
                }
                crate::direct::connect_socket(self.inner, address)
                    .await
                    .map(TcpStream::direct)
                    .map_err(|failed| net.failed(address, failed))
            }
            Route::Tor(_) if self.touched.load(Ordering::Relaxed) => Err(unsupported(
                "a stream from a socket bound or tuned on this machine",
            )),
            // The system refuses such an address on the socket, so Tor does
            // too, rather than reach it with an address of the other family.
            Route::Tor(_) if self.v6 != (addr.is_ipv6() && addr.ip().to_canonical().is_ipv6()) => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    if self.v6 {
                        "an IPv6 socket reaches no IPv4 address, written either way"
                    } else {
                        "an IPv4 socket reaches no IPv6 address"
                    },
                ))
            }
            Route::Tor(target) => {
                let isolation = net.isolation_of(&target);
                TcpStream::through(&net, &target, &isolation, Opens::Confirmed).await
            }
        }
    }

    /// Converts the socket into a listener on the private address it is
    /// bound to, once the gate admits it.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` if the socket is not bound to a
    /// private address, and `io::ErrorKind::PermissionDenied` if the gate
    /// refuses it. Also fails if called outside a runtime. System
    /// errors are passed on.
    pub fn listen(self, backlog: u32) -> std::io::Result<TcpListener> {
        self.non_blocking()?;
        let net = self.net()?.clone();
        let address = self.inner.local_addr()?;
        let exposure = super::bound_exposure(address, "listening")?;
        net.admit(exposure, address)?;
        if self.multipath {
            net.admit(Exposure::Multipath, address)?;
        }
        crate::direct::listen_socket(self.inner, backlog).map(|inner| TcpListener::of(&net, inner))
    }

    /// Fails if the system refused to make the socket non-blocking when the
    /// application gave it.
    fn non_blocking(&self) -> std::io::Result<()> {
        match self.blocking {
            Some(kind) => Err(std::io::Error::new(
                kind,
                "the socket the application gave could not be made non-blocking",
            )),
            None => Ok(()),
        }
    }

    /// Converts a standard library stream the application made into a
    /// socket.
    ///
    /// The socket counts as configured, so it cannot carry a stream through
    /// Tor, and it is set to non-blocking mode. If the system refuses that,
    /// connecting or listening on the socket fails with the system's error,
    /// rather than use a blocking socket on a runtime's thread. A Multipath
    /// TCP stream is also an [`Exposure::Multipath`], which the gate is
    /// asked about when the socket connects or listens, as
    /// [`local::multipath_v4`](crate::local::multipath_v4) explains.
    pub fn from_std_stream(net: &Net, std_stream: std::net::TcpStream) -> TcpSocket {
        let multipath = crate::direct::is_multipath(&std_stream);
        let v6 = std_stream
            .local_addr()
            .is_ok_and(|address| address.is_ipv6());
        let (inner, blocking) = crate::direct::tcp_socket_of(std_stream);
        let mut socket = Self::of(net, inner, v6);
        socket.multipath = multipath;
        socket.blocking = blocking;
        socket.touch();
        socket
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for TcpSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for TcpSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for TcpSocket {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.inner.as_socket()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for TcpSocket {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        self.inner.as_raw_socket()
    }
}

//! What only connections outside Tor have: those to this machine and to
//! its local network.
//!
//! A socket on a private address is a socket of this machine, with the
//! settings a system gives its sockets. A stream through Tor has none of
//! them. The calls here set what a direct socket alone can have, and each
//! fails, or does nothing, for one that is not.

use std::time::Duration;

use crate::Net;
use crate::net::{TcpSocket, ToSocketAddrs, UdpSocket};

/// Enables keepalive probes on `socket`, with the timing in `keepalive`.
///
/// The settings give the idle time before the first probe and,
/// optionally, the interval between probes and, where the system allows
/// it, the number of unanswered probes after which the connection is
/// dropped. What they leave unset keeps the system's default.
///
/// The socket counts as configured, as after any option is set, so it
/// connects only to private addresses, as [`TcpSocket`] describes.
///
/// # Errors
///
/// Returns any error from the system.
pub fn set_keepalive_probes(socket: &TcpSocket, keepalive: Keepalive) -> std::io::Result<()> {
    socket.set_keepalive(true)?;
    crate::direct::keepalive(socket.inner(), keepalive)
}

/// Returns the index of the network interface `name`, as
/// [`bind_to_interface`] and an IPv6 address's zone take it: `eth0` or
/// `en0` on Unix, and the interface's alias on Windows, the name it shows,
/// such as `Ethernet`.
///
/// No socket is opened, and nothing reaches the network: on Linux the
/// index is read from `/sys/class/net`, on Apple's systems and the BSDs
/// from the list of interfaces, and on Windows from the interface's alias.
/// Other systems, Android among them, are not asked.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` for a name no interface can have:
/// on Unix, empty, longer than 15 bytes, `.` or `..`, or holding a NUL or
/// `/`; on Windows, empty, longer than 256 UTF-16 units, or holding a NUL.
/// Returns `io::ErrorKind::NotFound` if no interface has the name, and
/// `io::ErrorKind::Unsupported` on a system where it is not asked.
pub fn interface_index(name: &str) -> std::io::Result<u32> {
    let fits = if cfg!(windows) {
        let units = name.encode_utf16().count();
        (1..=256).contains(&units) && !name.contains('\0')
    } else {
        (1..=15).contains(&name.len()) && !name.contains(['\0', '/']) && name != "." && name != ".."
    };
    if !fits {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a name a network interface can have",
        ));
    }
    let asked = cfg!(any(
        windows,
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ));
    if !asked {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the index of a network interface is not asked for on this system",
        ));
    }
    underneath_system::interface::index(name).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no network interface has that name",
        )
    })
}

/// Binds `socket` to the network interface of index `interface`, or to
/// none, so that its packets leave through that interface whatever the
/// routes say.
///
/// The option is the one for the socket's own family: `IP_BOUND_IF` or
/// `IPV6_BOUND_IF` on Apple's systems, and `SO_BINDTOIFINDEX` on Linux and
/// Android. The index is the system's, as the routing tables and the
/// interface list give it.
///
/// It serves both kinds of socket. A socket of the application's own
/// counts as configured, as after any option is set, so it connects only to
/// private addresses, as [`TcpSocket`] describes; the gate judges it by its
/// address alone, whatever network the interface leads to. A socket that
/// [`Config::on_relay_socket`](crate::Config::on_relay_socket) is given for
/// one of Tor's connections to a relay leaves by that interface, which keeps
/// the connection off routes the application installs through networks of
/// its own. Binding there takes the interface the application names at the
/// moment the connection is made, so the function it gives can read the
/// current one from a value it shares; connections made before keep theirs.
///
/// # Errors
///
/// Returns `io::ErrorKind::Unsupported` on a system that has no such option,
/// such as Windows, and otherwise any error from the system, as for an index
/// no interface has. The socket is never left unbound in place of an error.
pub fn bind_to_interface(
    socket: &TcpSocket,
    interface: Option<std::num::NonZeroU32>,
) -> std::io::Result<()> {
    socket.touch();
    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "ios",
        target_os = "macos",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "watchos",
    ))]
    return crate::direct::tcp_bind_to_interface(socket.inner(), interface);
    #[cfg(not(any(
        target_os = "android",
        target_os = "linux",
        target_os = "ios",
        target_os = "macos",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "watchos",
    )))]
    {
        let _ = interface;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "binding a socket to an interface by its index is not supported on this system",
        ))
    }
}

/// Marks the packets of `socket` with `mark` (`SO_MARK`), for the system's
/// routing rules to choose their way by. Linux and Android only.
///
/// Setting a mark needs the `CAP_NET_ADMIN` capability, or since Linux
/// 5.17 `CAP_NET_RAW`. A socket of the application's own counts as
/// configured, as after any option is set; for a socket that
/// [`Config::on_relay_socket`](crate::Config::on_relay_socket) is given,
/// the mark lets a routing rule keep Tor's connections to its relays on the
/// routes it chooses.
///
/// # Errors
///
/// Returns any error from the system, such as
/// `io::ErrorKind::PermissionDenied` without the capability. The socket is
/// never left unmarked in place of an error.
#[cfg(any(target_os = "android", target_os = "linux"))]
#[cfg_attr(docsrs, doc(cfg(any(target_os = "android", target_os = "linux"))))]
pub fn set_mark(socket: &TcpSocket, mark: u32) -> std::io::Result<()> {
    socket.touch();
    crate::direct::tcp_set_mark(socket.inner(), mark)
}

/// Sets the priority of `socket`'s packets (`SO_PRIORITY`), which a VLAN
/// can carry in its header. Linux only.
///
/// The socket counts as configured, as after any option is set, so it
/// connects only to private addresses, as [`TcpSocket`] describes.
///
/// # Errors
///
/// Returns any error from the system.
#[cfg(target_os = "linux")]
#[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
pub fn set_priority(socket: &TcpSocket, priority: u32) -> std::io::Result<()> {
    socket.set_priority(priority)
}

/// Creates a new Multipath TCP socket configured for IPv4. Linux only.
///
/// Multipath TCP is an exposure of its own,
/// [`Exposure::Multipath`](crate::gate::Exposure::Multipath), and the gate
/// is asked about it here, when the socket is created. A session or handle
/// that refuses it, as strict mode does, creates no socket.
///
/// The gate admits the one address the socket connects to or listens on,
/// which must be private, as for any socket. Everything after that is up to
/// the system, and this crate is not consulted. Once connected, the system
/// opens further connections, called subflows, for the stream: to any
/// address the peer announces, including public ones, if this machine's
/// settings accept announced addresses (by default they accept none), and
/// from this machine's other addresses, including those of public
/// interfaces, if its settings name them for that. When listening, the
/// socket announces to each peer the addresses this machine's settings
/// name, and accepts subflows from addresses that were never checked; only
/// the first connection's source is. The stream's data can therefore leave
/// this machine for a public address outside Tor, at the peer's request,
/// with no event, and nothing here can turn that off for a single socket.
/// Use it only with a trusted peer, on a machine whose Multipath TCP
/// settings are known.
///
/// The Tor client's own connections to its relays never use Multipath TCP.
///
/// # Errors
///
/// Returns `io::ErrorKind::PermissionDenied` if the gate refuses
/// [`Exposure::Multipath`](crate::gate::Exposure::Multipath), in which case
/// no socket is created, and `io::ErrorKind::Unsupported` on systems other
/// than Linux. System errors are passed on, for example when the kernel
/// lacks Multipath TCP.
pub fn multipath_v4(net: &Net) -> std::io::Result<TcpSocket> {
    TcpSocket::multipath(net, false)
}

/// Creates a new Multipath TCP socket configured for IPv6 only.
///
/// It is the same exposure as [`multipath_v4`], which describes it.
///
/// # Errors
///
/// Fails as [`multipath_v4`] does.
pub fn multipath_v6(net: &Net) -> std::io::Result<TcpSocket> {
    TcpSocket::multipath(net, true)
}

/// Creates a UDP socket bound to the local address the system uses to reach
/// `destination`, a private address the gate admits.
///
/// Use it to send to the local network or this machine from a socket bound
/// to one local address, instead of to the unspecified address. The socket
/// is bound to an address, not to an interface: a system may deliver to it
/// a datagram for that address that arrived on another interface. What it
/// receives is filtered by the sender's address, as on any socket of the
/// crate. The crate offers no way to tie a datagram socket to one
/// interface. The gate admits and reports the destination once;
/// datagrams to any port of that host are not reported again, as for any
/// host a socket remembers sending to. If `destination` yields several
/// addresses, each is tried in turn until one gives a socket.
///
/// # Errors
///
/// Returns `io::ErrorKind::Unsupported` for a public destination, and
/// `io::ErrorKind::PermissionDenied` if the gate refuses it. System errors
/// are passed on.
pub async fn udp_socket_for<A: ToSocketAddrs>(
    net: &Net,
    destination: A,
) -> std::io::Result<UdpSocket> {
    crate::net::each(net, destination, |target| async move {
        let (destination, local) = crate::net::udp::for_destination(net, target)?;
        let socket = UdpSocket::of(net, crate::direct::udp_bind(local)?);
        socket.admitted(destination);
        Ok(socket)
    })
    .await
}

/// The blocking forms of the calls of [`local`](crate::local), for the
/// types of [`blocking`](crate::net::blocking).
pub mod blocking {
    use crate::Net;
    use crate::net::blocking::{ToSocketAddrs, UdpSocket};

    /// Creates a blocking UDP socket bound to the local address the system
    /// uses to reach `destination`, a private address the gate admits, as
    /// [`udp_socket_for`](super::udp_socket_for) does.
    ///
    /// # Errors
    ///
    /// Fails as [`udp_socket_for`](super::udp_socket_for) does.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the standard library's signature, which takes the addresses by value"
    )]
    pub fn udp_socket_for<A: ToSocketAddrs>(
        net: &Net,
        destination: A,
    ) -> std::io::Result<UdpSocket> {
        let mut last = None;
        for target in net.targets(&destination)? {
            let made = crate::net::udp::for_destination(net, target).and_then(|(to, local)| {
                let socket = UdpSocket::of(net, crate::direct::std_udp_bind(local)?);
                socket.admitted(to);
                Ok(socket)
            });
            match made {
                Ok(socket) => return Ok(socket),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "could not resolve to any addresses",
            )
        }))
    }
}

/// TCP keepalive probes, which [`set_keepalive_probes`] sets on a socket.
///
/// What is left unset keeps the system's default.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use underneath::local::Keepalive;
///
/// let keepalive = Keepalive::new(Duration::from_secs(60))
///     .with_interval(Duration::from_secs(10))
///     .with_retries(5);
/// assert_eq!(keepalive.retries(), Some(5));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Keepalive {
    idle: Duration,
    interval: Option<Duration>,
    retries: Option<u32>,
}

impl Keepalive {
    /// Creates keepalive settings that send the first probe after the
    /// connection has been idle for `idle`, and otherwise keep the system's
    /// defaults.
    pub fn new(idle: Duration) -> Self {
        Self {
            idle,
            interval: None,
            retries: None,
        }
    }

    /// Returns the same settings, with `interval` between probes.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = Some(interval);
        self
    }

    /// Returns the same settings, dropping the connection after `retries`
    /// unanswered probes. They are set only on systems that allow setting
    /// them: Linux, macOS and Windows.
    #[must_use]
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = Some(retries);
        self
    }

    /// Returns how long the connection must be idle before the first probe.
    pub fn idle(&self) -> Duration {
        self.idle
    }

    /// Returns the time between probes, or `None` for the system's default.
    pub fn interval(&self) -> Option<Duration> {
        self.interval
    }

    /// Returns the number of unanswered probes after which the connection
    /// is dropped, or `None` for the system's default.
    pub fn retries(&self) -> Option<u32> {
        self.retries
    }
}

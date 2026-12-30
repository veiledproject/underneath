//! The only module that opens a socket without Tor.
//!
//! It makes the connections to the relays the Tor client chooses, and the
//! connections, listeners and datagram sockets on private addresses, Unix
//! sockets, and Windows named pipes on this machine. Every system socket is
//! created, bound, connected, listened on and sent from here, and every
//! socket the application created itself is taken over here. The calls
//! that do so are banned throughout the crate, and the ban is lifted
//! nowhere else.
//!
//! Before calling here, a caller must have checked that the address is
//! private and passed the use through the exposure gate. The one exception
//! is a system socket's own pair, which joins two ends of this process and
//! is no exposure: on Windows, a listener on loopback for one connection,
//! checked to be its own.
//!
//! Two names are looked up here, with the system's resolver or the one the
//! application gives for them: that of a bridge's own server, where the
//! bridge's line gives no address for it, and that of the service that gives
//! bridges. It is part of connecting to Tor, as the connections to relays
//! are, and no name the application uses comes here.
//!
//! Incoming traffic is accepted here too: a connection from a listener, or
//! a datagram from a socket, each only if [`Inbound`] accepts its source,
//! so nothing outside this module accepts or receives around it. The calls
//! that accept and receive are banned like the others.

use std::future::Future;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::AsFd as AsSystemSocket;
#[cfg(windows)]
use std::os::windows::io::AsSocket as AsSystemSocket;
#[cfg(unix)]
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::ReadBuf;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

use crate::lookup::{How, Lookup, Remembered};

/// A connection to a relay in progress.
pub(crate) type RelayConnecting<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>>;

/// Makes the Tor client's connections to the relays it chooses: this
/// machine's connections to the network, on which Tor is built.
pub(crate) trait ConnectRelay: Send + Sync + 'static {
    /// Connects to the relay at `relay`: an address from the Tor network's
    /// directory or from a bridge's line, or one
    /// [`ConnectRelay::find_server`] returned.
    fn connect(&self, relay: SocketAddr) -> RelayConnecting<'_>;

    /// Opens a socket for datagrams to and from `server` alone, which a bridge
    /// is reached by: an address as [`ConnectRelay::connect`] takes it.
    fn datagrams(&self, server: SocketAddr) -> RelayOpening<'_> {
        let _ = server;
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }

    /// Opens a socket for datagrams to and from several other machines, of IPv6
    /// if `v6`, which a bridge is reached by.
    fn peers(&self, v6: bool) -> PeersOpening<'_> {
        let _ = v6;
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }

    /// Returns whether `relay` is where a transport's program listens on this
    /// machine.
    fn is_a_program(&self, relay: SocketAddr) -> bool {
        let _ = relay;
        false
    }

    /// Looks up the addresses of `server`, the name in a bridge's line of
    /// the server the bridge is behind, and returns those to connect to at
    /// `port`, of which there is at least one.
    fn find_server<'a>(&'a self, server: &'a str, port: u16) -> Finding<'a> {
        let _ = (server, port);
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

/// A socket for datagrams by which a bridge is reached, being opened.
pub(crate) type RelayOpening<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<RelayDatagrams>> + Send + 'a>>;

/// A socket for datagrams to several machines, being opened.
pub(crate) type PeersOpening<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<RelayPeers>> + Send + 'a>>;

/// The addresses of a bridge's server, being looked up.
pub(crate) type Finding<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// How long the name of a bridge's server is looked up.
const FINDING: Duration = Duration::from_secs(8);

/// How long the system's resolver is waited for where the server's addresses
/// are remembered from before. Arti waits about ten seconds for the whole
/// connection, so most of them are left for it.
const PATIENCE: Duration = Duration::from_secs(2);

/// How many addresses of a bridge's server are tried.
const MOST_FOUND: usize = 4;

/// Looks up `server`, the name of the server a bridge is behind or of the
/// service that gives bridges, as `lookup` says, and returns its addresses at
/// `port`.
///
/// This happens outside Tor, before there is a way through it. The caller
/// passes only such a name, never one the application connects to or looks up:
/// `cargo xtask arti-boundary` holds the calls to the files that reach Tor.
///
/// The system's resolver is asked if `lookup` says so, and never in place of
/// the application's. Where it fails, the addresses it last gave are returned,
/// if there are any. `private_network` says whether the session is on one,
/// whose servers can be in the block for testing networks.
pub(crate) async fn bridge_server(
    lookup: &Lookup,
    private_network: bool,
    server: &str,
    port: u16,
) -> std::io::Result<Vec<SocketAddr>> {
    let found: Vec<SocketAddr> = match lookup.how() {
        How::System(remembered) => {
            let name = server.trim_end_matches('.').to_owned();
            let looking = by_the_system(name.clone(), port);
            let looking = async move { to_connect_to(looking.await?, private_network) };
            return or_remembered(looking, remembered, name, port).await;
        }
        How::By(resolver) => {
            let name = server.trim_end_matches('.').to_owned();
            let answering = resolver.ask_application(name);
            let found = within_reason(answering).await?;
            found
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        }
        // No bridge that needs one gets here: a second line of defence.
        How::Refused => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the session refuses the lookup of a bridge's own server",
            ));
        }
    };
    to_connect_to(found, private_network)
}

/// Returns what `looking` finds, unless it takes longer than [`FINDING`].
async fn within_reason<T>(looking: impl Future<Output = std::io::Result<T>>) -> std::io::Result<T> {
    crate::runtime::on_own(async move {
        // The timer is made here, with the runtime entered.
        tokio::time::timeout(FINDING, looking).await
    })
    .await?
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

/// Looks up `server` with the system's resolver.
async fn by_the_system(server: String, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    // With a final dot, so that the resolver asks for this name alone and
    // none made of it and a domain of the local network's.
    let name = format!("{server}.");
    #[expect(
        clippy::disallowed_methods,
        reason = "the lookup of a bridge's own server, without which Tor is not reached"
    )]
    let looking = tokio::net::lookup_host((name, port));
    Ok(within_reason(looking).await?.collect())
}

/// Returns what `looking` finds for the server `name`, and remembers it. If it
/// fails, or takes longer than [`PATIENCE`], returns where the server was found
/// before, if it was.
///
/// The lookup goes on by itself when it is no longer waited for: a resolver
/// that is always slow would otherwise never tell that the server has moved.
async fn or_remembered(
    looking: impl Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'static,
    remembered: &Remembered,
    name: String,
    port: u16,
) -> std::io::Result<Vec<SocketAddr>> {
    let before = remembered.last(&name, port);
    let noted = remembered.clone();
    let mut looking = crate::runtime::own()?.spawn(async move {
        let found = looking.await?;
        noted.note(&name, port, found.clone());
        Ok(found)
    });
    let ended =
        |joined: Result<_, tokio::task::JoinError>| joined.map_err(std::io::Error::other)?;
    let Some(before) = before else {
        return ended(looking.await);
    };
    let waited =
        crate::runtime::on_own(async { tokio::time::timeout(PATIENCE, &mut looking).await })
            .await?;
    Ok(waited.map_or(Ok(before.clone()), ended).unwrap_or(before))
}

/// Returns the addresses among `found` that a bridge's server is tried at.
///
/// Only public ones: whoever answers the lookup, or changes the answer on
/// its way, could otherwise point the connection at this machine or its
/// network. One in the block for testing networks is public to a session on a
/// private network alone.
fn to_connect_to(
    found: Vec<SocketAddr>,
    private_network: bool,
) -> std::io::Result<Vec<SocketAddr>> {
    use crate::net::zone::{is_for_testing, is_public};
    let public: Vec<SocketAddr> = found
        .into_iter()
        .filter(|address| is_public(address.ip()))
        .filter(|address| private_network || !is_for_testing(address.ip()))
        .take(MOST_FOUND)
        .collect();
    if public.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the name of the bridge's server has no public address",
        ));
    }
    Ok(public)
}

/// How long one address of a server is tried while there is another. Arti
/// waits about ten seconds in all.
const NEXT: Duration = Duration::from_secs(2);

/// Connects to the first of `addresses` that answers, and notes it in
/// `reached`.
pub(crate) async fn first(
    connect: &dyn ConnectRelay,
    addresses: &[SocketAddr],
    reached: &std::sync::OnceLock<SocketAddr>,
) -> std::io::Result<TcpStream> {
    let mut failure = None;
    let mut left = addresses.iter().peekable();
    while let Some(address) = left.next() {
        let connecting = connect.connect(*address);
        let connected = if left.peek().is_some() {
            tokio::time::timeout(NEXT, connecting)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        } else {
            connecting.await
        };
        match connected {
            Ok(stream) => {
                let _ = reached.set(*address);
                return Ok(stream);
            }
            Err(error) => failure = Some(error),
        }
    }
    Err(failure.unwrap_or_else(|| std::io::ErrorKind::NotFound.into()))
}

/// Connects to the relay at `relay`, which the Tor client chose, set up by
/// the application's `setup`, if it gave one.
pub(crate) async fn relay(
    relay: SocketAddr,
    setup: Option<&crate::config::RelaySetup<crate::net::TcpSocket>>,
) -> std::io::Result<TcpStream> {
    // Never a Multipath TCP socket: the application's setup is lent this
    // socket and cannot substitute another, so a connection to a relay has
    // the single path the Tor client asked for, and the system opens no
    // other alongside it.
    let mut socket = plain_tcp_socket(relay.is_ipv6())?;
    if let Some(setup) = setup {
        let relays = crate::net::TcpSocket::for_relay(socket);
        setup.call(&relays, &crate::bridge::Relay::new(relay))?;
        socket = relays.into_inner();
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the Tor client's own connection to a relay it chose"
    )]
    let connecting = socket.connect(relay);
    crate::runtime::on_own(connecting).await?
}

/// A UDP socket by which a bridge is about to be reached, for the application
/// to set up with
/// [`Config::on_relay_udp_socket`](crate::Config::on_relay_udp_socket).
///
/// Nothing can be sent or received on it here. The system's own handle of it is
/// given for options that have no method, such as Android's
/// `VpnService.protect`; connect or send nothing by it.
#[derive(Debug)]
pub struct RelayUdpSocket {
    socket: socket2::Socket,
    v6: bool,
}

impl RelayUdpSocket {
    /// Binds the socket to `address`, one of this machine's, whichever network
    /// it is on.
    ///
    /// # Errors
    ///
    /// Returns any error from the system, as for an address that is not this
    /// machine's.
    pub fn bind(&self, address: SocketAddr) -> std::io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the address the application gives a socket to a bridge's server"
        )]
        let bound = self.socket.bind(&address.into());
        bound
    }

    /// Binds the socket to the network interface of index `interface`, or to
    /// none, as [`local::bind_to_interface`](crate::local::bind_to_interface)
    /// does for a TCP socket.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` on a system that has no such
    /// option, such as Windows, and otherwise any error from the system. The
    /// socket is never left unbound in place of an error.
    pub fn bind_to_interface(
        &self,
        interface: Option<std::num::NonZeroU32>,
    ) -> std::io::Result<()> {
        #[cfg(any(
            target_os = "android",
            target_os = "linux",
            target_os = "ios",
            target_os = "macos",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "watchos",
        ))]
        return bind_to_interface(&self.socket, self.v6, interface);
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
            let _ = (self.v6, interface);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "binding a socket to an interface by its index is not supported on this system",
            ))
        }
    }

    /// Marks the packets of the socket with `mark` (`SO_MARK`), as
    /// [`local::set_mark`](crate::local::set_mark) does for a TCP socket. Linux
    /// and Android only.
    ///
    /// # Errors
    ///
    /// Returns any error from the system, such as
    /// `io::ErrorKind::PermissionDenied` without the capability.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[cfg_attr(docsrs, doc(cfg(any(target_os = "android", target_os = "linux"))))]
    pub fn set_mark(&self, mark: u32) -> std::io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the mark the application gives a socket to a bridge's server"
        )]
        let marked = self.socket.set_mark(mark);
        marked
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for RelayUdpSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for RelayUdpSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for RelayUdpSocket {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.socket.as_socket()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for RelayUdpSocket {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        self.socket.as_raw_socket()
    }
}

/// A socket for datagrams to one server, by which a bridge is reached.
pub(crate) struct RelayDatagrams {
    socket: UdpSocket,
    /// Told once, when the server first answers. That the socket was opened
    /// says nothing of the server.
    answers: Vec<Box<dyn FnOnce() + Send>>,
}

impl RelayDatagrams {
    /// Has `answers` called once the server first answers.
    pub(crate) fn once_answered(mut self, answers: impl FnOnce() + Send + 'static) -> Self {
        self.answers.push(Box::new(answers));
        self
    }
}

impl underneath_transports::Datagrams for RelayDatagrams {
    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<std::io::Result<()>> {
        self.socket.poll_send(cx, datagram).map_ok(|_| ())
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        #[expect(
            clippy::disallowed_methods,
            reason = "from the one server the socket is connected to"
        )]
        let received = std::task::ready!(self.socket.poll_recv(cx, buffer));
        if received.is_ok() {
            for answers in self.answers.drain(..) {
                answers();
            }
        }
        Poll::Ready(received)
    }
}

/// Opens a socket for datagrams to and from `server` alone, set up by the
/// application's `setup`, if it gave one.
pub(crate) fn relay_datagrams(
    server: SocketAddr,
    setup: Option<&crate::config::RelaySetup<RelayUdpSocket>>,
) -> std::io::Result<RelayDatagrams> {
    let socket = relay_udp_socket(server, setup)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the way to a bridge, by the server its line names"
    )]
    socket.socket.connect(&server.into())?;
    Ok(RelayDatagrams {
        socket: registered(socket.socket.into())?,
        answers: Vec::new(),
    })
}

/// Makes a UDP socket by which a bridge is reached, set up by `setup`, which is
/// told that it is for `server`.
fn relay_udp_socket(
    server: SocketAddr,
    setup: Option<&crate::config::RelaySetup<RelayUdpSocket>>,
) -> std::io::Result<RelayUdpSocket> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a socket that reaches nothing until this module connects it or sends by it"
    )]
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(server),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let socket = RelayUdpSocket {
        socket,
        v6: server.is_ipv6(),
    };
    if let Some(setup) = setup {
        setup.call(&socket, &crate::bridge::Relay::new(server))?;
    }
    Ok(socket)
}

/// The most machines that one [`RelayPeers`] sends to.
const MOST_PEERS: usize = 256;

/// How many datagrams of others a [`RelayPeers`] drops before something else
/// has its turn.
const MOST_DROPPED: usize = 64;

/// How much a [`RelayPeers`] asks the system to keep in each direction, so that
/// a burst is not lost while the program is busy.
const PEERS_BUFFER: usize = 0x20_0000;

/// A socket for datagrams to and from several machines, by which a bridge is
/// reached: servers that a bridge's line names, and those whose addresses a
/// server or one of them gave.
///
/// These addresses are untrusted, so each is checked here: nothing is sent to
/// one that is not on the Internet. What comes from an address that nothing was
/// sent to is dropped.
pub(crate) struct RelayPeers {
    socket: UdpSocket,
    /// Where something was sent to.
    peers: std::collections::HashSet<SocketAddr>,
    /// Whether the session is on a private network, whose machines can be in
    /// the block for testing networks.
    private_network: bool,
    /// Told once, when the first of them answers.
    answers: Vec<Box<dyn FnOnce() + Send>>,
}

impl RelayPeers {
    /// Has `answers` called once one of the machines first answers.
    pub(crate) fn once_answered(mut self, answers: impl FnOnce() + Send + 'static) -> Self {
        self.answers.push(Box::new(answers));
        self
    }

    /// Admits `to` as a machine to send to, if it may be.
    fn admit(&mut self, to: SocketAddr) -> std::io::Result<()> {
        use crate::net::zone;
        if self.peers.contains(&to) {
            return Ok(());
        }
        let is_allowed = zone::is_public(to.ip())
            && (self.private_network || !zone::is_for_testing(to.ip()))
            && to.port() != 0;
        if !is_allowed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "a bridge is reached at an address that is not on the Internet",
            ));
        }
        if self.peers.len() >= MOST_PEERS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::QuotaExceeded,
                "a bridge is reached at too many addresses",
            ));
        }
        self.peers.insert(to);
        Ok(())
    }
}

impl underneath_transports::Peers for RelayPeers {
    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &[u8],
        to: SocketAddr,
    ) -> Poll<std::io::Result<()>> {
        self.admit(to)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the way to a bridge, to an address on the Internet"
        )]
        let sent = self.socket.poll_send_to(cx, datagram, to);
        sent.map_ok(|_| ())
    }

    fn poll_receive_from(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        for _ in 0..MOST_DROPPED {
            #[expect(
                clippy::disallowed_methods,
                reason = "what no machine sends that something was sent to is dropped"
            )]
            let received = std::task::ready!(self.socket.poll_recv_from(cx, buffer));
            let from = received?;
            if self.peers.contains(&from) {
                for answers in self.answers.drain(..) {
                    answers();
                }
                return Poll::Ready(Ok(from));
            }
            buffer.clear();
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Opens a socket for datagrams to and from several machines, of IPv6 if `v6`,
/// set up by the application's `setup`, if it gave one.
pub(crate) fn relay_peers(
    v6: bool,
    setup: Option<&crate::config::RelaySetup<RelayUdpSocket>>,
    private_network: bool,
) -> std::io::Result<RelayPeers> {
    let nowhere: std::net::IpAddr = if v6 {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    let nowhere = SocketAddr::new(nowhere, 0);
    let socket = relay_udp_socket(nowhere, setup)?;
    if v6 {
        #[expect(
            clippy::disallowed_methods,
            reason = "it keeps IPv4 off the socket, and never lets it in"
        )]
        socket.socket.set_only_v6(true)?;
    }
    // Best effort: the system may allow less.
    let _ = socket.socket.set_recv_buffer_size(PEERS_BUFFER);
    let _ = socket.socket.set_send_buffer_size(PEERS_BUFFER);
    // Elsewhere the system gives it a port as something is first sent.
    #[cfg(windows)]
    if socket.socket.local_addr().is_err() {
        socket.bind(nowhere)?;
    }
    Ok(RelayPeers {
        socket: registered(socket.socket.into())?,
        peers: std::collections::HashSet::new(),
        private_network,
        answers: Vec::new(),
    })
}

/// Sets how `socket` probes an idle connection, as `keepalive` says.
pub(crate) fn keepalive(
    socket: &TcpSocket,
    keepalive: crate::local::Keepalive,
) -> std::io::Result<()> {
    let mut params = socket2::TcpKeepalive::new().with_time(keepalive.idle());
    if let Some(interval) = keepalive.interval() {
        params = params.with_interval(interval);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(retries) = keepalive.retries() {
        params = params.with_retries(retries);
    }
    socket2::SockRef::from(socket).set_tcp_keepalive(&params)
}

/// Fails if no tokio runtime is entered: the async types are made in async
/// code, and outside it the call fails with an error the application can
/// handle.
fn in_runtime() -> std::io::Result<()> {
    tokio::runtime::Handle::try_current()
        .map(|_| ())
        .map_err(|_| {
            std::io::Error::other("a socket of the async types is made inside a tokio runtime")
        })
}

/// Enters the crate's own runtime until the guard is dropped, inside the
/// application's.
///
/// An async socket is registered with the runtime entered when it is
/// created, accepted or connected. Every socket is registered with the
/// crate's own runtime, which always has its I/O driver, so it works on
/// whatever runtime the application polls it from, including one without
/// an I/O driver, where tokio would panic.
pub(crate) fn registering() -> std::io::Result<tokio::runtime::EnterGuard<'static>> {
    in_runtime()?;
    crate::runtime::enter_own()
}

/// Runs `future`, which registers an async socket, with the crate's own
/// runtime entered each time it is polled, as [`registering`] does.
pub(crate) async fn registering_while<F: Future>(future: F) -> std::io::Result<F::Output> {
    in_runtime()?;
    crate::runtime::on_own(future).await
}

/// Returns whether a socket bound to `address` is IPv6-only: an IPv6
/// address that is not an IPv4-mapped one, whose socket is IPv4.
fn is_v6_alone(address: SocketAddr) -> bool {
    matches!(address, SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_none())
}

/// Makes the IPv6 `socket` send and receive IPv6 only, whatever the
/// system's default. A dual-stack socket would accept IPv4 traffic under
/// addresses that the zone rules were never consulted about.
fn only_v6(socket: &impl AsSystemSocket) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "narrows what a socket of IPv6 takes in and reaches, before it is bound"
    )]
    let set = socket2::SockRef::from(socket).set_only_v6(true);
    set
}

/// Creates a TCP socket as the system makes it, IPv6 if `v6` says so and
/// IPv4 otherwise, unbound and reaching nothing until it is connected
/// here. This is for a connection made at once, to one address.
fn plain_tcp_socket(v6: bool) -> std::io::Result<TcpSocket> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a socket that reaches nothing until this module connects it or listens on it"
    )]
    let socket = if v6 {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    };
    socket
}

/// Creates a TCP socket, IPv6 if `v6` says so and IPv4 otherwise, unbound
/// and reaching nothing until it is connected or listened on here. An IPv6
/// socket is IPv6-only, since it may be bound and listened on.
pub(crate) fn tcp_socket(v6: bool) -> std::io::Result<TcpSocket> {
    let socket = plain_tcp_socket(v6)?;
    if v6 {
        only_v6(&socket)?;
    }
    Ok(socket)
}

/// Binds `socket` to `address`: a private or unspecified address to
/// connect from, as the caller checked, or any address of this machine for
/// a connection to a relay.
pub(crate) fn tcp_bind(socket: &TcpSocket, address: SocketAddr) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "an address its caller checked, on a socket only this module connects"
    )]
    let bound = socket.bind(address);
    bound
}

/// Returns whether this machine no longer has the address of `local`. A socket
/// is bound to it, at any port, and closed: it neither listens nor connects, so
/// nothing is sent or taken in.
pub(crate) fn is_gone(mut local: SocketAddr) -> bool {
    local.set_port(0);
    plain_tcp_socket(local.is_ipv6())
        .and_then(|socket| tcp_bind(&socket, local))
        .is_err_and(|error| error.kind() == std::io::ErrorKind::AddrNotAvailable)
}

/// Returns the socket of a stream the application created itself, to set
/// up, made non-blocking like every async socket, and the kind of the
/// error if the system refused to make it so.
///
/// This call cannot fail, as the caller's cannot; the caller keeps the
/// error and fails the socket's first use with it, so a blocking socket is
/// never used on a runtime's thread.
pub(crate) fn tcp_socket_of(
    stream: std::net::TcpStream,
) -> (TcpSocket, Option<std::io::ErrorKind>) {
    let refused = stream.set_nonblocking(true).err().map(|error| error.kind());
    #[expect(
        clippy::disallowed_methods,
        reason = "a socket the application made, which only this module connects"
    )]
    let socket = TcpSocket::from_std_stream(stream);
    (socket, refused)
}

/// Takes over a stream the application connected itself, to a private
/// address the gate admitted, and makes it non-blocking. Tokio uses a
/// blocking socket as it is, and every call on it would then hold a
/// runtime thread.
pub(crate) fn tcp_stream_of(stream: std::net::TcpStream) -> std::io::Result<TcpStream> {
    let _registering = registering()?;
    stream.set_nonblocking(true)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a stream to a private address the gate admitted"
    )]
    let stream = TcpStream::from_std(stream);
    stream
}

/// Takes over a listener the application created itself, on a private
/// address the gate admitted, and makes it non-blocking.
pub(crate) fn tcp_listener_of(listener: std::net::TcpListener) -> std::io::Result<TcpListener> {
    let _registering = registering()?;
    listener.set_nonblocking(true)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a listener on a private address the gate admitted"
    )]
    let listener = TcpListener::from_std(listener);
    listener
}

/// Takes over a datagram socket the application created itself, bound to a
/// private address the gate admitted, makes it non-blocking, and turns
/// broadcast off: the socket may have been set up to send to every machine
/// on its network, and none of the crate's sockets does.
pub(crate) fn udp_socket_of(socket: std::net::UdpSocket) -> std::io::Result<UdpSocket> {
    std_udp_no_broadcast(&socket)?;
    registered(socket)
}

/// Returns `socket` as a non-blocking async datagram socket.
fn registered(socket: std::net::UdpSocket) -> std::io::Result<UdpSocket> {
    let _registering = registering()?;
    socket.set_nonblocking(true)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a datagram socket that sends only where the gate admits"
    )]
    let socket = UdpSocket::from_std(socket);
    socket
}

/// Returns whether `socket` is a Multipath TCP socket, where the system can
/// tell: on Linux, the only system this crate opens one on. A socket the
/// application created itself is the same exposure as one created here.
pub(crate) fn is_multipath(socket: &impl AsSystemSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(socket).protocol().ok().flatten() == Some(socket2::Protocol::MPTCP)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        false
    }
}

/// Creates a Multipath TCP socket, IPv6 if `v6` says so and IPv4 otherwise,
/// on Linux.
///
/// The caller has passed [`Exposure::Multipath`](crate::gate::Exposure::Multipath)
/// through the gate: once the socket is connected or listened on, the
/// system opens and accepts further connections for it that nothing here
/// is asked about.
pub(crate) fn multipath(v6: bool) -> std::io::Result<TcpSocket> {
    #[cfg(target_os = "linux")]
    {
        let domain = if v6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "a socket that reaches nothing until this module connects it or listens on it"
        )]
        let socket = socket2::Socket::new(
            domain,
            socket2::Type::STREAM,
            Some(socket2::Protocol::MPTCP),
        )?;
        socket.set_nonblocking(true)?;
        if v6 {
            only_v6(&socket)?;
        }
        Ok(tcp_socket_of(socket.into()).0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = v6;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Multipath TCP is opened on Linux only",
        ))
    }
}

/// A failed connection, with the local address it was made from, if the
/// system assigned one.
pub(crate) type Failed = (std::io::Error, Option<SocketAddr>);

/// Connects `socket` to `address`, a private address the gate admitted.
pub(crate) async fn connect_socket(
    socket: TcpSocket,
    address: SocketAddr,
) -> Result<TcpStream, Failed> {
    // The attempt consumes the socket; a second handle on it can still tell
    // where a failed attempt was made from.
    let watcher = second_handle(&socket);
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the application gave, which the gate admitted"
    )]
    let connecting = socket.connect(address);
    let connected = registering_while(connecting)
        .await
        .map_err(|error| (error, None))?;
    connected.map_err(|error| {
        let from = watcher.and_then(|watcher| watcher.local_addr().ok());
        (error, from)
    })
}

/// Connects to `address`, a private address the gate admitted.
pub(crate) async fn connect(address: SocketAddr) -> Result<TcpStream, Failed> {
    let socket = plain_tcp_socket(address.is_ipv6()).map_err(|error| (error, None))?;
    connect_socket(socket, address).await
}

/// Returns another handle on the same socket.
#[cfg(unix)]
fn second_handle(socket: &TcpSocket) -> Option<std::net::TcpStream> {
    let handle = socket.as_fd().try_clone_to_owned().ok()?;
    Some(handle.into())
}

/// Returns another handle on the same socket.
#[cfg(windows)]
fn second_handle(socket: &TcpSocket) -> Option<std::net::TcpStream> {
    let handle = socket.as_socket().try_clone_to_owned().ok()?;
    Some(handle.into())
}

/// Listens on `socket`, bound to a private address the gate admitted.
pub(crate) fn listen_socket(socket: TcpSocket, backlog: u32) -> std::io::Result<TcpListener> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a listener on a private address the gate admitted"
    )]
    let listening = socket.listen(backlog);
    listening
}

/// Listens on `address`, a private address the gate admitted, with the
/// system's usual settings: on Unix the address may be reused at once, and
/// the backlog is 1024. A listener on an IPv6 address accepts IPv6 only.
pub(crate) fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = plain_tcp_socket(address.is_ipv6())?;
    if is_v6_alone(address) {
        only_v6(&socket)?;
    }
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    tcp_bind(&socket, address)?;
    listen_socket(socket, 1024)
}

/// Creates a datagram socket bound to `address`, a private address the gate
/// admitted, that sends datagrams only where the gate admits them. A socket
/// on an IPv6 address accepts IPv6 only.
pub(crate) fn udp_bind(address: SocketAddr) -> std::io::Result<UdpSocket> {
    registered(std_udp_bind(address)?)
}

/// Sets the single address `socket` sends to and receives from: a private
/// address the gate admitted.
pub(crate) async fn udp_connect(socket: &UdpSocket, address: SocketAddr) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted"
    )]
    let connecting = socket.connect(address);
    connecting.await
}

/// Sends `data` to `address`, a private address the gate admitted.
pub(crate) async fn udp_send_to(
    socket: &UdpSocket,
    data: &[u8],
    address: SocketAddr,
) -> std::io::Result<usize> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted"
    )]
    let sending = socket.send_to(data, address);
    sending.await
}

/// Sends `data` to `address`, a private address the gate admitted, if the
/// socket can send at once.
pub(crate) fn udp_try_send_to(
    socket: &UdpSocket,
    data: &[u8],
    address: SocketAddr,
) -> std::io::Result<usize> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted"
    )]
    let sent = socket.try_send_to(data, address);
    sent
}

/// Sends `data` to `address`, a private address the gate admitted, as a
/// poll.
pub(crate) fn udp_poll_send_to(
    socket: &UdpSocket,
    cx: &mut Context<'_>,
    data: &[u8],
    address: SocketAddr,
) -> Poll<std::io::Result<usize>> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted"
    )]
    let sent = socket.poll_send_to(cx, data, address);
    sent
}

/// Opens the pipe on this machine that `name` names, which the gate
/// admitted.
#[cfg(windows)]
pub(crate) fn pipe_open(
    options: &tokio::net::windows::named_pipe::ClientOptions,
    name: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a pipe of this machine the application named, which the gate admitted"
    )]
    let opened = options.open(name);
    opened
}

/// Creates an instance of the pipe on this machine that `name` names, which
/// the gate admitted, with `options`, which refuse clients on other
/// machines.
#[cfg(windows)]
pub(crate) fn pipe_create(
    options: &tokio::net::windows::named_pipe::ServerOptions,
    name: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a pipe of this machine the application named, which the gate admitted, \
                  refusing clients of other machines"
    )]
    let created = options.create(name);
    created
}

/// Connects to the Unix socket at `path`, which the gate admitted.
#[cfg(unix)]
pub(crate) async fn unix_connect(path: &Path) -> std::io::Result<tokio::net::UnixStream> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let connecting = tokio::net::UnixStream::connect(path);
    registering_while(connecting).await?
}

/// Takes over a Unix stream the application connected itself, which the
/// gate admitted, and makes it non-blocking.
#[cfg(unix)]
pub(crate) fn unix_stream_of(
    stream: std::os::unix::net::UnixStream,
) -> std::io::Result<tokio::net::UnixStream> {
    let _registering = registering()?;
    stream.set_nonblocking(true)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application connected, which the gate admitted"
    )]
    let stream = tokio::net::UnixStream::from_std(stream);
    stream
}

/// Takes over a Unix listener the application created itself, which the
/// gate admitted, and makes it non-blocking.
#[cfg(unix)]
pub(crate) fn unix_listener_of(
    listener: std::os::unix::net::UnixListener,
) -> std::io::Result<tokio::net::UnixListener> {
    let _registering = registering()?;
    listener.set_nonblocking(true)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application listens on, which the gate admitted"
    )]
    let listener = tokio::net::UnixListener::from_std(listener);
    listener
}

/// Takes over a Unix datagram socket the application created itself, which
/// the gate admitted, and makes it non-blocking.
#[cfg(unix)]
pub(crate) fn unix_datagram_of(
    datagram: std::os::unix::net::UnixDatagram,
) -> std::io::Result<tokio::net::UnixDatagram> {
    let _registering = registering()?;
    datagram.set_nonblocking(true)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application made, which the gate admitted"
    )]
    let datagram = tokio::net::UnixDatagram::from_std(datagram);
    datagram
}

/// Connects to the Unix socket that `address` names, which the gate
/// admitted.
#[cfg(unix)]
pub(crate) async fn unix_connect_addr(
    address: &tokio::net::unix::SocketAddr,
) -> std::io::Result<tokio::net::UnixStream> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let connecting = tokio::net::UnixStream::connect_addr(address);
    registering_while(connecting).await?
}

/// Listens on the Unix socket that `address` names, which the gate
/// admitted.
#[cfg(unix)]
pub(crate) fn unix_listen_addr(
    address: &tokio::net::unix::SocketAddr,
) -> std::io::Result<tokio::net::UnixListener> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let listening = tokio::net::UnixListener::bind_addr(address);
    listening
}

/// Listens on the Unix socket at `path`, which the gate admitted.
#[cfg(unix)]
pub(crate) fn unix_listen(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let listening = tokio::net::UnixListener::bind(path);
    listening
}

/// Creates a datagram socket at the Unix socket path `path`, which the
/// gate admitted.
#[cfg(unix)]
pub(crate) fn unix_datagram_bind(path: &Path) -> std::io::Result<tokio::net::UnixDatagram> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let binding = tokio::net::UnixDatagram::bind(path);
    binding
}

/// Creates an unbound Unix datagram socket, which sends only to sockets the
/// gate admits.
#[cfg(unix)]
pub(crate) fn unix_datagram_unbound() -> std::io::Result<tokio::net::UnixDatagram> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a datagram socket that sends only where the gate admits"
    )]
    let socket = tokio::net::UnixDatagram::unbound();
    socket
}

/// Creates a pair of connected Unix datagram sockets, which reach nothing
/// else.
#[cfg(unix)]
pub(crate) fn unix_datagram_pair()
-> std::io::Result<(tokio::net::UnixDatagram, tokio::net::UnixDatagram)> {
    let _registering = registering()?;
    tokio::net::UnixDatagram::pair()
}

/// Creates a pair of connected Unix streams, which reach nothing else.
#[cfg(unix)]
pub(crate) fn unix_stream_pair() -> std::io::Result<(tokio::net::UnixStream, tokio::net::UnixStream)>
{
    let _registering = registering()?;
    tokio::net::UnixStream::pair()
}

/// The socket the system made, inside [`SystemSocket`].
#[cfg(unix)]
type System = std::os::unix::net::UnixStream;

/// The socket the system made, inside [`SystemSocket`].
#[cfg(not(unix))]
type System = std::net::TcpStream;

/// A socket of the system's own that carries a stream through Tor, from
/// [`system_socket`](crate::io::system_socket).
///
/// It has the same methods on every system: it reads and writes as
/// [`std::io::Read`] and [`std::io::Write`], shuts down, clones, and gives
/// its descriptor through the system's traits, as the standard library's
/// sockets do (`AsFd`, `AsRawFd` and `IntoRawFd` on Unix; `AsSocket`,
/// `AsRawSocket` and `IntoRawSocket` on Windows). Inside, it is one end of
/// a Unix socket pair on Unix, and a TCP connection on loopback on
/// Windows; [`SystemSocket::into_inner`] gives that.
#[derive(Debug)]
pub struct SystemSocket(System);

impl SystemSocket {
    /// Shuts down the reading side, the writing side, or both.
    ///
    /// A stream through Tor cannot pass on the end of what the application
    /// writes, so shutting down the writing side tells the far end nothing;
    /// the stream ends once the socket is closed in full. On Unix, after
    /// shutting down the writing side, the socket still reads what the far
    /// end sends. On Windows the crate's end cannot tell a shutdown from a
    /// close, so shutting down the writing side ends the stream.
    ///
    /// # Errors
    ///
    /// Passes on the system's error.
    pub fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        self.0.shutdown(how)
    }

    /// Makes the socket non-blocking, or blocking again.
    ///
    /// # Errors
    ///
    /// Passes on the system's error.
    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.0.set_nonblocking(nonblocking)
    }

    /// Returns another handle to the same socket.
    ///
    /// # Errors
    ///
    /// Passes on the system's error.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    /// Returns the system's socket inside: a Unix stream on Unix.
    #[cfg(unix)]
    pub fn into_inner(self) -> std::os::unix::net::UnixStream {
        self.0
    }

    /// Returns the system's socket inside: a TCP stream on loopback on
    /// Windows.
    #[cfg(not(unix))]
    pub fn into_inner(self) -> std::net::TcpStream {
        self.0
    }
}

impl std::io::Read for SystemSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::io::Read for &SystemSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&self.0).read(buf)
    }
}

impl std::io::Write for SystemSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl std::io::Write for &SystemSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&self.0).write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        (&self.0).flush()
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for SystemSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for SystemSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::IntoRawFd for SystemSocket {
    fn into_raw_fd(self) -> std::os::fd::RawFd {
        self.0.into_raw_fd()
    }
}

#[cfg(unix)]
impl From<SystemSocket> for std::os::fd::OwnedFd {
    fn from(socket: SystemSocket) -> Self {
        socket.0.into()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for SystemSocket {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.0.as_socket()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for SystemSocket {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        self.0.as_raw_socket()
    }
}

#[cfg(windows)]
impl std::os::windows::io::IntoRawSocket for SystemSocket {
    fn into_raw_socket(self) -> std::os::windows::io::RawSocket {
        self.0.into_raw_socket()
    }
}

#[cfg(windows)]
impl From<SystemSocket> for std::os::windows::io::OwnedSocket {
    fn from(socket: SystemSocket) -> Self {
        socket.0.into()
    }
}

/// The crate's end of a system socket, on its runtime.
#[cfg(unix)]
pub(crate) type SystemEnd = tokio::net::UnixStream;

/// The crate's end of a system socket, on its runtime.
#[cfg(not(unix))]
pub(crate) type SystemEnd = TcpStream;

/// A second handle on the crate's end of a system socket, registered on
/// its own, on which the carrying task waits for the application's end to
/// close without disturbing the readiness the reads and writes rely on.
#[cfg(unix)]
pub(crate) type SystemWatch = tokio::net::UnixStream;

/// Nothing: a connection on loopback cannot tell a half-close from a
/// close, so there is nothing to watch for.
#[cfg(not(unix))]
pub(crate) type SystemWatch = ();

/// Creates the two ends of a system socket for a stream: a Unix socket pair, which
/// has no address and reaches nothing else. The first end is the
/// application's, as the system's own socket; the second is the crate's,
/// on its runtime, and the third a second handle on it, to watch.
#[cfg(unix)]
pub(crate) fn system_socket_pair() -> std::io::Result<(SystemSocket, SystemEnd, SystemWatch)> {
    let (theirs, ours) = std::os::unix::net::UnixStream::pair()?;
    let watch = ours.try_clone()?;
    Ok((
        SystemSocket(theirs),
        unix_stream_of(ours)?,
        unix_stream_of(watch)?,
    ))
}

/// Creates the two ends of a system socket for a stream where the system has no
/// socket pair: a connection on loopback, to a listener at a port the
/// system picks, which is closed once that connection is accepted. The
/// accepted connection is checked to be the one just made, so no other
/// process that reached the port first takes its place. The first end is
/// the application's, as the system's own socket; the second is the
/// crate's, on its runtime; the third is nothing to watch.
#[cfg(not(unix))]
pub(crate) fn system_socket_pair() -> std::io::Result<(SystemSocket, SystemEnd, SystemWatch)> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a listener on loopback for one connection of its own, a system socket's"
    )]
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a system socket's own connection to its listener on loopback"
    )]
    let theirs = std::net::TcpStream::connect(listener.local_addr()?)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a system socket's connection, checked below to be its own"
    )]
    let (ours, peer) = listener.accept()?;
    drop(listener);
    if peer != theirs.local_addr()? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "another connection reached the system socket's port first",
        ));
    }
    Ok((SystemSocket(theirs), tcp_stream_of(ours)?, ()))
}

/// Creates an anonymous pipe, which reaches nothing but its own ends.
#[cfg(unix)]
pub(crate) fn pipe_pair() -> std::io::Result<(
    tokio::net::unix::pipe::Sender,
    tokio::net::unix::pipe::Receiver,
)> {
    let _registering = registering()?;
    tokio::net::unix::pipe::pipe()
}

/// Opens the FIFO at `path` for reading, which the gate admitted.
#[cfg(unix)]
pub(crate) fn fifo_open_receiver(
    options: &tokio::net::unix::pipe::OpenOptions,
    path: &Path,
) -> std::io::Result<tokio::net::unix::pipe::Receiver> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a FIFO of this machine the application named, which the gate admitted"
    )]
    let opened = options.open_receiver(path)?;
    // Opening a socket's path fails, but on some systems a path such as
    // `/dev/fd/3` opens a copy of a descriptor the process holds, which may
    // be a socket.
    not_a_socket(opened.as_fd())?;
    Ok(opened)
}

/// Opens the FIFO at `path` for writing, which the gate admitted.
#[cfg(unix)]
pub(crate) fn fifo_open_sender(
    options: &tokio::net::unix::pipe::OpenOptions,
    path: &Path,
) -> std::io::Result<tokio::net::unix::pipe::Sender> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a FIFO of this machine the application named, which the gate admitted"
    )]
    let opened = options.open_sender(path)?;
    not_a_socket(opened.as_fd())?;
    Ok(opened)
}

/// Fails if `descriptor` is a socket, which a pipe end is never made of:
/// its traffic would bypass the gate and the checks on where it comes
/// from.
#[cfg(unix)]
fn not_a_socket(descriptor: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt as _;
    let file = std::fs::File::from(descriptor.try_clone_to_owned()?);
    if file.metadata()?.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a socket is not a pipe: the socket types of `underneath::net` take sockets in",
        ));
    }
    Ok(())
}

/// Sets the single Unix socket `socket` sends to: one the gate admitted.
#[cfg(unix)]
pub(crate) fn unix_datagram_connect(
    socket: &tokio::net::UnixDatagram,
    path: &Path,
) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let connected = socket.connect(path);
    connected
}

/// Sends `data` to the Unix socket at `path`, which the gate admitted.
#[cfg(unix)]
pub(crate) async fn unix_datagram_send_to(
    socket: &tokio::net::UnixDatagram,
    data: &[u8],
    path: &Path,
) -> std::io::Result<usize> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let sending = socket.send_to(data, path);
    sending.await
}

/// Sends `data` to the Unix socket at `path`, which the gate admitted, if
/// the socket can send at once.
#[cfg(unix)]
pub(crate) fn unix_datagram_try_send_to(
    socket: &tokio::net::UnixDatagram,
    data: &[u8],
    path: &Path,
) -> std::io::Result<usize> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let sent = socket.try_send_to(data, path);
    sent
}

/// Sends `data` to the Unix socket at `path`, which the gate admitted, as a
/// poll.
#[cfg(unix)]
pub(crate) fn unix_datagram_poll_send_to(
    socket: &tokio::net::UnixDatagram,
    cx: &mut Context<'_>,
    data: &[u8],
    path: &Path,
) -> Poll<std::io::Result<usize>> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let sent = socket.poll_send_to(cx, data, path);
    sent
}

/// Creates a Unix socket, a stream socket if `stream` says so and a
/// datagram socket otherwise, which reaches nothing until it is bound,
/// connected or listened on here.
#[cfg(unix)]
pub(crate) fn unix_socket(stream: bool) -> std::io::Result<tokio::net::UnixSocket> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a socket that reaches nothing until this module binds or connects it"
    )]
    let socket = if stream {
        tokio::net::UnixSocket::new_stream()
    } else {
        tokio::net::UnixSocket::new_datagram()
    };
    socket
}

/// Binds the Unix `socket` to `path`, which the gate admitted.
#[cfg(unix)]
pub(crate) fn unix_socket_bind(
    socket: &tokio::net::UnixSocket,
    path: &Path,
) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let bound = socket.bind(path);
    bound
}

/// Listens on the Unix `socket`, bound to a path the gate admitted.
#[cfg(unix)]
pub(crate) fn unix_socket_listen(
    socket: tokio::net::UnixSocket,
    backlog: u32,
) -> std::io::Result<tokio::net::UnixListener> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket bound to a path the gate admitted"
    )]
    let listening = socket.listen(backlog);
    listening
}

/// Connects the Unix `socket` to `path`, which the gate admitted.
#[cfg(unix)]
pub(crate) async fn unix_socket_connect(
    socket: tokio::net::UnixSocket,
    path: &Path,
) -> std::io::Result<tokio::net::UnixStream> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a Unix socket the application named, which the gate admitted"
    )]
    let connecting = socket.connect(path);
    registering_while(connecting).await?
}

/// Converts the Unix `socket` into a datagram socket, which sends only
/// where the gate admits.
#[cfg(unix)]
pub(crate) fn unix_socket_datagram(
    socket: tokio::net::UnixSocket,
) -> std::io::Result<tokio::net::UnixDatagram> {
    let _registering = registering()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a datagram socket that sends only where the gate admits"
    )]
    let datagram = socket.datagram();
    datagram
}

/// Sets `IPV6_V6ONLY` on a blocking `listener`, which only ever narrows it:
/// every listener this crate makes on an IPv6 address is IPv6-only already.
pub(crate) fn std_listener_only_v6(listener: &std::net::TcpListener) -> std::io::Result<()> {
    #[expect(deprecated, reason = "the standard library's call, kept for its shape")]
    listener.set_only_v6(true)
}

/// Shuts down writing on a connected stream, for a half of an async
/// stream, as tokio's own halves do: a peer that is already gone
/// (`NotConnected`) counts as shut down, as it does for the whole stream.
pub(crate) fn shutdown_write_half(socket: &impl AsSystemSocket) -> std::io::Result<()> {
    match shutdown(socket, std::net::Shutdown::Write) {
        Err(error) if error.kind() == std::io::ErrorKind::NotConnected => Ok(()),
        other => other,
    }
}

/// Shuts down `how` of a connected stream, which tokio does only through a
/// stream it holds alone.
pub(crate) fn shutdown(
    socket: &impl AsSystemSocket,
    how: std::net::Shutdown,
) -> std::io::Result<()> {
    socket2::SockRef::from(socket).shutdown(how)
}

/// Connects to `address`, a private address the gate admitted, blocking,
/// within `timeout` if one is given.
pub(crate) fn std_connect(
    address: SocketAddr,
    timeout: Option<Duration>,
) -> std::io::Result<std::net::TcpStream> {
    match timeout {
        #[expect(
            clippy::disallowed_methods,
            reason = "a private address the application gave, which the gate admitted"
        )]
        Some(timeout) => std::net::TcpStream::connect_timeout(&address, timeout),
        #[expect(
            clippy::disallowed_methods,
            reason = "a private address the application gave, which the gate admitted"
        )]
        None => std::net::TcpStream::connect(address),
    }
}

/// Creates an IPv6-only system socket of `kind`, which accepts IPv6 only
/// and reaches nothing until it is bound here.
fn v6_alone(kind: socket2::Type, protocol: socket2::Protocol) -> std::io::Result<socket2::Socket> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a socket that reaches nothing until this module binds it"
    )]
    let socket = socket2::Socket::new(socket2::Domain::IPV6, kind, Some(protocol))?;
    only_v6(&socket)?;
    Ok(socket)
}

/// Listens on `address`, a private address the gate admitted, blocking,
/// with the standard library listener's settings: on Unix the address may
/// be reused at once, and the backlog is 128. A listener on an IPv6
/// address accepts IPv6 only.
pub(crate) fn std_listen(address: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    if is_v6_alone(address) {
        let socket = v6_alone(socket2::Type::STREAM, socket2::Protocol::TCP)?;
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a listener on a private address the gate admitted"
        )]
        let bound = socket.bind(&address.into());
        bound?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a listener on a private address the gate admitted"
        )]
        let listening = socket.listen(128);
        listening?;
        return Ok(socket.into());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a listener on a private address the gate admitted"
    )]
    let listening = std::net::TcpListener::bind(address);
    listening
}

/// Creates a blocking datagram socket bound to `address`, a private address
/// the gate admitted. A socket on an IPv6 address accepts IPv6 only.
pub(crate) fn std_udp_bind(address: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    if is_v6_alone(address) {
        let socket = v6_alone(socket2::Type::DGRAM, socket2::Protocol::UDP)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a datagram socket that sends only where the gate admits"
        )]
        let bound = socket.bind(&address.into());
        bound?;
        return Ok(socket.into());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a datagram socket that sends only where the gate admits"
    )]
    let binding = std::net::UdpSocket::bind(address);
    binding
}

/// Sets the single address a blocking `socket` sends to: a private address
/// the gate admitted.
pub(crate) fn std_udp_connect(
    socket: &std::net::UdpSocket,
    address: SocketAddr,
) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted"
    )]
    let connected = socket.connect(address);
    connected
}

/// Sends `data` to `address`, a private address the gate admitted, from a
/// blocking socket.
pub(crate) fn std_udp_send_to(
    socket: &std::net::UdpSocket,
    data: &[u8],
    address: SocketAddr,
) -> std::io::Result<usize> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted"
    )]
    let sent = socket.send_to(data, address);
    sent
}

/// Returns the local address the system would send from to `destination`,
/// a private address the gate admitted, with port 0. A datagram socket is
/// connected to it, which sends nothing, and then dropped.
///
/// The address keeps its IPv6 scope: a link-local address cannot be bound
/// without the interface it belongs to.
pub(crate) fn udp_local_for(destination: SocketAddr) -> std::io::Result<SocketAddr> {
    let any = match destination {
        SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "a socket that sends nothing, to learn the route to a private address"
    )]
    let probe = std::net::UdpSocket::bind(any)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "a private address the gate admitted; connecting a datagram socket sends nothing"
    )]
    let connected = probe.connect(destination);
    connected?;
    let mut local = probe.local_addr()?;
    local.set_port(0);
    Ok(local)
}

/// Turns broadcast off on `socket`. Nothing turns it on.
pub(crate) fn udp_no_broadcast(socket: &UdpSocket) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "turns off what would reach every machine of a network"
    )]
    let off = socket.set_broadcast(false);
    off
}

/// Turns broadcast off on a blocking `socket`. Nothing turns it on.
pub(crate) fn std_udp_no_broadcast(socket: &std::net::UdpSocket) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "turns off what would reach every machine of a network"
    )]
    let off = socket.set_broadcast(false);
    off
}

/// Leaves an IPv4 multicast group on `socket` that it was in when the
/// application handed it over. Nothing joins one.
pub(crate) fn udp_leave_multicast_v4(
    socket: &UdpSocket,
    group: std::net::Ipv4Addr,
    interface: std::net::Ipv4Addr,
) -> std::io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "leaves a group, and joins none")]
    let left = socket.leave_multicast_v4(group, interface);
    left
}

/// Leaves an IPv6 multicast group on `socket`. Nothing joins one.
pub(crate) fn udp_leave_multicast_v6(
    socket: &UdpSocket,
    group: &std::net::Ipv6Addr,
    interface: u32,
) -> std::io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "leaves a group, and joins none")]
    let left = socket.leave_multicast_v6(group, interface);
    left
}

/// Leaves an IPv4 multicast group on a blocking `socket`. Nothing joins
/// one.
pub(crate) fn std_udp_leave_multicast_v4(
    socket: &std::net::UdpSocket,
    group: std::net::Ipv4Addr,
    interface: std::net::Ipv4Addr,
) -> std::io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "leaves a group, and joins none")]
    let left = socket.leave_multicast_v4(&group, &interface);
    left
}

/// Leaves an IPv6 multicast group on a blocking `socket`. Nothing joins
/// one.
pub(crate) fn std_udp_leave_multicast_v6(
    socket: &std::net::UdpSocket,
    group: &std::net::Ipv6Addr,
    interface: u32,
) -> std::io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "leaves a group, and joins none")]
    let left = socket.leave_multicast_v6(group, interface);
    left
}

/// Binds a TCP `socket` to the interface that `interface` names, or to
/// none. This is the application's own choice of where the socket's packets
/// leave; the gate still judges by the address alone.
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
pub(crate) fn tcp_bind_device(socket: &TcpSocket, interface: Option<&[u8]>) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the interface the application names for its own socket"
    )]
    let bound = socket.bind_device(interface);
    bound
}

/// Binds a TCP `socket` to the interface of index `interface`, or to none,
/// with the option of the socket's own family: `IP_BOUND_IF` or
/// `IPV6_BOUND_IF` on Apple's systems, `SO_BINDTOIFINDEX` on Linux and
/// Android. This is the application's own choice of where the socket's
/// packets leave; the gate still judges by the address alone.
///
/// The family is read from the socket's own address, which an unbound
/// socket gives as the unspecified address of its family.
#[cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "ios",
    target_os = "macos",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "watchos",
))]
pub(crate) fn tcp_bind_to_interface(
    socket: &TcpSocket,
    interface: Option<std::num::NonZeroU32>,
) -> std::io::Result<()> {
    let v6 = socket.local_addr()?.is_ipv6();
    bind_to_interface(&socket2::SockRef::from(socket), v6, interface)
}

/// Does as [`tcp_bind_to_interface`] for any socket, of IPv6 if `v6` says so.
#[cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "ios",
    target_os = "macos",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "watchos",
))]
fn bind_to_interface(
    socket: &socket2::Socket,
    v6: bool,
    interface: Option<std::num::NonZeroU32>,
) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the interface the application names for its own socket, or a relay's"
    )]
    let bound = if v6 {
        socket.bind_device_by_index_v6(interface)
    } else {
        socket.bind_device_by_index_v4(interface)
    };
    bound
}

/// Marks the packets of a TCP `socket` with `mark` (`SO_MARK`), for the
/// system's routing rules to choose their way by. This is the
/// application's own choice; the gate still judges by the address alone.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub(crate) fn tcp_set_mark(socket: &TcpSocket, mark: u32) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the mark the application gives its own socket, or a relay's"
    )]
    let marked = socket2::SockRef::from(socket).set_mark(mark);
    marked
}

/// Binds a datagram `socket` to the interface that `interface` names, or to
/// none, as [`tcp_bind_device`] does for a TCP socket.
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
pub(crate) fn udp_bind_device(socket: &UdpSocket, interface: Option<&[u8]>) -> std::io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the interface the application names for its own socket"
    )]
    let bound = socket.bind_device(interface);
    bound
}

/// Decides, by its source address, whether a connection or datagram is
/// accepted.
///
/// The session's network decides by the address's zone. This module's
/// tests stand in for it, since nothing on loopback comes from a public
/// address.
pub(crate) trait Inbound: Sync {
    /// Returns whether traffic from `from` is accepted. Anything not
    /// accepted is dropped.
    fn takes(&self, from: SocketAddr) -> bool;
}

impl Inbound for crate::Net {
    fn takes(&self, from: SocketAddr) -> bool {
        self.takes_from(from)
    }
}

/// How many connections or datagrams one call drops before it yields.
///
/// Dropped traffic comes from outside, as fast as its sender likes. After
/// this many drops, a non-waiting call fails with
/// `io::ErrorKind::WouldBlock`, and a polled call lets the tasks around it
/// run, so a flood holds no thread for longer than this many drops.
const DROPS: usize = 64;

/// Returns the error of a non-waiting call that has dropped [`DROPS`]
/// connections or datagrams. More may be waiting, and the caller should
/// come back for them as it does when there is nothing.
fn gave_way() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        "dropped what came from public addresses, and gave way",
    )
}

/// Returns whether `error` is Windows' `WSAEMSGSIZE`: a datagram longer
/// than the buffer it was received into.
///
/// Other systems truncate such a datagram and report the sender. Windows
/// also fills the buffer, and removes the datagram from the queue unless it
/// was only peeked at, but fails the call without reporting the sender.
fn cut_short(error: &std::io::Error) -> bool {
    const WSAEMSGSIZE: i32 = 10040;
    cfg!(windows) && error.raw_os_error() == Some(WSAEMSGSIZE)
}

/// Clears the first `read` bytes of `buf`, which a dropped datagram filled:
/// no part of dropped traffic is handed over.
fn wipe(buf: &mut [u8], read: usize) {
    let end = read.min(buf.len());
    if let Some(left) = buf.get_mut(..end) {
        left.fill(0);
    }
}

/// Takes back and clears whatever part of `buf` beyond `start` a dropped
/// datagram filled.
fn unfill(buf: &mut ReadBuf<'_>, start: usize) {
    let dropped = buf.filled().len().saturating_sub(start);
    buf.set_filled(start);
    buf.initialize_unfilled_to(dropped).fill(0);
}

/// Accepts the next connection on `listener` that `inbound` accepts, with
/// its source address, dropping the others unread. The stream is
/// registered with the crate's own runtime, like every async socket.
pub(crate) async fn accept(
    listener: &TcpListener,
    inbound: &impl Inbound,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    registering_while(async {
        let mut dropped = 0;
        loop {
            #[expect(
                clippy::disallowed_methods,
                reason = "what is accepted is handed on only where its source is taken"
            )]
            let accepting = listener.accept();
            let (stream, from) = accepting.await?;
            if inbound.takes(from) {
                return Ok((stream, from));
            }
            dropped += 1;
            if dropped % DROPS == 0 {
                tokio::task::yield_now().await;
            }
        }
    })
    .await?
}

/// Accepts the next connection on `listener` that `inbound` accepts, as a
/// poll, dropping the others unread. The stream is registered with the
/// crate's own runtime, like every async socket.
pub(crate) fn poll_accept(
    listener: &TcpListener,
    inbound: &impl Inbound,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<(TcpStream, SocketAddr)>> {
    let _registering = match registering() {
        Ok(entered) => entered,
        Err(error) => return Poll::Ready(Err(error)),
    };
    for _ in 0..DROPS {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is accepted is handed on only where its source is taken"
        )]
        let accepted = listener.poll_accept(cx);
        match accepted {
            Poll::Ready(Ok((_, from))) if !inbound.takes(from) => {}
            other => return other,
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Accepts the next connection on a blocking `listener` that `inbound`
/// accepts, dropping the others unread. If `returns_at_once` says the
/// listener does not wait, it yields after [`DROPS`] drops.
pub(crate) fn std_accept(
    listener: &std::net::TcpListener,
    inbound: &impl Inbound,
    returns_at_once: bool,
) -> std::io::Result<(std::net::TcpStream, SocketAddr)> {
    let mut dropped = 0;
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is accepted is handed on only where its source is taken"
        )]
        let (stream, from) = listener.accept()?;
        if inbound.takes(from) {
            return Ok((stream, from));
        }
        dropped += 1;
        if returns_at_once && dropped == DROPS {
            return Err(gave_way());
        }
    }
}

/// Removes the datagram at the head of `socket`'s queue, unread.
async fn udp_discard(socket: &UdpSocket) -> std::io::Result<()> {
    let mut one = [0; 1];
    #[expect(clippy::disallowed_methods, reason = "drops a datagram unread")]
    let receiving = socket.recv_from(&mut one);
    match receiving.await {
        Err(error) if !cut_short(&error) => Err(error),
        _ => Ok(()),
    }
}

/// Removes the datagram at the head of `socket`'s queue, unread, as a poll.
fn udp_poll_discard(socket: &UdpSocket, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    let mut one = [0; 1];
    let mut dropped = ReadBuf::new(&mut one);
    #[expect(clippy::disallowed_methods, reason = "drops a datagram unread")]
    let received = socket.poll_recv_from(cx, &mut dropped);
    match received {
        Poll::Ready(Err(error)) if !cut_short(&error) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
        Poll::Ready(_) => Poll::Ready(Ok(())),
    }
}

/// Removes the datagram at the head of `socket`'s queue, unread, if there
/// is one.
fn udp_try_discard(socket: &UdpSocket) -> std::io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "drops a datagram unread")]
    let received = socket.try_recv_from(&mut [0; 1]);
    match received {
        Err(error) if !cut_short(&error) => Err(error),
        _ => Ok(()),
    }
}

/// Receives a datagram on `socket`, with its sender, dropping those that
/// `inbound` does not accept.
pub(crate) async fn udp_recv_from(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    let mut dropped = 0;
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is received is handed on only where its source is taken"
        )]
        let receiving = socket.recv_from(buf);
        match receiving.await {
            Ok((read, from)) if inbound.takes(from) => return Ok((read, from)),
            Ok((read, _)) => wipe(buf, read),
            Err(error) => {
                if cut_short(&error) {
                    // Removed from the queue without its sender being
                    // reported: no part of it is handed over.
                    buf.fill(0);
                }
                return Err(error);
            }
        }
        dropped += 1;
        if dropped % DROPS == 0 {
            tokio::task::yield_now().await;
        }
    }
}

/// Receives a datagram on `socket`, with its sender, as a poll, dropping
/// those that `inbound` does not accept.
pub(crate) fn udp_poll_recv_from(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<std::io::Result<SocketAddr>> {
    for _ in 0..DROPS {
        let start = buf.filled().len();
        #[expect(
            clippy::disallowed_methods,
            reason = "what is received is handed on only where its source is taken"
        )]
        let received = socket.poll_recv_from(cx, buf);
        match received {
            Poll::Ready(Ok(from)) if !inbound.takes(from) => unfill(buf, start),
            Poll::Ready(Err(error)) if cut_short(&error) => {
                buf.initialize_unfilled().fill(0);
                return Poll::Ready(Err(error));
            }
            other => return other,
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Receives a datagram on `socket`, with its sender, if there is one,
/// dropping those that `inbound` does not accept.
pub(crate) fn udp_try_recv_from(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    for _ in 0..DROPS {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is received is handed on only where its source is taken"
        )]
        let received = socket.try_recv_from(buf);
        match received {
            Ok((read, from)) if inbound.takes(from) => return Ok((read, from)),
            Ok((read, _)) => wipe(buf, read),
            Err(error) => {
                if cut_short(&error) {
                    buf.fill(0);
                }
                return Err(error);
            }
        }
    }
    Err(gave_way())
}

/// Peeks at a datagram on `socket`, with its sender, without removing it,
/// dropping those before it that `inbound` does not accept.
pub(crate) async fn udp_peek_from(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    let mut dropped = 0;
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is looked at is handed on only where its source is taken"
        )]
        let peeking = socket.peek_from(buf);
        match peeking.await {
            Ok((read, from)) if inbound.takes(from) => return Ok((read, from)),
            Ok((read, _)) => wipe(buf, read),
            Err(error) if cut_short(&error) => {
                // Windows copied part of the datagram before it reported it
                // too long, and not its sender, which is asked for
                // separately. The part is wiped first, so no return, early
                // or not, leaves it; the error goes to the caller only if
                // the datagram is accepted.
                buf.fill(0);
                if inbound.takes(udp_sender(socket).await?) {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        udp_discard(socket).await?;
        dropped += 1;
        if dropped % DROPS == 0 {
            tokio::task::yield_now().await;
        }
    }
}

/// Peeks at a datagram on `socket`, with its sender, without removing it,
/// as a poll, dropping those before it that `inbound` does not accept.
pub(crate) fn udp_poll_peek_from(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<std::io::Result<SocketAddr>> {
    for _ in 0..DROPS {
        let start = buf.filled().len();
        #[expect(
            clippy::disallowed_methods,
            reason = "what is looked at is handed on only where its source is taken"
        )]
        let peeked = socket.poll_peek_from(cx, buf);
        match peeked {
            Poll::Ready(Ok(from)) if !inbound.takes(from) => unfill(buf, start),
            Poll::Ready(Err(error)) if cut_short(&error) => {
                // As in `udp_peek_from`: wiped before anything can return.
                buf.initialize_unfilled().fill(0);
                match udp_poll_sender(socket, cx) {
                    Poll::Ready(Ok(from)) if !inbound.takes(from) => {}
                    Poll::Ready(Ok(_)) => return Poll::Ready(Err(error)),
                    other => return other,
                }
            }
            other => return other,
        }
        if let Poll::Ready(Err(error)) = udp_poll_discard(socket, cx) {
            return Poll::Ready(Err(error));
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Peeks at a datagram on `socket`, with its sender, without removing it,
/// if there is one, dropping those before it that `inbound` does not
/// accept.
pub(crate) fn udp_try_peek_from(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    for _ in 0..DROPS {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is looked at is handed on only where its source is taken"
        )]
        let peeked = socket.try_peek_from(buf);
        match peeked {
            Ok((read, from)) if inbound.takes(from) => return Ok((read, from)),
            Ok((read, _)) => wipe(buf, read),
            Err(error) if cut_short(&error) => {
                // As in `udp_peek_from`: wiped before anything can return.
                buf.fill(0);
                if inbound.takes(udp_try_sender(socket)?) {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        udp_try_discard(socket)?;
    }
    Err(gave_way())
}

/// Returns the sender of the datagram at the head of `socket`'s queue,
/// whoever it is and however long the datagram, for this module to judge.
async fn udp_sender(socket: &UdpSocket) -> std::io::Result<SocketAddr> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a sender is handed on only where it is one taken"
    )]
    let peeking = socket.peek_sender();
    peeking.await
}

/// Returns the sender of the datagram at the head of `socket`'s queue,
/// whoever it is, as a poll.
fn udp_poll_sender(socket: &UdpSocket, cx: &mut Context<'_>) -> Poll<std::io::Result<SocketAddr>> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a sender is handed on only where it is one taken"
    )]
    let sender = socket.poll_peek_sender(cx);
    sender
}

/// Returns the sender of the datagram at the head of `socket`'s queue,
/// whoever it is, if there is one.
fn udp_try_sender(socket: &UdpSocket) -> std::io::Result<SocketAddr> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a sender is handed on only where it is one taken"
    )]
    let sender = socket.try_peek_sender();
    sender
}

/// Returns the sender of the next datagram on `socket` that `inbound`
/// accepts, dropping those before it.
pub(crate) async fn udp_peek_sender(
    socket: &UdpSocket,
    inbound: &impl Inbound,
) -> std::io::Result<SocketAddr> {
    let mut dropped = 0;
    loop {
        let from = udp_sender(socket).await?;
        if inbound.takes(from) {
            return Ok(from);
        }
        udp_discard(socket).await?;
        dropped += 1;
        if dropped % DROPS == 0 {
            tokio::task::yield_now().await;
        }
    }
}

/// Returns the sender of the next datagram on `socket` that `inbound`
/// accepts, as a poll, dropping those before it.
pub(crate) fn udp_poll_peek_sender(
    socket: &UdpSocket,
    inbound: &impl Inbound,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<SocketAddr>> {
    for _ in 0..DROPS {
        match udp_poll_sender(socket, cx) {
            Poll::Ready(Ok(from)) if !inbound.takes(from) => {}
            other => return other,
        }
        if let Poll::Ready(Err(error)) = udp_poll_discard(socket, cx) {
            return Poll::Ready(Err(error));
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Returns the sender of the next datagram on `socket` that `inbound`
/// accepts, if there is one, dropping those before it.
pub(crate) fn udp_try_peek_sender(
    socket: &UdpSocket,
    inbound: &impl Inbound,
) -> std::io::Result<SocketAddr> {
    for _ in 0..DROPS {
        let from = udp_try_sender(socket)?;
        if inbound.takes(from) {
            return Ok(from);
        }
        udp_try_discard(socket)?;
    }
    Err(gave_way())
}

/// How a blocking socket waits to receive, as the application configured
/// it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Waits<'a> {
    /// Whether its calls return at once.
    pub(crate) at_once: bool,
    /// How long a receive may wait, or `None` for no limit.
    pub(crate) read_timeout: Option<Duration>,
    /// Where the application's setting is held, which every handle on the
    /// socket changes under its lock, if anywhere. The setting is put back
    /// on the socket as it then stands, so a change made during a receive
    /// is not undone.
    pub(crate) setting: Option<&'a std::sync::Mutex<Option<Duration>>>,
}

/// Returns the error of a blocking receive whose timeout expired, as the
/// system reports it.
fn timed_out() -> std::io::Error {
    std::io::Error::from(if cfg!(windows) {
        std::io::ErrorKind::TimedOut
    } else {
        std::io::ErrorKind::WouldBlock
    })
}

/// Returns the sender of the datagram at the head of a blocking `socket`'s
/// queue, whoever it is and however long the datagram.
fn std_udp_sender(socket: &std::net::UdpSocket) -> std::io::Result<SocketAddr> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a sender is handed on only where it is one taken"
    )]
    let sender = socket2::SockRef::from(socket).peek_sender()?;
    sender
        .as_socket()
        .ok_or_else(|| std::io::Error::other("sender not available"))
}

/// Receives a datagram on a blocking `socket`, with its sender, or with
/// `peek` looks at it without removing it, dropping those that `inbound`
/// does not accept.
///
/// The socket's read timeout covers the whole call, however many datagrams
/// are dropped. The system restarts the timeout for each wait, so after
/// each drop the socket is given what is left of it, and the application's
/// own setting, held in `waits`, is restored when the call ends. A socket
/// that does not wait yields after [`DROPS`] drops.
pub(crate) fn std_udp_receive(
    socket: &std::net::UdpSocket,
    inbound: &impl Inbound,
    waits: Waits<'_>,
    buf: &mut [u8],
    peek: bool,
) -> std::io::Result<(usize, SocketAddr)> {
    let deadline = waits
        .read_timeout
        .and_then(|limit| Instant::now().checked_add(limit));
    let mut shortened = false;
    let mut dropped = 0;
    let received = loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "what is received is handed on only where its source is taken"
        )]
        let received = if peek {
            socket.peek_from(buf)
        } else {
            socket.recv_from(buf)
        };
        match received {
            Ok((read, from)) if inbound.takes(from) => break Ok((read, from)),
            Ok((read, _)) => wipe(buf, read),
            Err(error) if peek && cut_short(&error) => {
                // As in `udp_peek_from`: wiped before anything can return.
                buf.fill(0);
                match std_udp_sender(socket) {
                    Ok(from) if inbound.takes(from) => break Err(error),
                    Ok(_) => {}
                    Err(error) => break Err(error),
                }
            }
            Err(error) => {
                if cut_short(&error) {
                    buf.fill(0);
                }
                break Err(error);
            }
        }
        if peek {
            #[expect(clippy::disallowed_methods, reason = "drops a datagram unread")]
            let discarded = socket.recv_from(&mut [0; 1]);
            if let Err(error) = discarded
                && !cut_short(&error)
            {
                break Err(error);
            }
        }
        dropped += 1;
        if waits.at_once {
            if dropped == DROPS {
                break Err(gave_way());
            }
        } else if let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(timed_out());
            }
            if let Err(error) = socket.set_read_timeout(Some(left)) {
                break Err(error);
            }
            shortened = true;
        }
    };
    if shortened {
        // Whatever the outcome, the socket waits as the application set it
        // again.
        let restored = match waits.setting {
            Some(setting) => {
                let current = crate::locked(setting);
                socket.set_read_timeout(*current)
            }
            None => socket.set_read_timeout(waits.read_timeout),
        };
        return received.and_then(|taken| restored.map(|()| taken));
    }
    received
}

// A pipe end is made of a file or descriptor the application opened, and
// given back as one, here, where descriptors are handled. Only a pipe is
// taken in: every form, the unchecked ones included, refuses a socket
// first.

#[cfg(unix)]
impl crate::net::unix::pipe::Sender {
    /// Creates the writing end of a pipe from `file`, a FIFO or the writing
    /// end of an anonymous pipe that the application opened.
    ///
    /// It checks that the file is a pipe opened for writing, sets it in
    /// non-blocking mode, and takes it in. An open pipe reaches nothing that
    /// is not already open, so this takes no handle, and the gate is not
    /// asked.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if the file is a socket, is not
    /// a pipe, or is not opened for writing. Fails if called outside a
    /// runtime. System errors are passed on.
    pub fn from_file(file: std::fs::File) -> std::io::Result<Self> {
        Self::from_owned_fd(file.into())
    }

    /// Creates the writing end of a pipe from `owned_fd`, as
    /// [`Sender::from_file`](Self::from_file) does.
    ///
    /// # Errors
    ///
    /// Fails as [`Sender::from_file`](Self::from_file) does.
    pub fn from_owned_fd(owned_fd: std::os::fd::OwnedFd) -> std::io::Result<Self> {
        let _registering = registering()?;
        not_a_socket(owned_fd.as_fd())?;
        tokio::net::unix::pipe::Sender::from_owned_fd(owned_fd).map(Self::of)
    }

    /// Creates the writing end of a pipe from `file` without checking that
    /// it is a pipe, that it is opened for writing, or that it is in
    /// non-blocking mode: the caller makes sure of those.
    ///
    /// It still refuses a socket, whatever the caller says.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if the file is a socket. Fails
    /// if called outside a runtime. System errors are passed on.
    pub fn from_file_unchecked(file: std::fs::File) -> std::io::Result<Self> {
        Self::from_owned_fd_unchecked(file.into())
    }

    /// Creates the writing end of a pipe from `owned_fd` without checking
    /// it, as [`Sender::from_file_unchecked`](Self::from_file_unchecked)
    /// does.
    ///
    /// # Errors
    ///
    /// Fails as [`Sender::from_file_unchecked`](Self::from_file_unchecked)
    /// does.
    pub fn from_owned_fd_unchecked(owned_fd: std::os::fd::OwnedFd) -> std::io::Result<Self> {
        let _registering = registering()?;
        not_a_socket(owned_fd.as_fd())?;
        tokio::net::unix::pipe::Sender::from_owned_fd_unchecked(owned_fd).map(Self::of)
    }

    /// Converts the pipe end into its descriptor, in blocking mode, for
    /// example to give to a process the program starts.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_blocking_fd(self) -> std::io::Result<std::os::fd::OwnedFd> {
        self.into_inner().into_blocking_fd()
    }

    /// Converts the pipe end into its descriptor, in non-blocking mode.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_nonblocking_fd(self) -> std::io::Result<std::os::fd::OwnedFd> {
        self.into_inner().into_nonblocking_fd()
    }
}

#[cfg(unix)]
impl crate::net::unix::pipe::Receiver {
    /// Creates the reading end of a pipe from `file`, a FIFO or the reading
    /// end of an anonymous pipe that the application opened.
    ///
    /// It checks that the file is a pipe opened for reading, sets it in
    /// non-blocking mode, and takes it in. An open pipe reaches nothing that
    /// is not already open, so this takes no handle, and the gate is not
    /// asked.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if the file is a socket, is not
    /// a pipe, or is not opened for reading. Fails if called outside a
    /// runtime. System errors are passed on.
    pub fn from_file(file: std::fs::File) -> std::io::Result<Self> {
        Self::from_owned_fd(file.into())
    }

    /// Creates the reading end of a pipe from `owned_fd`, as
    /// [`Receiver::from_file`](Self::from_file) does.
    ///
    /// # Errors
    ///
    /// Fails as [`Receiver::from_file`](Self::from_file) does.
    pub fn from_owned_fd(owned_fd: std::os::fd::OwnedFd) -> std::io::Result<Self> {
        let _registering = registering()?;
        not_a_socket(owned_fd.as_fd())?;
        tokio::net::unix::pipe::Receiver::from_owned_fd(owned_fd).map(Self::of)
    }

    /// Creates the reading end of a pipe from `file` without checking that
    /// it is a pipe, that it is opened for reading, or that it is in
    /// non-blocking mode: the caller makes sure of those.
    ///
    /// It still refuses a socket, whatever the caller says.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if the file is a socket. Fails
    /// if called outside a runtime. System errors are passed on.
    pub fn from_file_unchecked(file: std::fs::File) -> std::io::Result<Self> {
        Self::from_owned_fd_unchecked(file.into())
    }

    /// Creates the reading end of a pipe from `owned_fd` without checking
    /// it, as [`Receiver::from_file_unchecked`](Self::from_file_unchecked)
    /// does.
    ///
    /// # Errors
    ///
    /// Fails as [`Receiver::from_file_unchecked`](Self::from_file_unchecked)
    /// does.
    pub fn from_owned_fd_unchecked(owned_fd: std::os::fd::OwnedFd) -> std::io::Result<Self> {
        let _registering = registering()?;
        not_a_socket(owned_fd.as_fd())?;
        tokio::net::unix::pipe::Receiver::from_owned_fd_unchecked(owned_fd).map(Self::of)
    }

    /// Converts the pipe end into its descriptor, in blocking mode, for
    /// example to give to a process the program starts.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_blocking_fd(self) -> std::io::Result<std::os::fd::OwnedFd> {
        self.into_inner().into_blocking_fd()
    }

    /// Converts the pipe end into its descriptor, in non-blocking mode.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_nonblocking_fd(self) -> std::io::Result<std::os::fd::OwnedFd> {
        self.into_inner().into_nonblocking_fd()
    }
}

// The application takes the descriptors of the sockets it holds, which
// belong to it from then on. They are given out here, the one module that
// handles descriptors, so that no other part of the crate turns one into a
// socket of another type.

#[cfg(unix)]
impl std::os::fd::IntoRawFd for crate::net::TcpSocket {
    fn into_raw_fd(self) -> std::os::fd::RawFd {
        std::os::fd::IntoRawFd::into_raw_fd(self.into_inner())
    }
}

#[cfg(windows)]
impl std::os::windows::io::IntoRawSocket for crate::net::TcpSocket {
    fn into_raw_socket(self) -> std::os::windows::io::RawSocket {
        std::os::windows::io::IntoRawSocket::into_raw_socket(self.into_inner())
    }
}

#[cfg(unix)]
impl std::os::fd::IntoRawFd for crate::net::UnixSocket {
    fn into_raw_fd(self) -> std::os::fd::RawFd {
        std::os::fd::IntoRawFd::into_raw_fd(self.into_inner())
    }
}

#[cfg(unix)]
impl std::os::fd::IntoRawFd for crate::net::blocking::UdpSocket {
    fn into_raw_fd(self) -> std::os::fd::RawFd {
        std::os::fd::IntoRawFd::into_raw_fd(self.into_inner())
    }
}

#[cfg(unix)]
impl From<crate::net::blocking::UdpSocket> for std::os::fd::OwnedFd {
    fn from(socket: crate::net::blocking::UdpSocket) -> Self {
        socket.into_inner().into()
    }
}

#[cfg(windows)]
impl std::os::windows::io::IntoRawSocket for crate::net::blocking::UdpSocket {
    fn into_raw_socket(self) -> std::os::windows::io::RawSocket {
        std::os::windows::io::IntoRawSocket::into_raw_socket(self.into_inner())
    }
}

#[cfg(windows)]
impl From<crate::net::blocking::UdpSocket> for std::os::windows::io::OwnedSocket {
    fn from(socket: crate::net::blocking::UdpSocket) -> Self {
        socket.into_inner().into()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    /// Stands in for the session's network: accepts traffic from any port
    /// except `refused`, or nothing at all if that is 0, and counts what it
    /// was asked about.
    struct Refusing {
        refused: u16,
        asked: AtomicUsize,
    }

    impl Refusing {
        fn port(refused: u16) -> Self {
            Self {
                refused,
                asked: AtomicUsize::new(0),
            }
        }

        fn all() -> Self {
            Self::port(0)
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn a_bridge_is_reached_by_machines_on_the_internet_alone() {
        use underneath_transports::Peers;

        let mut peers = relay_peers(false, None, false).unwrap();
        for refused in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "169.254.1.1:443",
            "224.0.0.1:443",
            "[::1]:443",
            "[fe80::1]:443",
            "198.18.0.1:443",
            "8.8.8.8:0",
        ] {
            let to = refused.parse().unwrap();
            let sent = std::future::poll_fn(|cx| peers.poll_send_to(cx, b"x", to)).await;
            let kind = sent.unwrap_err().kind();
            assert_eq!(kind, std::io::ErrorKind::PermissionDenied, "{refused}");
        }
        assert!(peers.peers.is_empty());
        // The lab's block, on a private network alone, and so many of them.
        let mut peers = relay_peers(false, None, true).unwrap();
        for port in 1..=256 {
            peers.admit(([198, 18, 0, 1], port).into()).unwrap();
        }
        peers.admit(([198, 18, 0, 1], 7).into()).unwrap();
        let more = peers.admit(([198, 18, 0, 1], 257).into()).unwrap_err();
        assert_eq!(more.kind(), std::io::ErrorKind::QuotaExceeded);
    }

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the machines of the test, on loopback"
    )]
    async fn what_a_stranger_sends_to_a_bridges_socket_is_dropped() {
        use underneath_transports::Peers;

        let answered = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&answered);
        let mut peers = relay_peers(false, None, false)
            .unwrap()
            .once_answered(move || {
                counted.fetch_add(1, Ordering::Relaxed);
            });
        let known = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let stranger = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = known.local_addr().unwrap();
        // Loopback is refused to a caller, so the test admits it by hand.
        peers.peers.insert(at);
        std::future::poll_fn(|cx| peers.poll_send_to(cx, b"asked", at))
            .await
            .unwrap();
        let mut room = [0; 16];
        let (length, from) = known.recv_from(&mut room).unwrap();
        assert_eq!(&room[..length], b"asked");
        let from = SocketAddr::from(([127, 0, 0, 1], from.port()));
        for _ in 0..100 {
            stranger.send_to(b"a stranger's", from).unwrap();
        }
        assert_eq!(answered.load(Ordering::Relaxed), 0);
        for _ in 0..2 {
            known.send_to(b"answer", from).unwrap();
            let mut buffer = ReadBuf::new(&mut room);
            let came = std::future::poll_fn(|cx| peers.poll_receive_from(cx, &mut buffer));
            let came = tokio::time::timeout(Duration::from_secs(10), came).await;
            assert_eq!(came.unwrap().unwrap(), at);
            assert_eq!(buffer.filled(), b"answer");
            assert_eq!(answered.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn a_server_is_found_where_it_was_when_its_lookup_fails() {
        let remembered = Remembered::default();
        let at = |last: u8| vec![SocketAddr::from(([8, 8, 8, last], 443))];
        let find = async |looking: std::io::Result<Vec<SocketAddr>>| {
            let name = "bridge.example.net".to_owned();
            or_remembered(async { looking }, &remembered, name, 443).await
        };
        let fails = || Err(std::io::ErrorKind::HostUnreachable.into());
        // Nothing is made up for a server never found.
        let error = find(fails()).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::HostUnreachable);
        assert_eq!(find(Ok(at(1))).await.unwrap(), at(1));
        assert_eq!(find(fails()).await.unwrap(), at(1));
        // An answer that comes in time is what counts.
        assert_eq!(find(Ok(at(2))).await.unwrap(), at(2));
        assert_eq!(find(fails()).await.unwrap(), at(2));
    }

    #[tokio::test]
    async fn a_slow_lookup_is_not_waited_for_and_still_heard() {
        let remembered = Remembered::default();
        let at = |last: u8| vec![SocketAddr::from(([8, 8, 8, last], 443))];
        let name = "bridge.example.net";
        remembered.note(name, 443, at(1));
        let (answer, answered) = tokio::sync::oneshot::channel();
        let looking = async { answered.await.map_err(std::io::Error::other) };
        let found = or_remembered(looking, &remembered, name.to_owned(), 443).await;
        assert_eq!(found.unwrap(), at(1));
        answer.send(at(2)).unwrap();
        let heard = async {
            while remembered.last(name, 443) != Some(at(2)) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), heard)
            .await
            .expect("the answer that came late");
    }

    impl Inbound for Refusing {
        fn takes(&self, from: SocketAddr) -> bool {
            self.asked.fetch_add(1, Ordering::Relaxed);
            self.refused != 0 && from.port() != self.refused
        }
    }

    fn loopback() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    /// Returns two blocking datagram sockets on loopback, and the address
    /// of the first.
    fn datagram_pair() -> (std::net::UdpSocket, std::net::UdpSocket, SocketAddr) {
        let receiver = std_udp_bind(loopback()).unwrap();
        let sender = std_udp_bind(loopback()).unwrap();
        let to = receiver.local_addr().unwrap();
        (receiver, sender, to)
    }

    #[test]
    fn outside_a_runtime_a_socket_of_the_async_types_fails_and_does_not_panic() {
        let listener = std_listen(loopback()).unwrap();
        assert!(tcp_listener_of(listener).is_err());
        assert!(udp_bind(loopback()).is_err());
        assert!(udp_socket_of(std_udp_bind(loopback()).unwrap()).is_err());
        let socket = tcp_socket(false).unwrap();
        tcp_bind(&socket, loopback()).unwrap();
        assert!(listen_socket(socket, 8).is_err());
        assert!(listen(loopback()).is_err());
        #[cfg(unix)]
        {
            assert!(unix_stream_pair().is_err());
            assert!(unix_datagram_pair().is_err());
            assert!(unix_datagram_unbound().is_err());
            let (one, _two) = std::os::unix::net::UnixStream::pair().unwrap();
            assert!(unix_stream_of(one).is_err());
        }
    }

    /// A connection to a relay leaves by the interface the application's
    /// setup names when it is made, and is not made if the system refuses
    /// it. Index 1 is loopback's on Linux and macOS.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_relay_connection_leaves_by_the_interface_named_as_it_is_made() {
        use std::sync::atomic::AtomicU32;
        let listener = std_listen(loopback()).unwrap();
        let address = listener.local_addr().unwrap();
        let uplink = std::sync::Arc::new(AtomicU32::new(1));
        let current = std::sync::Arc::clone(&uplink);
        let config = crate::Config::new("underneath-test").on_relay_socket(move |socket, _| {
            let index = std::num::NonZeroU32::new(current.load(Ordering::SeqCst));
            crate::local::bind_to_interface(socket, index)
        });
        let setup = config.relay_setup.clone();
        relay(address, setup.as_ref()).await.unwrap();
        // The uplink changes: the next connection takes the new one, and an
        // interface that does not exist fails it rather than leave it
        // unbound.
        uplink.store(u32::MAX, Ordering::SeqCst);
        assert!(relay(address, setup.as_ref()).await.is_err());
        uplink.store(1, Ordering::SeqCst);
        relay(address, setup.as_ref()).await.unwrap();
        // An IPv6 socket takes the option of its own family, where the
        // machine has IPv6 on loopback.
        if let Ok(listener) = std_listen(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))) {
            relay(listener.local_addr().unwrap(), setup.as_ref())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn a_blocking_socket_taken_in_is_made_non_blocking() {
        // Each as the standard library creates it: blocking.
        let listener = std_listen(loopback()).unwrap();
        let address = listener.local_addr().unwrap();
        let stream = std_connect(address, None).unwrap();
        let listener = tcp_listener_of(listener).unwrap();
        let stream = tcp_stream_of(stream).unwrap();
        let (accepted, _) = accept(&listener, &Refusing::port(1)).await.unwrap();
        // A read with nothing to read waits without holding a thread: the
        // other side writes in the meantime, on the same thread.
        let mut got = [0; 2];
        let reading = async {
            use tokio::io::AsyncReadExt as _;
            let mut stream = stream;
            stream.read_exact(&mut got).await
        };
        let writing = async {
            use tokio::io::AsyncWriteExt as _;
            tokio::task::yield_now().await;
            let mut accepted = accepted;
            accepted.write_all(b"ok").await
        };
        let (read, written) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(reading, writing)
        })
        .await
        .unwrap();
        read.unwrap();
        written.unwrap();
        assert_eq!(&got, b"ok");

        let socket = udp_socket_of(std_udp_bind(loopback()).unwrap()).unwrap();
        assert!(matches!(
            udp_try_recv_from(&socket, &Refusing::port(1), &mut [0; 8]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        let (socket, refused) = tcp_socket_of(std_connect(address, None).unwrap());
        assert_eq!(refused, None);
        // Where the system can say how a socket waits.
        #[cfg(unix)]
        assert!(socket2::SockRef::from(&socket).nonblocking().unwrap());
        drop(socket);

        #[cfg(unix)]
        {
            let (one, two) = std::os::unix::net::UnixStream::pair().unwrap();
            let (one, two) = (unix_stream_of(one).unwrap(), unix_stream_of(two).unwrap());
            assert!(matches!(
                one.try_read(&mut [0; 8]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            drop(two);
            let (one, _two) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let one = unix_datagram_of(one).unwrap();
            assert!(matches!(
                one.try_recv(&mut [0; 8]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            let path = std::env::temp_dir().join(format!("u-direct-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let listener = unix_listen(&path).unwrap().into_std().unwrap();
            listener.set_nonblocking(false).unwrap();
            let listener = unix_listener_of(listener).unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
            let _ = std::fs::remove_file(&path);
        }
    }

    #[tokio::test]
    async fn a_datagram_socket_taken_in_sends_to_no_whole_network() {
        // A socket the application created itself, set up to send to every
        // machine on its network.
        let made = std_udp_bind(loopback()).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "what an application may have done to a socket it hands over"
        )]
        made.set_broadcast(true).unwrap();
        assert!(made.broadcast().unwrap());
        let taken = udp_socket_of(made).unwrap();
        assert!(!taken.broadcast().unwrap());
    }

    #[tokio::test]
    async fn a_datagram_dropped_is_not_handed_over_in_any_part() {
        let (receiver, refused, to) = datagram_pair();
        let taken = std_udp_bind(loopback()).unwrap();
        let receiver = registered(receiver).unwrap();
        let inbound = Refusing::port(refused.local_addr().unwrap().port());
        std_udp_send_to(&refused, b"not for anyone", to).unwrap();
        std_udp_send_to(&taken, b"ok", to).unwrap();
        let mut buf = [0xff; 32];
        let (read, from) = tokio::time::timeout(
            Duration::from_secs(5),
            udp_recv_from(&receiver, &inbound, &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!((read, from), (2, taken.local_addr().unwrap()));
        assert_eq!(&buf[..2], b"ok");
        // What the dropped datagram filled was cleared, and the rest left
        // untouched.
        assert_eq!(buf[2..14], [0; 12]);
        assert_eq!(buf[14..], [0xff; 18]);

        // The same for one that was only peeked at, which is dropped
        // unread.
        std_udp_send_to(&refused, b"not for anyone", to).unwrap();
        std_udp_send_to(&taken, b"ok", to).unwrap();
        let mut buf = [0xff; 32];
        let peeking = udp_peek_from(&receiver, &inbound, &mut buf);
        let (read, _) = tokio::time::timeout(Duration::from_secs(5), peeking)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, 2);
        assert_eq!(buf[2..14], [0; 12]);
        let sender = udp_peek_sender(&receiver, &inbound).await.unwrap();
        assert_eq!(sender, taken.local_addr().unwrap());
        let mut filled = [0xff; 32];
        let mut read = ReadBuf::new(&mut filled);
        std::future::poll_fn(|cx| udp_poll_recv_from(&receiver, &inbound, cx, &mut read))
            .await
            .unwrap();
        assert_eq!(read.filled(), b"ok");
    }

    /// Sends a datagram from a refused sender and then one from a sender
    /// that is taken, waits for both to arrive, and returns the address of
    /// the one taken.
    fn refused_then_taken(refused: &std::net::UdpSocket, to: SocketAddr) -> SocketAddr {
        let taken = std_udp_bind(loopback()).unwrap();
        std_udp_send_to(refused, b"not for anyone", to).unwrap();
        std_udp_send_to(&taken, b"ok", to).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        taken.local_addr().unwrap()
    }

    /// Returns what `attempt` gives once the runtime has heard that the
    /// socket is ready, which takes longer on a slow machine.
    fn once_ready<T>(mut attempt: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
        let started = Instant::now();
        loop {
            match attempt() {
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && started.elapsed() < Duration::from_secs(5) =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                done => return done,
            }
        }
    }

    /// Every form that receives, peeks or accepts drops what comes from a
    /// refused source and hands over what follows it: the right sender,
    /// the right length, and none of the dropped bytes.
    #[tokio::test]
    async fn every_form_drops_what_is_refused_and_takes_what_follows() {
        let (receiver, refused, to) = datagram_pair();
        let receiver = registered(receiver).unwrap();
        let inbound = Refusing::port(refused.local_addr().unwrap().port());
        let cleared = |buf: &[u8]| buf[2..14] == [0; 12] || buf[2..14] == [0xff; 12];

        let from = refused_then_taken(&refused, to);
        let mut buf = [0xff; 32];
        assert_eq!(
            once_ready(|| udp_try_recv_from(&receiver, &inbound, &mut buf)).unwrap(),
            (2, from)
        );
        assert!(&buf[..2] == b"ok" && cleared(&buf), "{buf:?}");

        let from = refused_then_taken(&refused, to);
        let mut buf = [0xff; 32];
        assert_eq!(
            once_ready(|| udp_try_peek_from(&receiver, &inbound, &mut buf)).unwrap(),
            (2, from)
        );
        assert!(&buf[..2] == b"ok" && cleared(&buf), "{buf:?}");
        let mut filled = [0xff; 32];
        let mut read = ReadBuf::new(&mut filled);
        let polled =
            std::future::poll_fn(|cx| udp_poll_peek_from(&receiver, &inbound, cx, &mut read));
        assert_eq!(polled.await.unwrap(), from);
        assert_eq!(read.filled(), b"ok");
        assert_eq!(
            once_ready(|| udp_try_recv_from(&receiver, &inbound, &mut buf)).unwrap(),
            (2, from)
        );

        let from = refused_then_taken(&refused, to);
        assert_eq!(
            once_ready(|| udp_try_peek_sender(&receiver, &inbound)).unwrap(),
            from
        );
        once_ready(|| udp_try_recv_from(&receiver, &inbound, &mut buf)).unwrap();

        let from = refused_then_taken(&refused, to);
        let polled = std::future::poll_fn(|cx| udp_poll_peek_sender(&receiver, &inbound, cx));
        assert_eq!(polled.await.unwrap(), from);
        once_ready(|| udp_try_recv_from(&receiver, &inbound, &mut buf)).unwrap();

        let from = refused_then_taken(&refused, to);
        let mut filled = [0xff; 32];
        let mut read = ReadBuf::new(&mut filled);
        let polled =
            std::future::poll_fn(|cx| udp_poll_recv_from(&receiver, &inbound, cx, &mut read));
        assert_eq!(polled.await.unwrap(), from);
        assert_eq!(read.filled(), b"ok");

        // The blocking forms, receiving and peeking.
        let (receiver, refused, to) = datagram_pair();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let inbound = Refusing::port(refused.local_addr().unwrap().port());
        let waits = Waits {
            at_once: false,
            read_timeout: Some(Duration::from_secs(5)),
            setting: None,
        };
        for peek in [true, false] {
            let from = refused_then_taken(&refused, to);
            let mut buf = [0xff; 32];
            let got = std_udp_receive(&receiver, &inbound, waits, &mut buf, peek).unwrap();
            assert_eq!(got, (2, from), "peek: {peek}");
            assert!(&buf[..2] == b"ok" && cleared(&buf), "{buf:?}");
            if peek {
                std_udp_receive(&receiver, &inbound, waits, &mut buf, false).unwrap();
            }
        }

        // Connections: one from a refused port, then one taken, through
        // each form of accepting. The refused port is the one the system
        // gave the first client, so no other test can hold it.
        #[expect(clippy::disallowed_methods, reason = "a test's client, on loopback")]
        let connect = |at: SocketAddr| {
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            socket.connect(&at.into()).unwrap();
            socket
        };
        let listener = std_listen(loopback()).unwrap();
        let at = listener.local_addr().unwrap();
        let dropped = connect(at);
        let kept = connect(at);
        let inbound = Refusing::port(dropped.local_addr().unwrap().as_socket().unwrap().port());
        let (_, from) = std_accept(&listener, &inbound, false).unwrap();
        assert_eq!(from, kept.local_addr().unwrap().as_socket().unwrap());
        drop(dropped);
        let listener = std_listen(loopback()).unwrap();
        let at = listener.local_addr().unwrap();
        let listener = tcp_listener_of(listener).unwrap();
        let dropped = connect(at);
        let kept = connect(at);
        let inbound = Refusing::port(dropped.local_addr().unwrap().as_socket().unwrap().port());
        let (_, from) = tokio::time::timeout(Duration::from_secs(5), accept(&listener, &inbound))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, kept.local_addr().unwrap().as_socket().unwrap());
    }

    /// A socket the application made and took in is admitted by what it
    /// reaches: a datagram socket connected to a public address, a
    /// listener on every interface, and anything of a strict handle's, are
    /// not taken in.
    #[tokio::test]
    async fn a_socket_the_application_made_is_taken_in_only_as_the_gate_admits() {
        let session =
            crate::Session::new(crate::Config::new("underneath-test").keep(crate::Keep::Nothing))
                .unwrap();
        let net = session.net();
        // A socket on loopback connected to a public address sends
        // nothing, and is refused. A system that will not connect it shows
        // nothing here.
        let made = std_udp_bind(loopback()).unwrap();
        if std_udp_connect(&made, "192.0.2.1:9".parse().unwrap()).is_ok() {
            let error = crate::net::UdpSocket::from_std(&net, made).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported, "{error}");
        }
        let (made, peer, at) = datagram_pair();
        std_udp_connect(&made, peer.local_addr().unwrap()).unwrap();
        made.set_nonblocking(true).unwrap();
        let taken = crate::net::UdpSocket::from_std(&net, made).unwrap();
        assert_eq!(taken.peer_addr().unwrap(), peer.local_addr().unwrap());
        assert_eq!(taken.local_addr().unwrap(), at);

        for everywhere in ["0.0.0.0:0", "[::]:0"] {
            let Ok(made) = std_listen(everywhere.parse().unwrap()) else {
                continue;
            };
            made.set_nonblocking(true).unwrap();
            let error = crate::net::TcpListener::from_std(&net, made).unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::Unsupported,
                "{everywhere}"
            );
        }
        let strict = net.strict();
        let made = std_listen(loopback()).unwrap();
        made.set_nonblocking(true).unwrap();
        let error = crate::net::TcpListener::from_std(&strict, made).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let listener = std_listen(loopback()).unwrap();
        let made = std_connect(listener.local_addr().unwrap(), None).unwrap();
        made.set_nonblocking(true).unwrap();
        let error = crate::net::TcpStream::from_std(&strict, made).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    /// Enough datagrams, or connections, that two calls must yield.
    const FLOOD: usize = 2 * DROPS;

    /// Sends [`FLOOD`] datagrams from `refused` to `to`, and gives them time
    /// to arrive.
    fn flood(refused: &std::net::UdpSocket, to: SocketAddr) {
        for _ in 0..FLOOD {
            std_udp_send_to(refused, b"x", to).unwrap();
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    /// Returns the most that `call` asks `inbound` about at once, over the
    /// calls that drop a whole flood; each must fail as one that would
    /// block.
    async fn most_at_once(
        receiver: &UdpSocket,
        inbound: &Refusing,
        call: impl Fn() -> std::io::Result<()>,
    ) -> usize {
        let mut most = 0;
        while inbound.asked() < FLOOD {
            tokio::time::timeout(Duration::from_secs(5), receiver.readable())
                .await
                .expect("the whole flood arrives")
                .unwrap();
            let before = inbound.asked();
            assert_eq!(call().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            most = most.max(inbound.asked() - before);
        }
        most
    }

    #[tokio::test]
    async fn a_call_that_does_not_wait_gives_way_after_a_fixed_number_of_drops() {
        let (receiver, refused, to) = datagram_pair();
        let receiver = registered(receiver).unwrap();

        flood(&refused, to);
        let inbound = Refusing::all();
        let receive = || udp_try_recv_from(&receiver, &inbound, &mut [0; 8]).map(|_| ());
        assert_eq!(most_at_once(&receiver, &inbound, receive).await, DROPS);

        flood(&refused, to);
        let inbound = Refusing::all();
        let peek = || udp_try_peek_from(&receiver, &inbound, &mut [0; 8]).map(|_| ());
        assert_eq!(most_at_once(&receiver, &inbound, peek).await, DROPS);

        flood(&refused, to);
        let inbound = Refusing::all();
        let sender = || udp_try_peek_sender(&receiver, &inbound).map(|_| ());
        assert_eq!(most_at_once(&receiver, &inbound, sender).await, DROPS);
    }

    #[tokio::test]
    async fn a_poll_lets_other_tasks_run_after_a_fixed_number_of_drops() {
        let (receiver, refused, to) = datagram_pair();
        let receiver = registered(receiver).unwrap();
        flood(&refused, to);
        let inbound = Refusing::all();
        // The most one poll asked about, over the polls that dropped them
        // all.
        let mut most = 0;
        let mut one = [0; 8];
        let polled = std::future::poll_fn(|cx| {
            let before = inbound.asked();
            let mut buf = ReadBuf::new(&mut one);
            let polled = udp_poll_recv_from(&receiver, &inbound, cx, &mut buf);
            most = most.max(inbound.asked() - before);
            if inbound.asked() >= FLOOD {
                return Poll::Ready(());
            }
            polled.map(|_| ())
        });
        tokio::time::timeout(Duration::from_secs(5), polled)
            .await
            .unwrap();
        assert_eq!(most, DROPS);

        // The same for connections.
        let listener = listen(loopback()).unwrap();
        let address = listener.local_addr().unwrap();
        let mut kept = Vec::new();
        for _ in 0..FLOOD {
            kept.push(connect(address).await.map_err(|(error, _)| error).unwrap());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let inbound = Refusing::all();
        let mut most = 0;
        let polled = std::future::poll_fn(|cx| {
            let before = inbound.asked();
            let polled = poll_accept(&listener, &inbound, cx);
            most = most.max(inbound.asked() - before);
            if inbound.asked() >= FLOOD {
                return Poll::Ready(());
            }
            polled.map(|_| ())
        });
        tokio::time::timeout(Duration::from_secs(5), polled)
            .await
            .unwrap();
        assert_eq!(most, DROPS);
    }

    /// Returns the most that a non-waiting blocking `call` asks `inbound`
    /// about at once, over the calls that drop a whole flood.
    fn most_at_once_blocking(inbound: &Refusing, call: impl Fn() -> std::io::Result<()>) -> usize {
        let started = Instant::now();
        let mut most = 0;
        while inbound.asked() < FLOOD {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the whole flood arrives"
            );
            let before = inbound.asked();
            assert_eq!(call().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            most = most.max(inbound.asked() - before);
            if inbound.asked() == before {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        most
    }

    #[test]
    fn a_blocking_listener_that_does_not_wait_gives_way_after_a_fixed_number_of_drops() {
        let listener = std_listen(loopback()).unwrap();
        let address = listener.local_addr().unwrap();
        let kept: Vec<_> = (0..FLOOD)
            .map(|_| std_connect(address, None).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        listener.set_nonblocking(true).unwrap();
        let inbound = Refusing::all();
        let accepting = || std_accept(&listener, &inbound, true).map(|_| ());
        assert_eq!(most_at_once_blocking(&inbound, accepting), DROPS);
        drop(kept);
    }

    #[test]
    fn a_blocking_receive_keeps_its_timeout_over_everything_it_drops() {
        let (receiver, refused, to) = datagram_pair();
        let limit = Duration::from_millis(300);
        receiver.set_read_timeout(Some(limit)).unwrap();
        let waits = Waits {
            at_once: false,
            read_timeout: Some(limit),
            setting: None,
        };
        // Dropped datagrams arrive until both waits are over, so that
        // several arrive in every wait however late a slow system wakes the
        // sender; ten seconds bound it if the waits never end.
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let flooding = std::thread::spawn({
            let done = done.clone();
            move || {
                let until = Instant::now() + Duration::from_secs(10);
                while !done.load(Ordering::SeqCst) && Instant::now() < until {
                    std_udp_send_to(&refused, b"x", to).unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        for peek in [false, true] {
            let inbound = Refusing::all();
            let started = Instant::now();
            let timed = std_udp_receive(&receiver, &inbound, waits, &mut [0; 8], peek).unwrap_err();
            let took = started.elapsed();
            assert!(
                matches!(
                    timed.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "{timed}"
            );
            assert!(inbound.asked() >= 2, "{}", inbound.asked());
            assert!(took >= Duration::from_millis(250), "{took:?}");
            assert!(took < Duration::from_millis(900), "{took:?}");
            // The socket waits as the application set it again.
            assert_eq!(receiver.read_timeout().unwrap(), Some(limit));
        }
        done.store(true, Ordering::SeqCst);
        flooding.join().unwrap();

        // A socket that does not wait yields.
        let (receiver, refused, to) = datagram_pair();
        flood(&refused, to);
        receiver.set_nonblocking(true).unwrap();
        let waits = Waits {
            at_once: true,
            read_timeout: None,
            setting: None,
        };
        let inbound = Refusing::all();
        let receive =
            || std_udp_receive(&receiver, &inbound, waits, &mut [0; 8], false).map(|_| ());
        assert_eq!(most_at_once_blocking(&inbound, receive), DROPS);
    }

    #[tokio::test]
    async fn a_socket_of_ipv6_takes_in_ipv6_only() {
        let only = |socket: socket2::SockRef<'_>| socket.only_v6().unwrap();
        // If the system has no IPv6 at all, there is nothing to check.
        let Ok(socket) = tcp_socket(true) else {
            return;
        };
        assert!(only(socket2::SockRef::from(&socket)));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
        // Nor if it has none on loopback.
        let Ok(listener) = listen(v6) else {
            return;
        };
        assert!(only(socket2::SockRef::from(&listener)));
        assert!(only(socket2::SockRef::from(&std_listen(v6).unwrap())));
        assert!(only(socket2::SockRef::from(&std_udp_bind(v6).unwrap())));
        assert!(only(socket2::SockRef::from(&udp_bind(v6).unwrap())));
        // What it listens on is reachable over IPv6.
        let stream = connect(listener.local_addr().unwrap()).await;
        assert!(stream.is_ok());
        // An IPv4-mapped IPv6 address is IPv4's, and so is its socket.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
        assert!(!is_v6_alone(mapped));
        assert!(is_v6_alone(v6));
    }

    /// Whoever answers the lookup of a bridge's server cannot point the
    /// connection at this machine or its network.
    #[test]
    fn a_bridges_server_is_found_at_public_addresses_alone() {
        let addresses = |texts: &[&str]| -> Vec<SocketAddr> {
            texts.iter().map(|text| text.parse().unwrap()).collect()
        };
        let found = addresses(&[
            "127.0.0.1:443",
            "192.168.1.1:443",
            "169.254.1.1:443",
            "0.0.0.0:443",
            "[::1]:443",
            "[fd00::1]:443",
            "[::ffff:10.0.0.1]:443",
            "100.64.0.5:443",
            "0.1.2.3:443",
            "192.0.0.8:443",
            "240.0.0.1:443",
            "[fec0::1]:443",
            "[64:ff9b::a00:1]:443",
            "198.18.0.1:443",
            "192.0.2.7:443",
        ]);
        let public = to_connect_to(found.clone(), false).unwrap();
        assert_eq!(public, addresses(&["192.0.2.7:443"]));
        let none = to_connect_to(found[..14].to_vec(), false).unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::NotFound);
        // A private Tor network is built in the block for testing networks.
        let network = to_connect_to(found, true).unwrap();
        assert_eq!(network, addresses(&["198.18.0.1:443", "192.0.2.7:443"]));
        let many = (1..=9).map(|last| SocketAddr::from(([192, 0, 2, last], 443)));
        let many = to_connect_to(many.collect(), false).unwrap();
        assert_eq!(many.len(), MOST_FOUND);
    }

    /// Returns a connection over loopback, with its other end.
    #[expect(
        clippy::disallowed_methods,
        reason = "a connection of the test's own, over loopback"
    )]
    fn connected() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (near, listener.accept().unwrap().0)
    }

    /// Returns whether the system does not say how the connection is, which only
    /// an emulator may do: QEMU does not pass the question on for every machine,
    /// and Wine, which runs what is built with MinGW-w64, does not know it.
    fn is_not_told(near: &std::net::TcpStream) -> bool {
        let told = underneath_system::tcp::connection(near).is_some();
        let emulated = cfg!(any(
            all(windows, target_env = "gnu"),
            all(
                target_os = "linux",
                any(
                    target_arch = "arm",
                    target_arch = "powerpc64",
                    target_arch = "s390x"
                )
            )
        ));
        assert!(told || emulated);
        !told
    }

    #[test]
    fn windows_alone_is_told_how_long_to_send_again() {
        let (near, _far) = connected();
        let told = underneath_system::tcp::keep_resending(&near, Duration::from_secs(120));
        // Wine may not know the option.
        assert!(told == cfg!(windows) || cfg!(all(windows, target_env = "gnu")));
    }

    #[test]
    fn a_connection_awaits_nothing_once_all_is_acknowledged() {
        use std::io::{Read as _, Write as _};
        use underneath_system::tcp::{Awaiting, connection};
        let (mut near, mut far) = connected();
        near.write_all(b"hello").unwrap();
        far.read_exact(&mut [0; 5]).unwrap();
        if is_not_told(&near) {
            return;
        }
        // The acknowledgement can come a moment after the bytes.
        for _ in 0..200 {
            match connection(&near).map(|told| told.awaiting) {
                Some(Awaiting::Nothing) => return,
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        panic!(
            "not all acknowledged: {:?}",
            connection(&near).map(|told| told.awaiting)
        );
    }

    /// The far end's buffer fills up, so some of what is written is not sent
    /// yet. Windows does not tell that: it counts only what is on its way, and
    /// all of that is acknowledged.
    #[cfg(not(windows))]
    #[test]
    fn a_connection_awaits_what_is_not_acknowledged() {
        use std::io::Write as _;
        use underneath_system::tcp::{Awaiting, connection};
        let (mut near, _far) = connected();
        near.set_nonblocking(true).unwrap();
        while near.write(&[0; 4096]).is_ok() {}
        if is_not_told(&near) {
            return;
        }
        assert!(matches!(
            connection(&near).map(|told| told.awaiting),
            Some(Awaiting::Answer(_))
        ));
    }
}

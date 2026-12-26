//! UDP sockets, limited to this machine and the local network because Tor
//! cannot carry datagrams.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::BufMut;
use tokio::io::{Interest, ReadBuf, Ready};

use super::target::Target;
use super::{Route, unsupported};
use crate::Net;

/// A UDP socket on a private address.
///
/// Tor carries no datagrams, so the socket sends only to private addresses,
/// each admitted by the gate. It never sends to a public address, a
/// broadcast address or a multicast group, since the last two reach every
/// machine on a network. Multicast groups and `255.255.255.255` are refused
/// as destinations, and broadcast is always off, so the system itself
/// refuses a network's broadcast address, which otherwise looks like any
/// other private address on it.
///
/// The socket is bound to a private address, never to every interface,
/// which would accept datagrams from public ones.
/// [`local::udp_socket_for`](crate::local::udp_socket_for) binds to the
/// local address that reaches a given destination.
///
/// The gate is asked about every datagram sent to an address, and a refusal
/// applies to each one; a connected socket's peer is asked about when it
/// connects, and its sends go to that peer alone. The gate decides before
/// the system sends, so an event says a datagram was admitted, not that it
/// was sent. Admitted destinations are reported once per host, whatever the
/// port, for the last 256 hosts the socket, or a clone of it, sent to. A
/// socket that sends to more hosts reports a forgotten host again, but
/// reports at most 256 new hosts at once and one more per second after
/// that. A socket that answers whoever sends to it, under source addresses
/// that a machine on its network makes up, therefore neither grows without
/// bound nor floods its observer.
///
/// It does not implement `TryFrom` the standard library's socket, since
/// taking one in needs the session's handle: [`UdpSocket::from_std`] takes
/// it.
///
/// A datagram from a public address came from outside Tor (for example
/// through a port forwarded by a router); it is dropped and the observer is
/// told, as [`Event::Dropped`](crate::Event::Dropped) says. A non-blocking
/// call fails with `io::ErrorKind::WouldBlock` once it has dropped 64 such
/// datagrams, even if more are waiting. On Windows, a datagram longer than
/// the buffer given to a call that removes it fails that call with the
/// system's error before its sender is known, whoever sent it; its bytes
/// are wiped. A buffer as large as the largest datagram expected avoids
/// it.
pub struct UdpSocket {
    inner: tokio::net::UdpSocket,
    net: Net,
    /// The hosts the gate has admitted datagrams to, which are not reported
    /// again.
    admitted: Mutex<Admitted>,
}

/// The number of hosts a datagram socket remembers having sent to.
const HOSTS: usize = 256;

/// The hosts, keyed by [`host_of`], that a datagram socket's datagrams were
/// admitted to, so each is reported to the observer only once.
///
/// It keeps the last [`HOSTS`] hosts and a budget of reports for new ones:
/// up to [`HOSTS`] at once, refilled at one per second. Both are bounded
/// because the application does not alone choose the hosts: a socket that
/// answers what it receives sends to whatever source addresses a machine on
/// its network writes on its datagrams.
#[derive(Clone, Debug)]
pub(crate) struct Admitted {
    hosts: HashSet<SocketAddr>,
    /// The same hosts, oldest first.
    order: VecDeque<SocketAddr>,
    /// How many new hosts may be reported now.
    reports: usize,
    /// When the report budget was last refilled.
    earned: Instant,
}

impl Admitted {
    /// Creates an empty set with a full report budget.
    pub(crate) fn new() -> Self {
        Self {
            hosts: HashSet::new(),
            order: VecDeque::new(),
            reports: HOSTS,
            earned: Instant::now(),
        }
    }

    /// Remembers `host` as the one most recently sent to, evicting the one
    /// sent to longest ago once there are [`HOSTS`]. Returns whether it was
    /// new.
    pub(crate) fn remember(&mut self, host: SocketAddr) -> bool {
        if !self.hosts.insert(host) {
            if let Some(at) = self.order.iter().position(|held| *held == host) {
                self.order.remove(at);
                self.order.push_back(host);
            }
            return false;
        }
        if self.order.len() >= HOSTS
            && let Some(oldest) = self.order.pop_front()
        {
            self.hosts.remove(&oldest);
        }
        self.order.push_back(host);
        true
    }

    /// Remembers `host` at time `now`, and returns whether the observer
    /// should be told: if the host is new and the report budget is not
    /// spent.
    pub(crate) fn note(&mut self, host: SocketAddr, now: Instant) -> bool {
        if !self.remember(host) {
            return false;
        }
        let earned = now.saturating_duration_since(self.earned).as_secs();
        if earned > 0 {
            let earned = usize::try_from(earned).unwrap_or(HOSTS);
            self.reports = self.reports.saturating_add(earned).min(HOSTS);
            self.earned = now;
        }
        if self.reports == 0 {
            return false;
        }
        self.reports -= 1;
        true
    }

    /// Returns how many hosts are remembered.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        debug_assert_eq!(self.hosts.len(), self.order.len());
        self.hosts.len()
    }
}

/// Passes a datagram to `address`, a private address of `exposure`,
/// through `net`'s gate.
///
/// A refusal applies to every datagram. An admitted datagram is reported to
/// the observer as `admitted` decides.
pub(crate) fn admit(
    net: &Net,
    admitted: &Mutex<Admitted>,
    exposure: crate::gate::Exposure,
    address: SocketAddr,
) -> std::io::Result<()> {
    if net.refuses(exposure) {
        return Err(crate::gate::refusal(exposure, &address.into()));
    }
    // Release the lock before telling the observer, which may send from
    // this same socket.
    let tell = crate::locked(admitted).note(host_of(address), Instant::now());
    if tell {
        net.admit(exposure, address)?;
    }
    Ok(())
}

impl std::fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

/// The largest datagram a receive into a caller's `BufMut` takes.
const MAX_DATAGRAM: usize = 65_536;

/// Returns the error for a datagram to a public address.
fn no_datagrams(to: &dyn std::fmt::Display) -> std::io::Error {
    unsupported(&format!("a datagram to {to}, as Tor carries none,"))
}

/// Returns `address` with its port cleared.
///
/// The gate admits a socket's datagrams once per host, for every port,
/// because all ports of a host are in the same zone.
pub(crate) fn host_of(address: SocketAddr) -> SocketAddr {
    let mut host = address;
    host.set_port(0);
    host
}

/// Returns, for a socket created to send to `target`, the destination and
/// the local address to bind.
///
/// The destination must be a private address the gate admits. The local
/// address is the one the system sends to it from, which accepts nothing
/// from other interfaces.
pub(crate) fn for_destination(
    net: &Net,
    target: Target,
) -> std::io::Result<(SocketAddr, SocketAddr)> {
    match super::route(target)? {
        Route::Direct(destination, exposure) => {
            net.admit(exposure, destination)?;
            let local = crate::direct::udp_local_for(destination)?;
            super::bound_exposure(local, "a datagram socket")?;
            Ok((destination, local))
        }
        Route::Tor(super::TorTarget::Address(address) | super::TorTarget::Given(_, address)) => {
            Err(no_datagrams(&address))
        }
        Route::Tor(super::TorTarget::Host(host, port)) => {
            Err(no_datagrams(&format!("{host}:{port}")))
        }
    }
}

/// Returns the error for `what`, which reaches every machine on a
/// network and is never done.
fn refused_to_all(what: &str) -> std::io::Error {
    unsupported(&format!(
        "{what}, which reaches every machine on a network,"
    ))
}

impl UdpSocket {
    /// Creates a UDP socket bound to `addr`.
    ///
    /// `addr` must be a private address or `localhost`. If it yields several
    /// addresses, the first one that can be bound is used.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a public address or a name, and
    /// `io::ErrorKind::PermissionDenied` if the gate refuses the address.
    /// System errors are passed on.
    pub async fn bind<A: super::ToSocketAddrs>(net: &Net, addr: A) -> std::io::Result<UdpSocket> {
        super::each(net, addr, |target| async move {
            match target {
                Target::Address(address) | Target::Given(_, address) => {
                    let exposure = super::bound_exposure(address, "a datagram socket")?;
                    net.admit(exposure, address)?;
                    let inner = crate::direct::udp_bind(address)?;
                    Ok(Self::of(net, inner))
                }
                Target::Name(name, _) => Err(unsupported(&format!(
                    "a datagram socket on {name}, a name, which is never looked up here,"
                ))),
            }
        })
        .await
    }

    pub(crate) fn of(net: &Net, inner: tokio::net::UdpSocket) -> Self {
        Self {
            inner,
            net: net.clone(),
            admitted: Mutex::new(Admitted::new()),
        }
    }

    /// Creates a socket from a standard library socket the application made.
    ///
    /// The socket must be bound to a private address and, if connected,
    /// connected to a private address. The gate admits it as it would a socket
    /// this crate made.
    ///
    /// The socket is the crate's from then on. A clone or descriptor of it
    /// that the application keeps elsewhere is outside the crate: what is
    /// done through it, such as connecting the socket to another peer, the
    /// gate does not see.
    ///
    /// Broadcast is turned off, as on every socket of this crate, so the system
    /// refuses datagrams to the broadcast address of the socket's network,
    /// which only the system can tell apart from other private addresses.
    /// Multicast groups the socket has already joined cannot be read from it
    /// and stay joined: the socket keeps receiving what private addresses send
    /// to them until the application calls [`UdpSocket::leave_multicast_v4`] or
    /// [`UdpSocket::leave_multicast_v6`].
    ///
    /// # Errors
    ///
    /// Fails as [`UdpSocket::bind`] and [`UdpSocket::connect`] do.
    pub fn from_std(net: &Net, socket: std::net::UdpSocket) -> std::io::Result<UdpSocket> {
        let local = socket.local_addr()?;
        let exposure = super::bound_exposure(local, "a datagram socket")?;
        net.admit(exposure, local)?;
        let wrapped = Self::of(net, crate::direct::udp_socket_of(socket)?);
        if let Ok(peer) = wrapped.inner.peer_addr() {
            wrapped.destination(Target::Address(peer))?;
        }
        Ok(wrapped)
    }

    /// Converts the socket into a standard library socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_std(self) -> std::io::Result<std::net::UdpSocket> {
        self.inner.into_std()
    }

    /// Remembers that the gate admitted datagrams to `destination`.
    pub(crate) fn admitted(&self, destination: SocketAddr) {
        crate::locked(&self.admitted).remember(host_of(destination));
    }

    /// Checks that `target` is a private address a datagram may go to, and
    /// passes it through the gate.
    fn destination(&self, target: Target) -> std::io::Result<SocketAddr> {
        match super::route(target)? {
            Route::Direct(address, exposure) => {
                admit(&self.net, &self.admitted, exposure, address)?;
                Ok(address)
            }
            Route::Tor(super::TorTarget::Address(address)) => Err(no_datagrams(&address)),
            Route::Tor(super::TorTarget::Given(host, address)) => {
                Err(no_datagrams(&format!("{address}, given for {host}")))
            }
            Route::Tor(super::TorTarget::Host(host, port)) => {
                Err(no_datagrams(&format!("{host}:{port}")))
            }
        }
    }

    /// Connects the socket to `addr`, a private address the gate admits.
    ///
    /// The socket then sends to and receives from that address only.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a public address or a name, and
    /// `io::ErrorKind::PermissionDenied` if the gate refuses the address.
    /// System errors are passed on.
    pub async fn connect<A: super::ToSocketAddrs>(&self, addr: A) -> std::io::Result<()> {
        super::each(&self.net, addr, |target| async move {
            let address = self.destination(target)?;
            crate::direct::udp_connect(&self.inner, address).await
        })
        .await
    }

    /// Sends `buf` to `addr`, a private address the gate admits.
    ///
    /// # Errors
    ///
    /// Fails as [`UdpSocket::connect`] does.
    pub async fn send_to<A: super::ToSocketAddrs>(
        &self,
        buf: &[u8],
        addr: A,
    ) -> std::io::Result<usize> {
        // The hosts file, if a name needs it, is read off the task's thread.
        let named = super::target::sealed::Targets::targets(&addr)?;
        let target = self
            .net
            .placed(named)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "no addresses to send data to",
                )
            })?;
        let address = self.destination(target)?;
        crate::direct::udp_send_to(&self.inner, buf, address).await
    }

    /// Polls to send `buf` to `target`, a private address the gate admits.
    pub fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<std::io::Result<usize>> {
        match self.destination(Target::Address(target)) {
            Ok(address) => crate::direct::udp_poll_send_to(&self.inner, cx, buf, address),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// Tries to send `buf` to `target`, a private address the gate admits,
    /// without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`UdpSocket::connect`] does, and returns
    /// `io::ErrorKind::WouldBlock` if the socket is not ready to send.
    pub fn try_send_to(&self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        let address = self.destination(Target::Address(target))?;
        crate::direct::udp_try_send_to(&self.inner, buf, address)
    }

    /// Calls `f` if the socket is ready for `interest`.
    ///
    /// `f` can reach the socket only through its file descriptor, as the
    /// application's own. This crate neither sees nor checks what `f` does with
    /// it, and does not drop a datagram `f` receives from a public address.
    ///
    /// # Errors
    ///
    /// Returns whatever `f` returns.
    pub fn try_io<R>(
        &self,
        interest: Interest,
        f: impl FnOnce() -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        self.inner.try_io(interest, f)
    }

    /// Waits for the socket to be ready for `interest` and calls `f`, repeating
    /// until `f` does not return `io::ErrorKind::WouldBlock`.
    ///
    /// `f` is called as with [`UdpSocket::try_io`].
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

    /// Sets the value of the `SO_BROADCAST` option, which may only be off.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for `true`. System errors are
    /// passed on.
    pub fn set_broadcast(&self, on: bool) -> std::io::Result<()> {
        if on {
            return Err(refused_to_all("broadcast"));
        }
        crate::direct::udp_no_broadcast(&self.inner)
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
        multiaddr: Ipv4Addr,
        interface: Ipv4Addr,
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

    /// Returns the local address this socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Returns the address this socket is connected to.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.peer_addr()
    }

    /// Waits for any of the requested ready states.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
        self.inner.ready(interest).await
    }

    /// Waits for the socket to become writable.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn writable(&self) -> std::io::Result<()> {
        self.inner.writable().await
    }

    /// Polls for write readiness.
    pub fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    /// Sends `buf` to the address the socket is connected to, which the gate
    /// admitted.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.send(buf).await
    }

    /// Polls to send `buf` to the address the socket is connected to.
    pub fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.inner.poll_send(cx, buf)
    }

    /// Tries to send `buf` to the address the socket is connected to, without
    /// waiting.
    ///
    /// # Errors
    ///
    /// Returns any error from the system, including `io::ErrorKind::WouldBlock`
    /// if the socket is not ready.
    pub fn try_send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.try_send(buf)
    }

    /// Waits for the socket to become readable.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn readable(&self) -> std::io::Result<()> {
        self.inner.readable().await
    }

    /// Polls for read readiness.
    pub fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_recv_ready(cx)
    }

    /// Receives a datagram from the socket, dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_from(buf).await.map(|(read, _)| read)
    }

    /// Polls to receive a datagram, dropping any from public addresses.
    pub fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.poll_recv_from(cx, buf).map_ok(|_| ())
    }

    /// Tries to receive a datagram without waiting, dropping any from public
    /// addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available.
    pub fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_recv_from(buf).map(|(read, _)| read)
    }

    /// Tries to receive a datagram into a `BufMut` without waiting, dropping
    /// any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available.
    pub fn try_recv_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
        self.try_recv_buf_from(buf).map(|(read, _)| read)
    }

    /// Receives a datagram into a `BufMut`, dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn recv_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
        self.recv_buf_from(buf).await.map(|(read, _)| read)
    }

    /// Tries to receive a datagram and its sender into a `BufMut` without
    /// waiting, dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available.
    pub fn try_recv_buf_from<B: BufMut>(
        &self,
        buf: &mut B,
    ) -> std::io::Result<(usize, SocketAddr)> {
        // As much as the buffer's next chunk holds, as tokio receives into
        // it: a longer datagram is cut short there, and the buffer does not
        // grow to fit it.
        let mut datagram = vec![0; buf.chunk_mut().len().min(MAX_DATAGRAM)];
        let (read, from) = self.try_recv_from(&mut datagram)?;
        buf.put_slice(&datagram[..read]);
        Ok((read, from))
    }

    /// Receives a datagram and its sender into a `BufMut`, dropping any from
    /// public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn recv_buf_from<B: BufMut>(
        &self,
        buf: &mut B,
    ) -> std::io::Result<(usize, SocketAddr)> {
        // As much as the buffer's next chunk holds, as tokio receives into
        // it: a longer datagram is cut short there, and the buffer does not
        // grow to fit it.
        let mut datagram = vec![0; buf.chunk_mut().len().min(MAX_DATAGRAM)];
        let (read, from) = self.recv_from(&mut datagram).await?;
        buf.put_slice(&datagram[..read]);
        Ok((read, from))
    }

    /// Receives a datagram and its sender, dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        crate::direct::udp_recv_from(&self.inner, &self.net, buf).await
    }

    /// Polls to receive a datagram and its sender, dropping any from public
    /// addresses.
    pub fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        crate::direct::udp_poll_recv_from(&self.inner, &self.net, cx, buf)
    }

    /// Tries to receive a datagram and its sender without waiting, dropping any
    /// from public addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available, or once
    /// 64 datagrams from public addresses have been dropped, even if more are
    /// waiting.
    pub fn try_recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        crate::direct::udp_try_recv_from(&self.inner, &self.net, buf)
    }

    /// Receives a datagram without removing it from the queue, first dropping
    /// any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn peek(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.peek_from(buf).await.map(|(read, _)| read)
    }

    /// Polls to receive a datagram without removing it from the queue, first
    /// dropping any from public addresses.
    pub fn poll_peek(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.poll_peek_from(cx, buf).map_ok(|_| ())
    }

    /// Tries to receive a datagram without removing it from the queue and
    /// without waiting, first dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available.
    pub fn try_peek(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_peek_from(buf).map(|(read, _)| read)
    }

    /// Receives a datagram and its sender without removing it from the queue,
    /// first dropping any from public addresses.
    ///
    /// A datagram from a public address is dropped by receiving it. If another
    /// task receives from the same socket at that moment, the datagram after it
    /// may be dropped instead, unread: a datagram is lost, but none of the
    /// bytes of a dropped datagram ever reach `buf`. This applies to every
    /// peeking method.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn peek_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        crate::direct::udp_peek_from(&self.inner, &self.net, buf).await
    }

    /// Polls to receive a datagram and its sender without removing it from the
    /// queue, first dropping any from public addresses.
    pub fn poll_peek_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        crate::direct::udp_poll_peek_from(&self.inner, &self.net, cx, buf)
    }

    /// Tries to receive a datagram and its sender without removing it from the
    /// queue and without waiting, first dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available, or once
    /// 64 datagrams from public addresses have been dropped, even if more are
    /// waiting.
    pub fn try_peek_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        crate::direct::udp_try_peek_from(&self.inner, &self.net, buf)
    }

    /// Returns the sender of the next datagram without removing it from the
    /// queue, first dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn peek_sender(&self) -> std::io::Result<SocketAddr> {
        crate::direct::udp_peek_sender(&self.inner, &self.net).await
    }

    /// Polls for the sender of the next datagram without removing it from the
    /// queue, first dropping any from public addresses.
    pub fn poll_peek_sender(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<SocketAddr>> {
        crate::direct::udp_poll_peek_sender(&self.inner, &self.net, cx)
    }

    /// Tries to return the sender of the next datagram without removing it from
    /// the queue and without waiting, first dropping any from public addresses.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no datagram is available.
    pub fn try_peek_sender(&self) -> std::io::Result<SocketAddr> {
        crate::direct::udp_try_peek_sender(&self.inner, &self.net)
    }

    /// Gets the value of the `SO_BROADCAST` option, which this crate never
    /// turns on.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn broadcast(&self) -> std::io::Result<bool> {
        self.inner.broadcast()
    }

    /// Gets the value of the `IP_MULTICAST_LOOP` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn multicast_loop_v4(&self) -> std::io::Result<bool> {
        self.inner.multicast_loop_v4()
    }

    /// Sets the value of the `IP_MULTICAST_LOOP` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_multicast_loop_v4(&self, on: bool) -> std::io::Result<()> {
        self.inner.set_multicast_loop_v4(on)
    }

    /// Gets the value of the `IP_MULTICAST_TTL` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn multicast_ttl_v4(&self) -> std::io::Result<u32> {
        self.inner.multicast_ttl_v4()
    }

    /// Sets the value of the `IP_MULTICAST_TTL` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> std::io::Result<()> {
        self.inner.set_multicast_ttl_v4(ttl)
    }

    /// Gets the value of the `IPV6_MULTICAST_LOOP` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn multicast_loop_v6(&self) -> std::io::Result<bool> {
        self.inner.multicast_loop_v6()
    }

    /// Sets the value of the `IPV6_MULTICAST_LOOP` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_multicast_loop_v6(&self, on: bool) -> std::io::Result<()> {
        self.inner.set_multicast_loop_v6(on)
    }

    /// Gets the value of the `IPV6_TCLASS` option.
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

    /// Sets the value of the `IPV6_TCLASS` option.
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
        self.inner.set_tclass_v6(tclass)
    }

    /// Gets the value of the `IP_TTL` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn ttl(&self) -> std::io::Result<u32> {
        self.inner.ttl()
    }

    /// Sets the value of the `IP_TTL` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn set_ttl(&self, ttl: u32) -> std::io::Result<()> {
        self.inner.set_ttl(ttl)
    }

    /// Gets the value of the `IP_TOS` option.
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

    /// Sets the value of the `IP_TOS` option.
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
        self.inner.set_tos_v4(tos)
    }

    /// Gets the value of the `IP_TOS` option, as [`UdpSocket::tos_v4`]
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

    /// Sets the value of the `IP_TOS` option, as [`UdpSocket::set_tos_v4`]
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

    /// Gets the value of the `SO_BINDTODEVICE` option.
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
    /// Datagrams then leave through that interface, whatever network it is on.
    /// The gate judges a datagram by its address alone, so a private address
    /// reached through an interface that leads elsewhere, such as a VPN's, is
    /// still reported as the local network.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    pub fn bind_device(&self, interface: Option<&[u8]>) -> std::io::Result<()> {
        crate::direct::udp_bind_device(&self.inner, interface)
    }

    /// Leaves an IPv4 multicast group.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn leave_multicast_v4(
        &self,
        multiaddr: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> std::io::Result<()> {
        crate::direct::udp_leave_multicast_v4(&self.inner, multiaddr, interface)
    }

    /// Leaves an IPv6 multicast group.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn leave_multicast_v6(&self, multiaddr: &Ipv6Addr, interface: u32) -> std::io::Result<()> {
        crate::direct::udp_leave_multicast_v6(&self.inner, multiaddr, interface)
    }

    /// Returns the value of the `SO_ERROR` option.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>> {
        self.inner.take_error()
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
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    fn host(number: u32) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::from(0x7f00_0000 | number), 0))
    }

    #[test]
    fn the_hosts_remembered_and_the_reports_made_of_them_are_bounded() {
        let mut admitted = Admitted::new();
        let start = Instant::now();
        // As many are reported at once as are remembered, each only once.
        for number in 1..=256 {
            assert!(admitted.note(host(number), start), "{number}");
            assert!(!admitted.note(host(number), start), "{number}");
        }
        assert_eq!(admitted.len(), HOSTS);
        // A flood of new hosts replaces the oldest, and none are reported.
        for number in 257..=100_000 {
            assert!(!admitted.note(host(number), start), "{number}");
        }
        assert_eq!(admitted.len(), HOSTS);
        // A forgotten host is new again, and one more is reported each
        // second.
        let later = start + Duration::from_secs(3);
        let told = (1..=10).filter(|n| admitted.note(host(*n), later)).count();
        assert_eq!(told, 3);
        // However long the wait, no more are reported at once than are
        // remembered.
        let much_later = later + Duration::from_hours(24);
        let told = (1000..2000)
            .filter(|n| admitted.note(host(*n), much_later))
            .count();
        assert_eq!(told, HOSTS);
        // A host remembered without a report uses up no report.
        let mut admitted = Admitted::new();
        assert!(admitted.remember(host(1)));
        assert!(!admitted.note(host(1), start));
        // A host sent to again is the most recent, and stays while others
        // that were sent to longer ago are forgotten.
        let mut admitted = Admitted::new();
        for number in 1..=256 {
            admitted.remember(host(number));
        }
        admitted.remember(host(1));
        assert!(admitted.remember(host(257)));
        assert!(!admitted.remember(host(1)));
        assert!(admitted.remember(host(2)));
    }

    fn exposures(seen: &Mutex<Vec<crate::Event>>) -> usize {
        crate::locked(seen)
            .iter()
            .filter(|event| matches!(event, crate::Event::Exposed { .. }))
            .count()
    }

    #[tokio::test]
    async fn a_socket_sent_to_many_hosts_neither_grows_nor_floods_its_observer() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::clone(&seen);
        let session = crate::Session::new(
            crate::Config::new("test")
                .on_event(move |event| crate::locked(&events).push(event.clone())),
        )
        .unwrap();
        let net = session.net();
        let socket = UdpSocket::bind(&net, "127.0.0.1:0").await.unwrap();
        let blocking = crate::net::blocking::UdpSocket::bind(&net, "127.0.0.1:0").unwrap();
        assert_eq!(exposures(&seen), 2);
        // Loopback addresses, which never leave this machine. Whether the
        // system actually sends to each is not under test.
        for number in 2..5000 {
            let mut to = host(number);
            to.set_port(9);
            let _ = socket.try_send_to(b"x", to);
            let _ = blocking.send_to(b"x", to);
        }
        assert_eq!(crate::locked(&socket.admitted).len(), HOSTS);
        // As many reported at once as are remembered, plus one per second,
        // for each socket.
        let told = exposures(&seen) - 2;
        assert!((2 * HOSTS..2 * HOSTS + 20).contains(&told), "{told}");
        // A refusing handle refuses every datagram, even to a host the
        // socket remembers.
        let refusing = UdpSocket {
            inner: crate::direct::udp_bind("127.0.0.1:0".parse().unwrap()).unwrap(),
            net: net.strict(),
            admitted: Mutex::new(crate::locked(&socket.admitted).clone()),
        };
        let mut to = host(4999);
        to.set_port(9);
        for _ in 0..2 {
            let refused = refusing.try_send_to(b"x", to).unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
}

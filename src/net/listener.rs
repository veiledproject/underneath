//! TCP listeners, on one of the session's onion addresses or on a private
//! address of this machine.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::target::Target;
use super::{TcpStream, unsupported};
use crate::Net;
use crate::onion::OnionAddr;
use crate::session::OnionIncoming;

/// What a listener listens on.
enum Inner {
    /// An onion address and port, whose streams arrive through Tor.
    ///
    /// The second mutex makes the tasks waiting in [`TcpListener::accept`]
    /// take turns. The streams arrive on a channel that wakes only the last
    /// task to poll it, so the tasks poll one at a time, each after the one
    /// before it has its stream.
    Onion(Mutex<OnionIncoming>, crate::Turn),
    /// A private address of this machine.
    Direct(tokio::net::TcpListener),
}

/// A TCP listener.
///
/// On one of the session's onion addresses, whose key the session holds,
/// the listener takes streams in through Tor. Nothing listens on this
/// machine: no port is opened, and no network but Tor can reach it. On
/// loopback or a local-network address, it is an ordinary system socket,
/// admitted by the gate.
///
/// Listening on a public address, or on every interface (which includes
/// public ones), would be reachable outside Tor and is refused.
///
/// Incoming streams on an onion address queue until they are accepted, up
/// to a limit. A stream beyond the limit is refused, as a connection beyond
/// the backlog of a system listener is.
///
/// A listener may be on an onion address, which has no socket on this
/// machine, so the type has no file descriptor and does not implement
/// `AsFd` or `AsRawFd`, and methods that inspect or configure a socket
/// fail with `io::ErrorKind::Unsupported` there. It does not implement
/// `TryFrom` the standard library's listener, since taking one in needs the
/// session's handle: [`TcpListener::from_std`] takes it.
///
/// # Additions
///
/// - [`TcpListener::onion_addr`] returns the onion address and port the
///   listener is bound to, which a listener on an onion address has in
///   place of a local address.
/// - [`TcpListener::reachable`] waits until clients can reach the
///   listener, which on an onion address happens only once its descriptor
///   is published.
pub struct TcpListener {
    inner: Inner,
    net: Net,
}

impl std::fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            Inner::Onion(incoming, _) => match incoming.lock() {
                Ok(incoming) => write!(f, "TcpListener {{ {} }}", incoming.addr),
                Err(_) => f.write_str("TcpListener { onion }"),
            },
            Inner::Direct(listener) => listener.fmt(f),
        }
    }
}

/// Checks that `address` may be listened on, and passes it through the
/// gate.
fn admit_listening(net: &Net, address: SocketAddr) -> std::io::Result<()> {
    let exposure = super::bound_exposure(address, "listening")?;
    net.admit(exposure, address)
}

/// Returns the peer address reported for a stream that arrived through Tor.
///
/// The far end of such a stream has no address, so the unspecified address
/// is reported rather than a made-up one.
fn no_address() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

/// Returns the error for an operation that has no meaning on an onion
/// address.
fn on_an_onion(what: &str) -> std::io::Error {
    unsupported(&format!("{what} of a listener on an onion address"))
}

impl TcpListener {
    pub(crate) fn of(net: &Net, listener: tokio::net::TcpListener) -> Self {
        Self {
            inner: Inner::Direct(listener),
            net: net.clone(),
        }
    }

    /// Creates a listener bound to `addr`.
    ///
    /// `addr` is an onion address and port whose key the session holds, a
    /// private address of this machine, or `localhost`. If it yields several
    /// addresses, the first one that can be listened on is used.
    ///
    /// An onion address becomes reachable once its descriptor has reached
    /// the Tor network, which takes from seconds to several minutes after
    /// the first listener on it is bound. [`TcpListener::reachable`] waits
    /// for that.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::AddrNotAvailable` for an onion address whose
    /// key the session does not hold, `io::ErrorKind::AddrInUse` for a port
    /// that already has a listener, `io::ErrorKind::Unsupported` for a
    /// public address, every interface or any other name, and
    /// `io::ErrorKind::PermissionDenied` if the gate refuses the address.
    /// Errors from the system or the Tor client are passed on.
    pub async fn bind<A: super::ToSocketAddrs>(net: &Net, addr: A) -> std::io::Result<TcpListener> {
        super::each(net, addr, |target| async move {
            match target {
                Target::Address(address) | Target::Given(_, address) => {
                    admit_listening(net, address)?;
                    crate::direct::listen(address).map(|listener| Self::of(net, listener))
                }
                Target::Name(name, port) if super::names_onion(&name) => {
                    let addr = OnionAddr::new(&name, port).map_err(|why| {
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, why)
                    })?;
                    let incoming = net.listen_onion(addr).await?;
                    Ok(Self {
                        inner: Inner::Onion(Mutex::new(incoming), crate::Turn::default()),
                        net: net.clone(),
                    })
                }
                Target::Name(name, _) => Err(unsupported(&format!(
                    "listening on {name}, a name, which is never looked up here,"
                ))),
            }
        })
        .await
    }

    /// Accepts a new incoming connection and returns it with the peer's
    /// address.
    ///
    /// On an onion address the peer address is the unspecified address,
    /// because a stream through Tor has none. On a private address, a
    /// connection from a public source address came from outside Tor (for
    /// example through a port forwarded by a router); it is dropped unread
    /// and the observer is told. A connection that a router forwards under
    /// its own address cannot be told apart from a local one.
    ///
    /// Several tasks may wait on one listener; each connection goes to one
    /// of them.
    ///
    /// # Errors
    ///
    /// On an onion address, fails once the Tor client has ended, with an
    /// error holding the crate's [`Error`](crate::Error):
    /// [`ErrorKind::Stopped`](crate::ErrorKind::Stopped) if the session has
    /// stopped, [`ErrorKind::Obsolete`](crate::ErrorKind::Obsolete) if the
    /// Tor network requires what the build lacks, and
    /// [`ErrorKind::TorUnreachable`](crate::ErrorKind::TorUnreachable)
    /// otherwise. These errors are final: the listener accepts nothing more,
    /// and every later call fails the same way. On a private address, the
    /// system's errors are passed on; most, such as running out of file
    /// descriptors, pass, and a later call may succeed.
    pub async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        match &self.inner {
            Inner::Onion(_, turn) => {
                let _turn = turn.take().await;
                std::future::poll_fn(|cx| self.poll_accept(cx)).await
            }
            Inner::Direct(listener) => crate::direct::accept(listener, &self.net)
                .await
                .map(|(stream, from)| (TcpStream::direct(stream), from)),
        }
    }

    /// Polls to accept a new incoming connection, as
    /// [`TcpListener::accept`] does.
    ///
    /// On a private address, only the task that polled last is woken. On
    /// an onion address, every task waiting is woken when a stream arrives,
    /// and each polls again. When several tasks wait on one listener, each
    /// should call [`TcpListener::accept`] instead. Once the Tor client has
    /// ended, a stream that was waiting to be accepted is not returned.
    pub fn poll_accept(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<(TcpStream, SocketAddr)>> {
        match &self.inner {
            Inner::Onion(incoming, _) => {
                // The other waiting tasks are woken once the listener's
                // lock is released, so a waker may call the listener.
                let (polled, _woken) = crate::locked(incoming).poll_accept(cx);
                polled.map(|stream| match stream {
                    Some(stream) => Ok((TcpStream::tor(stream), no_address())),
                    // The streams end with the client.
                    None => Err(self.net.ended()),
                })
            }
            Inner::Direct(listener) => crate::direct::poll_accept(listener, &self.net, cx)
                .map_ok(|(stream, from)| (TcpStream::direct(stream), from)),
        }
    }

    /// Accepts a connection that is waiting, without waiting for one, for a
    /// non-blocking listener.
    ///
    /// A task waiting in [`TcpListener::accept`] has the listener's turn,
    /// and is not robbed of its wake-up: this call then finds nothing.
    pub(crate) fn try_accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        let _turn = match &self.inner {
            Inner::Onion(_, turn) => Some(
                turn.try_take()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::WouldBlock))?,
            ),
            Inner::Direct(_) => None,
        };
        match self.poll_accept(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(accepted) => accepted,
            Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Creates a listener from a standard library listener on a private
    /// address.
    ///
    /// The gate admits it as it would a listener this crate made, and it is
    /// set to non-blocking mode. A Multipath TCP listener is also an
    /// [`Exposure::Multipath`](crate::gate::Exposure::Multipath), as
    /// [`local::multipath_v4`](crate::local::multipath_v4) explains.
    ///
    /// # Errors
    ///
    /// Fails as [`TcpListener::bind`] does, and if called outside a
    /// runtime.
    pub fn from_std(net: &Net, listener: std::net::TcpListener) -> std::io::Result<TcpListener> {
        let address = listener.local_addr()?;
        admit_listening(net, address)?;
        if crate::direct::is_multipath(&listener) {
            net.admit(crate::gate::Exposure::Multipath, address)?;
        }
        crate::direct::tcp_listener_of(listener).map(|listener| Self::of(net, listener))
    }

    /// Converts a listener on a private address into a standard library
    /// listener.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address. System errors are passed on.
    pub fn into_std(self) -> std::io::Result<std::net::TcpListener> {
        match self.inner {
            Inner::Onion(..) => Err(on_an_onion("a standard listener")),
            Inner::Direct(listener) => listener.into_std(),
        }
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
            Inner::Onion(..) => Err(on_an_onion("a local address")),
            Inner::Direct(listener) => listener.local_addr(),
        }
    }

    /// Waits until the listener can be reached.
    ///
    /// For an onion address, this waits until its descriptor is published
    /// and clients can connect: when the first client reaches the address,
    /// or when the Tor client has finished a whole round of uploads of the
    /// descriptor, whichever comes first. The round takes from seconds to
    /// several minutes after the first listener on it is bound. For a
    /// private address it returns at once. The listener accepts connections
    /// either way; this tells the application when to hand out the address.
    ///
    /// # Errors
    ///
    /// Returns an error holding the crate's [`Error`](crate::Error). With
    /// [`ErrorKind::NotPublished`](crate::ErrorKind::NotPublished), it
    /// returns at the first failure to publish the address, while the Tor
    /// client keeps trying:
    /// [`Event::Unreachable`](crate::Event::Unreachable) reports the
    /// failure and [`Event::Reachable`](crate::Event::Reachable) the
    /// success, and a later call waits again. Once the client has ended, it
    /// fails as [`TcpListener::accept`] does.
    pub async fn reachable(&self) -> std::io::Result<()> {
        let reach = match &self.inner {
            Inner::Onion(incoming, _) => crate::locked(incoming).reach(),
            Inner::Direct(_) => return Ok(()),
        };
        OnionIncoming::reachable(reach, || self.net.ended()).await
    }

    /// Returns the onion address and port the listener is bound to, which
    /// is what clients connect to.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on a private
    /// address; use [`TcpListener::local_addr`] for those.
    pub fn onion_addr(&self) -> std::io::Result<OnionAddr> {
        match &self.inner {
            Inner::Onion(incoming, _) => Ok(crate::locked(incoming).addr.clone()),
            Inner::Direct(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a listener on a private address has no onion address",
            )),
        }
    }

    /// Gets the value of the `IP_TTL` option for a listener on a private
    /// address.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address. System errors are passed on.
    pub fn ttl(&self) -> std::io::Result<u32> {
        match &self.inner {
            Inner::Onion(..) => Err(on_an_onion("IP_TTL")),
            Inner::Direct(listener) => listener.ttl(),
        }
    }

    /// Sets the value of the `IP_TTL` option for a listener on a private
    /// address.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` for a listener on an onion
    /// address. System errors are passed on.
    pub fn set_ttl(&self, ttl: u32) -> std::io::Result<()> {
        match &self.inner {
            Inner::Onion(..) => Err(on_an_onion("IP_TTL")),
            Inner::Direct(listener) => listener.set_ttl(ttl),
        }
    }
}

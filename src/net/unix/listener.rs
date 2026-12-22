//! Unix listeners, outside Tor, admitted by the gate.

use std::path::Path;
use std::task::{Context, Poll};

use super::{SocketAddr, named, named_std};
use crate::Net;
use crate::gate::Exposure;
use crate::net::UnixStream;

/// A listener on a Unix socket the gate admitted. It accepts
/// [`UnixStream`]s.
///
/// It does not implement `TryFrom` the standard library's listener, since
/// taking one in needs the session's handle: [`UnixListener::from_std`]
/// takes it.
pub struct UnixListener {
    inner: tokio::net::UnixListener,
}

impl std::fmt::Debug for UnixListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl UnixListener {
    pub(crate) fn of(inner: tokio::net::UnixListener) -> Self {
        Self { inner }
    }

    /// Creates a listener on a Unix socket at `path`, once the gate admits
    /// it.
    ///
    /// The system creates the socket's file with every permission the
    /// process's umask does not remove: with a umask of `022` only the user
    /// may connect, with `002` the file's group too, and with `000` every
    /// user of this machine. On Linux and macOS, connecting requires write
    /// permission on the file; some systems ignore the file's permissions
    /// and check only the folders above it. The mode is left as the system
    /// sets it. An application that serves only its own user should bind in
    /// a folder that only that user may enter, which works on every system
    /// and from the moment the socket exists. A mode set afterwards with
    /// `std::fs::set_permissions` applies only from then on, and the
    /// listener is already listening when this call returns. On Linux and
    /// Android, `UnixSocket::set_permissions` sets the mode the file is
    /// created with.
    ///
    /// The path is used as given: a relative path is resolved against the
    /// working folder, and symbolic links in it are followed. An existing
    /// file is never removed; it makes the call fail with
    /// `io::ErrorKind::AddrInUse`. Connecting peers are not checked;
    /// [`UnixStream::peer_cred`] tells who connected.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// socket. Also fails if called outside a runtime. System errors
    /// are passed on.
    pub fn bind<P>(net: &Net, path: P) -> std::io::Result<UnixListener>
    where
        P: AsRef<Path>,
    {
        let path = path.as_ref();
        net.admit(Exposure::UnixSocket, path)?;
        crate::direct::unix_listen(path).map(Self::of)
    }

    /// Creates a listener on the Unix socket at `socket_addr`, once the gate
    /// admits it.
    ///
    /// The address is a path or, on Linux and Android, an abstract name. A
    /// path behaves as [`UnixListener::bind`] describes. Any process in
    /// this machine's network namespace may connect to an abstract name, as
    /// the [`unix`](super) module explains.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixListener::bind`] does.
    pub fn bind_addr(net: &Net, socket_addr: &SocketAddr) -> std::io::Result<UnixListener> {
        net.admit(Exposure::UnixSocket, named(socket_addr))?;
        crate::direct::unix_listen_addr(socket_addr).map(Self::of)
    }

    /// Creates a listener from a standard library listener the application
    /// made, once the gate admits it.
    ///
    /// The listener is set to non-blocking mode.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixListener::bind`] does.
    pub fn from_std(
        net: &Net,
        listener: std::os::unix::net::UnixListener,
    ) -> std::io::Result<UnixListener> {
        net.admit(Exposure::UnixSocket, named_std(listener.local_addr()?))?;
        crate::direct::unix_listener_of(listener).map(Self::of)
    }

    /// Converts the listener into a standard library listener.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_std(self) -> std::io::Result<std::os::unix::net::UnixListener> {
        self.inner.into_std()
    }

    /// Accepts a new incoming connection and returns it with the peer's
    /// address.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn accept(&self) -> std::io::Result<(UnixStream, SocketAddr)> {
        // The stream is registered with the crate's own runtime, like every
        // async socket.
        let (inner, from) = crate::direct::registering_while(self.inner.accept()).await??;
        Ok((UnixStream::of(inner), from))
    }

    /// Polls to accept a new incoming connection.
    pub fn poll_accept(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<(UnixStream, SocketAddr)>> {
        let _registering = match crate::direct::registering() {
            Ok(entered) => entered,
            Err(error) => return Poll::Ready(Err(error)),
        };
        self.inner
            .poll_accept(cx)
            .map_ok(|(inner, from)| (UnixStream::of(inner), from))
    }

    delegate! {
        /// Returns the local address of the listener.
        pub fn local_addr(&self) -> std::io::Result<SocketAddr>;
        /// Returns the value of the `SO_ERROR` option.
        pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>>;
    }
}

as_fd!(UnixListener);

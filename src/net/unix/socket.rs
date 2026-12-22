//! Unix sockets that are configured before they connect or listen.

use std::path::Path;

use crate::Net;
use crate::gate::Exposure;
use crate::net::{UnixDatagram, UnixListener, UnixStream};

/// A Unix socket that has not yet been converted to a [`UnixStream`],
/// [`UnixDatagram`] or [`UnixListener`].
///
/// The gate admits the path it is bound to, and the path it connects to,
/// each as an [`Exposure::UnixSocket`]. A datagram socket made from it
/// sends only where the gate admits, as every [`UnixDatagram`] does.
///
/// Like every socket the application holds through its file descriptor,
/// it belongs to the application from then on, and this crate neither sees
/// nor checks what is done with it. It does not implement `FromRawFd`, as
/// tokio's does: that conversion needs unsafe code, which this crate
/// forbids, and would take in a socket the gate never saw.
pub struct UnixSocket {
    inner: tokio::net::UnixSocket,
    net: Net,
}

impl std::fmt::Debug for UnixSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl UnixSocket {
    /// Creates a new Unix datagram socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn new_datagram(net: &Net) -> std::io::Result<UnixSocket> {
        crate::direct::unix_socket(false).map(|inner| Self {
            inner,
            net: net.clone(),
        })
    }

    /// Creates a new Unix stream socket.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn new_stream(net: &Net) -> std::io::Result<UnixSocket> {
        crate::direct::unix_socket(true).map(|inner| Self {
            inner,
            net: net.clone(),
        })
    }

    /// Binds the socket to `path`, once the gate admits it.
    ///
    /// The socket's file is created as
    /// [`UnixListener::bind`](UnixListener::bind) describes, with the mode
    /// given to `set_permissions`, if any, in place of the system's.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// socket. System errors are passed on.
    pub fn bind(&self, path: impl AsRef<Path>) -> std::io::Result<()> {
        let path = path.as_ref();
        self.net.admit(Exposure::UnixSocket, path)?;
        crate::direct::unix_socket_bind(&self.inner, path)
    }

    /// Sets the mode that [`UnixSocket::bind`] creates the socket's file
    /// with, less what the process's `umask` takes away.
    ///
    /// # Errors
    ///
    /// Fails for a socket already bound to a path. System errors are passed
    /// on.
    // The mode needs no limit here: every value fits the system's type, and
    // the system ignores the bits that are not permissions.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn set_permissions(&self, perm: super::Permissions) -> std::io::Result<()> {
        self.inner.set_permissions(perm)
    }

    /// Converts the socket into a listener on the path it is bound to.
    ///
    /// # Errors
    ///
    /// Fails for a datagram socket, and if called outside a runtime.
    /// System errors are passed on.
    pub fn listen(self, backlog: u32) -> std::io::Result<UnixListener> {
        crate::direct::unix_socket_listen(self.inner, backlog).map(UnixListener::of)
    }

    /// Connects the socket to the Unix socket at `path`, once the gate
    /// admits it, and converts it into a stream.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// socket. Fails for a datagram socket, and if called outside a
    /// runtime. System errors are passed on.
    pub async fn connect(self, path: impl AsRef<Path>) -> std::io::Result<UnixStream> {
        let path = path.as_ref();
        self.net.admit(Exposure::UnixSocket, path)?;
        crate::direct::unix_socket_connect(self.inner, path)
            .await
            .map(UnixStream::of)
    }

    /// Converts the socket into a datagram socket, which sends only where
    /// the gate admits.
    ///
    /// # Errors
    ///
    /// Fails for a stream socket, and if called outside a runtime.
    pub fn datagram(self) -> std::io::Result<UnixDatagram> {
        crate::direct::unix_socket_datagram(self.inner)
            .map(|inner| UnixDatagram::of(&self.net, inner))
    }
}

impl UnixSocket {
    /// Returns the system socket, which the application takes over.
    pub(crate) fn into_inner(self) -> tokio::net::UnixSocket {
        self.inner
    }
}

impl std::os::fd::AsRawFd for UnixSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.as_raw_fd()
    }
}

impl std::os::fd::AsFd for UnixSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

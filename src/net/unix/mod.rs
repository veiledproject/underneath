//! The halves a [`UnixStream`](super::UnixStream) splits into, Unix pipes,
//! and the plain values the Unix socket types return: socket addresses,
//! peer credentials and their identifiers.
//!
//! The Unix socket types themselves, [`UnixStream`](super::UnixStream),
//! [`UnixListener`](super::UnixListener),
//! [`UnixDatagram`](super::UnixDatagram) and
//! [`UnixSocket`](super::UnixSocket), are outside Tor, and the gate admits
//! each as an [`Exposure::UnixSocket`](crate::gate::Exposure::UnixSocket).
//! A Unix socket stays on this machine, and that is all the gate checks.
//! Which local users may connect or send to a socket is for the system to
//! decide, through the permissions of the socket's file and of the folders
//! above it. The crate leaves those permissions as the system creates them,
//! unless the application sets them before it binds, with
//! `UnixSocket::set_permissions` on Linux and Android;
//! [`UnixListener::bind`](super::UnixListener::bind) describes what they
//! are.
//!
//! An abstract socket address, on Linux and Android, is made with the
//! standard library's `SocketAddrExt::from_abstract_name` and converted
//! with `From`. An abstract name has no permissions at all: any process of
//! any user in the same network namespace may connect to a listener on it,
//! send to a datagram socket on it, or bind the name first and impersonate
//! the server its clients expect. Use one only where every such process is
//! trusted, or check the peer with
//! [`UnixStream::peer_cred`](super::UnixStream::peer_cred).
//!
//! [`pipe`] holds Unix pipes: anonymous pipes, and FIFOs, which the gate
//! admits as an [`Exposure::NamedPipe`](crate::gate::Exposure::NamedPipe).

macro_rules! delegate {
    ($($(#[$doc:meta])* $vis:vis $(async$($is_async:block)?)? fn $name:ident$(<$g:ident: $b:path>)?(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty;)*) => {$(
        $(#[$doc])*
        ///
        /// # Errors
        ///
        /// Returns any error from the system.
        $vis $(async$($is_async)?)? fn $name$(<$g: $b>)?(&self $(, $arg: $ty)*) -> $ret {
            self.inner.$name($($arg),*)$(.await$($is_async)?)?
        }
    )*};
}

macro_rules! as_fd {
    ($($ty:ty),*) => {$(
        impl std::os::fd::AsFd for $ty {
            fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
                self.inner.as_fd()
            }
        }

        impl std::os::fd::AsRawFd for $ty {
            fn as_raw_fd(&self) -> std::os::fd::RawFd {
                self.inner.as_raw_fd()
            }
        }
    )*};
}

pub(crate) mod datagram;
pub(crate) mod listener;
pub mod pipe;
pub(crate) mod socket;
mod split;
pub(crate) mod stream;

pub use split::{OwnedReadHalf, OwnedWriteHalf, ReadHalf, ReuniteError, WriteHalf};
/// tokio's Unix socket addresses, permissions, peer credentials and the
/// identifiers they hold, re-exported because they are plain values and
/// reach nothing.
pub use tokio::net::unix::{Permissions, SocketAddr, UCred, gid_t, mode_t, pid_t, uid_t};

use crate::gate::Endpoint;

/// Returns the endpoint a Unix socket address names, for the gate and its
/// event.
fn named(address: &SocketAddr) -> Endpoint {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(name) = address.as_abstract_name() {
        return Endpoint::Abstract(name.to_vec());
    }
    address
        .as_pathname()
        .map_or(Endpoint::Unnamed, |path| Endpoint::Unix(path.to_owned()))
}

/// Works as [`named`], for a standard library address.
fn named_std(address: std::os::unix::net::SocketAddr) -> Endpoint {
    named(&SocketAddr::from(address))
}

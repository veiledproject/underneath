//! Unix streams, outside Tor, admitted by the gate.

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};

use super::split::{OwnedReadHalf, OwnedWriteHalf, ReadHalf, WriteHalf};
use super::{SocketAddr, UCred, named, named_std};
use crate::Net;
use crate::gate::Exposure;

/// A stream on a Unix socket the gate admitted.
///
/// It does not implement `TryFrom` the standard library's stream, since
/// taking one in needs the session's handle: [`UnixStream::from_std`] takes
/// it.
pub struct UnixStream {
    inner: tokio::net::UnixStream,
}

impl std::fmt::Debug for UnixStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl UnixStream {
    pub(crate) fn of(inner: tokio::net::UnixStream) -> Self {
        Self { inner }
    }

    /// Connects to the Unix socket at `path`, once the gate admits it.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if the gate refuses the
    /// socket. System errors are passed on.
    pub async fn connect<P>(net: &Net, path: P) -> std::io::Result<UnixStream>
    where
        P: AsRef<Path>,
    {
        let path = path.as_ref();
        net.admit(Exposure::UnixSocket, path)?;
        crate::direct::unix_connect(path).await.map(Self::of)
    }

    /// Connects to the Unix socket at `socket_addr`, once the gate admits
    /// it.
    ///
    /// The address is a path or, on Linux and Android, an abstract name,
    /// which the [`unix`](super) module describes.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixStream::connect`] does.
    pub async fn connect_addr(net: &Net, socket_addr: &SocketAddr) -> std::io::Result<UnixStream> {
        net.admit(Exposure::UnixSocket, named(socket_addr))?;
        crate::direct::unix_connect_addr(socket_addr)
            .await
            .map(Self::of)
    }

    /// Creates a stream from a standard library stream the application
    /// connected, once the gate admits it.
    ///
    /// The stream is set to non-blocking mode.
    ///
    /// # Errors
    ///
    /// Fails as [`UnixStream::connect`] does, and if called outside a
    /// runtime.
    pub fn from_std(
        net: &Net,
        stream: std::os::unix::net::UnixStream,
    ) -> std::io::Result<UnixStream> {
        net.admit(Exposure::UnixSocket, named_std(stream.peer_addr()?))?;
        crate::direct::unix_stream_of(stream).map(Self::of)
    }

    /// Creates an unnamed pair of connected streams, which reach nothing
    /// else.
    ///
    /// # Errors
    ///
    /// Fails if called outside a runtime. System errors are passed
    /// on.
    pub fn pair() -> std::io::Result<(UnixStream, UnixStream)> {
        let (one, two) = crate::direct::unix_stream_pair()?;
        Ok((Self::of(one), Self::of(two)))
    }

    /// Converts the stream into a standard library stream.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub fn into_std(self) -> std::io::Result<std::os::unix::net::UnixStream> {
        self.inner.into_std()
    }

    /// Splits the stream into a borrowed read half and write half.
    pub fn split(&mut self) -> (ReadHalf<'_>, WriteHalf<'_>) {
        super::split::split(self)
    }

    /// Splits the stream into an owned read half and write half, which can
    /// be moved to different tasks.
    ///
    /// [`OwnedReadHalf::reunite`] joins them back into a stream. Dropping
    /// the write half shuts down the write direction of the stream.
    pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
        super::split::into_split(Arc::new(self))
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

    /// Polls for read readiness.
    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }

    /// Polls for write readiness.
    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_write_ready(cx)
    }

    delegate! {
        /// Waits for any of the requested ready states.
        pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready>;
        /// Waits for the stream to become readable.
        pub async fn readable(&self) -> std::io::Result<()>;
        /// Waits for the stream to become writable.
        pub async fn writable(&self) -> std::io::Result<()>;
        /// Tries to read data into `buf` without waiting.
        pub fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize>;
        /// Tries to read data into several buffers without waiting.
        pub fn try_read_vectored(&self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize>;
        /// Tries to read data into a `BufMut` without waiting.
        pub fn try_read_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize>;
        /// Tries to write `buf` without waiting.
        pub fn try_write(&self, buf: &[u8]) -> std::io::Result<usize>;
        /// Tries to write several buffers without waiting.
        pub fn try_write_vectored(&self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize>;
        /// Returns the local address of the socket.
        pub fn local_addr(&self) -> std::io::Result<SocketAddr>;
        /// Returns the address of the peer.
        pub fn peer_addr(&self) -> std::io::Result<SocketAddr>;
        /// Returns the credentials of the process at the other end.
        pub fn peer_cred(&self) -> std::io::Result<UCred>;
        /// Returns the value of the `SO_ERROR` option.
        pub fn take_error(&self) -> std::io::Result<Option<std::io::Error>>;
    }

    /// Polls to read into `buf`, for a half, which holds the stream shared.
    pub(crate) fn poll_read_priv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            ready!(self.inner.poll_read_ready(cx))?;
            match self.inner.try_read(buf.initialize_unfilled()) {
                Ok(read) => {
                    buf.advance(read);
                    return Poll::Ready(Ok(()));
                }
                // A wake-up that found nothing clears the readiness, so the
                // next poll waits for the socket again.
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    /// Polls to write `buf`, for a half, which holds the stream shared.
    pub(crate) fn poll_write_priv(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            ready!(self.inner.poll_write_ready(cx))?;
            match self.inner.try_write(buf) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                written => return Poll::Ready(written),
            }
        }
    }

    /// Polls to write `bufs`, for a half, which holds the stream shared.
    pub(crate) fn poll_write_vectored_priv(
        &self,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            ready!(self.inner.poll_write_ready(cx))?;
            match self.inner.try_write_vectored(bufs) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                written => return Poll::Ready(written),
            }
        }
    }

    /// Shuts down writing, for a write half.
    pub(crate) fn shutdown_write(&self) -> std::io::Result<()> {
        crate::direct::shutdown_write_half(&self.inner)
    }
}

impl AsRef<Self> for UnixStream {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl AsyncRead for UnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for UnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

as_fd!(UnixStream);

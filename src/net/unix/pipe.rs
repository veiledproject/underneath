//! Unix pipes: anonymous pipes and FIFOs, outside Tor, on this machine.
//!
//! A pipe carries bytes between processes on this machine and reaches no
//! network. [`pipe`] makes an anonymous pipe, which reaches nothing else.
//! [`OpenOptions`] opens a FIFO, a named pipe in the file system, which
//! leads to whatever process opens it at the other end: the gate admits
//! that as an [`Exposure::NamedPipe`], the only exposure here. A pipe end
//! the application has already opened, as a file or a descriptor, is taken
//! in without the gate, since it reaches nothing that is not already open;
//! a socket is never taken in this way, even by the unchecked forms, so the
//! gate cannot be passed by calling a socket a pipe.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};

use crate::Net;
use crate::gate::{Endpoint, Exposure};

/// Creates an anonymous pipe, and returns its writing and reading ends.
///
/// It reaches nothing but its own ends. To give an end to a process this
/// program starts, use [`Sender::into_blocking_fd`] or
/// [`Receiver::into_blocking_fd`].
///
/// # Errors
///
/// Fails if called outside a runtime. System errors are passed on.
///
/// # Examples
///
/// ```
/// use underneath::io::{AsyncReadExt, AsyncWriteExt};
/// use underneath::net::unix::pipe;
///
/// # fn main() -> std::io::Result<()> {
/// # underneath::runtime::Runtime::new()?.block_on(async {
/// let (mut sender, mut receiver) = pipe::pipe()?;
/// sender.write_all(b"hello").await?;
/// drop(sender);
/// let mut read = String::new();
/// receiver.read_to_string(&mut read).await?;
/// assert_eq!(read, "hello");
/// # Ok(())
/// # })
/// # }
/// ```
pub fn pipe() -> std::io::Result<(Sender, Receiver)> {
    let (sender, receiver) = crate::direct::pipe_pair()?;
    Ok((Sender::of(sender), Receiver::of(receiver)))
}

/// Options for opening a FIFO, a named pipe in the file system.
///
/// Start with [`OpenOptions::new`], set what is needed, then call
/// [`OpenOptions::open_receiver`] or [`OpenOptions::open_sender`] with the
/// session's handle and the FIFO's path.
///
/// # Examples
///
/// ```no_run
/// use underneath::net::unix::pipe;
/// use underneath::{Config, Session};
///
/// # async fn open() -> std::io::Result<()> {
/// let session = Session::new(Config::new("myapp"))?;
/// let receiver = pipe::OpenOptions::new().open_receiver(&session.net(), "/run/myapp/fifo")?;
/// # drop(receiver);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    inner: tokio::net::unix::pipe::OpenOptions,
}

impl OpenOptions {
    /// Creates a set of options, each `false`.
    pub fn new() -> OpenOptions {
        OpenOptions {
            inner: tokio::net::unix::pipe::OpenOptions::new(),
        }
    }

    /// Sets whether the FIFO is opened for reading and writing.
    ///
    /// A sender opened this way does not wait for a reader, and a receiver
    /// does not reach the end of its data when every writer closes the
    /// FIFO. Data written while no reader has the FIFO open is lost when the
    /// last end closes. POSIX leaves this undefined; it works on Linux.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg_attr(docsrs, doc(cfg(any(target_os = "linux", target_os = "android"))))]
    pub fn read_write(&mut self, value: bool) -> &mut Self {
        self.inner.read_write(value);
        self
    }

    /// Sets whether to skip the check that the opened file is a FIFO.
    ///
    /// A socket is never opened as a pipe, whatever this says.
    pub fn unchecked(&mut self, value: bool) -> &mut Self {
        self.inner.unchecked(value);
        self
    }

    /// Opens the FIFO at `path` for reading, through `net`'s gate.
    ///
    /// The gate admits the FIFO as an [`Exposure::NamedPipe`] before it is
    /// opened. Opening for reading does not wait for a writer.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::PermissionDenied` if `net` refuses the
    /// exposure, and `io::ErrorKind::InvalidInput` if the file is not a
    /// FIFO, unless [`OpenOptions::unchecked`] skips that check, or is a
    /// socket. Fails if called outside a runtime. System errors are passed
    /// on.
    pub fn open_receiver<P: AsRef<std::path::Path>>(
        &self,
        net: &Net,
        path: P,
    ) -> std::io::Result<Receiver> {
        let path = path.as_ref();
        net.admit(Exposure::NamedPipe, Endpoint::Fifo(path.to_owned()))?;
        crate::direct::fifo_open_receiver(&self.inner, path).map(Receiver::of)
    }

    /// Opens the FIFO at `path` for writing, through `net`'s gate.
    ///
    /// The gate admits the FIFO as an [`Exposure::NamedPipe`] before it is
    /// opened.
    ///
    /// # Errors
    ///
    /// Fails as [`OpenOptions::open_receiver`] does. Unless the FIFO is
    /// opened for reading and writing, it also fails with the system's
    /// `ENXIO` if no process has it open for reading: try again later.
    pub fn open_sender<P: AsRef<std::path::Path>>(
        &self,
        net: &Net,
        path: P,
    ) -> std::io::Result<Sender> {
        let path = path.as_ref();
        net.admit(Exposure::NamedPipe, Endpoint::Fifo(path.to_owned()))?;
        crate::direct::fifo_open_sender(&self.inner, path).map(Sender::of)
    }
}

/// The writing end of a Unix pipe.
///
/// It comes from [`pipe`], from [`OpenOptions::open_sender`], or from a
/// pipe end the application opened itself, taken in with
/// [`Sender::from_file`] or [`Sender::from_owned_fd`].
///
/// Shutting a sender down closes its descriptor, so the reader sees the end
/// of the pipe. After that, a write, a wait for readiness and a conversion
/// to an owned descriptor fail with `io::ErrorKind::BrokenPipe`, and
/// `as_fd` and `as_raw_fd` panic.
#[derive(Debug)]
pub struct Sender {
    inner: tokio::net::unix::pipe::Sender,
}

impl Sender {
    pub(crate) fn of(inner: tokio::net::unix::pipe::Sender) -> Self {
        Self { inner }
    }

    pub(crate) fn into_inner(self) -> tokio::net::unix::pipe::Sender {
        self.inner
    }

    /// Waits for any of the requested ready states.
    ///
    /// It may return without the pipe being ready, or with an empty set:
    /// check what it returns.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
        self.inner.ready(interest).await
    }

    /// Waits for the pipe to become writable.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn writable(&self) -> std::io::Result<()> {
        self.inner.writable().await
    }

    /// Polls for write readiness.
    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_write_ready(cx)
    }

    /// Tries to write `buf` without waiting.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if nothing can be written yet.
    /// System errors are passed on.
    pub fn try_write(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.try_write(buf)
    }

    /// Tries to write several buffers without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`Sender::try_write`] does.
    pub fn try_write_vectored(&self, buf: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.inner.try_write_vectored(buf)
    }

    /// Tries a write of the caller's own with `f`, clearing the pipe's
    /// write readiness if it fails with `io::ErrorKind::WouldBlock`.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` without calling `f` if the pipe
    /// is not known to be writable, and otherwise what `f` returns.
    pub fn try_io<R>(&self, f: impl FnOnce() -> std::io::Result<R>) -> std::io::Result<R> {
        self.inner.try_io(f)
    }
}

impl AsyncWrite for Sender {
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

/// The reading end of a Unix pipe.
///
/// It comes from [`pipe`], from [`OpenOptions::open_receiver`], or from a
/// pipe end the application opened itself, taken in with
/// [`Receiver::from_file`] or [`Receiver::from_owned_fd`].
#[derive(Debug)]
pub struct Receiver {
    inner: tokio::net::unix::pipe::Receiver,
}

impl Receiver {
    pub(crate) fn of(inner: tokio::net::unix::pipe::Receiver) -> Self {
        Self { inner }
    }

    pub(crate) fn into_inner(self) -> tokio::net::unix::pipe::Receiver {
        self.inner
    }

    /// Waits for any of the requested ready states.
    ///
    /// It may return without the pipe being ready, or with an empty set:
    /// check what it returns.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
        self.inner.ready(interest).await
    }

    /// Waits for the pipe to become readable.
    ///
    /// # Errors
    ///
    /// Returns any error from the system.
    pub async fn readable(&self) -> std::io::Result<()> {
        self.inner.readable().await
    }

    /// Polls for read readiness.
    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }

    /// Tries to read data into `buf` without waiting.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` if no data is available. System
    /// errors are passed on.
    pub fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.try_read(buf)
    }

    /// Tries to read data into several buffers without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`Receiver::try_read`] does.
    pub fn try_read_vectored(
        &self,
        bufs: &mut [std::io::IoSliceMut<'_>],
    ) -> std::io::Result<usize> {
        self.inner.try_read_vectored(bufs)
    }

    /// Tries to read data into a `BufMut` without waiting.
    ///
    /// # Errors
    ///
    /// Fails as [`Receiver::try_read`] does.
    pub fn try_read_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
        self.inner.try_read_buf(buf)
    }

    /// Tries a read of the caller's own with `f`, clearing the pipe's read
    /// readiness if it fails with `io::ErrorKind::WouldBlock`.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::WouldBlock` without calling `f` if the pipe
    /// is not known to be readable, and otherwise what `f` returns.
    pub fn try_io<R>(&self, f: impl FnOnce() -> std::io::Result<R>) -> std::io::Result<R> {
        self.inner.try_io(f)
    }
}

impl AsyncRead for Receiver {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

as_fd!(Sender, Receiver);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Keep, Session};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_pipe_carries_bytes_from_its_sender_to_its_receiver() {
        let (mut sender, mut receiver) = pipe().unwrap();
        sender.write_all(b"through the pipe").await.unwrap();
        drop(sender);
        let mut read = Vec::new();
        receiver.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"through the pipe");
    }

    #[test]
    fn outside_a_runtime_a_pipe_is_an_error() {
        assert!(pipe().is_err());
    }

    #[tokio::test]
    async fn a_file_that_is_not_a_fifo_is_not_opened_as_one() {
        let path = std::env::temp_dir().join(format!("underneath-not-fifo-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let session = Session::new(Config::new("underneath-test").keep(Keep::Nothing)).unwrap();
        let error = OpenOptions::new()
            .open_receiver(&session.net(), &path)
            .unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

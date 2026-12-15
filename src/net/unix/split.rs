//! The halves of a [`UnixStream`]: borrowed ones, which hold a reference to
//! the stream, and owned ones, which share it.

use std::io::{IoSlice, IoSliceMut};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};

use super::SocketAddr;
use crate::net::UnixStream;

/// The read half of a [`UnixStream`], borrowed from it by
/// [`UnixStream::split`].
#[derive(Debug)]
pub struct ReadHalf<'a>(&'a UnixStream);

/// The write half of a [`UnixStream`], borrowed from it by
/// [`UnixStream::split`].
///
/// Shutting it down shuts down the write direction of the stream.
#[derive(Debug)]
pub struct WriteHalf<'a>(&'a UnixStream);

/// The owned read half of a [`UnixStream`], created by
/// [`UnixStream::into_split`].
#[derive(Debug)]
pub struct OwnedReadHalf {
    inner: Arc<UnixStream>,
}

/// The owned write half of a [`UnixStream`], created by
/// [`UnixStream::into_split`].
///
/// Dropping it shuts down the write direction of the stream, unless
/// [`OwnedWriteHalf::forget`] drops it instead.
#[derive(Debug)]
pub struct OwnedWriteHalf {
    inner: Arc<UnixStream>,
    shutdown_on_drop: bool,
}

/// The error returned by [`OwnedReadHalf::reunite`] and
/// [`OwnedWriteHalf::reunite`] when the halves are not from the same
/// stream. It holds both halves.
#[derive(Debug)]
pub struct ReuniteError(pub OwnedReadHalf, pub OwnedWriteHalf);

impl std::fmt::Display for ReuniteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("tried to reunite halves that are not from the same socket")
    }
}

impl std::error::Error for ReuniteError {}

pub(crate) fn split(stream: &mut UnixStream) -> (ReadHalf<'_>, WriteHalf<'_>) {
    (ReadHalf(&*stream), WriteHalf(&*stream))
}

pub(crate) fn into_split(stream: Arc<UnixStream>) -> (OwnedReadHalf, OwnedWriteHalf) {
    (
        OwnedReadHalf {
            inner: Arc::clone(&stream),
        },
        OwnedWriteHalf {
            inner: stream,
            shutdown_on_drop: true,
        },
    )
}

fn reunite(read: OwnedReadHalf, write: OwnedWriteHalf) -> Result<UnixStream, ReuniteError> {
    if Arc::ptr_eq(&read.inner, &write.inner) {
        write.forget();
        #[expect(
            clippy::expect_used,
            reason = "the two halves hold the only two references, and the write half is gone"
        )]
        let stream = Arc::try_unwrap(read.inner).expect("the read half holds the last reference");
        Ok(stream)
    } else {
        Err(ReuniteError(read, write))
    }
}

/// The methods the read halves share, each the stream's own.
macro_rules! read_half {
    ($name:ident$(<$life:lifetime>)?, $stream:ident => $get:expr) => {
        impl$(<$life>)? $name$(<$life>)? {
            fn stream(&self) -> &UnixStream {
                let $stream = self;
                $get
            }

            /// Waits for any of the requested ready states.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
                self.stream().ready(interest).await
            }

            /// Waits for the stream to become readable.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn readable(&self) -> std::io::Result<()> {
                self.stream().readable().await
            }

            /// Tries to read data into `buf` without waiting.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.stream().try_read(buf)
            }

            /// Tries to read data into a `BufMut` without waiting.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn try_read_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
                self.stream().try_read_buf(buf)
            }

            /// Tries to read data into several buffers without waiting.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn try_read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> std::io::Result<usize> {
                self.stream().try_read_vectored(bufs)
            }

            /// Returns the address of the peer.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().peer_addr()
            }

            /// Returns the local address of the socket.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().local_addr()
            }
        }

        impl$(<$life>)? AsyncRead for $name$(<$life>)? {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.stream().poll_read_priv(cx, buf)
            }
        }

        impl$(<$life>)? AsRef<UnixStream> for $name$(<$life>)? {
            fn as_ref(&self) -> &UnixStream {
                self.stream()
            }
        }
    };
}

/// The methods the write halves share, each the stream's own.
macro_rules! write_half {
    ($name:ident$(<$life:lifetime>)?, $stream:ident => $get:expr) => {
        impl$(<$life>)? $name$(<$life>)? {
            fn stream(&self) -> &UnixStream {
                let $stream = self;
                $get
            }

            /// Waits for any of the requested ready states.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
                self.stream().ready(interest).await
            }

            /// Waits for the stream to become writable.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub async fn writable(&self) -> std::io::Result<()> {
                self.stream().writable().await
            }

            /// Tries to write `buf` without waiting.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn try_write(&self, buf: &[u8]) -> std::io::Result<usize> {
                self.stream().try_write(buf)
            }

            /// Tries to write several buffers without waiting.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn try_write_vectored(&self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
                self.stream().try_write_vectored(bufs)
            }

            /// Returns the address of the peer.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().peer_addr()
            }

            /// Returns the local address of the socket.
            ///
            /// # Errors
            ///
            /// Returns any error from the system.
            pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().local_addr()
            }
        }

        impl$(<$life>)? AsRef<UnixStream> for $name$(<$life>)? {
            fn as_ref(&self) -> &UnixStream {
                self.stream()
            }
        }
    };
}

read_half!(ReadHalf<'a>, half => half.0);
read_half!(OwnedReadHalf, half => &half.inner);
write_half!(WriteHalf<'a>, half => half.0);
write_half!(OwnedWriteHalf, half => &half.inner);

impl AsyncWrite for WriteHalf<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.poll_write_priv(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.0.poll_write_vectored_priv(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(self.0.shutdown_write())
    }
}

impl AsyncWrite for OwnedWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.poll_write_priv(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.poll_write_vectored_priv(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let shut = self.inner.shutdown_write();
        if shut.is_ok() {
            // Already shut down: dropping the half has nothing more to do.
            Pin::into_inner(self).shutdown_on_drop = false;
        }
        Poll::Ready(shut)
    }
}

impl OwnedReadHalf {
    /// Joins the two halves back into a [`UnixStream`].
    ///
    /// # Errors
    ///
    /// Returns a [`ReuniteError`] holding both halves if they are not from
    /// the same stream.
    pub fn reunite(self, other: OwnedWriteHalf) -> Result<UnixStream, ReuniteError> {
        reunite(self, other)
    }
}

impl OwnedWriteHalf {
    /// Joins the two halves back into a [`UnixStream`].
    ///
    /// # Errors
    ///
    /// Fails as [`OwnedReadHalf::reunite`] does.
    pub fn reunite(self, other: OwnedReadHalf) -> Result<UnixStream, ReuniteError> {
        reunite(other, self)
    }

    /// Drops the write half without shutting down the write direction of
    /// the stream, as dropping it otherwise would.
    pub fn forget(mut self) {
        self.shutdown_on_drop = false;
        drop(self);
    }
}

impl Drop for OwnedWriteHalf {
    fn drop(&mut self) {
        if self.shutdown_on_drop {
            let _ = self.inner.shutdown_write();
        }
    }
}

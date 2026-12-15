//! The halves of a [`TcpStream`]: borrowed ones, which hold a reference to
//! the stream, and owned ones, which share it.

use std::io::{IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};

use crate::net::TcpStream;

/// The read half of a [`TcpStream`], borrowed from it by
/// [`TcpStream::split`].
///
/// Reading from it reads from the stream.
#[derive(Debug)]
pub struct ReadHalf<'a>(&'a TcpStream);

/// The write half of a [`TcpStream`], borrowed from it by
/// [`TcpStream::split`].
///
/// Writing to it writes to the stream. Shutting it down shuts down writing
/// on the stream, which through Tor refuses later writes, as [`TcpStream`]
/// describes.
#[derive(Debug)]
pub struct WriteHalf<'a>(&'a TcpStream);

/// The owned read half of a [`TcpStream`], created by
/// [`TcpStream::into_split`].
///
/// Reading from it reads from the stream. [`OwnedReadHalf::reunite`] joins
/// it with its write half back into the stream.
#[derive(Debug)]
pub struct OwnedReadHalf {
    inner: Arc<TcpStream>,
}

/// The owned write half of a [`TcpStream`], created by
/// [`TcpStream::into_split`].
///
/// Writing to it writes to the stream. Dropping it shuts down writing on
/// the stream, unless [`OwnedWriteHalf::forget`] drops it instead. Through
/// Tor, a shutdown refuses later writes and still sends what was written,
/// as [`TcpStream`] describes.
#[derive(Debug)]
pub struct OwnedWriteHalf {
    inner: Arc<TcpStream>,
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

pub(crate) fn split(stream: &mut TcpStream) -> (ReadHalf<'_>, WriteHalf<'_>) {
    (ReadHalf(&*stream), WriteHalf(&*stream))
}

pub(crate) fn into_split(stream: Arc<TcpStream>) -> (OwnedReadHalf, OwnedWriteHalf) {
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

fn reunite(read: OwnedReadHalf, write: OwnedWriteHalf) -> Result<TcpStream, ReuniteError> {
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
            fn stream(&self) -> &TcpStream {
                let $stream = self;
                $get
            }

            /// Polls to read data without removing it from the queue, as
            /// [`TcpStream::poll_peek`] does.
            pub fn poll_peek(
                &mut self,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<usize>> {
                self.stream().poll_peek(cx, buf)
            }

            /// Reads data without removing it from the queue, as
            /// [`TcpStream::peek`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::peek`] does.
            pub async fn peek(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.stream().peek(buf).await
            }

            /// Waits for any of the requested ready states, as
            /// [`TcpStream::ready`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::ready`] does.
            pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
                self.stream().ready(interest).await
            }

            /// Waits for the stream to become readable.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::readable`] does.
            pub async fn readable(&self) -> std::io::Result<()> {
                self.stream().readable().await
            }

            /// Tries to read data into `buf` without waiting.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::try_read`] does.
            pub fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.stream().try_read(buf)
            }

            /// Tries to read data into several buffers without waiting.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::try_read`] does.
            pub fn try_read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> std::io::Result<usize> {
                self.stream().try_read_vectored(bufs)
            }

            /// Tries to read data into a `BufMut` without waiting.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::try_read`] does.
            pub fn try_read_buf<B: BufMut>(&self, buf: &mut B) -> std::io::Result<usize> {
                self.stream().try_read_buf(buf)
            }

            /// Returns the remote address, as [`TcpStream::peer_addr`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::peer_addr`] does.
            pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().peer_addr()
            }

            /// Returns the local address, as [`TcpStream::local_addr`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::local_addr`] does.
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

        impl$(<$life>)? AsRef<TcpStream> for $name$(<$life>)? {
            fn as_ref(&self) -> &TcpStream {
                self.stream()
            }
        }
    };
}

/// The methods the write halves share, each the stream's own.
macro_rules! write_half {
    ($name:ident$(<$life:lifetime>)?, $stream:ident => $get:expr) => {
        impl$(<$life>)? $name$(<$life>)? {
            fn stream(&self) -> &TcpStream {
                let $stream = self;
                $get
            }

            /// Waits for any of the requested ready states, as
            /// [`TcpStream::ready`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::ready`] does.
            pub async fn ready(&self, interest: Interest) -> std::io::Result<Ready> {
                self.stream().ready(interest).await
            }

            /// Waits for the stream to become writable.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::writable`] does.
            pub async fn writable(&self) -> std::io::Result<()> {
                self.stream().writable().await
            }

            /// Tries to write `buf` without waiting.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::try_write`] does.
            pub fn try_write(&self, buf: &[u8]) -> std::io::Result<usize> {
                self.stream().try_write(buf)
            }

            /// Tries to write several buffers without waiting.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::try_write`] does.
            pub fn try_write_vectored(&self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
                self.stream().try_write_vectored(bufs)
            }

            /// Returns the remote address, as [`TcpStream::peer_addr`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::peer_addr`] does.
            pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().peer_addr()
            }

            /// Returns the local address, as [`TcpStream::local_addr`] does.
            ///
            /// # Errors
            ///
            /// Fails as [`TcpStream::local_addr`] does.
            pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
                self.stream().local_addr()
            }
        }

        impl$(<$life>)? AsRef<TcpStream> for $name$(<$life>)? {
            fn as_ref(&self) -> &TcpStream {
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
        self.0.is_write_vectored_priv()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.poll_flush_priv(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.poll_shutdown_priv(cx)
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
        self.inner.is_write_vectored_priv()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner.poll_flush_priv(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let shut = self.inner.poll_shutdown_priv(cx);
        if let Poll::Ready(Ok(())) = shut {
            // Already shut down: dropping the half has nothing more to do.
            Pin::into_inner(self).shutdown_on_drop = false;
        }
        shut
    }
}

impl OwnedReadHalf {
    /// Joins the two halves back into a [`TcpStream`].
    ///
    /// # Errors
    ///
    /// Returns a [`ReuniteError`] holding both halves if they are not from
    /// the same stream.
    pub fn reunite(self, other: OwnedWriteHalf) -> Result<TcpStream, ReuniteError> {
        reunite(self, other)
    }
}

impl OwnedWriteHalf {
    /// Joins the two halves back into a [`TcpStream`].
    ///
    /// # Errors
    ///
    /// Fails as [`OwnedReadHalf::reunite`] does.
    pub fn reunite(self, other: OwnedReadHalf) -> Result<TcpStream, ReuniteError> {
        reunite(other, self)
    }

    /// Drops the write half without shutting down writing on the stream, as
    /// dropping it otherwise would.
    pub fn forget(mut self) {
        self.shutdown_on_drop = false;
        drop(self);
    }
}

impl Drop for OwnedWriteHalf {
    fn drop(&mut self) {
        if self.shutdown_on_drop {
            self.inner.shutdown_write_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    fn through_tor() -> (TcpStream, tokio::io::DuplexStream) {
        let (near, far) = tokio::io::duplex(64);
        (TcpStream::tor(crate::Stream::new(near)), far)
    }

    #[tokio::test]
    async fn the_halves_of_a_stream_through_tor_read_write_and_reunite() {
        let (mut stream, mut far) = through_tor();
        {
            let (mut read, mut write) = stream.split();
            let held: &TcpStream = read.as_ref();
            assert!(std::ptr::eq(held, write.as_ref()));
            write.write_all(b"ask").await.unwrap();
            far.write_all(b"answer").await.unwrap();
            let mut answer = [0; 6];
            read.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"answer");
        }
        let (read, write) = stream.into_split();
        assert!(std::ptr::eq(read.as_ref(), write.as_ref()));
        let (other, _far) = through_tor();
        let (other_read, other_write) = other.into_split();
        let ReuniteError(read, other_write) = read.reunite(other_write).unwrap_err();
        drop((other_read, other_write));
        let mut stream = write.reunite(read).unwrap();
        // Reuniting shut nothing down.
        stream.write_all(b"more").await.unwrap();
        let mut said = [0; 7];
        far.read_exact(&mut said).await.unwrap();
        assert_eq!(&said, b"askmore");
    }

    #[tokio::test]
    async fn dropping_the_owned_write_half_shuts_writing_down_unless_it_is_forgotten() {
        let (stream, mut far) = through_tor();
        let (read, mut write) = stream.into_split();
        write.write_all(b"last").await.unwrap();
        drop(write);
        let mut said = [0; 4];
        far.read_exact(&mut said).await.unwrap();
        assert_eq!(&said, b"last");
        let stream = read.as_ref();
        assert_eq!(
            stream.try_write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        // The far end is told nothing until the last handle goes.
        far.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        let mut read = read;
        read.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");

        let (stream, _far) = through_tor();
        let (read, write) = stream.into_split();
        write.forget();
        assert_eq!(read.as_ref().try_write(b"more").unwrap(), 4);
    }
}

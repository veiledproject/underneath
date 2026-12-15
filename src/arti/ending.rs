//! Ends Arti's streams the way a TCP stream ends: when the far side closes
//! a stream without giving a reason, that is the end of the stream, not a
//! failure.
//!
//! Tor closes a stream with an END message that carries a reason. An exit
//! relay that closes a stream normally sends DONE, which Arti reads as the
//! end of the stream. Arti itself never says why: every stream it closes,
//! whether for an onion service or a client, ends with MISC so that the
//! reason reveals nothing, and at the other end Arti reads that MISC as a
//! failure. C Tor treats any reason as the end of an open stream, as a TCP
//! stream does, so this crate reads MISC the same way. As a result, when
//! two programs built on this crate talk over a stream, each sees the
//! other close it, and the end of a stream from any onion service run by
//! Arti is not an error. The other reasons remain failures: a reset is
//! still a reset.
//!
//! The cost: a far side that ends a stream with MISC because something went
//! wrong, and had no better reason to give, is read as having closed it
//! normally. The data read so far may then be cut short without an error,
//! as it may by an exit relay that sends DONE early. A protocol that
//! must know it has received everything has to state the length, or mark
//! the end of what it sends itself.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::stream::Stream;

/// Wraps Arti's stream `stream` as this crate's `Stream`.
pub(super) fn stream(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Stream {
    Stream::new(Ending {
        stream,
        ended: false,
    })
}

/// An Arti stream on which an end without a reason reads as the end.
struct Ending<S> {
    stream: S,
    /// Whether the far side ended the stream; every later read returns EOF.
    ended: bool,
}

/// Returns whether `error` is the far side ending the stream with no
/// reason.
fn ended_without_reason(error: &io::Error) -> bool {
    use tor_cell::relaycell::msg::EndReason;
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<tor_proto::Error>())
        .is_some_and(|inner| {
            matches!(inner, tor_proto::Error::EndReceived(reason) if *reason == EndReason::MISC)
        })
}

impl<S: AsyncRead + Unpin> AsyncRead for Ending<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.stream).poll_read(cx, buffer) {
            Poll::Ready(Err(error)) if ended_without_reason(&error) => {
                self.ended = true;
                Poll::Ready(Ok(()))
            }
            polled => polled,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ending<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    /// A stream that yields `data`, then ends as Arti does with `reason`.
    struct Ended {
        data: Vec<u8>,
        reason: tor_cell::relaycell::msg::EndReason,
    }

    impl AsyncRead for Ended {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.data.is_empty() {
                return Poll::Ready(Err(io::Error::other(tor_proto::Error::EndReceived(
                    self.reason,
                ))));
            }
            buffer.put_slice(&std::mem::take(&mut self.data));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Ended {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn an_end_without_a_reason_is_the_end_of_the_stream() {
        use tor_cell::relaycell::msg::EndReason;
        let mut quiet = stream(Ended {
            data: b"hello".to_vec(),
            reason: EndReason::MISC,
        });
        let mut read = Vec::new();
        quiet.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"hello");
        assert_eq!(quiet.read(&mut [0; 8]).await.unwrap(), 0);
        // A reset is still a failure.
        let mut reset = stream(Ended {
            data: b"hello".to_vec(),
            reason: EndReason::CONNRESET,
        });
        let mut read = Vec::new();
        assert!(reset.read_to_end(&mut read).await.is_err());
        assert_eq!(read, b"hello");
    }
}

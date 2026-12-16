//! The traits and types for reading from and writing to streams: the async
//! stream traits and their helpers, the readiness types, the buffers of
//! vectored reads and writes, and the traits, errors and results of
//! `std::io` for the blocking types; and [`system_socket`], which hands a
//! stream through Tor to code that needs a socket of the system's own.
//!
//! The async traits and types are the shared async I/O vocabulary of the
//! ecosystem, tokio's own, re-exported so a program needs nothing else.
//! They are plain traits and values that reach nothing. A library built on
//! them, such as tokio-rustls, takes the crate's streams unchanged. Hyper 1
//! has I/O traits of its own, which `hyper_util::rt::TokioIo` adapts a
//! stream to.
//!
//! `BufReader`, `BufWriter`, `BufStream` and `split` are the async ones,
//! for the types in [`net`](crate::net). Blocking code, with the types in
//! [`blocking`](crate::net::blocking), takes `std::io::BufReader` and
//! `std::io::BufWriter` with the [`BufRead`], [`Read`] and [`Write`]
//! traits re-exported here.

/// A buffer that grows as it is written to, such as `Vec<u8>`, filled by
/// the `try_read_buf` methods.
pub use bytes::BufMut;
pub use std::io::{BufRead, Error, ErrorKind, IoSlice, IoSliceMut, Read, Result, Write};
pub use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    BufStream, BufWriter, ReadBuf, ReadHalf, WriteHalf, copy, copy_bidirectional, split,
};
/// Readiness interests and states, which `ready` and `try_io` take and
/// return.
pub use tokio::io::{Interest, Ready};

pub use crate::direct::SystemSocket;

/// Turns `stream` into a socket of the system's own, for code that needs a
/// descriptor or a handle rather than a Rust type: OpenSSL's
/// `SSL_set_fd`, Python's `ssl` and `selectors`, Go's netpoller, or
/// `SwiftNIO`.
///
/// What is written to the returned socket is carried to `stream`, and
/// what `stream` reads comes out of it, by a task on the crate's runtime.
/// The socket is blocking, as the system makes it, and its owner may make
/// it non-blocking.
///
/// A stream through Tor cannot pass on a half-close: when the application
/// shuts down the writing side of its socket, the far end is told nothing.
/// The task therefore ends, and drops `stream`, once the application's
/// socket is closed in full, whatever the far end does. On Unix the
/// application may shut down its writing side and still read the answer.
/// On Windows the crate cannot tell that shutdown from a close, so the end
/// of what the application writes ends the stream. When the far end ends
/// the stream, the application reads the end of its socket.
///
/// A failure of `stream` after this call reaches the application only as
/// its socket closing: the task ends, and the application reads the end of
/// the socket or gets an error from its next write. On Unix, a write to a
/// socket whose other end is closed raises `SIGPIPE`, which ends a process
/// that neither ignores nor handles it. Rust programs ignore it from the
/// start, and so do most hosts that use sockets; a host written in C that
/// takes this socket should ignore it too.
///
/// On Unix it is one end of a socket pair, which has no address and
/// reaches nothing else. Windows has no socket pair, so there it is a
/// connection on loopback: a listener on `127.0.0.1`, at a port the system
/// picks, lives only until its one connection is accepted, and that
/// connection is checked to be its own. Either way the stream is
/// carried between two ends of the application's own process, so it is
/// no exposure, and no setting of the gate refuses it.
///
/// # Errors
///
/// Fails if the system cannot make the socket, if the crate's runtime
/// cannot start, and on Windows if another connection reached its port
/// first.
pub fn system_socket(stream: crate::net::TcpStream) -> Result<SystemSocket> {
    let runtime = crate::runtime::own()?;
    let (theirs, ours, watch) = {
        let _entered = runtime.enter();
        crate::direct::system_socket_pair()?
    };
    runtime.spawn(carry(stream, ours, watch));
    Ok(theirs)
}

/// The most the carrying task reads at once, each way.
const CHUNK: usize = 16 * 1024;

/// Why one direction of the carrying task ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The application's end can no longer be written to.
    Application,
    /// The stream ended or failed; the application was told.
    Stream,
}

/// Carries `stream` to and from `ours`, the crate's end of a system
/// socket, until the application's end is closed.
///
/// A copy between two sockets waits for both directions to end. That would
/// never happen here when the far end stays silent, since the shutdown of
/// a stream through Tor tells the far end nothing, and the task and the
/// stream would stay open for good. So the task ends once the application's
/// end is closed in full. On Unix that is when the application's input has
/// ended and the crate's end can no longer be written to; after a
/// half-close alone, the far end's answer still reaches the application. A
/// connection on loopback on Windows cannot tell a half-close from a close,
/// so there the end of the application's input ends the task.
async fn carry<S>(stream: S, ours: crate::direct::SystemEnd, watch: crate::direct::SystemWatch)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_stream, mut to_stream) = split(stream);
    let ours = &ours;
    let up = async {
        let mut buffer = vec![0; CHUNK];
        while let Ok(read @ 1..) = read_from(ours, &mut buffer).await {
            if to_stream.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
        // A direct stream passes the end on; a stream through Tor cannot.
        let _ = to_stream.shutdown().await;
    };
    let down = async {
        let mut buffer = vec![0; CHUNK];
        loop {
            let got = {
                let reading = std::pin::pin!(from_stream.read(&mut buffer));
                let closing = std::pin::pin!(closed(&watch));
                first(reading, closing).await
            };
            match got {
                Some(Ok(read @ 1..)) => {
                    if write_to(ours, &buffer[..read]).await.is_err() {
                        return Ended::Application;
                    }
                }
                Some(_) => {
                    // The application reads the end of its socket.
                    let _ = crate::direct::shutdown_write_half(ours);
                    return Ended::Stream;
                }
                None => return Ended::Application,
            }
        }
    };
    let mut up = std::pin::pin!(up);
    let mut down = std::pin::pin!(down);
    let mut up_done = false;
    let mut down_done = None;
    std::future::poll_fn(|context| {
        if !up_done {
            up_done = up.as_mut().poll(context).is_ready();
        }
        if down_done.is_none()
            && let std::task::Poll::Ready(ended) = down.as_mut().poll(context)
        {
            down_done = Some(ended);
        }
        let done = if cfg!(unix) {
            up_done && down_done.is_some()
        } else {
            up_done || down_done == Some(Ended::Application)
        };
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

/// Waits for `first` or `second`, whichever finishes first, and returns
/// what `first` gave, or `None` if `second` finished.
async fn first<T>(
    mut first: std::pin::Pin<&mut impl Future<Output = T>>,
    mut second: std::pin::Pin<&mut impl Future<Output = ()>>,
) -> Option<T> {
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(value) = first.as_mut().poll(context) {
            return std::task::Poll::Ready(Some(value));
        }
        second.as_mut().poll(context).map(|()| None)
    })
    .await
}

/// Reads what the application wrote to its end.
async fn read_from(ours: &crate::direct::SystemEnd, buffer: &mut [u8]) -> Result<usize> {
    loop {
        ours.readable().await?;
        match ours.try_read(buffer) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            other => return other,
        }
    }
}

/// Writes all of `bytes` to the application's end.
async fn write_to(ours: &crate::direct::SystemEnd, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        ours.writable().await?;
        match ours.try_write(bytes) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Returns once the application's end is closed for reading, so the
/// crate's end can no longer be written to.
///
/// Waits, on the second handle, for the crate's end to report its writing
/// side closed, without writing. Writable readiness alone is cleared
/// before the next wait, so the wait sleeps until the socket's state
/// changes rather than spin. The handle is registered on its own, so
/// clearing its readiness never keeps a write on the first one waiting.
#[cfg(unix)]
async fn closed(watch: &crate::direct::SystemWatch) {
    loop {
        match watch.ready(Interest::WRITABLE).await {
            Ok(ready) if !ready.is_write_closed() => {
                let _ = watch.try_io(Interest::WRITABLE, || {
                    Err::<(), Error>(ErrorKind::WouldBlock.into())
                });
            }
            _ => return,
        }
    }
}

/// Never returns: a connection on loopback cannot tell a half-close from a
/// close, so the end of the application's input stands for both.
#[cfg(not(unix))]
async fn closed(_watch: &crate::direct::SystemWatch) {
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadBuf};

    /// How long the far end waits for the stream to end.
    const BOUND: Duration = Duration::from_secs(10);

    /// Stands in for a stream through Tor, whose shutdown tells the far end
    /// nothing: the far end hears of the end only when the stream is
    /// dropped.
    struct Unshut(DuplexStream);

    impl tokio::io::AsyncRead for Unshut {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(context, buffer)
        }
    }

    impl tokio::io::AsyncWrite for Unshut {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(context, bytes)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(context)
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Starts carrying a stream whose far end is the returned duplex half,
    /// and returns the application's socket with it.
    fn carried() -> (
        super::SystemSocket,
        DuplexStream,
        tokio::task::JoinHandle<()>,
    ) {
        let (theirs, ours, watch) = crate::direct::system_socket_pair().unwrap();
        let (near, far) = tokio::io::duplex(1024);
        let task = tokio::spawn(super::carry(Unshut(near), ours, watch));
        (theirs, far, task)
    }

    /// Reads until the far end sees the stream end, within the bound.
    async fn ends(far: &mut DuplexStream, task: tokio::task::JoinHandle<()>) {
        let mut byte = [0; 1];
        let read = tokio::time::timeout(BOUND, far.read(&mut byte))
            .await
            .expect("the stream was not dropped")
            .unwrap();
        assert_eq!(read, 0);
        tokio::time::timeout(BOUND, task).await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_socket_ends_the_stream_while_the_far_end_is_silent() {
        let (theirs, mut far, task) = carried();
        drop(theirs);
        ends(&mut far, task).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_socket_closed_after_writing_ends_the_stream() {
        let (theirs, mut far, task) = carried();
        tokio::task::spawn_blocking(move || {
            let mut theirs = theirs;
            theirs.write_all(b"last words").unwrap();
        })
        .await
        .unwrap();
        let mut heard = [0; 10];
        far.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"last words");
        ends(&mut far, task).await;
    }

    /// On Unix a half-close keeps the stream for the answer, and the close
    /// that follows ends it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_half_close_the_answer_arrives_and_the_close_ends_the_stream() {
        let (theirs, mut far, task) = carried();
        let theirs = tokio::task::spawn_blocking(move || {
            let mut theirs = theirs;
            theirs.write_all(b"ask").unwrap();
            theirs.shutdown(std::net::Shutdown::Write).unwrap();
            theirs
        })
        .await
        .unwrap();
        let mut asked = [0; 3];
        far.read_exact(&mut asked).await.unwrap();
        assert_eq!(&asked, b"ask");
        // The half-close alone does not end the stream.
        let mut byte = [0; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), far.read(&mut byte))
                .await
                .is_err()
        );
        assert!(!task.is_finished());
        far.write_all(b"answer").await.unwrap();
        let answer = tokio::task::spawn_blocking(move || {
            let mut theirs = theirs.into_inner();
            theirs.set_read_timeout(Some(BOUND)).unwrap();
            let mut answer = [0; 6];
            theirs.read_exact(&mut answer).unwrap();
            drop(theirs);
            answer
        })
        .await
        .unwrap();
        assert_eq!(&answer, b"answer");
        ends(&mut far, task).await;
    }

    /// The far end's own end reaches the application, and the application's
    /// close then ends the task.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_far_end_closing_reaches_the_application() {
        let (theirs, far, task) = carried();
        drop(far);
        let read = tokio::task::spawn_blocking(move || {
            let mut theirs = theirs.into_inner();
            theirs.set_read_timeout(Some(BOUND)).unwrap();
            let mut byte = [0; 1];
            theirs.read(&mut byte).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(read, 0);
        tokio::time::timeout(BOUND, task).await.unwrap().unwrap();
    }

    /// More than the socket holds reaches the application, as it reads.
    #[tokio::test(flavor = "multi_thread")]
    async fn more_than_the_socket_holds_reaches_the_application() {
        const SIZE: usize = 4 << 20;
        let (theirs, mut far, task) = carried();
        let reading = tokio::task::spawn_blocking(move || {
            let mut theirs = theirs.into_inner();
            theirs.set_read_timeout(Some(BOUND)).unwrap();
            let mut got = vec![0; SIZE];
            theirs.read_exact(&mut got).unwrap();
            got
        });
        let sent: Vec<u8> = (0..=u8::MAX).cycle().take(SIZE).collect();
        far.write_all(&sent).await.unwrap();
        assert!(reading.await.unwrap() == sent);
        ends(&mut far, task).await;
    }
}

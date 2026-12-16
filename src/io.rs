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
/// what `stream` reads comes out of it, by a task on the crate's runtime,
/// until both ends are closed; each side's end is passed on as a
/// shutdown of the other. The socket is blocking, as the system makes
/// it, and its owner may make it non-blocking.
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
    let (theirs, mut ours) = {
        let _entered = runtime.enter();
        crate::direct::system_socket_pair()?
    };
    let mut stream = stream;
    runtime.spawn(async move {
        // Ends when both directions have ended, or either fails; the
        // stream and the crate's end are closed then, and the application
        // sees its end closed.
        let _ = copy_bidirectional(&mut stream, &mut ours).await;
    });
    Ok(theirs)
}

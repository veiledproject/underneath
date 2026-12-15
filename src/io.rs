//! The traits and types for reading from and writing to streams: the async
//! stream traits and their helpers, the readiness types, the buffers of
//! vectored reads and writes, and the traits, errors and results of
//! `std::io` for the blocking types.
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

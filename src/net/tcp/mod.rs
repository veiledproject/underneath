//! The halves a [`TcpStream`](super::TcpStream) splits into.

mod split;
pub(crate) mod stream;

pub use split::{OwnedReadHalf, OwnedWriteHalf, ReadHalf, ReuniteError, WriteHalf};

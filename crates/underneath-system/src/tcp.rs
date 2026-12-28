//! What the system knows of a TCP connection's other end: whether it still
//! answers.

use crate::calls::{Calls, Handle, System};

/// Whether the other end of a connection has yet to acknowledge something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Awaiting {
    /// Everything sent was acknowledged.
    Nothing,
    /// Something sent was not. The number changes whenever anything arrives
    /// from the other end, an acknowledgement included, and means nothing
    /// else.
    Answer(u64),
}

/// Returns whether the other end of the connected TCP socket `socket` has yet
/// to acknowledge something sent, or `None` where the system does not say.
#[cfg(unix)]
pub fn awaiting(socket: &impl std::os::fd::AsFd) -> Option<Awaiting> {
    use std::os::fd::AsRawFd as _;
    awaiting_with(&System, socket.as_fd().as_raw_fd())
}

/// Returns whether the other end of the connected TCP socket `socket` has yet
/// to acknowledge something sent, or `None` where the system does not say.
#[cfg(windows)]
pub fn awaiting(socket: &impl std::os::windows::io::AsSocket) -> Option<Awaiting> {
    use std::os::windows::io::AsRawSocket as _;
    let socket = usize::try_from(socket.as_socket().as_raw_socket()).ok()?;
    awaiting_with(&System, socket)
}

pub(crate) fn awaiting_with(calls: &impl Calls, socket: Handle) -> Option<Awaiting> {
    let connection = calls.connection(socket);
    // A system older than a field writes less than the whole structure.
    if connection.status != 0 || connection.written < connection.needed {
        return None;
    }
    Some(if connection.unacknowledged == 0 {
        Awaiting::Nothing
    } else {
        Awaiting::Answer(connection.arrived)
    })
}

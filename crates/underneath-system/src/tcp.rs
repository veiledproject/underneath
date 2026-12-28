//! What the system knows of a TCP connection's other end: whether it still
//! answers, and how far away it is.

use std::time::Duration;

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

/// What the system knows of a connected TCP socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Connection {
    /// Whether the other end has yet to acknowledge something.
    pub awaiting: Awaiting,
    /// How long data takes to the other end and back, as the system measured
    /// it lately; `None` if it has not, or gives a time that cannot be.
    pub round_trip: Option<Duration>,
}

/// The longest round trip taken for one. A connection fails long before.
const LONGEST: Duration = Duration::from_mins(5);

/// Returns what the system knows of the connected TCP socket `socket`, or
/// `None` where it does not say.
#[cfg(unix)]
pub fn connection(socket: &impl std::os::fd::AsFd) -> Option<Connection> {
    use std::os::fd::AsRawFd as _;
    connection_with(&System, socket.as_fd().as_raw_fd())
}

/// Returns what the system knows of the connected TCP socket `socket`, or
/// `None` where it does not say.
#[cfg(windows)]
pub fn connection(socket: &impl std::os::windows::io::AsSocket) -> Option<Connection> {
    use std::os::windows::io::AsRawSocket as _;
    let socket = usize::try_from(socket.as_socket().as_raw_socket()).ok()?;
    connection_with(&System, socket)
}

pub(crate) fn connection_with(calls: &impl Calls, socket: Handle) -> Option<Connection> {
    let told = calls.connection(socket);
    // A system older than a field writes less than the whole structure.
    if told.status != 0 || told.written < told.needed {
        return None;
    }
    let round_trip = Duration::from_micros(told.round_trip);
    Some(Connection {
        awaiting: if told.unacknowledged == 0 {
            Awaiting::Nothing
        } else {
            Awaiting::Answer(told.arrived)
        },
        round_trip: (!round_trip.is_zero() && round_trip <= LONGEST).then_some(round_trip),
    })
}

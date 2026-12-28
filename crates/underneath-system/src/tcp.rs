//! What the system knows of a TCP connection's other end: whether it still
//! answers, how far away it is, and when the system sends to it again.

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
    /// How the system sends again what is not acknowledged; `None` if it does
    /// not say, or gives a time that cannot be.
    pub resending: Option<Resending>,
}

/// How the system sends again what the other end has not acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Resending {
    /// How many times it has. The number means nothing but by its change.
    pub times: u64,
    /// How long it waits after one time before the next, which grows with
    /// each.
    pub after: Duration,
}

impl Resending {
    /// Returns one with these values.
    pub fn new(times: u64, after: Duration) -> Self {
        Self { times, after }
    }
}

/// The longest round trip or pause taken for one. A connection fails long
/// before.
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
    let possible = |microseconds| {
        let taken = Duration::from_micros(microseconds);
        (!taken.is_zero() && taken <= LONGEST).then_some(taken)
    };
    Some(Connection {
        awaiting: if told.unacknowledged == 0 {
            Awaiting::Nothing
        } else {
            Awaiting::Answer(told.arrived)
        },
        round_trip: possible(told.round_trip),
        resending: possible(told.resent_after).map(|after| Resending {
            times: told.resent,
            after,
        }),
    })
}

/// The bounds of what [`limit_resending`] takes, which are those of Linux.
const SHORTEST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(120);

/// Has the system wait at most `pause` before it sends again what the other end
/// of the connected TCP socket `socket` has not acknowledged, and returns
/// whether it will. Only Linux can, from version 6.15 on. A `pause` below one
/// second or above two minutes is refused.
#[cfg(unix)]
pub fn limit_resending(socket: &impl std::os::fd::AsFd, pause: Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    limit_resending_with(&System, socket.as_fd().as_raw_fd(), pause)
}

/// Returns `false`: only Linux can limit the pause.
#[cfg(windows)]
pub fn limit_resending(socket: &impl std::os::windows::io::AsSocket, pause: Duration) -> bool {
    use std::os::windows::io::AsRawSocket as _;
    let socket = socket.as_socket().as_raw_socket();
    usize::try_from(socket).is_ok_and(|socket| limit_resending_with(&System, socket, pause))
}

pub(crate) fn limit_resending_with(calls: &impl Calls, socket: Handle, pause: Duration) -> bool {
    if !(SHORTEST_PAUSE..=LONGEST_PAUSE).contains(&pause) {
        return false;
    }
    let Ok(milliseconds) = i32::try_from(pause.as_millis()) else {
        return false;
    };
    calls.limit_resending(socket, milliseconds) == 0
}

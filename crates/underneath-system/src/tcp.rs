//! What the system knows of a TCP connection's other end: whether it still
//! answers, how far away it is, and when the system sends to it again.

use std::time::Duration;

use crate::calls::{Calls, Handle, System};

/// Whether something sent on a connection still waits for its other end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Awaiting {
    /// Everything written was acknowledged, as far as the system tells: Windows
    /// does not count what it has yet to send.
    Nothing,
    /// Something written is not acknowledged, or not sent yet where the system
    /// tells that.
    ///
    /// The number changes as anything arrives from the other end, and means
    /// nothing else. On Windows, which does not count acknowledgements, it
    /// changes with those that give a new round trip.
    Answer(u64),
}

/// What the system knows of a connected TCP socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Connection {
    /// Whether something sent still waits for the other end.
    pub awaiting: Awaiting,
    /// How long data takes to the other end and back.
    ///
    /// It is as the system measured it lately; `None` if it has not, or gives a
    /// time that cannot be.
    pub round_trip: Option<Duration>,
    /// How the system sends again what is not acknowledged.
    ///
    /// `None` if it does not say, or gives a time that cannot be.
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

/// Returns whether the system answered in full. One older than a field writes
/// less than the whole structure, and none can have written more than there was
/// room for.
pub(crate) fn is_whole(told: &crate::calls::Connection) -> bool {
    told.status == 0 && (told.needed..=told.room).contains(&told.written)
}

pub(crate) fn connection_with(calls: &impl Calls, socket: Handle) -> Option<Connection> {
    let told = calls.connection(socket);
    if !is_whole(&told) {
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

/// The bounds of what [`limit_resending`] and [`keep_resending`] take, which
/// are those of Linux for the first.
const SHORTEST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(120);

/// Limits how long the system waits before it sends again what the other end
/// of the connected TCP socket `socket` has not acknowledged.
///
/// Returns whether it will wait at most `pause`. Only Linux can, from version
/// 6.15 on. A `pause` below one second or above two minutes is refused.
#[cfg(unix)]
pub fn limit_resending(socket: &impl std::os::fd::AsFd, pause: Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    limit_resending_with(&System, socket.as_fd().as_raw_fd(), pause)
}

/// Returns `false`, since only Linux can limit the pause.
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

/// Has the system send again for `time` what the other end of the connected
/// TCP socket `socket` has not acknowledged, before it gives the connection up.
///
/// Returns whether the system takes that. Only Windows is told, which otherwise gives up
/// after about twenty seconds. A `time` below one second or above two minutes
/// is refused, and part of a second is left out.
#[cfg(windows)]
pub fn keep_resending(socket: &impl std::os::windows::io::AsSocket, time: Duration) -> bool {
    use std::os::windows::io::AsRawSocket as _;
    let socket = socket.as_socket().as_raw_socket();
    usize::try_from(socket).is_ok_and(|socket| keep_resending_with(&System, socket, time))
}

/// Returns `false`, since only Windows is told.
#[cfg(unix)]
pub fn keep_resending(socket: &impl std::os::fd::AsFd, time: Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    keep_resending_with(&System, socket.as_fd().as_raw_fd(), time)
}

pub(crate) fn keep_resending_with(calls: &impl Calls, socket: Handle, time: Duration) -> bool {
    if !(SHORTEST_PAUSE..=LONGEST_PAUSE).contains(&time) {
        return false;
    }
    let Ok(seconds) = i32::try_from(time.as_secs()) else {
        return false;
    };
    calls.keep_resending(socket, seconds) == 0
}

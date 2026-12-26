//! A stream through Tor, read and written like any other async stream.

use std::future::Future as _;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{Error, ErrorKind};

/// The stream underneath: Arti's, which this crate does not name in its
/// interface.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A stream to a destination through a Tor circuit.
///
/// This is a handle, and a `TcpStream` and each of its halves hold one.
/// The stream ends when the last handle is dropped.
///
/// Data is sent as it is written, as on any TCP stream. Arti holds written
/// data until it is flushed, so each write also flushes. A flush that
/// cannot finish at once is continued by a task of the stream's own, on the
/// crate's own runtime, whether or not the stream is called again or
/// dropped, and whichever runtime the application uses it from. Once the
/// last handle is dropped, that task continues for at most [`LINGER`], and
/// then the stream is ended, leaving unsent whatever the far end did not
/// accept.
///
/// Arti keeps one waker for a flush in progress and one for a read, each
/// from the latest poll. The stream is polled from several places (the
/// reading side, the writing side and that task) and by several callers on
/// one side, so Arti is only ever given the stream's own waker, which wakes
/// everyone waiting. No caller can steal another's wake-up, and a call that
/// does not wait registers nothing.
pub(crate) struct Stream(Arc<Core>, u64);

/// How long a flush continues after the last handle on its stream is
/// dropped, before the stream is ended with the rest unsent.
///
/// Otherwise a far end that accepts nothing could hold the stream, its
/// task and its place on the circuit for as long as it liked after the
/// application had let go. At most one cell is held unsent, which a working
/// circuit accepts in far less time; thirty seconds is within the range
/// that TCP stacks and servers linger on a connection they have closed.
const LINGER: Duration = Duration::from_secs(30);

/// Whether the connection of a stream returned before it was confirmed was
/// made: nothing until that is known, and then its outcome for good.
#[derive(Default)]
pub(crate) struct Opening(std::sync::OnceLock<Result<(), ErrorKind>>);

impl Opening {
    /// Records the outcome. The first one stands.
    pub(crate) fn settle(&self, outcome: Result<(), ErrorKind>) {
        let _ = self.0.set(outcome);
    }

    /// Returns the outcome, once it is known.
    pub(crate) fn outcome(&self) -> Option<Result<(), ErrorKind>> {
        self.0.get().copied()
    }
}

struct Core {
    state: Mutex<State>,
    /// The tasks waiting on the stream.
    waiting: Arc<Waiting>,
    /// The single waker Arti is polled with, which wakes all of `waiting`.
    waker: Waker,
    /// The runtime that continues the stream's flushes: the crate's own.
    runtime: Option<tokio::runtime::Handle>,
    /// The address the stream was opened to, if it was opened to one.
    peer: std::sync::OnceLock<std::net::SocketAddr>,
    /// The identifier of the client circuit a stream accepted on an onion
    /// address came on.
    circuit: std::sync::OnceLock<[u8; 8]>,
    /// The circuit of a stream through an exit relay, for more streams
    /// through the same exit.
    exit: std::sync::OnceLock<crate::arti::Exit>,
    /// Whether the connection was made, for a stream returned before that
    /// was known. Any other was made before it was returned.
    opening: std::sync::OnceLock<Arc<Opening>>,
    /// The number of handles on the stream. The task that continues a flush
    /// also holds the stream, but is not counted.
    handles: AtomicUsize,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a fact of its own, and none follows from another"
)]
struct State {
    io: Box<dyn Io>,
    /// Whether written data may still be held unflushed.
    unflushed: bool,
    /// Whether a task is continuing the flush.
    driven: bool,
    /// The error a flush continued by that task failed with, reported by
    /// the next call that writes.
    failure: Option<std::io::Error>,
    /// Whether writing was shut down, so nothing more is accepted.
    shut: bool,
    /// Data read ahead but not yet consumed, used to report the stream as
    /// readable or to be peeked at: `ahead[taken..read]`.
    ahead: Vec<u8>,
    taken: usize,
    read: usize,
    /// Whether the stream yields nothing more: the far end has ended it, or
    /// reading was shut down.
    ended: bool,
}

/// How much is read ahead at a time.
const READ_AHEAD: usize = 16 * 1024;

/// The side of a stream a task waits on.
#[derive(Clone, Copy)]
enum Side {
    Read = 0,
    Write = 1,
    /// The task that continues a flush.
    Flush = 2,
}

/// Everyone waiting on a stream: every waker on each side, all woken when
/// Arti wakes the stream.
///
/// A side may have several, such as two tasks waiting for the same stream
/// to be readable. Each waker is registered under an id: a handle's own
/// for its `poll_*` calls, which keep only the latest poll's waker on each
/// side, as a socket's do; a wait's own for an `async` wait, so waits
/// running at once are each woken. A call that returns without waiting
/// takes its waker back, a wait takes its own back when it is dropped, and
/// a handle its own, so a list never holds more than the live handles and
/// waits. Each list is also emptied on every wake-up.
#[derive(Default)]
struct Waiting(Mutex<Waiters>);

/// The id of the task that continues a flush, which has a list of its own.
const DRIVER: u64 = 0;

/// Returns an id no handle or wait has had.
fn new_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(DRIVER + 1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[derive(Default)]
struct Waiters {
    sides: [Vec<(u64, Waker)>; 3],
    /// Whether the stream's state is locked. A wake-up that arrives in the
    /// meantime is deferred until the state is released.
    held: bool,
    /// Whether a wake-up arrived while the state was locked.
    woken: bool,
}

impl Waiters {
    /// Removes everyone waiting, to be woken.
    fn take(&mut self) -> Woken {
        self.woken = false;
        Woken(
            self.sides
                .iter_mut()
                .flat_map(std::mem::take)
                .map(|(_, waker)| waker)
                .collect(),
        )
    }
}

/// An `async` wait's id, whose wakers are taken back when the wait is
/// dropped, whether it ended or was cancelled.
struct Wait<'a>(u64, &'a Waiting);

impl<'a> Wait<'a> {
    fn new(waiting: &'a Waiting) -> Self {
        Self(new_id(), waiting)
    }
}

impl Drop for Wait<'_> {
    fn drop(&mut self) {
        self.1.forget_all(self.0);
    }
}

/// Wakers taken to be woken, which happens when this is dropped, with no
/// lock of the stream held.
#[derive(Default)]
struct Woken(Vec<Waker>);

impl Drop for Woken {
    fn drop(&mut self) {
        for waker in self.0.drain(..) {
            waker.wake();
        }
    }
}

impl Waiting {
    /// Marks the state locked, and registers `waiter`, if any, to be woken
    /// on `side` under its id, in place of a waker the id has there.
    fn hold(&self, side: Side, waiter: Option<(u64, &Waker)>) {
        let mut waiters = crate::locked(&self.0);
        waiters.held = true;
        let Some((id, waker)) = waiter else {
            return;
        };
        let side = &mut waiters.sides[side as usize];
        match side.iter_mut().find(|(held, _)| *held == id) {
            Some((_, held)) => held.clone_from(waker),
            None => side.push((id, waker.clone())),
        }
    }

    /// Removes the waker of `id` on `side`, once the call that registered
    /// it no longer waits.
    fn forget(&self, side: Side, id: u64) {
        crate::locked(&self.0).sides[side as usize].retain(|(held, _)| *held != id);
    }

    /// Removes every waker of `id`, once its handle or wait is gone.
    fn forget_all(&self, id: u64) {
        for side in &mut crate::locked(&self.0).sides {
            side.retain(|(held, _)| *held != id);
        }
    }

    /// Marks the state released, and returns who is to be woken for a
    /// wake-up that arrived while it was locked.
    fn release(&self) -> Woken {
        let mut waiters = crate::locked(&self.0);
        waiters.held = false;
        if waiters.woken {
            waiters.take()
        } else {
            Woken::default()
        }
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let woken = {
            let mut waiters = crate::locked(&self.0);
            // Arti may wake from inside a poll, which is made with the
            // state locked. Whoever holds it wakes the waiters on release,
            // so no waker runs under the state's lock.
            if waiters.held {
                waiters.woken = true;
                return;
            }
            waiters.take()
        };
        drop(woken);
    }
}

/// The stream's state, locked. Wake-ups that arrive while it is locked are
/// delivered when it is released.
struct Held<'a> {
    state: MutexGuard<'a, State>,
    waiting: &'a Waiting,
    /// The side and id this call registered a waker under, taken back if
    /// the call does not wait.
    registered: Option<(Side, u64)>,
    /// Woken when this is dropped. Fields are dropped in declaration order,
    /// so this one, after `state`, wakes them with the state unlocked.
    woken: Woken,
}

impl Held<'_> {
    /// Returns `poll`, first taking back the waker this call registered if
    /// it is ready: nothing is waiting for it any more.
    fn settle<T>(&mut self, poll: Poll<T>) -> Poll<T> {
        if poll.is_ready() {
            self.take_back();
        }
        poll
    }

    /// Takes back the waker this call registered, if any.
    fn take_back(&mut self) {
        if let Some((side, id)) = self.registered.take() {
            self.waiting.forget(side, id);
        }
    }

    /// Returns the waker this call registered, for the caller to take back
    /// once it knows the call will not wait.
    fn registered(&mut self) -> Option<(Side, u64)> {
        self.registered.take()
    }
}

impl std::ops::Deref for Held<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.state
    }
}

impl std::ops::DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.woken = self.waiting.release();
    }
}

impl Core {
    /// Locks the stream's state, first registering `waiter`, if the call
    /// waits, to be woken on `side`. Registering before Arti is polled
    /// means no wake-up can fall between the two.
    fn state(&self, side: Side, waiter: Option<(u64, &Waker)>) -> Held<'_> {
        let state = crate::locked(&self.state);
        self.waiting.hold(side, waiter);
        let registered = waiter.map(|(id, _)| (side, id));
        Held {
            state,
            waiting: &self.waiting,
            registered,
            woken: Woken::default(),
        }
    }
}

/// Converts a failure of Arti's stream into this crate's terms: the same
/// `io::ErrorKind` Arti gave, holding the crate's error in place of Arti's.
fn own(error: std::io::Error) -> std::io::Error {
    use std::io::ErrorKind as Io;
    if Error::of(&error).is_some() {
        return error;
    }
    let kind = match error.kind() {
        Io::ConnectionReset => ErrorKind::Reset,
        Io::TimedOut => ErrorKind::TimedOut,
        Io::ConnectionRefused
        | Io::ConnectionAborted
        | Io::BrokenPipe
        | Io::NotConnected
        | Io::UnexpectedEof => ErrorKind::Closed,
        _ => ErrorKind::Failed,
    };
    std::io::Error::new(error.kind(), Error::new(kind))
}

/// Returns the error for a write to a stream whose writing was shut down.
fn shut() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "the stream's writing was shut down",
    )
}

impl State {
    /// Advances a flush in progress as far as it can go now.
    fn push(&mut self, waker: &Waker) -> Poll<std::io::Result<()>> {
        if !self.unflushed {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.io).poll_flush(&mut Context::from_waker(waker)) {
            Poll::Ready(flushed) => {
                self.unflushed = false;
                Poll::Ready(flushed.map_err(own))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Reads ahead until something is held or the stream has ended.
    fn fill(&mut self, waker: &Waker) -> Poll<std::io::Result<()>> {
        if self.taken < self.read || self.ended {
            return Poll::Ready(Ok(()));
        }
        // If no task is continuing the flush, written data goes out before
        // waiting for an answer.
        if let Poll::Ready(Err(error)) = self.push(waker) {
            return Poll::Ready(Err(error));
        }
        self.ahead.resize(READ_AHEAD, 0);
        let mut buffer = ReadBuf::new(&mut self.ahead);
        match Pin::new(&mut self.io).poll_read(&mut Context::from_waker(waker), &mut buffer) {
            Poll::Ready(Ok(())) => {
                self.taken = 0;
                self.read = buffer.filled().len();
                self.ended = self.read == 0;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(own(error))),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Reads once and drops what comes, on a stream whose reading was shut
    /// down or which has ended.
    fn discard(&mut self, waker: &Waker) -> Poll<std::io::Result<()>> {
        let mut room = [0; 512];
        Pin::new(&mut self.io)
            .poll_read(
                &mut Context::from_waker(waker),
                &mut ReadBuf::new(&mut room),
            )
            .map_err(own)
    }

    /// Copies as much of the held data into `buffer` as fits, consumes it
    /// unless `peek`, and returns how much.
    fn give(&mut self, buffer: &mut ReadBuf<'_>, peek: bool) -> usize {
        let given = (self.read - self.taken).min(buffer.remaining());
        buffer.put_slice(&self.ahead[self.taken..self.taken + given]);
        if !peek {
            self.taken += given;
        }
        given
    }
}

impl Clone for Stream {
    fn clone(&self) -> Self {
        self.0.handles.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(&self.0), new_id())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // Its wakers go with it. Tell the task continuing a flush that it
        // alone holds the stream now. Only the waiters' lock is taken here,
        // never the state's, because a handle may be dropped from inside a
        // waker.
        self.0.waiting.forget_all(self.1);
        if self.0.handles.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.waiting.wake_by_ref();
        }
    }
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

/// Polls once, for the calls that do not wait.
fn at_once<T>(poll: Poll<std::io::Result<T>>) -> std::io::Result<T> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
    }
}

impl Stream {
    /// Creates a stream over `io`, whose flushes are continued on the
    /// crate's own runtime.
    ///
    /// If that runtime cannot be started, no task continues them: a write
    /// is then sent as far as the far end accepts it while the stream is
    /// called.
    pub(crate) fn new(io: impl Io + 'static) -> Self {
        Self::on(io, crate::runtime::own().ok().cloned())
    }

    /// Creates a stream over `io`, whose flushes are continued on the
    /// runtime of the test that creates it, whose clock the test controls.
    #[cfg(test)]
    fn on_test_runtime(io: impl Io + 'static) -> Self {
        Self::on(io, tokio::runtime::Handle::try_current().ok())
    }

    /// Creates a stream over `io`, whose flushes are continued on
    /// `runtime`, if there is one.
    fn on(io: impl Io + 'static, runtime: Option<tokio::runtime::Handle>) -> Self {
        let waiting = Arc::new(Waiting::default());
        Self(
            Arc::new(Core {
                state: Mutex::new(State {
                    io: Box::new(io),
                    unflushed: false,
                    driven: false,
                    failure: None,
                    shut: false,
                    ahead: Vec::new(),
                    taken: 0,
                    read: 0,
                    ended: false,
                }),
                waker: Waker::from(Arc::clone(&waiting)),
                waiting,
                runtime,
                peer: std::sync::OnceLock::new(),
                circuit: std::sync::OnceLock::new(),
                exit: std::sync::OnceLock::new(),
                opening: std::sync::OnceLock::new(),
                handles: AtomicUsize::new(1),
            }),
            new_id(),
        )
    }

    /// Records that the stream was opened to `peer`.
    pub(crate) fn opened_to(&self, peer: std::net::SocketAddr) {
        let _ = self.0.peer.set(peer);
    }

    /// Returns the address the stream was opened to, if it was opened to
    /// one.
    pub(crate) fn peer(&self) -> Option<std::net::SocketAddr> {
        self.0.peer.get().copied()
    }

    /// Records the circuit of a stream through an exit relay.
    pub(crate) fn left_through(&self, exit: crate::arti::Exit) {
        let _ = self.0.exit.set(exit);
    }

    /// Returns the circuit of a stream through an exit relay, if it is one.
    pub(crate) fn exit(&self) -> Option<&crate::arti::Exit> {
        self.0.exit.get()
    }

    /// Records that the stream was returned before its connection was
    /// confirmed, and that `opening` learns the outcome as it is read.
    pub(crate) fn opens_by(&self, opening: Arc<Opening>) {
        let _ = self.0.opening.set(opening);
    }

    /// Waits until the stream's connection is made, or fails as making it
    /// did. A stream returned once it was made is ready at once.
    pub(crate) async fn connected(&self) -> std::io::Result<()> {
        let Some(opening) = self.0.opening.get() else {
            return Ok(());
        };
        let wait = Wait::new(&self.0.waiting);
        std::future::poll_fn(|cx| self.connected_with(opening, (wait.0, cx.waker()))).await
    }

    /// Reads ahead until the outcome of `opening` is known. What is read is
    /// held for the next read, unless reading was shut down.
    fn connected_with(
        &self,
        opening: &Opening,
        waiter: (u64, &Waker),
    ) -> Poll<std::io::Result<()>> {
        let known = |outcome: Result<(), ErrorKind>| {
            Poll::Ready(outcome.map_err(|kind| Error::new(kind).into()))
        };
        let mut state = self.state(Side::Read, Some(waiter));
        if let Some(outcome) = opening.outcome() {
            return state.settle(known(outcome));
        }
        let read = if state.ended {
            state.discard(&self.0.waker)
        } else {
            state.fill(&self.0.waker)
        };
        let poll = match (opening.outcome(), read) {
            (Some(outcome), _) => known(outcome),
            (None, Poll::Ready(Err(error))) => Poll::Ready(Err(error)),
            // The stream was ended here before the outcome was known.
            (None, Poll::Ready(Ok(()))) => known(Err(ErrorKind::Closed)),
            (None, Poll::Pending) => Poll::Pending,
        };
        let poll = state.settle(poll);
        drop(state);
        if poll.is_ready() {
            // Any other task waiting finds the outcome, and what was read.
            self.0.waiting.wake_by_ref();
        }
        poll
    }

    /// Records that the stream was accepted on an onion address, from the
    /// client circuit identified by `circuit`.
    pub(crate) fn came_on(&self, circuit: [u8; 8]) {
        let _ = self.0.circuit.set(circuit);
    }

    /// Returns the identifier of the client circuit the stream came on, if
    /// it was accepted on an onion address.
    pub(crate) fn circuit(&self) -> Option<[u8; 8]> {
        self.0.circuit.get().copied()
    }

    fn state(&self, side: Side, waiter: Option<(u64, &Waker)>) -> Held<'_> {
        self.0.state(side, waiter)
    }

    /// Returns `cx`'s waker registered under this handle's id, for a
    /// `poll_*` call, which keeps only the latest poll's waker.
    fn polled<'a>(&self, cx: &'a Context<'_>) -> (u64, &'a Waker) {
        (self.1, cx.waker())
    }

    /// Has a task of the stream's own continue the flush in progress to its
    /// end, holding the stream until then, so written data is sent even if
    /// nothing calls the stream again and even if it is dropped.
    ///
    /// Once the last handle is dropped, the task continues for at most
    /// [`LINGER`] and then releases the stream, which ends it. The task
    /// never ends a stream that still has a handle. On a runtime that has
    /// shut down, the task is dropped unrun and holds nothing.
    fn drive(&self, state: &mut State) {
        let Some(runtime) = &self.0.runtime else {
            return;
        };
        if state.driven {
            return;
        }
        state.driven = true;
        let core = Arc::clone(&self.0);
        let mut limit: Option<Pin<Box<tokio::time::Sleep>>> = None;
        runtime.spawn(std::future::poll_fn(move |cx| {
            {
                let mut state = core.state(Side::Flush, Some((DRIVER, cx.waker())));
                if let Poll::Ready(flushed) = state.push(&core.waker) {
                    state.driven = false;
                    let failed = flushed.is_err();
                    if let Err(error) = flushed {
                        state.failure = Some(error);
                    }
                    drop(state);
                    // A task waiting for the failure, or to write, finds
                    // it held now.
                    if failed {
                        core.waiting.wake_by_ref();
                    }
                    return Poll::Ready(());
                }
            }
            // Read after the task was registered to be woken: dropping the
            // last handle decrements the count first and wakes afterwards,
            // so either it is seen here or its wake-up arrives.
            if core.handles.load(Ordering::SeqCst) > 0 {
                return Poll::Pending;
            }
            // No handle can be made once there are none, so once the limit
            // starts it runs out: it counts from the drop of the last
            // handle, not from the write.
            limit
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(LINGER)))
                .as_mut()
                .poll(cx)
        }));
    }

    fn read_with(
        &self,
        waiter: Option<(u64, &Waker)>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut state = self.state(Side::Read, waiter);
        let poll = (|| {
            // Data read ahead is returned first; a stream that has ended
            // yields nothing more.
            if state.taken < state.read {
                state.give(buffer, false);
                return Poll::Ready(Ok(()));
            }
            if state.ended {
                return Poll::Ready(Ok(()));
            }
            // A read with no room returns at once, as a TCP stream's does,
            // and takes nothing from Arti, not even the end.
            if buffer.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Poll::Ready(Err(error)) = state.push(&self.0.waker) {
                return Poll::Ready(Err(error));
            }
            let before = buffer.filled().len();
            let read = Pin::new(&mut state.io)
                .poll_read(&mut Context::from_waker(&self.0.waker), buffer)
                .map_err(own);
            // Arti returns the end of a stream once, and fails every read
            // after it. The end is kept, so every later read returns it, as
            // a TCP stream's does.
            if matches!(read, Poll::Ready(Ok(()))) && buffer.filled().len() == before {
                state.ended = true;
            }
            read
        })();
        let ended = state.ended;
        let poll = state.settle(poll);
        drop(state);
        if ended {
            // Any other task waiting to read finds the end.
            self.0.waiting.wake_by_ref();
        }
        poll
    }

    fn write_with(
        &self,
        waiter: Option<(u64, &Waker)>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut state = self.state(Side::Write, waiter);
        let poll = (|| {
            if let Some(error) = state.failure.take() {
                return Poll::Ready(Err(error));
            }
            if state.shut {
                return Poll::Ready(Err(shut()));
            }
            // An earlier flush finishes first: Arti accepts nothing more
            // while one is in progress.
            match state.push(&self.0.waker) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            let written = match Pin::new(&mut state.io)
                .poll_write(&mut Context::from_waker(&self.0.waker), data)
            {
                Poll::Ready(Ok(written)) => written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(own(error))),
                Poll::Pending => return Poll::Pending,
            };
            state.unflushed = true;
            match state.push(&self.0.waker) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => self.drive(&mut state),
            }
            Poll::Ready(Ok(written))
        })();
        state.settle(poll)
    }

    /// Flushes written data. With `all`, it flushes to the end, asking Arti
    /// again even when nothing is known to be held.
    fn flush_with(&self, waiter: Option<(u64, &Waker)>, all: bool) -> Poll<std::io::Result<()>> {
        let mut state = self.state(Side::Write, waiter);
        if let Some(error) = state.failure.take() {
            return state.settle(Poll::Ready(Err(error)));
        }
        state.unflushed |= all;
        let flushed = state.push(&self.0.waker);
        if flushed.is_pending() {
            // The caller may not wait for it.
            self.drive(&mut state);
        }
        state.settle(flushed)
    }

    /// Shuts down writing, as a poll: written data is flushed and nothing
    /// more is accepted.
    ///
    /// Tor has no way to close one direction of a stream, so the far end is
    /// told nothing, and what it sends is still read. It sees the stream
    /// end when the last handle is dropped.
    fn shutdown_with(&self, waiter: Option<(u64, &Waker)>) -> Poll<std::io::Result<()>> {
        match self.flush_with(waiter, false) {
            Poll::Ready(Ok(())) => {
                self.state(Side::Write, None).shut = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    /// Shuts down reading: data read ahead is dropped, and every later read
    /// returns the end of the stream. The far end is told nothing, as
    /// the far end of a TCP connection is not.
    pub(crate) fn shutdown_reading(&self) {
        {
            let mut state = self.state(Side::Read, None);
            state.ended = true;
            state.taken = state.read;
        }
        // A waiting read finds the end.
        self.0.waiting.wake_by_ref();
    }

    pub(crate) fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.read_ready(Some(self.polled(cx)))
    }

    pub(crate) fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.ready_with(Some(self.polled(cx)), tokio::io::Interest::WRITABLE)
            .map_ok(|_| ())
    }

    fn read_ready(&self, waiter: Option<(u64, &Waker)>) -> Poll<std::io::Result<()>> {
        let mut state = self.state(Side::Read, waiter);
        let filled = state.fill(&self.0.waker);
        state.settle(filled)
    }

    pub(crate) async fn ready(
        &self,
        interest: tokio::io::Interest,
    ) -> std::io::Result<tokio::io::Ready> {
        let wait = Wait::new(&self.0.waiting);
        std::future::poll_fn(|cx| self.ready_with(Some((wait.0, cx.waker())), interest)).await
    }

    /// Returns whether the stream is ready for `interest` now, without
    /// waiting. It registers nothing and takes no wake-up from a waiting
    /// task.
    pub(crate) fn is_ready(&self, interest: tokio::io::Interest) -> std::io::Result<bool> {
        match self.ready_with(None, interest) {
            Poll::Ready(Ok(_)) => Ok(true),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Ok(false),
        }
    }

    /// Returns which of `interest` the stream is ready for.
    ///
    /// Besides being readable and writable, a stream that has ended is
    /// ready as read-closed, and one whose writing was shut down as
    /// write-closed. A failure held for the next write makes the stream
    /// writable, since that write returns at once, and ready as an error.
    fn ready_with(
        &self,
        waiter: Option<(u64, &Waker)>,
        interest: tokio::io::Interest,
    ) -> Poll<std::io::Result<tokio::io::Ready>> {
        use tokio::io::Ready;
        // Tor gives a stream no other readiness, such as priority data: a
        // call that asks for none of these would wait for ever.
        if !(interest.is_readable() || interest.is_writable() || interest.is_error()) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a stream through Tor has no readiness but reading, writing and errors",
            )));
        }
        let mut ready = Ready::EMPTY;
        let mut newly_failed = false;
        // The wakers registered here, taken back if the call does not wait.
        let mut registered = Vec::new();
        if interest.is_readable() {
            let mut state = self.state(Side::Read, waiter);
            match state.fill(&self.0.waker) {
                Poll::Ready(Ok(())) => {
                    ready |= Ready::READABLE;
                    if state.ended {
                        ready |= Ready::READ_CLOSED;
                    }
                }
                Poll::Ready(Err(error)) => return state.settle(Poll::Ready(Err(error))),
                Poll::Pending => {}
            }
            registered.extend(state.registered());
        }
        if interest.is_writable() || interest.is_error() {
            let mut state = self.state(Side::Write, waiter);
            registered.extend(state.registered());
            if state.failure.is_none() && !state.shut && interest.is_writable() {
                match state.push(&self.0.waker) {
                    Poll::Ready(Ok(())) => ready |= Ready::WRITABLE,
                    // Held for the next write, which reports it; other
                    // tasks waiting for it are woken below.
                    Poll::Ready(Err(error)) => {
                        state.failure = Some(error);
                        newly_failed = true;
                    }
                    // The caller may not wait for it.
                    Poll::Pending => self.drive(&mut state),
                }
            }
            if state.failure.is_some() {
                if interest.is_writable() {
                    ready |= Ready::WRITABLE;
                }
                if interest.is_error() {
                    ready |= Ready::ERROR;
                }
            } else if state.shut && interest.is_writable() {
                ready |= Ready::WRITE_CLOSED;
            }
        }
        if ready.is_empty() {
            Poll::Pending
        } else {
            for (side, id) in registered {
                self.0.waiting.forget(side, id);
            }
            if newly_failed {
                self.0.waiting.wake_by_ref();
            }
            Poll::Ready(Ok(ready))
        }
    }

    pub(crate) async fn readable(&self) -> std::io::Result<()> {
        let wait = Wait::new(&self.0.waiting);
        std::future::poll_fn(|cx| self.read_ready(Some((wait.0, cx.waker())))).await
    }

    pub(crate) async fn writable(&self) -> std::io::Result<()> {
        let wait = Wait::new(&self.0.waiting);
        std::future::poll_fn(|cx| {
            self.ready_with(Some((wait.0, cx.waker())), tokio::io::Interest::WRITABLE)
                .map_ok(|_| ())
        })
        .await
    }

    pub(crate) fn poll_peek(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<usize>> {
        self.peek_with(Some(self.polled(cx)), buffer)
    }

    fn peek_with(
        &self,
        waiter: Option<(u64, &Waker)>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<usize>> {
        let mut state = self.state(Side::Read, waiter);
        let poll = match state.fill(&self.0.waker) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(state.give(buffer, true))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        };
        state.settle(poll)
    }

    /// Peeks without waiting, failing with `io::ErrorKind::WouldBlock` if
    /// nothing is held.
    pub(crate) fn try_peek(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        at_once(self.peek_with(None, &mut ReadBuf::new(buffer)))
    }

    /// Flushes without waiting, failing with `io::ErrorKind::WouldBlock` if
    /// the flush cannot finish at once. A task of the stream's own carries
    /// it on.
    pub(crate) fn try_flush(&self) -> std::io::Result<()> {
        at_once(self.flush_with(None, true))
    }

    /// Ends the stream for every handle on it: Arti's stream is dropped,
    /// which tells the far end, every later read returns the end, and every
    /// later write fails.
    ///
    /// The caller flushes first; whatever is still held is not sent.
    pub(crate) fn end(&self) {
        {
            let mut state = self.state(Side::Write, None);
            state.io = Box::new(tokio::io::empty());
            state.unflushed = false;
            state.shut = true;
            state.ended = true;
            state.taken = state.read;
        }
        // Whoever waits finds the end.
        self.0.waiting.wake_by_ref();
    }

    pub(crate) async fn peek(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let wait = Wait::new(&self.0.waiting);
        std::future::poll_fn(|cx| {
            self.peek_with(Some((wait.0, cx.waker())), &mut ReadBuf::new(buffer))
        })
        .await
    }

    /// Polls to read into `buffer`, through a handle the caller shares.
    pub(crate) fn poll_read_shared(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.read_with(Some(self.polled(cx)), buffer)
    }

    /// Polls to write `data`, through a handle the caller shares.
    pub(crate) fn poll_write_shared(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.write_with(Some(self.polled(cx)), data)
    }

    /// Polls to flush, through a handle the caller shares.
    pub(crate) fn poll_flush_shared(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_with(Some(self.polled(cx)), true)
    }

    /// Polls to shut down writing, through a handle the caller shares.
    pub(crate) fn poll_shutdown_shared(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.shutdown_with(Some(self.polled(cx)))
    }

    /// Shuts down writing without waiting for the flush, which a task of the
    /// stream's own continues, as for any write.
    pub(crate) fn shut_now(&self) {
        let mut state = self.state(Side::Write, None);
        if state.push(&self.0.waker).is_pending() {
            self.drive(&mut state);
        }
        state.shut = true;
    }

    pub(crate) fn try_read(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut buffer = ReadBuf::new(buffer);
        at_once(self.read_with(None, &mut buffer))?;
        Ok(buffer.filled().len())
    }

    pub(crate) fn try_read_vectored(
        &self,
        buffers: &mut [std::io::IoSliceMut<'_>],
    ) -> std::io::Result<usize> {
        match buffers.iter_mut().find(|buffer| !buffer.is_empty()) {
            Some(buffer) => self.try_read(buffer),
            None => Ok(0),
        }
    }

    pub(crate) fn try_read_buf<B: bytes::BufMut>(&self, buffer: &mut B) -> std::io::Result<usize> {
        let mut taken = vec![0; buffer.remaining_mut().min(READ_AHEAD)];
        let read = self.try_read(&mut taken)?;
        buffer.put_slice(&taken[..read]);
        Ok(read)
    }

    pub(crate) fn try_write(&self, data: &[u8]) -> std::io::Result<usize> {
        at_once(self.write_with(None, data))
    }

    pub(crate) fn try_write_vectored(
        &self,
        data: &[std::io::IoSlice<'_>],
    ) -> std::io::Result<usize> {
        match data.iter().find(|slice| !slice.is_empty()) {
            Some(slice) => self.try_write(slice),
            None => Ok(0),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.read_with(Some(self.polled(cx)), buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.write_with(Some(self.polled(cx)), data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_with(Some(self.polled(cx)), true)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.shutdown_with(Some(self.polled(cx)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// A stream that holds written data until it is flushed, as Arti's
    /// does, and reads nothing.
    struct Held {
        held: Vec<u8>,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Held {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Held {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.held.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let held = std::mem::take(&mut self.held);
            self.sent.lock().unwrap().extend(held);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A stream whose first flush cannot finish at once, as on a slow
    /// circuit, and whose later flushes can.
    struct Slow {
        held: Vec<u8>,
        sent: Arc<Mutex<Vec<u8>>>,
        flushes: usize,
    }

    impl AsyncRead for Slow {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Slow {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.held.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            if self.flushes == 1 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let held = std::mem::take(&mut self.held);
            self.sent.lock().unwrap().extend(held);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Holds back a [`Stalled`] stream's flush, as a circuit's flow control
    /// does, until the test releases it. Like the single future a flush
    /// is, it keeps only the latest poll's waker.
    #[derive(Default)]
    struct Window {
        open: std::sync::atomic::AtomicBool,
        polls: AtomicUsize,
        flusher: Mutex<Option<Waker>>,
        /// Whether the stream was dropped, which ends an Arti stream.
        ended: std::sync::atomic::AtomicBool,
    }

    impl Window {
        fn open(&self) {
            self.open.store(true, Ordering::SeqCst);
            if let Some(waker) = self.flusher.lock().unwrap().take() {
                waker.wake();
            }
        }

        fn polls(&self) -> usize {
            self.polls.load(Ordering::SeqCst)
        }

        fn ended(&self) -> bool {
            self.ended.load(Ordering::SeqCst)
        }

        async fn polled(&self, times: usize) {
            while self.polls() < times {
                tokio::task::yield_now().await;
            }
        }
    }

    /// A stream whose flush waits for its [`Window`], and which has nothing
    /// to read.
    struct Stalled {
        held: Vec<u8>,
        sent: Arc<Mutex<Vec<u8>>>,
        window: Arc<Window>,
    }

    impl Stalled {
        fn new(window: &Arc<Window>) -> (Self, Arc<Mutex<Vec<u8>>>) {
            let sent = Arc::new(Mutex::new(Vec::new()));
            let stalled = Self {
                held: Vec::new(),
                sent: Arc::clone(&sent),
                window: Arc::clone(window),
            };
            (stalled, sent)
        }
    }

    impl Drop for Stalled {
        fn drop(&mut self) {
            self.window.ended.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for Stalled {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Stalled {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.held.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            use std::sync::atomic::Ordering;
            self.window.polls.fetch_add(1, Ordering::SeqCst);
            if !self.window.open.load(Ordering::SeqCst) {
                *self.window.flusher.lock().unwrap() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let held = std::mem::take(&mut self.held);
            self.sent.lock().unwrap().extend(held);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_reader_does_not_take_the_wake_up_of_a_writer_that_waits() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let window = Arc::new(Window::default());
        let stream = Stream::new(Stalled {
            held: Vec::new(),
            sent: Arc::clone(&sent),
            window: Arc::clone(&window),
        });
        let (mut reader, mut writer) = (stream.clone(), stream);
        let writing = tokio::spawn(async move {
            writer.write_all(b"one").await.unwrap();
            writer.write_all(b"two").await.unwrap();
        });
        // The second write waits for the first one's flush.
        window.polled(2).await;
        let reading = tokio::spawn(async move {
            let mut answer = [0; 4];
            let _ = reader.read(&mut answer).await;
        });
        // The reader has polled and is waiting too.
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        window.open();
        tokio::time::timeout(Duration::from_secs(5), writing)
            .await
            .expect("the writer was never woken")
            .unwrap();
        reading.abort();
        assert_eq!(*sent.lock().unwrap(), b"onetwo");
    }

    #[tokio::test]
    async fn a_read_that_does_not_wait_takes_no_wake_up() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let window = Arc::new(Window::default());
        let stream = Stream::new(Stalled {
            held: Vec::new(),
            sent: Arc::clone(&sent),
            window: Arc::clone(&window),
        });
        let (reader, mut writer) = (stream.clone(), stream);
        let writing = tokio::spawn(async move {
            writer.write_all(b"one").await.unwrap();
            writer.write_all(b"two").await.unwrap();
        });
        window.polled(2).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            reader.try_read(&mut [0; 4]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        window.open();
        tokio::time::timeout(Duration::from_secs(5), writing)
            .await
            .expect("the writer was never woken")
            .unwrap();
        assert_eq!(*sent.lock().unwrap(), b"onetwo");
    }

    #[tokio::test]
    async fn a_check_that_does_not_wait_takes_no_wake_up_from_a_reader() {
        let (near, mut far) = tokio::io::duplex(64);
        let stream = Stream::new(near);
        let mut reader = stream.clone();
        let reading = tokio::spawn(async move {
            let mut answer = [0; 4];
            reader.read(&mut answer).await.unwrap()
        });
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!stream.is_ready(tokio::io::Interest::READABLE).unwrap());
        far.write_all(b"ping").await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .expect("the reader was never woken")
            .unwrap();
        assert_eq!(read, 4);
    }

    #[tokio::test]
    async fn a_check_that_does_not_wait_takes_no_wake_up_from_a_writer() {
        let window = Arc::new(Window::default());
        let (stalled, sent) = Stalled::new(&window);
        let stream = Stream::new(stalled);
        let mut writer = stream.clone();
        let writing = tokio::spawn(async move {
            writer.write_all(b"one").await.unwrap();
            writer.write_all(b"two").await.unwrap();
        });
        window.polled(2).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!stream.is_ready(tokio::io::Interest::WRITABLE).unwrap());
        window.open();
        tokio::time::timeout(Duration::from_secs(5), writing)
            .await
            .expect("the writer was never woken")
            .unwrap();
        assert_eq!(*sent.lock().unwrap(), b"onetwo");
    }

    #[tokio::test]
    async fn everyone_who_waits_to_read_is_woken() {
        let (near, mut far) = tokio::io::duplex(64);
        let stream = Stream::new(near);
        let mut waiting = Vec::new();
        for _ in 0..3 {
            let stream = stream.clone();
            waiting.push(tokio::spawn(
                async move { stream.readable().await.unwrap() },
            ));
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
        }
        // One task waits for either side, and one to peek.
        let either = stream.clone();
        waiting.push(tokio::spawn(async move {
            let interest = tokio::io::Interest::READABLE;
            assert!(either.ready(interest).await.unwrap().is_readable());
        }));
        let peeking = stream.clone();
        waiting.push(tokio::spawn(async move {
            assert_eq!(peeking.peek(&mut [0; 4]).await.unwrap(), 4);
        }));
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        far.write_all(b"ping").await.unwrap();
        for (number, waiting) in waiting.into_iter().enumerate() {
            tokio::time::timeout(Duration::from_secs(5), waiting)
                .await
                .unwrap_or_else(|_| panic!("waiter {number} was never woken"))
                .unwrap();
        }
    }

    #[tokio::test]
    async fn everyone_who_waits_to_write_is_woken() {
        let window = Arc::new(Window::default());
        let (stalled, sent) = Stalled::new(&window);
        let mut stream = Stream::new(stalled);
        // This write's flush is in progress until the window opens.
        stream.write_all(b"one").await.unwrap();
        let mut waiting = Vec::new();
        for _ in 0..3 {
            let stream = stream.clone();
            waiting.push(tokio::spawn(
                async move { stream.writable().await.unwrap() },
            ));
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
        }
        window.open();
        for (number, waiting) in waiting.into_iter().enumerate() {
            tokio::time::timeout(Duration::from_secs(5), waiting)
                .await
                .unwrap_or_else(|_| panic!("waiter {number} was never woken"))
                .unwrap();
        }
        assert_eq!(*sent.lock().unwrap(), b"one");
    }

    /// Records whether the stream's state was unlocked each time it was
    /// woken.
    struct Probe {
        stream: Mutex<Option<Stream>>,
        woken: AtomicUsize,
        locked: AtomicUsize,
    }

    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::SeqCst);
            if let Some(stream) = self.stream.lock().unwrap().as_ref()
                && stream.0.state.try_lock().is_err()
            {
                self.locked.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// Arti may wake from inside a poll, which is made with the state
    /// locked; a waiting task is woken once it is unlocked.
    #[tokio::test]
    async fn no_one_is_woken_with_the_state_locked() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        // The flush carries on on the test's own runtime, which runs it only
        // when the test yields: on the crate's runtime, its thread could
        // hold the state when the probe looks, which is not what this test
        // is about.
        let mut stream = Stream::on_test_runtime(Slow {
            held: Vec::new(),
            sent: Arc::clone(&sent),
            flushes: 0,
        });
        let probe = Arc::new(Probe {
            stream: Mutex::new(Some(stream.clone())),
            woken: AtomicUsize::new(0),
            locked: AtomicUsize::new(0),
        });
        // A task waiting to read, as a call that waits leaves its waker.
        let waker = Waker::from(Arc::clone(&probe));
        drop(stream.0.state(Side::Read, Some((new_id(), &waker))));
        // This write's flush wakes from inside its poll.
        let written =
            Pin::new(&mut stream).poll_write(&mut Context::from_waker(Waker::noop()), b"ping");
        assert!(matches!(written, Poll::Ready(Ok(4))));
        assert_eq!(probe.woken.load(Ordering::SeqCst), 1);
        assert_eq!(probe.locked.load(Ordering::SeqCst), 0);
        probe.stream.lock().unwrap().take();
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_stream_whose_far_end_takes_nothing_is_ended_within_the_limit() {
        let window = Arc::new(Window::default());
        let (stalled, sent) = Stalled::new(&window);
        let mut stream = Stream::on_test_runtime(stalled);
        stream.write_all(b"answer").await.unwrap();
        // Held for a long time with its flush in progress: the limit does
        // not start.
        let held = stream.clone();
        drop(stream);
        tokio::time::sleep(LINGER * 10).await;
        assert!(!window.ended(), "a stream that was still held was ended");
        // It starts from the drop of the last handle.
        drop(held);
        tokio::time::sleep(LINGER / 10 * 9).await;
        assert!(!window.ended(), "the stream was ended before the limit");
        tokio::time::sleep(LINGER / 5).await;
        assert!(window.ended(), "the stream was held beyond the limit");
        assert!(sent.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_is_held_is_never_ended_by_its_flush() {
        let window = Arc::new(Window::default());
        let (stalled, sent) = Stalled::new(&window);
        let mut stream = Stream::on_test_runtime(stalled);
        stream.write_all(b"answer").await.unwrap();
        let other = stream.clone();
        drop(other);
        tokio::time::sleep(LINGER * 100).await;
        assert!(!window.ended());
        // It accepts nothing more in the meantime, so the unsent data does
        // not grow.
        assert_eq!(
            stream.try_write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        window.open();
        stream.flush().await.unwrap();
        assert_eq!(*sent.lock().unwrap(), b"answer");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_stream_whose_flush_ends_is_let_go_at_once() {
        let window = Arc::new(Window::default());
        let (stalled, sent) = Stalled::new(&window);
        let mut stream = Stream::on_test_runtime(stalled);
        stream.write_all(b"answer").await.unwrap();
        drop(stream);
        tokio::time::sleep(LINGER / 2).await;
        window.open();
        for _ in 0..100 {
            if window.ended() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(window.ended());
        assert_eq!(*sent.lock().unwrap(), b"answer");
    }

    /// A stream may outlive the runtime that continues its flushes, when
    /// that is a test's. Its flush is then continued by no task, and
    /// nothing holds it.
    #[test]
    fn a_stream_whose_runtime_has_ended_is_written_to_and_let_go() {
        let window = Arc::new(Window::default());
        let (stalled, _sent) = Stalled::new(&window);
        let made_on = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stream = made_on.block_on(async { Stream::on_test_runtime(stalled) });
        drop(made_on);
        let other = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        other.block_on(async { stream.write_all(b"late").await.unwrap() });
        assert_eq!(
            stream.try_write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(stream);
        assert!(window.ended());
    }

    /// Returns the result of `call`, made on a separate thread, or `None`
    /// if it has not returned within five seconds.
    fn within<T: Send + 'static>(
        call: impl FnOnce() -> T + Send + 'static,
    ) -> (Option<T>, std::thread::JoinHandle<()>) {
        let (done, result) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _ = done.send(call());
        });
        let result = result.recv_timeout(Duration::from_secs(5)).ok();
        (result, thread)
    }

    /// The kind a blocking call fails with when its timeout runs out, as
    /// std's sockets give it: `TimedOut` on Windows, `WouldBlock` elsewhere.
    fn timeout_kind() -> std::io::ErrorKind {
        if cfg!(windows) {
            std::io::ErrorKind::TimedOut
        } else {
            std::io::ErrorKind::WouldBlock
        }
    }

    #[test]
    fn a_blocking_streams_flush_and_shutdown_end_with_its_write_timeout() {
        use std::io::Write as _;
        let session = crate::Session::new(crate::Config::new("test")).unwrap();
        let net = session.net();
        let window = Arc::new(Window::default());
        let (stalled, sent) = Stalled::new(&window);
        let stream = net.block_on(async { Stream::new(stalled) }).unwrap();
        let stream = Arc::new(crate::net::blocking::TcpStream::through_tor(&net, stream));
        stream
            .set_write_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        (&*stream).write_all(b"QUIT\r\n").unwrap();
        let flushing = Arc::clone(&stream);
        let (flushed, flush) = within(move || (&*flushing).flush());
        let shutting = Arc::clone(&stream);
        let (shut, shutdown) =
            within(move || shutting.shutdown(crate::net::blocking::Shutdown::Write));
        // Whatever happened to them, the threads end.
        window.open();
        flush.join().unwrap();
        shutdown.join().unwrap();
        let flushed = flushed.expect("the flush outlasted its timeout");
        assert_eq!(flushed.unwrap_err().kind(), timeout_kind());
        let shut = shut.expect("the shutdown outlasted its timeout");
        assert_eq!(shut.unwrap_err().kind(), timeout_kind());
        // The written data is still sent, and the stream shuts down.
        stream
            .shutdown(crate::net::blocking::Shutdown::Write)
            .unwrap();
        assert_eq!(*sent.lock().unwrap(), b"QUIT\r\n");
    }

    #[test]
    fn a_blocking_streams_timeout_covers_the_wait_for_its_turn() {
        use std::io::Write as _;
        let session = crate::Session::new(crate::Config::new("test")).unwrap();
        let net = session.net();
        let window = Arc::new(Window::default());
        let (stalled, _sent) = Stalled::new(&window);
        let stream = net.block_on(async { Stream::new(stalled) }).unwrap();
        let stream = Arc::new(crate::net::blocking::TcpStream::through_tor(&net, stream));
        // One thread flushes with no timeout, and keeps the writers' turn.
        (&*stream).write_all(b"one").unwrap();
        let first = Arc::clone(&stream);
        let first = std::thread::spawn(move || (&*first).flush());
        // The write polled the flush once and the continuing task once; the
        // third poll is the first thread's, with its turn.
        let waited = std::time::Instant::now();
        while window.polls() < 3 && waited.elapsed().as_secs() < 5 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(window.polls(), 3, "the first flush never began");
        stream
            .set_write_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let second = Arc::clone(&stream);
        let (written, second) = within(move || (&*second).write(b"two"));
        window.open();
        first.join().unwrap().unwrap();
        second.join().unwrap();
        let written = written.expect("the write waited for its turn beyond its timeout");
        assert_eq!(written.unwrap_err().kind(), timeout_kind());
    }

    /// Waits until `done` holds, for at most ten seconds. The flush that
    /// carries on after a write runs on the crate's own runtime, on threads
    /// of its own, so yielding on the test's runtime says nothing about
    /// whether it has run.
    async fn eventually(done: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !done() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn what_was_written_is_sent_after_the_stream_is_dropped() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        // The flush carries on on the test's own runtime, which runs it only
        // when the test yields, so nothing is sent before the stream is
        // dropped, however fast the machine.
        let mut stream = Stream::on_test_runtime(Slow {
            held: Vec::new(),
            sent: Arc::clone(&sent),
            flushes: 0,
        });
        stream.write_all(b"pong").await.unwrap();
        assert!(sent.lock().unwrap().is_empty());
        drop(stream);
        eventually(|| !sent.lock().unwrap().is_empty()).await;
        assert_eq!(*sent.lock().unwrap(), b"pong");
    }

    #[tokio::test]
    async fn what_is_written_is_sent_without_a_flush() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut stream = Stream::new(Held {
            held: Vec::new(),
            sent: Arc::clone(&sent),
        });
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        assert_eq!(*sent.lock().unwrap(), b"GET / HTTP/1.0\r\n\r\n");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
    }

    #[tokio::test]
    async fn a_stream_is_ready_peeked_and_read_without_waiting() {
        let (near, mut far) = tokio::io::duplex(64);
        let shared = Stream::new(near);
        let mut got = [0; 4];
        assert_eq!(
            shared.try_read(&mut got).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        far.write_all(b"ping").await.unwrap();
        shared.readable().await.unwrap();
        assert_eq!(shared.peek(&mut got).await.unwrap(), 4);
        assert_eq!(&got, b"ping");
        let mut taken = [0; 4];
        assert_eq!(shared.try_read(&mut taken).unwrap(), 4);
        assert_eq!(&taken, b"ping");
        assert_eq!(
            shared.try_read(&mut taken).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let ready = shared.ready(tokio::io::Interest::WRITABLE).await.unwrap();
        assert!(ready.is_writable());
        assert_eq!(shared.try_write(b"pong").unwrap(), 4);
        let mut answer = [0; 4];
        far.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"pong");
        // A stream the far end has ended is readable, and reads nothing.
        drop(far);
        shared.readable().await.unwrap();
        assert_eq!(shared.try_read(&mut taken).unwrap(), 0);
    }

    #[tokio::test]
    async fn what_is_written_is_sent_though_the_stream_is_never_called_again() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let window = Arc::new(Window::default());
        let mut stream = Stream::new(Stalled {
            held: Vec::new(),
            sent: Arc::clone(&sent),
            window: Arc::clone(&window),
        });
        // The write returns with its flush still in progress.
        stream.write_all(b"ping").await.unwrap();
        assert!(sent.lock().unwrap().is_empty());
        window.open();
        // Nothing reads, writes or flushes from here on.
        eventually(|| !sent.lock().unwrap().is_empty()).await;
        assert_eq!(*sent.lock().unwrap(), b"ping");
    }

    /// A blocking stream dropped on an application thread, outside any
    /// runtime, has its written data flushed on the crate's own runtime.
    #[test]
    fn what_a_blocking_stream_wrote_is_sent_after_it_is_dropped() {
        use std::io::Write as _;
        let session = crate::Session::new(crate::Config::new("test")).unwrap();
        let net = session.net();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let window = Arc::new(Window::default());
        let stalled = Stalled {
            held: Vec::new(),
            sent: Arc::clone(&sent),
            window: Arc::clone(&window),
        };
        let stream = net.block_on(async { Stream::new(stalled) }).unwrap();
        let mut stream = crate::net::blocking::TcpStream::through_tor(&net, stream);
        stream.write_all(b"QUIT\r\n").unwrap();
        drop(stream);
        assert!(sent.lock().unwrap().is_empty());
        window.open();
        let waited = std::time::Instant::now();
        while sent.lock().unwrap().is_empty() && waited.elapsed().as_secs() < 5 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*sent.lock().unwrap(), b"QUIT\r\n");
    }

    #[tokio::test]
    async fn a_stream_is_ready_as_closed_once_it_has_ended_or_is_shut_down() {
        use tokio::io::{Interest, Ready};
        let (near, far) = tokio::io::duplex(64);
        let mut stream = Stream::new(near);
        let both = Interest::READABLE | Interest::WRITABLE;
        assert_eq!(stream.ready(both).await.unwrap(), Ready::WRITABLE);
        stream.shutdown().await.unwrap();
        assert_eq!(
            stream.ready(Interest::WRITABLE).await.unwrap(),
            Ready::WRITE_CLOSED
        );
        stream.writable().await.unwrap();
        drop(far);
        let ready = stream.ready(Interest::READABLE).await.unwrap();
        assert_eq!(ready, Ready::READABLE | Ready::READ_CLOSED);
        assert!(ready.is_read_closed());
        // Nothing failed, so no error is ready.
        assert!(!stream.is_ready(Interest::ERROR).unwrap());
    }

    #[tokio::test]
    async fn a_failure_held_for_the_next_write_is_ready_as_an_error() {
        use tokio::io::{Interest, Ready};
        let stream = Stream::new(Broken(std::io::ErrorKind::ConnectionReset));
        stream.0.state.lock().unwrap().unflushed = true;
        let ready = stream
            .ready(Interest::WRITABLE | Interest::ERROR)
            .await
            .unwrap();
        assert_eq!(ready, Ready::WRITABLE | Ready::ERROR);
        assert!(stream.ready(Interest::ERROR).await.unwrap().is_error());
        // The next write reports it, and nothing is held after.
        assert_eq!(
            stream.try_write(b"x").unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn a_stream_ended_for_every_handle_tells_the_far_end() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut stream = Stream::new(near);
        let other = stream.clone();
        stream.write_all(b"bye").await.unwrap();
        stream.end();
        let mut said = Vec::new();
        far.read_to_end(&mut said).await.unwrap();
        assert_eq!(said, b"bye");
        assert_eq!(other.try_read(&mut [0; 4]).unwrap(), 0);
        assert_eq!(
            other.try_write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn a_stream_shut_down_takes_no_more_and_still_reads_its_answer() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut stream = Stream::new(near);
        stream.write_all(b"ask").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut asked = [0; 3];
        far.read_exact(&mut asked).await.unwrap();
        assert_eq!(&asked, b"ask");
        // The far end is told nothing: it does not see the stream end.
        let mut more = [0; 1];
        let more = tokio::time::timeout(Duration::from_millis(50), far.read(&mut more));
        assert!(more.await.is_err(), "the far end saw the stream end");
        far.write_all(b"answer").await.unwrap();
        let mut answer = [0; 6];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer");
        assert_eq!(
            stream.write(b"more").await.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            stream.try_write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        // A second handle is shut down too, and the stream ends when the
        // last handle is dropped.
        let other = stream.clone();
        drop(stream);
        assert_eq!(
            other.try_write(b"more").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        drop(other);
        assert_eq!(far.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_stream_whose_reading_is_shut_down_reads_its_end() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut stream = Stream::new(near);
        far.write_all(b"unread").await.unwrap();
        stream.readable().await.unwrap();
        let waiting = stream.clone();
        stream.shutdown_reading();
        assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
        waiting.readable().await.unwrap();
        // It still writes.
        stream.write_all(b"said").await.unwrap();
        let mut said = [0; 4];
        far.read_exact(&mut said).await.unwrap();
        assert_eq!(&said, b"said");
    }

    /// A stream that ends as Arti's does at a normal end: the end once, and
    /// a failure for every read after it.
    struct EndsOnce(bool);

    impl AsyncRead for EndsOnce {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.0 {
                return Poll::Ready(Err(std::io::ErrorKind::NotConnected.into()));
            }
            self.0 = true;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for EndsOnce {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn the_end_of_a_stream_is_read_every_time_after() {
        let mut stream = Stream::new(EndsOnce(false));
        let mut buffer = [0; 8];
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
        // A read with no room takes nothing, and does not end the stream.
        let mut other = Stream::new(EndsOnce(false));
        assert_eq!(other.read(&mut []).await.unwrap(), 0);
        assert_eq!(other.read(&mut buffer).await.unwrap(), 0);
        // So do readiness and peeks, on another handle.
        let ready = stream
            .clone()
            .ready(tokio::io::Interest::READABLE)
            .await
            .unwrap();
        assert!(ready.is_read_closed());
        assert_eq!(stream.peek(&mut buffer).await.unwrap(), 0);
    }

    /// A waker that does nothing, whose tasks are counted by its weak
    /// references.
    struct Counted;

    #[expect(
        clippy::manual_noop_waker,
        reason = "the test counts the references to each task, which Waker::noop has none of"
    )]
    impl Wake for Counted {
        fn wake(self: Arc<Self>) {}
    }

    #[tokio::test]
    async fn a_call_that_does_not_wait_keeps_no_waker() {
        let (near, _far) = tokio::io::duplex(64);
        let stream = Stream::new(near);
        let mut tasks = Vec::new();
        for _ in 0..256 {
            let task = Arc::new(Counted);
            let waker = Waker::from(task.clone());
            assert!(
                stream
                    .poll_write_ready(&mut Context::from_waker(&waker))
                    .is_ready()
            );
            tasks.push(Arc::downgrade(&task));
        }
        assert!(tasks.iter().all(|task| task.upgrade().is_none()));
        // A handle's polls that wait keep only the latest poll's waker, as a
        // socket's do.
        let mut kept = Vec::new();
        for _ in 0..256 {
            let task = Arc::new(Counted);
            let waker = Waker::from(task.clone());
            assert!(
                stream
                    .poll_read_ready(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            kept.push(Arc::downgrade(&task));
        }
        let alive = kept.iter().filter(|task| task.upgrade().is_some()).count();
        assert_eq!(alive, 1);
        // Its handle takes it back when dropped.
        drop(stream);
        assert!(kept.iter().all(|task| task.upgrade().is_none()));
    }

    #[tokio::test]
    async fn a_cancelled_wait_keeps_no_waker_and_others_still_wake() {
        let (near, mut far) = tokio::io::duplex(64);
        let stream = Stream::new(near);
        let mut gone = Vec::new();
        for _ in 0..256 {
            let task = Arc::new(Counted);
            let waker = Waker::from(task.clone());
            let mut waiting = std::pin::pin!(stream.readable());
            assert!(
                waiting
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            gone.push(Arc::downgrade(&task));
        }
        assert!(gone.iter().all(|task| task.upgrade().is_none()));
        // Two waits at once are each woken.
        let one = tokio::spawn({
            let stream = stream.clone();
            async move { stream.readable().await }
        });
        let two = tokio::spawn({
            let stream = stream.clone();
            async move { stream.readable().await }
        });
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        far.write_all(b"x").await.unwrap();
        for waited in [one, two] {
            tokio::time::timeout(Duration::from_secs(5), waited)
                .await
                .expect("a wait was never woken")
                .unwrap()
                .unwrap();
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn priority_readiness_is_unsupported_and_never_waits() {
        let (near, _far) = tokio::io::duplex(64);
        let stream = Stream::new(near);
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            stream.ready(tokio::io::Interest::PRIORITY),
        )
        .await
        .expect("waited for priority data")
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    /// A stream that fails as Arti's does: with an error of its own type,
    /// and its own message.
    struct Broken(std::io::ErrorKind);

    #[derive(Debug)]
    struct Foreign;

    impl std::fmt::Display for Foreign {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Circuit closed")
        }
    }

    impl std::error::Error for Foreign {}

    impl Broken {
        fn failure(&self) -> std::io::Error {
            std::io::Error::new(self.0, Foreign)
        }
    }

    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(self.failure()))
        }
    }

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(self.failure()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(self.failure()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(self.failure()))
        }
    }

    #[tokio::test]
    async fn a_failure_of_the_stream_is_the_crates_own_of_the_same_kind() {
        use std::io::ErrorKind as Io;
        for (io, kind, said) in [
            (
                Io::ConnectionReset,
                ErrorKind::Reset,
                "the connection through Tor was reset",
            ),
            (
                Io::TimedOut,
                ErrorKind::TimedOut,
                "the connection through Tor timed out",
            ),
            (
                Io::NotConnected,
                ErrorKind::Closed,
                "the connection through Tor was closed",
            ),
            (
                Io::UnexpectedEof,
                ErrorKind::Closed,
                "the connection through Tor was closed",
            ),
            (
                Io::InvalidData,
                ErrorKind::Failed,
                "the operation through Tor failed",
            ),
        ] {
            let mut stream = Stream::new(Broken(io));
            let failures = [
                stream.read(&mut [0; 4]).await.unwrap_err(),
                stream.write(b"data").await.unwrap_err(),
                stream.flush().await.unwrap_err(),
                stream.peek(&mut [0; 4]).await.unwrap_err(),
                stream.try_read(&mut [0; 4]).unwrap_err(),
                stream.try_write(b"data").unwrap_err(),
            ];
            for failure in failures {
                assert_eq!(failure.kind(), io);
                assert_eq!(Error::of(&failure).map(Error::kind), Some(kind));
                assert_eq!(failure.to_string(), said);
                assert!(
                    failure
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<Foreign>()
                        .is_none()
                );
            }
        }
    }
}

//! Whether a relay still answers on a connection, as the system sees it.
//!
//! A relay that goes away without a word, or a network that drops what is
//! sent, leaves a connection open for many minutes: nothing fails until the
//! system gives up. What is sent and not acknowledged tells it in seconds.
//! The client writes often enough for that, since Tor pads a connection that
//! has been quiet for a few seconds.
//!
//! A connection from an address that this machine has lost, as when it moves to
//! another network, carries nothing any more, so it is silent at once.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep};
use underneath_system::tcp::{Awaiting, Connection, Resending, connection, limit_resending};

use super::entries::{Entries, Linked};
use crate::direct::ConnectRelay;
use crate::metrics::Counts;

/// A connection to a relay or a bridge that fails once its other end has
/// gone silent and is of no more use.
pub(super) struct Link {
    stream: TcpStream,
    relay: SocketAddr,
    entries: Entries,
    connect: Arc<dyn ConnectRelay>,
    counts: Arc<Counts>,
    silence: Silence,
    resends: Resends,
    /// Finds out about the connection while it is silent, and is done once
    /// the connection is to be given up.
    doubt: Option<JoinHandle<()>>,
    /// Has the connection counted as open.
    _linked: Linked,
}

impl Link {
    /// Watches `stream`, which `connect` connected to `relay`.
    pub(super) fn new(
        stream: TcpStream,
        relay: SocketAddr,
        entries: Entries,
        connect: Arc<dyn ConnectRelay>,
        counts: Arc<Counts>,
    ) -> Self {
        // What is written is whole already, and small data is not to wait for
        // an acknowledgement of what came before. With a transport, the length
        // of each write and the pause after it are part of the disguise. It
        // fails only for a connection that has ended.
        let _ = stream.set_nodelay(true);
        // The pause before the system sends again doubles each time, so after
        // an outage the connection could take as long again to go on.
        let _ = limit_resending(&stream, LONGEST_PAUSE);
        Self {
            stream,
            relay,
            _linked: entries.link(relay),
            entries,
            connect,
            counts,
            silence: Silence::default(),
            resends: Resends::default(),
            doubt: None,
        }
    }

    /// Fails once the connection is to be given up, and has the task woken
    /// when it is.
    fn check(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        while let Some(change) = self
            .silence
            .poll(cx, &self.stream, &self.counts, &self.resends)
        {
            if let Some(doubt) = self.doubt.take() {
                doubt.abort();
            }
            if change == Change::Answering {
                self.entries.answers();
            } else {
                let (entries, relay) = (self.entries.clone(), self.relay);
                let connect = Arc::clone(&self.connect);
                let silent = Silent {
                    lasted: SILENT,
                    from: self.stream.local_addr().map(|from| from.ip()).ok(),
                    resends: self.resends.clone(),
                };
                self.doubt = Some(tokio::spawn(async move {
                    entries.doubt(relay, silent, connect).await;
                }));
            }
        }
        if let Some(doubt) = &mut self.doubt
            && Pin::new(doubt).poll(cx).is_ready()
        {
            self.doubt = None;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the relay went silent",
            ));
        }
        Ok(())
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(doubt) = self.doubt.take() {
            doubt.abort();
        }
    }
}

impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.silence.wrote();
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.silence.wrote();
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// How often a connection that awaits an acknowledgement is looked at.
const LOOK: Duration = Duration::from_secs(1);

/// How late something may be noticed for that.
pub(super) const SEEN_IN: Duration = LOOK;

/// How long nothing may arrive while an acknowledgement is awaited. The
/// system has sent the data again several times by then, on all but the
/// slowest paths.
const SILENT: Duration = Duration::from_secs(4);

/// The longest pause before the system sends again, where it lets one be set.
/// It still tries for a minute, which is as long as a silent connection is
/// kept.
const LONGEST_PAUSE: Duration = Duration::from_secs(6);

/// A connection that went silent, as [`Entries::doubt`] takes it.
#[derive(Default)]
pub(super) struct Silent {
    /// How long it has been silent.
    pub(super) lasted: Duration,
    /// The address of this machine it is from, if the system says.
    pub(super) from: Option<IpAddr>,
    pub(super) resends: Resends,
}

/// When the system last sent again what a connection's other end did not
/// acknowledge, kept up to date while something is awaited.
#[derive(Clone, Default)]
pub(super) struct Resends(Arc<Mutex<Option<Resent>>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Resent {
    /// How many times it has.
    times: u64,
    /// When the last time was seen.
    pub(super) at: Instant,
    /// How long after that the next one comes.
    after: Duration,
}

impl Resent {
    /// Returns when the system sends again next.
    pub(super) fn next(&self) -> Instant {
        self.at + self.after
    }
}

impl Resends {
    /// Returns the last time, or `None` where the system does not say.
    pub(super) fn last(&self) -> Option<Resent> {
        *crate::locked(&self.0)
    }

    pub(super) fn note(&self, told: Option<Resending>) {
        let mut last = crate::locked(&self.0);
        *last = told.map(|Resending { times, after, .. }| Resent {
            times,
            at: last
                .filter(|last| last.times == times)
                .map_or_else(Instant::now, |last| last.at),
            after,
        });
    }
}

/// How a connection has changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// Nothing arrives, though something is awaited.
    Silent,
    /// Something arrives again.
    Answering,
}

/// Watches one connection. It looks only while something is awaited, so an
/// idle connection wakes nothing.
#[derive(Default)]
struct Silence {
    /// When to look next; `None` while nothing is awaited.
    look: Option<Pin<Box<Sleep>>>,
    /// What had arrived at the last change, and when that was seen.
    seen: Option<(u64, Instant)>,
    silent: bool,
}

impl Silence {
    /// Notes that something was written, which is to be acknowledged.
    fn wrote(&mut self) {
        if self.look.is_none() {
            self.look = Some(Box::pin(tokio::time::sleep(LOOK)));
        }
    }

    /// Looks at `stream` when it is time to, returns a change if there is
    /// one, and has the task woken for the next look otherwise.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        stream: &TcpStream,
        counts: &Counts,
        resends: &Resends,
    ) -> Option<Change> {
        let gone = || stream.local_addr().is_ok_and(crate::direct::is_gone);
        self.poll_with(cx, gone, || {
            let Connection {
                awaiting,
                round_trip,
                resending,
                ..
            } = connection(stream)?;
            resends.note(resending);
            if let Some(round_trip) = round_trip {
                counts.round_trip(round_trip);
            }
            Some(awaiting)
        })
    }

    /// Does as [`Silence::poll`], where `gone` says whether the machine has lost
    /// the connection's address.
    fn poll_with(
        &mut self,
        cx: &mut Context<'_>,
        gone: impl Fn() -> bool,
        awaiting: impl Fn() -> Option<Awaiting>,
    ) -> Option<Change> {
        loop {
            let look = self.look.as_mut()?;
            if look.as_mut().poll(cx) == Poll::Pending {
                return None;
            }
            let now = Instant::now();
            look.as_mut().reset(now + LOOK);
            let arrived = match awaiting() {
                Some(Awaiting::Answer(arrived)) => Some(arrived),
                // A system that does not say is not asked again until the
                // next write.
                _ => None,
            };
            let quiet = match (arrived, self.seen) {
                (Some(arrived), Some((before, since))) if arrived == before => {
                    now.duration_since(since) >= SILENT || !self.silent && gone()
                }
                (Some(arrived), None) if gone() => {
                    self.seen = Some((arrived, now));
                    true
                }
                _ => {
                    self.seen = arrived.map(|arrived| (arrived, now));
                    if arrived.is_none() {
                        self.look = None;
                    }
                    if std::mem::take(&mut self.silent) {
                        return Some(Change::Answering);
                    }
                    false
                }
            };
            if quiet && !std::mem::replace(&mut self.silent, true) {
                return Some(Change::Silent);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    /// Returns the next change, and how long it took.
    async fn next(
        silence: &mut Silence,
        awaiting: impl Fn() -> Option<Awaiting>,
    ) -> (Change, Duration) {
        next_with(silence, false, awaiting).await
    }

    /// The same, where the machine may have lost the address.
    async fn next_with(
        silence: &mut Silence,
        gone: bool,
        awaiting: impl Fn() -> Option<Awaiting>,
    ) -> (Change, Duration) {
        let began = Instant::now();
        let change = poll_fn(|cx| match silence.poll_with(cx, || gone, &awaiting) {
            Some(change) => Poll::Ready(change),
            None => Poll::Pending,
        });
        (change.await, began.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_is_silent_once_nothing_arrives_for_a_while() {
        let mut silence = Silence::default();
        silence.wrote();
        let (change, took) = next(&mut silence, || Some(Awaiting::Answer(7))).await;
        assert_eq!(change, Change::Silent);
        assert_eq!(took, LOOK + SILENT);
        // It is told once, and answers as soon as anything arrives.
        let (change, took) = next(&mut silence, || Some(Awaiting::Answer(8))).await;
        assert_eq!((change, took), (Change::Answering, LOOK));
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_whose_address_is_gone_is_silent_at_once() {
        let mut silence = Silence::default();
        silence.wrote();
        let awaiting = || Some(Awaiting::Answer(7));
        let (change, took) = next_with(&mut silence, true, awaiting).await;
        assert_eq!((change, took), (Change::Silent, LOOK));
        // It is told once.
        let again = next_with(&mut silence, true, awaiting);
        let waited = tokio::time::timeout(Duration::from_secs(60), again).await;
        assert!(waited.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_on_which_anything_arrives_is_not_silent() {
        let mut silence = Silence::default();
        silence.wrote();
        let arrived = std::cell::Cell::new(0);
        let answering = next(&mut silence, || {
            arrived.set(arrived.get() + 1);
            Some(Awaiting::Answer(arrived.get()))
        });
        let waited = tokio::time::timeout(Duration::from_secs(600), answering).await;
        assert!(waited.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_awaits_nothing_is_not_looked_at() {
        for awaited in [None, Some(Awaiting::Nothing)] {
            let mut silence = Silence::default();
            silence.wrote();
            let looks = std::cell::Cell::new(0);
            let idle = next(&mut silence, || {
                looks.set(looks.get() + 1);
                awaited
            });
            let waited = tokio::time::timeout(Duration::from_secs(600), idle).await;
            assert!(waited.is_err());
            assert_eq!(looks.get(), 1);
        }
    }
}

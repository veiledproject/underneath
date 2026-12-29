//! How a session's connections fare, in figures that an application may read
//! and show.
//!
//! Everything here is counted as the application's own traffic passes. Nothing
//! is sent to measure, and nothing is recorded anywhere else.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::locked;

/// How a [`Session`](crate::Session) fares at one moment, from
/// [`Session::metrics`](crate::Session::metrics).
///
/// The totals begin with the session and only grow, also when its Tor client is
/// started again, so the difference of two readings is what happened between
/// them. The connections to relays, and the circuits ready and being built, are
/// those of the moment. Connections outside Tor are in none of the figures.
///
/// No figure names a destination, a relay or an exit relay. Kept over time,
/// they still show when the application was in use and how much it moved, so
/// treat what you store of them as you would a log.
///
/// # Examples
///
/// ```no_run
/// # fn show(session: &underneath::Session) {
/// let metrics = session.metrics();
/// println!("{:?}, {} circuits ready", metrics.condition, metrics.circuits_ready);
/// if let Some(took) = metrics.stream_open_time {
///     println!("a connection takes {} ms to open", took.as_millis());
/// }
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metrics {
    /// What the session's way into the Tor network is like.
    pub condition: Condition,
    /// How many connections to relays are open.
    ///
    /// One or two are usual, and a few while the client starts.
    pub relay_connections: usize,
    /// How long data takes to the relay the client enters by and back.
    ///
    /// It is as the system last measured it on the traffic of an open
    /// connection, the newest of several. `None` before it has, on a system that does not say, and
    /// where a program carries the connection.
    pub relay_round_trip: Option<Duration>,
    /// How many circuits to exit relays are built and not used yet.
    ///
    /// A connection that finds one whose exit relay allows its port begins at
    /// once.
    pub circuits_ready: usize,
    /// How many circuits to exit relays are being built.
    pub circuits_building: usize,
    /// How many circuits to exit relays were built.
    pub circuits_built: u64,
    /// How many circuits to exit relays could not be built.
    pub circuits_failed: u64,
    /// How long a circuit to an exit relay takes to build.
    ///
    /// It is the median of the last ones. `None` before there was one.
    pub circuit_build_time: Option<Duration>,
    /// How many connections through an exit relay were opened.
    ///
    /// One from
    /// [`TcpStream::connect_early`](crate::net::TcpStream::connect_early)
    /// counts once it is returned, whatever becomes of it. Lookups are not
    /// counted.
    pub streams_opened: u64,
    /// How many connections through an exit relay failed to open.
    ///
    /// Each address that a call tries counts for itself. Those the application
    /// stopped waiting for are not counted.
    pub streams_failed: u64,
    /// How many times a connection or a lookup was tried on another circuit.
    ///
    /// This is because an exit relay failed it or did not answer, or a circuit
    /// was lost. The other goes through another exit relay where there is one.
    pub streams_retried: u64,
    /// How long a connection through an exit relay takes to open.
    ///
    /// It is the median of the last ones, each with all its tries on one
    /// address, and without the time the session took to start. Those from
    /// [`TcpStream::connect_early`](crate::net::TcpStream::connect_early) are
    /// left out. `None` before there was one.
    pub stream_open_time: Option<Duration>,
    /// How many connections to onion services were opened.
    pub onion_streams_opened: u64,
    /// How many connections to onion services failed to open.
    ///
    /// Those the application stopped waiting for are not counted.
    pub onion_streams_failed: u64,
    /// How many times an onion service was asked again beside the first
    /// attempt, because it had not answered.
    pub onion_streams_retried: u64,
    /// How long a connection to an onion service takes to open.
    ///
    /// It is the median of the last ones, and mostly longer than through an
    /// exit relay. `None` before there was one.
    pub onion_stream_open_time: Option<Duration>,
    /// How many bytes came from relays.
    ///
    /// All that Tor itself sends is included, and what a bridge's transport
    /// adds is not.
    pub bytes_received: u64,
    /// How many bytes went to relays, counted as those received are.
    pub bytes_sent: u64,
}

/// What a session's way into the Tor network is like, in [`Metrics`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Condition {
    /// The session has not started, or has stopped.
    ///
    /// So it is, too, once a change of its way to the Tor network has failed and
    /// nothing tries again until the next connection.
    NotStarted,
    /// It is connecting to the Tor network.
    Starting,
    /// It carries traffic, as far as it knows.
    Online,
    /// The relay it enters by has gone silent.
    ///
    /// The session is finding out whether the relay or the network is gone.
    /// New connections wait meanwhile, for a few seconds mostly.
    Stalled,
    /// It cannot carry traffic, and keeps trying, as
    /// [`Event::Offline`](crate::Event::Offline) reported.
    Offline,
    /// It was put to sleep by [`Session::suspend`](crate::Session::suspend).
    ///
    /// The next connection wakes it.
    Suspended,
}

/// How many of the last times a median is taken of.
const LAST: usize = 32;

/// The last times that something took.
#[derive(Debug, Default)]
pub(crate) struct Times(VecDeque<Duration>);

impl Times {
    pub(crate) fn add(&mut self, took: Duration) {
        if self.0.len() >= LAST {
            self.0.pop_front();
        }
        self.0.push_back(took);
    }

    pub(crate) fn median(&self) -> Option<Duration> {
        let mut times: Vec<Duration> = self.0.iter().copied().collect();
        if times.is_empty() {
            return None;
        }
        let middle = times.len() / 2;
        Some(*times.select_nth_unstable(middle).1)
    }
}

/// How a stream is counted, by where it leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamKind {
    /// Through an exit relay, and whether it is returned before it is
    /// confirmed.
    Exit { early: bool },
    /// To an onion service.
    Onion,
}

/// The streams of one kind.
#[derive(Debug, Default)]
struct Streams {
    opened: AtomicU64,
    failed: AtomicU64,
    retried: AtomicU64,
    opening: Mutex<Times>,
}

/// What a session counts over all its clients.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    circuits_built: AtomicU64,
    circuits_failed: AtomicU64,
    /// Apart, since an onion service takes several times as long to reach.
    exits: Streams,
    onions: Streams,
    received: AtomicU64,
    sent: AtomicU64,
    building: Mutex<Times>,
}

/// What a client has at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Holding {
    pub(crate) relay_connections: usize,
    pub(crate) relay_round_trip: Option<Duration>,
    pub(crate) circuits_ready: usize,
    pub(crate) circuits_building: usize,
}

/// The round trip of one connection to a relay, as it was last measured.
#[derive(Clone, Debug, Default)]
pub(crate) struct RoundTrip(
    /// In microseconds; zero before it is known.
    Arc<AtomicU64>,
);

impl RoundTrip {
    pub(crate) fn note(&self, round_trip: Duration) {
        let micros = u64::try_from(round_trip.as_micros()).unwrap_or(u64::MAX);
        self.0.store(micros, Ordering::Relaxed);
    }

    pub(crate) fn last(&self) -> Option<Duration> {
        let micros = self.0.load(Ordering::Relaxed);
        (micros > 0).then(|| Duration::from_micros(micros))
    }
}

fn add(count: &AtomicU64, more: u64) {
    // 2^64 bytes would take far longer than any process runs.
    count.fetch_add(more, Ordering::Relaxed);
}

impl Counts {
    /// Notes how a circuit was built: how long that took, or `None` if it
    /// failed.
    pub(crate) fn circuit(&self, took: Option<Duration>) {
        if let Some(took) = took {
            add(&self.circuits_built, 1);
            locked(&self.building).add(took);
        } else {
            add(&self.circuits_failed, 1);
        }
    }

    /// Returns how long the last circuits took to build, mostly.
    pub(crate) fn build_time(&self) -> Option<Duration> {
        locked(&self.building).median()
    }

    /// Returns how long the last streams through an exit relay took to open,
    /// mostly.
    pub(crate) fn open_time(&self) -> Option<Duration> {
        locked(&self.exits.opening).median()
    }

    /// Notes that a stream or a lookup is tried on another circuit.
    pub(crate) fn retried(&self) {
        add(&self.exits.retried, 1);
    }

    /// Notes that an onion service is asked again beside the first attempt.
    pub(crate) fn asked_again(&self) {
        add(&self.onions.retried, 1);
    }

    pub(crate) fn received(&self, bytes: usize) {
        add(&self.received, bytes as u64);
    }

    pub(crate) fn sent(&self, bytes: usize) {
        add(&self.sent, bytes as u64);
    }

    /// Counts the stream that `opening` opens as its `kind`, and its time
    /// unless it is early. One that its caller gives up on is not counted.
    pub(crate) async fn stream<T, E>(
        &self,
        kind: StreamKind,
        opening: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let streams = match kind {
            StreamKind::Exit { .. } => &self.exits,
            StreamKind::Onion => &self.onions,
        };
        let began = tokio::time::Instant::now();
        let opened = opening.await;
        if opened.is_err() {
            add(&streams.failed, 1);
        } else {
            add(&streams.opened, 1);
            if kind != (StreamKind::Exit { early: true }) {
                locked(&streams.opening).add(began.elapsed());
            }
        }
        opened
    }

    /// Returns the figures of a session in `condition` whose client is
    /// `holding` that much.
    pub(crate) fn read(&self, condition: Condition, holding: Holding) -> Metrics {
        let count = |count: &AtomicU64| count.load(Ordering::Relaxed);
        Metrics {
            condition,
            relay_connections: holding.relay_connections,
            relay_round_trip: holding.relay_round_trip,
            circuits_ready: holding.circuits_ready,
            circuits_building: holding.circuits_building,
            circuits_built: count(&self.circuits_built),
            circuits_failed: count(&self.circuits_failed),
            circuit_build_time: self.build_time(),
            streams_opened: count(&self.exits.opened),
            streams_failed: count(&self.exits.failed),
            streams_retried: count(&self.exits.retried),
            stream_open_time: self.open_time(),
            onion_streams_opened: count(&self.onions.opened),
            onion_streams_failed: count(&self.onions.failed),
            onion_streams_retried: count(&self.onions.retried),
            onion_stream_open_time: locked(&self.onions.opening).median(),
            bytes_received: count(&self.received),
            bytes_sent: count(&self.sent),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXIT: StreamKind = StreamKind::Exit { early: false };

    #[tokio::test(start_paused = true)]
    async fn streams_to_onion_services_are_counted_apart() {
        let counts = Counts::default();
        for (kind, seconds) in [(EXIT, 1), (StreamKind::Onion, 9), (StreamKind::Onion, 9)] {
            let opening = async {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                Ok::<_, ()>(())
            };
            counts.stream(kind, opening).await.unwrap();
        }
        counts
            .stream(StreamKind::Onion, async { Err::<(), _>(()) })
            .await
            .unwrap_err();
        counts.asked_again();
        let metrics = counts.read(Condition::Online, Holding::default());
        assert_eq!((metrics.streams_opened, metrics.streams_failed), (1, 0));
        assert_eq!(metrics.streams_retried, 0);
        assert_eq!(metrics.stream_open_time, Some(Duration::from_secs(1)));
        assert_eq!(counts.open_time(), Some(Duration::from_secs(1)));
        assert_eq!(metrics.onion_streams_opened, 2);
        assert_eq!(metrics.onion_streams_failed, 1);
        assert_eq!(metrics.onion_streams_retried, 1);
        assert_eq!(metrics.onion_stream_open_time, Some(Duration::from_secs(9)));
    }

    #[tokio::test(start_paused = true)]
    async fn streams_are_counted_and_timed_unless_early() {
        let counts = Counts::default();
        for seconds in [1, 5, 2] {
            let opening = async {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                Ok::<_, ()>(())
            };
            counts.stream(EXIT, opening).await.unwrap();
        }
        for _ in 0..5 {
            let early = StreamKind::Exit { early: true };
            let opening = async { Ok::<_, ()>(()) };
            counts.stream(early, opening).await.unwrap();
        }
        counts
            .stream(EXIT, async { Err::<(), _>(()) })
            .await
            .unwrap_err();
        let given_up = counts.stream(EXIT, std::future::pending::<Result<(), ()>>());
        let _ = tokio::time::timeout(Duration::from_secs(9), given_up).await;
        let metrics = counts.read(Condition::Online, Holding::default());
        assert_eq!((metrics.streams_opened, metrics.streams_failed), (8, 1));
        assert_eq!(metrics.stream_open_time, Some(Duration::from_secs(2)));
    }

    #[test]
    fn a_median_is_of_the_last_times_alone() {
        let mut times = Times::default();
        assert_eq!(times.median(), None);
        for _ in 0..LAST {
            times.add(Duration::from_secs(1000));
        }
        for _ in 0..LAST {
            times.add(Duration::from_secs(1));
        }
        assert_eq!(times.0.len(), LAST);
        assert_eq!(times.median(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn a_round_trip_is_told_once_it_is_measured() {
        let round_trip = RoundTrip::default();
        assert_eq!(round_trip.last(), None);
        round_trip.clone().note(Duration::from_millis(40));
        assert_eq!(round_trip.last(), Some(Duration::from_millis(40)));
    }
}

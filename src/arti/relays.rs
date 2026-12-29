//! The connections to relays that Arti's runtime asks for, made by the
//! application.
//!
//! Arti never listens, and its runtime gives it no datagram sockets and no
//! Unix sockets. The Tor client uses neither; if a later version asked for
//! one, the request would be refused rather than served from the system.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::oneshot;

use super::built_in::Carried;
use super::entries::{Enter, Entries, GoRound, Turn};
use super::silence::Link;
use super::trial::{Progress, Watched};
use crate::bridge::Stage;
use crate::direct::ConnectRelay;
use crate::metrics::{Counts, RoundTrip};

/// How long a trial connection to a relay may take.
const TRIAL: Duration = Duration::from_secs(10);

/// How long Arti is waited for to let go of a connection that was cut.
const LET_GO: Duration = Duration::from_secs(5);

/// Connects to the relays that Arti asks for, through the application, and
/// can cut the connections it made.
#[derive(Clone)]
pub(crate) struct Relays {
    connect: Arc<dyn ConnectRelay>,
    open: Arc<Mutex<Open>>,
    entries: Entries,
    counts: Arc<Counts>,
    /// Where a trial of a bridge notes how far it has come.
    progress: Option<Arc<Progress>>,
}

/// The connections to relays that Arti holds.
#[derive(Default)]
struct Open {
    /// How many have been made: the number of the next.
    made: u64,
    /// How many bytes have arrived on all of them.
    arrived: u64,
    connections: HashMap<u64, Held>,
    vain: Option<Vain>,
}

/// The connections that ended with nothing to show for them, since something
/// last came from a relay on any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Vain {
    pub(crate) connections: u64,
    /// When the first of them ended.
    pub(crate) since: tokio::time::Instant,
}

/// How many bytes show that a connection to a relay works. One that is made
/// brings more with its handshakes, and one that a filter ends brings less.
const SIGN_OF_LIFE: u64 = 1024;

/// A connection from when it is begun to when it ends, however it does: the
/// Tor client drops one that nothing answers.
struct Attempt {
    open: Arc<Mutex<Open>>,
    arrived: u64,
    /// Its turn, for one to a relay whose address is known.
    turn: Option<Turn>,
}

impl Attempt {
    fn new(open: &Arc<Mutex<Open>>, turn: Option<Turn>) -> Self {
        Self {
            open: Arc::clone(open),
            arrived: 0,
            turn,
        }
    }

    /// Notes that `bytes` more have come.
    fn arrived(&mut self, bytes: usize) {
        let bytes = bytes as u64;
        self.arrived = self.arrived.saturating_add(bytes);
        let mut open = crate::locked(&self.open);
        open.arrived = open.arrived.saturating_add(bytes);
        if self.arrived >= SIGN_OF_LIFE {
            open.vain = None;
            drop(open);
            if let Some(turn) = &mut self.turn {
                turn.answered();
            }
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if self.arrived < SIGN_OF_LIFE {
            let mut open = crate::locked(&self.open);
            let vain = open.vain.get_or_insert_with(|| Vain {
                connections: 0,
                since: tokio::time::Instant::now(),
            });
            vain.connections = vain.connections.saturating_add(1);
        }
    }
}

/// What cuts one connection, and says when it is gone.
struct Held {
    /// The relay it is connected to; `None` until Arti has said which
    /// bridge a transport built in is to reach.
    relay: Option<SocketAddr>,
    /// Whether it is connected. One by a transport built in is held before.
    made: bool,
    round_trip: RoundTrip,
    cut: oneshot::Sender<()>,
    gone: oneshot::Receiver<()>,
}

impl Relays {
    /// Connects by `connect`, and counts in `counts` what passes.
    pub(crate) fn new(connect: Arc<dyn ConnectRelay>, counts: Arc<Counts>) -> Self {
        Self {
            connect,
            open: Arc::default(),
            entries: Entries::default(),
            counts,
            progress: None,
        }
    }

    /// Connects as [`Relays::new`] does, and notes in `progress` how far a
    /// connection has come.
    pub(super) fn watched(connect: Arc<dyn ConnectRelay>, progress: Arc<Progress>) -> Self {
        let connect = Watched {
            connect,
            progress: Arc::clone(&progress),
        };
        Self {
            progress: Some(progress),
            ..Self::new(Arc::new(connect), Arc::default())
        }
    }

    /// Returns how many connections to relays are open, and the round trip of
    /// the last one made of those it is known of.
    pub(super) fn count(&self) -> (usize, Option<Duration>) {
        let open = crate::locked(&self.open);
        let made = || open.connections.iter().filter(|(_, held)| held.made);
        let known = made().filter_map(|(number, held)| Some((number, held.round_trip.last()?)));
        let last = known.max_by_key(|(number, _)| *number);
        (made().count(), last.map(|(_, round_trip)| round_trip))
    }

    /// Returns whether a relay went silent, and what became of it is not known
    /// yet, or none answers.
    pub(super) fn stalled(&self) -> bool {
        self.entries.stalled()
    }

    /// Limits how many new relays are connected to from here on.
    pub(crate) fn limit(&self) {
        self.entries.limit();
    }

    /// Has `go_round` called when a relay is to be gone round, and later.
    pub(super) fn go_round_by(&self, go_round: Box<dyn GoRound>) {
        self.entries.go_round_by(go_round);
    }

    /// Waits until a stream may ask Arti for a circuit.
    ///
    /// # Errors
    ///
    /// Fails if no relay is found to enter by.
    pub(super) async fn enter(&self) -> std::io::Result<Enter> {
        self.entries.enter(&*self.connect).await
    }

    /// Returns whether a relay is known to work.
    pub(super) fn work(&self) -> bool {
        self.entries.work()
    }

    /// Returns whether no relay answers any more, where that is known.
    pub(crate) fn unanswered(&self) -> bool {
        self.entries.unanswered()
    }

    /// Has the relays tried again, if none answered and it is time to.
    pub(super) fn look_again(&self) {
        self.entries.look_again(Arc::clone(&self.connect));
    }

    /// Returns how many bytes have arrived from relays.
    pub(crate) fn arrived(&self) -> u64 {
        crate::locked(&self.open).arrived
    }

    /// Returns the connections begun in vain, if there were any since
    /// something last came.
    pub(crate) fn vain(&self) -> Option<Vain> {
        crate::locked(&self.open).vain
    }

    /// Holds `stream`, which `attempt` connected to `relay`, for as long as
    /// Arti does.
    fn hold(
        &self,
        attempt: Attempt,
        relay: Option<SocketAddr>,
        stream: Carrier,
        round_trip: RoundTrip,
    ) -> RelayStream {
        let (cut, cuts) = oneshot::channel();
        let (going, gone) = oneshot::channel();
        let mut open = crate::locked(&self.open);
        let number = open.made;
        open.made += 1;
        let made = matches!(stream, Carrier::Direct(_));
        let held = Held {
            relay,
            made,
            round_trip,
            cut,
            gone,
        };
        open.connections.insert(number, held);
        RelayStream {
            stream,
            attempt,
            counts: Arc::clone(&self.counts),
            cuts: Some(cuts),
            listed: Listed {
                open: Arc::clone(&self.open),
                number,
                made,
                _going: going,
            },
        }
    }

    /// Tries a new connection to each relay that Arti is connected to, all
    /// at once, and closes it again. Returns the open connections whose
    /// relay was reached, by number, and the first failure.
    ///
    /// It runs with the crate's own runtime entered. Trials still under way
    /// end when its future is dropped.
    pub(crate) async fn try_again(&self) -> (Vec<u64>, Option<std::io::Error>) {
        let open: Vec<(u64, SocketAddr)> = crate::locked(&self.open)
            .connections
            .iter()
            .filter_map(|(number, held)| Some((*number, held.relay?)))
            .collect();
        let relays: BTreeSet<SocketAddr> = open.iter().map(|(_, relay)| *relay).collect();
        let mut trials = tokio::task::JoinSet::new();
        for relay in relays {
            let connect = Arc::clone(&self.connect);
            trials.spawn(async move {
                let tried = tokio::time::timeout(TRIAL, connect.connect(relay)).await;
                let tried = tried.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
                (relay, tried.map(drop))
            });
        }
        let mut reached = BTreeSet::new();
        let mut failure = None;
        while let Some(tried) = trials.join_next().await {
            match tried {
                Ok((relay, Ok(()))) => {
                    reached.insert(relay);
                }
                Ok((_, Err(error))) => failure = failure.or(Some(error)),
                Err(ended) => failure = failure.or(Some(std::io::Error::other(ended))),
            }
        }
        let reached = open
            .into_iter()
            .filter(|(_, relay)| reached.contains(relay))
            .map(|(number, _)| number)
            .collect();
        (reached, failure)
    }

    /// Cuts the connections of these numbers that are still open, and waits
    /// for Arti to let go of them, for a few seconds at most. Arti then
    /// makes a new connection for the next circuit.
    ///
    /// It runs with the crate's own runtime entered.
    pub(crate) async fn cut(&self, numbers: &[u64]) {
        let going: Vec<oneshot::Receiver<()>> = {
            let mut open = crate::locked(&self.open);
            numbers
                .iter()
                .filter_map(|number| open.connections.remove(number))
                .map(|held| {
                    let _ = held.cut.send(());
                    held.gone
                })
                .collect()
        };
        let _ = tokio::time::timeout(LET_GO, async {
            for gone in going {
                // Nothing is sent: it ends when the connection is dropped.
                let _ = gone.await;
            }
        })
        .await;
    }
}

/// A connection's place among the open ones, given up when it is dropped.
struct Listed {
    open: Arc<Mutex<Open>>,
    number: u64,
    /// Whether it was noted as made.
    made: bool,
    _going: oneshot::Sender<()>,
}

impl Listed {
    /// Notes that the connection is one to `relay`.
    fn reaches(&self, relay: SocketAddr) {
        if let Some(held) = crate::locked(&self.open).connections.get_mut(&self.number) {
            held.relay = Some(relay);
        }
    }

    /// Notes that the connection is made.
    fn is_made(&mut self) {
        if !std::mem::replace(&mut self.made, true)
            && let Some(held) = crate::locked(&self.open).connections.get_mut(&self.number)
        {
            held.made = true;
        }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        crate::locked(&self.open).connections.remove(&self.number);
    }
}

/// What carries a connection to a relay.
enum Carrier {
    /// The connection itself.
    Direct(Link),
    /// A transport built in, over the connection to a bridge.
    BuiltIn(Carried),
}

/// A connection to a relay, in the form Arti reads and writes.
pub(crate) struct RelayStream {
    stream: Carrier,
    attempt: Attempt,
    counts: Arc<Counts>,
    /// Completes when the connection is cut; `None` once it has been.
    cuts: Option<oneshot::Receiver<()>>,
    /// Dropped last, so the connection counts as gone once it is closed.
    listed: Listed,
}

impl RelayStream {
    /// Counts what was `written`, and returns it.
    fn wrote(&self, written: Poll<std::io::Result<usize>>) -> Poll<std::io::Result<usize>> {
        // What a transport built in is asked on this machine goes nowhere.
        if let Poll::Ready(Ok(bytes)) = written
            && self.listed.made
        {
            self.counts.sent(bytes);
        }
        written
    }

    /// Fails once the connection has been cut, and wakes the task when it
    /// is.
    fn check(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        if let Some(cuts) = &mut self.cuts {
            if Pin::new(cuts).poll(cx).is_pending() {
                return Ok(());
            }
            self.cuts = None;
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "the connection to the relay was replaced",
        ))
    }
}

impl futures_io::AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        let mut read = tokio::io::ReadBuf::new(buffer);
        let was_made = self.listed.made;
        let this = &mut *self;
        let polled = match &mut this.stream {
            Carrier::Direct(stream) => {
                tokio::io::AsyncRead::poll_read(Pin::new(stream), cx, &mut read)
            }
            Carrier::BuiltIn(carried) => {
                let polled = carried.poll_read(cx, &mut read, |bridge| this.listed.reaches(bridge));
                if carried.is_open() {
                    this.listed.is_made();
                }
                polled
            }
        };
        let arrived = read.filled().len();
        if arrived > 0 {
            this.attempt.arrived(arrived);
            if was_made {
                this.counts.received(arrived);
            }
        }
        polled.map_ok(|()| arrived)
    }
}

impl futures_io::AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        let written = match &mut self.stream {
            Carrier::Direct(stream) => {
                tokio::io::AsyncWrite::poll_write(Pin::new(stream), cx, data)
            }
            Carrier::BuiltIn(carried) => carried.poll_write(cx, data),
        };
        self.wrote(written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        let written = match &mut self.stream {
            Carrier::Direct(stream) => {
                tokio::io::AsyncWrite::poll_write_vectored(Pin::new(stream), cx, data)
            }
            Carrier::BuiltIn(carried) => carried.poll_write_vectored(cx, data),
        };
        self.wrote(written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stream {
            Carrier::Direct(stream) => tokio::io::AsyncWrite::poll_flush(Pin::new(stream), cx),
            Carrier::BuiltIn(carried) => carried.poll_flush(cx),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stream {
            Carrier::Direct(stream) => tokio::io::AsyncWrite::poll_shutdown(Pin::new(stream), cx),
            Carrier::BuiltIn(carried) => carried.poll_shutdown(cx),
        }
    }
}

impl tor_rtcompat::StreamOps for RelayStream {}

/// A listener, which Arti is never given. It is also its own stream of
/// connections, which has none either.
pub(crate) enum NoListener {}

impl tor_rtcompat::NetStreamListener<SocketAddr> for NoListener {
    type Stream = RelayStream;
    type Incoming = Self;

    fn incoming(self) -> Self {
        self
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match *self {}
    }
}

impl futures_core::Stream for NoListener {
    type Item = std::io::Result<(RelayStream, SocketAddr)>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match *self {}
    }
}

impl tor_rtcompat::NetStreamProvider<SocketAddr> for Relays {
    type Stream = RelayStream;
    type Listener = NoListener;
    type ConnectOptions = tor_rtcompat::TcpConnectOptions;
    type ListenOptions = tor_rtcompat::TcpListenOptions;

    fn connect<'s, 'a, 'o, 'f>(
        &'s self,
        address: &'a SocketAddr,
        _options: &'o Self::ConnectOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<RelayStream>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            if let Some(transport) = super::built_in::at(*address) {
                let round_trip = RoundTrip::default();
                let carried = Carried::new(
                    transport,
                    Arc::clone(&self.connect),
                    (self.entries.clone(), round_trip.clone()),
                    self.progress.clone(),
                );
                let attempt = Attempt::new(&self.open, None);
                return Ok(self.hold(attempt, None, Carrier::BuiltIn(carried), round_trip));
            }
            // Before the attempt begins: one that waited in vain says nothing
            // about the network.
            self.entries.check(*address)?;
            let turn = self.entries.turn(*address).await?;
            let attempt = Attempt::new(&self.open, Some(turn));
            let stream = loop {
                let connected = self.connect.connect(*address).await;
                if !self.entries.went(*address, &connected) {
                    break connected?;
                }
                // Arti gives up in a few seconds, and only then leaves the
                // relay alone for longer.
                Entries::pause().await;
            };
            let round_trip = RoundTrip::default();
            // How far away a program on this machine is says nothing.
            let measured = if self.connect.is_a_program(*address) {
                RoundTrip::default()
            } else {
                round_trip.clone()
            };
            let link = Link::new(
                stream,
                *address,
                self.entries.clone(),
                Arc::clone(&self.connect),
                measured,
            );
            if let Some(progress) = &self.progress {
                // No transport comes in between.
                progress.pass(Stage::Transport);
            }
            Ok(self.hold(attempt, Some(*address), Carrier::Direct(link), round_trip))
        })
    }

    fn listen<'s, 'a, 'o, 'f>(
        &'s self,
        _address: &'a SocketAddr,
        _options: &'o Self::ListenOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<NoListener>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }
}

/// Stands in for Unix sockets and datagram sockets in Arti's runtime, and
/// refuses every request for one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Nothing;

// On systems without Unix sockets, Arti's type for their addresses has no
// values, so none can be requested. There the system's runtime takes this
// one's place, and it has nothing to give either.
#[cfg(unix)]
impl tor_rtcompat::NetStreamProvider<std::os::unix::net::SocketAddr> for Nothing {
    type Stream = tor_rtcompat::unimpl::FakeStream;
    type Listener = tor_rtcompat::unimpl::FakeListener<std::os::unix::net::SocketAddr>;
    type ConnectOptions = tor_rtcompat::UnixConnectOptions;
    type ListenOptions = tor_rtcompat::UnixListenOptions;

    fn connect<'s, 'a, 'o, 'f>(
        &'s self,
        _address: &'a std::os::unix::net::SocketAddr,
        _options: &'o Self::ConnectOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Self::Stream>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }

    fn listen<'s, 'a, 'o, 'f>(
        &'s self,
        _address: &'a std::os::unix::net::SocketAddr,
        _options: &'o Self::ListenOptions,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Self::Listener>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        'o: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }
}

/// A datagram socket, which Arti is never given.
pub(crate) enum NoDatagrams {}

impl tor_rtcompat::UdpSocket for NoDatagrams {
    fn recv<'s, 'b, 'f>(
        &'s self,
        _buffer: &'b mut [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<(usize, SocketAddr)>> + Send + 'f>>
    where
        's: 'f,
        'b: 'f,
        Self: 'f,
    {
        match *self {}
    }

    fn send<'s, 'd, 't, 'f>(
        &'s self,
        _data: &'d [u8],
        _to: &'t SocketAddr,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        't: 'f,
        Self: 'f,
    {
        match *self {}
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match *self {}
    }
}

impl tor_rtcompat::UdpProvider for Nothing {
    type UdpSocket = NoDatagrams;

    fn bind<'s, 'a, 'f>(
        &'s self,
        _address: &'a SocketAddr,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<NoDatagrams>> + Send + 'f>>
    where
        's: 'f,
        'a: 'f,
        Self: 'f,
    {
        Box::pin(unsupported())
    }
}

/// Refuses a request for something Arti is never given.
fn unsupported<T>() -> std::future::Ready<std::io::Result<T>> {
    std::future::ready(Err(std::io::Error::from(std::io::ErrorKind::Unsupported)))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use tor_rtcompat::NetStreamProvider as _;
    use tor_rtcompat::UdpProvider as _;

    use super::*;

    /// Connects to loopback while the way is open, and refuses otherwise.
    #[derive(Default)]
    struct Way {
        closed: std::sync::atomic::AtomicBool,
    }

    impl ConnectRelay for Way {
        fn connect(&self, relay: SocketAddr) -> crate::direct::RelayConnecting<'_> {
            Box::pin(async move {
                if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(std::io::ErrorKind::NetworkUnreachable.into());
                }
                crate::direct::relay(relay, None).await
            })
        }
    }

    /// A connection is cut only if a new one reaches its relay: the task
    /// that reads it is woken with an error, and the connections that are
    /// not cut go on.
    #[tokio::test]
    async fn a_connection_is_cut_only_once_its_relay_is_reached_again() {
        use futures_io::AsyncRead as _;
        use tor_rtcompat::NetStreamProvider as _;

        let listen = || {
            let listener =
                crate::direct::std_listen(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
            let address = listener.local_addr().unwrap();
            (listener, address)
        };
        let (_one, first) = listen();
        let (two, second) = listen();
        let way = Arc::new(Way::default());
        let relays = Relays::new(Arc::clone(&way) as Arc<dyn ConnectRelay>, Arc::default());
        let options = tor_rtcompat::TcpConnectOptions::default();
        let mut cut = relays.connect(&first, &options).await.unwrap();
        let kept = relays.connect(&second, &options).await.unwrap();

        // No way to any relay: nothing is cut.
        way.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        let (reached, failure) = relays.try_again().await;
        assert_eq!(reached, [] as [u64; 0]);
        assert_eq!(
            failure.unwrap().kind(),
            std::io::ErrorKind::NetworkUnreachable
        );
        way.closed.store(false, std::sync::atomic::Ordering::SeqCst);

        // The second relay is gone: only the first is reached.
        drop(two);
        let (reached, failure) = relays.try_again().await;
        assert_eq!(reached.len(), 1);
        assert!(failure.is_some());

        // A read that waits is woken by the cut, and the cut waits for the
        // connection to be dropped.
        let reading = tokio::spawn(async move {
            let mut buffer = [0; 1];
            std::future::poll_fn(|cx| Pin::new(&mut cut).poll_read(cx, &mut buffer)).await
        });
        tokio::task::yield_now().await;
        tokio::time::timeout(Duration::from_secs(4), relays.cut(&reached))
            .await
            .unwrap();
        assert_eq!(
            reading.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionAborted
        );
        assert_eq!(crate::locked(&relays.open).connections.len(), 1);
        // A number whose connection is gone cuts nothing.
        relays.cut(&reached).await;
        drop(kept);
        assert!(crate::locked(&relays.open).connections.is_empty());
        let (reached, failure) = relays.try_again().await;
        assert!(reached.is_empty() && failure.is_none());
    }

    /// One connection that works ends the count, and one that worked is not
    /// in vain when it ends.
    #[test]
    fn connections_that_brought_nothing_are_counted_until_something_comes() {
        let open = Arc::new(Mutex::new(Open::default()));
        let vain = || crate::locked(&open).vain.map(|vain| vain.connections);
        let mut works = Attempt::new(&open, None);
        works.arrived(5000);
        let mut filtered = Attempt::new(&open, None);
        filtered.arrived(7);
        assert_eq!(vain(), None);
        drop(filtered);
        drop(Attempt::new(&open, None));
        assert_eq!(vain(), Some(2));
        works.arrived(1);
        assert_eq!(vain(), None);
        drop(works);
        assert_eq!(vain(), None);
        assert_eq!(crate::locked(&open).arrived, 5008);
    }

    #[tokio::test]
    async fn arti_is_given_no_datagram_socket_and_no_unix_socket() {
        let unsupported = std::io::ErrorKind::Unsupported;
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert_eq!(
            Nothing
                .bind(&loopback)
                .await
                .err()
                .map(|error| error.kind()),
            Some(unsupported)
        );
        #[cfg(unix)]
        {
            let path =
                std::os::unix::net::SocketAddr::from_pathname("/nonexistent/socket").unwrap();
            let options = tor_rtcompat::UnixConnectOptions::default();
            assert_eq!(
                Nothing
                    .connect(&path, &options)
                    .await
                    .err()
                    .map(|error| error.kind()),
                Some(unsupported)
            );
            let options = tor_rtcompat::UnixListenOptions::default();
            assert_eq!(
                Nothing
                    .listen(&path, &options)
                    .await
                    .err()
                    .map(|error| error.kind()),
                Some(unsupported)
            );
        }
    }
}

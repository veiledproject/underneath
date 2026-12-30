//! A session: one run of the Tor client, from its first use to its end, in
//! a working folder of its own. The state kept between runs is put there
//! when the client starts, and taken back when the session ends.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::Net;
use crate::arti::{Tor, Vain};
use crate::client::Client;
use crate::config::{Config, RelaySetup};
use crate::direct::{ConnectRelay, RelayConnecting};
use crate::error::{Error, ErrorKind};
use crate::gate::Exposure;
use crate::pathfinder::{LONGEST, Pathfinder, Reading, Verdict};
use crate::reach::{Mode, Reach, Way};
use crate::state::{Restored, Store};
use crate::working_dir::WorkingDir;

/// Receives [`Event`]s: the session's observers, or a handle's.
///
/// It is application code, called on the tasks that maintain the session.
/// Every call is made under `catch_unwind` by [`Observer::tell`], so a
/// panic in it leaves nothing half-updated that a caller could see: the
/// panic is contained there and the caller carries on. That is why the
/// type is `UnwindSafe` and `RefUnwindSafe`, and with it every type that
/// holds one: `Config`, `Session`, `Net` and the types made from a `Net`.
#[derive(Clone)]
pub(crate) struct Observer(Arc<dyn Fn(&Event) + Send + Sync>);

impl std::panic::UnwindSafe for Observer {}
impl std::panic::RefUnwindSafe for Observer {}

impl Observer {
    pub(crate) fn new(observer: impl Fn(&Event) + Send + Sync + 'static) -> Self {
        Self(Arc::new(observer))
    }

    /// Returns an observer that calls this one, then `next`.
    pub(crate) fn then(&self, next: impl Fn(&Event) + Send + Sync + 'static) -> Self {
        let earlier = self.clone();
        Self::new(move |event| {
            earlier.tell(event);
            next(event);
        })
    }

    /// Reports `event`. If the observer panics, the panic is contained and
    /// the caller carries on.
    pub(crate) fn tell(&self, event: &Event) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)(event)));
    }
}

/// Something that happens in a session, for an application that reports
/// it.
///
/// Each event goes to the session's observer, set with
/// [`Config::on_event`](crate::Config::on_event). Some also go to the
/// observer of a handle, set with
/// [`Net::observed`](crate::Net::observed): each variant says which.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The session is connecting to the Tor network, which it does the first
    /// time a connection needs it. This mostly takes from a second to a minute.
    ///
    /// Reported to the session's observer, and to the observer of the
    /// handle whose call started it.
    Starting,
    /// The session tries to reach the Tor network by `way`, as its
    /// [`Reach`](crate::Reach) allows.
    ///
    /// Reported for each way as it is tried, to the same observers as
    /// [`Event::Starting`].
    #[non_exhaustive]
    Trying {
        /// The way being tried.
        way: Way,
    },
    /// The session could not reach the Tor network by `way`, and has left
    /// it. If there is another to try, [`Event::Trying`] follows; if not,
    /// the start fails.
    ///
    /// Reported to the same observers as [`Event::Starting`].
    #[non_exhaustive]
    NotReached {
        /// The way that was left.
        way: Way,
        /// What was wrong, as far as the session can tell in that time. A
        /// clock that is wrong is often reported as
        /// [`Blockage::Filtered`], since the Tor client takes longer to be
        /// sure of it.
        why: Blockage,
    },
    /// What the session kept from its last run could not be used, and has
    /// been discarded: this start takes as long as a first one.
    ///
    /// Reported to the same observers as [`Event::Starting`].
    StateDiscarded,
    /// The session was asked to keep what speeds up its next start, but
    /// cannot this run: there is no folder for it, or the folder does not
    /// belong to the user alone or cannot be locked. Nothing is read,
    /// written or wiped, and this start takes as long as a first one. It
    /// is also reported once the client has started if a kept state is
    /// there that this run could not hold, open or read: it is left as it
    /// is, and nothing is sealed over it.
    ///
    /// Reported to the same observers as [`Event::Starting`].
    StateNotKept,
    /// The session has started, and connections through the Tor network can
    /// be made.
    ///
    /// Only an automatic session has always connected by then: another that
    /// starts from what it kept can be ready before.
    ///
    /// Reported to the same observers as [`Event::Starting`].
    #[non_exhaustive]
    Ready {
        /// The way it goes by.
        way: Way,
        /// Whether the client started from what the session kept from its
        /// last run. `false` for a first start, and for a start whose kept
        /// state was discarded or could not be kept.
        from_kept_state: bool,
        /// How long the call that started the client took, from
        /// [`Event::Starting`] to now. A start that an earlier call began
        /// and left unfinished counts from this call.
        took: Duration,
    },
    /// The Tor network recommends a newer release of the crate: this build
    /// still works, but lacks features the network expects.
    ///
    /// Reported to the session's observer alone, once, as the client
    /// starts, from the directory it starts with. A recommendation the
    /// network makes while the client runs is not reported; a requirement
    /// is, with [`Event::Obsolete`].
    #[non_exhaustive]
    Outdated {
        /// What this build lacks, in Tor's notation of its subprotocols,
        /// such as `Link=6`.
        lacking: String,
    },
    /// The Tor network no longer accepts this release of the crate, and the
    /// session has disconnected from it.
    ///
    /// Every connection through Tor fails with [`ErrorKind::Obsolete`]
    /// until the application is built with a newer release. Direct
    /// connections continue.
    ///
    /// Reported to the session's observer alone.
    #[non_exhaustive]
    Obsolete {
        /// What this build lacks, in Tor's notation of its subprotocols.
        lacking: String,
    },
    /// The gate admitted something outside Tor, as the session allows:
    /// `exposure`, to `to`, such as a direct connection to an address of
    /// this machine or its network, or a Unix socket.
    ///
    /// It is sent when the gate admits the attempt, before it is made, so
    /// it does not say the connection was made or the datagram sent. It is
    /// not a log of traffic either: datagrams are reported once per host,
    /// within a rate, as [`UdpSocket`](crate::net::UdpSocket) explains, and
    /// nothing is reported unless an observer is given. The application can
    /// warn its user of it. Refusing the exposure, with
    /// [`Config::refuse`](crate::Config::refuse), makes it fail instead.
    ///
    /// Reported to the session's observer, and to the observer of the
    /// handle whose call caused it. The exposures of the client's own
    /// connections to relays at private addresses go to the session's
    /// observer alone, as do those of a bridge tried with
    /// [`Session::check_bridge`]; those of a pluggable transport, admitted
    /// as the client starts, go where [`Event::Starting`] goes.
    #[non_exhaustive]
    Exposed {
        /// What leaves Tor's protection.
        exposure: Exposure,
        /// Where it goes.
        to: crate::gate::Endpoint,
    },
    /// The onion address `address` is reachable: it is announced on the Tor
    /// network (its descriptor is published), and clients can connect.
    ///
    /// Reported when the first client reaches the address, or when the Tor
    /// client has finished a whole round of uploads of the descriptor,
    /// whichever comes first. Reported each time the address becomes
    /// reachable, for example after the Tor client was offline, to the
    /// session's observer and to the observer of the handle the first
    /// listener on the address was bound with.
    #[non_exhaustive]
    Reachable {
        /// The onion address, with `.onion`.
        address: String,
    },
    /// The onion address `address` is no longer reachable, or cannot be
    /// announced at all.
    ///
    /// It is reported at once when the address cannot be announced, and
    /// when trouble with an address that was reachable, such as failing
    /// introduction points or uploads of its descriptor, has lasted six
    /// minutes with no client reaching the address, as when the session
    /// went offline. A new round of uploads of the descriptor does not make
    /// the address unreachable: the last one still stands. After trouble the
    /// session keeps trying, and [`Event::Reachable`] reports when the
    /// address is reachable again; an address that cannot be announced is
    /// given up until it is listened on anew. Reported to the same observers as that event.
    #[non_exhaustive]
    Unreachable {
        /// The onion address, with `.onion`.
        address: String,
    },
    /// The session has lost its connection to the Tor network, because of
    /// `why`.
    ///
    /// Connections and lookups through Tor wait or fail until
    /// [`Event::Online`] reports that it is back. The session keeps trying on
    /// its own, and an automatic one ([`Reach::automatic`]) goes another way
    /// after three minutes. Only reported once the session has started, and
    /// to the session's observer alone.
    #[non_exhaustive]
    Offline {
        /// What the client finds in its way.
        why: Blockage,
    },
    /// The session is connected to the Tor network again, after
    /// [`Event::Offline`], by the same way or by another.
    ///
    /// Reported to the session's observer alone.
    Online,
    /// A direct connection to `to` failed, made from `from` if the system
    /// had assigned it a local address, which the error itself cannot
    /// report. The connection's error says why it failed.
    ///
    /// Reported to the session's observer, and to the observer of the
    /// handle the connection was made with.
    #[non_exhaustive]
    ConnectFailed {
        /// Where it was going.
        to: std::net::SocketAddr,
        /// Where it was made from.
        from: Option<std::net::SocketAddr>,
    },
    /// A connection or datagram from `from`, a public address, reached a
    /// listener or socket on a private address outside Tor, as through a
    /// router's forwarded port, and was dropped unread.
    ///
    /// Reported to the session's observer, and to the observer of the
    /// handle the listener or socket was made with. Each source is reported
    /// once while it is among the last 256 the session dropped from, and at
    /// most 256 new sources are reported at once and one more per second
    /// after that: whoever sends to a forwarded port chooses how many
    /// arrive, and must not be able to flood the observer.
    #[non_exhaustive]
    Dropped {
        /// Where it came from.
        from: std::net::SocketAddr,
    },
}

/// What keeps the session from the Tor network, as far as it can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Blockage {
    /// This machine seems to have no network: no connection to the Tor
    /// network is made at all.
    NoNetwork,
    /// Connections to the Tor network are made but fail as they start: the
    /// network this machine is on seems to block Tor. Bridges, which
    /// [`Config::bridge`](crate::Config::bridge) adds, may get through.
    Filtered,
    /// The Tor network cannot be reached for another reason.
    TorUnreachable,
    /// This machine's clock is far enough off that what the Tor network
    /// sends does not seem valid. Setting the clock right fixes it.
    ClockSkewed,
    /// The session has no up-to-date list of the Tor network's relays (in
    /// Tor's terms, its directory), and cannot get one.
    NoRelayList,
    /// The name of a server that reaching Tor takes could not be looked up,
    /// that of a bridge or of the service that gives bridges, and no
    /// connection was begun without it. The resolver that was asked, which
    /// [`Config::bridge_lookup`](crate::Config::bridge_lookup) says, failed
    /// or had no address that can be used, and the session remembers none from
    /// before.
    ServerNotFound,
}

impl Blockage {
    /// Returns a short description, as used in messages.
    pub fn description(self) -> &'static str {
        match self {
            Self::NoNetwork => "this machine seems to have no network",
            Self::Filtered => "the network seems to filter Tor",
            Self::TorUnreachable => "the Tor network cannot be reached",
            Self::ClockSkewed => "this machine's clock is off",
            Self::NoRelayList => "no list of the Tor network's relays can be had",
            Self::ServerNotFound => "the name of a server that leads to Tor could not be looked up",
        }
    }
}

impl std::fmt::Display for Blockage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.description())
    }
}

/// A program's network: its connection to the Tor network, and what it
/// keeps between runs.
///
/// Create one with [`Session::new`], and make connections, listeners and
/// datagram sockets from its handle, [`Session::net`]. The session connects
/// to the Tor network the first time a connection needs it, or when
/// [`Session::start`] asks it to.
///
/// Operations that affect the whole session are made on it: the names the
/// application gives, the keys of onion services, and its end. A [`Net`]
/// carries the network operations and has options of its own, and a
/// handle's options never change the session. A `Net` gives no way back to
/// its `Session`, so code given only a handle can do no more than the
/// handle allows. Cloning is cheap, and every clone is the same session.
///
/// To start faster on its next run, the session keeps what it learned of
/// the Tor network (its state), as [`Keep`](crate::Keep) says, with nothing
/// for the application to do. It is sealed while the session runs:
/// shortly after the session connects, and whenever what it learned
/// changes (a new consensus, or new guards, in Tor's terms). When the
/// session ends, it is sealed once more. A process that runs for weeks and
/// is then killed still starts quickly. The session ends when the
/// last handle on it is dropped, counting every `Session` and every
/// [`Net`] of it; an application that wants to end it at a moment of its
/// choosing, and to know whether the state was sealed, calls
/// [`Session::close`].
#[derive(Clone)]
pub struct Session {
    shared: Arc<Shared>,
}

/// What a session and its [`Net`] handles share.
pub(crate) struct Shared {
    /// The session itself, for the task that maintains its state.
    me: Weak<Shared>,
    /// The public sources that traffic was dropped from, so each is
    /// reported once, within a budget.
    dropped: Mutex<crate::net::udp::Admitted>,
    config: Config,
    client: Mutex<Option<Arc<Client>>>,
    /// Ends the client that a start in progress has begun, so a stop
    /// reaches it before it is fully a client.
    begun: Mutex<Option<crate::arti::Ender>>,
    /// Shows how the client that a start in progress has begun fares.
    gauge: Mutex<Weak<crate::arti::Gauge>>,
    /// The clients ended since the folder was last sealed and removed,
    /// whose tasks are waited for before it is.
    ended: Mutex<Vec<crate::arti::Ender>>,
    /// Their holds on the folder: a client writes there once more as the last
    /// of what holds it lets it go, which need not be one of its tasks.
    held: Mutex<Vec<crate::arti::FolderHeld>>,
    /// The working folder and kept state of the running client.
    running: Mutex<Option<Running>>,
    /// Held while the session ends, so a second call to end it waits for
    /// a seal in progress instead of returning while the first still
    /// writes.
    closing: Mutex<()>,
    /// Whether the Tor network requires what the build lacks, in which case
    /// nothing starts the client again.
    obsolete: AtomicBool,
    /// What starting works with, held by the single caller that starts the
    /// client while the others wait.
    starting: StartLock,
    /// Whether the session has stopped, in which case nothing starts the
    /// client again.
    stopped: Arc<AtomicBool>,
    /// How its connections fare, over all its clients.
    counts: Arc<crate::metrics::Counts>,
    /// The addresses the application gives for names.
    names: Mutex<crate::names::Names>,
    /// The client authorization keys, by service.
    ///
    /// They are put in the client's key store when it starts, and when they
    /// are added while it runs. The lock is held while the client is put in
    /// place and while a key is added to or removed from it, so the two
    /// always agree.
    keys: Mutex<std::collections::HashMap<String, crate::onion::ClientKey>>,
    /// The client keys held for the connections of a handle of
    /// [`Net::with_client_key`], by service, while any is being made. Locked
    /// after `keys`, never before.
    leases: Mutex<std::collections::HashMap<String, Lease>>,
    /// The keys of the onion addresses the session may listen on, by
    /// address.
    onion_keys: Mutex<std::collections::HashMap<String, crate::onion::OnionKey>>,
    /// The onion addresses being listened on, while any of their listeners
    /// exists, and those whose key the client's key store already holds.
    listening: Mutex<Listened>,
    trials: Trials,
    /// How the session may reach the Tor network, which its connections to
    /// relays look at too.
    reach: Arc<Mutex<Arc<Reach>>>,
    /// How many calls start the client, or wait to.
    starts: AtomicUsize,
    /// How many tasks of the session's own change its way now, which is one
    /// at most.
    changes: AtomicUsize,
    /// Whether the application was last told that the session is offline.
    offline: AtomicBool,
    /// Whether the client that was left was asleep, for the next to be.
    asleep: AtomicBool,
    /// Whether a task starts the client again by and by.
    starting_later: AtomicBool,
    /// Whether the client was left for another, and none is in its place yet.
    left: AtomicBool,
    /// How many tasks of the session's own hold it while they change its way.
    changing: AtomicUsize,
    /// The bridges the Tor Project gave, once the kept state has been looked
    /// into or it has been asked.
    given: Mutex<Option<Vec<crate::bridge::Bridge>>>,
}

/// How many bridges a session tries at a time.
const MOST_TRIALS: usize = 4;

/// The trials of bridges under way, and what they share.
struct Trials {
    /// Taken by each trial for as long as it lasts.
    turns: tokio::sync::Semaphore,
    /// Ends each trial under way, by its number, and the programs.
    under_way: Mutex<std::collections::HashMap<u64, crate::arti::Ender>>,
    /// The number of the next trial.
    next: AtomicU64,
    /// The programs of the transports, once a trial has needed one, with
    /// the folder they work in, which is removed after they are ended.
    programs: Mutex<Option<(Arc<crate::arti::Programs>, WorkingDir)>>,
}

impl Default for Trials {
    fn default() -> Self {
        Self {
            turns: tokio::sync::Semaphore::new(MOST_TRIALS),
            under_way: Mutex::default(),
            next: AtomicU64::new(0),
            programs: Mutex::default(),
        }
    }
}

impl Trials {
    /// Waits for a turn to try a bridge. There is none, and no wait, once the
    /// session has stopped.
    async fn turn(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.turns.acquire().await.ok()
    }

    /// Ends the trials under way and the programs, and lets no other begin.
    fn end(&self) {
        // Whoever waits for a turn learns that the session has stopped.
        self.turns.close();
        let under_way = std::mem::take(&mut *crate::locked(&self.under_way));
        for ender in under_way.values() {
            ender.end();
        }
        if let Some((programs, _)) = &*crate::locked(&self.programs) {
            programs.ender().end();
        }
    }

    /// Ends the programs, and removes the folder they worked in once what
    /// used it has ended.
    fn clear(&self) {
        let programs = crate::locked(&self.programs).take();
        if let Some((programs, folder)) = programs {
            programs.ender().end();
            let _ = programs.ender().wait();
            drop(folder);
        }
    }
}

/// A trial's place among those under way, given up when it is dropped.
struct UnderWay<'a>(&'a Trials, u64);

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        crate::locked(&self.0.under_way).remove(&self.1);
    }
}

/// The onion addresses a session listens on.
#[derive(Default)]
struct Listened {
    running: std::collections::HashMap<String, Weak<crate::arti::Listening>>,
    /// How many names have been given out. Each launch of an address is
    /// filed in the client's key store and working folder under a name of
    /// its own, a number of the session's, which reveals nothing about the
    /// address. A name is never given out twice: the Tor client's tasks of
    /// an earlier launch hold its files for some time after its last
    /// listener is gone, and a launch that fails may leave its key filed.
    named: usize,
}

impl Listened {
    /// Returns a name never given out before.
    fn name(&mut self) -> String {
        self.named += 1;
        format!("o{}", self.named)
    }

    /// Returns the addresses that have a listener.
    fn live(&self) -> Vec<Arc<crate::arti::Listening>> {
        self.running
            .values()
            .filter_map(Weak::upgrade)
            .filter(|listening| !listening.ports().is_closed())
            .collect()
    }
}

/// The streams a listener accepts, for every task waiting for one: each is
/// woken when a stream arrives, whichever asked last.
pub(crate) struct Streams {
    incoming: tokio::sync::mpsc::Receiver<crate::Stream>,
    waiting: Arc<Waiting>,
}

/// The tasks waiting for one of a listener's streams.
#[derive(Default)]
struct Waiting(Mutex<Vec<std::task::Waker>>);

/// How many tasks may wait for one listener's streams before all are woken
/// to ask again. This is more than any application has waiting, and bounds
/// what a caller that polls with ever-new wakers can make the listener
/// hold.
const MOST_WAITING: usize = 1024;

impl Waiting {
    /// Wakes every waiting task.
    fn wake_all(&self) {
        drop(self.take());
    }

    /// Removes every waiting task, to be woken once no lock is held.
    fn take(&self) -> Woken {
        Woken(std::mem::take(&mut *crate::locked(&self.0)))
    }
}

/// Wakers to be woken, which happens when this is dropped: after the
/// caller has released the locks it holds, so a waker that calls back into
/// the listener finds it free.
#[derive(Default)]
pub(crate) struct Woken(Vec<std::task::Waker>);

impl Drop for Woken {
    fn drop(&mut self) {
        for waker in self.0.drain(..) {
            waker.wake();
        }
    }
}

impl std::task::Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.wake_all();
    }
}

impl Streams {
    fn new(incoming: tokio::sync::mpsc::Receiver<crate::Stream>) -> Self {
        Self {
            incoming,
            waiting: Arc::default(),
        }
    }

    /// Returns the next stream, or `None` once the address is no longer
    /// listened on, with the tasks to wake once the caller has released
    /// its locks.
    ///
    /// A waiting task is woken when a stream arrives, and so is every other
    /// waiting task. The channel wakes only the last caller, so it is polled
    /// with the listener's own waker, which wakes them all, and each polls
    /// again. The caller is registered before the channel is polled, so no
    /// stream can arrive unseen in between, and is taken off again if it
    /// does not wait.
    pub(crate) fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> (std::task::Poll<Option<crate::Stream>>, Woken) {
        let mut woken = Woken::default();
        {
            let mut waiting = crate::locked(&self.waiting.0);
            if waiting.len() >= MOST_WAITING {
                woken.0.append(&mut waiting);
            }
            if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
        }
        let waker = std::task::Waker::from(Arc::clone(&self.waiting));
        let polled = self
            .incoming
            .poll_recv(&mut std::task::Context::from_waker(&waker));
        if polled.is_ready() {
            // The channel wakes no one for the next stream until it is
            // polled again, so the other waiting tasks poll it now; the
            // caller, which got its answer, is not among them.
            let mut others = self.waiting.take();
            others.0.retain(|waker| !waker.will_wake(cx.waker()));
            woken.0.append(&mut others.0);
        }
        (polled, woken)
    }

    /// Ends the queue: streams waiting to be accepted are dropped, which
    /// ends them, and every later call returns `None`.
    fn close(&mut self) {
        self.incoming.close();
        while self.incoming.try_recv().is_ok() {}
    }
}

/// The streams a listener on one port of an onion address accepts, and
/// what keeps the address listened on meanwhile.
///
/// The channel of `streams` holds 64, which is the listener's backlog: a
/// stream beyond those not yet accepted is refused.
pub(crate) struct OnionIncoming {
    pub(crate) streams: Streams,
    pub(crate) addr: crate::onion::OnionAddr,
    listening: Arc<crate::arti::Listening>,
}

impl OnionIncoming {
    /// Waits until the address is reachable, or fails at the first failure
    /// to publish it. `ended` gives the error for a client that has ended.
    pub(crate) async fn reachable(
        mut reach: tokio::sync::watch::Receiver<crate::arti::Publication>,
        ended: impl Fn() -> std::io::Error,
    ) -> std::io::Result<()> {
        loop {
            match *reach.borrow_and_update() {
                crate::arti::Publication::Reachable => return Ok(()),
                crate::arti::Publication::Broken => {
                    return Err(Error::new(ErrorKind::NotPublished).into());
                }
                // What was reported before the client ended no longer holds.
                crate::arti::Publication::Ended => return Err(ended()),
                crate::arti::Publication::Publishing => {}
            }
            reach.changed().await.map_err(|_| ended())?;
        }
    }

    /// Returns the next stream accepted on the port, or `None` once the
    /// Tor client has ended, with the tasks to wake once the caller has
    /// released its locks.
    ///
    /// A stream that was waiting to be accepted when the client ended is
    /// not handed out: it came from a client that no longer runs.
    pub(crate) fn poll_accept(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> (std::task::Poll<Option<crate::Stream>>, Woken) {
        if self.listening.ports().is_closed() {
            self.streams.close();
            return (std::task::Poll::Ready(None), Woken::default());
        }
        self.streams.poll_recv(cx)
    }

    /// Returns how close the address is to being reachable, as it changes.
    pub(crate) fn reach(&self) -> tokio::sync::watch::Receiver<crate::arti::Publication> {
        self.listening.reach()
    }
}

impl Drop for OnionIncoming {
    /// Removes the port's listener, and stops listening on the address
    /// once the last of its ports has gone.
    fn drop(&mut self) {
        self.listening.ports().remove(self.addr.port());
    }
}

impl Drop for Shared {
    /// Ends the session if the application did not, since the last handle
    /// on it has been dropped. The client is ended first, and its tasks
    /// have stopped before the state is sealed and the folder removed.
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Ended, not only released: anyone still holding the client would
        // keep it running in a folder that is about to be removed.
        self.end_client(false);
        let _ = self.end();
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

/// The lock on what starting the client works with.
///
/// A start that is cut short at any point, as when its future is dropped,
/// leaves what it holds consistent for the next start to continue with. A
/// panic that unwinds through a start cuts it short in the same way, so
/// nothing behind this lock is left half-updated, and the lock is
/// `UnwindSafe` and `RefUnwindSafe`, as the standard library's mutex is.
#[derive(Default)]
struct StartLock(tokio::sync::Mutex<Starting>);

impl std::panic::UnwindSafe for StartLock {}
impl std::panic::RefUnwindSafe for StartLock {}

impl std::ops::Deref for StartLock {
    type Target = tokio::sync::Mutex<Starting>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// What starting the client works with.
#[derive(Default)]
struct Starting {
    working: Option<WorkingDir>,
    /// The kept state, once the client has started with it.
    store: Option<Store>,
    /// Where the search for a way to the Tor network has got to.
    finder: Option<Pathfinder>,
    /// What that search is for. Once the session is to reach the Tor network
    /// in another manner, it begins anew.
    sought: Option<Arc<Reach>>,
    /// What that search has tried of the Tor Project's bridges.
    tries: Tries,
    /// What that search has still to ask the Tor Project for.
    asking: Asking,
    /// Whether the working folder holds the restored kept state and no
    /// start from it has failed. When one fails, whichever call it fails
    /// in starts again from nothing.
    warm: bool,
    /// Whether a start from nothing, made because the start from the kept
    /// state failed, is in progress or was cut short. The folder then holds
    /// neither the kept state nor that of a started client, and whether the
    /// kept state was at fault is unknown.
    over: bool,
}

/// What a search has still to ask the Tor Project for, should it come to that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fetch-bridges"),
    expect(dead_code, reason = "nobody is asked without the feature")
)]
enum Asking {
    /// The bridges it has for the country.
    #[default]
    Bridges,
    /// Those it gives by default, having none for the country that the
    /// session can use.
    Defaults,
    /// Nothing more: it has answered.
    Nothing,
}

/// One thing tried to get on by bridges the Tor Project gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tried {
    /// One of the bridges.
    Bridge(crate::bridge::Bridge),
    /// Asking the Tor Project for some, openly.
    #[cfg(feature = "fetch-bridges")]
    AskingOpenly,
    /// Asking it through this meek bridge.
    #[cfg(feature = "fetch-bridges")]
    AskingThrough(crate::bridge::Bridge),
}

/// How long each was tried, in all, by the starts of one search. A start cut
/// short leaves it to the next, which would otherwise begin with the same
/// ones for ever.
#[derive(Debug, Default)]
pub(crate) struct Tries(Mutex<Vec<(Tried, Duration)>>);

/// How long something is tried in starts that are cut short before it counts
/// as having failed.
const TRIED_ENOUGH: Duration = Duration::from_secs(8);

impl Tries {
    /// Returns whether `what` has failed, or was tried for long enough.
    pub(crate) fn is_over(&self, what: &Tried) -> bool {
        crate::locked(&self.0)
            .iter()
            .any(|(tried, time)| tried == what && *time >= TRIED_ENOUGH)
    }

    /// Notes that `what` is tried from now on, until the return value is
    /// dropped.
    pub(crate) fn begin(&self, what: Tried) -> Try<'_> {
        Try {
            tries: self,
            what,
            since: std::time::Instant::now(),
            noted: false,
        }
    }

    fn clear(&mut self) {
        crate::locked(&self.0).clear();
    }

    /// Sets how long `what` was tried by what `time` returns for the time
    /// until now.
    fn note(&self, what: &Tried, time: impl FnOnce(Duration) -> Duration) {
        let mut tries = crate::locked(&self.0);
        match tries.iter_mut().find(|(tried, _)| tried == what) {
            Some((_, before)) => *before = time(*before),
            None => tries.push((what.clone(), time(Duration::ZERO))),
        }
    }
}

/// Something being tried.
pub(crate) struct Try<'a> {
    tries: &'a Tries,
    what: Tried,
    since: std::time::Instant,
    /// Whether how it ended is noted already.
    noted: bool,
}

impl Try<'_> {
    /// Notes how it ended. What worked may be tried again.
    pub(crate) fn ended(mut self, works: bool) {
        let time = if works { Duration::ZERO } else { TRIED_ENOUGH };
        self.tries.note(&self.what, |_| time);
        self.noted = true;
    }
}

impl Drop for Try<'_> {
    fn drop(&mut self) {
        if !self.noted {
            let passed = self.since.elapsed();
            self.tries.note(&self.what, |before| before + passed);
        }
    }
}

/// One more in a count, for as long as it exists.
struct Counted<'a>(&'a AtomicUsize);

impl<'a> Counted<'a> {
    fn one_more(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Starting {
    /// Searches for a way with `finder` from here on, or ends the search.
    fn search(&mut self, finder: Option<Pathfinder>) {
        self.finder = finder;
        self.tries.clear();
        self.asking = Asking::default();
    }

    /// Seals what is worth keeping, once, and removes the working folder.
    fn end(&mut self, quiet: bool) -> std::io::Result<()> {
        self.forget_a_start_over_cut_short();
        let saved = match (&mut self.store, &self.working) {
            (Some(store), Some(working)) => seal_at_end(store, working.path(), quiet),
            _ => Ok(()),
        };
        self.working = None;
        self.store = None;
        self.warm = false;
        saved
    }

    /// Releases the folder and the state of a start from nothing that was
    /// cut short, so nothing of it is sealed over the kept state and the
    /// next start begins with the kept state again. A state has failed only
    /// once a start from nothing has worked from beginning to end.
    fn forget_a_start_over_cut_short(&mut self) {
        if std::mem::take(&mut self.over) {
            self.working = None;
            self.store = None;
            self.warm = false;
        }
    }
}

/// The working folder and kept state of a client that has started.
struct Running {
    working: WorkingDir,
    store: Option<Store>,
}

impl Running {
    /// Seals the state as it stands, unless it is what was sealed last.
    fn seal_changed(&mut self) {
        if let Some(store) = &mut self.store {
            // A failed seal keeps the previous one; the next attempt may
            // work.
            let _ = store.save_changed(self.working.path());
        }
    }

    /// Seals the state once more, and removes the working folder.
    fn end(mut self, quiet: bool) -> std::io::Result<()> {
        match &mut self.store {
            Some(store) => seal_at_end(store, self.working.path(), quiet),
            None => Ok(()),
        }
    }
}

/// Seals the state in `work` as a client ends, if the client's tasks are
/// `quiet`. Otherwise one of them may still be writing in the folder, so
/// nothing is sealed, and the seal made while the client ran is kept.
fn seal_at_end(store: &mut Store, work: &std::path::Path, quiet: bool) -> std::io::Result<()> {
    if quiet {
        store.save(work)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the Tor client's tasks had not stopped, so the state sealed while it ran is kept",
        ))
    }
}

/// How long after the client can build circuits its state is first sealed:
/// after Arti has written down its guards, which it does once a minute.
const FIRST_SEAL: Duration = Duration::from_secs(75);

/// How often the state is checked for a change and sealed if it changed:
/// its guards, which Arti writes down as they change.
const SEAL_EVERY: Duration = Duration::from_mins(10);

/// How long after a consensus is taken the state is sealed, so the
/// microdescriptors fetched after it are included.
const AFTER_CONSENSUS: Duration = Duration::from_secs(90);

/// The crate's own connections to the relays, set up as the application
/// asks.
///
/// The Tor network's directory lists public addresses. A bridge the
/// application names may be at a loopback or local network address, and
/// so may the address a transport's program gives for itself; on a private
/// network, which a build with the feature can join, any relay may be. A
/// connection to one of those is a direct connection that the application
/// asked for through its configuration, and it passes through the gate
/// like any other: reported as the exposure of its zone, the first time
/// for each address, and refused if the session refuses that zone.
struct OwnRelays {
    setup: Option<RelaySetup<crate::net::TcpSocket>>,
    udp_setup: Option<RelaySetup<crate::bridge::RelayUdpSocket>>,
    gate: crate::gate::Gate,
    observer: Option<Observer>,
    /// The private addresses already reported to the observer.
    told: Mutex<std::collections::HashSet<std::net::SocketAddr>>,
    /// Who looks up the names of bridges' servers.
    lookup: crate::bridge::Lookup,
    /// Whether the session is on a private network.
    private_network: bool,
    /// The bridges that alone may be connected to, if the relays may not.
    only: Option<OnlyBridges>,
    /// What a client goes by, once it is one's connections.
    going: Option<Going>,
    /// How the connections went, in all.
    went: Arc<Went>,
}

/// How many connections to relays were begun, and how many of them were made
/// or failed for want of a network.
///
/// The Tor client gives up on a connection that nothing answers by dropping
/// it, so one is counted as it begins.
#[derive(Default)]
pub(crate) struct Went {
    begun: AtomicU64,
    no_network: AtomicU64,
    made: AtomicU64,
    /// How many lookups of a bridge's server failed.
    not_found: AtomicU64,
}

impl Went {
    fn note<T>(&self, tried: &std::io::Result<T>) {
        use std::io::ErrorKind as Io;
        let count = match tried {
            Ok(_) => &self.made,
            Err(error) if matches!(error.kind(), Io::NetworkUnreachable | Io::NetworkDown) => {
                &self.no_network
            }
            Err(_) => return,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    /// Notes a lookup that failed with `error`. For want of a network, it
    /// counts as the connection it was for.
    fn note_not_found(&self, error: &std::io::Error) {
        use std::io::ErrorKind as Io;
        if matches!(error.kind(), Io::NetworkUnreachable | Io::NetworkDown) {
            self.begun.fetch_add(1, Ordering::Relaxed);
            self.no_network.fetch_add(1, Ordering::Relaxed);
        } else {
            self.not_found.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns how many connections were begun that did not fail for want of
    /// a network.
    fn others(&self) -> u64 {
        let no_network = self.no_network.load(Ordering::Relaxed);
        self.begun
            .load(Ordering::Relaxed)
            .saturating_sub(no_network)
    }

    /// Returns why none of the connections led to Tor.
    fn why(&self) -> Blockage {
        if self.no_network.load(Ordering::Relaxed) > 0 && self.others() == 0 {
            Blockage::NoNetwork
        } else if self.not_found.load(Ordering::Relaxed) > 0 && self.others() == 0 {
            Blockage::ServerNotFound
        } else {
            Blockage::TorUnreachable
        }
    }

    /// Returns the counts, with what `fares` says of the client.
    fn reading(&self, fares: &crate::arti::Fares, ready: bool) -> Reading {
        Reading {
            ready,
            fraction: fares.fraction,
            arrived: fares.arrived,
            blockage: fares.blockage,
            no_network: self.no_network.load(Ordering::Relaxed),
            others: self.others(),
            made: self.made.load(Ordering::Relaxed),
            not_found: self.not_found.load(Ordering::Relaxed),
        }
    }
}

/// What a client that uses bridges alone may connect to.
struct OnlyBridges {
    /// The addresses the bridges' lines give.
    at: Vec<std::net::SocketAddr>,
    /// The addresses found for the servers that lines name. Those of an
    /// earlier lookup stay: a connection to one may be open or under way.
    found: Mutex<std::collections::HashSet<std::net::SocketAddr>>,
    /// Whether a program serves one of the bridges: the client reaches it at
    /// a loopback address that the program chooses.
    by_program: bool,
}

impl OnlyBridges {
    fn new(bridges: &[crate::bridge::Bridge], config: &Config) -> Self {
        let by_program = |bridge: &crate::bridge::Bridge| {
            bridge.transport().is_some_and(|name| {
                config
                    .transports
                    .iter()
                    .any(|transport| transport.serves(name))
            })
        };
        Self {
            // The program connects to its bridges, not the client.
            at: bridges
                .iter()
                .filter(|bridge| !by_program(bridge))
                .flat_map(crate::arti::addresses_of)
                .collect(),
            found: Mutex::default(),
            by_program: bridges.iter().any(by_program),
        }
    }

    fn admits(&self, relay: std::net::SocketAddr) -> bool {
        self.at.contains(&relay)
            || self.is_a_program(relay)
            || crate::locked(&self.found).contains(&relay)
    }

    /// Returns whether `relay` is where a transport's program listens. A
    /// connection to it says nothing about the network.
    fn is_a_program(&self, relay: std::net::SocketAddr) -> bool {
        self.by_program && relay.ip().is_loopback() && !self.at.contains(&relay)
    }

    fn found(&self, addresses: &[std::net::SocketAddr]) {
        let mut found = crate::locked(&self.found);
        if found.len() >= MOST_FOUND {
            found.clear();
        }
        found.extend(addresses);
    }
}

/// How many private relay addresses are remembered as reported before they
/// are forgotten and reported again.
const MOST_TOLD: usize = 256;

/// How many addresses of bridges' servers are remembered before they are
/// forgotten: several lookups of every bridge a session takes.
const MOST_FOUND: usize = 4096;

/// What connections are made for, and whether the session, which reaches the
/// Tor network as `reach` says by then, may still make them. Some of it goes on
/// by itself for as long as the application does not look after the call it
/// belongs to.
struct Going {
    what: For,
    reach: Arc<Mutex<Arc<Reach>>>,
}

/// What connections are made for.
enum For {
    /// A client that goes by a way, with these bridges.
    Client(Way, Vec<crate::bridge::Bridge>),
    /// What a start does before it has a client: it asks for bridges and tries
    /// them. It ends with any change of how Tor is reached.
    Start(Arc<Reach>),
    /// A request the application makes, until the session has stopped.
    #[cfg(feature = "fetch-bridges")]
    Call(crate::bridge::Request, Arc<AtomicBool>),
}

impl Going {
    fn may_go_on(&self) -> bool {
        let reach = Arc::clone(&crate::locked(&self.reach));
        match &self.what {
            For::Client(way, bridges) => reach.allows(*way, bridges),
            For::Start(begun_with) => Arc::ptr_eq(begun_with, &reach),
            #[cfg(feature = "fetch-bridges")]
            For::Call(request, stopped) => {
                !stopped.load(Ordering::SeqCst) && reach.restricted(request.clone()) == *request
            }
        }
    }

    /// Fails if no more connections may be made.
    fn check(going: Option<&Self>) -> std::io::Result<()> {
        if going.is_some_and(|going| !going.may_go_on()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the session goes by this way no more",
            ));
        }
        Ok(())
    }
}

impl OwnRelays {
    fn new(config: &Config) -> Self {
        Self {
            // The application's code runs inside one of the Tor client's
            // tasks. If it panics, that connection fails and the task
            // carries on, as `RelaySetup::call` sees to.
            setup: config.relay_setup.clone(),
            udp_setup: config.relay_udp_setup.clone(),
            gate: config.gate.clone(),
            observer: config.observer.clone(),
            told: Mutex::default(),
            lookup: config.bridge_lookup.clone(),
            private_network: config.on_private_network(),
            only: None,
            going: None,
            went: Arc::default(),
        }
    }

    /// Returns the connections of a client that goes by `way`, with
    /// `bridges` if that is through them, for as long as `reach` allows it.
    fn by(
        way: Way,
        bridges: &[crate::bridge::Bridge],
        reach: &Arc<Mutex<Arc<Reach>>>,
        config: &Config,
    ) -> Self {
        Self {
            only: way
                .is_by_bridges()
                .then(|| OnlyBridges::new(bridges, config)),
            ..Self::while_going(For::Client(way, bridges.to_vec()), reach, config)
        }
    }

    /// Returns the connections made for `what`, for as long as `reach` allows
    /// it.
    fn while_going(what: For, reach: &Arc<Mutex<Arc<Reach>>>, config: &Config) -> Self {
        Self {
            going: Some(Going {
                what,
                reach: Arc::clone(reach),
            }),
            ..Self::new(config)
        }
    }

    /// Admits a connection to `relay` if it is at a public address, or at
    /// a private one the gate admits, and refuses it otherwise.
    fn admit(&self, relay: std::net::SocketAddr) -> std::io::Result<()> {
        // A relay of the directory, unlike a bridge, is not checked before
        // the start: an address no connection can be made to would reach
        // this machine or its network unseen by the gate.
        if !crate::net::zone::is_destination(relay.ip()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a relay at an address no connection can be made to",
            ));
        }
        Going::check(self.going.as_ref())?;
        // Whatever the Tor client asks for, and whyever.
        if self.only.as_ref().is_some_and(|only| !only.admits(relay)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "a relay that is none of the bridges the session uses",
            ));
        }
        let Some(exposure) = Exposure::of(crate::net::zone::zone_of(relay)) else {
            return Ok(());
        };
        let first = {
            let mut told = crate::locked(&self.told);
            if told.len() >= MOST_TOLD {
                told.clear();
            }
            told.insert(relay)
        };
        self.gate
            .admit(exposure, &crate::gate::Endpoint::Inet(relay), &|event| {
                if first && let Some(observer) = &self.observer {
                    observer.tell(&event);
                }
            })
    }
}

impl ConnectRelay for OwnRelays {
    fn connect(&self, relay: std::net::SocketAddr) -> RelayConnecting<'_> {
        Box::pin(async move {
            self.admit(relay)?;
            if self.is_a_program(relay) {
                return crate::direct::relay(relay, self.setup.as_ref()).await;
            }
            self.went.begun.fetch_add(1, Ordering::Relaxed);
            let connected = crate::direct::relay(relay, self.setup.as_ref()).await;
            self.went.note(&connected);
            connected
        })
    }

    fn datagrams(&self, server: std::net::SocketAddr) -> crate::direct::RelayOpening<'_> {
        Box::pin(async move {
            self.admit(server)?;
            self.went.begun.fetch_add(1, Ordering::Relaxed);
            let opened = crate::direct::relay_datagrams(server, self.udp_setup.as_ref())
                .inspect_err(|error| self.went.note::<()>(&Err(error.kind().into())))?;
            let went = Arc::clone(&self.went);
            Ok(opened.once_answered(move || went.note(&Ok(()))))
        })
    }

    // The machines are not known yet, and none is a bridge's own: the socket
    // refuses those that are not on the Internet.
    fn peers(&self, v6: bool) -> crate::direct::PeersOpening<'_> {
        Box::pin(async move {
            Going::check(self.going.as_ref())?;
            let setup = self.udp_setup.as_ref();
            let opened = crate::direct::relay_peers(v6, setup, self.private_network)?;
            // It opens without a network too, so it counts once one answers.
            let went = Arc::clone(&self.went);
            Ok(opened.once_answered(move || {
                went.begun.fetch_add(1, Ordering::Relaxed);
                went.note(&Ok(()));
            }))
        })
    }

    fn is_a_program(&self, relay: std::net::SocketAddr) -> bool {
        let only = self.only.as_ref();
        only.is_some_and(|only| only.is_a_program(relay))
    }

    // Not an exposure: like the connection to a relay, it is what reaching
    // Tor takes.
    fn find_server<'a>(&'a self, server: &'a str, port: u16) -> crate::direct::Finding<'a> {
        Box::pin(async move {
            Going::check(self.going.as_ref())?;
            let found =
                crate::direct::bridge_server(&self.lookup, self.private_network, server, port)
                    .await
                    .inspect_err(|error| self.went.note_not_found(error))?;
            if let Some(only) = &self.only {
                only.found(&found);
            }
            Ok(found)
        })
    }
}

impl Session {
    /// Creates a session as `config` describes. Nothing is created or
    /// opened until the client is needed.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::{Config, Keep, Session};
    ///
    /// let session = Session::new(Config::new("myapp").keep(Keep::Nothing))?;
    /// # drop(session);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput`, holding an
    /// [`ErrorKind::InvalidConfig`], if the configuration cannot be used:
    /// an application name that is not a plain file name, a name given to
    /// [`Config::resolve`](crate::Config::resolve) that the address book
    /// cannot hold, a hosts file, a folder for the state or a base of the
    /// working folder that is not named by a full path on this machine, an
    /// identity shorter than 16 bytes or longer than 1 KiB, a private
    /// network without authorities or with one at an address no connection
    /// can be made to, a pluggable transport given to a sandboxed session
    /// or while the session refuses [`Exposure::Transport`] or
    /// [`Exposure::Loopback`], a bridge at an address no connection can be
    /// made to, a bridge that names a transport that is neither built in nor
    /// served by a [`Transport`](crate::bridge::Transport), a bridge whose
    /// line lacks what a transport built in needs or gives it more than 510
    /// bytes of parameters, a webtunnel, meek, dnstt or snowflake bridge with a
    /// placeholder for its address and a server that is not on the Internet
    /// ([`Bridge::with_addr`](crate::bridge::Bridge::with_addr)), one whose
    /// server would be looked up by a session that refuses it
    /// ([`Lookup::refused`](crate::bridge::Lookup::refused)), or
    /// a bridge at a private address the session refuses. These are checked without touching the
    /// file system or the network. What only the system can tell, such as
    /// whether a transport's program is safe to run, is checked when the
    /// client starts.
    pub fn new(mut config: Config) -> std::io::Result<Self> {
        config.check()?;
        config.bridge_lookup = config.bridge_lookup.for_a_session();
        // The keys move into the maps the session changes, which hold the
        // only copy: a key removed or replaced leaves no copy behind.
        let client_keys = std::mem::take(&mut config.client_keys);
        let onion_keys = std::mem::take(&mut config.onion_keys);
        Ok(Self {
            shared: Arc::new_cyclic(|me| Shared {
                me: me.clone(),
                client: Mutex::default(),
                begun: Mutex::default(),
                gauge: Mutex::default(),
                ended: Mutex::default(),
                held: Mutex::default(),
                running: Mutex::default(),
                closing: Mutex::default(),
                obsolete: AtomicBool::new(false),
                starting: StartLock::default(),
                stopped: Arc::default(),
                counts: Arc::default(),
                names: Mutex::new(config.names.clone()),
                keys: Mutex::new(
                    client_keys
                        .into_iter()
                        .map(|key| (key.service().to_owned(), key))
                        .collect(),
                ),
                leases: Mutex::default(),
                onion_keys: Mutex::new(
                    onion_keys
                        .into_iter()
                        .map(|key| (key.service().to_owned(), key))
                        .collect(),
                ),
                listening: Mutex::default(),
                reach: Arc::new(Mutex::new(Arc::new(config.how_to_reach()))),
                starts: AtomicUsize::new(0),
                changes: AtomicUsize::new(0),
                offline: AtomicBool::new(false),
                asleep: AtomicBool::new(false),
                starting_later: AtomicBool::new(false),
                left: AtomicBool::new(false),
                changing: AtomicUsize::new(0),
                given: Mutex::default(),
                trials: Trials::default(),
                dropped: Mutex::new(crate::net::udp::Admitted::new()),
                config,
            }),
        })
    }

    /// Connects the session to the Tor network, if it has not connected, and
    /// waits until connections through Tor can be made.
    ///
    /// This is optional: the first connection through Tor does the same. It
    /// lets the application connect ahead of time and report how that went
    /// before it needs a connection. The session's observer is told how the
    /// start goes. Calls made while it starts wait for that start.
    ///
    /// A start that is cut short, such as by a timeout around it or around
    /// the connection that began it, ends what it began (the Tor client's
    /// tasks and connections) and leaves its working folder for the next
    /// start to continue with. If the client itself fails to start from a
    /// kept state, it starts once more, cold, from nothing. A way that leads
    /// nowhere is no such failure: the next one starts from the kept state
    /// too. The kept state is
    /// discarded if that start works. It is left for the next run if that
    /// start fails too, as when the Tor network cannot be reached, or if it
    /// is cut short, in which case the next start begins from the kept
    /// state again.
    ///
    /// # Errors
    ///
    /// Returns an error holding the crate's [`Error`]:
    /// [`ErrorKind::WorkingDir`] if no working folder could be created,
    /// [`ErrorKind::InvalidConfig`] if a pluggable transport's program is
    /// not one to run, with the program as the error's endpoint, or if the
    /// Tor client refused its configuration, [`ErrorKind::Failed`] if the
    /// client could not be built on this machine, such as for want of a
    /// thread or of its working folder, with the reason as the error's
    /// source, [`ErrorKind::TorUnreachable`] if no way to the Tor network
    /// that the session may use works, as [`Reach`](crate::Reach) describes,
    /// and its message says what is wrong,
    /// [`ErrorKind::Stopped`] if the session has stopped, or stopped while
    /// the client started, and [`ErrorKind::Obsolete`] if the Tor network
    /// requires what the build lacks. The next call tries again, unless the
    /// session has stopped or the build is obsolete.
    pub async fn start(&self) -> std::io::Result<()> {
        self.net().start().await
    }

    /// Connects the session to the Tor network, blocking the current
    /// thread, as [`Session::start`] does.
    ///
    /// This is for applications without an async runtime, which use the
    /// types of [`blocking`](crate::net::blocking).
    ///
    /// # Errors
    ///
    /// Fails as [`Session::start`] does, and if called from inside an
    /// async runtime.
    pub fn blocking_start(&self) -> std::io::Result<()> {
        self.net().blocking_start()
    }

    /// Returns whether the session has started and has not stopped since.
    ///
    /// It stays true while the session is offline: it keeps trying on its
    /// own, and [`Event::Offline`] and [`Event::Online`] report how it
    /// goes.
    pub fn is_started(&self) -> bool {
        self.shared.started().is_some()
    }

    /// Returns how the session's connections fare now, for an application that
    /// shows it.
    ///
    /// It reads what the session knows and waits for no network, so an
    /// application may read it every second or so. It does not start the
    /// session, and nothing is sent to find anything out. For what changes rarely, such as going offline, the
    /// session also [reports events](crate::Config::on_event).
    pub fn metrics(&self) -> crate::Metrics {
        use crate::Condition;
        let shared = &self.shared;
        let client = shared.started();
        let condition = match &client {
            None if shared.may_start().is_err() => Condition::NotStarted,
            // Between two clients, as while it changes its way.
            None if shared.offline.load(Ordering::SeqCst) => Condition::Offline,
            None if shared.starts.load(Ordering::SeqCst) > 0
                || shared.changes.load(Ordering::SeqCst) > 0
                || shared.starting_later.load(Ordering::SeqCst) =>
            {
                Condition::Starting
            }
            None => Condition::NotStarted,
            Some(client) if client.tor.is_asleep() => Condition::Suspended,
            Some(_) if shared.offline.load(Ordering::SeqCst) => Condition::Offline,
            Some(client) if client.tor.is_stalled() => Condition::Stalled,
            Some(_) => Condition::Online,
        };
        let holding = client.map_or_else(
            || {
                let gauge = crate::locked(&shared.gauge).upgrade();
                gauge.map(|gauge| gauge.read().holding).unwrap_or_default()
            },
            |client| client.tor.holding(),
        );
        shared.counts.read(condition, holding)
    }

    /// Returns the way by which the session reaches the Tor network,
    /// or `None` if [`Session::is_started`] is false.
    pub fn way(&self) -> Option<Way> {
        self.shared.started().map(|client| client.way)
    }

    /// Changes how the session reaches the Tor network, in place of what
    /// [`Config::reach`](crate::Config::reach) or an earlier call set.
    ///
    /// Before the session has started, this decides how it will. A start under
    /// way goes over to `reach`, and this returns at once: the call that
    /// starts the session says how it went. A session that has started stays
    /// as it is if `reach` allows the way it uses, with the same bridges in the
    /// same order if it goes by those. Otherwise its Tor client is ended and another started,
    /// by the ways of `reach` alone:
    ///
    /// - No connection the way before used is left. Every stream through Tor
    ///   ends with an error, and what was waiting fails, most of it with
    ///   [`ErrorKind::WayChanged`]. Connections made meanwhile wait for the
    ///   new way.
    /// - Listeners on onion addresses go on, with their keys, clients and
    ///   settings. Each address is published anew:
    ///   [`Event::Unreachable`] reports that it is down, and
    ///   [`Event::Reachable`] that it is back.
    /// - The events of a start are reported again, to the session's observer.
    ///
    /// Direct connections are not affected. Of several calls at a time, the
    /// last one holds. The change goes on if the call is cut short.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::InvalidConfig`] if the session cannot use
    /// `reach`, as [`Session::new`] would with it, and changes nothing. Fails
    /// as [`Session::start`] does if the Tor network is not reached: the way
    /// before is not taken up again, and the next connection tries anew. A
    /// session that listens on an onion address, or has reported
    /// [`Event::Offline`], tries by itself too, less and less often.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::bridge::Bridge;
    /// use underneath::{Reach, Session};
    ///
    /// # async fn change(session: &Session, line: &str) -> std::io::Result<()> {
    /// let bridge: Bridge = line.parse()?;
    /// session.set_reach(Reach::bridges([bridge])).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn set_reach(&self, reach: impl Into<Reach>) -> std::io::Result<()> {
        self.shared
            .set_reach(reach.into())
            .await
            .map_err(Into::into)
    }

    /// Changes how the session reaches the Tor network, blocking the current
    /// thread, as [`Session::set_reach`] does.
    ///
    /// # Errors
    ///
    /// Fails as [`Session::set_reach`] does, and if called from inside an
    /// async runtime.
    pub fn blocking_set_reach(&self, reach: impl Into<Reach>) -> std::io::Result<()> {
        self.net().block_on(self.set_reach(reach))?
    }

    /// Gives `addresses` for `name` for the rest of the session, replacing
    /// any given before, as [`Config::resolve`](crate::Config::resolve)
    /// does.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput`, holding an
    /// [`ErrorKind::InvalidConfig`], for a name the address book cannot
    /// hold, because no connection or lookup would ever find it there:
    /// anything that is not a host name, an address, `localhost`, or an
    /// onion address; for more than 64 addresses; and for a new name once
    /// the book holds 4096, the most it holds. Nothing is changed in that
    /// case. At most 65 addresses are taken from `addresses`.
    pub fn resolve(
        &self,
        name: &str,
        addresses: impl IntoIterator<Item = IpAddr>,
    ) -> std::io::Result<()> {
        // Collected before the names are locked: the iterator may call
        // this session itself. One more than the book holds is enough to
        // refuse too many; an endless iterator is never drained.
        let addresses = addresses
            .into_iter()
            .take(crate::names::MOST_ADDRESSES + 1)
            .collect();
        self.shared
            .names()
            .add(name, addresses)
            .map_err(|why| Error::invalid_config(why).into())
    }

    /// Forgets the addresses given for `name`, by
    /// [`resolve`](Self::resolve) or [`Config::resolve`](crate::Config::resolve):
    /// a connection to it then goes to the hosts file, if one is read, or
    /// to Tor.
    ///
    /// Returns whether addresses were given for `name`. Names match
    /// whatever their case and a final dot, so `Printer.lan.` forgets
    /// `printer.lan`.
    pub fn forget_name(&self, name: &str) -> bool {
        self.shared.names().forget(name)
    }

    /// Puts the next connections on paths through the Tor network
    /// (circuits) apart from those before: no circuit a stream has used,
    /// the ones kept for a host's exit included, is used again.
    ///
    /// This is optional. An application gains by it when it retries after
    /// a failure that another path may avoid, such as
    /// [`ErrorKind::ExitRefused`], or when it wants its next connections on
    /// circuits apart from those before. A circuit the client built ahead
    /// of need and no stream has used yet may still carry a later
    /// connection. A new circuit is chosen afresh, so it may pass through
    /// the same relays as an old one, and the client keeps its connections
    /// to relays. Streams already open keep their circuits until they end.
    pub fn renew_circuits(&self) {
        if let Some(client) = self.shared.started() {
            client.renew_circuits();
        }
    }

    /// Puts the client to sleep while the application cannot use the
    /// network, such as an app in the background on a phone: the Tor
    /// client's background work, such as keeping the list of relays fresh,
    /// stops. Open streams are left as they are.
    ///
    /// Some work goes on. The session still looks at the client's state
    /// every ten seconds, and the onion addresses it listens on keep their
    /// own work, such as their pools of introduction points and their
    /// descriptors.
    ///
    /// The next connection or lookup wakes it, as does
    /// [`Session::resume`]. Before the client has started, this does
    /// nothing.
    pub fn suspend(&self) {
        if let Some(client) = self.shared.started() {
            client.sleep(true);
        } else if self.shared.left.load(Ordering::SeqCst) {
            // Between two clients: the next is put to sleep.
            self.shared.asleep.store(true, Ordering::SeqCst);
        }
    }

    /// Wakes the client that [`Session::suspend`] put to sleep, so that it
    /// brings its list of relays up to date before the next connection
    /// needs it. Before the client has started, this does nothing.
    pub fn resume(&self) {
        self.shared.asleep.store(false, Ordering::SeqCst);
        if let Some(client) = self.shared.started() {
            client.sleep(false);
        }
    }

    /// Tells the session that the machine's network changed, such as a
    /// phone moving from Wi-Fi to a mobile network, or a laptop to another
    /// network. New streams take circuits apart from those used over the old
    /// network, as after [`Session::renew_circuits`], so they do not wait on
    /// paths that may be gone, and the client is woken.
    ///
    /// Open streams are left as they are; those whose path is gone fail.
    /// The Tor client's connections to relays are not dropped: one that no
    /// longer works fails, and is replaced, when it is next used.
    /// [`Session::reconnect`] replaces them. Before the client has started,
    /// this does nothing.
    pub fn network_changed(&self) {
        if let Some(client) = self.shared.started() {
            client.renew_circuits();
            client.sleep(false);
        }
    }

    /// Has the Tor client connect to its relays anew, for an application
    /// that wants its traffic to follow a change of the machine's network
    /// while the old connections still work, such as a laptop back on a
    /// cable while its Wi-Fi stays up.
    ///
    /// The session never does this by itself, and does not watch the
    /// network. Every stream through Tor on a connection that is replaced
    /// ends with an error, so call this when the application can bear it.
    /// Onion addresses the session listens on are reached again once the
    /// client has set them up over the new connections.
    ///
    /// A trial connection is first made to each relay the client is
    /// connected to, set up by
    /// [`Config::on_relay_socket`](crate::Config::on_relay_socket) like any
    /// other, and closed again. Where it succeeds, the old connection is
    /// closed, and the client makes a new one when it next needs it. Where
    /// it fails within ten seconds, the old one stays in use. A trial shows
    /// that the relay's address can be reached, not that the relay answers
    /// as one. Through a [`Transport`](crate::bridge::Transport), it reaches
    /// only the transport's program on this machine.
    ///
    /// The client keeps its set of guards, the relays it enters the Tor
    /// network through. It counts a circuit cut as it was being built
    /// against the guard, and may then prefer another guard of the set for
    /// about half a minute or longer. New streams take new circuits, as after
    /// [`Session::renew_circuits`], and the client is woken. Before the
    /// client has started, this does nothing.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::TorUnreachable`] if the trial connection to
    /// any relay failed, with the first failure as its source: the
    /// connections to such relays are kept, and the others are replaced.
    /// Fails with [`ErrorKind::Stopped`] if the session stops meanwhile, and
    /// with [`ErrorKind::Obsolete`] if the Tor network comes to require what
    /// the build lacks. The error holds the crate's [`Error`].
    pub async fn reconnect(&self) -> std::io::Result<()> {
        match self.shared.started() {
            Some(client) => client.reconnect().await.map_err(Into::into),
            None => Ok(()),
        }
    }

    /// Has the Tor client connect to its relays anew, blocking the current
    /// thread, as [`Session::reconnect`] does.
    ///
    /// # Errors
    ///
    /// Fails as [`Session::reconnect`] does, and if called from inside an
    /// async runtime.
    pub fn blocking_reconnect(&self) -> std::io::Result<()> {
        self.net().block_on(self.reconnect())?
    }

    /// Tries `bridge`, and returns how long it took to reach: a connection
    /// to it, the handshake of its transport, if it names one, and Tor's
    /// handshake, which shows that it is the bridge of the line. The
    /// connection is then closed.
    ///
    /// `bridge` need not be one the session is given, so an application can
    /// check a line before it uses it. It is reached as the session would
    /// reach it: the gate admits or refuses it, a connection of the crate's
    /// is set up by
    /// [`Config::on_relay_socket`](crate::Config::on_relay_socket) or
    /// [`Config::on_relay_udp_socket`](crate::Config::on_relay_udp_socket), and a
    /// transport that is not built in needs its
    /// [`Transport`](crate::bridge::Transport) in the configuration. The Tor
    /// client is not started, and one that runs is not affected.
    ///
    /// The names in the line of a webtunnel, meek, dnstt or snowflake bridge are
    /// looked up if it has a placeholder for the address, as
    /// [`Bridge::with_addr`](crate::bridge::Bridge::with_addr) says.
    ///
    /// The bridge, and whoever watches this machine's network, sees the
    /// connection, as when the bridge is used. Many bridges tried in a short
    /// time can stand out to a censor, who may then block them, so try only
    /// those the user means to use. A session tries four at a time, and
    /// further calls wait for their turn. A trial fails after at most 45
    /// seconds.
    ///
    /// That a bridge works says nothing of how fast it is, or of whether the
    /// network behind it can be reached.
    ///
    /// A transport's program that a trial starts is another than the
    /// client's, serves every later trial, and ends as
    /// [`Transport`](crate::bridge::Transport) says.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::Bridge`], which says at which stage, if the
    /// bridge does not work; with [`ErrorKind::InvalidConfig`] if the
    /// session cannot use such a bridge, such as one whose transport it is
    /// not given, one at a private address it refuses, or one whose
    /// transport's program is not safe to run; with
    /// [`ErrorKind::WorkingDir`] if the folder a transport's program works
    /// in cannot be created; with [`ErrorKind::Failed`] if this machine
    /// cannot set up the trial; with [`ErrorKind::Stopped`] if the session has stopped or
    /// stops meanwhile; and with [`ErrorKind::Obsolete`] if the Tor network
    /// requires what the build lacks. The error holds the crate's [`Error`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::bridge::{Bridge, Stage};
    /// use underneath::{Error, ErrorKind, Session};
    ///
    /// # async fn check(session: &Session, line: &str) -> std::io::Result<()> {
    /// let bridge: Bridge = line.parse()?;
    /// match session.check_bridge(&bridge).await {
    ///     Ok(took) => println!("it works, reached in {} ms", took.as_millis()),
    ///     Err(error) => match Error::of(&error).map(Error::kind) {
    ///         Some(ErrorKind::Bridge(Stage::Connection)) => println!("it cannot be reached"),
    ///         Some(ErrorKind::Bridge(_)) => println!("something else is there"),
    ///         _ => return Err(error),
    ///     },
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn check_bridge(&self, bridge: &crate::bridge::Bridge) -> std::io::Result<Duration> {
        self.shared.check_bridge(bridge).await.map_err(Into::into)
    }

    /// Tries `bridge`, blocking the current thread, as
    /// [`Session::check_bridge`] does.
    ///
    /// # Errors
    ///
    /// Fails as [`Session::check_bridge`] does, and if called from inside an
    /// async runtime.
    pub fn blocking_check_bridge(
        &self,
        bridge: &crate::bridge::Bridge,
    ) -> std::io::Result<Duration> {
        self.net().block_on(self.check_bridge(bridge))?
    }

    /// Returns bridges the Tor Project gives, in the order to try them in,
    /// having asked it once if the program has no fresh list of them.
    ///
    /// | Call | Is the service asked? |
    /// |---|---|
    /// | The first | Yes |
    /// | A later one within the hour, in any session, whatever the `request` | No: it returns the program's list |
    /// | One within the hour after an automatic session ([`Reach::automatic`]) has asked by itself | No: it returns the program's list |
    /// | One for which the list has no bridge that it could use | Yes |
    /// | One after an hour, or after a call that failed or returned none | Yes |
    ///
    /// Calls made at once for the same `request` share one answer. In a
    /// session with
    /// [`Automatic::never_direct`](crate::Automatic::never_direct), the
    /// request is never made openly either, whatever it says, as
    /// [`Request::never_direct`](crate::bridge::Request::never_direct) has it.
    /// With [`Automatic::without_relays`](crate::Automatic::without_relays),
    /// it is for no bridge without a transport.
    ///
    /// The list is kept in memory alone.
    ///
    /// Bridges are few, a censor who collects them blocks them, and the
    /// service gives everyone on the same network the same ones for a day or
    /// so. That is why no call has it asked sooner, and why a program gets
    /// 10 answers, and one more every five minutes.
    ///
    /// None of the bridges has been tried: [`Session::check_bridge`] tries
    /// one, and [`Session::set_reach`] has the session use them. Those the
    /// session could not use are left out. An empty list says that the
    /// service holds that the country needs no bridge. The Tor client is
    /// neither started nor needed. Most of the bridges were given to this network
    /// alone, so don't write them to a log or send them anywhere.
    ///
    /// The request goes outside Tor, over a connection that
    /// [`Config::on_relay_socket`](crate::Config::on_relay_socket) sets up.
    /// The service learns the user's address, that they ask for a bridge, and
    /// which transports the session has. Whoever watches the network sees a
    /// connection to the service, and its name is looked up as
    /// [`Config::bridge_lookup`](crate::Config::bridge_lookup) says, unless
    /// [`Request`](crate::bridge::Request) gives its address. It says nothing of the application.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::NoBridges`], which says why, if the service
    /// gave no answer to return; with [`ErrorKind::InvalidConfig`] if the
    /// session cannot make such a request; with [`ErrorKind::Stopped`] if the
    /// session has stopped or stops meanwhile; and with
    /// [`ErrorKind::Obsolete`] if the Tor network requires what the build
    /// lacks. It takes 30 seconds at most for each way of asking: every meek
    /// bridge given, and openly. A call for another `request` waits for the
    /// one before it. The error holds the crate's [`Error`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::bridge::Request;
    /// use underneath::{Reach, Session};
    ///
    /// # async fn find(session: &Session) -> std::io::Result<()> {
    /// for bridge in session.fetch_bridges(&Request::new()).await? {
    ///     if session.check_bridge(&bridge).await.is_ok() {
    ///         return session.set_reach(Reach::bridges([bridge])).await;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "fetch-bridges")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
    pub async fn fetch_bridges(
        &self,
        request: &crate::bridge::Request,
    ) -> std::io::Result<Vec<crate::bridge::Bridge>> {
        self.shared.fetch_bridges(request).await.map_err(Into::into)
    }

    /// Returns bridges the Tor Project gives, blocking the current thread, as
    /// [`Session::fetch_bridges`] does.
    ///
    /// # Errors
    ///
    /// Fails as [`Session::fetch_bridges`] does, and if called from inside an
    /// async runtime.
    #[cfg(feature = "fetch-bridges")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
    pub fn blocking_fetch_bridges(
        &self,
        request: &crate::bridge::Request,
    ) -> std::io::Result<Vec<crate::bridge::Bridge>> {
        self.net().block_on(self.fetch_bridges(request))?
    }

    /// Returns the network of this session: connections, listeners and
    /// datagram sockets in the shape Rust networking code expects, through
    /// Tor, or directly to private addresses as the exposure gate admits.
    ///
    /// It shares the session's client, and starts it when a connection
    /// first needs it.
    pub fn net(&self) -> Net {
        Net::new(Arc::clone(&self.shared))
    }

    /// Adds the client key for an onion service that requires client
    /// authorization, replacing any for its service, for the rest of the
    /// session.
    ///
    /// It takes effect at once if the client is running, or when it
    /// starts. It is held in memory only. Adding the same key again does
    /// nothing, so a caller may add its key before each connection.
    ///
    /// # Errors
    ///
    /// Fails if the running client's key store rejects it; with
    /// [`ErrorKind::OnionKeyInUse`] while a handle of
    /// [`Net::with_client_key`] holds another key for the service; and with
    /// [`ErrorKind::InvalidConfig`] for a key of a new service once the
    /// session holds 1024, the most it holds. The error holds the crate's
    /// [`Error`].
    pub fn add_client_key(&self, key: crate::onion::ClientKey) -> std::io::Result<()> {
        self.shared.add_client_key(key).map_err(Into::into)
    }

    /// Removes the key of the onion service `address`, with or without
    /// `.onion`: new connections to it are made without it.
    ///
    /// A descriptor the client read with the key, and the circuits it
    /// built, may remain until they expire.
    ///
    /// # Errors
    ///
    /// Fails if the running client's key store rejects the removal. The
    /// error holds the crate's [`Error`].
    pub fn remove_client_key(&self, address: &str) -> std::io::Result<()> {
        self.shared.remove_client_key(address).map_err(Into::into)
    }

    /// Gives the session `key` for the rest of the session, so a listener
    /// can be bound to the onion address it owns, as
    /// [`Config::onion_key`](crate::Config::onion_key) does.
    ///
    /// An onion key reaches the client only when a listener is bound to its
    /// address. So a key given again with other clients or defences, while
    /// its address is listened on, takes effect only once every listener on
    /// the address has been dropped and a new one is bound.
    /// [`Session::set_onion_clients`] replaces the clients of an address
    /// while it is listened on.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput`, holding an
    /// [`ErrorKind::InvalidConfig`], for a key of a new address once the
    /// session holds 1024, the most it holds. Nothing is changed then.
    pub fn add_onion_key(&self, key: crate::onion::OnionKey) -> std::io::Result<()> {
        self.shared.add_onion_key(key).map_err(Into::into)
    }

    /// Takes back the key of the onion address `address`: no new listener
    /// can be bound there. Existing listeners continue until dropped.
    ///
    /// This cannot fail: taking a key back frees room.
    pub fn remove_onion_key(&self, address: &str) {
        self.shared.remove_onion_key(address);
    }

    /// Replaces the clients that the onion address `address`, with or
    /// without `.onion`, admits with `clients`, whether or not it is being
    /// listened on, without the address going away.
    ///
    /// The clients an address admits decide who can discover it: its
    /// descriptor, which says how to reach it, can be read only with a
    /// client's key. While the address is listened on, a new descriptor is
    /// published for the new clients, at most once a minute, and replaces
    /// the old one on the directories within moments. The address keeps its
    /// introduction points and stays reachable throughout, and the
    /// connections already made to it, whoever made them, continue.
    ///
    /// A client whose key is removed can no longer read a new descriptor,
    /// but it may still reach the address for as long as it holds what it
    /// learned before: a descriptor stays valid for up to three hours, and
    /// its introduction points serve the address until they are replaced,
    /// which can take longer. The keys decide who can find an address, not
    /// who may use it: an application that must turn such a client away
    /// does so in its own protocol, for example by checking who is at the
    /// other end of each connection.
    ///
    /// # Errors
    ///
    /// Fails with `io::ErrorKind::AddrNotAvailable` if the session has no
    /// key for `address`, and with the crate's
    /// [`ErrorKind::InvalidClients`] if `clients` is empty or holds more
    /// than [`MAX_CLIENTS`](crate::onion::MAX_CLIENTS). An address that
    /// admits any client is opened to only the named ones, but no call
    /// turns one that admits named clients into one that admits any: for
    /// that, give the key again without clients and bind its listeners
    /// anew. Fails with [`ErrorKind::Failed`] if the Tor client refuses the
    /// new clients; the address then admits the clients it did before. At
    /// most 1280 are read from `clients`, repeats included; given more, it
    /// fails with [`ErrorKind::InvalidClients`].
    pub fn set_onion_clients(
        &self,
        address: &str,
        clients: impl IntoIterator<Item = crate::onion::ClientPublicKey>,
    ) -> std::io::Result<()> {
        let mut unique = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut clients = clients.into_iter();
        // Repeats count too, so an endless supply of one client ends.
        for client in clients.by_ref().take(crate::onion::MOST_GIVEN_CLIENTS) {
            if seen.insert(client.public) {
                // One more than may be admitted is enough to refuse them.
                if unique.len() > crate::onion::MAX_CLIENTS {
                    break;
                }
                unique.push(client);
            }
        }
        if unique.len() <= crate::onion::MAX_CLIENTS && clients.next().is_some() {
            return Err(Error::new(ErrorKind::InvalidClients).into());
        }
        self.shared.set_onion_clients(address, unique)
    }

    /// Sets whether the descriptor of the onion address `address`, with or
    /// without `.onion`, is published, keeping the address running either
    /// way.
    ///
    /// An address is published by default. With `false`, the Tor client
    /// stops uploading its descriptor, at once if it is listened on, and a
    /// listener bound to it later starts without publishing it. Its
    /// introduction points stay up, its listeners keep accepting, and the
    /// connections already made to it continue; only new clients can no
    /// longer find it. A descriptor already uploaded is not withdrawn, since
    /// Tor has no way to: it stays on the directories, and a client that
    /// read it can reach the address, until it expires, within three hours.
    /// With `true`, a new descriptor is uploaded, at most a minute after the
    /// last upload, as [`Session::set_onion_clients`] does for new clients.
    ///
    /// While the address is not published, [`TcpListener::reachable`]
    /// waits, and an address that was reachable is reported with
    /// [`Event::Unreachable`]; [`Event::Reachable`] follows once it is
    /// published again. The setting holds for the key the session has and
    /// for the address while it runs, with the clients it runs with. A key
    /// given again with [`Session::add_onion_key`] is published once its
    /// address is bound anew.
    ///
    /// [`TcpListener::reachable`]: crate::net::TcpListener::reachable
    ///
    /// # Errors
    ///
    /// Fails with `io::ErrorKind::AddrNotAvailable` if the session has no
    /// key for `address`, and with [`ErrorKind::Failed`] if the Tor client
    /// refuses the change; the address is then published as it was.
    pub fn set_onion_published(&self, address: &str, published: bool) -> std::io::Result<()> {
        self.shared.set_onion_published(address, published)
    }

    /// Returns the clients that the onion address `address`, with or
    /// without `.onion`, admits, or `None` if the session has no key for
    /// it. An empty list means it admits any client.
    ///
    /// These are the clients the address is published for, or will be once
    /// a new descriptor is uploaded, as [`Session::set_onion_clients`]
    /// explains. While the address is listened on, they are the clients it
    /// runs with: a key given again with [`Session::add_onion_key`] takes
    /// effect only once the address is bound anew.
    pub fn onion_clients(&self, address: &str) -> Option<Vec<crate::onion::ClientPublicKey>> {
        self.shared.onion_clients(address)
    }

    /// Returns whether the session listens on the onion address `address`,
    /// with or without `.onion`: whether a listener bound to it on any
    /// port still exists and the address still runs. It returns `false`
    /// once the last listener is dropped, and once the address has stopped,
    /// as when the session stops, even while a listener is held. A bind
    /// after that launches the address afresh, with the key and clients
    /// given then.
    pub fn is_onion_listened(&self, address: &str) -> bool {
        self.shared.is_onion_listened(address)
    }

    /// Returns the onion key the application keeps under `label`, creating
    /// it the first time and keeping it from then on, so the onion address
    /// it owns stays the application's from run to run.
    ///
    /// The key is not given to the session: [`Session::add_onion_key`] does
    /// that, with the clients it admits, if any. A kept key is sealed in a
    /// file beside the Tor state, and does not expire. It is sealed under a
    /// key derived from the application and the identity the session
    /// detects: this user and whatever identifies this machine, as the
    /// repository's
    /// [`docs/STATE.md`](https://github.com/veiledproject/underneath/blob/main/docs/STATE.md)
    /// explains. It then does not open for another user or on a machine
    /// that identifies itself otherwise, but anyone who can read the user's
    /// files can open it. With an identity the application gives,
    /// [`Config::identity`](crate::Config::identity), the key is derived
    /// from that identity and the application alone, and the file opens
    /// for them wherever it is. [`purge`](crate::purge), or
    /// [`purge_in`](crate::purge_in) for a folder named with
    /// [`Config::state_folder`](crate::Config::state_folder), wipes it
    /// along with the state.
    ///
    /// Only the secret is kept, not the clients the address admits or its
    /// defences. The application keeps those itself, for example with
    /// [`ClientPublicKey::write_file`](crate::onion::ClientPublicKey::write_file)
    /// and [`ClientPublicKey::read_dir`](crate::onion::ClientPublicKey::read_dir),
    /// and gives them to the key on each run.
    ///
    /// The file is in the user's cache folder, which the system, a cleaner
    /// or the user may empty, and which backups commonly skip, unless
    /// [`Config::state_folder`](crate::Config::state_folder) names another.
    /// A key lost with it cannot be recovered, and the next call creates a
    /// new key for a new address. The file stops opening if what it was
    /// sealed for changes: with the detected identity, the user's name in
    /// the environment, the owner of its folder or what identifies the
    /// machine, as on a freshly installed system; with a given identity,
    /// that identity. For an address that must last, write the key out
    /// with [`OnionKey::write_service_dir`](crate::onion::OnionKey::write_service_dir),
    /// keep it somewhere safe, and read it with
    /// [`OnionKey::read_service_dir`](crate::onion::OnionKey::read_service_dir).
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::Unsupported` if the session keeps nothing
    /// between runs, as with [`Keep::Nothing`](crate::Keep::Nothing) or on
    /// a private network (so the key of a public network address is never
    /// published on a test network), or if no folder to keep keys in is
    /// known on the system. Returns `io::ErrorKind::InvalidData` if the kept
    /// keys exist but cannot be opened, as when they were sealed for another
    /// identity, or if something other than a file has their name, which is
    /// never treated as there being none. Returns
    /// `io::ErrorKind::InvalidInput` for a label that is empty or longer
    /// than 255 bytes, and `io::ErrorKind::QuotaExceeded` for a new label
    /// when 64 keys are kept already. Also returns any error from the
    /// system with its kind, such as `io::ErrorKind::PermissionDenied` for
    /// a file of keys the user may not read and write; the file is then
    /// left as it is.
    pub fn keep_onion_key(&self, label: &str) -> std::io::Result<crate::onion::OnionKey> {
        self.shared.kept_keys()?.get_or_make(label)
    }

    /// Wipes the onion key kept under `label`, if any, and takes it back
    /// from the session, as [`Session::remove_onion_key`] does. The address
    /// it owned is lost for good.
    ///
    /// The file that held the key is overwritten if it was the last key
    /// kept, or once the file replacing it is on disk, which the system can
    /// confirm on Unix but not on Windows.
    ///
    /// # Errors
    ///
    /// The same as [`Session::keep_onion_key`], except that no key is too
    /// many to wipe.
    pub fn wipe_onion_key(&self, label: &str) -> std::io::Result<()> {
        if let Some(key) = self.shared.kept_keys()?.forget(label)? {
            self.shared.remove_onion_key(key.service());
        }
        Ok(())
    }

    /// Stops the client at once, for every handle on the session.
    ///
    /// Its tasks end, and every stream through Tor with them; a connection
    /// or lookup through Tor in progress fails. Nothing starts the client
    /// again: a later call that needs it fails with [`ErrorKind::Stopped`].
    /// A start in progress is ended too, along with what it had begun of
    /// the client: the call that made it fails with [`ErrorKind::Stopped`]
    /// and ends the session as [`Session::close`] does. Direct connections
    /// continue, as the gate admits them.
    pub fn stop(&self) {
        self.shared.stopped.store(true, Ordering::SeqCst);
        self.shared.end_client(false);
        self.shared.trials.end();
    }

    /// Ends the session: stops the client, if [`Session::stop`] has not,
    /// seals what is worth keeping of the working folder into the kept
    /// state, as [`Keep`](crate::Keep) asks, and removes the folder.
    /// Remaining handles can make no connection through Tor. A second call
    /// seals nothing more: made while another call is sealing, from any
    /// thread, it waits until that call has finished, so a process can
    /// call it at exit to finish a close already under way. A start that
    /// is still ending is not waited for, as the errors below say.
    ///
    /// Sealing reads and writes files and waits for the disk, so this call
    /// blocks. From async code, call it on a thread of its own, for example
    /// with `std::thread::spawn` on a clone of the session.
    ///
    /// # Errors
    ///
    /// Fails if the state could not be sealed; the next run starts from the
    /// state last sealed while the client ran, or cold. Returns
    /// `io::ErrorKind::ResourceBusy` if a call that was starting the client
    /// has not yet returned: the start is ended, this call seals nothing,
    /// and that call removes the folder as it fails. The kept state stays as
    /// it was.
    pub fn close(&self) -> std::io::Result<()> {
        self.stop();
        self.shared.end()
    }
}

impl Shared {
    /// Seals what is worth keeping, once, and removes the working folder.
    ///
    /// The tasks of an ended client stop where they next wait, and one in
    /// the middle of writing a file finishes that first, so they are
    /// waited for before the folder is sealed and removed: otherwise one
    /// could write into the folder as it is removed and leave it behind,
    /// or change what is being sealed. So is the client itself, which writes
    /// down its guards as it goes.
    fn end(&self) -> std::io::Result<()> {
        let _closing = crate::locked(&self.closing);
        self.trials.clear();
        let quiet = self.wait_for_ended();
        let Ok(mut starting) = self.starting.try_lock() else {
            // A start is in progress and working in the folder. The session
            // has stopped, so that start ends it.
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "the client is still starting: its state is sealed as that start ends",
            ));
        };
        let left = starting.end(quiet);
        let running = crate::locked(&self.running).take();
        let ended = running.map_or(Ok(()), |running| running.end(quiet));
        left.and(ended)
    }

    /// Waits for the tasks of the clients ended since the folder was last
    /// sealed and removed, as [`Shared::end`] says why.
    ///
    /// Returns whether they all stopped in time. A client that something still
    /// holds does not count: it writes only as it is let go, and what it wrote
    /// last is whole.
    fn wait_for_ended(&self) -> bool {
        let ended = std::mem::take(&mut *crate::locked(&self.ended));
        // Each is waited for, even after one that did not stop.
        let quiet = ended.iter().filter(|ender| !ender.wait()).count() == 0;
        for held in std::mem::take(&mut *crate::locked(&self.held)) {
            held.wait();
        }
        quiet
    }

    /// Returns the pluggable transports the session is given. A handle that
    /// refuses [`Exposure::Transport`] checks these, and whether the client
    /// has started, before it starts the client.
    pub(crate) fn transports(&self) -> &[crate::bridge::Transport] {
        &self.config.transports
    }

    /// Returns how the session may reach the Tor network now, with the
    /// bridges it is given, which a handle checks as it checks the
    /// transports.
    pub(crate) fn reach(&self) -> Arc<Reach> {
        Arc::clone(&crate::locked(&self.reach))
    }

    /// Returns what the client exposes on a private Tor network, which a
    /// handle checks as it checks the transports: its authorities are
    /// reached directly, and so may be any of its relays, at addresses no
    /// one can tell ahead. So a handle that refuses loopback or the local
    /// network uses no client of a private network at all.
    #[cfg_attr(
        not(feature = "private-network"),
        expect(
            clippy::unused_self,
            reason = "only a private network's session has any"
        )
    )]
    pub(crate) fn private_network_exposures(&self) -> Vec<(Exposure, crate::gate::Endpoint)> {
        #[cfg(feature = "private-network")]
        if let Some(authorities) = &self.config.network
            && let Some(first) = authorities.first()
        {
            let at = crate::gate::Endpoint::Inet(first.addr());
            return vec![
                (Exposure::Loopback, at.clone()),
                (Exposure::LocalNetwork, at),
            ];
        }
        Vec::new()
    }

    /// Checks whether the client can be started with the pluggable
    /// transports it is given, and returns what the gate has to report
    /// about them.
    ///
    /// Each transport must be admitted by the gate and its program safe to
    /// run. What the configuration alone shows is checked by
    /// [`Config::check`].
    fn admit_ways(
        &self,
        transports: &[crate::bridge::Transport],
        bridges: &[crate::bridge::Bridge],
    ) -> Result<Vec<Event>, Error> {
        use crate::gate::Endpoint;
        // Each transport's program reaches the network itself, once the
        // client starts it.
        let told = Mutex::new(Vec::new());
        for transport in transports {
            let program = Endpoint::Program(transport.program().to_owned());
            self.config
                .gate
                .admit(Exposure::Transport, &program, &|event| {
                    crate::locked(&told).push(event);
                })
                .map_err(|_| Error::at(ErrorKind::Refused(Exposure::Transport), program.clone()))?;
            // The Tor client runs it as the user, with everything the
            // process may do, so it must be a program that no other user
            // could have put there or can change before it runs.
            crate::arti::check_program(transport.program()).map_err(|why| {
                Error::io(
                    ErrorKind::InvalidConfig,
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("the transport's program is not one to run: {why}"),
                    ),
                )
                .concerning(program.clone())
            })?;
        }
        // A bridge at a private address that a transport's program reaches
        // is connected to by the program, which the gate cannot see; it is
        // admitted and reported as the transport is. Any other bridge is
        // admitted as it is connected to.
        for bridge in bridges {
            let by_program = bridge
                .transport()
                .is_some_and(|name| transports.iter().any(|transport| transport.serves(name)));
            if !by_program {
                continue;
            }
            if let Some(exposure) = Exposure::of(crate::net::zone::zone_of(bridge.addr())) {
                let at = Endpoint::Inet(bridge.addr());
                self.config
                    .gate
                    .admit(exposure, &at, &|event| crate::locked(&told).push(event))
                    .map_err(|_| Error::at(ErrorKind::Refused(exposure), at.clone()))?;
            }
        }
        Ok(told
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Tries `bridge`, as [`Session::check_bridge`] describes.
    async fn check_bridge(&self, bridge: &crate::bridge::Bridge) -> Result<Duration, Error> {
        // A mistake is told at once, whoever has the turns.
        self.may_start()?;
        self.config.check_bridge(bridge)?;
        let _turn = self.trials.turn().await;
        self.check_bridge_by(bridge, Arc::new(OwnRelays::new(&self.config)))
            .await
    }

    /// Tries `bridge`, over connections made by `connect`. The caller has a
    /// turn.
    async fn check_bridge_by(
        &self,
        bridge: &crate::bridge::Bridge,
        connect: Arc<dyn ConnectRelay>,
    ) -> Result<Duration, Error> {
        self.may_start()?;
        self.config.check_bridge(bridge)?;
        // The Tor client would report it as a failed handshake.
        if bridge.addr().port() == 0 {
            return Err(Error::invalid_config(
                "a bridge is at port 0, which no connection can be made to",
            ));
        }
        // Of two given for one transport, the Tor client runs the last.
        let program = self.config.transports.iter().rfind(|transport| {
            bridge
                .transport()
                .is_some_and(|name| transport.serves(name))
        });
        let programs = match program {
            Some(program) => {
                let bridge = std::slice::from_ref(bridge);
                for event in self.admit_ways(std::slice::from_ref(program), bridge)? {
                    self.report(&event);
                }
                Some(self.programs()?)
            }
            None => None,
        };
        let number = self.trials.next.fetch_add(1, Ordering::SeqCst);
        let _under_way = UnderWay(&self.trials, number);
        let begun = |ender: crate::arti::Ender| {
            crate::locked(&self.trials.under_way).insert(number, ender.clone());
            // A stop that came first found nothing to end.
            if self.stopped.load(Ordering::SeqCst) {
                ender.end();
            }
        };
        let tried = crate::arti::try_bridge(bridge, connect, programs, begun).await;
        // Ended with its programs, a trial fails of that.
        if tried.is_err() {
            self.may_start()?;
        }
        tried
    }

    /// Returns the programs of the transports for trials, prepared the
    /// first time.
    fn programs(&self) -> Result<Arc<crate::arti::Programs>, Error> {
        let mut programs = crate::locked(&self.trials.programs);
        if let Some((programs, _)) = &*programs {
            return Ok(Arc::clone(programs));
        }
        let folder = WorkingDir::create(
            &self.config.application,
            self.config.working_folder.as_deref(),
        )
        .map_err(|error| Error::io(ErrorKind::WorkingDir, error))?;
        let connect: Arc<dyn ConnectRelay> = Arc::new(OwnRelays::new(&self.config));
        let dir = crate::working_dir::for_programs(folder.path());
        let made = crate::arti::Programs::new(&dir, &self.config.transports, connect)?;
        // A stop that came first found none to end, and a close no folder to
        // remove. One that comes now waits for the lock and finds both.
        if self.stopped.load(Ordering::SeqCst) {
            drop(made);
            return Err(Error::new(ErrorKind::Stopped));
        }
        let made = Arc::new(made);
        *programs = Some((Arc::clone(&made), folder));
        Ok(made)
    }

    /// Ends the running client, if any, and whatever a start in progress has
    /// begun of one: its tasks end now, whoever still holds it. `obsolete`
    /// says the network requires what the build lacks, which is then the
    /// error for everything waiting on the client.
    fn end_client(&self, obsolete: bool) {
        if let Some(client) = crate::locked(&self.client).take() {
            if obsolete {
                client.tor.end_obsolete();
            } else {
                client.tor.end();
            }
            crate::locked(&self.ended).push(client.tor.ender());
            crate::locked(&self.held).push(client.tor.folder_held());
        }
        if let Some(begun) = crate::locked(&self.begun).take() {
            begun.end();
            crate::locked(&self.ended).push(begun);
        }
        // Those a client serves end with it; the session may have been
        // between two.
        let live = crate::locked(&self.listening).live();
        for listening in live {
            listening.close();
        }
    }

    /// Changes how the session reaches the Tor network, as
    /// [`Session::set_reach`] describes.
    async fn set_reach(&self, reach: Reach) -> Result<(), Error> {
        self.may_start()?;
        self.config.check_reach(&reach)?;
        *crate::locked(&self.reach) = Arc::new(reach);
        let Some(session) = self.me.upgrade() else {
            return Err(self.ended());
        };
        // A task of its own, so that a call cut short does not leave a
        // client on a way it may no longer use.
        let change = async move { session.while_held(session.follow_reach()).await };
        let mut change = crate::runtime::own()
            .map_err(|error| Error::io(ErrorKind::Failed, error))?
            .spawn(change);
        loop {
            let looked = crate::runtime::on_own(tokio::time::timeout(LOOK_AT_START, &mut change));
            if let Ok(changed) = looked
                .await
                .map_err(|error| Error::io(ErrorKind::Failed, error))?
            {
                return changed
                    .map_err(|_| Error::new(ErrorKind::Failed))?
                    .unwrap_or_else(|| Err(self.ended()));
            }
            // A start goes over to the new manner by itself, and its own call
            // says how that went. Were it waited for here, an application
            // whose one task has begun both would wait for ever. A change of
            // the session's own goes on whoever looks.
            if self.starts.load(Ordering::SeqCst) > 0
                && self.changes.load(Ordering::SeqCst) == 0
                && self.started().is_none()
            {
                return Ok(());
            }
        }
    }

    /// Goes over to a way the session may use, unless it is on one.
    async fn follow_reach(&self) -> Result<(), Error> {
        let mut starting = self.starting.lock().await;
        let _one = Counted::one_more(&self.changes);
        self.may_start()?;
        let stays = match self.started() {
            Some(client) => self.reach().allows(client.way, &client.bridges),
            // One that was left, with no other started since, is to be
            // followed by one. Before the first there is nothing to change.
            None => !self.left.load(Ordering::SeqCst),
        };
        if stays {
            return Ok(());
        }
        self.leave_client(&mut starting).await;
        self.start_another(&mut starting).await
    }

    /// Leaves the way `left` goes by, which has failed, for the others the
    /// session may use, on a task of its own. Does nothing if another client
    /// is in its place.
    fn leave_way(self: Arc<Self>, left: Weak<Client>) {
        let session = self;
        let change = async move { session.while_held(session.leave_failed(left)).await };
        if let Ok(runtime) = crate::runtime::own() {
            drop(runtime.spawn(change));
        }
    }

    /// Goes over to another way than the one `left` goes by, unless another
    /// client is in its place.
    async fn leave_failed(&self, left: Weak<Client>) {
        let mut starting = self.starting.lock().await;
        let _one = Counted::one_more(&self.changes);
        let Some(client) = self.started().filter(|now| is_same(&left, now)) else {
            return;
        };
        let reach = self.reach();
        // Bridges once fetched are among those kept.
        let left = match client.way {
            Way::Fetched => Way::Kept,
            way => way,
        };
        let Some(mut finder) = Pathfinder::new(self.ways(&reach), Some(left)) else {
            return;
        };
        // The Tor Project is asked only once none of those kept works.
        let others = self.others_given(&reach, left, &client.bridges);
        if finder.way() == left && !others {
            finder.leave(Blockage::TorUnreachable);
        }
        let failed = client.bridges.clone();
        drop(client);
        self.leave_client(&mut starting).await;
        starting.search(Some(finder));
        if left == Way::Kept {
            for bridge in &failed {
                self.pass_over(&starting.tries, bridge);
            }
        }
        starting.sought = Some(reach);
        let _ = self.start_another(&mut starting).await;
    }

    /// Returns whether an automatic session that goes by `way`, through
    /// `bridges` if it is by any, has another way or another bridge.
    fn may_go_another_way(&self, way: Way, bridges: &[crate::bridge::Bridge]) -> bool {
        let reach = self.reach();
        matches!(reach.mode, Mode::Automatic { .. })
            && (self.ways(&reach).len() > 1 || self.others_given(&reach, way, bridges))
    }

    /// Returns whether a session that goes by `way`, through `bridges` that
    /// the Tor Project gave, has others of those.
    fn others_given(&self, reach: &Reach, way: Way, bridges: &[crate::bridge::Bridge]) -> bool {
        matches!(way, Way::Kept | Way::Fetched)
            && self.ways(reach).contains(&Way::Kept)
            && crate::locked(&self.given)
                .iter()
                .flatten()
                .any(|bridge| !bridges.contains(bridge) && self.takes(reach, bridge))
    }

    /// Notes that no client gets on by `bridge`, one of the Tor Project's: it
    /// is over in `tries`, and the last to be tried another time.
    fn pass_over(&self, tries: &Tries, bridge: &crate::bridge::Bridge) {
        tries.begin(Tried::Bridge(bridge.clone())).ended(false);
        if let Some(given) = &mut *crate::locked(&self.given) {
            given.sort_by_key(|other| other == bridge);
        }
    }

    /// Passes `bridge` over, by which a client did not reach the Tor network
    /// because of `why`, and returns whether to go on with another of the Tor
    /// Project's on the same way.
    fn goes_by_another(
        &self,
        reach: &Reach,
        starting: &mut Starting,
        bridge: &crate::bridge::Bridge,
        why: Blockage,
    ) -> bool {
        // Neither is a fault of the bridge's.
        if matches!(why, Blockage::NoNetwork | Blockage::ClockSkewed) {
            return false;
        }
        self.pass_over(&starting.tries, bridge);
        let left = crate::locked(&self.given).iter().flatten().any(|bridge| {
            self.takes(reach, bridge) && !starting.tries.is_over(&Tried::Bridge(bridge.clone()))
        });
        left && starting
            .finder
            .as_mut()
            .is_some_and(Pathfinder::another_bridge)
    }

    /// Runs `work`, for a session that its task alone would otherwise keep:
    /// it is dropped, and `None` returned, once nothing but such tasks holds
    /// the session. `work` borrows the session and holds no `Arc` of it.
    async fn while_held<T>(self: &Arc<Self>, work: impl Future<Output = T>) -> Option<T> {
        let _one = Counted::one_more(&self.changing);
        let mut work = std::pin::pin!(work);
        loop {
            if let Ok(done) = tokio::time::timeout(LOOK_AT_HOLDERS, &mut work).await {
                return Some(done);
            }
            // Several such tasks may hold it, one each.
            if Arc::strong_count(self) <= self.changing.load(Ordering::SeqCst) {
                return None;
            }
        }
    }

    /// Ends the running client for another to take its place, and hands what
    /// it worked with to the next start. The onion addresses it served wait
    /// for that one.
    async fn leave_client(&self, starting: &mut Starting) {
        let Some(client) = crate::locked(&self.client).take() else {
            return;
        };
        // From here on, no address is launched on it.
        let told: Vec<_> = {
            let listened = crate::locked(&self.listening);
            let live = listened.live();
            live.iter().filter_map(|address| address.leave()).collect()
        };
        self.asleep.store(client.tor.is_asleep(), Ordering::SeqCst);
        self.left.store(true, Ordering::SeqCst);
        client.tor.end_left();
        let ender = client.tor.ender();
        crate::locked(&self.ended).push(ender.clone());
        let folder = client.tor.folder_held();
        drop(client);
        for reached in told {
            reached(false);
        }
        if let Some(Running { working, store }) = crate::locked(&self.running).take() {
            starting.working = Some(working);
            starting.store = store;
        }
        starting.warm = false;
        starting.search(None);
        // What the client fetched serves the next one, unless a task of its
        // own may still be writing there, or something still holds the
        // client, and with it the lock on the folder: no other could start.
        let quiet = ender.ended().await;
        if !(quiet && folder.let_go().await) {
            if quiet && let (Some(store), Some(working)) = (&mut starting.store, &starting.working)
            {
                // The next one then has it from the kept state, if any.
                let _ = store.save_changed(working.path());
            }
            starting.working = None;
        }
        crate::locked(&self.ended).retain(|ended| !ended.has_ended());
    }

    /// Starts a client in place of one that was left. If none can be, and the
    /// session listens on an onion address or was offline, it is tried again
    /// by and by.
    async fn start_another(&self, starting: &mut Starting) -> Result<(), Error> {
        let started = self.start_with(starting, &mut |_| {}).await;
        if started.is_err() {
            self.start_later();
        }
        started.map(|_| ())
    }

    /// Starts the client again by and by, while an onion address of the
    /// session's waits for one, or the application for word that the session
    /// is back.
    fn start_later(&self) {
        let waits = |session: &Self| {
            session.may_start().is_ok()
                && session.started().is_none()
                && (session.offline.load(Ordering::SeqCst)
                    || !crate::locked(&session.listening).live().is_empty())
        };
        if !waits(self) || self.starting_later.swap(true, Ordering::SeqCst) {
            return;
        }
        let session = self.me.clone();
        let later = async move {
            let mut wait = LATER;
            loop {
                tokio::time::sleep(wait).await;
                let Some(session) = session.upgrade() else {
                    return;
                };
                if waits(&session) && !session.asleep.load(Ordering::SeqCst) {
                    let start = async { session.client(&mut |_| {}).await.is_ok() };
                    let _ = session.while_held(start).await;
                }
                if !waits(&session) {
                    session.starting_later.store(false, Ordering::SeqCst);
                    return;
                }
                wait = (wait * 2).min(LATEST);
            }
        };
        match crate::runtime::own() {
            Ok(runtime) => drop(runtime.spawn(later)),
            Err(_) => self.starting_later.store(false, Ordering::SeqCst),
        }
    }

    /// Has `client` serve the onion addresses that wait for one.
    fn serve_again(&self, client: &Client) {
        let mut failed = Vec::new();
        {
            let mut listened = crate::locked(&self.listening);
            for address in listened.live() {
                if !address.is_served() && client.tor.listen(&listened.name(), &address).is_err() {
                    address.close();
                    failed.push(address);
                }
            }
        }
        for address in failed {
            address.report_unreachable();
        }
    }

    /// Records the means of ending the client that a start has begun, for
    /// [`Shared::end_client`] to find. If a stop came first and found
    /// nothing, the start is ended here instead.
    fn began(&self, ender: crate::arti::Ender) {
        // A start that failed leaves what it had begun here. Its tasks are
        // ended now, and waited for with the rest when the session ends,
        // rather than forgotten while they may still write.
        if let Some(earlier) = crate::locked(&self.begun).replace(ender) {
            earlier.end();
            crate::locked(&self.ended).push(earlier);
        }
        if (self.stopped.load(Ordering::SeqCst) || self.obsolete.load(Ordering::SeqCst))
            && let Some(begun) = crate::locked(&self.begun).take()
        {
            begun.end();
        }
    }

    /// Handles the network requiring `lacking`, which the build lacks: the
    /// client ends, its state is sealed, and nothing reaches Tor again.
    fn become_obsolete(&self, lacking: String) {
        if self.obsolete.swap(true, Ordering::SeqCst) {
            return;
        }
        self.end_client(true);
        if let Some(running) = crate::locked(&self.running).as_mut() {
            running.seal_changed();
        }
        self.report(&Event::Obsolete { lacking });
    }

    /// Seals the running client's state, if it changed.
    fn seal_running(&self) {
        if let Some(running) = crate::locked(&self.running).as_mut() {
            running.seal_changed();
        }
    }

    /// Returns the onion keys the application keeps, unless it keeps
    /// nothing.
    pub(crate) fn kept_keys(&self) -> std::io::Result<crate::state::Keys> {
        // A private network's authorities learn every address published on
        // it, so the kept keys are those of public network addresses only.
        // Its Tor state is kept, apart from the public network's.
        if self.config.on_private_network() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a session on a private network keeps no onion keys between runs",
            ));
        }
        if self.config.keep == crate::Keep::Nothing {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "this session keeps nothing between runs, onion keys included",
            ));
        }
        crate::state::Keys::of(
            &self.config.application,
            self.config.state_folder.as_deref(),
            self.config.basis(),
        )
    }

    /// Gives the session `key`, so a listener can be bound to its onion
    /// address.
    pub(crate) fn add_onion_key(&self, key: crate::onion::OnionKey) -> Result<(), Error> {
        let mut keys = crate::locked(&self.onion_keys);
        if keys.len() >= crate::config::MOST_ONION_KEYS && !keys.contains_key(key.service()) {
            return Err(Error::invalid_config(
                "the session holds 1024 onion keys, the most it holds",
            ));
        }
        keys.insert(key.service().to_owned(), key);
        Ok(())
    }

    /// Takes back the key of an onion address: no new listener can be bound
    /// there. Existing listeners continue.
    pub(crate) fn remove_onion_key(&self, address: &str) {
        let address = crate::onion::address_key(address);
        crate::locked(&self.onion_keys).remove(address.trim_end_matches(".onion"));
    }

    /// Replaces the clients an onion address admits, on its running
    /// listeners first and then on its key, so a failure changes nothing.
    pub(crate) fn set_onion_clients(
        &self,
        address: &str,
        clients: Vec<crate::onion::ClientPublicKey>,
    ) -> std::io::Result<()> {
        let address = crate::onion::address_key(address);
        let service = address.trim_end_matches(".onion");
        if clients.is_empty() || clients.len() > crate::onion::MAX_CLIENTS {
            return Err(Error::new(ErrorKind::InvalidClients).into());
        }
        // Both are held throughout, in the order a listener takes them when
        // it starts the address, so it starts either before this, and is
        // changed here, or after, with the new clients.
        let listened = crate::locked(&self.listening);
        let mut keys = crate::locked(&self.onion_keys);
        let Some(key) = keys.get_mut(service) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!(
                    "{service}.onion is not an address of this session's: no key for it was given"
                ),
            ));
        };
        let running = listened.running.get(service).and_then(Weak::upgrade);
        if let Some(listening) = running {
            let public: Vec<[u8; 32]> = clients.iter().map(|client| client.public).collect();
            listening.admit(&public, listening.admits().1)?;
        }
        key.set_clients(clients);
        Ok(())
    }

    pub(crate) fn set_onion_published(
        &self,
        address: &str,
        published: bool,
    ) -> std::io::Result<()> {
        let address = crate::onion::address_key(address);
        let service = address.trim_end_matches(".onion");
        // Held in the same order as in `set_onion_clients`, for the same
        // reason.
        let listened = crate::locked(&self.listening);
        let mut keys = crate::locked(&self.onion_keys);
        let Some(key) = keys.get_mut(service) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!(
                    "{service}.onion is not an address of this session's: no key for it was given"
                ),
            ));
        };
        let running = listened.running.get(service).and_then(Weak::upgrade);
        // The running address keeps the clients it runs with: a key given
        // again since it was launched takes effect only when it is bound
        // anew.
        if let Some(listening) = running {
            listening.admit(&listening.admits().0, published)?;
        }
        key.set_published(published);
        Ok(())
    }

    /// Returns whether a listener on an onion address exists.
    pub(crate) fn is_onion_listened(&self, address: &str) -> bool {
        let address = crate::onion::address_key(address);
        let service = address.trim_end_matches(".onion");
        crate::locked(&self.listening)
            .running
            .get(service)
            .and_then(Weak::upgrade)
            // As `launch_or_join` reads it: a closed address is launched
            // afresh at the next bind.
            .is_some_and(|listening| !listening.ports().is_closed())
    }

    /// Returns the clients an onion address admits, if the session has its
    /// key.
    pub(crate) fn onion_clients(
        &self,
        address: &str,
    ) -> Option<Vec<crate::onion::ClientPublicKey>> {
        let address = crate::onion::address_key(address);
        let service = address.trim_end_matches(".onion");
        let listened = crate::locked(&self.listening);
        let keys = crate::locked(&self.onion_keys);
        let key = keys.get(service)?;
        // While the address runs, the clients it runs with; a key given
        // again takes effect only when it is bound anew.
        match listened.running.get(service).and_then(Weak::upgrade) {
            Some(listening) => Some(
                listening
                    .admits()
                    .0
                    .into_iter()
                    .map(crate::onion::ClientPublicKey::from_bytes)
                    .collect(),
            ),
            None => Some(key.clients().to_vec()),
        }
    }

    /// Starts listening on `addr`, an onion address and port of the
    /// session: its key is given, the client started, and the address
    /// listened on if no other port of it already is.
    pub(crate) async fn listen_onion(
        &self,
        own: Option<Observer>,
        addr: crate::onion::OnionAddr,
    ) -> std::io::Result<OnionIncoming> {
        let host = addr.host();
        let service = host.trim_end_matches(".onion");
        let key = crate::locked(&self.onion_keys)
            .get(service)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("{host} is not an address of this session's: no key for it was given"),
                )
            })?;
        self.client(&mut |event| {
            if let Some(own) = &own {
                own.tell(&event);
            }
        })
        .await
        .map_err(std::io::Error::from)?;
        let listening = self.launch_or_join(service, key, own.as_ref())?;
        let (sender, streams) = tokio::sync::mpsc::channel(64);
        if !listening.ports().add(addr.port(), sender) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("{addr} has a listener already"),
            ));
        }
        Ok(OnionIncoming {
            streams: Streams::new(streams),
            addr,
            listening,
        })
    }

    /// Returns the address's running listening if it has one, and launches
    /// it otherwise, under a name never given out before.
    fn launch_or_join(
        &self,
        service: &str,
        key: crate::onion::OnionKey,
        own: Option<&Observer>,
    ) -> Result<Arc<crate::arti::Listening>, Error> {
        // No observer is told anything while this is held: the address
        // reports its reachability from a task of its own.
        let mut listened = crate::locked(&self.listening);
        let running = listened
            .running
            .get(service)
            .and_then(Weak::upgrade)
            .filter(|listening| !listening.ports().is_closed());
        if let Some(listening) = running {
            Ok(listening)
        } else {
            // The one in place now. A session that changes its way takes it
            // from there before it leaves the addresses it serves.
            let Some(client) = self.started() else {
                self.may_start()?;
                return Err(Error::new(ErrorKind::WayChanged));
            };
            let name = listened.name();
            let address = key.address().to_owned();
            let observers = [own.cloned(), self.config.observer.clone()];
            let reached = move |reachable| {
                let address = address.clone();
                let event = if reachable {
                    Event::Reachable { address }
                } else {
                    Event::Unreachable { address }
                };
                for observer in observers.iter().flatten() {
                    observer.tell(&event);
                }
            };
            // The clients may have been replaced since the key was
            // taken above.
            let key = crate::locked(&self.onion_keys)
                .get(service)
                .cloned()
                .unwrap_or(key);
            if key.has_too_many_clients() {
                return Err(Error::new(ErrorKind::InvalidClients));
            }
            let listening = Arc::new(crate::arti::Listening::new(key, reached));
            client.tor.listen(&name, &listening)?;
            listened
                .running
                .insert(service.to_owned(), Arc::downgrade(&listening));
            Ok(listening)
        }
    }

    pub(crate) fn add_client_key(&self, key: crate::onion::ClientKey) -> Result<(), Error> {
        // Held until the client has the key too. A client that starts in
        // the meantime is put in place with the keys locked, so it either
        // takes this key from them or is found here.
        let mut keys = crate::locked(&self.keys);
        if keys.len() >= crate::config::MOST_CLIENT_KEYS && !keys.contains_key(key.service()) {
            return Err(Error::invalid_config(
                "the session holds 1024 client keys, the most it holds",
            ));
        }
        // The client holds one key per service: one a handle holds for its
        // connections is not replaced under them.
        if crate::locked(&self.leases)
            .get(key.service())
            .is_some_and(|lease| lease.secret != key.secret)
        {
            return Err(Error::new(ErrorKind::OnionKeyInUse));
        }
        if let Some(client) = self.started() {
            client.tor.insert_key(&key)?;
        }
        keys.insert(key.service().to_owned(), key);
        Ok(())
    }

    pub(crate) fn remove_client_key(&self, service: &str) -> Result<(), Error> {
        let service = crate::onion::address_key(service);
        let service = service.trim_end_matches(".onion");
        let mut keys = crate::locked(&self.keys);
        keys.remove(service);
        // A key a handle holds for connections being made stays in the
        // client until the last of them, which then removes it.
        if crate::locked(&self.leases).contains_key(service) {
            return Ok(());
        }
        match self.started() {
            Some(client) => client.tor.remove_key(service),
            None => Ok(()),
        }
    }

    /// Holds `key` in `client` for one connection, until the returned
    /// lease is dropped, and returns the lease.
    ///
    /// The key the session was given for the service serves if it is the
    /// same; another key, given to the session or held by another handle,
    /// fails with [`ErrorKind::OnionKeyInUse`], since the client holds one
    /// key per service.
    pub(crate) fn lease_client_key(
        self: &Arc<Self>,
        client: &Client,
        key: &crate::onion::ClientKey,
    ) -> Result<KeyLease, Error> {
        let service = key.service().to_owned();
        let keys = crate::locked(&self.keys);
        if let Some(given) = keys.get(&service) {
            return if given.secret == key.secret {
                Ok(KeyLease(None))
            } else {
                Err(Error::new(ErrorKind::OnionKeyInUse))
            };
        }
        let mut leases = crate::locked(&self.leases);
        let full = leases.len() >= crate::config::MOST_CLIENT_KEYS;
        match leases.get_mut(&service) {
            Some(lease) if lease.secret == key.secret => {
                // Fewer connections than this can be made at once.
                lease.count = lease.count.saturating_add(1);
            }
            Some(_) => return Err(Error::new(ErrorKind::OnionKeyInUse)),
            None if full => {
                return Err(Error::invalid_config(
                    "1024 client keys are held for connections being made, the most held",
                ));
            }
            None => {
                client.tor.insert_key(key)?;
                leases.insert(
                    service.clone(),
                    Lease {
                        secret: key.secret,
                        count: 1,
                    },
                );
            }
        }
        Ok(KeyLease(Some((Arc::downgrade(self), service))))
    }

    /// Ends one connection's hold on the key of `service`, and removes the
    /// key from the client after the last, unless the session was given it
    /// meanwhile.
    fn release_client_key(&self, service: &str) {
        let keys = crate::locked(&self.keys);
        let mut leases = crate::locked(&self.leases);
        let Some(lease) = leases.get_mut(service) else {
            return;
        };
        lease.count = lease.count.saturating_sub(1);
        if lease.count > 0 {
            return;
        }
        leases.remove(service);
        if !keys.contains_key(service)
            && let Some(client) = self.started()
        {
            // A failure leaves a key nobody asked for in memory only, which
            // the next lease or the session's end replaces or drops.
            let _ = client.tor.remove_key(service);
        }
    }

    /// Returns the addresses the application gives for names.
    pub(crate) fn names(&self) -> std::sync::MutexGuard<'_, crate::names::Names> {
        crate::locked(&self.names)
    }

    /// Reports `event` to the configuration's observer.
    pub(crate) fn report(&self, event: &Event) {
        if let Some(observer) = &self.config.observer {
            observer.tell(event);
        }
    }

    /// Returns whether traffic dropped from `from` should be reported: if
    /// the source is new and the report budget is not spent.
    pub(crate) fn should_report_drop(&self, from: std::net::SocketAddr) -> bool {
        crate::locked(&self.dropped).note(crate::net::udp::host_of(from), std::time::Instant::now())
    }

    /// Returns the exposure gate.
    pub(crate) fn gate(&self) -> &crate::gate::Gate {
        &self.config.gate
    }

    pub(crate) fn started(&self) -> Option<Arc<Client>> {
        crate::locked(&self.client).clone()
    }

    /// Fails if the client may not be started: once the session has stopped
    /// or the network requires what the build lacks.
    fn may_start(&self) -> Result<(), Error> {
        if self.obsolete.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::Obsolete));
        }
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::Stopped));
        }
        Ok(())
    }

    /// Returns the error for a client that has ended under a listener or a
    /// call that waited on it: the session has stopped, the network
    /// requires what the build lacks, or else the client could not go on.
    pub(crate) fn ended(&self) -> Error {
        self.may_start()
            .err()
            .unwrap_or_else(|| Error::new(ErrorKind::TorUnreachable))
    }

    /// Returns the client, starting it the first time and reporting how the
    /// start goes to `events`. It is generic so that its future can be sent
    /// between threads whenever `events` can.
    pub(crate) async fn client<E: FnMut(Event) + ?Sized>(
        &self,
        events: &mut E,
    ) -> Result<Arc<Client>, Error> {
        if let Some(client) = self.started() {
            return Ok(client);
        }
        self.may_start()?;
        // Counted from here: the lock may be handed to a call that nobody
        // polls any more.
        let _one = Counted::one_more(&self.starts);
        let mut starting = self.starting.lock().await;
        // Another caller may have started it in the meantime, or the
        // session may have stopped while this one waited its turn. A start
        // in progress then was ended, and this call must not make another.
        if let Some(client) = self.started() {
            return Ok(client);
        }
        // Boxed, so that a caller's own future, which holds this one, is small.
        Box::pin(self.start_with(&mut starting, events)).await
    }

    /// Starts the client with `starting`, and puts it in place.
    async fn start_with<E: FnMut(Event) + ?Sized>(
        &self,
        starting: &mut Starting,
        events: &mut E,
    ) -> Result<Arc<Client>, Error> {
        if let Err(error) = self.may_start() {
            // A stop as the client before this one was left found neither
            // that one nor a start to end, and its folder is held here.
            let quiet = self.wait_for_ended();
            let _ = starting.end(quiet);
            return Err(error);
        }
        let mut both = |event: Event| {
            self.report(&event);
            // The caller's own observer: if it panics, the panic is
            // contained, as with the session's.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| events(event)));
        };
        let begun_at = std::time::Instant::now();
        let started = self.start(starting, &mut both).await;
        let (client, from_kept_state) = match started {
            Ok((client, warm)) => (Arc::new(client), warm),
            Err(error) if error.kind() == ErrorKind::Obsolete => {
                // The network, not the state, is the cause: the state stays,
                // and no start is tried again.
                self.obsolete.store(true, Ordering::SeqCst);
                // The onion addresses a client before this one served wait
                // for a client that will not come.
                self.end_client(true);
                let quiet = self.wait_for_ended();
                let _ = starting.end(quiet);
                return Err(error);
            }
            Err(error) => {
                if self.stopped.load(Ordering::SeqCst) {
                    // Stopped while starting: the session ends here, since
                    // nothing else could end it while the start held its
                    // folder. Whatever the start failed with, the stop is
                    // why.
                    let quiet = self.wait_for_ended();
                    let _ = starting.end(quiet);
                    return Err(Error::new(ErrorKind::Stopped));
                }
                return Err(error);
            }
        };
        let client = self.take_in(starting, client)?;
        // Told only once the client is in place, so an observer that asks
        // the session finds it started, and a stop can no longer undo it.
        both(Event::Ready {
            from_kept_state,
            way: client.way,
            took: begun_at.elapsed(),
        });
        if self.offline.swap(false, Ordering::SeqCst) {
            self.report(&Event::Online);
        }
        self.serve_again(&client);
        if let Some(lacking) = client.tor.lacking_protocols() {
            // News of the whole session, not of the call that started it.
            self.report(&Event::Outdated { lacking });
        }
        Ok(client)
    }

    /// Puts `client`, which has started, in place with the client
    /// authorization keys the session holds.
    ///
    /// If the session has stopped in the meantime, or the network has come
    /// to require what the build lacks, the client is dropped instead and
    /// the session ends here.
    fn take_in(&self, starting: &mut Starting, client: Arc<Client>) -> Result<Arc<Client>, Error> {
        {
            // The keys stay locked from before the client has them until it
            // is in place: a key added or removed in the meantime waits, and
            // then finds the client there.
            let keys = crate::locked(&self.keys);
            for key in keys.values() {
                // Each key was parsed as a valid onion address and 32 bytes,
                // so Arti has no reason to reject it. A key it did reject
                // would leave that service unreachable, which is reported
                // when the service is reached.
                let _ = client.tor.insert_key(key);
            }
            // Checked with the client's place locked, because a stop sets
            // it before it empties that place: no client outlasts a stop.
            let mut place = crate::locked(&self.client);
            if self.may_start().is_ok() {
                *place = Some(Arc::clone(&client));
                self.left.store(false, Ordering::SeqCst);
                if self.asleep.swap(false, Ordering::SeqCst) {
                    client.tor.sleep(true);
                }
                // What ends the start is what ends the client, which is
                // found in its place from here on.
                *crate::locked(&self.begun) = None;
                if let (Some(working), store) = (starting.working.take(), starting.store.take()) {
                    *crate::locked(&self.running) = Some(Running { working, store });
                }
                starting.warm = false;
                // On the client's runtime, whatever polls this.
                client.tor.spawn_beside(keep(
                    self.me.clone(),
                    Arc::downgrade(&client),
                    client.tor.changes(),
                ));
                return Ok(client);
            }
        }
        // Stopped while it started: the client is dropped and the session
        // ends here, since nothing else could end it while the start held
        // its folder. Its tasks end with it, and are waited for before the
        // folder goes.
        let ender = client.tor.ender();
        crate::locked(&self.held).push(client.tor.folder_held());
        drop(client);
        let quiet = ender.wait();
        let quiet = self.wait_for_ended() && quiet;
        let _ = starting.end(quiet);
        Err(self.ended())
    }

    /// Starts the client by the first of the session's ways that works, and
    /// returns it with whether it started from the kept state.
    async fn start<E: FnMut(Event)>(
        &self,
        starting: &mut Starting,
        events: &mut E,
    ) -> Result<(Client, bool), Error> {
        // Checked by `Session::new` already: a second line of defence.
        self.config.check()?;
        let mut reach = self.reach();
        let admitted = self.admit_ways(self.transports(), &reach.bridges)?;
        events(Event::Starting);
        for event in admitted {
            events(event);
        }
        // A start from nothing that was cut short found nothing out, so
        // this one begins where that one's call did, with the kept state.
        starting.forget_a_start_over_cut_short();
        if let Some(finder) = &mut starting.finder
            && let Some(looked) = finder.looked
            && finder.resume(looked.elapsed())
        {
            starting.tries.clear();
            starting.asking = Asking::default();
        }
        // Whether it goes on by another bridge of the same way.
        let mut another = false;
        loop {
            let now = self.reach();
            if !Arc::ptr_eq(&now, &reach) {
                another = false;
                reach = now;
                for event in self.admit_ways(self.transports(), &reach.bridges)? {
                    events(event);
                }
            }
            if !starting
                .sought
                .as_ref()
                .is_some_and(|sought| Arc::ptr_eq(sought, &reach))
            {
                starting.search(None);
                starting.sought = Some(Arc::clone(&reach));
            }
            let dir = self.prepare(starting, events).await?;
            self.note_given_in(&dir);
            let way = if let Some(finder) = &starting.finder {
                finder.way()
            } else {
                let last = crate::state::noted_way(&dir, &reach.bridges);
                // The one session without any now is one that uses the Tor
                // Project's bridges alone, and has none that it may use.
                let finder = Pathfinder::new(self.ways(&reach), last).ok_or_else(|| {
                    Error::io(
                        ErrorKind::TorUnreachable,
                        std::io::Error::other("the session has no way to the Tor network"),
                    )
                })?;
                let way = finder.way();
                starting.search(Some(finder));
                way
            };
            if !std::mem::take(&mut another) {
                events(Event::Trying { way });
            }
            let mut given = None;
            let started = match self.bridges_for(&reach, way, &dir, starting).await {
                Ok(bridges) => {
                    if matches!(way, Way::Kept | Way::Fetched) {
                        given = bridges.first().cloned();
                    }
                    self.start_by(&reach, (way, &bridges), &dir, starting, events)
                        .await
                        .map(|(tor, went)| (tor, went, bridges))
                }
                Err(why) => Err(why),
            };
            let why = match started {
                Ok((tor, went, bridges)) => {
                    // Again, where the client started from nothing.
                    self.note_given_in(&dir);
                    if matches!(reach.mode, Mode::Automatic { .. }) {
                        crate::state::note_way(&dir, way, &reach.bridges);
                    }
                    starting.search(None);
                    // Still set only if the kept state was restored and the
                    // client started with it, not from nothing after it.
                    let warm = std::mem::take(&mut starting.warm);
                    // A kept state that did not open is shown to have failed
                    // only now that a start without it has worked: it is
                    // discarded, and this run's state takes its place.
                    if let Some(store) = &mut starting.store {
                        if store.started() {
                            events(Event::StateDiscarded);
                        }
                        if store.keeps_nothing() {
                            events(Event::StateNotKept);
                        }
                    }
                    let client = Client {
                        tor,
                        way,
                        bridges,
                        went,
                        counts: Arc::clone(&self.counts),
                    };
                    return Ok((client, warm));
                }
                Err(NotStarted::Changed) => {
                    self.may_start()?;
                    if !self.begun_is_quiet().await {
                        starting.working = None;
                        starting.warm = false;
                    }
                    continue;
                }
                Err(NotStarted::Left(why)) => why,
                Err(NotStarted::Failed(error)) => {
                    // The working files of a failed start are not reused;
                    // the next attempt starts fresh.
                    starting.working = None;
                    starting.warm = false;
                    return Err(error);
                }
            };
            self.may_start()?;
            // What the client has fetched serves the next one, unless a task
            // of its own may still be writing there.
            if !self.begun_is_quiet().await {
                starting.working = None;
                starting.warm = false;
            }
            if let Some(bridge) = given
                && self.goes_by_another(&reach, starting, &bridge, why)
            {
                another = true;
                continue;
            }
            events(Event::NotReached { way, why });
            if !starting
                .finder
                .as_mut()
                .is_some_and(|finder| finder.leave(why))
            {
                // The next start finds out anew which ways there are: by
                // then, bridges may have been given, or may be asked for.
                starting.search(None);
                // Otherwise the kind says it all.
                return Err(if why == Blockage::TorUnreachable {
                    Error::new(ErrorKind::TorUnreachable)
                } else {
                    Error::io(
                        ErrorKind::TorUnreachable,
                        std::io::Error::other(why.description()),
                    )
                });
            }
        }
    }

    /// Waits, briefly, for the tasks of the client a start last began, which
    /// has been ended, and returns whether they have stopped. One that runs
    /// on could write in the working folder.
    async fn begun_is_quiet(&self) -> bool {
        // Not waited for with the lock held, which a stop needs.
        let begun = crate::locked(&self.begun).clone();
        match begun {
            Some(ender) => ender.ended().await,
            None => true,
        }
    }

    /// Returns the working folder for the client, with the kept state in it
    /// if there is one.
    async fn prepare<E: FnMut(Event)>(
        &self,
        starting: &mut Starting,
        events: &mut E,
    ) -> Result<std::path::PathBuf, Error> {
        // The store is opened before the folder is taken: a call cut short
        // while it waits for the machine's identifier then leaves no folder
        // that the next call would take for one the state was restored
        // into.
        if starting.store.is_none() {
            // A private network's state is kept under a name of its own,
            // and never replaces the public network's.
            let (name, keep) = match self.config.state_name() {
                Some(name) => (name, self.config.keep),
                None => (self.config.application.clone(), crate::Keep::Nothing),
            };
            let basis = self.config.basis();
            if keep != crate::Keep::Nothing {
                // The first call in a process may run system programs to
                // learn which machine this is and wait for them, so not on
                // a thread that other tasks need.
                if let Ok(runtime) = crate::runtime::own() {
                    let learning = basis.clone();
                    let _ = runtime.spawn_blocking(move || learning.learn()).await;
                }
            }
            let base = self.config.state_folder.as_deref();
            starting.store = Store::open_or_why(&name, keep, base, &basis).unwrap_or_else(|_| {
                events(Event::StateNotKept);
                None
            });
        }
        // A folder kept from a start that was cut short, or that found its
        // way blocked, already has the state in it.
        let fresh = starting.working.is_none();
        let working = match starting.working.take() {
            Some(working) => working,
            None => WorkingDir::create(
                &self.config.application,
                self.config.working_folder.as_deref(),
            )
            .map_err(|error| Error::io(ErrorKind::WorkingDir, error))?,
        };
        // The folder belongs to the session while the client starts; a
        // start that is cut short leaves it for the next.
        let dir = starting.working.insert(working).path().to_owned();
        let restored = match &mut starting.store {
            Some(store) if fresh => store.restore(&dir),
            _ => Restored::Nothing,
        };
        match restored {
            Restored::Warm => starting.warm = true,
            Restored::Nothing => {}
        }
        Ok(dir)
    }

    /// Starts the client in `dir`, reaching the Tor network by `way` alone:
    /// from the kept state, if it is there, and from nothing if the client
    /// cannot start with it.
    async fn start_by<E: FnMut(Event)>(
        &self,
        reach: &Arc<Reach>,
        (way, bridges): (Way, &[crate::bridge::Bridge]),
        dir: &std::path::Path,
        starting: &mut Starting,
        events: &mut E,
    ) -> Result<(Tor, Arc<Went>), NotStarted> {
        // The means of ending each client this start begins is kept where
        // a stop can find it.
        let begun = |ender| self.began(ender);
        let begun: &(dyn Fn(crate::arti::Ender) + Sync) = &begun;
        let ways = if way.is_by_bridges() {
            crate::arti::Ways {
                bridges,
                transports: &self.config.transports,
                #[cfg(feature = "private-network")]
                network: self.config.network.as_deref(),
            }
        } else {
            crate::arti::Ways {
                #[cfg(feature = "private-network")]
                network: self.config.network.as_deref(),
                ..Default::default()
            }
        };
        let Some(finder) = &mut starting.finder else {
            return Err(NotStarted::Left(Blockage::TorUnreachable));
        };
        let mut started = self.follow(finder, dir, (reach, way), ways, begun).await;
        if let Err(NotStarted::Failed(error)) = &started
            && error.kind() != ErrorKind::Obsolete
            && starting.warm
            && self.may_start().is_ok()
            && let Some(store) = &mut starting.store
        {
            // Arti could not start with the kept state. A start from
            // nothing, if not cut short, shows whether the state was why.
            starting.warm = false;
            starting.over = true;
            // The failed client's tasks are waited for, briefly, before its
            // folder is emptied for the next: one still running could write
            // into it. If one is, the next start takes a fresh folder, and
            // the old one goes with it.
            let dir = if self.begun_is_quiet().await {
                dir.to_owned()
            } else {
                let fresh = WorkingDir::create(
                    &self.config.application,
                    self.config.working_folder.as_deref(),
                )
                .map_err(|error| NotStarted::Failed(Error::io(ErrorKind::WorkingDir, error)))?;
                starting.working.insert(fresh).path().to_owned()
            };
            finder.start_over();
            started = store
                .start_over(&dir, || {
                    self.follow(finder, &dir, (reach, way), ways, begun)
                })
                .await;
            starting.over = false;
            if started.is_err() {
                // The next start begins with the kept state again.
                starting.working = None;
            } else if store.take_discarded() {
                events(Event::StateDiscarded);
            }
        }
        match started {
            Err(NotStarted::Failed(error)) if error.kind() == ErrorKind::TorUnreachable => {
                Err(NotStarted::Left(Blockage::TorUnreachable))
            }
            started => started,
        }
    }

    /// Returns the ways the session may go by now, in order.
    fn ways(&self, reach: &Reach) -> Vec<Way> {
        let kept = crate::locked(&self.given)
            .iter()
            .flatten()
            .any(|bridge| self.takes(reach, bridge));
        reach.ways(kept && reach.keeps(), reach.fetches(&self.config))
    }

    /// Returns whether a bridge the Tor Project gave is one the session can
    /// use. One at a private address would have it connect to this machine or
    /// its network on the word of whoever answered.
    fn takes(&self, reach: &Reach, bridge: &crate::bridge::Bridge) -> bool {
        reach.takes(bridge) && self.may_use_given(bridge)
    }

    /// Returns whether the session could use `bridge`, which the Tor Project
    /// gave, however it is to reach the Tor network.
    fn may_use_given(&self, bridge: &crate::bridge::Bridge) -> bool {
        let at = bridge.addr().ip();
        crate::net::zone::is_public(at)
            && (self.config.on_private_network() || !crate::net::zone::is_for_testing(at))
            && self.config.check_bridge(bridge).is_ok()
            // A program would take a server in the line that the transport
            // built in refuses, such as one on the machine's own network.
            && !matches!(crate::arti::check_built_in(bridge), Some(Err(_)))
    }

    /// Notes the bridges the Tor Project gave in `dir`, for the state to
    /// keep, or learns of them from there.
    fn note_given_in(&self, dir: &std::path::Path) {
        let mut given = crate::locked(&self.given);
        match &*given {
            Some(given) => crate::state::note_given(dir, given),
            None => *given = crate::state::noted_given(dir),
        }
    }

    /// Returns the bridges to go by on `way`. Those the Tor Project gives are
    /// tried first, and only one that works is returned. One that was tried
    /// before in the same search is not tried again, even by a start that was
    /// cut short, so that every search ends.
    async fn bridges_for(
        &self,
        reach: &Arc<Reach>,
        way: Way,
        dir: &std::path::Path,
        starting: &mut Starting,
    ) -> Result<Vec<crate::bridge::Bridge>, NotStarted> {
        // Should this start be cut short here.
        if let Some(finder) = &mut starting.finder {
            finder.looked = Some(std::time::Instant::now());
        }
        match way {
            Way::Relays => return Ok(Vec::new()),
            Way::Bridges => return Ok(reach.bridges.clone()),
            Way::Kept => {}
            Way::Fetched => {
                // Answered already in a start that was cut short, it is asked
                // no more than for the rest.
                #[cfg(feature = "fetch-bridges")]
                while starting.asking != Asking::Nothing {
                    let asking = self.ask_for_bridges(reach, starting.asking, &starting.tries);
                    starting.asking = self.while_sought(reach, asking).await??;
                    self.note_given_in(dir);
                    // At once, since nothing may work.
                    if let Some(store) = &mut starting.store {
                        let _ = store.save(dir);
                    }
                }
            }
        }
        let mut given: Vec<_> = crate::locked(&self.given).clone().unwrap_or_default();
        let tries = &starting.tries;
        given.retain(|bridge| {
            self.takes(reach, bridge) && !tries.is_over(&Tried::Bridge(bridge.clone()))
        });
        let trying = self.while_sought(reach, self.working_among(reach, &given, tries));
        let sought = starting.finder.as_ref().map(|finder| finder.sought);
        let left = LONGEST.saturating_sub(sought.unwrap_or_default());
        let began = std::time::Instant::now();
        let tried = crate::runtime::on_own(tokio::time::timeout(left, trying)).await;
        if let Some(finder) = &mut starting.finder {
            finder.sought += began.elapsed();
        }
        let works = tried
            .map_err(|error| Error::io(ErrorKind::Failed, error))?
            .unwrap_or(Err(NotStarted::Left(Blockage::TorUnreachable)))??;
        if let Some(given) = &mut *crate::locked(&self.given) {
            // Next time it is tried first.
            given.sort_by_key(|bridge| *bridge != works);
        }
        self.note_given_in(dir);
        Ok(vec![works])
    }

    /// Asks the Tor Project for bridges, once, for those it gives by default
    /// if `asking` says so, and holds on to what it gives. Returns what it is
    /// still to be asked for.
    #[cfg(feature = "fetch-bridges")]
    async fn ask_for_bridges(
        &self,
        reach: &Arc<Reach>,
        asking: Asking,
        tries: &Tries,
    ) -> Result<Asking, NotStarted> {
        let Some(mut request) = reach.request(&self.config) else {
            return Err(NotStarted::Left(Blockage::TorUnreachable));
        };
        if asking == Asking::Defaults {
            request = request.defaults();
        }
        let names = self.config.transport_names();
        let connect = Arc::new(self.relays_of_a_start(reach));
        let went = Arc::clone(&connect.went);
        let asked = request.ask(&names, connect, tries).await;
        self.hold_on_to(reach, asked, request.is_for_defaults())
            .map_err(|()| NotStarted::Left(went.why()))
    }

    /// Holds on to the bridges in what the Tor Project was `asked`, and
    /// returns what it is still to be asked for. Fails if it was not reached.
    #[cfg(feature = "fetch-bridges")]
    fn hold_on_to(
        &self,
        reach: &Reach,
        asked: Result<Vec<crate::bridge::Bridge>, crate::fetch::NotFetched>,
        defaults: bool,
    ) -> Result<Asking, ()> {
        use crate::fetch::NotFetched;
        let (bridges, more) = match asked {
            Ok(bridges) => (bridges, true),
            Err(NotFetched::NoneForCountry | NotFetched::CountryUnknown) => (Vec::new(), true),
            Err(NotFetched::TooOften | NotFetched::Refused) => (Vec::new(), false),
            // Not reached, it was not asked. A network that wants a login
            // first looks like that too.
            Err(NotFetched::Unreachable) => return Err(()),
        };
        let usable: Vec<_> = bridges
            .into_iter()
            .filter(|bridge| self.takes(reach, bridge))
            .collect();
        let more = more && usable.is_empty() && !defaults;
        // Those given before are better than none, and what is left where the
        // program has asked too often.
        if !usable.is_empty() {
            *crate::locked(&self.given) = Some(usable);
        }
        Ok(if more {
            Asking::Defaults
        } else {
            Asking::Nothing
        })
    }

    /// Returns the connections of a start by `reach` that has no client yet.
    fn relays_of_a_start(&self, reach: &Arc<Reach>) -> OwnRelays {
        OwnRelays::while_going(For::Start(Arc::clone(reach)), &self.reach, &self.config)
    }

    /// Tries `bridges` in their order, a few at a time, and returns the first
    /// that works. How long each is tried is noted in `tries`.
    async fn working_among(
        &self,
        reach: &Arc<Reach>,
        bridges: &[crate::bridge::Bridge],
        tries: &Tries,
    ) -> Result<crate::bridge::Bridge, NotStarted> {
        let went = Arc::new(Went::default());
        let mut left = bridges.iter();
        let mut under_way = Vec::new();
        loop {
            while under_way.len() < TRIED_AT_ONCE
                && let Some(bridge) = left.next()
            {
                let mut relays = self.relays_of_a_start(reach);
                relays.went = Arc::clone(&went);
                under_way.push(Box::pin(async move {
                    // The application's own trials may have every turn, which
                    // says nothing about this bridge.
                    let _turn = self.trials.turn().await;
                    let this = tries.begin(Tried::Bridge(bridge.clone()));
                    let trial = self.check_bridge_by(bridge, Arc::new(relays));
                    let long = if by_program(bridge) {
                        TRIED_BY_PROGRAM_FOR
                    } else {
                        TRIED_FOR
                    };
                    let works = matches!(tokio::time::timeout(long, trial).await, Ok(Ok(_)));
                    this.ended(works);
                    works.then_some(bridge)
                }));
            }
            if under_way.is_empty() {
                return Err(NotStarted::Left(went.why()));
            }
            let (at, tried) = std::future::poll_fn(|cx| {
                for (at, trial) in under_way.iter_mut().enumerate() {
                    if let std::task::Poll::Ready(tried) = trial.as_mut().poll(cx) {
                        return std::task::Poll::Ready((at, tried));
                    }
                }
                std::task::Poll::Pending
            })
            .await;
            if let Some(works) = tried {
                return Ok(works.clone());
            }
            drop(under_way.remove(at));
        }
    }

    /// Runs `work` for as long as the session is to reach the Tor network as
    /// `reach` says, and has not stopped.
    async fn while_sought<T>(
        &self,
        reach: &Arc<Reach>,
        work: impl Future<Output = T>,
    ) -> Result<T, NotStarted> {
        let mut work = std::pin::pin!(work);
        loop {
            // Before the work goes on, which nobody may have polled for long.
            self.may_start()?;
            if !Arc::ptr_eq(reach, &self.reach()) {
                return Err(NotStarted::Changed);
            }
            let looked = crate::runtime::on_own(tokio::time::timeout(LOOK_AT_START, &mut work));
            if let Ok(done) = looked
                .await
                .map_err(|error| Error::io(ErrorKind::Failed, error))?
            {
                return Ok(done);
            }
        }
    }

    /// Returns the bridges the program was given, or asks for some, as
    /// [`Session::fetch_bridges`] describes.
    #[cfg(feature = "fetch-bridges")]
    async fn fetch_bridges(
        &self,
        request: &crate::bridge::Request,
    ) -> Result<Vec<crate::bridge::Bridge>, Error> {
        let mut request = request.clone();
        loop {
            self.may_start()?;
            // What the session never does by itself, no call has it do
            // unawares.
            request = self.reach().restricted(request);
            self.config.check_request(&request)?;
            let names = self.config.transport_names();
            let call = For::Call(request.clone(), Arc::clone(&self.stopped));
            let connect: Arc<dyn ConnectRelay> =
                Arc::new(OwnRelays::while_going(call, &self.reach, &self.config));
            let takes = |bridge: &crate::bridge::Bridge| self.may_use_given(bridge);
            let mut asking = std::pin::pin!(request.listed_or_ask(&names, connect, takes));
            // Asks anew where the session has become stricter meanwhile.
            while self.reach().restricted(request.clone()) == request {
                let looked =
                    crate::runtime::on_own(tokio::time::timeout(LOOK_AT_START, &mut asking));
                if let Ok(answer) = looked
                    .await
                    .map_err(|error| Error::io(ErrorKind::Failed, error))?
                {
                    return answer.map_err(|why| Error::new(ErrorKind::NoBridges(why)));
                }
                self.may_start()?;
            }
        }
    }

    /// Starts one client, and follows how it fares until it is ready or
    /// `finder` leaves the way it goes by.
    async fn follow(
        &self,
        finder: &mut Pathfinder,
        dir: &std::path::Path,
        (reach, way): (&Arc<Reach>, Way),
        ways: crate::arti::Ways<'_>,
        begun: &(dyn Fn(crate::arti::Ender) + Sync),
    ) -> Result<(Tor, Arc<Went>), NotStarted> {
        // With a kept state a client is started before it has connected to
        // anything. That a way works shows only once it has.
        let until_connected = matches!(reach.mode, Mode::Automatic { .. });
        let gauge = Arc::new(crate::arti::Gauge::default());
        *crate::locked(&self.gauge) = Arc::downgrade(&gauge);
        let relays = Arc::new(OwnRelays::by(way, ways.bridges, &self.reach, &self.config));
        let connect = Arc::clone(&relays) as Arc<dyn ConnectRelay>;
        let mut starting = Box::pin(Tor::start(
            dir,
            (connect, Arc::clone(&self.counts)),
            ways,
            begun,
            &gauge,
        ));
        let mut started = None;
        let mut looked = std::time::Instant::now();
        finder.begin();
        loop {
            let polled = crate::runtime::on_own(async {
                if started.is_some() {
                    tokio::time::sleep(LOOK_AT_START).await;
                    return None;
                }
                tokio::time::timeout(LOOK_AT_START, &mut starting)
                    .await
                    .ok()
            })
            .await
            .map_err(|error| Error::io(ErrorKind::Failed, error))?;
            if let Some(tor) = polled {
                started = Some(tor?);
            }
            self.may_start()?;
            if !Arc::ptr_eq(reach, &self.reach()) {
                return Err(NotStarted::Changed);
            }
            let fares = gauge.read();
            let ready = started.is_some() && (fares.ready || !until_connected);
            let reading = relays.went.reading(&fares, ready);
            // A machine that slept, or a task that was not polled, says
            // nothing about the way.
            let passed = looked.elapsed().min(LOOK_AT_START * 10);
            looked = std::time::Instant::now();
            finder.looked = Some(looked);
            match finder.look(reading, passed) {
                Verdict::Ready => {
                    if let Some(tor) = started.take() {
                        return Ok((tor, Arc::clone(&relays.went)));
                    }
                }
                Verdict::GoOn => {}
                Verdict::Leave(why) => return Err(NotStarted::Left(why)),
            }
        }
    }
}

/// Returns whether `bridge` needs a transport that is not built in, and so a
/// program.
pub(crate) fn by_program(bridge: &crate::bridge::Bridge) -> bool {
    bridge
        .transport()
        .is_some_and(|name| underneath_transports::Transport::named(name).is_none())
}

/// For how long a start tries each of the Tor Project's bridges. A trial by
/// the application may take longer.
const TRIED_FOR: Duration = Duration::from_secs(20);

/// The same for a bridge that a transport's program connects to. snowflake
/// has to find a volunteer first, and often a second one.
const TRIED_BY_PROGRAM_FOR: Duration = Duration::from_secs(40);

/// How many of them are tried at the same time: enough for every kind to have
/// its turn early, and too few to stand out to whoever watches the network.
const TRIED_AT_ONCE: usize = 4;

/// How often a client that is starting is looked at.
const LOOK_AT_START: Duration = Duration::from_millis(100);

/// Why a client was not started.
enum NotStarted {
    /// The Tor network was not reached by the way it was to go by.
    Left(Blockage),
    /// The session is to reach the Tor network in another manner.
    Changed,
    /// Something else failed, which another way would not change.
    Failed(Error),
}

impl From<Error> for NotStarted {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

/// A client key a handle holds for its connections to one service.
struct Lease {
    secret: [u8; 32],
    /// The connections being made with it.
    count: usize,
}

impl Drop for Lease {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

/// One connection's hold on a client key, released when dropped: the
/// session and the service, or nothing when the session's own key serves.
pub(crate) struct KeyLease(Option<(Weak<Shared>, String)>);

impl Drop for KeyLease {
    fn drop(&mut self) {
        if let Some((shared, service)) = self.0.take()
            && let Some(shared) = shared.upgrade()
        {
            shared.release_client_key(&service);
        }
    }
}

/// Maintains the session `shared` while its client runs.
///
/// It keeps the state sealed: shortly after the client starts, after each
/// consensus it takes, and whenever its guards change, checked every ten
/// minutes ([`SEAL_EVERY`]). It reports when the client stops and starts
/// again being able to carry traffic, and stops the client when the network
/// comes to require what the build lacks. It ends with the session or its
/// client.
async fn keep(shared: Weak<Shared>, client: Weak<Client>, mut changes: crate::arti::Changes) {
    use tokio::time::Instant;
    let mut seal_at = Instant::now() + FIRST_SEAL;
    let mut look_at = Instant::now() + LOOK_EVERY;
    let mut health = Health::default();
    let mut changes_end = false;
    let mut pulse = Pulse::default();
    let mut awake = Instant::now();
    loop {
        let wake = seal_at.min(look_at);
        let change = if changes_end {
            tokio::time::sleep_until(wake).await;
            None
        } else {
            match tokio::time::timeout_at(wake, crate::combinators::next(&mut changes)).await {
                Ok(Some(change)) => Some(change),
                Ok(None) => {
                    changes_end = true;
                    continue;
                }
                Err(_) => None,
            }
        };
        let Some(session) = shared.upgrade() else {
            return;
        };
        if session.stopped.load(Ordering::SeqCst) || session.obsolete.load(Ordering::SeqCst) {
            return;
        }
        // Another client has a keeper of its own.
        let Some(own) = session.started().filter(|now| is_same(&client, now)) else {
            return;
        };
        let now = Instant::now();
        match change {
            Some(crate::arti::Change::Consensus) => {
                seal_at = seal_at.min(now + AFTER_CONSENSUS);
            }
            Some(crate::arti::Change::Obsolete(lacking)) => {
                let _ = tokio::task::spawn_blocking(move || session.become_obsolete(lacking)).await;
                return;
            }
            None => {
                if now >= look_at {
                    // Asleep, it does not try to get anywhere, and what it
                    // did before says nothing about the network it wakes in.
                    if own.tor.is_asleep() {
                        awake = now;
                    }
                    let silence = pulse
                        .read(own.tor.vain(), &own.went, awake, now)
                        .filter(|_| awake < now);
                    let blockage = own.tor.blockage().or(silence.map(|silence| silence.why));
                    let unanswered = own.tor.unanswered().then_some(Blockage::TorUnreachable);
                    own.tor.look_again();
                    let told = match blockage.or(unanswered) {
                        None => health.online(),
                        // Relays were tried for it, so it is no guess.
                        Some(why) if unanswered.is_some() => health.surely_offline(why),
                        Some(why) => {
                            health.offline(why, now);
                            health.settled(now)
                        }
                    };
                    if let Some(event) = told {
                        let offline = matches!(event, Event::Offline { .. });
                        session.offline.store(offline, Ordering::SeqCst);
                        session.report(&event);
                    }
                    look_at = now
                        + if health.told_offline {
                            LOOK_WHILE_OFFLINE
                        } else {
                            LOOK_EVERY
                        };
                    // Without a network no other way is any better.
                    if silence.is_some_and(|silence| {
                        silence.why != Blockage::NoNetwork && silence.lasted >= LEAVE_AFTER
                    }) && session.may_go_another_way(own.way, &own.bridges)
                    {
                        session.leave_way(client);
                        return;
                    }
                }
                if now >= seal_at {
                    // Not held as it seals: a client left meanwhile has to
                    // let its folder go.
                    drop(own);
                    // Sealing reads and writes files, so it runs off the
                    // runtime's threads.
                    let _ = tokio::task::spawn_blocking(move || session.seal_running()).await;
                    seal_at = Instant::now() + SEAL_EVERY;
                }
            }
        }
    }
}

/// Returns whether `client` is `now`.
fn is_same(client: &Weak<Client>, now: &Arc<Client>) -> bool {
    std::ptr::eq(client.as_ptr(), Arc::as_ptr(now))
}

/// How long a client that can carry no traffic is given before an automatic
/// session leaves its way for another, which ends every stream.
const LEAVE_AFTER: Duration = Duration::from_mins(3);

/// How long after no way worked the client of a session that listens on an
/// onion address is started again, twice as long after each time.
const LATER: Duration = Duration::from_secs(30);

/// How long that takes at most.
const LATEST: Duration = Duration::from_mins(10);

/// How often a task that changes a session's way looks whether anything else
/// still holds the session.
const LOOK_AT_HOLDERS: Duration = Duration::from_secs(1);

/// How often the client's ability to carry traffic is checked.
const LOOK_EVERY: Duration = Duration::from_secs(10);

/// How often it is checked while it is reported offline, so that the
/// application soon hears that it is back.
const LOOK_WHILE_OFFLINE: Duration = Duration::from_secs(1);

/// How long the client must have been unable to carry traffic before it is
/// reported offline: a moment of failed connections is not news.
const OFFLINE_AFTER: Duration = Duration::from_secs(30);

/// How many connections must have been begun with nothing to show for it
/// before the client counts as unable to carry traffic. One relay may be
/// gone while the others are quiet.
const IN_VAIN: u64 = 2;

/// Whether anything comes from the relays, judged by the client's own
/// connections. The Tor client does not call itself blocked once it has
/// been connected, whatever happens later.
#[derive(Debug, Default)]
struct Pulse {
    /// The counts of connections when none was last known to be in vain.
    others: u64,
    no_network: u64,
}

/// Connections were begun, and nothing has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Silence {
    why: Blockage,
    lasted: Duration,
}

impl Pulse {
    /// Returns whether the client, `awake` since then, is silent as of `now`,
    /// given the connections in `vain` and how all of them went. A client that has
    /// nothing to do is quiet, not silent: it begins no connection.
    fn read(
        &mut self,
        vain: Option<Vain>,
        went: &Went,
        awake: tokio::time::Instant,
        now: tokio::time::Instant,
    ) -> Option<Silence> {
        let no_network = went.no_network.load(Ordering::Relaxed);
        let others = went.others();
        let Some(vain) = vain else {
            *self = Self { others, no_network };
            return None;
        };
        (vain.connections >= IN_VAIN).then(|| Silence {
            why: if no_network > self.no_network && others == self.others {
                Blockage::NoNetwork
            } else {
                Blockage::TorUnreachable
            },
            lasted: now.saturating_duration_since(vain.since.max(awake)),
        })
    }
}

/// Whether the client can carry traffic, as reported to the application,
/// and what it has found since that has not been reported yet.
#[derive(Debug, Default)]
struct Health {
    /// The application was told the client is offline.
    told_offline: bool,
    /// Offline since this time, for this reason, not yet reported.
    pending: Option<(tokio::time::Instant, Blockage)>,
}

impl Health {
    /// Records that the client can carry traffic, and returns the event to
    /// report, if any.
    fn online(&mut self) -> Option<Event> {
        self.pending = None;
        std::mem::take(&mut self.told_offline).then_some(Event::Online)
    }

    /// Records that the client cannot carry traffic, because of `why`, as
    /// of `now`.
    fn offline(&mut self, why: Blockage, now: tokio::time::Instant) {
        if self.told_offline {
            return;
        }
        let since = self.pending.map_or(now, |(since, _)| since);
        self.pending = Some((since, why));
    }

    /// Records that the client cannot carry traffic, because of `why`, beyond
    /// doubt, and returns the event to report, if any.
    fn surely_offline(&mut self, why: Blockage) -> Option<Event> {
        self.pending = None;
        (!std::mem::replace(&mut self.told_offline, true)).then_some(Event::Offline { why })
    }

    /// Returns the event to report as of `now`: offline, once it has
    /// lasted.
    fn settled(&mut self, now: tokio::time::Instant) -> Option<Event> {
        let (since, why) = self.pending?;
        if now < since + OFFLINE_AFTER {
            return None;
        }
        self.pending = None;
        self.told_offline = true;
        Some(Event::Offline { why })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns a session that keeps nothing, so its end touches no folder.
    fn session() -> Session {
        Session::new(Config::new("underneath-test").keep(crate::Keep::Nothing)).unwrap()
    }

    /// Returns a configuration for a session that never reaches a relay:
    /// each connection to one fails as it is set up, so a start goes as far
    /// as the network and waits there, and nothing leaves the machine, not
    /// even the lookup of the service that gives bridges.
    fn offline(application: &str) -> Config {
        Config::new(application)
            .keep(crate::Keep::Nothing)
            .bridge_lookup(crate::bridge::Lookup::refused())
            .on_relay_socket(|_, _| Err(std::io::Error::other("the tests reach no relay")))
    }

    /// Waits until `done` returns true, for a few seconds at most.
    async fn eventually(done: impl Fn() -> bool) -> bool {
        for _ in 0..500 {
            if done() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        done()
    }

    /// Returns the means of ending the client that the start in progress in
    /// `session` has begun, once it has begun one.
    async fn begun(session: &Session) -> crate::arti::Ender {
        assert!(eventually(|| crate::locked(&session.shared.begun).is_some()).await);
        crate::locked(&session.shared.begun).clone().unwrap()
    }

    /// Returns a folder belonging to the user alone.
    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("underneath-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        dir
    }

    fn kind_of(error: &std::io::Error) -> Option<ErrorKind> {
        Error::of(error).map(Error::kind)
    }

    /// Returns the address of a server on loopback that hands each
    /// connection to `answer`, and how many it has taken.
    async fn serving<F: Future<Output = ()> + Send + 'static>(
        answer: impl Fn(crate::net::TcpStream) -> F + Send + 'static,
    ) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let net = session().net();
        let listener = crate::net::TcpListener::bind(&net, "127.0.0.1:0")
            .await
            .unwrap();
        let at = listener.local_addr().unwrap();
        let taken = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&taken);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(answer(stream));
            }
        });
        (at, taken)
    }

    /// Returns the plain bridge at `at`.
    fn bridge_at(at: std::net::SocketAddr) -> crate::bridge::Bridge {
        format!("{at} 0123456789ABCDEF0123456789ABCDEF01234567")
            .parse()
            .unwrap()
    }

    /// A trial says at which stage a bridge fails, starts no client, and
    /// leaves nothing under way.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bridge_that_is_none_fails_at_its_stage() {
        use crate::bridge::Stage;
        use tokio::io::AsyncWriteExt as _;
        let session = session();
        let (at, taken) = serving(|mut stream| async move {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        })
        .await;
        let error = session.check_bridge(&bridge_at(at)).await.unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(Stage::Handshake)));
        assert_eq!(taken.load(Ordering::SeqCst), 1);
        assert!(!error.to_string().contains("127.0.0.1"), "{error}");

        #[cfg(feature = "obfs4")]
        {
            let cert = "A".repeat(70);
            let line = format!(
                "obfs4 {at} 0123456789ABCDEF0123456789ABCDEF01234567 cert={cert} iat-mode=0"
            );
            let error = session
                .check_bridge(&line.parse().unwrap())
                .await
                .unwrap_err();
            assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(Stage::Transport)));
        }

        // A port that nothing listens at any more.
        let closed = {
            let listener =
                crate::direct::std_listen(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
            listener.unwrap().local_addr().unwrap()
        };
        let error = session.check_bridge(&bridge_at(closed)).await.unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(Stage::Connection)));
        assert!(!error.to_string().contains("127.0.0.1"), "{error}");
        assert!(session.shared.started().is_none());
        assert!(crate::locked(&session.shared.trials.under_way).is_empty());
    }

    /// A bridge the session could not use is refused before anything is
    /// connected to.
    #[tokio::test]
    async fn a_bridge_the_session_cannot_use_is_not_tried() {
        let (at, taken) = serving(|_| async {}).await;
        let strict = Config::new("underneath-test")
            .keep(crate::Keep::Nothing)
            .strict();
        let strict = Session::new(strict).unwrap();
        let error = strict.check_bridge(&bridge_at(at)).await.unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::InvalidConfig));
        let unserved = format!("unserved {at} 0123456789ABCDEF0123456789ABCDEF01234567");
        let session = session();
        let error = session
            .check_bridge(&unserved.parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::InvalidConfig));
        let mut portless = at;
        portless.set_port(0);
        let error = session
            .check_bridge(&bridge_at(portless))
            .await
            .unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::InvalidConfig));
        session.stop();
        let error = session.check_bridge(&bridge_at(at)).await.unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
        assert_eq!(taken.load(Ordering::SeqCst), 0);
    }

    /// The refusal comes before anything is asked or connected, names what is
    /// refused, and leaves every other bridge alone.
    #[cfg(feature = "webtunnel")]
    #[tokio::test]
    async fn a_session_that_refuses_the_lookup_takes_no_bridge_that_needs_it() {
        let line = |at: &str, url: &str| -> crate::bridge::Bridge {
            let who = "0123456789ABCDEF0123456789ABCDEF01234567";
            format!("webtunnel {at} {who} url=https://{url}/path")
                .parse()
                .unwrap()
        };
        let config = || {
            Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .on_relay_socket(|_, _| Err(std::io::Error::other("the tests reach no relay")))
                .bridge_lookup(crate::bridge::Lookup::refused())
        };
        let named = line("[2001:db8::1]:443", "bridge.example.com");
        let refused = |error: &std::io::Error| {
            assert_eq!(kind_of(error), Some(ErrorKind::InvalidConfig));
            let says = error.to_string();
            assert!(
                says.contains("lookup") && says.contains("Bridge::with_addr"),
                "{says}"
            );
            assert!(!says.contains("bridge.example.com"), "{says}");
        };
        refused(&Session::new(config().bridge(named.clone())).unwrap_err());
        let session = Session::new(config()).unwrap();
        refused(&session.check_bridge(&named).await.unwrap_err());
        // Whatever asks for it.
        let relays = OwnRelays::new(&config());
        let error = relays
            .find_server("bridge.example.com", 443)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        // Nothing is looked up for these.
        for bridge in [
            named.with_addr("192.0.2.7:443".parse().unwrap()).unwrap(),
            line("192.0.2.7:443", "bridge.example.com"),
            line("[2001:db8::1]:443", "198.51.100.7"),
        ] {
            assert!(Session::new(config().bridge(bridge.clone())).is_ok());
            let error = session.check_bridge(&bridge).await.unwrap_err();
            let stage = crate::bridge::Stage::Connection;
            assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(stage)));
        }
    }

    /// The application's resolver is asked for a bridge's server, in strict
    /// mode too. What it returns is held to what the system's is, and what
    /// goes wrong in it fails that lookup alone.
    #[cfg(feature = "webtunnel")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_resolver_of_the_applications_is_asked_for_a_bridges_server() {
        use std::net::IpAddr;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let tried = Arc::new(Mutex::new(Vec::new()));
        let (noted, seen) = (Arc::clone(&asked), Arc::clone(&tried));
        let lookup = crate::bridge::Lookup::by(move |name| {
            crate::locked(&noted).push(name.clone());
            assert_ne!(name, "at-once.example.com", "as it is meant to");
            async move {
                tokio::time::sleep(Duration::from_millis(1)).await;
                assert_ne!(name, "later.example.com", "as it is meant to");
                let found: &[&str] = match name.as_str() {
                    "good.example.com" => &["10.0.0.1", "8.8.8.8", "198.18.0.1", "2001:4860::8"],
                    "private.example.com" => &["198.18.0.1", "127.0.0.1", "fe80::1"],
                    "none.example.com" => &[],
                    _ => return Err(std::io::ErrorKind::HostUnreachable.into()),
                };
                Ok(found
                    .iter()
                    .map(|ip| ip.parse::<IpAddr>().unwrap())
                    .collect())
            }
        });
        let config = Config::new("underneath-test")
            .keep(crate::Keep::Nothing)
            .strict()
            .bridge_lookup(lookup)
            .on_relay_socket(move |_, relay| {
                crate::locked(&seen).push(relay.addr().to_string());
                Err(std::io::Error::other("the tests reach no relay"))
            });
        let relays = OwnRelays::new(&config);
        let session = Session::new(config).unwrap();
        let bridge: crate::bridge::Bridge = "webtunnel [2001:db8::1]:443 \
             0123456789ABCDEF0123456789ABCDEF01234567 url=https://good.example.com/path"
            .parse()
            .unwrap();
        let error = session.check_bridge(&bridge).await.unwrap_err();
        let stage = crate::bridge::Stage::Connection;
        assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(stage)));
        assert_eq!(*crate::locked(&asked), ["good.example.com"]);
        // What the resolver said is kept for the application.
        let failing = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 \
             url=https://fails.example.com/path"
            .parse()
            .unwrap();
        let error = session.check_bridge(&failing).await.unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(stage)));
        assert!(error.to_string().contains("host unreachable"), "{error}");
        crate::locked(&asked).truncate(1);
        assert_eq!(
            *crate::locked(&tried),
            ["8.8.8.8:443", "[2001:4860::8]:443"]
        );
        for (name, kind) in [
            ("private", std::io::ErrorKind::NotFound),
            ("none", std::io::ErrorKind::NotFound),
            ("fails", std::io::ErrorKind::HostUnreachable),
            ("at-once", std::io::ErrorKind::Other),
            ("later", std::io::ErrorKind::Other),
        ] {
            let name = format!("{name}.example.com");
            let error = relays.find_server(&name, 443).await.unwrap_err();
            assert_eq!(error.kind(), kind, "{name}");
        }
        assert_eq!(crate::locked(&tried).len(), 2);
        assert!(relays.find_server("good.example.com.", 443).await.is_ok());
        assert_eq!(crate::locked(&asked).last().unwrap(), "good.example.com");
        session.close().unwrap();
    }

    /// A resolver that never answers holds nothing up for longer than the
    /// system's may, and is then dropped.
    #[tokio::test]
    async fn a_resolver_that_does_not_answer_is_given_up() {
        struct Held(Arc<AtomicBool>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let held = Arc::clone(&dropped);
        let config =
            offline("underneath-test").bridge_lookup(crate::bridge::Lookup::by(move |_| {
                let held = Held(Arc::clone(&held));
                async move {
                    std::future::pending::<()>().await;
                    drop(held);
                    Ok(Vec::new())
                }
            }));
        let relays = OwnRelays::new(&config);
        let looking = relays.find_server("bridge.example.com", 443);
        assert_eq!(
            looking.await.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(dropped.load(Ordering::SeqCst));
    }

    /// A name the application uses goes to Tor or nowhere: the resolver for
    /// what reaching Tor takes never hears of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_resolver_for_reaching_tor_never_sees_a_name_the_application_uses() {
        use crate::net::{TcpStream, UdpSocket, lookup_host};
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let noted = Arc::clone(&asked);
        let config = offline("underneath-test-own-names").bridge_lookup(crate::bridge::Lookup::by(
            move |name| {
                crate::locked(&noted).push(name);
                async { Ok(vec![IpAddr::from([8, 8, 8, 8])]) }
            },
        ));
        let session = Session::new(config).unwrap();
        let net = session.net();
        let name = "application.example.com";
        let at = (name, 443);
        let brief = Duration::from_millis(500);
        let _ = tokio::time::timeout(brief, TcpStream::connect(&net, at)).await;
        let _ =
            tokio::time::timeout(brief, async { lookup_host(&net, at).await.map(|_| ()) }).await;
        let _ = tokio::time::timeout(brief, crate::names::lookup(&net, name)).await;
        let _ = tokio::time::timeout(brief, async {
            UdpSocket::bind(&net, "127.0.0.1:0")
                .await?
                .connect(at)
                .await
        })
        .await;
        assert_eq!(*crate::locked(&asked), Vec::<String>::new());
        session.close().unwrap();
    }

    /// A strict session tries a bridge of a transport built in, which is no
    /// program, and the application's setup sees its connection.
    #[cfg(feature = "obfs4")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_strict_session_tries_a_bridge_of_a_transport_built_in() {
        let config = Config::new("underneath-test")
            .keep(crate::Keep::Nothing)
            .strict()
            .on_relay_socket(|_, relay| {
                assert_eq!(relay.addr(), "192.0.2.7:443".parse().unwrap());
                Err(std::io::Error::other("the tests reach no relay"))
            });
        let bridge = "obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 iat-mode=0 \
                      cert=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNA";
        let error = Session::new(config)
            .unwrap()
            .check_bridge(&bridge.parse().unwrap())
            .await
            .unwrap_err();
        let stage = crate::bridge::Stage::Connection;
        assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(stage)));
        assert!(error.to_string().contains("reach no relay"), "{error}");
    }

    /// A webtunnel bridge is reached at the address its line has. One with a
    /// placeholder is taken, in a strict session too, if the server it names
    /// is one to look for on the Internet.
    #[cfg(feature = "webtunnel")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_webtunnel_bridge_names_a_public_server_or_has_its_address() {
        let config = || {
            Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .strict()
                .on_relay_socket(|_, relay| {
                    assert_eq!(relay.addr(), "192.0.2.7:443".parse().unwrap());
                    Err(std::io::Error::other("the tests reach no relay"))
                })
        };
        let session = Session::new(config()).unwrap();
        let given: crate::bridge::Bridge = "webtunnel [2001:db8:1:2::3]:443 \
                                            0123456789ABCDEF0123456789ABCDEF01234567 \
                                            url=https://bridge.example.com/path"
            .parse()
            .unwrap();
        assert!(Session::new(config().bridge(given.clone())).is_ok());
        for host in [
            "router",
            "bridge.local",
            "bridge.internal",
            "localhost",
            "10.0.0.1",
            "127.0.0.1",
            "[::1]",
            "[fe80::1]",
            "[::ffff:10.0.0.1]",
            "100.64.0.5",
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
        ] {
            let line = given.line().replace("bridge.example.com", host);
            let bridge: crate::bridge::Bridge = line.parse().unwrap();
            for error in [
                session.check_bridge(&bridge).await.unwrap_err(),
                Session::new(config().bridge(bridge.clone())).unwrap_err(),
            ] {
                assert_eq!(kind_of(&error), Some(ErrorKind::InvalidConfig), "{host}");
                let says = error.to_string();
                assert!(says.contains("Bridge::with_addr"), "{says}");
                assert!(!says.contains(host), "{says}");
            }
            let bridge = bridge.with_addr("192.0.2.7:443".parse().unwrap()).unwrap();
            assert!(Session::new(config().bridge(bridge)).is_ok(), "{host}");
        }
        let bridge = given.with_addr("192.0.2.7:443".parse().unwrap()).unwrap();
        assert!(Session::new(config().bridge(bridge.clone())).is_ok());
        let error = session.check_bridge(&bridge).await.unwrap_err();
        let stage = crate::bridge::Stage::Connection;
        assert_eq!(kind_of(&error), Some(ErrorKind::Bridge(stage)));
        // A program looks the name up itself, so it takes the line as it is.
        let program =
            crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["webtunnel"]).unwrap();
        let config = Config::new("underneath-test").keep(crate::Keep::Nothing);
        assert!(Session::new(config.bridge(given).transport(program)).is_ok());
    }

    /// Of two programs given for one transport, the one that would run is
    /// the one that is checked first.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_program_a_trial_would_run_is_the_one_checked() {
        let missing = "/nonexistent/transport";
        let transport = |program| crate::bridge::Transport::new(program, ["other"]).unwrap();
        let config = Config::new("underneath-test")
            .keep(crate::Keep::Nothing)
            .transport(transport(crate::bridge::A_PROGRAM))
            .transport(transport(missing));
        let session = Session::new(config).unwrap();
        let bridge = "other 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567";
        let error = session
            .check_bridge(&bridge.parse().unwrap())
            .await
            .unwrap_err();
        let error = Error::of(&error).unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidConfig);
        let program = crate::gate::Endpoint::Program(missing.into());
        assert_eq!(error.endpoint(), Some(&program));
    }

    /// No more bridges are tried at a time than the limit, a trial that is
    /// given up makes room for the next, and a stop ends those under way.
    #[tokio::test(flavor = "multi_thread")]
    async fn trials_are_limited_and_end_with_the_session() {
        let (at, taken) = serving(|stream| async move {
            // It never answers.
            std::future::pending::<()>().await;
            drop(stream);
        })
        .await;
        let session = session();
        let trial = || {
            let session = session.clone();
            tokio::spawn(async move { session.check_bridge(&bridge_at(at)).await })
        };
        let mut trials: Vec<_> = (0..=MOST_TRIALS).map(|_| trial()).collect();
        let taken = || taken.load(Ordering::SeqCst);
        assert!(eventually(|| taken() == MOST_TRIALS).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(taken(), MOST_TRIALS);
        // One of those that wait for an answer, or the one that waits for
        // its turn: with both gone, a new one is tried at once.
        for trial in trials.drain(..2) {
            trial.abort();
        }
        trials.push(trial());
        assert!(eventually(|| taken() > MOST_TRIALS).await);
        let stopped = std::time::Instant::now();
        session.stop();
        for trial in trials {
            let error = trial.await.unwrap().unwrap_err();
            assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
        }
        assert!(stopped.elapsed() < Duration::from_secs(2));
        assert!(crate::locked(&session.shared.trials.under_way).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_ends_a_start_under_way() {
        let session = Session::new(offline("underneath-test-stop")).unwrap();
        let starting = {
            let session = session.clone();
            tokio::spawn(async move { session.start().await })
        };
        let ender = begun(&session).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        session.stop();
        let error = tokio::time::timeout(Duration::from_secs(5), starting)
            .await
            .expect("the start went on after the stop")
            .unwrap()
            .unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
        // Nothing is left of the client it had begun, and the session has
        // ended: its folder is gone, and a close finds nothing in progress.
        assert!(eventually(|| ender.running() == 0).await);
        assert!(crate::locked(&session.shared.begun).is_none());
        assert!(!session.is_started());
        session.close().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_cut_short_leaves_no_client_behind() {
        let session = Session::new(offline("underneath-test-cut")).unwrap();
        let cut = tokio::time::timeout(Duration::from_millis(1500), session.start()).await;
        assert!(cut.is_err(), "the start ended: {cut:?}");
        let ender = begun(&session).await;
        assert!(eventually(|| ender.running() == 0).await);
        // The next start continues, and is cut short as cleanly.
        let cut = tokio::time::timeout(Duration::from_millis(1500), session.start()).await;
        assert!(cut.is_err(), "the start ended: {cut:?}");
        let again = begun(&session).await;
        assert!(eventually(|| again.running() == 0).await);
        session.close().unwrap();
    }

    /// Has the next start of `session` give up each way after `patience`.
    async fn impatient(session: &Session, patience: Duration) {
        let reach = session.shared.reach();
        let finder = Pathfinder::new(session.shared.ways(&reach), None).unwrap();
        let mut starting = session.shared.starting.lock().await;
        starting.finder = Some(finder.patient_for(patience));
        starting.sought = Some(reach);
    }

    #[cfg(feature = "fetch-bridges")]
    #[test]
    fn a_start_goes_on_with_the_bridges_it_has_once_it_may_not_ask() {
        use crate::fetch::NotFetched;
        let session = session();
        let shared = &session.shared;
        let automatic = Reach::from(Reach::automatic());
        let given = Some(vec![bridge_at("198.51.100.7:443".parse().unwrap())]);
        crate::locked(&shared.given).clone_from(&given);
        for (why, next) in [
            (NotFetched::TooOften, Ok(Asking::Nothing)),
            (NotFetched::Refused, Ok(Asking::Nothing)),
            (NotFetched::NoneForCountry, Ok(Asking::Defaults)),
            (NotFetched::CountryUnknown, Ok(Asking::Defaults)),
            (NotFetched::Unreachable, Err(())),
        ] {
            assert_eq!(shared.hold_on_to(&automatic, Err(why), false), next);
            assert_eq!(*crate::locked(&shared.given), given);
        }
    }

    #[cfg(feature = "fetch-bridges")]
    #[test]
    fn the_bridges_kept_are_a_way_before_those_to_ask_for() {
        let session = session();
        let shared = &session.shared;
        let (relays, kept, fetched) = (Way::Relays, Way::Kept, Way::Fetched);
        let bridge = bridge_at("198.51.100.7:443".parse().unwrap());
        let automatic = Reach::from(Reach::automatic());
        assert_eq!(shared.ways(&automatic), [relays, fetched]);
        *crate::locked(&shared.given) = Some(Vec::new());
        assert_eq!(shared.ways(&automatic), [relays, fetched]);
        *crate::locked(&shared.given) = Some(vec![bridge.clone()]);
        assert_eq!(shared.ways(&automatic), [relays, kept, fetched]);
        // The rest say so themselves.
        for alone in [
            Reach::direct(),
            Reach::automatic().without_fetching().into(),
        ] {
            assert_eq!(shared.ways(&alone), [relays]);
        }
        // A bridge without a transport is seen to lead to Tor.
        let hidden = Reach::from(Reach::automatic().never_direct());
        assert_eq!(shared.ways(&hidden), []);
        let bridged = Reach::from(Reach::automatic().without_relays());
        assert_eq!(shared.ways(&bridged), [fetched]);
    }

    /// Whoever answers for the Tor Project cannot have the session connect
    /// to the machine or its network.
    #[cfg(feature = "fetch-bridges")]
    #[test]
    fn a_bridge_from_the_tor_project_is_at_a_public_address() {
        let session = Session::new(offline("underneath-test-taken")).unwrap();
        let takes = |at: &str| {
            let bridge = bridge_at(at.parse().unwrap());
            session.shared.takes(&Reach::automatic().into(), &bridge)
        };
        assert!(takes("198.51.100.7:443") || takes("8.8.8.8:443"));
        for private in [
            "127.0.0.1:443",
            "192.168.1.7:443",
            "10.0.0.1:443",
            "[fe80::1]:443",
            // Shared behind a carrier's translator, by way of NAT64.
            "[64:ff9b::6440:1]:443",
        ] {
            assert!(!takes(private), "{private}");
        }
        // Nor through a program, which would take what the transport built in
        // refuses.
        #[cfg(feature = "webtunnel")]
        {
            let program =
                crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["webtunnel"]).unwrap();
            let config = Config::new("underneath-test-taken").transport(program);
            let session = Session::new(config).unwrap();
            let takes = |url: &str| {
                let id = "0123456789ABCDEF0123456789ABCDEF01234567";
                let line = format!("webtunnel [2001:db8::1]:443 {id} url=https://{url}/path");
                session.shared.may_use_given(&line.parse().unwrap())
            };
            assert!(takes("example.com") && !takes("192.168.1.1"));
        }
    }

    /// Were they tried from the beginning each time, calls that never last
    /// long enough would try the same ones for ever.
    #[test]
    fn what_starts_cut_short_have_tried_enough_is_over() {
        let mut tries = Tries::default();
        let [slow, failed, works] = ["198.51.100.7:1", "198.51.100.7:2", "198.51.100.7:3"]
            .map(|at| Tried::Bridge(bridge_at(at.parse().unwrap())));
        let second = Duration::from_secs(1);
        for _ in 0..7 {
            drop(tries.begin(slow.clone()));
            tries.note(&slow, |before| before + second);
        }
        assert!(!tries.is_over(&slow));
        tries.note(&slow, |before| before + second);
        assert!(tries.is_over(&slow) && !tries.is_over(&failed));
        tries.begin(failed.clone()).ended(false);
        assert!(tries.is_over(&failed));
        tries.note(&works, |_| 7 * second);
        tries.begin(works.clone()).ended(true);
        tries.note(&works, |before| before + 7 * second);
        assert!(!tries.is_over(&works));
        tries.clear();
        assert!(!tries.is_over(&slow) && !tries.is_over(&failed));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_kept_bridge_tried_by_starts_cut_short_is_left_with_its_way() {
        let config = offline("underneath-test-kept-over").reach(Reach::automatic());
        let session = Session::new(config).unwrap();
        let bridge = bridge_at("8.8.8.8:443".parse().unwrap());
        *crate::locked(&session.shared.given) = Some(vec![bridge.clone()]);
        let reach = session.shared.reach();
        let mut starting = Starting::default();
        starting
            .tries
            .note(&Tried::Bridge(bridge), |_| TRIED_ENOUGH);
        let dir = folder("session-kept-over");
        let trying = session
            .shared
            .bridges_for(&reach, Way::Kept, &dir, &mut starting);
        let left = tokio::time::timeout(Duration::from_secs(1), trying)
            .await
            .expect("it is tried again");
        assert!(matches!(
            left,
            Err(NotStarted::Left(Blockage::TorUnreachable))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One that answers and yet leads nowhere must not hide the others.
    #[test]
    fn a_bridge_no_client_gets_on_by_gives_way_to_the_others() {
        let config = offline("underneath-test-another").reach(Reach::automatic());
        let session = Session::new(config).unwrap();
        let shared = &session.shared;
        let [one, two] = ["8.8.8.8:443", "8.8.4.4:443"].map(|at| bridge_at(at.parse().unwrap()));
        *crate::locked(&shared.given) = Some(vec![one.clone(), two.clone()]);
        let reach = shared.reach();
        let mut starting = Starting::default();
        starting.search(Pathfinder::new(vec![Way::Kept], None));
        let mut goes_on = |bridge, why| shared.goes_by_another(&reach, &mut starting, bridge, why);
        // Nothing is wrong with the bridge.
        for why in [Blockage::NoNetwork, Blockage::ClockSkewed] {
            assert!(!goes_on(&one, why));
        }
        assert!(goes_on(&one, Blockage::Filtered));
        // It is the last to be tried from here on.
        let order = crate::locked(&shared.given).clone().unwrap();
        assert_eq!(order, [two.clone(), one.clone()]);
        assert!(!goes_on(&two, Blockage::TorUnreachable));
    }

    /// No call has a session ask openly that never does so by itself, or has
    /// one on no private network connect to wherever the application says.
    #[cfg(feature = "fetch-bridges")]
    #[tokio::test]
    async fn a_call_asks_for_bridges_only_as_the_session_may() {
        use crate::bridge::Request;
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let asked = async |config: Config, request: Request| {
            let session = Session::new(config).unwrap();
            kind_of(&session.fetch_bridges(&request).await.unwrap_err())
        };
        let hidden = Reach::automatic().never_direct().prefer([bridge]);
        let config = offline("underneath-test-ask-hidden").reach(hidden);
        let nowhere = Request::new().at("192.0.2.1:443".parse().unwrap());
        assert_eq!(asked(config, nowhere).await, Some(ErrorKind::InvalidConfig));
        #[cfg(feature = "private-network")]
        {
            let own = Request::new().service("https://moat.example.net/", [1]);
            let own = own.at("192.0.2.1:443".parse().unwrap());
            let config = || offline("underneath-test-ask-own");
            assert_eq!(
                asked(config(), own.clone()).await,
                Some(ErrorKind::InvalidConfig)
            );
            let reach = Reach::automatic().fetch_with(own);
            assert!(Session::new(config().reach(reach)).is_err());
        }
    }

    /// The Tor Project is asked only once no bridge it gave before works.
    #[cfg(feature = "fetch-bridges")]
    #[test]
    fn a_running_session_goes_from_one_bridge_kept_to_another() {
        let config = offline("underneath-test-others").reach(Reach::automatic());
        let session = Session::new(config).unwrap();
        let shared = &session.shared;
        let reach = shared.reach();
        let [one, two] = ["8.8.8.8:443", "8.8.4.4:443"].map(|at| bridge_at(at.parse().unwrap()));
        let used = [one.clone()];
        *crate::locked(&shared.given) = Some(vec![one]);
        assert!(!shared.others_given(&reach, Way::Kept, &used));
        *crate::locked(&shared.given) = Some(vec![used[0].clone(), two]);
        assert!(shared.others_given(&reach, Way::Fetched, &used));
        assert!(shared.others_given(&reach, Way::Kept, &used));
        assert!(!shared.others_given(&reach, Way::Bridges, &used));
        let without = Reach::from(Reach::automatic().without_fetching());
        assert!(!shared.others_given(&without, Way::Kept, &used));
    }

    /// Without a network nobody is asked for bridges, and no way is at fault.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kept_bridge_that_fails_without_a_network_ends_the_start() {
        let config = Config::new("underneath-test-kept-nowhere")
            .keep(crate::Keep::Nothing)
            .bridge_lookup(crate::bridge::Lookup::refused())
            .on_relay_socket(|_, _| Err(std::io::ErrorKind::NetworkUnreachable.into()));
        let session = Session::new(config).unwrap();
        let bridge = bridge_at("8.8.8.8:443".parse().unwrap());
        let tries = Tries::default();
        let why = session
            .shared
            .working_among(&session.shared.reach(), &[bridge], &tries)
            .await;
        assert!(matches!(why, Err(NotStarted::Left(Blockage::NoNetwork))));
        session.close().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_that_failed_is_made_good_by_the_next() {
        let dir = folder("session-set-again");
        let bridge = |last| bridge_at(format!("192.0.2.{last}:443").parse().unwrap());
        let config = offline("underneath-test-set-again").bridge(bridge(7));
        let session = Arc::new(Session::new(config).unwrap());
        placed(&session, &dir, Way::Bridges);
        // As a change leaves it whose start has failed.
        {
            let mut starting = session.shared.starting.lock().await;
            session.shared.leave_client(&mut starting).await;
        }
        assert!(!session.is_started());
        let changes = Arc::clone(&session);
        let changing =
            tokio::spawn(async move { changes.set_reach(Reach::bridges([bridge(8)])).await });
        begun(&session).await;
        session.stop();
        let error = changing.await.unwrap().unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whoever holds the client keeps its folder locked, and no other client
    /// can start there.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_still_held_keeps_its_folder_from_the_next() {
        for held in [false, true] {
            let session = Session::new(offline("underneath-test-held")).unwrap();
            let working = WorkingDir::create("underneath-test-held", None).unwrap();
            let client = placed(&session, working.path(), Way::Relays);
            *crate::locked(&session.shared.running) = Some(Running {
                working,
                store: None,
            });
            let holds = held.then(|| Arc::clone(&client));
            drop(client);
            let mut starting = session.shared.starting.lock().await;
            session.shared.leave_client(&mut starting).await;
            assert_eq!(starting.working.is_none(), held);
            drop(holds);
        }
    }

    /// The client writes in its folder as the last that holds it lets it go,
    /// so the folder goes only after that.
    #[test]
    fn a_close_waits_for_a_client_to_be_let_go() {
        let session = Session::new(offline("underneath-test-let-go")).unwrap();
        let working = WorkingDir::create("underneath-test-let-go", None).unwrap();
        let path = working.path().to_owned();
        let client = placed(&session, &path, Way::Relays);
        *crate::locked(&session.shared.running) = Some(Running {
            working,
            store: None,
        });
        let folder = path.clone();
        let holding = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let there = folder.exists();
            drop(client);
            there
        });
        session.close().unwrap();
        assert!(!path.exists());
        assert!(holding.join().unwrap(), "the folder went before the client");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_while_a_client_is_left_removes_its_folder() {
        let session = Session::new(offline("underneath-test-left-stop")).unwrap();
        let working = WorkingDir::create("underneath-test-left-stop", None).unwrap();
        let path = working.path().to_owned();
        let mut starting = session.shared.starting.lock().await;
        starting.working = Some(working);
        // It finds the start's lock taken, and leaves the folder to it.
        assert_eq!(
            session.close().unwrap_err().kind(),
            std::io::ErrorKind::ResourceBusy
        );
        let started = session.shared.start_with(&mut starting, &mut |_| {}).await;
        assert_eq!(started.err().unwrap().kind(), ErrorKind::Stopped);
        assert!(starting.working.is_none() && !path.exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_tasks_that_change_a_dropped_session_both_end() {
        let session = Session::new(offline("underneath-test-two-changes")).unwrap();
        let ended = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let shared = Arc::clone(&session.shared);
            let ended = Arc::clone(&ended);
            tokio::spawn(async move {
                let held = shared.while_held(std::future::pending::<()>()).await;
                assert!(held.is_none());
                ended.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert!(eventually(|| session.shared.changing.load(Ordering::SeqCst) == 2).await);
        tokio::time::sleep(LOOK_AT_HOLDERS * 2).await;
        assert_eq!(ended.load(Ordering::SeqCst), 0);
        let shared = Arc::downgrade(&session.shared);
        drop(session);
        assert!(eventually(|| ended.load(Ordering::SeqCst) == 2).await);
        assert!(eventually(|| shared.upgrade().is_none()).await);
    }

    /// Puts a client that reaches nothing in place in `session`, by `way`.
    fn placed(session: &Session, dir: &std::path::Path, way: Way) -> Arc<Client> {
        let bridges = match way {
            Way::Bridges => session.shared.reach().bridges.clone(),
            _ => Vec::new(),
        };
        let client = Arc::new(Client {
            tor: Tor::unstarted(dir),
            way,
            bridges,
            went: Arc::default(),
            counts: Arc::default(),
        });
        session
            .shared
            .take_in(&mut Starting::default(), client)
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_metrics_say_how_the_session_fares() {
        use crate::Condition;
        let session = Session::new(offline("underneath-test-metrics")).unwrap();
        let fares = || session.metrics().condition;
        assert_eq!(fares(), Condition::NotStarted);
        let dir = folder("metrics");
        let client = placed(&session, &dir, Way::Relays);
        assert_eq!(fares(), Condition::Online);
        session.shared.offline.store(true, Ordering::SeqCst);
        assert_eq!(fares(), Condition::Offline);
        client.tor.sleep(true);
        assert_eq!(fares(), Condition::Suspended);
        let metrics = session.metrics();
        assert_eq!((metrics.relay_connections, metrics.streams_opened), (0, 0));
        session.stop();
        assert_eq!(fares(), Condition::NotStarted);
        drop(client);

        // One whose client was left, with none started since, does nothing.
        let session = Session::new(offline("underneath-test-metrics-left")).unwrap();
        session.shared.left.store(true, Ordering::SeqCst);
        assert_eq!(session.metrics().condition, Condition::NotStarted);
        session.shared.starting_later.store(true, Ordering::SeqCst);
        assert_eq!(session.metrics().condition, Condition::Starting);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reach_the_session_cannot_use_changes_nothing() {
        let session = Session::new(offline("underneath-test-set-refused")).unwrap();
        let before = session.shared.reach();
        let too_many = vec![bridge_at("192.0.2.7:443".parse().unwrap()); 257];
        for reach in [Reach::bridges([]), Reach::bridges(too_many)] {
            let refused = session.set_reach(reach).await.unwrap_err();
            assert_eq!(kind_of(&refused), Some(ErrorKind::InvalidConfig));
        }
        assert!(Arc::ptr_eq(&before, &session.shared.reach()));
        // Before the session has started, nothing is started either.
        session.set_reach(Reach::automatic()).await.unwrap();
        assert!(!session.is_started());
        session.close().unwrap();
        let stopped = session.set_reach(Reach::direct()).await.unwrap_err();
        assert_eq!(kind_of(&stopped), Some(ErrorKind::Stopped));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_under_way_goes_over_to_a_new_reach() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let config = offline("underneath-test-set-starting").on_event(move |event| {
            if let Event::Trying { way } = event {
                crate::locked(&told).push(*way);
            }
        });
        let session = Arc::new(Session::new(config).unwrap());
        let starts = Arc::clone(&session);
        let starting = tokio::spawn(async move { starts.start().await });
        assert!(eventually(|| crate::locked(&seen).len() == 1).await);
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let changes = Arc::clone(&session);
        let changing =
            tokio::spawn(async move { changes.set_reach(Reach::bridges([bridge])).await });
        assert!(eventually(|| crate::locked(&seen).len() == 2).await);
        assert_eq!(*crate::locked(&seen), [Way::Relays, Way::Bridges]);
        // The start's own call says how it goes.
        let ended = |call| tokio::time::timeout(Duration::from_secs(5), call);
        ended(changing).await.unwrap().unwrap().unwrap();
        session.stop();
        let error = ended(starting).await.unwrap().unwrap().unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
    }

    /// An application's one task may begin a start, and leave it as it waits
    /// for the change.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_waits_for_no_start_that_nobody_polls() {
        let session = Session::new(offline("underneath-test-set-unpolled")).unwrap();
        let mut starting = Box::pin(session.start());
        let cut = tokio::time::timeout(Duration::from_millis(500), &mut starting).await;
        assert!(cut.is_err(), "the start ended: {cut:?}");
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let change = session.set_reach(Reach::bridges([bridge]));
        tokio::time::timeout(Duration::from_secs(5), change)
            .await
            .expect("it waits for the start")
            .unwrap();
        drop(starting);
        session.stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_is_kept_by_a_reach_that_allows_it_and_ended_by_another() {
        let dir = folder("session-set-reach");
        let (one, other) = (
            bridge_at("192.0.2.7:443".parse().unwrap()),
            bridge_at("192.0.2.8:443".parse().unwrap()),
        );
        let config = offline("underneath-test-set-running").bridge(one.clone());
        let session = Arc::new(Session::new(config).unwrap());
        let ender = placed(&session, &dir, Way::Bridges).tor.ender();
        session
            .set_reach(Reach::automatic().prefer([one]))
            .await
            .unwrap();
        assert_eq!(session.way(), Some(Way::Bridges));

        let changes = Arc::clone(&session);
        let changing =
            tokio::spawn(async move { changes.set_reach(Reach::bridges([other])).await });
        assert!(eventually(|| ender.running() == 0).await);
        assert!(!session.is_started() && session.way().is_none());
        // The start of the next client is cut short as any is.
        begun(&session).await;
        session.stop();
        let error = changing.await.unwrap().unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The task that changes the way must not be what keeps a session.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_dropped_as_its_way_changes_ends() {
        let dir = folder("session-set-dropped");
        let session = Session::new(offline("underneath-test-set-dropped")).unwrap();
        placed(&session, &dir, Way::Relays);
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let change = session.set_reach(Reach::bridges([bridge]));
        let cut = tokio::time::timeout(Duration::from_millis(300), change).await;
        assert!(cut.is_err(), "the change ended: {cut:?}");
        let ender = begun(&session).await;
        let shared = Arc::downgrade(&session.shared);
        drop(session);
        assert!(eventually(|| shared.upgrade().is_none()).await);
        assert!(eventually(|| ender.running() == 0).await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_an_automatic_session_with_another_way_leaves_one_by_itself() {
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        for (reach, may) in [
            (Reach::direct(), false),
            (Reach::bridges([bridge.clone()]), false),
            (Reach::automatic().into(), cfg!(feature = "fetch-bridges")),
            (Reach::automatic().prefer([bridge.clone()]).into(), true),
            (
                Reach::automatic()
                    .without_relays()
                    .prefer([bridge.clone()])
                    .into(),
                cfg!(feature = "fetch-bridges"),
            ),
            (
                Reach::automatic().never_direct().prefer([bridge]).into(),
                false,
            ),
        ] {
            let config = Config::new("underneath-test-may-leave").reach(reach);
            let session = Session::new(config).unwrap();
            assert_eq!(session.shared.may_go_another_way(Way::Relays, &[]), may);
        }
    }

    /// Starts a session of `config`, which gives up each way after a moment,
    /// and returns the error and which ways it said it tried and left.
    async fn given_up(config: Config) -> (std::io::Error, Vec<(Way, Option<Blockage>)>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let session = Session::new(config.on_event(move |event| match event {
            Event::Trying { way } => crate::locked(&told).push((*way, None)),
            Event::NotReached { way, why } => crate::locked(&told).push((*way, Some(*why))),
            _ => {}
        }))
        .unwrap();
        assert!(
            !matches!(
                session.shared.config.bridge_lookup.how(),
                crate::lookup::How::System(_)
            ),
            "it could leave the machine"
        );
        impatient(&session, Duration::from_millis(1500)).await;
        let error = tokio::time::timeout(Duration::from_secs(30), session.start())
            .await
            .expect("the start goes on")
            .unwrap_err();
        assert!(!session.is_started() && session.way().is_none());
        session.close().unwrap();
        let seen = crate::locked(&seen).clone();
        (error, seen)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_that_no_way_serves_tries_each_and_fails() {
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let reach = Reach::automatic().prefer([bridge]);
        let (error, seen) = given_up(offline("underneath-test-ways").reach(reach)).await;
        assert_eq!(kind_of(&error), Some(ErrorKind::TorUnreachable));
        let why = Blockage::TorUnreachable;
        assert_eq!(
            seen,
            [
                (Way::Bridges, None),
                (Way::Bridges, Some(why)),
                (Way::Relays, None),
                (Way::Relays, Some(why)),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_goes_on_where_one_cut_short_was() {
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let reach = Reach::automatic().prefer([bridge]);
        let config = offline("underneath-test-goes-on").reach(reach);
        let session = Session::new(config).unwrap();
        impatient(&session, Duration::from_secs(2)).await;
        // No single start lasts long enough to see the bridges fail.
        let mut went = Vec::new();
        for _ in 0..3 {
            let cut = tokio::time::timeout(Duration::from_millis(1200), session.start()).await;
            assert!(cut.is_err(), "the start ended: {cut:?}");
            let starting = session.shared.starting.lock().await;
            went.push(starting.finder.as_ref().unwrap().way());
        }
        assert_eq!(went[0], Way::Bridges);
        assert!(went.contains(&Way::Relays), "{went:?}");
        session.close().unwrap();
    }

    #[cfg(feature = "webtunnel")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_says_that_a_bridges_server_was_not_found() {
        let bridge = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 \
             url=https://bridge.example.com/path"
            .parse::<crate::bridge::Bridge>()
            .unwrap();
        let lookup =
            crate::bridge::Lookup::by(|_| async { Err(std::io::ErrorKind::TimedOut.into()) });
        let config = offline("underneath-test-not-found")
            .bridge_lookup(lookup)
            .reach(Reach::bridges([bridge]));
        let (error, seen) = given_up(config).await;
        assert_eq!(kind_of(&error), Some(ErrorKind::TorUnreachable));
        let why = Blockage::ServerNotFound;
        assert!(error.to_string().ends_with(why.description()), "{error}");
        assert_eq!(seen, [(Way::Bridges, None), (Way::Bridges, Some(why))]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_without_a_network_fails_after_the_first_way() {
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let config = Config::new("underneath-test-nowhere")
            .keep(crate::Keep::Nothing)
            .bridge_lookup(crate::bridge::Lookup::refused())
            .on_relay_socket(|_, _| Err(std::io::ErrorKind::NetworkUnreachable.into()))
            .reach(Reach::automatic().prefer([bridge]));
        let (error, seen) = given_up(config).await;
        assert_eq!(kind_of(&error), Some(ErrorKind::TorUnreachable));
        let why = Blockage::NoNetwork.description();
        assert!(error.to_string().ends_with(why), "{error}");
        assert_eq!(
            seen,
            [
                (Way::Bridges, None),
                (Way::Bridges, Some(Blockage::NoNetwork))
            ]
        );
    }

    /// Returns the connections of a client that goes by `way` as `config`
    /// has it.
    fn relays_by(way: Way, config: &Config) -> OwnRelays {
        let reach = config.how_to_reach();
        let bridges = reach.bridges.clone();
        OwnRelays::by(
            way,
            &bridges,
            &Arc::new(Mutex::new(Arc::new(reach))),
            config,
        )
    }

    /// A client whose start nobody polls goes on by itself.
    #[test]
    fn a_client_on_a_way_no_more_allowed_connects_to_nothing_new() {
        let config = Config::new("underneath-test-no-more");
        let reach = Arc::new(Mutex::new(Arc::new(config.how_to_reach())));
        let relays = OwnRelays::by(Way::Relays, &[], &reach, &config);
        let relay = "192.0.2.8:443".parse().unwrap();
        assert!(relays.admit(relay).is_ok());
        *crate::locked(&reach) = Arc::new(Reach::automatic().into());
        assert!(relays.admit(relay).is_ok());
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        *crate::locked(&reach) = Arc::new(Reach::bridges([bridge]));
        assert!(relays.admit(relay).is_err());
    }

    /// Neither do the request and the trials of a start, or an application's
    /// request, which would be made more openly than the session is by then.
    #[cfg(feature = "fetch-bridges")]
    #[tokio::test]
    async fn what_is_under_way_reaches_nothing_the_session_rules_out_meanwhile() {
        use crate::bridge::{Lookup, Request};
        let asked = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&asked);
        let lookup = Lookup::by(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            async { Ok(vec!["8.8.8.8".parse().unwrap()]) }
        });
        let config = Config::new("underneath-test-meanwhile").bridge_lookup(lookup);
        let begun_with = Arc::new(Reach::automatic().into());
        let reach = Arc::new(Mutex::new(Arc::clone(&begun_with)));
        let stopped = Arc::new(AtomicBool::new(false));
        let start = OwnRelays::while_going(For::Start(begun_with), &reach, &config);
        let call = For::Call(Request::new(), Arc::clone(&stopped));
        let call = OwnRelays::while_going(call, &reach, &config);
        let relay = "8.8.8.8:443".parse().unwrap();
        for relays in [&start, &call] {
            assert!(relays.admit(relay).is_ok());
            assert!(relays.find_server("a.example.net", 443).await.is_ok());
        }
        // Nothing stricter for the call, though the start begins anew.
        *crate::locked(&reach) = Arc::new(Reach::direct());
        assert!(start.admit(relay).is_err() && call.admit(relay).is_ok());
        *crate::locked(&reach) = Arc::new(Reach::automatic().never_direct().into());
        for relays in [&start, &call] {
            assert!(relays.admit(relay).is_err());
            assert!(relays.find_server("a.example.net", 443).await.is_err());
        }
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        *crate::locked(&reach) = Arc::new(Reach::automatic().into());
        assert!(call.admit(relay).is_ok());
        stopped.store(true, Ordering::SeqCst);
        assert!(call.admit(relay).is_err());
    }

    /// The meek bridge fails only after the session has become one that
    /// never asks openly.
    #[cfg(all(feature = "fetch-bridges", feature = "meek"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_under_way_becomes_as_strict_as_the_session() {
        use crate::bridge::{Lookup, Request};
        let names = Arc::new(Mutex::new(Vec::new()));
        let asked = Arc::clone(&names);
        let lookup = Lookup::by(move |name| {
            crate::locked(&asked).push(name);
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Err(std::io::ErrorKind::NotFound.into())
            }
        });
        let session = Session::new(
            Config::new("underneath-test-stricter")
                .bridge_lookup(lookup)
                .reach(Reach::automatic()),
        )
        .unwrap();
        let who = "0123456789ABCDEF0123456789ABCDEF01234567";
        let line = format!("meek_lite 192.0.2.7:80 {who} url=https://meek.example.net/");
        let request = Request::new().by_meek(line.parse().unwrap());
        let asking = session.fetch_bridges(&request);
        let change = async {
            while crate::locked(&names).is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let stricter = Reach::automatic().never_direct();
            session
                .set_reach(stricter.fetch_with(request.clone()))
                .await
                .unwrap();
        };
        let (came_to, ()) = tokio::join!(asking, change);
        assert!(matches!(
            kind_of(&came_to.unwrap_err()),
            Some(ErrorKind::NoBridges(_))
        ));
        let names = crate::locked(&names).clone();
        assert_eq!(names, ["meek.example.net", "meek.example.net"]);
    }

    /// A lookup that fails for want of a network is no fault of the
    /// resolver's.
    #[test]
    fn a_lookup_without_a_network_is_told_from_one_that_finds_nothing() {
        let went = Went::default();
        went.note_not_found(&std::io::ErrorKind::NetworkUnreachable.into());
        assert_eq!(went.why(), Blockage::NoNetwork);
        went.note_not_found(&std::io::ErrorKind::NotFound.into());
        went.begun.fetch_add(1, Ordering::Relaxed);
        assert_eq!(went.why(), Blockage::TorUnreachable);
        let went = Went::default();
        went.note_not_found(&std::io::ErrorKind::NotFound.into());
        assert_eq!(went.why(), Blockage::ServerNotFound);
    }

    /// Whatever the Tor client asks for: the refusal is at the socket.
    #[tokio::test]
    async fn a_client_that_uses_bridges_alone_connects_to_nothing_else() {
        let plain = bridge_at("192.0.2.7:443".parse().unwrap());
        let config = Config::new("underneath-test-only").bridge(plain.clone());
        assert_eq!(config.mode, Mode::Bridges);
        let relays = relays_by(Way::Bridges, &config);
        assert!(relays.admit(plain.addr()).is_ok());
        for other in ["192.0.2.7:9001", "192.0.2.8:443", "127.0.0.1:443"] {
            let error = relays.connect(other.parse().unwrap()).await.unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{other}"
            );
        }
        let direct = Config::new("underneath-test-only");
        assert!(
            relays_by(Way::Relays, &direct)
                .admit("192.0.2.8:443".parse().unwrap())
                .is_ok()
        );
        // A program's bridge is the program's to connect to, at the address
        // the client reaches the program at.
        let line = format!("other {}", plain.line());
        let transport = crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["other"]).unwrap();
        let config = Config::new("underneath-test-only")
            .bridge(line.parse().unwrap())
            .transport(transport);
        let relays = relays_by(Way::Bridges, &config);
        assert!(relays.admit("127.0.0.1:4000".parse().unwrap()).is_ok());
        assert!(relays.admit(plain.addr()).is_err());
    }

    /// A webtunnel bridge is at the address of its server, not at the
    /// placeholder of its line.
    #[cfg(feature = "webtunnel")]
    #[test]
    fn a_bridges_server_is_connected_to_wherever_it_was_found() {
        let line = |url: &str| -> crate::bridge::Bridge {
            let who = "0123456789ABCDEF0123456789ABCDEF01234567";
            format!("webtunnel [2001:db8::1]:443 {who} url=https://{url}/path")
                .parse()
                .unwrap()
        };
        let config = Config::new("underneath-test-found")
            .bridges([line("198.51.100.7:8443"), line("example.com")]);
        config.check().unwrap();
        let relays = relays_by(Way::Bridges, &config);
        let admitted = |at: &str| relays.admit(at.parse().unwrap()).is_ok();
        assert!(admitted("198.51.100.7:8443"));
        assert!(!admitted("198.51.100.7:443") && !admitted("192.0.2.1:443"));
        let only = relays.only.as_ref().unwrap();
        only.found(&["192.0.2.1:443".parse().unwrap()]);
        // Another answer takes nothing from the one before it.
        only.found(&["192.0.2.2:443".parse().unwrap()]);
        assert!(admitted("192.0.2.1:443") && admitted("192.0.2.2:443"));
        for port in 1..10_000 {
            only.found(&[std::net::SocketAddr::from(([192, 0, 2, 1], port))]);
        }
        assert!(crate::locked(&only.found).len() <= MOST_FOUND);
    }

    /// The machines a snowflake bridge is reached by are found on the way, so
    /// its socket is set up before any is known, in a strict session too.
    #[cfg(feature = "snowflake")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_snowflake_bridge_is_reached_by_a_socket_the_application_sets_up() {
        let line = |url: &str, more: &str| -> crate::bridge::Bridge {
            let who = "0123456789ABCDEF0123456789ABCDEF01234567";
            format!("snowflake 192.0.2.3:80 {who} fingerprint={who} url={url} {more}")
                .parse()
                .unwrap()
        };
        let config = |bridge| {
            Config::new("underneath-test-volunteers")
                .keep(crate::Keep::Nothing)
                .strict()
                .bridge(bridge)
        };
        let set_up = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&set_up);
        let bridge = line(
            "https://198.51.100.7/",
            "ice=stun:198.51.100.8:3478,stun:stun.example.com:3478",
        );
        let set = config(bridge.clone()).on_relay_udp_socket(move |_, relay| {
            crate::locked(&seen).push(relay.addr());
            Err(std::io::Error::other("the tests reach no volunteer"))
        });
        set.check().unwrap();
        let relays = relays_by(Way::Bridges, &set);
        assert!(relays.admit("198.51.100.7:443".parse().unwrap()).is_ok());
        assert!(relays.admit("192.0.2.3:80".parse().unwrap()).is_err());
        assert!(relays.peers(false).await.is_err() && relays.peers(true).await.is_err());
        let nowhere = ["0.0.0.0:0", "[::]:0"].map(|at| at.parse().unwrap());
        assert_eq!(*crate::locked(&set_up), nowhere);
        // A session that has to stop reaching Tor so opens no more.
        let config_of = config(bridge);
        let reach = Arc::new(Mutex::new(Arc::new(config_of.how_to_reach())));
        let bridges = crate::locked(&reach).bridges.clone();
        let relays = OwnRelays::by(Way::Bridges, &bridges, &reach, &config_of);
        assert!(relays.peers(false).await.is_ok());
        *crate::locked(&reach) = Arc::new(Reach::bridges([bridge_at(
            "192.0.2.7:443".parse().unwrap(),
        )]));
        assert!(relays.peers(false).await.is_err());
        // A broker on the local network is the application's to give, which a
        // strict session refuses.
        let error = config(line("https://192.168.1.1/", "")).check();
        assert_eq!(error.unwrap_err().kind(), ErrorKind::InvalidConfig);
        for wrong in ["http://broker.example.com/", "ftp://a/", "x"] {
            assert!(config(line(wrong, "")).check().is_err(), "{wrong}");
        }
    }

    /// A dnstt bridge is reached at the resolvers of its line, by datagrams on
    /// a socket the application sets up, in a strict session too.
    #[cfg(feature = "dnstt")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dnstt_bridge_is_reached_at_its_resolvers_alone() {
        let line = |at: &str, ways: &str| -> crate::bridge::Bridge {
            let who = "0123456789ABCDEF0123456789ABCDEF01234567";
            format!(
                "dnstt {at} {who} {ways} pubkey={:064x} domain=t.example.com",
                9
            )
            .parse()
            .unwrap()
        };
        let config = |bridge| {
            Config::new("underneath-test-resolvers")
                .keep(crate::Keep::Nothing)
                .strict()
                .bridge(bridge)
        };
        let bridge = line(
            "192.0.2.4:80",
            "udp=198.51.100.7 doh=https://dns.example.com/dns-query dot=198.51.100.8",
        );
        let set_up = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&set_up);
        let config_of = config(bridge).on_relay_udp_socket(move |socket, relay| {
            crate::locked(&seen).push(relay.addr());
            socket.bind_to_interface(None).or_else(|error| {
                let unsupported = error.kind() == std::io::ErrorKind::Unsupported;
                if unsupported { Ok(()) } else { Err(error) }
            })?;
            Err(std::io::Error::other("the tests reach no resolver"))
        });
        config_of.check().unwrap();
        let relays = relays_by(Way::Bridges, &config_of);
        let admitted = |at: &str| relays.admit(at.parse().unwrap()).is_ok();
        assert!(admitted("198.51.100.7:53") && admitted("198.51.100.8:853"));
        assert!(!admitted("192.0.2.4:80") && !admitted("198.51.100.7:853"));
        assert!(
            relays
                .datagrams("198.51.100.9:53".parse().unwrap())
                .await
                .is_err()
        );
        let resolver = "198.51.100.7:53".parse().unwrap();
        assert!(relays.datagrams(resolver).await.is_err());
        assert_eq!(*crate::locked(&set_up), [resolver]);
        // A name of the local network is no resolver's, and an address there
        // is the application's to give, which a strict session refuses.
        for ways in ["udp=192.168.1.1", "dot=router", "udp=198.51.100.7,10.0.0.1"] {
            let error = config(line("192.0.2.4:80", ways)).check().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidConfig, "{ways}");
        }
        let own = line("192.168.1.1:53", "udp=192.168.1.1");
        assert!(config(own.clone()).check().is_err());
        assert!(Config::new("underneath-test").bridge(own).check().is_ok());
        // Without lookups, a line that names a resolver is of no use.
        let refused = crate::bridge::Lookup::refused();
        let named = line("192.0.2.4:80", "udp=198.51.100.7 dot=dns.example.com");
        assert!(
            config(named)
                .bridge_lookup(refused.clone())
                .check()
                .is_err()
        );
        let plain = line("192.0.2.4:80", "udp=198.51.100.7");
        assert!(config(plain).bridge_lookup(refused).check().is_ok());
    }

    /// Relays at IPv6 addresses fail at once on a machine without IPv6,
    /// while those a censor blocks are never heard of again.
    #[tokio::test(flavor = "multi_thread")]
    async fn connections_nothing_answers_are_not_taken_for_a_missing_network() {
        let config = Config::new("underneath-test-silent").on_relay_socket(|_, relay| {
            Err(if relay.addr().is_ipv6() {
                std::io::ErrorKind::NetworkUnreachable.into()
            } else {
                std::io::ErrorKind::TimedOut.into()
            })
        });
        let relays = OwnRelays::new(&config);
        let read = || relays.went.reading(&crate::arti::Fares::default(), false);
        relays
            .connect("[2001:db8::7]:443".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!((read().no_network, read().others), (1, 0));
        // Dropped without an end counts too: it is counted as it begins.
        relays
            .connect("192.0.2.7:443".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!((read().no_network, read().others, read().made), (1, 1, 0));
    }

    #[test]
    fn each_reach_is_what_it_was_made_with() {
        let bridge = bridge_at("192.0.2.7:443".parse().unwrap());
        let config = || Config::new("underneath-test-reach");
        let automatic = Reach::automatic;
        for none in [
            config().reach(Reach::bridges([])),
            config().reach(automatic().never_direct()),
            // Nobody can be asked where the service's name is not looked up.
            config()
                .bridge_lookup(crate::bridge::Lookup::refused())
                .reach(automatic().without_relays()),
        ] {
            assert_eq!(mistake(none).0, ErrorKind::InvalidConfig);
        }
        // The Tor Project can be asked, so no bridge is needed.
        let asking = Session::new(config().reach(automatic().without_relays()));
        assert_eq!(asking.is_ok(), cfg!(feature = "fetch-bridges"));
        for (config, ways) in [
            (config(), &[Way::Relays][..]),
            (config().bridges([]), &[Way::Relays]),
            (config().reach(automatic()), &[Way::Relays]),
            (config().bridge(bridge.clone()), &[Way::Bridges]),
            (
                config().reach(automatic()).bridge(bridge.clone()),
                &[Way::Bridges, Way::Relays],
            ),
            (
                config().reach(automatic().never_direct().prefer([bridge.clone()])),
                &[Way::Bridges],
            ),
            (
                config().reach(automatic().without_relays().prefer([bridge.clone()])),
                &[Way::Bridges],
            ),
            // The last one set holds, and takes its bridges with it.
            (
                config().bridge(bridge.clone()).reach(Reach::direct()),
                &[Way::Relays],
            ),
        ] {
            assert_eq!(config.how_to_reach().ways(false, false), ways);
            assert!(Session::new(config).is_ok());
        }
        let many = config().reach(Reach::bridges(vec![bridge.clone(); 257]));
        assert_eq!(mistake(many).0, ErrorKind::InvalidConfig);
        // No bridge is shown.
        let shown = format!("{:?}", automatic().prefer([bridge]));
        assert!(!shown.contains("192.0.2.7"), "{shown}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_call_that_waited_for_a_start_starts_nothing_after_a_stop() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let session = Session::new(
            offline("underneath-test-waited")
                .on_event(move |event| crate::locked(&told).push(event.clone())),
        )
        .unwrap();
        let start = |session: &Session| {
            let session = session.clone();
            tokio::spawn(async move { session.start().await })
        };
        let first = start(&session);
        begun(&session).await;
        // Waits its turn behind the first.
        let second = start(&session);
        tokio::time::sleep(Duration::from_millis(300)).await;
        session.stop();
        for call in [first, second] {
            // A minute only guards against a start that never ends; each
            // call returns as soon as it has seen the stop.
            let error = tokio::time::timeout(Duration::from_secs(60), call)
                .await
                .expect("a start went on after the stop")
                .unwrap()
                .unwrap_err();
            assert_eq!(kind_of(&error), Some(ErrorKind::Stopped));
        }
        let way = Way::Relays;
        assert_eq!(
            *crate::locked(&seen),
            [Event::Starting, Event::Trying { way }]
        );
        assert!(crate::locked(&session.shared.begun).is_none());
        session.close().unwrap();
    }

    /// A client is put in place with the keys the session holds at that
    /// moment, whenever they were given or taken back, and from then on a
    /// key reaches it at once.
    #[tokio::test]
    async fn keys_given_and_taken_back_as_the_client_starts_are_the_clients() {
        let dir = folder("session-keys");
        let session = session();
        let address =
            |seed: u8| crate::arti::address_of(&crate::arti::expand(&[seed; 32])).unwrap();
        let key = |seed: u8| {
            crate::onion::ClientKey::from_bytes(&address(seed), &mut [seed; 32]).unwrap()
        };
        // As while a start is in progress: there is no client yet.
        session.add_client_key(key(1)).unwrap();
        session.add_client_key(key(2)).unwrap();
        session
            .remove_client_key(&format!("{}.onion", address(2)))
            .unwrap();
        let client = Arc::new(Client {
            tor: Tor::unstarted(&dir),
            way: Way::Relays,
            bridges: Vec::new(),
            went: Arc::default(),
            counts: Arc::default(),
        });
        let client = session
            .shared
            .take_in(&mut Starting::default(), client)
            .unwrap();
        assert!(session.is_started());
        assert!(client.tor.has_key(&address(1)));
        assert!(!client.tor.has_key(&address(2)));
        session.add_client_key(key(3)).unwrap();
        assert!(client.tor.has_key(&address(3)));
        session.remove_client_key(&address(1)).unwrap();
        assert!(!client.tor.has_key(&address(1)));
        session.stop();
        // A client that finished starting as the session stopped is not
        // taken in.
        let late = Arc::new(Client {
            tor: Tor::unstarted(&dir),
            way: Way::Relays,
            bridges: Vec::new(),
            went: Arc::default(),
            counts: Arc::default(),
        });
        let refused = session
            .shared
            .take_in(&mut Starting::default(), late)
            .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Stopped);
        assert!(!session.is_started());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_handles_key_is_held_while_its_connections_are_made_and_no_longer() {
        let dir = folder("session-leases");
        let session = session();
        let address =
            |seed: u8| crate::arti::address_of(&crate::arti::expand(&[seed; 32])).unwrap();
        let key = |address: &str, seed: u8| {
            crate::onion::ClientKey::from_bytes(address, &mut [seed; 32]).unwrap()
        };
        let client = Arc::new(Client {
            tor: Tor::unstarted(&dir),
            way: Way::Relays,
            bridges: Vec::new(),
            went: Arc::default(),
            counts: Arc::default(),
        });
        let client = session
            .shared
            .take_in(&mut Starting::default(), client)
            .unwrap();
        let (one, other) = (address(1), address(2));
        let shared = &session.shared;

        // Two connections with one key share it, and it goes after the last.
        let first = shared.lease_client_key(&client, &key(&one, 7)).unwrap();
        let second = shared.lease_client_key(&client, &key(&one, 7)).unwrap();
        assert!(client.tor.has_key(&one));
        // Another key for the service waits, from a handle or the session.
        let busy = shared
            .lease_client_key(&client, &key(&one, 8))
            .err()
            .unwrap();
        assert_eq!(busy.kind(), ErrorKind::OnionKeyInUse);
        let busy = session.add_client_key(key(&one, 8)).unwrap_err();
        assert_eq!(kind_of(&busy), Some(ErrorKind::OnionKeyInUse));
        // The session's key for another service is untouched.
        session.add_client_key(key(&other, 9)).unwrap();
        drop(first);
        assert!(client.tor.has_key(&one));
        drop(second);
        assert!(!client.tor.has_key(&one));
        assert!(client.tor.has_key(&other));

        // The session's own key serves a handle with the same key, and is
        // not taken out after it; another key is refused.
        let lease = shared.lease_client_key(&client, &key(&other, 9)).unwrap();
        drop(lease);
        assert!(client.tor.has_key(&other));
        let busy = shared
            .lease_client_key(&client, &key(&other, 1))
            .err()
            .unwrap();
        assert_eq!(busy.kind(), ErrorKind::OnionKeyInUse);

        // Taken back from the session while a handle holds it, it stays
        // until that handle's connection is made.
        let lease = shared.lease_client_key(&client, &key(&one, 7)).unwrap();
        session.add_client_key(key(&one, 7)).unwrap();
        session.remove_client_key(&one).unwrap();
        assert!(client.tor.has_key(&one));
        drop(lease);
        assert!(!client.tor.has_key(&one));
        session.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_start_from_nothing_that_was_cut_short_is_forgotten_whole() {
        let working = WorkingDir::create("underneath-test-over", None).unwrap();
        let path = working.path().to_owned();
        let mut starting = Starting {
            working: Some(working),
            store: None,
            finder: None,
            sought: None,
            tries: Tries::default(),
            asking: Asking::default(),
            warm: false,
            over: true,
        };
        starting.forget_a_start_over_cut_short();
        assert!(starting.working.is_none() && !starting.over);
        assert!(!path.exists());
        // A start that was not cut short keeps its folder for the next call.
        let mut starting = Starting {
            working: Some(WorkingDir::create("underneath-test-over", None).unwrap()),
            ..Starting::default()
        };
        starting.forget_a_start_over_cut_short();
        assert!(starting.working.is_some());
        starting.end(true).unwrap();
    }

    #[test]
    fn every_observer_given_is_told_in_order() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (one, two) = (Arc::clone(&seen), Arc::clone(&seen));
        let session = Session::new(
            Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .on_event(move |_| crate::locked(&one).push(1))
                .on_event(|_| panic!("an observer of the tests panics"))
                .on_event(move |_| crate::locked(&two).push(2)),
        )
        .unwrap();
        session.shared.report(&Event::Online);
        assert_eq!(*crate::locked(&seen), [1, 2]);
    }

    #[tokio::test]
    async fn an_onion_address_not_published_or_ended_says_why() {
        let ended = || std::io::Error::from(Error::new(ErrorKind::Stopped));
        let kind = |result: std::io::Result<()>| kind_of(&result.unwrap_err());
        let (told, reach) = tokio::sync::watch::channel(crate::arti::Publication::Broken);
        assert_eq!(
            kind(OnionIncoming::reachable(reach, ended).await),
            Some(ErrorKind::NotPublished)
        );
        told.send_replace(crate::arti::Publication::Publishing);
        let waiting = OnionIncoming::reachable(told.subscribe(), ended);
        drop(told);
        assert_eq!(kind(waiting.await), Some(ErrorKind::Stopped));
        let (_told, reach) = tokio::sync::watch::channel(crate::arti::Publication::Ended);
        assert_eq!(
            kind(OnionIncoming::reachable(reach, ended).await),
            Some(ErrorKind::Stopped)
        );
        // A session's own reasons, in the order they count.
        let session = session();
        assert_eq!(session.shared.ended().kind(), ErrorKind::TorUnreachable);
        session.stop();
        assert_eq!(session.shared.ended().kind(), ErrorKind::Stopped);
        session.shared.become_obsolete("Link=60".to_owned());
        assert_eq!(session.shared.ended().kind(), ErrorKind::Obsolete);
    }

    #[test]
    fn the_clients_of_an_onion_address_are_replaced_within_their_limits() {
        use crate::onion::{ClientPublicKey, MAX_CLIENTS, OnionKey};
        let client = |n: u8| ClientPublicKey::from_bytes([n; 32]);
        let session = session();
        let key = OnionKey::generate().unwrap().with_client(client(1));
        let address = key.address().to_owned();
        let error = session
            .set_onion_clients(&address, [client(2)])
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
        assert_eq!(session.onion_clients(&address), None);

        session.add_onion_key(key).unwrap();
        assert_eq!(session.onion_clients(&address), Some(vec![client(1)]));
        let refused = |clients: Vec<ClientPublicKey>| {
            let error = session.set_onion_clients(&address, clients).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(kind_of(&error), Some(ErrorKind::InvalidClients));
        };
        refused(Vec::new());
        let too_many = (0..=MAX_CLIENTS).map(|n| {
            let mut public = [0; 32];
            public[..8].copy_from_slice(&(n as u64).to_le_bytes());
            ClientPublicKey::from_bytes(public)
        });
        refused(too_many.collect());
        assert_eq!(session.onion_clients(&address), Some(vec![client(1)]));
        // A list of many more is read no further than it takes to refuse it.
        let read = std::cell::Cell::new(0);
        let endless = (0..100_000_u64).map(|n| {
            read.set(read.get() + 1);
            let mut public = [0; 32];
            public[..8].copy_from_slice(&n.to_le_bytes());
            ClientPublicKey::from_bytes(public)
        });
        assert!(session.set_onion_clients(&address, endless).is_err());
        assert_eq!(read.get(), MAX_CLIENTS + 2);

        // The same client given twice is admitted once, and the address is
        // found with or without `.onion`, in either case.
        let upper = address.trim_end_matches(".onion").to_ascii_uppercase();
        session
            .set_onion_clients(&upper, [client(2), client(3), client(2)])
            .unwrap();
        assert_eq!(
            session.onion_clients(&address),
            Some(vec![client(2), client(3)])
        );
    }

    #[test]
    fn an_onion_address_is_kept_from_being_published_until_its_key_is_given_again() {
        use crate::onion::OnionKey;
        let session = session();
        let key = OnionKey::generate().unwrap();
        let address = key.address().to_owned();
        let published = || {
            crate::locked(&session.shared.onion_keys)
                .get(address.trim_end_matches(".onion"))
                .map(OnionKey::published)
        };
        let error = session.set_onion_published(&address, false).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);

        session.add_onion_key(key.clone()).unwrap();
        assert_eq!(published(), Some(true));
        let upper = address.trim_end_matches(".onion").to_ascii_uppercase();
        session.set_onion_published(&upper, false).unwrap();
        assert_eq!(published(), Some(false));
        session.set_onion_published(&address, true).unwrap();
        assert_eq!(published(), Some(true));
        session.set_onion_published(&address, false).unwrap();
        session.add_onion_key(key).unwrap();
        assert_eq!(published(), Some(true));
    }

    #[test]
    fn an_address_without_a_listener_is_not_listened_on() {
        let session = session();
        let key = crate::onion::OnionKey::generate().unwrap();
        let address = key.address().to_owned();
        session.add_onion_key(key).unwrap();
        assert!(!session.is_onion_listened(&address));
        crate::locked(&session.shared.listening)
            .running
            .insert(address.trim_end_matches(".onion").to_owned(), Weak::new());
        assert!(!session.is_onion_listened(&address.to_ascii_uppercase()));
    }

    #[test]
    fn a_second_close_waits_for_one_in_progress() {
        let session = session();
        let sealing = crate::locked(&session.shared.closing);
        let second = std::thread::spawn({
            let session = session.clone();
            move || session.close()
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!second.is_finished());
        drop(sealing);
        second.join().unwrap().unwrap();
    }

    #[test]
    fn addresses_given_by_an_iterator_that_calls_the_session_are_taken() {
        let session = session();
        let address = IpAddr::from([192, 168, 1, 7]);
        let addresses = std::iter::once_with(|| {
            assert!(!session.forget_name("other.lan"));
            address
        });
        session.resolve("printer.lan", addresses).unwrap();
        assert!(matches!(
            session.shared.names().given("printer.lan", false),
            Ok(crate::names::Given::Book(given)) if given == [address]
        ));
    }

    #[test]
    fn an_error_says_what_it_is_once() {
        assert_eq!(ErrorKind::Stopped.to_string(), "the session has stopped");
        assert_eq!(
            ErrorKind::Refused(Exposure::Loopback).to_string(),
            "refused a direct connection to this machine"
        );
        let error = Error::io(ErrorKind::WorkingDir, std::io::Error::other("full"))
            .concerning(crate::gate::Endpoint::Name("x".to_owned()));
        assert_eq!(error.to_string(), "could not make the working folder: full");
        let error = std::io::Error::from(Error::new(ErrorKind::Stopped));
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
        assert_eq!(error.to_string(), "the session has stopped");
    }

    #[test]
    fn an_observer_that_panics_stops_nothing() {
        let session = Session::new(
            Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .on_event(|_| panic!("an observer of the tests panics")),
        )
        .unwrap();
        session.shared.report(&Event::Online);
        session.shared.become_obsolete("Link=60".to_owned());
        assert!(session.shared.obsolete.load(Ordering::SeqCst));
        let relays = OwnRelays::new(&session.shared.config);
        assert!(relays.admit("127.0.0.1:9".parse().unwrap()).is_ok());
        let panics = OwnRelays::new(
            &Config::new("underneath-test").on_relay_socket(|_, _| panic!("a setup that panics")),
        );
        let setup = panics.setup.unwrap();
        let socket = crate::net::TcpSocket::for_relay(crate::direct::tcp_socket(false).unwrap());
        let relay = crate::bridge::Relay::new("192.0.2.7:443".parse().unwrap());
        assert!(setup.call(&socket, &relay).is_err());
    }

    /// A relay at a private address, as a bridge the application names may
    /// be, is reached through the gate; one at a public address is Tor's
    /// own connection, and no exposure.
    #[tokio::test]
    async fn a_relay_at_a_private_address_goes_through_the_gate() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let config = Config::new("underneath-test")
            .on_event(move |event| crate::locked(&told).push(event.clone()));
        let relays = OwnRelays::new(&config);
        // Addresses from the directory, from documentation, and of a private
        // network in a block of its own: all public.
        for public in ["192.0.2.7:443", "198.18.0.1:5000", "[2001:db8::7]:9001"] {
            assert!(relays.admit(public.parse().unwrap()).is_ok());
        }
        assert!(crate::locked(&seen).is_empty());
        let loopback: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let local: std::net::SocketAddr = "10.0.0.5:443".parse().unwrap();
        relays.admit(loopback).unwrap();
        relays.admit(loopback).unwrap();
        relays.admit(local).unwrap();
        let exposed = |exposure, to| Event::Exposed {
            exposure,
            to: crate::gate::Endpoint::Inet(to),
        };
        // Reported once for each address.
        assert_eq!(
            *crate::locked(&seen),
            [
                exposed(Exposure::Loopback, loopback),
                exposed(Exposure::LocalNetwork, local)
            ]
        );
        // Refused before anything is connected.
        let refusing = OwnRelays::new(&config.clone().refuse(Exposure::LocalNetwork));
        let error = refusing.connect(local).await.unwrap_err();
        assert_eq!(
            kind_of(&error),
            Some(ErrorKind::Refused(Exposure::LocalNetwork))
        );
        assert!(refusing.admit(loopback).is_ok());
        let strict = OwnRelays::new(&config.strict());
        let error = strict.connect(loopback).await.unwrap_err();
        assert_eq!(
            kind_of(&error),
            Some(ErrorKind::Refused(Exposure::Loopback))
        );
        assert!(strict.admit("192.0.2.7:443".parse().unwrap()).is_ok());
        // An address no connection can be made to reaches this machine or
        // its network unseen: refused, however the session is set, and
        // reported to no one.
        crate::locked(&seen).clear();
        for nowhere in [
            "0.0.0.0:443",
            "[::]:443",
            "[::ffff:0.0.0.0]:443",
            "255.255.255.255:443",
            "224.0.0.1:443",
            "[ff02::1]:443",
            "[64:ff9b::a00:1]:443",
            "[64:ff9b:1::7]:443",
            "[2002:c0a8:101::1]:443",
        ] {
            let nowhere: std::net::SocketAddr = nowhere.parse().unwrap();
            let error = relays.connect(nowhere).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{nowhere}");
        }
        assert!(crate::locked(&seen).is_empty());
    }

    #[test]
    fn a_bridge_no_connection_can_be_made_to_is_refused_unnamed() {
        let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        for nowhere in ["0.0.0.0:443", "[::]:443", "[64:ff9b::c0a8:101]:443"] {
            let bridge: crate::bridge::Bridge = format!("{nowhere} {fingerprint}").parse().unwrap();
            let error = Session::new(Config::new("underneath-test").bridge(bridge)).unwrap_err();
            assert_eq!(
                error.to_string(),
                "the configuration cannot be used: a bridge is at an address no connection \
                 can be made to"
            );
            assert_eq!(Error::of(&error).and_then(Error::endpoint), None);
        }
    }

    /// Returns the crate's error kind and endpoint of a configuration
    /// that makes no session.
    fn mistake(config: Config) -> (ErrorKind, Option<crate::gate::Endpoint>) {
        let error = Session::new(config).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let failure = Error::of(&error).unwrap();
        (failure.kind(), failure.endpoint().cloned())
    }

    #[test]
    fn a_bridge_or_a_transport_the_session_refuses_the_way_to_makes_no_session() {
        let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        let bridge = |line: &str| -> crate::bridge::Bridge {
            format!("{line} {fingerprint}").parse().unwrap()
        };
        let config = || Config::new("underneath-test").keep(crate::Keep::Nothing);
        let made = |config: Config| Session::new(config).is_ok();
        let inet = |address: &str| Some(crate::gate::Endpoint::Inet(address.parse().unwrap()));
        assert!(made(config().strict().bridge(bridge("192.0.2.7:443"))));
        assert!(made(config().bridge(bridge("127.0.0.1:9001"))));
        assert_eq!(
            mistake(config().strict().bridge(bridge("127.0.0.1:9001"))),
            (ErrorKind::InvalidConfig, inet("127.0.0.1:9001"))
        );
        assert_eq!(
            mistake(
                config()
                    .refuse(Exposure::LocalNetwork)
                    .bridge(bridge("10.0.0.5:443"))
            ),
            (ErrorKind::InvalidConfig, inet("10.0.0.5:443"))
        );
        assert!(made(
            config()
                .refuse(Exposure::LocalNetwork)
                .bridge(bridge("127.0.0.1:9001"))
        ));
        // A bridge that names a transport needs one that serves it, or one
        // built in that its line has the parameters for.
        let obfs4: crate::bridge::Bridge = format!("obfs4 192.0.2.7:443 {fingerprint} cert=abc")
            .parse()
            .unwrap();
        // Its public address is a secret, and the error does not carry it.
        assert_eq!(
            mistake(config().bridge(obfs4.clone())),
            (ErrorKind::InvalidConfig, None)
        );
        let transport =
            || crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["obfs4"]).unwrap();
        assert!(made(config().bridge(obfs4).transport(transport())));
        // One built in is no program, so no refusal but that of the
        // bridge's own address keeps a session from using it.
        #[cfg(feature = "obfs4")]
        {
            let built_in = |address: &str| -> crate::bridge::Bridge {
                format!(
                    "obfs4 {address} {fingerprint} iat-mode=0 \
                     cert=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNA"
                )
                .parse()
                .unwrap()
            };
            assert!(made(config().strict().bridge(built_in("192.0.2.7:443"))));
            // The client could not pass on parameters of more than 510
            // bytes; those above have 86.
            let more = |length| {
                let line = built_in("192.0.2.7:443").line().to_owned();
                let line = format!("{line} more={}", "x".repeat(length));
                config().bridge(line.parse().unwrap())
            };
            assert!(made(more(510 - 86 - 6)));
            assert_eq!(
                mistake(more(510 - 86 - 5)),
                (ErrorKind::InvalidConfig, None)
            );
            assert!(made(config().sandboxed().bridge(built_in("192.0.2.7:443"))));
            assert_eq!(
                mistake(config().strict().bridge(built_in("10.1.1.1:443"))),
                (ErrorKind::InvalidConfig, inet("10.1.1.1:443"))
            );
        }
        // A bridge's address is checked whether or not a transport's program
        // is what connects to it.
        let private_obfs4: crate::bridge::Bridge =
            format!("obfs4 10.1.1.1:443 {fingerprint} cert=abc")
                .parse()
                .unwrap();
        assert_eq!(
            mistake(
                config()
                    .refuse(Exposure::LocalNetwork)
                    .bridge(private_obfs4)
                    .transport(transport())
            ),
            (ErrorKind::InvalidConfig, inet("10.1.1.1:443"))
        );
        // The Tor client reaches a transport's program on loopback, and the
        // program reaches the network itself.
        let program = Some(crate::gate::Endpoint::Program(
            crate::bridge::A_PROGRAM.into(),
        ));
        for refusing in [
            config().refuse(Exposure::Loopback),
            config().refuse(Exposure::Transport),
            config().strict(),
        ] {
            assert_eq!(
                mistake(refusing.transport(transport())),
                (ErrorKind::InvalidConfig, program.clone())
            );
        }
    }

    #[test]
    fn a_configuration_that_cannot_be_used_makes_no_session() {
        let error = Session::new(Config::new("../elsewhere")).unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::InvalidConfig));
        assert!(error.to_string().contains("plain file name"), "{error}");
        assert_eq!(
            mistake(Config::new("underneath-test").resolve("localhost", [])),
            (ErrorKind::InvalidConfig, None)
        );
        assert_eq!(
            mistake(Config::new("underneath-test").hosts_file("hosts")),
            (ErrorKind::InvalidConfig, None)
        );
        let error = Session::new(Config::new("underneath-test").state_folder("state")).unwrap_err();
        assert_eq!(kind_of(&error), Some(ErrorKind::InvalidConfig));
        assert!(error.to_string().contains("full path"), "{error}");
        #[cfg(feature = "private-network")]
        assert_eq!(
            mistake(Config::new("underneath-test").private_network([])),
            (ErrorKind::InvalidConfig, None)
        );
    }

    /// A transport's program must be one no other user could have put
    /// there, and the gate reports it as it admits it.
    #[cfg(unix)]
    #[test]
    fn a_transports_program_must_be_safe_to_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = folder("session-transport");
        let program = dir.join("transport");
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        let mode = |path: &std::path::Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&program, 0o755);
        let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        let bridge: crate::bridge::Bridge = format!("obfs4 192.0.2.7:443 {fingerprint} cert=abc")
            .parse()
            .unwrap();
        let config = |program: &std::path::Path| {
            Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .bridge(bridge.clone())
                .transport(crate::bridge::Transport::new(program, ["obfs4"]).unwrap())
        };
        let ways = |config: Config| {
            let session = Session::new(config).unwrap();
            let shared = &session.shared;
            shared.admit_ways(shared.transports(), &shared.reach().bridges)
        };
        assert_eq!(
            ways(config(&program)).unwrap(),
            [Event::Exposed {
                exposure: Exposure::Transport,
                to: crate::gate::Endpoint::Program(program.clone()),
            }]
        );
        let not_safe = |program: &std::path::Path, why: &str| {
            let error = ways(config(program)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidConfig);
            assert_eq!(
                error.endpoint(),
                Some(&crate::gate::Endpoint::Program(program.to_owned()))
            );
            let error = std::io::Error::from(error);
            assert!(error.to_string().contains(why), "{error}");
        };
        // Another user could change it, or put another in its place.
        mode(&program, 0o757);
        not_safe(&program, "may be changed by other users");
        mode(&program, 0o755);
        mode(&dir, 0o777);
        not_safe(&program, "may be changed by other users");
        mode(&dir, 0o700);
        not_safe(&dir.join("missing"), "does not exist");
        not_safe(&dir, "not a file");
        assert!(ways(config(&program)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A queue that is closed hands out no stream that was waiting in it.
    #[tokio::test]
    async fn a_closed_queue_hands_out_no_waiting_stream() {
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let mut streams = Streams::new(receiver);
        sender
            .send(crate::Stream::new(tokio::io::duplex(1).0))
            .await
            .unwrap();
        streams.close();
        let (polled, _) =
            streams.poll_recv(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert!(matches!(polled, std::task::Poll::Ready(None)));
        assert!(
            sender
                .send(crate::Stream::new(tokio::io::duplex(1).0))
                .await
                .is_err()
        );
    }

    /// A waiting task's waker may call back into the listener: the tasks a
    /// poll wakes are woken once the queue's lock is released.
    #[tokio::test]
    async fn a_waker_that_calls_back_finds_the_queue_free() {
        struct CallsBack(Arc<Mutex<Streams>>, Arc<AtomicUsize>);
        impl std::task::Wake for CallsBack {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                // A callback that a waker runs, which would hang on a lock
                // the caller still held; counted only if the lock is free.
                if self.0.try_lock().is_ok() {
                    self.1.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        let (_sender, receiver) = tokio::sync::mpsc::channel(4);
        let streams = Arc::new(Mutex::new(Streams::new(receiver)));
        let free = Arc::new(AtomicUsize::new(0));
        for _ in 0..MOST_WAITING {
            let waker = std::task::Waker::from(Arc::new(CallsBack(
                Arc::clone(&streams),
                Arc::clone(&free),
            )));
            let (polled, _woken) =
                crate::locked(&streams).poll_recv(&mut std::task::Context::from_waker(&waker));
            assert!(polled.is_pending());
        }
        // One more wakes them all, to ask again, as a listener's `poll_accept`
        // does: with its lock held until the poll returns.
        let woken = {
            let mut queue = crate::locked(&streams);
            let (polled, woken) =
                queue.poll_recv(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            assert!(polled.is_pending());
            woken
        };
        assert_eq!(free.load(Ordering::SeqCst), 0);
        drop(woken);
        assert_eq!(free.load(Ordering::SeqCst), MOST_WAITING);
    }

    /// Every task waiting for one of a listener's streams is woken when one
    /// arrives, whichever asked last.
    #[tokio::test]
    async fn two_tasks_that_accept_on_one_listener_are_both_served() {
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let streams = Arc::new(Mutex::new(Streams::new(receiver)));
        let accept = |streams: &Arc<Mutex<Streams>>| {
            let streams = Arc::clone(streams);
            tokio::spawn(async move {
                // Held, as a task serving what it accepted holds it.
                let stream =
                    std::future::poll_fn(|cx| crate::locked(&streams).poll_recv(cx).0).await;
                (
                    stream.is_some(),
                    tokio::time::sleep(Duration::from_secs(60)).await,
                )
                    .0
            })
        };
        let first = accept(&streams);
        let second = accept(&streams);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let stream = || crate::Stream::new(tokio::io::duplex(1).0);
        sender.send(stream()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        sender.send(stream()).await.unwrap();
        tokio::time::pause();
        let served = tokio::time::timeout(Duration::from_secs(120), async {
            (first.await.unwrap(), second.await.unwrap())
        })
        .await;
        assert_eq!(served, Ok((true, true)));
    }

    #[cfg(feature = "private-network")]
    #[test]
    fn no_onion_key_is_kept_on_a_private_network() {
        let authority = crate::private_network::DirectoryAuthority::new(
            "198.18.0.1:5000".parse().unwrap(),
            "6AAEF07C151A471448123805617269B2C0E8D788",
            "88584302E35882D30E4D42861FBEE0486276BC39",
            "lHnbJGPofM3jXXeMasE7lNSpS8MI7aH8X4l6RQXPRwo",
        )
        .unwrap();
        let session =
            Session::new(Config::new("underneath-test").private_network([authority])).unwrap();
        let error = session.keep_onion_key("web").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("private network"), "{error}");
    }

    /// A handle that refuses loopback or the local network uses no client of
    /// a private network, whose relays it cannot know ahead.
    #[cfg(feature = "private-network")]
    #[tokio::test]
    async fn a_strict_handle_uses_no_client_of_a_private_network() {
        let authority = crate::private_network::DirectoryAuthority::new(
            "127.0.0.1:1".parse().unwrap(),
            "6AAEF07C151A471448123805617269B2C0E8D788",
            "88584302E35882D30E4D42861FBEE0486276BC39",
            "lHnbJGPofM3jXXeMasE7lNSpS8MI7aH8X4l6RQXPRwo",
        )
        .unwrap();
        let session =
            Session::new(Config::new("underneath-test").private_network([authority])).unwrap();
        for net in [
            session.net().strict(),
            session.net().refusing(Exposure::LocalNetwork),
        ] {
            let error = net.start().await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
        assert!(!session.is_started());
    }

    #[test]
    fn a_close_during_a_start_says_that_nothing_was_sealed() {
        let session = session();
        // As a start in progress holds it.
        let starting = session.shared.starting.try_lock().unwrap();
        let error = session.clone().close().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy);
        drop(starting);
        session.close().unwrap();
    }

    #[tokio::test]
    async fn nothing_starts_a_session_that_has_stopped() {
        let session = session();
        session.stop();
        let error = session.start().await.unwrap_err();
        assert_eq!(Error::of(&error).map(Error::kind), Some(ErrorKind::Stopped));
        assert!(!session.is_started());
    }

    #[test]
    fn a_client_is_silent_once_it_connects_in_vain() {
        let start = tokio::time::Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let vain = |connections| {
            Some(Vain {
                connections,
                since: start,
            })
        };
        let silent = |why, seconds| {
            Some(Silence {
                why,
                lasted: Duration::from_secs(seconds),
            })
        };
        let went = Went::default();
        let begin = |count: &AtomicU64| count.fetch_add(1, Ordering::Relaxed);
        let mut pulse = Pulse::default();
        begin(&went.begun);
        assert_eq!(pulse.read(None, &went, start, after(0)), None);
        // One relay gone is no outage.
        assert_eq!(pulse.read(vain(1), &went, start, after(1000)), None);
        for _ in 0..2 {
            begin(&went.begun);
            begin(&went.no_network);
        }
        let silence = pulse.read(vain(2), &went, start, after(40));
        assert_eq!(silence, silent(Blockage::NoNetwork, 40));
        begin(&went.begun);
        let silence = pulse.read(vain(3), &went, start, after(190));
        assert_eq!(silence, silent(Blockage::TorUnreachable, 190));
        // Having slept, it has its time again.
        let silence = pulse.read(vain(3), &went, after(180), after(190));
        assert_eq!(silence, silent(Blockage::TorUnreachable, 10));
        assert_eq!(pulse.read(None, &went, start, after(200)), None);
    }

    #[test]
    fn offline_is_said_once_it_lasts_and_online_once_it_was_said() {
        let start = tokio::time::Instant::now();
        let mut health = Health::default();
        assert_eq!(health.online(), None);
        health.offline(Blockage::NoNetwork, start);
        assert_eq!(health.settled(start + Duration::from_secs(5)), None);
        // Back before it lasted: nothing was reported, and nothing is.
        assert_eq!(health.online(), None);
        assert_eq!(health.settled(start + OFFLINE_AFTER), None);
        health.offline(Blockage::NoNetwork, start);
        health.offline(Blockage::Filtered, start + Duration::from_secs(10));
        assert_eq!(
            health.settled(start + OFFLINE_AFTER),
            Some(Event::Offline {
                why: Blockage::Filtered
            })
        );
        assert_eq!(health.settled(start + OFFLINE_AFTER * 2), None);
        // Already reported: nothing more until it is back.
        health.offline(Blockage::NoNetwork, start + OFFLINE_AFTER * 2);
        assert_eq!(health.settled(start + OFFLINE_AFTER * 3), None);
        assert_eq!(health.online(), Some(Event::Online));
        assert_eq!(health.online(), None);
        // What is certain is said at once, and once.
        let why = Blockage::TorUnreachable;
        assert_eq!(health.surely_offline(why), Some(Event::Offline { why }));
        assert_eq!(health.surely_offline(why), None);
        assert_eq!(health.online(), Some(Event::Online));
    }

    #[test]
    fn a_configuration_mistake_says_what_and_where() {
        let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        let bridge: crate::bridge::Bridge = format!("obfs4 192.0.2.7:443 {fingerprint} cert=abc")
            .parse()
            .unwrap();
        let transport = crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["obfs4"]).unwrap();
        let config = || Config::new("underneath-test").keep(crate::Keep::Nothing);
        let error = Session::new(
            config()
                .strict()
                .bridge(bridge.clone())
                .transport(transport),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(crate::bridge::A_PROGRAM),
            "{error}"
        );
        // A bridge's address is a secret: the message names its transport.
        let error = Session::new(config().bridge(bridge)).unwrap_err();
        assert_eq!(
            error.to_string(),
            if cfg!(feature = "obfs4") {
                "the configuration cannot be used: the cert of an obfs4 bridge line cannot be read"
            } else {
                "the configuration cannot be used: no transport is given for the bridges of \
                 obfs4, and the feature `obfs4` of underneath, which builds it in, is off"
            }
        );
        let unknown = format!("conjure 192.0.2.7:443 {fingerprint} url=https://example.com/")
            .parse()
            .unwrap();
        let error = Session::new(config().bridge(unknown)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the configuration cannot be used: no transport is given for the bridges of conjure"
        );
    }

    #[tokio::test]
    async fn a_session_the_network_has_left_behind_reaches_tor_no_more() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let session = Session::new(
            Config::new("underneath-test")
                .keep(crate::Keep::Nothing)
                .on_event(move |event| crate::locked(&told).push(event.clone())),
        )
        .unwrap();
        session.shared.become_obsolete("Link=60".to_owned());
        session.shared.become_obsolete("Link=61".to_owned());
        assert_eq!(
            *crate::locked(&seen),
            [Event::Obsolete {
                lacking: "Link=60".to_owned()
            }]
        );
        let error = session.start().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(
            Error::of(&error).map(Error::kind),
            Some(ErrorKind::Obsolete)
        );
        session.close().unwrap();
    }
}

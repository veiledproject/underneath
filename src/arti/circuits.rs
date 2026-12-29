//! Which circuit each stream takes: circuits built ahead, a second one raced
//! against a late one, and another in place of one that fails.
//!
//! Arti builds each circuit apart from all others, and this module gives them
//! out. A circuit that no stream has used is a spare, and any isolation key
//! may take it. From then on it is that key's alone, as Tor's isolation asks,
//! and takes the key's streams for ten minutes.
//!
//! A key without a circuit takes the spare that was built the fastest, or
//! waits for the next to be built. A circuit that is late is not waited for
//! alone: another is begun beside it, and the one that comes second is a
//! spare. So little that is built is wasted, and what a caller that gave up
//! had asked for serves the next one.
//!
//! What is measured is what happens anyway: how long the circuits that are
//! needed take to build. Nothing is sent to find out.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tor_circmgr::TargetPort;

use super::Apart;
use crate::error::{Error, ErrorKind};
use crate::locked;
use crate::metrics::Counts;

/// How long a circuit takes new streams from its first one on, as Tor's
/// clients have it.
const USED_FOR: Duration = Duration::from_mins(10);

/// How long a spare is kept.
const SPARE_FOR: Duration = Duration::from_mins(20);

/// How many spares are kept ready while streams are asked for now and then,
/// and how many at most, while many are.
const FEWEST_SPARES: usize = 2;
const MOST_SPARES: usize = 10;

/// How long spares are kept ready after a stream was last asked for.
const EXPECTED_FOR: Duration = Duration::from_mins(60);

/// The time over which the circuits taken say how many spares to keep.
const DEMAND_OVER: Duration = Duration::from_secs(60);

/// How often the spares are looked after while streams are expected.
const LOOK_AFTER: Duration = Duration::from_secs(30);

/// How often what is closed or too old is let go at most.
const TIDIED_EVERY: Duration = Duration::from_secs(1);

/// How many circuits are built at once, over all keys.
const MOST_BUILT: usize = 128;

/// How many circuits one caller has built at once.
const MOST_RACED: usize = 2;

/// How many circuits one key holds. Past it, it lets the oldest go, whose
/// streams go on.
const MOST_OF_ONE: usize = 32;

/// How long a caller seeks a circuit, or waits for the one that another of its
/// key seeks: as long as Arti takes at most to build one. Without it, builds
/// that fail in turns, each while another is under way, would go on for ever.
const SOUGHT_FOR: Duration = Duration::from_secs(60);

/// For how many keys circuits are sought at once. Past it, a caller fails.
const MOST_SOUGHT: usize = 4096;

/// How many keys hold circuits. Past it, the one that got its circuit
/// longest ago lets it go, and its next stream takes another.
const MOST_HELD: usize = 4096;

/// When a circuit is late: once it has taken half as long again as half of
/// the recent ones, within these limits, and [`LATE`] before any was timed.
const LATE: Duration = Duration::from_millis(2500);
const SOONEST_LATE: Duration = Duration::from_millis(750);
const LATEST_LATE: Duration = Duration::from_secs(5);

/// How many circuits one stream is tried on, not counting those that went away
/// under it, and how many in all.
const TRIES: usize = 4;
const MOST_TRIES: usize = 8;

/// How many circuits are built for one try to find an exit relay that the stream
/// was not tried through yet. The next may leave through any, since few relays
/// may allow the port.
const FOR_ANOTHER_EXIT: usize = 2;

/// How long a stream goes without an answer before it is tried on the next
/// circuit beside the first: three times as long as half of the recent ones
/// took to open, within these limits, and the longest before any has.
const UNANSWERED: Duration = Duration::from_secs(5);
const SOONEST_UNANSWERED: Duration = Duration::from_secs(2);

/// How long after its first try a stream is given another, unless the last
/// circuit went away under it.
const TRIED_FOR: Duration = Duration::from_secs(10);

/// The ports a spare's exit relay is to allow, over IPv4: those that most
/// streams ask for.
pub(super) const COMMON: [u16; 2] = [80, 443];

/// For how many other sets of ports asked for lately a spare is kept too.
const OTHERS: usize = 4;

/// Builds circuits, and says what they can be used for.
pub(super) trait Build: Send + Sync + 'static {
    type Circuit: Clone + Send + Sync + 'static;

    /// Builds a circuit whose exit relay allows `ports`, isolated from every
    /// other. If there are none, as for a lookup, it allows [`COMMON`] where an
    /// exit relay does, so that a stream can use it later.
    fn build(
        &self,
        ports: Vec<TargetPort>,
    ) -> impl Future<Output = Result<Self::Circuit, Error>> + Send;

    /// Returns whether both are one circuit.
    fn is_same(one: &Self::Circuit, other: &Self::Circuit) -> bool;

    /// Returns whether both are known to leave through the same exit relay.
    fn is_same_exit(one: &Self::Circuit, other: &Self::Circuit) -> bool;

    /// Returns whether `circuit` is open.
    fn is_open(&self, circuit: &Self::Circuit) -> bool;

    /// Returns whether the exit relay of `circuit` allows `ports`.
    fn allows(&self, circuit: &Self::Circuit, ports: &[TargetPort]) -> bool;

    /// Returns whether a stream to one of `ports` is likely to be a long one,
    /// for which Tor picks relays that stay up.
    fn is_long_lived(&self, ports: &[TargetPort]) -> bool;

    /// Returns whether no circuit is to be built ahead for now.
    fn is_asleep(&self) -> bool;

    /// Returns whether a circuit begun now would go over a connection that
    /// may be dead.
    fn is_in_doubt(&self) -> bool;
}

/// Why a stream or a lookup failed on a circuit.
#[derive(Debug)]
pub(super) struct Failure {
    pub(super) error: Error,
    pub(super) fault: Fault,
}

/// What a stream failed for, which says whether to try it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// Its destination, or something that another circuit would not change.
    Destination,
    /// Its exit relay, maybe: another may do better.
    Exit,
    /// The circuit went away under it, as all do when the connection to the
    /// first relay ends. It says nothing of the stream, so it is no try spent.
    Lost,
}

/// The circuits of a client.
pub(super) struct Circuits<B: Build>(Arc<Shared<B>>);

struct Shared<B: Build> {
    build: B,
    counts: Arc<Counts>,
    state: Mutex<State<B::Circuit>>,
    /// Woken when a circuit is there to be taken, or a caller that others
    /// wait for has gone.
    changed: Notify,
    /// Woken when what is being built is to be abandoned.
    abandoned: Notify,
}

struct State<C> {
    /// Changes when every circuit is let go of, so that one begun before is
    /// not taken in after.
    era: u64,
    held: HashMap<Apart, Vec<Held<C>>>,
    spares: Vec<Spare<C>>,
    /// The keys for which a caller seeks a circuit.
    sought: Vec<Seeking>,
    /// How many circuits are being built, and the ports of those that no caller
    /// asked for.
    building: usize,
    ahead: Vec<Vec<TargetPort>>,
    /// The ports of the callers that count on one of those.
    counted_on: Vec<Vec<TargetPort>>,
    /// When spares were taken or asked for lately, and when one last was.
    taken: VecDeque<Instant>,
    asked: Option<Instant>,
    tidied: Option<Instant>,
    /// The ports other than the common ones that were asked for lately, and
    /// when.
    others: Vec<(Vec<TargetPort>, Instant)>,
    /// Whether a task looks after the spares.
    looked_after: bool,
}

/// A key for which a caller seeks a circuit, and what those that wait for the
/// same learn if it fails.
struct Seeking {
    apart: Apart,
    ports: Vec<TargetPort>,
    failed: Arc<OnceLock<Why>>,
}

/// A circuit that is one key's.
struct Held<C> {
    circuit: C,
    since: Instant,
    long_lived: bool,
}

/// A circuit that no stream has used.
struct Spare<C> {
    circuit: C,
    built: Instant,
    took: Duration,
    long_lived: bool,
}

impl<C> State<C> {
    /// Lets go of what is closed or too old, once in a while: many streams may
    /// ask at once, and what is found is checked again as it is given out.
    fn tidy(&mut self, now: Instant, is_open: impl Fn(&C) -> bool) {
        if self.tidied.is_some_and(|at| now - at < TIDIED_EVERY) {
            return;
        }
        self.tidied = Some(now);
        self.held.retain(|_, held| {
            held.retain(|each| now - each.since < USED_FOR && is_open(&each.circuit));
            !held.is_empty()
        });
        self.spares
            .retain(|spare| now - spare.built < SPARE_FOR && is_open(&spare.circuit));
        while self.taken.front().is_some_and(|at| now - *at > DEMAND_OVER) {
            self.taken.pop_front();
        }
    }

    /// Returns how many spares there should be.
    fn wanted(&self, now: Instant) -> usize {
        if self.asked.is_none_or(|at| now - at > EXPECTED_FOR) {
            return 0;
        }
        self.taken.len().clamp(FEWEST_SPARES, MOST_SPARES)
    }
}

impl<B: Build> Clone for Circuits<B> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// What a stream that is tried waits for.
enum Came<T, C> {
    /// What the try of this number gave.
    Answer(usize, Result<T, Failure>),
    /// The circuit for the next.
    Circuit(Result<C, Error>),
}

/// What a caller does next.
enum Next<C> {
    Take(C),
    /// Another caller seeks a circuit for the same key, and says here if it
    /// fails, which goes for this one too if it asks for the same ports.
    Join(Arc<OnceLock<Why>>, bool),
    /// None does, so this one is to, and says here if it fails.
    Seek(Arc<OnceLock<Why>>),
    /// Too many seek one already.
    Fail,
}

/// Why a search failed, for the others that waited for it.
#[derive(Clone, Copy)]
struct Why {
    kind: ErrorKind,
    no_exit: bool,
}

impl Why {
    fn of(error: &Error) -> Self {
        Self {
            kind: error.kind(),
            no_exit: error.is_no_exit(),
        }
    }

    fn again(self) -> Error {
        if self.no_exit {
            Error::no_exit()
        } else {
            Error::new(self.kind)
        }
    }
}

impl<B: Build> Circuits<B> {
    pub(super) fn new(build: B, counts: Arc<Counts>) -> Self {
        Self(Arc::new(Shared {
            build,
            counts,
            state: Mutex::new(State {
                era: 0,
                held: HashMap::new(),
                spares: Vec::new(),
                sought: Vec::new(),
                building: 0,
                ahead: Vec::new(),
                counted_on: Vec::new(),
                taken: VecDeque::new(),
                asked: None,
                tidied: None,
                others: Vec::new(),
                looked_after: false,
            }),
            changed: Notify::new(),
            abandoned: Notify::new(),
        }))
    }

    /// Returns how many circuits are ready, and how many are being built.
    pub(super) fn count(&self) -> (usize, usize) {
        let state = locked(&self.0.state);
        let now = Instant::now();
        let ready = state.spares.iter();
        let ready = ready
            .filter(|spare| now - spare.built < SPARE_FOR && self.0.build.is_open(&spare.circuit));
        (ready.count(), state.building)
    }

    /// Returns when a circuit begun now would be late.
    fn late(&self) -> Duration {
        self.0.counts.build_time().map_or(LATE, |median| {
            (median * 3 / 2).clamp(SOONEST_LATE, LATEST_LATE)
        })
    }

    /// Returns where the session counts.
    pub(super) fn counts(&self) -> &Counts {
        &self.0.counts
    }

    /// Returns how long a stream begun now goes without an answer at most.
    fn unanswered(&self) -> Duration {
        self.0.counts.open_time().map_or(UNANSWERED, |median| {
            median
                .saturating_mul(3)
                .clamp(SOONEST_UNANSWERED, UNANSWERED)
        })
    }

    /// Does `attempt`, which opens a stream or looks a name up, on a circuit
    /// of `apart` whose exit relay allows `ports`, and returns what it gives.
    ///
    /// If it fails there for a reason that may be the exit relay's, it is done
    /// on another circuit, and if it has no answer, on another beside the
    /// first. A circuit that failed where another did not is let go. One is
    /// kept if none did better, since the destination is then the reason.
    ///
    /// `enter` is waited for before each further circuit is asked for.
    pub(super) async fn on_one<T, F, E>(
        &self,
        apart: &Apart,
        ports: &[TargetPort],
        enter: impl Fn() -> E,
        attempt: impl Fn(B::Circuit) -> F,
    ) -> Result<T, Failure>
    where
        F: Future<Output = Result<T, Failure>>,
        E: Future<Output = Result<(), Error>>,
    {
        let enter = &enter;
        let first = self.get(apart, ports, &[]).await.map_err(|error| Failure {
            error,
            fault: Fault::Destination,
        })?;
        let began = Instant::now();
        let mut running = vec![(0, Box::pin(attempt(first.clone())))];
        let mut tried = vec![first];
        let mut failed: Option<Failure> = None;
        let mut lost = 0;
        let mut next = None;
        let unanswered = self.unanswered();
        let mut again = began + unanswered;
        loop {
            let was_lost = failed
                .as_ref()
                .is_some_and(|failure| failure.fault == Fault::Lost);
            // Once the last is lost, a relay that works may have been found.
            let in_time = began.elapsed() < TRIED_FOR || (running.is_empty() && was_lost);
            let may_try =
                next.is_none() && tried.len() - lost < TRIES && tried.len() < MOST_TRIES && in_time;
            if may_try && (Instant::now() >= again || (running.is_empty() && failed.is_some())) {
                let but = tried.clone();
                next = Some(Box::pin(async move {
                    enter().await?;
                    self.get(apart, ports, &but).await
                }));
            }
            if running.is_empty()
                && next.is_none()
                && let Some(failure) = failed
            {
                return Err(failure);
            }
            let waits = may_try && next.is_none();
            let came = std::future::poll_fn(|cx| {
                for place in 0..running.len() {
                    if let Poll::Ready(ended) = running[place].1.as_mut().poll(cx) {
                        let (number, _) = running.swap_remove(place);
                        return Poll::Ready(Came::Answer(number, ended));
                    }
                }
                if let Some(getting) = next.as_mut()
                    && let Poll::Ready(got) = getting.as_mut().poll(cx)
                {
                    return Poll::Ready(Came::Circuit(got));
                }
                Poll::Pending
            });
            let came = if waits {
                tokio::time::timeout_at(again, came).await
            } else {
                Ok(came.await)
            };
            match came {
                Ok(Came::Answer(number, Ok(done))) => {
                    for worse in &tried[..number] {
                        self.leave(apart, |circuit| B::is_same(circuit, worse));
                    }
                    return Ok(done);
                }
                Ok(Came::Answer(_, Err(failure))) if failure.fault == Fault::Destination => {
                    return Err(failure);
                }
                Ok(Came::Answer(_, Err(failure))) => {
                    lost += usize::from(failure.fault == Fault::Lost);
                    failed = Some(failure);
                }
                Ok(Came::Circuit(Ok(circuit))) => {
                    next = None;
                    self.0.counts.retried();
                    again = Instant::now() + unanswered;
                    running.push((tried.len(), Box::pin(attempt(circuit.clone()))));
                    tried.push(circuit);
                }
                // No other circuit is to be had, so what runs is all there is.
                Ok(Came::Circuit(Err(error))) => {
                    next = None;
                    if running.is_empty() {
                        return Err(failed.unwrap_or(Failure {
                            error,
                            fault: Fault::Destination,
                        }));
                    }
                    again = Instant::now() + unanswered;
                }
                Err(_) => {}
            }
        }
    }

    /// Returns a circuit of `apart` whose exit relay allows `ports`, and which
    /// is none of `but`: one it holds, a spare, or one built for it. It leaves
    /// through another exit relay than those, if one is found soon.
    ///
    /// # Errors
    ///
    /// Fails once every circuit built for it has, or none was in [`SOUGHT_FOR`].
    pub(super) async fn get(
        &self,
        apart: &Apart,
        ports: &[TargetPort],
        but: &[B::Circuit],
    ) -> Result<B::Circuit, Error> {
        let until = Instant::now() + SOUGHT_FOR;
        loop {
            let mut changed = pin!(self.0.changed.notified());
            changed.as_mut().enable();
            match self.next(apart, ports, but) {
                Next::Take(circuit) => return Ok(circuit),
                Next::Fail => {
                    let many = std::io::Error::other("too many connections wait for a circuit");
                    return Err(Error::io(ErrorKind::Failed, many));
                }
                Next::Join(failed, is_same) => {
                    let waited = tokio::time::timeout_at(until, changed).await;
                    // The other may be waiting to be polled itself, so whoever
                    // finds a circuit takes it, and then it is there for both.
                    if let Some(circuit) = self.held_or_spare(apart, ports, but, false) {
                        self.refill();
                        return Ok(circuit);
                    }
                    if let Some(why) = failed.get().filter(|_| is_same) {
                        return Err(why.again());
                    }
                    if waited.is_err() {
                        return Err(Error::new(ErrorKind::TimedOut));
                    }
                }
                Next::Seek(failed) => {
                    let _sought = Sought {
                        shared: &self.0,
                        failed: &failed,
                    };
                    let sought = self.seek(apart, ports, but, until).await;
                    if let Err(error) = &sought {
                        let _ = failed.set(Why::of(error));
                    }
                    return sought;
                }
            }
        }
    }

    /// Returns these circuits for something that may outlast the client, and
    /// is not to keep it.
    pub(super) fn downgrade(&self) -> impl Fn() -> Option<Self> + Send + Sync + use<B> {
        let shared = Arc::downgrade(&self.0);
        move || shared.upgrade().map(Self)
    }

    /// Has a few spares built, for the streams expected soon.
    pub(super) fn expect(&self) {
        locked(&self.0.state).asked = Some(Instant::now());
        self.refill();
    }

    /// Lets go of `circuit`, which failed a stream of `apart`, so that the
    /// key's next stream takes another. Its open streams go on.
    pub(super) fn leave(&self, apart: &Apart, is_it: impl Fn(&B::Circuit) -> bool) {
        let mut state = locked(&self.0.state);
        if let Some(held) = state.held.get_mut(apart) {
            held.retain(|each| !is_it(&each.circuit));
        }
    }

    /// Lets go of every circuit that a key holds. The spares, which no stream
    /// has used, stay.
    pub(super) fn renew(&self) {
        locked(&self.0.state).held.clear();
    }

    /// Lets go of every circuit, the spares and those being built too. A caller
    /// that waits for one of those has another built.
    pub(super) fn leave_all(&self) {
        {
            let mut state = locked(&self.0.state);
            state.held.clear();
            state.spares.clear();
            state.era += 1;
        }
        self.0.abandoned.notify_waiters();
    }

    /// Returns what a caller does next, and notes that it seeks a circuit if
    /// it is the first to for `apart`.
    fn next(&self, apart: &Apart, ports: &[TargetPort], but: &[B::Circuit]) -> Next<B::Circuit> {
        let build = &self.0.build;
        let mut state = locked(&self.0.state);
        let now = Instant::now();
        state.tidy(now, |circuit| build.is_open(circuit));
        state.asked = Some(now);
        if let Some(circuit) = self.holds(&state, apart, ports, but, false) {
            return Next::Take(circuit);
        }
        let mut sought = state.sought.iter();
        let same = sought.find(|other| {
            other.apart == *apart && ports.iter().all(|port| other.ports.contains(port))
        });
        if let Some(same) = same {
            let is_same = same.ports.iter().all(|port| ports.contains(port));
            return Next::Join(Arc::clone(&same.failed), is_same);
        }
        if state.sought.len() >= MOST_SOUGHT {
            return Next::Fail;
        }
        let failed = Arc::default();
        state.sought.push(Seeking {
            apart: apart.clone(),
            ports: ports.to_vec(),
            failed: Arc::clone(&failed),
        });
        Next::Seek(failed)
    }

    /// Returns a circuit that `apart` holds, suits `ports` and is none of
    /// `but`, nor leaves through an exit relay of theirs unless it may leave
    /// through `any`.
    fn holds(
        &self,
        state: &State<B::Circuit>,
        apart: &Apart,
        ports: &[TargetPort],
        but: &[B::Circuit],
        any: bool,
    ) -> Option<B::Circuit> {
        let build = &self.0.build;
        let long_lived = build.is_long_lived(ports);
        let now = Instant::now();
        let mut held = state.held.get(apart)?.iter();
        let held = held.find(|each| {
            now - each.since < USED_FOR
                && (each.long_lived || !long_lived)
                && build.is_open(&each.circuit)
                && build.allows(&each.circuit, ports)
                && !but.iter().any(|other| B::is_same(&each.circuit, other))
                && (any || is_by_another_exit::<B>(&each.circuit, but))
        })?;
        Some(held.circuit.clone())
    }

    /// Returns a circuit that `apart` holds, or else takes a spare for it, as
    /// [`Circuits::holds`] says.
    fn held_or_spare(
        &self,
        apart: &Apart,
        ports: &[TargetPort],
        but: &[B::Circuit],
        any: bool,
    ) -> Option<B::Circuit> {
        // Under one lock, so that two callers of a key take one between them.
        let mut state = locked(&self.0.state);
        let held = self.holds(&state, apart, ports, but, any);
        held.or_else(|| self.take(&mut state, apart, ports, if any { &[] } else { but }))
    }

    /// Takes the spare that suits `ports`, leaves through no exit relay of
    /// `but` and was built the fastest, for `apart`.
    fn take(
        &self,
        state: &mut State<B::Circuit>,
        apart: &Apart,
        ports: &[TargetPort],
        but: &[B::Circuit],
    ) -> Option<B::Circuit> {
        let build = &self.0.build;
        let long_lived = build.is_long_lived(ports);
        let now = Instant::now();
        state.tidy(now, |circuit| build.is_open(circuit));
        let fastest = state
            .spares
            .iter()
            .enumerate()
            .filter(|(_, spare)| {
                now - spare.built < SPARE_FOR
                    && (spare.long_lived || !long_lived)
                    && build.is_open(&spare.circuit)
                    && build.allows(&spare.circuit, ports)
                    && is_by_another_exit::<B>(&spare.circuit, but)
            })
            .min_by_key(|(_, spare)| spare.took)
            .map(|(place, _)| place)?;
        let Spare {
            circuit,
            long_lived,
            ..
        } = state.spares.swap_remove(fastest);
        if !state.held.contains_key(apart) && state.held.len() >= MOST_HELD {
            let oldest = state
                .held
                .iter()
                .min_by_key(|(_, held)| held.iter().map(|each| each.since).max())
                .map(|(apart, _)| apart.clone());
            if let Some(oldest) = oldest {
                state.held.remove(&oldest);
            }
        }
        let held = state.held.entry(apart.clone()).or_default();
        // They are in the order they were taken.
        if held.len() >= MOST_OF_ONE {
            held.remove(0);
        }
        held.push(Held {
            circuit: circuit.clone(),
            since: now,
            long_lived,
        });
        Some(circuit)
    }

    /// Takes a spare for `apart`, or has a circuit built, and another once
    /// that is late, up to `last`.
    async fn seek(
        &self,
        apart: &Apart,
        ports: &[TargetPort],
        but: &[B::Circuit],
        last: Instant,
    ) -> Result<B::Circuit, Error> {
        {
            let mut state = locked(&self.0.state);
            // As many as could matter.
            if state.taken.len() >= MOST_SPARES {
                state.taken.pop_front();
            }
            state.taken.push_back(Instant::now());
            if !are_common(ports) {
                state.others.retain(|(others, _)| others != ports);
                if state.others.len() >= OTHERS {
                    state.others.remove(0);
                }
                state.others.push((ports.to_vec(), Instant::now()));
            }
        }
        // What is built becomes a spare even if this caller gives up.
        self.have_looked_after();
        let mut built: Vec<JoinHandle<Result<(), Error>>> = Vec::new();
        let mut failed = None;
        let mut counted_on = None;
        let mut begun = 0;
        let mut late = None;
        loop {
            let mut changed = pin!(self.0.changed.notified());
            changed.as_mut().enable();
            // One that waits for the same may have taken it for both.
            let any = begun >= FOR_ANOTHER_EXIT && built.is_empty();
            if let Some(circuit) = self.held_or_spare(apart, ports, but, any) {
                drop(counted_on);
                self.refill();
                return Ok(circuit);
            }
            let now = Instant::now();
            if now >= last {
                return Err(failed.unwrap_or_else(|| Error::new(ErrorKind::TimedOut)));
            }
            // One being built ahead serves as well, unless another caller
            // already counts on it.
            if counted_on.is_none() && begun == 0 {
                counted_on = CountedOn::on(&self.0, ports);
                if counted_on.is_some() {
                    late = Some(now + self.late());
                }
            } else if counted_on.as_ref().is_some_and(CountedOn::is_vain) {
                counted_on = None;
            }
            let waited_for = built.len() + usize::from(counted_on.is_some());
            let is_late = late.is_some_and(|at| at <= now);
            let is_raced = is_late && waited_for < MOST_RACED && !self.0.build.is_in_doubt();
            if (waited_for == 0 || is_raced)
                && let Some(building) = self.build(ports.to_vec(), Purpose::Asked)
            {
                begun += 1;
                built.push(building);
                late = Some(now + self.late());
            }
            // One wait is enough once there are as many as may be.
            let until = late.filter(|at| *at > now && built.len() < MOST_RACED);
            let until = until.map_or(last, |at| at.min(last));
            let ended = std::future::poll_fn(|cx| {
                if changed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                let ended = built.iter_mut().enumerate().find_map(|(place, building)| {
                    match Pin::new(building).poll(cx) {
                        Poll::Ready(ended) => Some((place, ended)),
                        Poll::Pending => None,
                    }
                });
                ended.map_or(Poll::Pending, |ended| Poll::Ready(Some(ended)))
            });
            let ended = tokio::time::timeout_at(until, ended).await.unwrap_or(None);
            let Some((place, ended)) = ended else {
                continue;
            };
            drop(built.swap_remove(place));
            // One that was built may have gone to another caller, whose own
            // is then on its way.
            if let Ok(Err(error)) = ended {
                if built.is_empty() && counted_on.is_none() {
                    return Err(error);
                }
                failed = Some(error);
            }
        }
    }

    /// Begins to build a circuit that allows `ports`, unless too many are being
    /// built. It becomes a spare, whether or not anyone still waits.
    fn build(
        &self,
        ports: Vec<TargetPort>,
        purpose: Purpose,
    ) -> Option<JoinHandle<Result<(), Error>>> {
        let going = Going::new(&self.0, &mut locked(&self.0.state), &ports, purpose)?;
        Some(self.begin(ports, going))
    }

    /// Builds a circuit that allows `ports`, which `going` counts.
    fn begin(&self, ports: Vec<TargetPort>, going: Going<B>) -> JoinHandle<Result<(), Error>> {
        let weak = Arc::downgrade(&self.0);
        let shared = Arc::clone(&self.0);
        tokio::spawn(async move {
            let began = Instant::now();
            let long_lived = shared.build.is_long_lived(&ports);
            let built = {
                let mut abandoned = pin!(shared.abandoned.notified());
                abandoned.as_mut().enable();
                let mut building = pin!(shared.build.build(ports));
                std::future::poll_fn(|cx| {
                    if abandoned.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    building.as_mut().poll(cx).map(Some)
                })
                .await
            };
            // The caller finds that there is none, and has another built.
            let Some(built) = built else {
                return Ok(());
            };
            let took = began.elapsed();
            shared.counts.circuit(built.is_ok().then_some(took));
            drop(shared);
            let Some(shared) = weak.upgrade() else {
                return Ok(());
            };
            let built = built.map(|circuit| {
                let mut state = locked(&shared.state);
                // One begun before all were let go of may lead over what was
                // left then. Those that callers wait for come on top.
                if state.era == going.era && state.spares.len() < MOST_SPARES + MOST_BUILT {
                    state.spares.push(Spare {
                        circuit,
                        built: Instant::now(),
                        took,
                        long_lived,
                    });
                }
            });
            drop(going);
            shared.changed.notify_waiters();
            built
        })
    }

    /// Has as many spares built as there should be, and looked after.
    fn refill(&self) {
        let common = COMMON.map(TargetPort::ipv4);
        let begun: Vec<_> = {
            let build = &self.0.build;
            if build.is_asleep() {
                return;
            }
            let mut state = locked(&self.0.state);
            let now = Instant::now();
            state.tidy(now, |circuit| build.is_open(circuit));
            state
                .others
                .retain(|(_, at)| now.duration_since(*at) < EXPECTED_FOR);
            // A spare that nothing expected can use only takes up room.
            let State {
                spares,
                others,
                sought,
                ..
            } = &mut *state;
            spares.retain(|spare| {
                let expected = others.iter().map(|(ports, _)| ports);
                let mut expected = expected.chain(sought.iter().map(|each| &each.ports));
                build.is_open(&spare.circuit) && build.allows(&spare.circuit, &common)
                    || expected.any(|ports| build.allows(&spare.circuit, ports))
            });
            let there = |ports: &[TargetPort]| {
                let long_lived = build.is_long_lived(ports);
                let built = state.spares.iter();
                let built = built.filter(|spare| {
                    (spare.long_lived || !long_lived) && build.allows(&spare.circuit, ports)
                });
                let ahead = state.ahead.iter().filter(|others| *others == ports);
                built.count() + ahead.count()
            };
            let others = state.others.iter().map(|(ports, _)| ports);
            let others = others.filter(|ports| there(ports) == 0).cloned();
            let missing = state.wanted(now).saturating_sub(there(&common));
            let missing: Vec<_> = others
                .chain(std::iter::repeat_n(common.to_vec(), missing))
                .collect();
            // Counted under the same lock, or two callers would build the same.
            let begun = missing.into_iter().map_while(|ports| {
                let going = Going::new(&self.0, &mut state, &ports, Purpose::Ahead)?;
                Some((ports, going))
            });
            begun.collect()
        };
        for (ports, going) in begun {
            drop(self.begin(ports, going));
        }
        self.have_looked_after();
    }

    /// Has the spares looked after, unless they are.
    fn have_looked_after(&self) {
        if !std::mem::replace(&mut locked(&self.0.state).looked_after, true) {
            tokio::spawn(look_after(Arc::downgrade(&self.0)));
        }
    }
}

/// Keeps spares ready until no stream is expected any more.
async fn look_after<B: Build>(shared: Weak<Shared<B>>) {
    loop {
        tokio::time::sleep(LOOK_AFTER).await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        {
            let mut state = locked(&shared.state);
            let now = Instant::now();
            state.tidy(now, |circuit| shared.build.is_open(circuit));
            if state.wanted(now) == 0 {
                state.looked_after = false;
                state.spares.clear();
                return;
            }
        }
        Circuits(shared).refill();
    }
}

/// Returns whether every spare allows `ports`.
fn are_common(ports: &[TargetPort]) -> bool {
    ports
        .iter()
        .all(|port| COMMON.map(TargetPort::ipv4).contains(port))
}

/// What a circuit is built for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A caller that waits.
    Asked,
    /// Whoever comes next.
    Ahead,
}

/// A circuit being built, counted until it is done or has failed.
struct Going<B: Build> {
    shared: Weak<Shared<B>>,
    /// The era it was begun in.
    era: u64,
    /// Its ports, if no caller asked for it.
    ahead: Option<Vec<TargetPort>>,
}

impl<B: Build> Going<B> {
    fn new(
        shared: &Arc<Shared<B>>,
        state: &mut State<B::Circuit>,
        ports: &[TargetPort],
        purpose: Purpose,
    ) -> Option<Self> {
        if state.building >= MOST_BUILT {
            return None;
        }
        state.building += 1;
        let ahead = (purpose == Purpose::Ahead).then(|| ports.to_vec());
        state.ahead.extend(ahead.clone());
        Some(Self {
            shared: Arc::downgrade(shared),
            era: state.era,
            ahead,
        })
    }
}

impl<B: Build> Drop for Going<B> {
    fn drop(&mut self) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let mut state = locked(&shared.state);
        state.building = state.building.saturating_sub(1);
        let place = self
            .ahead
            .as_ref()
            .and_then(|ports| state.ahead.iter().position(|ahead| ahead == ports));
        if let Some(place) = place {
            state.ahead.swap_remove(place);
        }
        drop(state);
        shared.changed.notify_waiters();
    }
}

/// A caller that waits for a circuit being built ahead.
struct CountedOn<'a, B: Build> {
    shared: &'a Shared<B>,
    ports: Vec<TargetPort>,
}

impl<C> State<C> {
    /// Returns how many being built ahead suit `ports`, and how many callers
    /// count on one of those.
    fn ahead_for(&self, ports: &[TargetPort]) -> (usize, usize) {
        let suits =
            |ahead: &Vec<TargetPort>, ports: &[_]| ports.iter().all(|port| ahead.contains(port));
        let mut ahead = self.ahead.clone();
        ahead.retain(|each| suits(each, ports));
        let counting = self.counted_on.iter();
        let counting = counting.filter(|other| ahead.iter().any(|each| suits(each, other)));
        (ahead.len(), counting.count())
    }
}

impl<'a, B: Build> CountedOn<'a, B> {
    /// Counts on one, if one suits `ports` that no other caller counts on.
    fn on(shared: &'a Shared<B>, ports: &[TargetPort]) -> Option<Self> {
        let mut state = locked(&shared.state);
        let (ahead, counting) = state.ahead_for(ports);
        if counting >= ahead {
            return None;
        }
        state.counted_on.push(ports.to_vec());
        Some(Self {
            shared,
            ports: ports.to_vec(),
        })
    }

    /// Returns whether fewer are left than callers that count on them.
    fn is_vain(&self) -> bool {
        let (ahead, counting) = locked(&self.shared.state).ahead_for(&self.ports);
        ahead == 0 || counting > ahead
    }
}

impl<B: Build> Drop for CountedOn<'_, B> {
    fn drop(&mut self) {
        let mut state = locked(&self.shared.state);
        let place = state.counted_on.iter().position(|each| *each == self.ports);
        if let Some(place) = place {
            state.counted_on.swap_remove(place);
        }
    }
}

/// A key's place among those a circuit is sought for.
struct Sought<'a, B: Build> {
    shared: &'a Shared<B>,
    failed: &'a Arc<OnceLock<Why>>,
}

impl<B: Build> Drop for Sought<'_, B> {
    fn drop(&mut self) {
        let mut state = locked(&self.shared.state);
        state
            .sought
            .retain(|each| !Arc::ptr_eq(&each.failed, self.failed));
        drop(state);
        // Those that waited for it take its circuit, or seek one themselves.
        self.shared.changed.notify_waiters();
    }
}

/// Returns whether `circuit` leaves through another exit relay than each of
/// `but`, as far as is known.
fn is_by_another_exit<B: Build>(circuit: &B::Circuit, but: &[B::Circuit]) -> bool {
    !but.iter().any(|other| B::is_same_exit(circuit, other))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::metrics::StreamKind;

    /// Builds circuits that are numbers, each in the time it is given.
    #[derive(Default)]
    struct Numbers {
        /// How long each takes, and whether it fails; a second each past the
        /// end.
        takes: Vec<(u64, bool)>,
        begun: AtomicUsize,
        /// The ports each was asked for.
        asked: Mutex<Vec<Vec<TargetPort>>>,
        /// The ports each allows.
        ports: Mutex<Vec<Vec<TargetPort>>>,
        closed: Mutex<Vec<usize>>,
        asleep: AtomicBool,
        in_doubt: AtomicBool,
    }

    impl Build for Arc<Numbers> {
        type Circuit = usize;

        async fn build(&self, ports: Vec<TargetPort>) -> Result<usize, Error> {
            let number = self.begun.fetch_add(1, Ordering::SeqCst);
            locked(&self.asked).push(ports.clone());
            let ports = if ports.is_empty() {
                COMMON.map(TargetPort::ipv4).to_vec()
            } else {
                ports
            };
            locked(&self.ports).push(ports);
            let (takes, fails) = self.takes.get(number).copied().unwrap_or((1000, false));
            tokio::time::sleep(Duration::from_millis(takes)).await;
            if fails {
                return Err(Error::no_exit());
            }
            Ok(number)
        }

        fn is_same(one: &usize, other: &usize) -> bool {
            one == other
        }

        fn is_same_exit(one: &usize, other: &usize) -> bool {
            // The first hundred have an exit relay each. The next share theirs
            // with one other, and all from a thousand on have the same.
            let exit = |circuit: &usize| match *circuit {
                0..100 => *circuit,
                100..1000 => 100 + circuit / 2,
                _ => 1000,
            };
            exit(one) == exit(other)
        }

        fn is_open(&self, circuit: &usize) -> bool {
            !locked(&self.closed).contains(circuit)
        }

        fn allows(&self, circuit: &usize, ports: &[TargetPort]) -> bool {
            let all = locked(&self.ports);
            ports.iter().all(|port| all[*circuit].contains(port))
        }

        fn is_long_lived(&self, ports: &[TargetPort]) -> bool {
            ports.contains(&TargetPort::ipv4(22))
        }

        fn is_asleep(&self) -> bool {
            self.asleep.load(Ordering::SeqCst)
        }

        fn is_in_doubt(&self) -> bool {
            self.in_doubt.load(Ordering::SeqCst)
        }
    }

    fn circuits(takes: &[(u64, bool)]) -> (Circuits<Arc<Numbers>>, Arc<Numbers>) {
        let numbers = Arc::new(Numbers {
            takes: takes.to_vec(),
            ..Numbers::default()
        });
        (Circuits::new(Arc::clone(&numbers), Arc::default()), numbers)
    }

    fn apart(key: &str) -> Apart {
        Apart {
            renewed: 0,
            key: key.into(),
            attempt: 0,
        }
    }

    async fn free() -> Result<(), Error> {
        Ok(())
    }

    fn web() -> &'static [TargetPort] {
        static WEB: OnceLock<[TargetPort; 1]> = OnceLock::new();
        WEB.get_or_init(|| [TargetPort::ipv4(443)])
    }

    async fn settled() {
        tokio::time::sleep(Duration::from_secs(8)).await;
    }

    /// Those that wait have others built at once, not after the ones they have
    /// been waiting for.
    #[tokio::test(start_paused = true)]
    async fn what_is_being_built_is_abandoned_with_the_rest() {
        let hopeless = [(600_000, false); 3];
        let (circuits, numbers) = circuits(&hopeless);
        let waiting = tokio::spawn({
            let circuits = Circuits(Arc::clone(&circuits.0));
            async move { circuits.get(&apart("a"), web(), &[]).await }
        });
        settled().await;
        assert!(!waiting.is_finished());
        // The rest are as good as those that came to nothing.
        numbers.begun.fetch_max(hopeless.len(), Ordering::SeqCst);
        locked(&numbers.ports).resize(hopeless.len(), Vec::new());
        let began = Instant::now();
        circuits.leave_all();
        assert!(waiting.await.unwrap().unwrap() >= hopeless.len());
        assert_eq!(began.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_keeps_its_circuit_and_shares_it_with_no_other() {
        let (circuits, _) = circuits(&[]);
        let first = circuits.get(&apart("a"), web(), &[]).await.unwrap();
        settled().await;
        assert_eq!(circuits.get(&apart("a"), web(), &[]).await.unwrap(), first);
        let mut all = vec![first];
        for key in 0..50 {
            all.push(
                circuits
                    .get(&apart(&key.to_string()), web(), &[])
                    .await
                    .unwrap(),
            );
        }
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 51);
        // After its time it takes another.
        tokio::time::sleep(USED_FOR).await;
        assert_ne!(circuits.get(&apart("a"), web(), &[]).await.unwrap(), first);
    }

    #[tokio::test(start_paused = true)]
    async fn streams_of_one_key_asked_for_at_once_share_a_circuit() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let (one, two) = tokio::join!(circuits.get(&a, web(), &[]), circuits.get(&a, web(), &[]));
        assert_eq!(one.unwrap(), two.unwrap());
        assert_eq!(locked(&circuits.0.state).held[&a].len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_waits_takes_no_second_circuit() {
        // Both of those built at once are ready together.
        let (circuits, _) = circuits(&[(9000, false), (9000 - 2500, false)]);
        let a = apart("a");
        let mut callers = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let (circuits, a) = (circuits.clone(), a.clone());
            callers.spawn(async move { circuits.get(&a, web(), &[]).await.unwrap() });
        }
        callers.join_all().await;
        assert_eq!(locked(&circuits.0.state).held[&a].len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn streams_of_one_key_asked_for_at_once_fail_together() {
        let (circuits, numbers) = circuits(&[(60_000, true); 40]);
        numbers.in_doubt.store(true, Ordering::SeqCst);
        numbers.asleep.store(true, Ordering::SeqCst);
        let mut callers = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let circuits = circuits.clone();
            callers.spawn(async move { circuits.get(&apart("a"), web(), &[]).await });
        }
        let began = Instant::now();
        while let Some(got) = callers.join_next().await {
            assert!(got.unwrap().is_err());
        }
        assert!(began.elapsed() < Duration::from_secs(61));
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 1);
    }

    /// Each fails while the next is under way, so none is ever the last.
    #[tokio::test(start_paused = true)]
    async fn a_caller_gives_up_though_another_is_always_being_built() {
        let (circuits, numbers) = circuits(&[(12_000, true); 100]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let began = Instant::now();
        let error = circuits.get(&apart("a"), web(), &[]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NoPath);
        assert_eq!(began.elapsed(), SOUGHT_FOR);
        assert_eq!(locked(&circuits.0.state).sought.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_waited_for_another_learns_that_no_exit_fits() {
        let (circuits, numbers) = circuits(&[(1000, true)]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let a = apart("a");
        let one = circuits.get(&a, &[], &[]);
        let other = circuits.get(&a, &[], &[]);
        let (one, other) = crate::combinators::both(one, other).await;
        assert!(one.unwrap_err().is_no_exit() && other.unwrap_err().is_no_exit());
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 1);
        assert!(!Error::new(ErrorKind::NoPath).is_no_exit());
    }

    #[tokio::test(start_paused = true)]
    async fn the_keys_that_circuits_are_sought_for_are_bounded() {
        let (circuits, _) = circuits(&[]);
        let seeking = |number: usize| Seeking {
            apart: apart(&number.to_string()),
            ports: Vec::new(),
            failed: Arc::default(),
        };
        locked(&circuits.0.state).sought = (0..MOST_SOUGHT).map(seeking).collect();
        let error = circuits.get(&apart("a"), web(), &[]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Failed);
        locked(&circuits.0.state).sought.pop();
        assert!(circuits.get(&apart("a"), web(), &[]).await.is_ok());
    }

    /// Fewer relays allow what the other asked for.
    #[tokio::test(start_paused = true)]
    async fn a_caller_that_asks_for_less_does_not_fail_with_the_other() {
        let (circuits, numbers) = circuits(&[(1000, true)]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let more = [TargetPort::ipv4(443), TargetPort::ipv4(6000)];
        let a = apart("a");
        let (one, two) = tokio::join!(circuits.get(&a, &more, &[]), circuits.get(&a, web(), &[]));
        assert!(one.is_err());
        assert!(two.is_ok());
    }

    /// A circuit that was built as all were let go of comes too late.
    #[tokio::test(start_paused = true)]
    async fn none_from_before_is_taken_in_once_all_are_let_go_of() {
        let (circuits, _) = circuits(&[]);
        let ports = web().to_vec();
        let going = Going::new(
            &circuits.0,
            &mut locked(&circuits.0.state),
            &ports,
            Purpose::Asked,
        );
        circuits.leave_all();
        let built = circuits.begin(ports, going.unwrap());
        built.await.unwrap().unwrap();
        let state = locked(&circuits.0.state);
        assert!(state.spares.is_empty() && state.building == 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_spare_that_nobody_waited_for_goes_in_the_end() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let gave_up = tokio::time::timeout(LATE / 10, circuits.get(&a, web(), &[]));
        assert!(gave_up.await.is_err());
        settled().await;
        assert!(circuits.count().0 > 0);
        tokio::time::sleep(EXPECTED_FOR + 2 * LOOK_AFTER).await;
        assert!(locked(&circuits.0.state).spares.is_empty());
    }

    /// Whoever sought it first may be polled no more.
    #[tokio::test(start_paused = true)]
    async fn a_caller_set_aside_holds_up_no_other() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let mut aside = pin!(circuits.get(&a, web(), &[]));
        let polled = std::future::poll_fn(|cx| Poll::Ready(aside.as_mut().poll(cx).is_ready()));
        assert!(!polled.await);
        let other = circuits.get(&a, web(), &[]);
        let other = tokio::time::timeout(Duration::from_secs(5), other).await;
        assert_eq!(other.unwrap().unwrap(), aside.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_holds_only_so_many_circuits() {
        let (circuits, _) = circuits(&[]);
        for port in 1000..1100 {
            let ports = [TargetPort::ipv4(port)];
            circuits.get(&apart("a"), &ports, &[]).await.unwrap();
        }
        let state = locked(&circuits.0.state);
        assert_eq!(state.held[&apart("a")].len(), MOST_OF_ONE);
    }

    #[tokio::test(start_paused = true)]
    async fn none_is_raced_over_a_connection_in_doubt() {
        let (circuits, numbers) = circuits(&[(20_000, false)]);
        numbers.asleep.store(true, Ordering::SeqCst);
        numbers.in_doubt.store(true, Ordering::SeqCst);
        circuits.get(&apart("a"), web(), &[]).await.unwrap();
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_circuit_for_a_lookup_serves_the_next_stream_too() {
        let (circuits, numbers) = circuits(&[]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let a = apart("a");
        let looked_up = circuits.get(&a, &[], &[]).await.unwrap();
        // The port is left to what builds it, which can do without.
        assert_eq!(*locked(&numbers.asked), [[]]);
        assert_eq!(circuits.get(&a, web(), &[]).await.unwrap(), looked_up);
    }

    #[tokio::test(start_paused = true)]
    async fn a_spare_is_there_at_once_and_replaced() {
        let (circuits, numbers) = circuits(&[]);
        circuits.expect();
        settled().await;
        assert_eq!(numbers.begun.load(Ordering::SeqCst), FEWEST_SPARES);
        let began = Instant::now();
        circuits.get(&apart("a"), web(), &[]).await.unwrap();
        circuits.get(&apart("b"), web(), &[]).await.unwrap();
        assert_eq!(began.elapsed(), Duration::ZERO);
        settled().await;
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 2 * FEWEST_SPARES);
    }

    #[tokio::test(start_paused = true)]
    async fn many_streams_have_more_spares_built_up_to_a_limit() {
        let (circuits, _) = circuits(&[]);
        for key in 0..100 {
            circuits
                .get(&apart(&key.to_string()), web(), &[])
                .await
                .unwrap();
        }
        settled().await;
        assert_eq!(locked(&circuits.0.state).spares.len(), MOST_SPARES);
        // They go once nothing is asked for.
        tokio::time::sleep(EXPECTED_FOR + 2 * LOOK_AFTER).await;
        let state = locked(&circuits.0.state);
        assert!(state.spares.is_empty() && !state.looked_after);
    }

    #[tokio::test(start_paused = true)]
    async fn none_is_built_ahead_while_the_client_sleeps() {
        let (circuits, numbers) = circuits(&[]);
        numbers.asleep.store(true, Ordering::SeqCst);
        circuits.expect();
        circuits.get(&apart("a"), web(), &[]).await.unwrap();
        settled().await;
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_circuit_is_raced_and_the_second_is_a_spare() {
        let (circuits, numbers) = circuits(&[(30_000, false), (500, false)]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let began = Instant::now();
        assert_eq!(circuits.get(&apart("a"), web(), &[]).await.unwrap(), 1);
        assert_eq!(began.elapsed(), LATE + Duration::from_millis(500));
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 2);
        assert_eq!(circuits.get(&apart("b"), web(), &[]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_fastest_spare_goes_first() {
        let (circuits, numbers) = circuits(&[(900, false), (300, false)]);
        circuits.expect();
        settled().await;
        numbers.asleep.store(true, Ordering::SeqCst);
        assert_eq!(circuits.get(&apart("a"), web(), &[]).await.unwrap(), 1);
        assert_eq!(circuits.get(&apart("b"), web(), &[]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_fails_only_once_all_it_had_built_failed() {
        let (circuits, numbers) = circuits(&[(4000, true), (3000, true), (10, true), (10, true)]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let began = Instant::now();
        let error = circuits.get(&apart("a"), web(), &[]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NoPath);
        // The second began once the first was late.
        assert_eq!(began.elapsed(), LATE + Duration::from_secs(3));
        // Nothing is left behind, and the key can be asked for again.
        assert_eq!(locked(&circuits.0.state).sought.len(), 0);
        assert!(circuits.get(&apart("a"), web(), &[]).await.is_err());
        assert!(circuits.get(&apart("a"), web(), &[]).await.is_ok());
    }

    /// The caller seeks one itself, though it counted on another at first.
    #[tokio::test(start_paused = true)]
    async fn a_failure_ahead_fails_no_caller() {
        let (circuits, _) = circuits(&[(500, true), (500, true)]);
        circuits.expect();
        circuits.get(&apart("a"), web(), &[]).await.unwrap();
        assert_eq!(locked(&circuits.0.state).counted_on.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_caller_that_gave_up_asked_for_serves_the_next() {
        let (circuits, numbers) = circuits(&[]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let web = web();
        let a = apart("a");
        let gave_up = tokio::time::timeout(Duration::from_millis(500), circuits.get(&a, web, &[]));
        assert!(gave_up.await.is_err());
        settled().await;
        let began = Instant::now();
        assert_eq!(circuits.get(&apart("b"), web, &[]).await.unwrap(), 0);
        assert_eq!(began.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_circuit_that_is_closed_or_left_is_not_given_out() {
        let (circuits, numbers) = circuits(&[]);
        let a = apart("a");
        let first = circuits.get(&a, web(), &[]).await.unwrap();
        circuits.leave(&a, |circuit| *circuit == first);
        let second = circuits.get(&a, web(), &[]).await.unwrap();
        assert_ne!(first, second);
        locked(&numbers.closed).push(second);
        let third = circuits.get(&a, web(), &[]).await.unwrap();
        assert!(third != first && third != second);
        circuits.renew();
        assert_ne!(circuits.get(&a, web(), &[]).await.unwrap(), third);
    }

    /// Tor picks relays that stay up for such a stream.
    #[tokio::test(start_paused = true)]
    async fn a_long_lived_stream_takes_no_ordinary_spare() {
        let (circuits, numbers) = circuits(&[]);
        circuits.expect();
        settled().await;
        numbers.asleep.store(true, Ordering::SeqCst);
        let long = [TargetPort::ipv4(22)];
        let circuit = circuits.get(&apart("a"), &long, &[]).await.unwrap();
        assert_eq!(circuit, FEWEST_SPARES);
        // Nor one of its own key's.
        let web = circuits.get(&apart("b"), web(), &[]).await.unwrap();
        locked(&numbers.ports)[web].extend(long);
        assert_ne!(circuits.get(&apart("b"), &long, &[]).await.unwrap(), web);
    }

    #[tokio::test(start_paused = true)]
    async fn the_demand_is_that_of_the_last_streams() {
        let (circuits, _) = circuits(&[]);
        for key in 0..3 * MOST_SPARES {
            let key = apart(&key.to_string());
            circuits.get(&key, web(), &[]).await.unwrap();
            tokio::time::sleep(DEMAND_OVER / 20).await;
        }
        let state = locked(&circuits.0.state);
        assert_eq!(state.wanted(Instant::now()), MOST_SPARES);
    }

    #[tokio::test(start_paused = true)]
    async fn the_circuits_held_and_built_are_bounded() {
        let (circuits, numbers) = circuits(&[]);
        let mut callers = tokio::task::JoinSet::new();
        for key in 0..4 * MOST_BUILT {
            let circuits = circuits.clone();
            let apart = apart(&key.to_string());
            callers.spawn(async move { circuits.get(&apart, web(), &[]).await.map(drop) });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(numbers.begun.load(Ordering::SeqCst), MOST_BUILT);
        while let Some(done) = callers.join_next().await {
            done.unwrap().unwrap();
        }
        // The key that got its circuit longest ago makes room.
        for key in 0..MOST_HELD - 4 * MOST_BUILT {
            tokio::time::advance(Duration::from_millis(1)).await;
            let held = Held {
                circuit: 0,
                since: Instant::now(),
                long_lived: false,
            };
            let key = apart(&format!("more {key}"));
            locked(&circuits.0.state).held.insert(key, vec![held]);
        }
        circuits.get(&apart("last"), web(), &[]).await.unwrap();
        let state = locked(&circuits.0.state);
        assert_eq!(state.held.len(), MOST_HELD);
        assert!(state.held.contains_key(&apart("more 0")));
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_is_waited_for_as_long_as_the_last_ones_took() {
        let (circuits, _) = circuits(&[]);
        assert_eq!(circuits.unanswered(), UNANSWERED);
        for (took, waited) in [(100, 2000), (900, 2700), (4000, 5000)] {
            for _ in 0..32 {
                let opening = async {
                    tokio::time::sleep(Duration::from_millis(took)).await;
                    Ok::<_, ()>(())
                };
                let exit = StreamKind::Exit { early: false };
                circuits.0.counts.stream(exit, opening).await.unwrap();
            }
            // An onion service that takes long says nothing of exit relays.
            for _ in 0..32 {
                let opening = async {
                    tokio::time::sleep(Duration::from_secs(12)).await;
                    Ok::<_, ()>(())
                };
                let onion = circuits.0.counts.stream(StreamKind::Onion, opening);
                onion.await.unwrap();
            }
            let within = circuits.unanswered().as_millis().abs_diff(waited);
            assert!(within < 20, "{within} ms from {waited}");
        }
    }

    fn fails(kind: ErrorKind, fault: Fault) -> Failure {
        Failure {
            error: Error::new(kind),
            fault,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_an_exit_fails_goes_on_by_another_which_is_kept() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let bad = circuits.get(&a, web(), &[]).await.unwrap();
        let attempt = |circuit| async move {
            if circuit == bad {
                return Err(fails(ErrorKind::Failed, Fault::Exit));
            }
            Ok(circuit)
        };
        let good = circuits.on_one(&a, web(), free, attempt).await.unwrap();
        assert_ne!(good, bad);
        assert_eq!(circuits.get(&a, web(), &[]).await.unwrap(), good);
    }

    #[tokio::test(start_paused = true)]
    async fn another_try_leaves_through_another_exit_relay_if_one_is_found() {
        let (circuits, numbers) = circuits(&[]);
        numbers.begun.store(100, Ordering::SeqCst);
        locked(&numbers.ports).resize(100, Vec::new());
        let a = apart("a");
        let mut tried = vec![circuits.get(&a, web(), &[]).await.unwrap()];
        for _ in 0..3 {
            let next = circuits.get(&a, web(), &tried).await.unwrap();
            let same = |other: &usize| *other / 2 == next / 2;
            assert!(!tried.iter().any(same), "{next} after {tried:?}");
            tried.push(next);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn another_try_takes_the_same_exit_relay_if_there_is_no_other() {
        let (circuits, numbers) = circuits(&[]);
        numbers.begun.store(1000, Ordering::SeqCst);
        locked(&numbers.ports).resize(1000, Vec::new());
        let a = apart("a");
        let first = circuits.get(&a, web(), &[]).await.unwrap();
        let began = Instant::now();
        let next = circuits.get(&a, web(), &[first]).await.unwrap();
        assert_ne!(next, first);
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    /// The destination fails it then, and no circuit is let go for that, nor
    /// another built for the next stream.
    #[tokio::test(start_paused = true)]
    async fn a_stream_that_fails_everywhere_costs_no_more_than_its_tries() {
        let (circuits, numbers) = circuits(&[]);
        numbers.asleep.store(true, Ordering::SeqCst);
        let a = apart("a");
        for _ in 0..3 {
            let tries = AtomicUsize::new(0);
            let failed = circuits.on_one(&a, web(), free, |_| async {
                tries.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(fails(ErrorKind::Failed, Fault::Exit))
            });
            assert_eq!(failed.await.unwrap_err().error.kind(), ErrorKind::Failed);
            assert_eq!(tries.load(Ordering::SeqCst), TRIES);
        }
        assert_eq!(numbers.begun.load(Ordering::SeqCst), TRIES);
        // A destination that refuses would refuse elsewhere too.
        let refused = circuits.on_one(&a, web(), free, |_| async {
            Err::<(), _>(fails(ErrorKind::ConnectionRefused, Fault::Destination))
        });
        let refused = refused.await.unwrap_err();
        assert_eq!(refused.error.kind(), ErrorKind::ConnectionRefused);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_without_an_answer_is_tried_beside_and_the_first_answer_counts() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let slow = circuits.get(&a, web(), &[]).await.unwrap();
        settled().await;
        let takes = |first, second| {
            move |circuit| async move {
                let takes = if circuit == slow { first } else { second };
                tokio::time::sleep(Duration::from_secs(takes)).await;
                Ok::<_, Failure>(circuit)
            }
        };
        let began = Instant::now();
        // The first may yet be the one that answers, and is then kept.
        let answered = circuits.on_one(&a, web(), free, takes(6, 3)).await.unwrap();
        assert_eq!((answered, began.elapsed().as_secs()), (slow, 6));
        let began = Instant::now();
        let answered = circuits
            .on_one(&a, web(), free, takes(60, 1))
            .await
            .unwrap();
        assert_ne!(answered, slow);
        assert_eq!(began.elapsed(), UNANSWERED + Duration::from_secs(1));
        assert_eq!(circuits.get(&a, web(), &[]).await.unwrap(), answered);
    }

    /// As when the first relay goes silent: every try is on a circuit through
    /// it, and all go at once when its connection is cut.
    #[tokio::test(start_paused = true)]
    async fn a_stream_whose_circuits_go_away_is_tried_on_the_next() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let cut = Instant::now() + Duration::from_secs(18);
        let opened = circuits.on_one(&a, web(), free, |_| async move {
            if Instant::now() < cut {
                tokio::time::sleep_until(cut).await;
                return Err(fails(ErrorKind::Failed, Fault::Lost));
            }
            Ok(())
        });
        assert!(opened.await.is_ok());
        assert!(cut.elapsed() < LATEST_LATE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_whose_circuits_all_go_away_ends() {
        let (circuits, _) = circuits(&[]);
        let tries = AtomicUsize::new(0);
        let a = apart("a");
        let failed = circuits.on_one(&a, web(), free, |_| async {
            tries.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(fails(ErrorKind::Failed, Fault::Lost))
        });
        assert!(failed.await.is_err());
        assert_eq!(tries.load(Ordering::SeqCst), MOST_TRIES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_never_has_an_answer_ends() {
        let (circuits, _) = circuits(&[]);
        let a = apart("a");
        let began = Instant::now();
        let failed = circuits.on_one(&a, web(), free, |_| async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Err::<(), _>(fails(ErrorKind::TimedOut, Fault::Exit))
        });
        assert!(failed.await.is_err());
        assert!(began.elapsed() < Duration::from_secs(30));
    }

    /// A port that is asked for once is likely to be asked for again.
    #[tokio::test(start_paused = true)]
    async fn a_spare_is_kept_for_other_ports_asked_for() {
        let (circuits, numbers) = circuits(&[]);
        let mail = [TargetPort::ipv4(993)];
        circuits.get(&apart("a"), &mail, &[]).await.unwrap();
        settled().await;
        assert_eq!(numbers.begun.load(Ordering::SeqCst), 1 + 1 + FEWEST_SPARES);
        for port in 1000..1100 {
            let ports = [TargetPort::ipv4(port)];
            circuits.get(&apart("a"), &ports, &[]).await.unwrap();
        }
        settled().await;
        let state = locked(&circuits.0.state);
        assert_eq!(state.others.len(), OTHERS);
        assert!(state.spares.len() <= MOST_SPARES + 2 * OTHERS);
    }
}

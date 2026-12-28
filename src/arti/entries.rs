//! How the client finds a relay to enter the Tor network by once it has
//! none: by few relays, and soon.
//!
//! Each relay a client connects to learns the user's address, so a client
//! keeps to a few. When the ones Arti prefers have all failed, though, it
//! gives every circuit it is building another relay, and an application with
//! many isolated circuits would contact dozens at once. Arti also leaves a
//! relay alone for half a minute or more once it has failed, though only the
//! network was gone.
//!
//! So while no relay is known to work, only a few streams go ahead, as
//! scouts, and the others wait for one of them. While there is no network,
//! none does: a relay the client has entered by before is tried until it is
//! reached. Circuits that Arti builds of itself are held to a number of new
//! relays, which is the limit whatever else happens.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::combinators::both;
use crate::direct::ConnectRelay;

/// How many new relays may be on trial, or have answered lately, at a time:
/// as many as Tor clients prefer to begin with.
const MOST_NEW: usize = 3;

/// How long a new relay that answered counts against [`MOST_NEW`]. Arti
/// passes a relay over until its first circuit through it is built, so
/// without this each answer would make room for the next relay.
const LATELY: Duration = Duration::from_secs(60);

/// How long a connection still waits once a new relay has answered, for that
/// relay's first circuit. It then fails, and Arti takes the relay that works
/// when it tries again.
const GRACE: Duration = Duration::from_secs(1);

/// How many streams go ahead at a time while no relay is known to work.
const MOST_SCOUTS: usize = 3;

/// How long a stream waits for a relay that works.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long until a relay is tried again while there is no network, and how
/// long one trial may take.
const AGAIN: Duration = Duration::from_millis(250);
const TRIAL: Duration = Duration::from_secs(3);

/// How often the relays are tried again while none answers and no stream is
/// asked for.
const LOOK_AGAIN: Duration = Duration::from_secs(10);

/// How long a relay that went silent is left alone, once another answers.
const LEFT_ALONE: Duration = Duration::from_secs(30);

/// How long a silent connection has at most to answer again once its relay
/// does. It has as long as the silence lasted: the system doubles the pause
/// each time it sends again, so its next try comes within that.
const TO_ANSWER: Duration = Duration::from_secs(10);

/// How many relays that answered are remembered before they are forgotten.
const MOST_KNOWN: usize = 1024;

/// The relays that a client has entered by, and those it is trying.
#[derive(Clone, Default)]
pub(super) struct Entries(Arc<Shared>);

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Woken when any of it changes in a way that something waits for.
    changed: Notify,
}

#[derive(Default)]
struct State {
    limited: bool,
    /// How many connections to relays that answered are open.
    open: usize,
    /// Whether a circuit was built since there last was no such connection.
    works: bool,
    network: Network,
    scouts: usize,
    /// How many connections are in doubt, their relays being silent.
    doubted: usize,
    /// The relays that went silent, and until when each is left alone.
    left_alone: HashMap<SocketAddr, Instant>,
    /// Whether no relay answers, neither one that went silent nor another that
    /// was tried since.
    unanswered: bool,
    /// When the relays were last tried for that.
    looked_again: Option<Instant>,
    /// The number of the next turn.
    next: u64,
    /// The relays that have answered.
    known: HashSet<SocketAddr>,
    /// The new relays on trial, by turn, and when each answered, if it has.
    new: HashMap<u64, Option<Instant>>,
}

/// Whether there is a network, as the last connection to a relay found.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Network {
    #[default]
    There,
    Gone,
    /// Gone, and one stream is trying the relays.
    Tried,
}

impl State {
    /// Takes a turn for a new relay, if one is left.
    fn take(&mut self) -> Option<u64> {
        self.new
            .retain(|_, answered| answered.is_none_or(|at| at.elapsed() < LATELY));
        if self.new.len() >= MOST_NEW {
            return None;
        }
        let number = self.next;
        self.next += 1;
        self.new.insert(number, None);
        Some(number)
    }

    fn know(&mut self, relay: SocketAddr) {
        if self.known.len() >= MOST_KNOWN {
            self.known.clear();
        }
        self.known.insert(relay);
    }
}

impl Entries {
    /// Limits the new relays from here on. A client that starts asks several
    /// for the network's directory, and is not limited.
    pub(super) fn limit(&self) {
        let mut state = crate::locked(&self.0.state);
        state.limited = true;
        state.works = state.open > 0;
    }

    /// Waits until a stream may ask for a circuit.
    ///
    /// # Errors
    ///
    /// Fails if no relay was found in [`PATIENCE`].
    pub(super) async fn enter(&self, connect: &dyn ConnectRelay) -> std::io::Result<Enter> {
        tokio::time::timeout(PATIENCE, async {
            loop {
                let mut changed = pin!(self.0.changed.notified());
                changed.as_mut().enable();
                match self.next() {
                    Next::Enter(enter) => return enter,
                    Next::Try(trying, relays) => trying.until_reached(connect, &relays).await,
                    Next::Wait => changed.await,
                }
            }
        })
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut.into())
    }

    /// Returns whether a circuit may be asked for freely.
    pub(super) fn work(&self) -> bool {
        let state = crate::locked(&self.0.state);
        state.doubted == 0 && (!state.limited || state.works)
    }

    /// Returns what a stream that asks for a circuit does next.
    fn next(&self) -> Next {
        let mut state = crate::locked(&self.0.state);
        // Arti would put a new circuit on a connection in doubt.
        if state.doubted > 0 {
            return Next::Wait;
        }
        if !state.limited || state.works {
            return Next::Enter(Enter::Freely);
        }
        if state.network == Network::Tried {
            return Next::Wait;
        }
        if state.network == Network::Gone && !state.known.is_empty() {
            state.network = Network::Tried;
            let relays = state.known.iter().copied().take(MOST_NEW).collect();
            return Next::Try(Trying(self.clone()), relays);
        }
        if state.scouts >= MOST_SCOUTS {
            return Next::Wait;
        }
        state.scouts += 1;
        Next::Enter(Enter::First(Scout(self.clone())))
    }

    /// Notes how a connection to a relay went, and returns whether it is to be
    /// tried again at once: it failed for want of a network, and the relay
    /// has answered before.
    pub(super) fn went<T>(&self, relay: SocketAddr, connected: &std::io::Result<T>) -> bool {
        let mut state = crate::locked(&self.0.state);
        let no_network = connected.as_ref().is_err_and(is_no_network);
        let was = state.network;
        state.network = match was {
            _ if !no_network => Network::There,
            Network::There => Network::Gone,
            Network::Gone | Network::Tried => was,
        };
        if connected.is_ok() {
            state.unanswered = false;
        }
        let changed = state.network != was;
        let again = no_network && state.limited && !state.works && state.known.contains(&relay);
        drop(state);
        if changed {
            self.0.changed.notify_waiters();
        }
        again
    }

    /// Notes that the bridge at `bridge` takes connections.
    pub(super) fn knows(&self, bridge: SocketAddr) {
        let mut state = crate::locked(&self.0.state);
        state.know(bridge);
        state.unanswered = false;
    }

    /// Notes that a relay answers again on a connection that was silent.
    pub(super) fn answers(&self) {
        crate::locked(&self.0.state).unanswered = false;
    }

    /// Returns whether no relay answers, though the system may see a network.
    pub(super) fn unanswered(&self) -> bool {
        crate::locked(&self.0.state).unanswered
    }

    /// Returns whether a connection is in doubt, or no relay answers.
    pub(super) fn stalled(&self) -> bool {
        let state = crate::locked(&self.0.state);
        state.doubted > 0 || state.unanswered
    }

    /// Fails if `relay` went silent a short while ago, so that Arti goes to
    /// the next one at once.
    pub(super) fn check(&self, relay: SocketAddr) -> std::io::Result<()> {
        let mut state = crate::locked(&self.0.state);
        let now = Instant::now();
        state.left_alone.retain(|_, until| *until > now);
        if state.left_alone.contains_key(&relay) {
            return Err(std::io::Error::other("the relay went silent"));
        }
        Ok(())
    }

    /// Finds out what became of a silent connection to `relay`, while streams
    /// wait. Returns once the connection is to be cut: the relay answers a new
    /// one but not this, or it answers none and another relay does. While none
    /// answers, the network is gone, and the connection may outlast that, for
    /// up to [`PATIENCE`].
    ///
    /// Dropped when the connection answers again or ends. `silent` says how
    /// long it has been silent.
    pub(super) async fn doubt(
        &self,
        relay: SocketAddr,
        silent: Duration,
        connect: Arc<dyn ConnectRelay>,
    ) {
        self.doubt_by(relay, silent, |relays| {
            let connect = Arc::clone(&connect);
            async move { reached(&*connect, &relays).await }
        })
        .await;
    }

    /// Does as [`Entries::doubt`], with `reached` saying whether any of the
    /// relays it is given takes a connection.
    async fn doubt_by<F: Future<Output = bool>>(
        &self,
        relay: SocketAddr,
        silent: Duration,
        reached: impl Fn(Vec<SocketAddr>) -> F,
    ) {
        let _doubted = Doubted::new(self);
        let began = Instant::now();
        while began.elapsed() < PATIENCE {
            let others: Vec<SocketAddr> = {
                let state = crate::locked(&self.0.state);
                let known = state.known.iter().copied();
                known
                    .filter(|other| *other != relay)
                    .take(MOST_NEW)
                    .collect()
            };
            // The others have as long as the relay itself.
            let (same, other) = both(reached(vec![relay]), reached(others)).await;
            {
                let mut state = crate::locked(&self.0.state);
                state.unanswered = !same && !other;
                if other && !same {
                    state.left_alone.insert(relay, Instant::now() + LEFT_ALONE);
                    return;
                }
            }
            if same {
                let so_far = silent.saturating_add(began.elapsed());
                tokio::time::sleep(so_far.min(TO_ANSWER)).await;
                return;
            }
            Self::pause().await;
        }
    }

    /// Has relays that answered before tried again, if none did when they last
    /// were, nothing else tries them, and it is time to. An idle client opens
    /// no connection, and so would not find out that it could.
    pub(super) fn look_again(&self, connect: Arc<dyn ConnectRelay>) {
        self.look_again_by(|relays| async move { reached(&*connect, &relays).await });
    }

    /// Does as [`Entries::look_again`], with `reached` as in
    /// [`Entries::doubt_by`].
    fn look_again_by<F: Future<Output = bool> + Send + 'static>(
        &self,
        reached: impl FnOnce(Vec<SocketAddr>) -> F,
    ) {
        let relays: Vec<SocketAddr> = {
            let mut state = crate::locked(&self.0.state);
            let now = Instant::now();
            if !state.unanswered
                || state.doubted > 0
                || state.looked_again.is_some_and(|at| now - at < LOOK_AGAIN)
            {
                return;
            }
            state.looked_again = Some(now);
            state.known.iter().copied().take(MOST_NEW).collect()
        };
        let entries = self.clone();
        let reached = reached(relays);
        tokio::spawn(async move {
            if reached.await {
                entries.answers();
            }
        });
    }

    /// Waits before a relay is tried again.
    pub(super) async fn pause() {
        tokio::time::sleep(AGAIN).await;
    }

    /// Waits until a connection to `relay` may be begun.
    ///
    /// # Errors
    ///
    /// Fails if other new relays have answered in the meantime.
    pub(super) async fn turn(&self, relay: SocketAddr) -> std::io::Result<Turn> {
        loop {
            // Registered before the state is read, so no change is missed.
            let mut changed = pin!(self.0.changed.notified());
            changed.as_mut().enable();
            let answered = {
                let mut state = crate::locked(&self.0.state);
                let free = !state.limited || state.known.contains(&relay);
                let number = if free { None } else { state.take() };
                if free || number.is_some() {
                    return Ok(Turn {
                        entries: self.clone(),
                        relay,
                        number,
                        answered: false,
                    });
                }
                state.new.values().any(Option::is_some)
            };
            if answered {
                tokio::time::sleep(GRACE).await;
                return Err(std::io::Error::other(
                    "other relays answered: no more are contacted for now",
                ));
            }
            changed.await;
        }
    }
}

/// A connection to a relay that may be begun, until it ends.
pub(super) struct Turn {
    entries: Entries,
    relay: SocketAddr,
    /// `None` for one that the limit does not count.
    number: Option<u64>,
    answered: bool,
}

impl Turn {
    /// Notes that the relay has answered.
    pub(super) fn answered(&mut self) {
        if std::mem::replace(&mut self.answered, true) {
            return;
        }
        let mut state = crate::locked(&self.entries.0.state);
        state.know(self.relay);
        state.open += 1;
        if let Some(number) = self.number {
            state.new.insert(number, Some(Instant::now()));
        }
        drop(state);
        self.entries.0.changed.notify_waiters();
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut state = crate::locked(&self.entries.0.state);
        if self.answered {
            // A new one still counts for a while.
            state.open = state.open.saturating_sub(1);
            if state.open == 0 {
                state.works = false;
            }
        } else if let Some(number) = self.number {
            state.new.remove(&number);
            drop(state);
            self.entries.0.changed.notify_waiters();
        }
    }
}

/// Counts a connection as in doubt until it is dropped.
struct Doubted(Entries);

impl Doubted {
    fn new(entries: &Entries) -> Self {
        crate::locked(&entries.0.state).doubted += 1;
        Self(entries.clone())
    }
}

impl Drop for Doubted {
    fn drop(&mut self) {
        let mut state = crate::locked(&self.0.0.state);
        state.doubted = state.doubted.saturating_sub(1);
        drop(state);
        self.0.0.changed.notify_waiters();
    }
}

/// Returns whether any of `relays` takes a connection, tried all at once.
async fn reached(connect: &dyn ConnectRelay, relays: &[SocketAddr]) -> bool {
    let mut trials: Vec<_> = relays.iter().map(|relay| connect.connect(*relay)).collect();
    let any = std::future::poll_fn(|cx| {
        let mut one = false;
        trials.retain_mut(|trial| match trial.as_mut().poll(cx) {
            Poll::Ready(tried) => {
                one |= tried.is_ok();
                false
            }
            Poll::Pending => true,
        });
        if one || trials.is_empty() {
            Poll::Ready(one)
        } else {
            Poll::Pending
        }
    });
    tokio::time::timeout(TRIAL, any).await.unwrap_or(false)
}

/// Returns whether a connection failed for want of a network, not for
/// anything at the relay.
fn is_no_network(error: &std::io::Error) -> bool {
    use std::io::ErrorKind as Io;
    matches!(
        error.kind(),
        Io::NetworkUnreachable | Io::NetworkDown | Io::HostUnreachable
    )
}

/// What a stream that asks for a circuit does next.
enum Next {
    Enter(Enter),
    Try(Trying, Vec<SocketAddr>),
    Wait,
}

/// How a stream goes ahead.
pub(super) enum Enter {
    /// As any does while a relay works.
    Freely,
    /// Before others, which wait for it.
    First(Scout),
}

/// A stream that goes ahead of others, until it is dropped.
pub(super) struct Scout(Entries);

impl Scout {
    /// Notes that a circuit was built, so the others can follow.
    pub(super) fn found(self) {
        let mut state = crate::locked(&self.0.0.state);
        state.works = state.open > 0;
    }
}

impl Drop for Scout {
    fn drop(&mut self) {
        let mut state = crate::locked(&self.0.0.state);
        state.scouts = state.scouts.saturating_sub(1);
        drop(state);
        self.0.0.changed.notify_waiters();
    }
}

/// The one stream that tries the relays while there is no network.
struct Trying(Entries);

impl Trying {
    /// Tries `relays` in turn until a failure is not for want of a network.
    async fn until_reached(self, connect: &dyn ConnectRelay, relays: &[SocketAddr]) {
        for relay in relays.iter().cycle() {
            // One that nothing answers may be gone itself: a scout finds out.
            let tried = tokio::time::timeout(TRIAL, connect.connect(*relay)).await;
            let tried = tried.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
            self.0.went(*relay, &tried);
            if !tried.is_err_and(|error| is_no_network(&error)) {
                return;
            }
            Entries::pause().await;
        }
    }
}

impl Drop for Trying {
    fn drop(&mut self) {
        let mut state = crate::locked(&self.0.0.state);
        if state.network == Network::Tried {
            state.network = Network::Gone;
        }
        drop(state);
        self.0.0.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(number: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, number], 443))
    }

    /// Returns whether a connection to `relay` has to wait.
    async fn waits(entries: &Entries, relay: SocketAddr) -> bool {
        tokio::time::timeout(Duration::from_millis(10), entries.turn(relay))
            .await
            .is_err()
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_relay_waits_until_another_has_failed() {
        let entries = Entries::default();
        entries.limit();
        let first = entries.turn(relay(1)).await.unwrap();
        let _second = entries.turn(relay(2)).await.unwrap();
        let _third = entries.turn(relay(3)).await.unwrap();
        assert!(waits(&entries, relay(4)).await);

        let waiting = tokio::spawn({
            let entries = entries.clone();
            async move { entries.turn(relay(4)).await.map(drop) }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(first);
        waiting.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn what_waits_fails_soon_after_another_relay_has_answered() {
        let entries = Entries::default();
        entries.limit();
        let mut first = entries.turn(relay(1)).await.unwrap();
        let second = entries.turn(relay(2)).await.unwrap();
        let third = entries.turn(relay(3)).await.unwrap();
        let waiting = tokio::spawn({
            let entries = entries.clone();
            async move { entries.turn(relay(4)).await.map(drop) }
        });
        tokio::task::yield_now().await;
        let began = Instant::now();
        first.answered();
        waiting.await.unwrap().unwrap_err();
        assert_eq!(began.elapsed(), GRACE);

        // It is known from then on, and counts for a while though it ended.
        drop(first);
        assert!(!waits(&entries, relay(1)).await);
        assert!(waits(&entries, relay(4)).await);
        tokio::time::advance(LATELY).await;
        let _fourth = entries.turn(relay(4)).await.unwrap();
        assert!(waits(&entries, relay(5)).await);
        drop((second, third));
        assert!(!waits(&entries, relay(5)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_starts_is_not_limited_and_its_relays_are_known() {
        let entries = Entries::default();
        let mut turns = Vec::new();
        for number in 0..20 {
            let mut turn = entries.turn(relay(number)).await.unwrap();
            turn.answered();
            turns.push(turn);
        }
        entries.limit();
        for number in 0..20 {
            assert!(!waits(&entries, relay(number)).await);
        }
        let _one = entries.turn(relay(21)).await.unwrap();
    }

    /// Fails for want of a network as many times as it says, then refuses.
    struct Way(std::sync::atomic::AtomicU32);

    impl ConnectRelay for Way {
        fn connect(&self, _relay: SocketAddr) -> crate::direct::RelayConnecting<'_> {
            use std::sync::atomic::Ordering;
            let left = self.0.load(Ordering::SeqCst);
            self.0.store(left.saturating_sub(1), Ordering::SeqCst);
            let gone = left > 0;
            Box::pin(async move {
                Err(if gone {
                    std::io::ErrorKind::NetworkUnreachable.into()
                } else {
                    std::io::ErrorKind::ConnectionRefused.into()
                })
            })
        }
    }

    /// Returns a client that started by one relay and has lost it.
    async fn without_a_relay() -> Entries {
        let entries = Entries::default();
        let mut turn = entries.turn(relay(1)).await.unwrap();
        turn.answered();
        entries.limit();
        assert!(matches!(
            entries.enter(&Way(0.into())).await,
            Ok(Enter::Freely)
        ));
        drop(turn);
        entries
    }

    /// Returns a stream that waits to go ahead, once it waits.
    async fn waiting(entries: &Entries) -> tokio::task::JoinHandle<std::io::Result<Enter>> {
        let entries = entries.clone();
        let waiting = tokio::spawn(async move { entries.enter(&Way(0.into())).await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        waiting
    }

    fn scout(entered: std::io::Result<Enter>) -> Scout {
        match entered {
            Ok(Enter::First(scout)) => scout,
            Ok(Enter::Freely) => panic!("no scout"),
            Err(error) => panic!("{error}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn streams_wait_for_a_few_scouts_while_no_relay_works() {
        let entries = without_a_relay().await;
        let way = Way(0.into());
        let first = scout(entries.enter(&way).await);
        let second = scout(entries.enter(&way).await);
        let _third = scout(entries.enter(&way).await);

        // One that comes back with nothing makes room for the next.
        let fourth = waiting(&entries).await;
        drop(first);
        let _fourth = scout(fourth.await.unwrap());

        // One that built a circuit lets everyone go.
        let fifth = waiting(&entries).await;
        let mut turn = entries.turn(relay(1)).await.unwrap();
        turn.answered();
        second.found();
        assert!(matches!(fifth.await.unwrap(), Ok(Enter::Freely)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_gives_up_in_the_end() {
        let entries = without_a_relay().await;
        let way = Way(0.into());
        let mut scouts = Vec::new();
        for _ in 0..MOST_SCOUTS {
            scouts.push(scout(entries.enter(&way).await));
        }
        let began = Instant::now();
        let error = entries.enter(&way).await.err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(began.elapsed(), PATIENCE);
    }

    #[tokio::test(start_paused = true)]
    async fn no_stream_goes_ahead_while_there_is_no_network() {
        let entries = without_a_relay().await;
        let gone: std::io::Result<()> = Err(std::io::ErrorKind::NetworkUnreachable.into());
        // A relay that never answered is not tried again by itself.
        assert!(!entries.went(relay(2), &gone));
        assert!(entries.went(relay(1), &gone));

        let way = Way(4.into());
        let began = Instant::now();
        let _scout = scout(entries.enter(&way).await);
        assert_eq!(began.elapsed(), AGAIN * 4);
        assert!(!entries.went(relay(1), &Ok(())));
    }

    /// The one that tries the relays may give up; another takes over.
    #[tokio::test(start_paused = true)]
    async fn another_stream_tries_the_relays_when_the_first_gives_up() {
        let entries = without_a_relay().await;
        let gone: std::io::Result<()> = Err(std::io::ErrorKind::NetworkUnreachable.into());
        entries.went(relay(1), &gone);
        let trying = tokio::spawn({
            let entries = entries.clone();
            async move { entries.enter(&Way(u32::MAX.into())).await.is_ok() }
        });
        tokio::task::yield_now().await;
        let second = waiting(&entries).await;
        trying.abort();
        let _scout = scout(second.await.unwrap());
    }

    /// An idle client opens no connection by which it would find out.
    #[tokio::test(start_paused = true)]
    async fn the_relays_are_tried_again_while_none_answers() {
        let entries = without_a_relay().await;
        entries.look_again_by(|_| async { panic!("tried while nothing is wrong") });

        crate::locked(&entries.0.state).unanswered = true;
        entries.look_again_by(|relays| async move { relays != [relay(1)] });
        settle().await;
        assert!(entries.unanswered());
        // Not again at once.
        entries.look_again_by(|_| async { true });
        settle().await;
        assert!(entries.unanswered());
        tokio::time::sleep(LOOK_AGAIN).await;
        entries.look_again_by(|_| async { true });
        settle().await;
        assert!(!entries.unanswered());
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_relays_remembered_are_bounded() {
        let entries = Entries::default();
        for number in 0..=MOST_KNOWN {
            let relay = SocketAddr::from(([192, 0, 2, 1], u16::try_from(number + 1).unwrap()));
            entries.turn(relay).await.unwrap().answered();
        }
        assert_eq!(crate::locked(&entries.0.state).known.len(), 1);
    }

    const SILENT: Duration = Duration::from_secs(5);

    /// Returns how long it took to give up a silent connection to the first
    /// relay, where `known` are the relays entered by before, while only those
    /// `answering` take a connection.
    async fn given_up(entries: &Entries, known: &[u8], answering: &[u8]) -> Duration {
        for number in known {
            entries.knows(relay(*number));
        }
        let began = Instant::now();
        let answering: Vec<SocketAddr> = answering.iter().copied().map(relay).collect();
        entries
            .doubt_by(relay(1), SILENT, |tried| {
                let any = tried.iter().any(|each| answering.contains(each));
                async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    any
                }
            })
            .await;
        began.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_relay_is_left_once_another_answers() {
        let entries = Entries::default();
        let took = given_up(&entries, &[1, 2], &[2]).await;
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert!(entries.check(relay(1)).is_err());
        assert!(entries.check(relay(2)).is_ok());
        tokio::time::sleep(LEFT_ALONE).await;
        assert!(entries.check(relay(1)).is_ok());
    }

    /// The connection gets a moment to answer, and the relay is used again.
    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_to_a_relay_that_answers_is_replaced() {
        let entries = Entries::default();
        let took = given_up(&entries, &[1, 2], &[1, 2]).await;
        assert!(took >= SILENT && took < 2 * SILENT, "{took:?}");
        assert!(!entries.unanswered());
        assert!(entries.check(relay(1)).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_kept_while_no_relay_answers() {
        for known in [&[1, 2][..], &[1]] {
            let entries = Entries::default();
            let took = given_up(&entries, known, &[]).await;
            assert!(took >= PATIENCE, "{took:?}");
            assert!(entries.unanswered());
            entries.answers();
            assert!(!entries.unanswered());
            assert!(entries.check(relay(1)).is_ok());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn streams_wait_while_a_connection_is_in_doubt() {
        let entries = Entries::default();
        let doubted = Doubted::new(&entries);
        let stream = waiting(&entries).await;
        assert!(!stream.is_finished());
        drop(doubted);
        assert!(matches!(stream.await.unwrap(), Ok(Enter::Freely)));
    }
}

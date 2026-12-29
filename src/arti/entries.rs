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
//! none does: the relays the client has entered by before are tried in turn
//! until one is reached. Circuits that Arti builds of itself are held to a
//! number of new relays on trial or lately found to answer, whatever else
//! happens. A client that goes by bridges is held to none of this.
//!
//! After an outage, a connection to a relay may take as long again to go on.
//! New streams then go round the relays the client was connected to, up to
//! [`MOST_AVOIDED`], by another, while the connections are kept for the streams
//! open on them.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use super::silence::{Resends, Silent};
use crate::combinators::both;
use crate::direct::ConnectRelay;

/// How many new relays may be on trial, or have answered lately, at a time:
/// as many as Tor clients prefer to begin with.
const MOST_NEW: usize = 3;

/// How many there may be with those the client goes round, which leave their
/// places to others: as many as it prefers to enter by.
const MOST_NEW_IN_ALL: usize = super::PREFERRED_RELAYS as usize;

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
/// does, since new streams wait for that. The system's next try decides it,
/// and an answer to that has [`ANSWERED_IN`]. Where the system does not say
/// when it tries, the connection has as long as the silence lasted, and
/// [`ANSWERED_IN`] too: the pause doubles each time, so the next try comes at
/// about that time.
const TO_ANSWER: Duration = Duration::from_secs(10);
const ANSWERED_IN: Duration = Duration::from_secs(3);

/// How long after an outage the client goes round the relays it was connected
/// to, and how long an outage has to last for that. A relay's own next try to
/// send can take as long as the outage lasted, and holds up everything on the
/// connection.
const ROUND_FOR: Duration = Duration::from_secs(60);
const OUTAGE: Duration = Duration::from_secs(10);

/// How many relays the client goes round at most: one fewer than it prefers to
/// enter by, so that one of those is left.
const MOST_AVOIDED: usize = super::PREFERRED_RELAYS as usize - 1;

/// How often a silent connection is looked at in that time.
const LOOK: Duration = Duration::from_millis(250);

/// How long after a trial began an answer comes late: the system sends the
/// first packet of a connection again after a second, so one that is answered
/// only then may have been lost for want of a network.
const LATE_ANSWER: Duration = Duration::from_millis(900);

/// How many relays that answered are remembered before they are forgotten.
const MOST_KNOWN: usize = 1024;

/// The relays that a client has entered by, and those it is trying.
#[derive(Clone, Default)]
pub(super) struct Entries(Arc<Shared>);

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// `None` for a client that cannot go round a relay.
    go_round: OnceLock<Box<dyn GoRound>>,
    /// Held while the client is told which relays to go round, so that it is
    /// told in the order that was decided.
    turning: Mutex<()>,
    /// Woken when any of it changes in a way that something waits for.
    changed: Notify,
}

/// What has the client enter by none of the relays it is given, and by any
/// again once it is given none. It says whether the client does.
pub(super) trait GoRound: Send + Sync + 'static {
    fn go_round(&self, relays: &[SocketAddr]) -> bool;
}

impl<F: Fn(&[SocketAddr]) -> bool + Send + Sync + 'static> GoRound for F {
    fn go_round(&self, relays: &[SocketAddr]) -> bool {
        self(relays)
    }
}

#[derive(Default)]
struct State {
    /// The relays the client goes round.
    avoided: Vec<SocketAddr>,
    limited: bool,
    /// How many connections to relays that answered are open.
    open: usize,
    /// Whether a circuit was built since there last was no such connection.
    works: bool,
    network: Network,
    scouts: usize,
    /// The relays of the open connections, each as often as it has one.
    linked: Vec<SocketAddr>,
    /// The relays of the connections in doubt, which are silent.
    doubted: Vec<SocketAddr>,
    /// Since when no relay has answered, as those in doubt found. One of them
    /// may have gone silent only when it was next written to.
    out_since: Option<Instant>,
    /// The relays that went silent, and until when each is left alone.
    left_alone: HashMap<SocketAddr, Instant>,
    /// Whether no relay answers, neither one that went silent nor another that
    /// was tried since.
    unanswered: bool,
    /// When a relay last showed that it answers.
    heard: Option<Instant>,
    /// Which of the known relays are tried next.
    tried_next: usize,
    /// When the relays were last tried for that.
    looked_again: Option<Instant>,
    /// The number of the next turn.
    next: u64,
    /// The relays that have answered.
    known: HashSet<SocketAddr>,
    /// The new relays on trial, by turn, and when each answered, if it has.
    new: HashMap<u64, (SocketAddr, Option<Instant>)>,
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
    /// Takes a turn for `relay`, a new one, if one is left. A relay the client
    /// goes round leaves its place to another, up to [`MOST_NEW_IN_ALL`]: Tor's
    /// network asks clients to spread their circuits over two, and those that
    /// pick one without a place fail.
    fn take(&mut self, relay: SocketAddr) -> Option<u64> {
        self.new
            .retain(|_, (_, answered)| answered.is_none_or(|at| at.elapsed() < LATELY));
        let relays = self.new.values().map(|(relay, _)| relay);
        let counted = relays.filter(|relay| !self.avoided.contains(relay));
        if counted.count() >= MOST_NEW || self.new.len() >= MOST_NEW_IN_ALL {
            return None;
        }
        let number = self.next;
        self.next += 1;
        self.new.insert(number, (relay, None));
        Some(number)
    }

    fn know(&mut self, relay: SocketAddr) {
        if self.known.len() >= MOST_KNOWN {
            self.known.clear();
        }
        self.known.insert(relay);
    }

    /// Notes that a relay answers.
    fn hear(&mut self) {
        self.unanswered = false;
        self.heard = Some(Instant::now());
    }

    /// Returns the relays that have answered, but for `but`, beginning with
    /// others each time: all of one kind may be out of reach, such as those
    /// over IPv6.
    fn in_turn(&mut self, but: Option<SocketAddr>) -> Vec<SocketAddr> {
        let known = self.known.iter().copied();
        let mut relays: Vec<SocketAddr> = known.filter(|each| Some(*each) != but).collect();
        if !relays.is_empty() {
            let first = self.tried_next % relays.len();
            relays.rotate_left(first);
            self.tried_next = (first + MOST_NEW) % relays.len();
        }
        relays
    }

    /// Returns whether Arti could put a new circuit on a connection in doubt.
    fn is_in_doubt(&self) -> bool {
        let mut doubted = self.doubted.iter();
        doubted.any(|relay| !self.avoided.contains(relay))
    }

    /// Forgets an outage once nothing waits for its end.
    fn settle(&mut self) {
        if !self.is_in_doubt() {
            self.out_since = None;
        }
    }
}

impl Shared {
    /// Has the client enter by `relays` again, and returns whether it does.
    fn come_back_to(&self, relays: &[SocketAddr]) -> bool {
        let _turning = crate::locked(&self.turning);
        let mut avoided = crate::locked(&self.state).avoided.clone();
        avoided.retain(|other| !relays.contains(other));
        let goes = self
            .go_round
            .get()
            .is_none_or(|go_round| go_round.go_round(&avoided));
        if goes {
            crate::locked(&self.state).avoided = avoided;
        }
        goes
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
        !state.is_in_doubt() && (!state.limited || state.works)
    }

    /// Returns what a stream that asks for a circuit does next.
    fn next(&self) -> Next {
        let mut state = crate::locked(&self.0.state);
        // Arti would put a new circuit on a connection in doubt.
        if state.is_in_doubt() {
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
            // While nothing is reached, no relay learns of this.
            let relays = state.in_turn(None);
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
            state.hear();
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
        state.hear();
    }

    /// Notes that `relay` answers again on a connection that was silent.
    pub(super) fn answers(&self, relay: SocketAddr) {
        let mut state = crate::locked(&self.0.state);
        state.hear();
        state.left_alone.remove(&relay);
    }

    /// Returns whether no relay answers, though the system may see a network.
    pub(super) fn unanswered(&self) -> bool {
        crate::locked(&self.0.state).unanswered
    }

    /// Returns whether a connection is in doubt, or no relay answers.
    pub(super) fn stalled(&self) -> bool {
        let state = crate::locked(&self.0.state);
        state.is_in_doubt() || state.unanswered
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

    /// Has `go_round` called when a relay is to be gone round, and later.
    pub(super) fn go_round_by(&self, go_round: Box<dyn GoRound>) {
        let _ = self.0.go_round.set(go_round);
    }

    /// Counts a connection to `relay` as open until what it returns is dropped.
    pub(super) fn link(&self, relay: SocketAddr) -> Linked {
        crate::locked(&self.0.state).linked.push(relay);
        Linked(self.clone(), relay)
    }

    /// Returns whether the client goes round `relay`.
    fn avoids(&self, relay: SocketAddr) -> bool {
        crate::locked(&self.0.state).avoided.contains(&relay)
    }

    /// Goes round `relay` for a while, and round every other the client is
    /// connected to: each may hold back what it sends, though only one that
    /// owes an acknowledgement shows it. Returns whether the client does.
    fn go_round(&self, relay: SocketAddr) -> bool {
        let Some(go_round) = self.0.go_round.get() else {
            return false;
        };
        let turning = crate::locked(&self.0.turning);
        let (added, avoided) = {
            let state = crate::locked(&self.0.state);
            if state.avoided.contains(&relay) {
                return true;
            }
            let mut avoided = state.avoided.clone();
            let mut added = Vec::new();
            for each in std::iter::once(relay).chain(state.linked.iter().copied()) {
                if !avoided.contains(&each) && avoided.len() < MOST_AVOIDED {
                    avoided.push(each);
                    added.push(each);
                }
            }
            (added, avoided)
        };
        if added.is_empty() || !go_round.go_round(&avoided) {
            return false;
        }
        {
            // Streams go ahead only now that no circuit from before is left.
            let mut state = crate::locked(&self.0.state);
            state.avoided = avoided;
            state.settle();
        }
        drop(turning);
        self.0.changed.notify_waiters();
        let entries = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(ROUND_FOR).await;
                let Some(shared) = entries.upgrade() else {
                    return;
                };
                if shared.come_back_to(&added) {
                    return;
                }
            }
        });
        true
    }

    /// Finds out what became of a silent connection to `relay`, while streams
    /// wait. Returns once the connection is to be cut: the relay answers a new
    /// one but not this, or it answers none and another relay does. While none
    /// answers, the network is gone, and the connection may outlast that, for
    /// up to [`PATIENCE`]. After an outage, streams go round the relay instead of
    /// waiting, where the client can.
    ///
    /// Dropped when the connection answers again or ends.
    pub(super) async fn doubt(
        &self,
        relay: SocketAddr,
        silent: Silent,
        connect: Arc<dyn ConnectRelay>,
    ) {
        let reached = |relays: Vec<SocketAddr>| {
            let connect = Arc::clone(&connect);
            async move { reached(&*connect, &relays).await }
        };
        let gone = |address| crate::direct::is_gone(SocketAddr::new(address, 0));
        self.doubt_by(relay, silent, reached, gone).await;
    }

    /// Does as [`Entries::doubt`], with `reached` saying whether any of the
    /// relays it is given takes a connection, and `gone` whether this machine
    /// has lost an address.
    async fn doubt_by<F: Future<Output = bool>>(
        &self,
        relay: SocketAddr,
        silent: Silent,
        reached: impl Fn(Vec<SocketAddr>) -> F,
        gone: impl Fn(IpAddr) -> bool,
    ) {
        let _doubted = Doubted::new(self, relay);
        let began = Instant::now();
        // Whether there may have been no network in the last trial or this one,
        // and whether another trial was made for that.
        let mut out = false;
        let mut confirmed = false;
        while began.elapsed() < PATIENCE {
            let mut others = crate::locked(&self.0.state).in_turn(Some(relay));
            others.truncate(MOST_NEW);
            let tried = Instant::now();
            // The others have as long as the relay itself.
            let same = async { (reached(vec![relay]).await, Instant::now()) };
            let other = async { (reached(others).await, tried.elapsed()) };
            let ((same, answered), (other, took)) = both(same, other).await;
            {
                let mut state = crate::locked(&self.0.state);
                // A trial begun before another connection went on says less
                // than that.
                let is_out = !same && !other && state.heard.is_none_or(|at| at < tried);
                if is_out {
                    state.unanswered = true;
                    let since = tried.checked_sub(silent.lasted).unwrap_or(tried);
                    state.out_since.get_or_insert(since);
                    confirmed = false;
                } else if same || other {
                    state.hear();
                }
                out |= is_out || state.out_since.is_some() || took >= LATE_ANSWER;
                if other && !same {
                    // The network may have returned too late for this one try.
                    if confirmed || !out {
                        state.left_alone.insert(relay, Instant::now() + LEFT_ALONE);
                        return;
                    }
                    confirmed = true;
                }
            }
            if same {
                // Nothing reaches a connection from an address that this
                // machine has lost.
                if !silent.from.is_some_and(&gone) {
                    let so_far = silent.lasted.saturating_add(began.elapsed());
                    let out = crate::locked(&self.0.state).out_since;
                    let out = out.map_or(so_far, |since| since.elapsed().max(so_far));
                    let goes = self.avoids(relay) || out >= OUTAGE && self.go_round(relay);
                    let most = if goes { PATIENCE } else { TO_ANSWER };
                    let has = to_answer(&silent.resends, answered, so_far, most);
                    let _ = tokio::time::timeout(most + ANSWERED_IN, has).await;
                }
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

    /// Does as [`Entries::look_again`], with `reached` saying whether any of
    /// the relays it is given takes a connection.
    fn look_again_by<F: Future<Output = bool> + Send + 'static>(
        &self,
        reached: impl FnOnce(Vec<SocketAddr>) -> F,
    ) {
        let relays: Vec<SocketAddr> = {
            let mut state = crate::locked(&self.0.state);
            let now = Instant::now();
            if !state.unanswered
                || !state.doubted.is_empty()
                || state.looked_again.is_some_and(|at| now - at < LOOK_AGAIN)
            {
                return;
            }
            state.looked_again = Some(now);
            let mut relays = state.in_turn(None);
            relays.truncate(MOST_NEW);
            relays
        };
        let entries = self.clone();
        let reached = reached(relays);
        tokio::spawn(async move {
            if reached.await {
                crate::locked(&entries.0.state).hear();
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
                let number = if free { None } else { state.take(relay) };
                if free || number.is_some() {
                    return Ok(Turn {
                        entries: self.clone(),
                        relay,
                        number,
                        answered: false,
                    });
                }
                state.new.values().any(|(_, answered)| answered.is_some())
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
            state.new.insert(number, (self.relay, Some(Instant::now())));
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

/// An open connection to a relay.
pub(super) struct Linked(Entries, SocketAddr);

impl Drop for Linked {
    fn drop(&mut self) {
        remove_one(&mut crate::locked(&self.0.0.state).linked, self.1);
    }
}

/// Removes `relay` from `relays` once, if it is there.
fn remove_one(relays: &mut Vec<SocketAddr>, relay: SocketAddr) {
    if let Some(place) = relays.iter().position(|other| *other == relay) {
        relays.swap_remove(place);
    }
}

/// Counts a connection as in doubt until it is dropped.
struct Doubted(Entries, SocketAddr);

impl Doubted {
    fn new(entries: &Entries, relay: SocketAddr) -> Self {
        crate::locked(&entries.0.state).doubted.push(relay);
        Self(entries.clone(), relay)
    }
}

impl Drop for Doubted {
    fn drop(&mut self) {
        let mut state = crate::locked(&self.0.0.state);
        remove_one(&mut state.doubted, self.1);
        state.settle();
        drop(state);
        self.0.0.changed.notify_waiters();
    }
}

/// Waits as long as a silent connection has to answer, whose relay was found at
/// `since` to answer others: until what the system sends again after that has
/// had its chance, and not at all if that comes later than after `most`. Where
/// the system does not say when it sends, that is as long as it was silent, or
/// `most`, and the time an answer takes.
async fn to_answer(resends: &Resends, since: Instant, silent: Duration, most: Duration) {
    loop {
        let Some(last) = resends.last() else {
            return tokio::time::sleep_until(since + silent.min(most) + ANSWERED_IN).await;
        };
        // One not seen between two looks after that may have been sent before.
        let surely = last.after_look.is_some_and(|look| look >= since);
        if surely || last.next() > since + most {
            if last.at > since {
                tokio::time::sleep_until(last.at + ANSWERED_IN).await;
            }
            return;
        }
        tokio::time::sleep(LOOK).await;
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
    /// Tries `relays` in turn until a failure is not for want of a network, or
    /// another connection found that there is one.
    async fn until_reached(self, connect: &dyn ConnectRelay, relays: &[SocketAddr]) {
        for relay in relays.iter().cycle() {
            // One that nothing answers may be gone itself: a scout finds out.
            let tried = tokio::time::timeout(TRIAL, connect.connect(*relay)).await;
            let tried = tried.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
            if crate::locked(&self.0.0.state).network != Network::Tried {
                return;
            }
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

    /// What the client goes round is of no use to it, so as many others may
    /// be found in its place, and no more.
    #[tokio::test(start_paused = true)]
    async fn relays_gone_round_leave_their_places_to_others() {
        let entries = Entries::default();
        entries.limit();
        let mut turns = Vec::new();
        for number in 1..=3 {
            let mut turn = entries.turn(relay(number)).await.unwrap();
            turn.answered();
            turns.push(turn);
        }
        assert!(entries.turn(relay(4)).await.is_err());

        crate::locked(&entries.0.state).avoided = vec![relay(1), relay(2)];
        for number in 4..=5 {
            let mut turn = entries.turn(relay(number)).await.unwrap();
            turn.answered();
            turns.push(turn);
        }
        assert!(entries.turn(relay(6)).await.is_err());

        // However many it goes round, six in all have learned of the client.
        crate::locked(&entries.0.state).avoided = (1..=5).map(relay).collect();
        let mut turn = entries.turn(relay(6)).await.unwrap();
        turn.answered();
        turns.push(turn);
        assert!(entries.turn(relay(7)).await.is_err());

        // They count until the minute is over.
        tokio::time::sleep(LATELY).await;
        assert!(entries.turn(relay(7)).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn relays_gone_round_count_again_once_they_are_not() {
        let entries = Entries::default();
        entries.limit();
        let mut turns = Vec::new();
        for number in 1..=3 {
            let mut turn = entries.turn(relay(number)).await.unwrap();
            turn.answered();
            turns.push(turn);
        }
        crate::locked(&entries.0.state).avoided = vec![relay(1), relay(2)];
        crate::locked(&entries.0.state).avoided.clear();
        assert!(entries.turn(relay(4)).await.is_err());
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
        let silent = Silent {
            lasted: SILENT,
            ..Silent::default()
        };
        given_up_as(entries, silent, known, answering).await
    }

    async fn given_up_as(
        entries: &Entries,
        silent: Silent,
        known: &[u8],
        answering: &[u8],
    ) -> Duration {
        for number in known {
            entries.knows(relay(*number));
        }
        let began = Instant::now();
        let answering: Vec<SocketAddr> = answering.iter().copied().map(relay).collect();
        let reached = |tried: Vec<SocketAddr>| {
            let any = tried.iter().any(|each| answering.contains(each));
            async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                any
            }
        };
        let gone = |address| address != HERE;
        entries.doubt_by(relay(1), silent, reached, gone).await;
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
        let least = SILENT + ANSWERED_IN;
        assert!(took >= least && took < least + SILENT, "{took:?}");
        assert!(!entries.unanswered());
        assert!(entries.check(relay(1)).is_ok());
    }

    /// The one address this machine has.
    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 200));

    /// Says that the machine has every address.
    fn there(_: IpAddr) -> bool {
        false
    }

    /// Notes that the system has sent again `times` times, and does so next
    /// `after` seconds after the last.
    fn resent(resends: &Resends, times: u64, after: u64) {
        let after = Duration::from_secs(after);
        resends.note(Some(underneath_system::tcp::Resending::new(times, after)));
    }

    /// Returns how long a connection is kept whose relay answers, where the
    /// system sends again on it after `after` seconds, then after twice that,
    /// and so on.
    async fn kept_for(after: u64) -> Duration {
        let resends = Resends::default();
        resent(&resends, 5, after);
        let sending = tokio::spawn({
            let resends = resends.clone();
            async move {
                let mut pause = after;
                for times in 6..100 {
                    for _ in 1..pause {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        // Looked at, with nothing sent since.
                        resent(&resends, times - 1, pause);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    pause = (2 * pause).min(1000);
                    resent(&resends, times, pause);
                }
            }
        });
        let silent = Silent {
            lasted: SILENT,
            resends,
            ..Silent::default()
        };
        let took = given_up_as(&Entries::default(), silent, &[1], &[1]).await;
        sending.abort();
        took
    }

    /// The network returns while the relay is being tried, after the system
    /// has sent again on the connection.
    #[tokio::test(start_paused = true)]
    async fn what_was_sent_before_the_relay_answered_does_not_count() {
        const RETURNS: Duration = Duration::from_millis(2500);
        let entries = Entries::default();
        entries.knows(relay(1));
        let resends = Resends::default();
        resent(&resends, 5, 6);
        let sending = tokio::spawn({
            let resends = resends.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                resent(&resends, 6, 6);
                tokio::time::sleep(Duration::from_secs(5)).await;
                resent(&resends, 6, 6);
                tokio::time::sleep(Duration::from_secs(1)).await;
                resent(&resends, 7, 6);
            }
        });
        let silent = Silent {
            lasted: SILENT,
            resends,
            ..Silent::default()
        };
        let began = Instant::now();
        let reached = |tried: Vec<SocketAddr>| async move {
            tokio::time::sleep(RETURNS).await;
            !tried.is_empty()
        };
        entries.doubt_by(relay(1), silent, reached, there).await;
        let took = began.elapsed();
        let sent = Duration::from_secs(2 + 6) + ANSWERED_IN;
        assert!(took >= sent && took <= sent + LOOK, "{took:?}");
        sending.await.unwrap();
    }

    /// As the network returns, another relay may answer a moment earlier.
    #[tokio::test(start_paused = true)]
    async fn a_relay_is_tried_again_when_the_network_has_just_returned() {
        let entries = Entries::default();
        entries.knows(relay(1));
        entries.knows(relay(2));
        let began = Instant::now();
        let reached = |tried: Vec<SocketAddr>| async move {
            let slow = u64::from(tried.contains(&relay(1)));
            tokio::time::sleep(TRIAL).await;
            began.elapsed() > TRIAL * 3 + Duration::from_secs(3 * slow)
        };
        let silent = Silent {
            lasted: SILENT,
            ..Silent::default()
        };
        entries.doubt_by(relay(1), silent, reached, there).await;
        assert!(entries.check(relay(1)).is_ok());
    }

    /// The same, where another connection saw the outage, and where it ended
    /// within the first trial.
    #[tokio::test(start_paused = true)]
    async fn a_relay_is_tried_twice_when_there_may_have_been_no_network() {
        for (seen_out, other_takes) in [(true, 100), (false, 1100)] {
            let entries = Entries::default();
            entries.knows(relay(1));
            entries.knows(relay(2));
            let _another = seen_out.then(|| {
                crate::locked(&entries.0.state).out_since = Some(Instant::now());
                Doubted::new(&entries, relay(3))
            });
            let trials = std::sync::atomic::AtomicU32::new(0);
            let reached = |tried: Vec<SocketAddr>| {
                use std::sync::atomic::Ordering;
                let is_same = tried.contains(&relay(1));
                let before = trials.fetch_add(u32::from(is_same), Ordering::SeqCst);
                async move {
                    let takes = if is_same { 3000 } else { other_takes };
                    tokio::time::sleep(Duration::from_millis(takes)).await;
                    !is_same || before > 0
                }
            };
            let silent = Silent {
                lasted: SILENT,
                ..Silent::default()
            };
            entries.doubt_by(relay(1), silent, reached, there).await;
            assert!(entries.check(relay(1)).is_ok());
        }
    }

    /// The connection of another relay goes on while this one is being tried.
    #[tokio::test(start_paused = true)]
    async fn an_older_trial_does_not_say_that_no_relay_answers() {
        let entries = Entries::default();
        let doubting = tokio::spawn({
            let entries = entries.clone();
            async move {
                let reached = |_| async {
                    tokio::time::sleep(TRIAL).await;
                    false
                };
                let silent = Silent::default();
                entries.doubt_by(relay(1), silent, reached, there).await;
            }
        });
        tokio::time::sleep(TRIAL / 2).await;
        entries.answers(relay(2));
        tokio::time::sleep(TRIAL / 2 + AGAIN / 2).await;
        assert!(!entries.unanswered());
        doubting.abort();
    }

    /// The task may be polled late, and see only then what was sent before.
    #[tokio::test(start_paused = true)]
    async fn what_is_seen_late_is_not_taken_for_sent_late() {
        let resends = Resends::default();
        resent(&resends, 5, 6);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let answered = Instant::now();
        let waiting = tokio::spawn({
            let resends = resends.clone();
            async move { to_answer(&resends, answered, SILENT, PATIENCE).await }
        });
        tokio::time::sleep(Duration::from_millis(1200)).await;
        resent(&resends, 6, 6);
        tokio::time::sleep(Duration::from_millis(4700)).await;
        assert!(!waiting.is_finished());
        resent(&resends, 7, 6);
        tokio::time::sleep(ANSWERED_IN + LOOK).await;
        assert!(waiting.is_finished());
    }

    /// Streams wait until the client goes another way.
    #[tokio::test(start_paused = true)]
    async fn streams_wait_until_the_client_goes_round_a_relay() {
        let entries = Entries::default();
        let _doubted = Doubted::new(&entries, relay(1));
        let worked = Arc::new(OnceLock::new());
        entries.go_round_by(Box::new({
            let (entries, worked) = (entries.clone(), Arc::clone(&worked));
            move |_: &[SocketAddr]| {
                let _ = worked.set(entries.work());
                true
            }
        }));
        assert!(entries.go_round(relay(1)));
        assert_eq!(worked.get(), Some(&false));
        assert!(entries.work());
    }

    /// The client is asked again if it does not come back to a relay.
    #[tokio::test(start_paused = true)]
    async fn a_relay_is_come_back_to_in_the_end() {
        let entries = Entries::default();
        let refuses = Arc::new(std::sync::atomic::AtomicBool::new(false));
        entries.go_round_by(Box::new({
            let refuses = Arc::clone(&refuses);
            move |_: &[SocketAddr]| !refuses.load(std::sync::atomic::Ordering::SeqCst)
        }));
        assert!(entries.go_round(relay(1)));
        refuses.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(ROUND_FOR + LOOK).await;
        assert!(entries.avoids(relay(1)));
        refuses.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(ROUND_FOR).await;
        assert!(!entries.avoids(relay(1)));
    }

    /// Those tried may all be out of reach, though the network is there.
    #[tokio::test(start_paused = true)]
    async fn the_relays_are_tried_only_until_another_connection_is_made() {
        let entries = without_a_relay().await;
        let gone: std::io::Result<()> = Err(std::io::ErrorKind::NetworkUnreachable.into());
        entries.went(relay(1), &gone);
        let trying = tokio::spawn({
            let entries = entries.clone();
            async move { entries.enter(&Way(u32::MAX.into())).await }
        });
        settle().await;
        assert!(!trying.is_finished());
        entries.went(relay(9), &Ok(()));
        tokio::time::sleep(2 * AGAIN).await;
        let _scout = scout(trying.await.unwrap());
    }

    #[test]
    fn the_relays_known_are_tried_in_turn() {
        let mut state = State::default();
        for number in 1..=7 {
            state.know(relay(number));
        }
        let mut tried = HashSet::new();
        for _ in 0..3 {
            let relays = state.in_turn(None);
            assert_eq!(relays.len(), 7);
            tried.extend(relays.into_iter().take(MOST_NEW));
        }
        assert_eq!(tried.len(), 7);
        assert!(!state.in_turn(Some(relay(1))).contains(&relay(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_kept_until_the_system_has_sent_again() {
        for after in [2, 6, 9] {
            let sent = Duration::from_secs(after) + ANSWERED_IN;
            let took = kept_for(after).await;
            assert!(took >= sent && took <= sent + LOOK, "{after}: {took:?}");
        }
        // Not if that is long to come.
        assert!(kept_for(30).await < Duration::from_secs(1));
        // One that may have been sent before the relay answered is not the
        // last.
        let took = kept_for(1).await;
        let sent = Duration::from_secs(1 + 2) + ANSWERED_IN;
        assert!(took >= sent && took <= sent + LOOK, "{took:?}");
    }

    /// After an outage the client goes round the relay, which has long to
    /// answer on the connection, and comes back to it later.
    #[tokio::test(start_paused = true)]
    async fn streams_go_round_a_relay_after_an_outage() {
        let entries = Entries::default();
        let avoided = Arc::new(Mutex::new(Vec::new()));
        entries.go_round_by(Box::new({
            let avoided = Arc::clone(&avoided);
            move |relays: &[SocketAddr]| {
                *crate::locked(&avoided) = relays.to_vec();
                true
            }
        }));
        let silent = |lasted| Silent {
            lasted,
            ..Silent::default()
        };
        // Not after a short one.
        given_up_as(&entries, silent(SILENT), &[1], &[1]).await;
        assert!(crate::locked(&avoided).is_empty());

        let doubting = tokio::spawn({
            let entries = entries.clone();
            let silent = silent(Duration::from_secs(40));
            async move { given_up_as(&entries, silent, &[1], &[1]).await }
        });
        settle().await;
        assert!(!entries.work());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(entries.work());
        assert_eq!(*crate::locked(&avoided), [relay(1)]);
        assert!(doubting.await.unwrap() >= Duration::from_secs(40));
        tokio::time::sleep(ROUND_FOR).await;
        assert!(crate::locked(&avoided).is_empty());
    }

    /// Another connection may show only later that its relay holds back, or
    /// never.
    #[tokio::test(start_paused = true)]
    async fn streams_go_round_every_relay_connected_to_through_an_outage() {
        let entries = Entries::default();
        let avoided = Arc::new(Mutex::new(Vec::new()));
        entries.go_round_by(Box::new({
            let avoided = Arc::clone(&avoided);
            move |relays: &[SocketAddr]| {
                *crate::locked(&avoided) = relays.to_vec();
                true
            }
        }));
        let _links = [1, 2, 3].map(|number| entries.link(relay(number)));
        drop(entries.link(relay(4)));
        let doubt = |number, lasted| {
            let entries = entries.clone();
            tokio::spawn(async move {
                let silent = Silent {
                    lasted,
                    ..Silent::default()
                };
                let reached = |_| async { true };
                entries
                    .doubt_by(relay(number), silent, reached, there)
                    .await;
            })
        };
        let first = doubt(1, Duration::from_secs(40));
        settle().await;
        assert_eq!(*crate::locked(&avoided), [1, 2, 3].map(relay));
        // One found silent later holds nothing up, though it was not for long.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let second = doubt(2, SILENT);
        settle().await;
        assert!(entries.work() && !entries.stalled());
        assert!(!first.is_finished() && !second.is_finished());
        // A connection made since is as any other.
        let third = doubt(5, SILENT);
        settle().await;
        assert!(!entries.work());
        assert!(!crate::locked(&avoided).contains(&relay(5)));
        for each in [first, second, third] {
            each.await.unwrap();
        }
        tokio::time::sleep(ROUND_FOR).await;
        assert!(crate::locked(&avoided).is_empty() && entries.work());
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_to_enter_by_is_always_left() {
        let entries = Entries::default();
        entries.go_round_by(Box::new(|_: &[SocketAddr]| true));
        let _links: Vec<_> = (1..=20).map(|number| entries.link(relay(number))).collect();
        assert!(entries.go_round(relay(9)));
        let avoided = crate::locked(&entries.0.state).avoided.clone();
        assert_eq!(avoided.len(), MOST_AVOIDED);
        assert!(avoided.contains(&relay(9)));
        assert!(!entries.go_round(relay(20)));
    }

    /// One connection may have gone silent only near the end of an outage.
    #[tokio::test(start_paused = true)]
    async fn streams_go_round_every_relay_after_an_outage() {
        let entries = Entries::default();
        entries.go_round_by(Box::new(|_: &[SocketAddr]| true));
        let answers = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let doubt = |number| {
            let (entries, answers) = (entries.clone(), Arc::clone(&answers));
            let silent = Silent {
                lasted: SILENT,
                ..Silent::default()
            };
            tokio::spawn(async move {
                let reached = |_| {
                    let answers = answers.load(std::sync::atomic::Ordering::SeqCst);
                    async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        answers
                    }
                };
                entries
                    .doubt_by(relay(number), silent, reached, there)
                    .await;
            })
        };
        let first = doubt(1);
        tokio::time::sleep(Duration::from_secs(30)).await;
        let second = doubt(2);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!entries.work());
        answers.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(entries.work());
        assert!(!first.is_finished() && !second.is_finished());
    }

    /// A client that cannot has streams wait, and the connection given up soon.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_cannot_go_round_a_relay_gives_up_its_connection() {
        let entries = Entries::default();
        entries.go_round_by(Box::new(|_: &[SocketAddr]| false));
        let silent = Silent {
            lasted: Duration::from_secs(40),
            ..Silent::default()
        };
        let took = given_up_as(&entries, silent, &[1], &[1]).await;
        assert!(
            took >= TO_ANSWER && took < TO_ANSWER + ANSWERED_IN + LOOK,
            "{took:?}"
        );
        assert_eq!(crate::locked(&entries.0.state).avoided, []);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_from_an_address_that_is_gone_is_given_up() {
        for (from, kept) in [(HERE, true), (IpAddr::from([192, 0, 2, 201]), false)] {
            let silent = Silent {
                lasted: SILENT,
                from: Some(from),
                ..Silent::default()
            };
            let took = given_up_as(&Entries::default(), silent, &[1], &[1]).await;
            assert_eq!(took >= SILENT, kept, "{took:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_kept_while_no_relay_answers() {
        for known in [&[1, 2][..], &[1]] {
            let entries = Entries::default();
            let took = given_up(&entries, known, &[]).await;
            assert!(took >= PATIENCE, "{took:?}");
            assert!(entries.unanswered());
            entries.answers(relay(1));
            assert!(!entries.unanswered());
            assert!(entries.check(relay(1)).is_ok());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn streams_wait_while_a_connection_is_in_doubt() {
        let entries = Entries::default();
        let doubted = Doubted::new(&entries, relay(1));
        let stream = waiting(&entries).await;
        assert!(!stream.is_finished());
        drop(doubted);
        assert!(matches!(stream.await.unwrap(), Ok(Enter::Freely)));
    }
}

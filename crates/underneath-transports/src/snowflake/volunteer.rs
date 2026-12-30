//! One volunteer: how the broker is asked for it, and its data channel.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use super::channel::{Channel, MESSAGE};
use super::frames::Reader;
use super::ice::{self, Ice};
use super::identity::Identity;
use super::sdp::{self, Answer};
use super::seen::Gathering;
use super::sockets::Sockets;
use super::stun::Message;
use super::{Shared, clock};
use crate::{Connect, Peers};

/// The longest datagram that is taken in.
const DATAGRAM: usize = 2048;

/// How many datagrams are taken in before something else has its turn, and how
/// many may wait to be sent.
const TURN: usize = 128;
const MOST_WAITING: usize = 1024;

/// How many datagrams are sent at once at least, and how long the others then
/// wait: as short as a timer is. A volunteer's socket has room for about
/// ninety, unless it was given more, and loses the rest.
const AT_ONCE: u32 = 8;
const PAUSE: Duration = Duration::from_millis(1);

/// The length of a datagram that is full.
const WHOLE: u32 = 1200;

/// How much may be on the way to the volunteer: at first and at most.
const FIRST_LIMIT: usize = 48 * 1024;
const LARGEST_LIMIT: usize = 768 * 1024;

/// How long data takes there and back, if nothing has shown it.
const ROUND_TRIP: Duration = Duration::from_millis(150);

pub(super) struct Volunteer<P> {
    sockets: Sockets<P>,
    ice: Ice,
    channel: Channel,
    reader: Reader,
    datagrams: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Up to when the datagrams sent so far have used the time.
    used: Instant,
    buffer: Vec<u8>,
    /// When it was found, when its channel opened, and when anything of it
    /// last came.
    pub(super) found: Instant,
    opened: Option<Instant>,
    pub(super) heard: Instant,
    /// The kind of address translation the broker was told.
    pub(super) told: &'static str,
    pace: Pace,
}

/// How much may be on the way: twice what arrives in the time there and back,
/// so that the way is full and little waits on it.
struct Pace {
    limit: usize,
    /// How much was sent since the start, and how much of it had arrived at
    /// the start of this round.
    sent: usize,
    arrived: usize,
    round: Instant,
    round_trip: Duration,
}

impl Pace {
    fn new(now: Instant) -> Self {
        Self {
            limit: FIRST_LIMIT,
            sent: 0,
            arrived: 0,
            round: now,
            round_trip: ROUND_TRIP,
        }
    }

    /// Returns how much more may be sent, of which `on_the_way` has not
    /// arrived.
    fn room(&mut self, on_the_way: usize, round_trip: Option<Duration>, now: Instant) -> usize {
        if let Some(took) = round_trip {
            // Waiting on the way makes it longer, so that the least counts.
            self.round_trip = self.round_trip.min(took).max(Duration::from_millis(10));
        }
        let passed = now.duration_since(self.round);
        if passed >= self.round_trip {
            let arrived = self.sent.saturating_sub(on_the_way);
            let of_round = arrived.saturating_sub(self.arrived).saturating_mul(2);
            if of_round > self.limit {
                self.limit = of_round.min(LARGEST_LIMIT);
            } else if on_the_way > 0 {
                // It shrinks slowly: one round says little.
                let less = self.limit.saturating_sub(self.limit / 16);
                self.limit = less.max(of_round).max(FIRST_LIMIT);
            }
            self.arrived = arrived;
            self.round = now;
        }
        self.limit.saturating_sub(on_the_way)
    }

    /// Returns how long after a full datagram the next may follow: what may be on
    /// the way is spread over most of the time there and back.
    fn apart(&self) -> Duration {
        let datagrams = u32::try_from(self.limit / MESSAGE).unwrap_or(1).max(1);
        let most = self.round_trip.saturating_mul(4);
        let apart = most.checked_div(datagrams.saturating_mul(5));
        apart.unwrap_or(PAUSE).min(PAUSE)
    }
}

impl<P: Peers> Volunteer<P> {
    /// Finds a volunteer: asks STUN servers and connects to the broker at the
    /// same time, and then gives it an offer.
    pub(super) async fn find<C: Connect<Peers = P>>(shared: Arc<Shared<C>>) -> Result<Self> {
        let mut sockets = Sockets::open(&*shared.connect, &[false, true]).await?;
        let mut lookups: Vec<_> = (0..shared.stun.len())
            .map(|server| {
                let shared = Arc::clone(&shared);
                let found = async move { shared.found(server).await.unwrap_or_default() };
                Some(Box::pin(found))
            })
            .collect();
        let mut gathering = Gathering::new(clock());
        let mut reaching = pin!(shared.broker.reach(&*shared.connect, &shared.tls));
        let mut open = None;
        let mut timer = Box::pin(tokio::time::sleep(Duration::ZERO));
        let mut buffer = vec![0; DATAGRAM];
        let open = std::future::poll_fn(|cx| {
            let now = clock();
            if open.is_none()
                && let Poll::Ready(reached) = reaching.as_mut().poll(cx)
            {
                open = Some(reached?);
            }
            for lookup in &mut lookups {
                if let Some(running) = lookup
                    && let Poll::Ready(found) = running.as_mut().poll(cx)
                {
                    *lookup = None;
                    gathering.add(&found, now)?;
                }
            }
            while let Poll::Ready(received) = sockets.poll_receive(cx, &mut buffer) {
                let (from, length) = received?;
                if let Some(message) = Message::read(buffer.get(..length).unwrap_or_default()) {
                    gathering.input(&message, from, now);
                }
            }
            while let Some((to, message)) = gathering.message(now) {
                // It is asked again, so one that has to wait may be lost.
                let _ = sockets.poll_send(cx, to, &message);
            }
            let enough = gathering.enough(lookups.iter().any(Option::is_some));
            if enough <= now
                && let Some(open) = open.take()
            {
                return Poll::Ready(Ok::<_, Error>(open));
            }
            let wakes = gathering.due().into_iter();
            let wakes = wakes.chain((enough > now).then_some(enough)).min();
            if let Some(wakes) = wakes {
                timer.as_mut().reset(wakes.into());
                if timer.as_mut().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
            }
            Poll::Pending
        })
        .await?;

        let identity = Identity::new()?;
        let (name, password) = (ice::secret(8)?, ice::secret(24)?);
        let mut random = [0; 16];
        aws_lc_rs::rand::fill(&mut random).map_err(Error::other)?;
        let [label, session] = [random.first_chunk::<8>(), random.last_chunk::<8>()]
            .map(|half| half.map_or(0, |half| u64::from_be_bytes(*half)));
        let told = shared.nat(gathering.differs());
        let offer = sdp::offer(
            // It has to fit in 63 bits.
            session >> 1,
            (&name, &password),
            &identity.fingerprint(),
            &gathering.seen(),
        );
        let asking = shared.broker.ask::<C>(open, &offer, told, &shared.bridge);
        let answer = Answer::read(&asking.await?).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "snowflake's broker gives the answer of a volunteer that is none",
            )
        })?;
        let now = clock();
        Ok(Self {
            sockets,
            ice: Ice::new(
                (&name, &password),
                (&answer.name, &answer.password),
                answer.addresses,
                now,
            )?,
            channel: Channel::new(
                identity,
                answer.fingerprint,
                answer.waits,
                format!("snowflake-{label:016x}"),
                now,
            )?,
            reader: Reader::default(),
            datagrams: VecDeque::new(),
            used: now,
            buffer,
            found: now,
            opened: None,
            heard: now,
            told,
            pace: Pace::new(now),
        })
    }

    /// Returns whether its channel is open.
    pub(super) fn is_open(&self) -> bool {
        self.channel.is_open()
    }

    /// Returns how much more it may be given.
    pub(super) fn room(&mut self, now: Instant) -> usize {
        let on_the_way = self.channel.on_the_way();
        self.pace.room(on_the_way, self.ice.round_trip(), now)
    }

    /// Gives it a message for the server, of at most [`MESSAGE`] bytes.
    pub(super) fn send(&mut self, message: &[u8], now: Instant) -> Result<()> {
        debug_assert!(message.len() <= MESSAGE, "it would take two packets");
        self.pace.sent = self.pace.sent.saturating_add(message.len());
        self.channel.send(message, now)
    }

    /// Goes on as far as it can. Gives `take` each packet of the server, and
    /// returns whether anything came.
    ///
    /// # Errors
    ///
    /// Fails once the volunteer has gone.
    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        mut take: impl FnMut(&[u8]),
    ) -> Result<bool> {
        let mut came = false;
        for _ in 0..TURN {
            let received = self.sockets.poll_receive(cx, &mut self.buffer);
            let Poll::Ready(received) = received else {
                break;
            };
            let (from, length) = received?;
            came = true;
            let datagram = self.buffer.get(..length).unwrap_or_default();
            if let Some(message) = Message::read(datagram) {
                self.ice.input(&message, from, now);
            } else if self.ice.knows(from)
                // As RFC 7983 tells DTLS from the rest.
                && datagram.first().is_some_and(|first| (20..64).contains(first))
            {
                self.channel.input(datagram, now)?;
                self.read(now, &mut take)?;
            }
        }
        if let Some(answered) = self.ice.answered() {
            self.heard = self.heard.max(answered);
        }
        if self.channel.due().is_some_and(|due| due <= now) {
            self.channel.tick(now)?;
            self.read(now, &mut take)?;
        }
        self.datagrams.extend(self.ice.messages(now)?);
        if self.channel.is_open() {
            self.opened.get_or_insert(now);
        }
        self.pass_on(cx);
        Ok(came)
    }

    /// Gives `take` each packet of the server that has come.
    fn read(&mut self, now: Instant, take: &mut impl FnMut(&[u8])) -> Result<()> {
        let data = self.channel.received();
        if !data.is_empty() {
            self.heard = now;
            self.reader.input(&data, take)?;
        }
        Ok(())
    }

    /// Sends what the channel and ICE have to send.
    pub(super) fn pass_on(&mut self, cx: &mut Context<'_>) {
        if let Some(way) = self.ice.way() {
            while self.datagrams.len() < MOST_WAITING
                && let Some(packet) = self.channel.packet()
            {
                self.datagrams.push_back((way, packet));
            }
        }
        let now = clock();
        let apart = self.pace.apart();
        let at_once = apart.saturating_mul(AT_ONCE).max(PAUSE.saturating_mul(2));
        self.used = self.used.max(now.checked_sub(at_once).unwrap_or(now));
        while self.used < now
            && let Some((to, datagram)) = self.datagrams.front()
        {
            if self.sockets.poll_send(cx, *to, datagram).is_pending() {
                break;
            }
            // Those that only acknowledge are short, and take as little time.
            let length = u32::try_from(datagram.len()).unwrap_or(u32::MAX);
            let takes = apart.saturating_mul(length).checked_div(WHOLE);
            let takes = takes.unwrap_or(apart);
            self.datagrams.pop_front();
            self.used = self.used.checked_add(takes).unwrap_or(now);
        }
    }

    /// When there is something to do though nothing comes.
    pub(super) fn due(&self, now: Instant) -> Option<Instant> {
        let sends = (!self.datagrams.is_empty())
            .then(|| self.used.checked_add(PAUSE))
            .flatten();
        [self.channel.due(), self.ice.due(now), sends]
            .into_iter()
            .flatten()
            .min()
    }

    /// Tells it that it is no longer needed.
    pub(super) fn close(&mut self, cx: &mut Context<'_>) {
        self.channel.close();
        self.pass_on(cx);
    }
}

/// A volunteer being looked for.
pub(super) type Finding<P> = Pin<Box<dyn Future<Output = Result<Volunteer<P>>> + Send>>;

#[cfg(test)]
mod tests {
    use super::*;

    /// What arrives grows with what may be on the way, up to what the way
    /// carries.
    #[test]
    fn the_way_is_kept_full_and_little_waits_on_it() {
        let start = Instant::now();
        let mut pace = Pace::new(start);
        let trip = Duration::from_millis(100);
        let mut on_the_way = 0;
        for (rounds, carries) in [(0_u32..20, 200_000), (20..80, 60_000)] {
            for round in rounds {
                let room = pace.room(on_the_way, Some(trip), start + trip * round);
                pace.sent += room;
                on_the_way += room;
                on_the_way -= on_the_way.min(carries);
            }
            assert!(
                (carries * 3 / 2..=carries * 9 / 4).contains(&pace.limit),
                "{}",
                pace.limit
            );
        }
    }

    /// What may be on the way leaves in most of the time there and back.
    #[test]
    fn datagrams_are_spread_over_the_time_they_take() {
        let mut pace = Pace::new(Instant::now());
        pace.round_trip = Duration::from_millis(100);
        for limit in [FIRST_LIMIT, 200_000, LARGEST_LIMIT] {
            pace.limit = limit;
            let datagrams = u32::try_from(limit / MESSAGE).unwrap();
            let takes = pace.apart() * datagrams;
            let most = Duration::from_millis(80);
            assert!(takes <= most && takes > most / 2, "{takes:?}");
        }
    }
}

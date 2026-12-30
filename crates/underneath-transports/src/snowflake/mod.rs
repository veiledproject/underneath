//! snowflake: a connection carried by volunteers.
//!
//! A volunteer is a program such as a web page that somebody has open. A broker
//! names one to the client, which reaches it as WebRTC does, by datagrams, and
//! whoever watches sees what looks like a call. The volunteer passes on what
//! comes to the bridge.
//!
//! It follows the Tor Project's snowflake, whose client, broker and server
//! define the protocol. Volunteers come and go, so the packets that pass
//! through one are those of [`kcp`](crate::kcp), which makes a stream of them
//! that goes on through the next, and in it is one stream of
//! [`smux`](crate::smux). The server tells clients apart by an identifier that
//! each sends first through every volunteer.
//!
//! [`broker`] asks for a volunteer, [`seen`] finds out where it can reach the
//! client, [`ice`] finds a way to it, and [`channel`] is the connection over
//! that way.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::time::Sleep;
use tokio_rustls::TlsConnector;

use self::broker::Broker;
use self::seen::Kind;
use self::volunteer::{Finding, Volunteer};
use crate::driven::Carried;
use crate::kcp::Kcp;
use crate::smux::Stream;
use crate::{Connect, Server, web};

mod amp;
mod broker;
mod channel;
mod crc32c;
mod frames;
mod ice;
mod identity;
mod json;
mod order;
mod sctp;
mod sdp;
mod seen;
mod sockets;
mod sqs;
mod stun;
#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail on a fault"
)]
mod tests;
mod volunteer;

/// The bridge that a line without one means.
const DEFAULT_BRIDGE: &str = "2B280B23E1107BB62ABFC40DDCC8824814F80A72";

/// The most STUN servers and volunteers that a line can ask for.
const MOST_STUN: usize = 32;
const MOST_VOLUNTEERS: usize = 8;

/// What a client sends first, before its identifier.
const TOKEN: [u8; 8] = [0x12, 0x93, 0x60, 0x5d, 0x27, 0x81, 0x75, 0xf5];

/// How many packets may be on their way in each direction, and how many bytes
/// the bridge may have on their way.
const WINDOW: u32 = 2048;
const ROOM: u32 = 0x20_0000;

/// The least time, in milliseconds, before a packet is sent again through a
/// volunteer that is still there: it loses none, but the bridge may.
const RESENT: u32 = 1_500;

/// How much is passed on at a time, and how much may wait to be sent.
const PASSED: usize = 0x2_0000;
const FRAME: usize = 0x4000;

/// How long a volunteer may be silent before another is looked for: one that
/// is there answers more often than that, and this one missed three requests.
const DOUBTED: Duration = Duration::from_secs(3);

/// How long the bridge may leave data without an answer, or be silent, before
/// another volunteer is looked for. It speaks every ten seconds.
const OWED: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_secs(22);

/// How long a volunteer may take until its channel is open before another is
/// looked for beside it, and in all.
const SLOW: Duration = Duration::from_millis(3_500);
const PATIENCE: Duration = Duration::from_secs(10);

/// How long the client waits before it looks for a volunteer again: after one
/// was looked for, and after some were not found, first and at most.
const PAUSE: Duration = Duration::from_secs(1);
const FIRST_REST: Duration = Duration::from_millis(500);
const LONGEST_REST: Duration = Duration::from_secs(10);

/// How many volunteers are looked for before the connection fails, and how
/// many at once beside those that are kept.
const TRIES: u32 = 4;
const BESIDE: usize = 2;

/// How long the connection lasts without a word of the bridge, which keeps
/// what it has for a client for as long.
const SILENT: Duration = Duration::from_secs(60);

/// How often the client shows the bridge that it is there, and how often a
/// volunteer that is not in use that it still is. That one ends a channel
/// after thirty seconds without anything.
const SHOWN: Duration = Duration::from_secs(10);
const SPARED: Duration = Duration::from_secs(15);

/// How long a lookup of a STUN server may take.
const LOOKUP: Duration = Duration::from_secs(5);

/// Returns the time, which the tests can stop.
fn clock() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// Returns the time `by` after `at`.
fn after(at: Instant, by: Duration) -> Instant {
    at.checked_add(by).unwrap_or(at)
}

/// A bridge, as its line describes it.
pub(super) struct Bridge {
    broker: Broker,
    stun: Vec<(String, u16)>,
    /// The identity of the bridge, in hexadecimal digits.
    fingerprint: String,
    volunteers: usize,
    /// The hash of the certificate of what leads to the broker, if the line
    /// gives it.
    pinned: Option<[u8; 32]>,
    /// Whether the name of that is left out of the handshake.
    is_nameless: bool,
}

impl Bridge {
    /// Reads the parameters of a bridge line: `url`, the address of the broker;
    /// `front` or `fronts`, the websites it is reached behind; `ampcache`, or
    /// `sqsqueue` with `sqscreds`, other ways to it; `ice`, the STUN servers;
    /// `max`, how many volunteers are kept; `fingerprint`, the bridge they are
    /// to reach; `utls-nosni`; and `cert` if the certificate of the website is
    /// one that no authority of the web vouches for. Anything not known is left
    /// alone, `utls-imitate` too: the TLS here is that of rustls.
    pub(super) fn read<'a>(
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> std::result::Result<Self, &'static str> {
        let (mut url, mut front, mut fronts) = (None, None, None);
        let (mut cache, mut queue, mut credentials) = (None, None, None);
        let (mut stun, mut most, mut bridge) = (None, None, None);
        let (mut nameless, mut cert) = (None, None);
        for (name, value) in parameters {
            let known = match name {
                "url" => &mut url,
                "front" => &mut front,
                "fronts" => &mut fronts,
                "ampcache" => &mut cache,
                "sqsqueue" => &mut queue,
                "sqscreds" => &mut credentials,
                "ice" => &mut stun,
                "max" => &mut most,
                "fingerprint" => &mut bridge,
                "utls-nosni" => &mut nameless,
                "cert" => &mut cert,
                _ => continue,
            };
            known.get_or_insert(value.trim());
        }
        let list = |given: Option<&'a str>| -> Vec<&'a str> {
            let given = given.filter(|text| !text.is_empty());
            given.into_iter().flat_map(|all| all.split(',')).collect()
        };
        let given = |text: Option<&'a str>| text.filter(|text| !text.is_empty());
        let stun = list(stun);
        if stun.len() > MOST_STUN {
            return Err("a snowflake bridge line names more than 32 STUN servers");
        }
        let bridge = bridge.unwrap_or(DEFAULT_BRIDGE);
        if bridge.len() != 40 || !bridge.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return Err("the fingerprint of a snowflake bridge line has not 40 hexadecimal digits");
        }
        Ok(Self {
            broker: Broker::read(
                given(url),
                &list(fronts.or(front)),
                given(cache),
                given(queue).map(|queue| (queue, credentials)),
            )?,
            stun: stun
                .into_iter()
                .map(stun_server)
                .collect::<Option<_>>()
                .ok_or("the ice of a snowflake bridge line names what is no STUN server")?,
            fingerprint: bridge.to_owned(),
            volunteers: most
                .map_or(Ok(1), str::parse::<usize>)
                .map_err(|_| "the max of a snowflake bridge line is not a number")?
                .clamp(1, MOST_VOLUNTEERS),
            pinned: cert
                .map(|cert| {
                    web::pinned(cert).ok_or("the cert of a snowflake bridge line cannot be read")
                })
                .transpose()?,
            is_nameless: nameless.is_some_and(|text| {
                text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("yes")
            }),
        })
    }

    /// Returns what leads to the broker, and after that the STUN servers.
    pub(super) fn servers(&self) -> Vec<Server<'_>> {
        let stun = self.stun.iter().map(|(host, port)| Server {
            host,
            port: *port,
            datagrams: true,
        });
        self.broker.servers().chain(stun).collect()
    }
}

/// Reads the address of a STUN server, such as `stun:stun.example:3478`.
fn stun_server(text: &str) -> Option<(String, u16)> {
    let at = text.trim().strip_prefix("stun:")?;
    let (host, port) = match at.rsplit_once(':') {
        // An address of IPv6 has them too, but is in brackets.
        Some((host, port)) if !port.ends_with(']') => {
            (host, port.parse().ok().filter(|port| *port > 0)?)
        }
        _ => (at, 3478),
    };
    let host = match host.strip_prefix('[') {
        Some(host) => {
            let host = host.strip_suffix(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            host
        }
        None => host,
    };
    web::name(host)?;
    Some((host.to_owned(), port))
}

/// What the search for each volunteer shares.
struct Shared<C> {
    connect: Arc<C>,
    broker: Broker,
    tls: TlsConnector,
    /// The STUN servers that are asked.
    stun: Vec<Stun>,
    bridge: String,
    /// The kind of address translation, once it is known, and whether the
    /// client failed to reach a volunteer that only an open one reaches.
    kind: Mutex<Option<Kind>>,
    is_closed: AtomicBool,
}

struct Stun {
    /// Its place among the servers of the line.
    place: usize,
    found: Mutex<Option<Vec<SocketAddr>>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<C: Connect> Shared<C> {
    fn new(bridge: Bridge, roots: RootCertStore, connect: C) -> Result<Self> {
        let mut tls = web::configuration(bridge.pinned, roots)?;
        tls.enable_sni = !bridge.is_nameless;
        let doors = bridge.broker.servers().count();
        let mut stun: Vec<usize> = (doors..doors.saturating_add(bridge.stun.len())).collect();
        // Half of them, so that no one of them sees every client.
        if stun.len() > 2 {
            let mut left = stun.len().div_ceil(2);
            let mut chosen = Vec::new();
            while left > 0 {
                let mut chance = [0; 4];
                aws_lc_rs::rand::fill(&mut chance).map_err(Error::other)?;
                let chance = usize::try_from(u32::from_le_bytes(chance)).unwrap_or(0);
                chosen.push(stun.swap_remove(chance.checked_rem(stun.len()).unwrap_or(0)));
                left = left.saturating_sub(1);
            }
            stun = chosen;
        }
        let stun = stun.into_iter().map(|place| Stun {
            place,
            found: Mutex::default(),
        });
        Ok(Self {
            connect: Arc::new(connect),
            broker: bridge.broker,
            tls: TlsConnector::from(Arc::new(tls)),
            stun: stun.collect(),
            bridge: bridge.fingerprint,
            kind: Mutex::default(),
            is_closed: AtomicBool::new(false),
        })
    }

    /// Returns the addresses of a STUN server, if it is found.
    async fn found(&self, server: usize) -> Option<Vec<SocketAddr>> {
        let server = self.stun.get(server)?;
        if let Some(found) = &*locked(&server.found) {
            return Some(found.clone());
        }
        let looking = self.connect.addresses(server.place);
        let found = tokio::time::timeout(LOOKUP, looking).await.ok()?.ok()?;
        *locked(&server.found) = Some(found.clone());
        Some(found)
    }

    /// Returns the kind of address translation that the broker is told.
    /// `differs` says whether two servers saw different addresses.
    fn nat(&self, differs: Option<bool>) -> &'static str {
        if let Some(kind) = *locked(&self.kind) {
            kind.name()
        } else if differs == Some(true) {
            Kind::Strict.name()
        } else if self.is_closed.load(Ordering::Relaxed) {
            "unknown"
        } else {
            // It leaves the volunteers that anybody can reach to those that
            // reach no other, and mostly works.
            UNRESTRICTED
        }
    }
}

const UNRESTRICTED: &str = "unrestricted";

/// Reaches the bridge of the line, and returns the stream volunteers carry.
pub(super) async fn shake_hands<C: Connect>(bridge: Bridge, connect: C) -> Result<Carried> {
    shake_hands_trusting(bridge, web::roots(), connect).await
}

async fn shake_hands_trusting<C: Connect>(
    bridge: Bridge,
    roots: RootCertStore,
    connect: C,
) -> Result<Carried> {
    let mut tunnel = Tunnel::begin(bridge, roots, connect)?;
    std::future::poll_fn(|cx| tunnel.poll(cx, None)).await?;
    let (near, mut far) = tokio::io::duplex(PASSED);
    let driver = async move { std::future::poll_fn(|cx| tunnel.poll(cx, Some(&mut far))).await };
    Ok(Carried::new(near, driver))
}

type Asking = Pin<Box<dyn Future<Output = Option<Kind>> + Send>>;

/// The client's end of the connection.
struct Tunnel<C: Connect> {
    shared: Arc<Shared<C>>,
    /// How many volunteers are kept, the one in use among them.
    kept: usize,
    /// What the client sends first through each.
    greeting: [u8; 16],
    began: Instant,
    kcp: Kcp,
    stream: Stream,
    /// What came for Tor, and whether Tor has no more to send.
    for_tor: VecDeque<u8>,
    bridge_ended: bool,

    /// The volunteer in use, and those that could take its place, each with
    /// how much of the greeting it has, and when it is due more.
    active: Option<Volunteer<C::Peers>>,
    spares: Vec<Spare<C::Peers>>,
    /// Those whose channel is not open yet, and those that are looked for.
    opening: Vec<Volunteer<C::Peers>>,
    finding: Vec<Finding<C::Peers>>,
    /// Whether the kind of address translation is being found out.
    asking: Option<Asking>,

    /// How many volunteers in a row were not found or reached, and when
    /// another may be looked for.
    failures: u32,
    next: Instant,
    /// Whether the stream has begun.
    is_carrying: bool,
    /// When the bridge last spoke, through the volunteer in use and at all.
    heard: Instant,
    answered: Instant,
    /// Since when it has owed an answer.
    owed: Option<Instant>,
    /// When the client next shows that it is there.
    shows: Instant,
    timer: Pin<Box<Sleep>>,
}

struct Spare<P> {
    volunteer: Volunteer<P>,
    greeted: usize,
    due: Instant,
}

impl<C: Connect> Tunnel<C> {
    fn begin(bridge: Bridge, roots: RootCertStore, connect: C) -> Result<Self> {
        let mut client = [0; 8];
        aws_lc_rs::rand::fill(&mut client).map_err(Error::other)?;
        let mut conversation = [0; 4];
        aws_lc_rs::rand::fill(&mut conversation).map_err(Error::other)?;
        let mut greeting = [0; 16];
        for (place, byte) in greeting.iter_mut().zip(TOKEN.into_iter().chain(client)) {
            *place = byte;
        }
        // One message holds a packet with its length.
        let longest = channel::MESSAGE.saturating_sub(2);
        let mut kcp =
            Kcp::new(u32::from_le_bytes(conversation), longest, WINDOW).on_a_sure_way(RESENT);
        let (stream, open) = Stream::open(ROOM);
        kcp.send(&open);
        let now = clock();
        Ok(Self {
            kept: bridge.volunteers,
            shared: Arc::new(Shared::new(bridge, roots, connect)?),
            greeting,
            began: now,
            kcp,
            stream,
            for_tor: VecDeque::new(),
            bridge_ended: false,
            active: None,
            spares: Vec::new(),
            opening: Vec::new(),
            finding: Vec::new(),
            asking: None,
            failures: 0,
            next: now,
            is_carrying: false,
            heard: now,
            answered: now,
            owed: None,
            shows: after(now, SHOWN),
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        })
    }

    /// Goes on as far as it can. Without `far` it is done once a volunteer is
    /// reached, and with it once either side has ended.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut far: Option<&mut DuplexStream>,
    ) -> Poll<Result<()>> {
        loop {
            let now = clock();
            let mut moved = self.find(cx, now)?;
            moved |= self.open(cx, now)?;
            moved |= self.hear(cx, now)?;
            match &mut far {
                None if self.active.is_some() => return Poll::Ready(Ok(())),
                None => {}
                Some(far) => {
                    if !self.is_carrying {
                        self.is_carrying = true;
                        (self.heard, self.answered) = (now, now);
                    }
                    match self.carry(cx, far, now)? {
                        Carrying::Done => {
                            self.leave(cx);
                            return Poll::Ready(Ok(()));
                        }
                        Carrying::Moved => moved = true,
                        Carrying::Waits => {}
                    }
                    if after(self.answered, SILENT) <= now {
                        return Poll::Ready(Err(silent()));
                    }
                }
            }
            moved |= self.send(cx, now);
            if moved {
                continue;
            }
            let wakes = self.wakes(now);
            self.timer.as_mut().reset(wakes.into());
            ready!(self.timer.as_mut().poll(cx));
        }
    }

    /// The time as the packets have it.
    fn time(&self, now: Instant) -> u32 {
        let passed = now.duration_since(self.began).as_millis();
        // It starts again at zero after the largest.
        u32::try_from(passed & u128::from(u32::MAX)).unwrap_or(0)
    }

    /// Looks for volunteers as long as there are too few. Returns whether one
    /// was found.
    fn find(&mut self, cx: &mut Context<'_>, now: Instant) -> Result<bool> {
        if let Some(asking) = &mut self.asking
            && let Poll::Ready(kind) = asking.as_mut().poll(cx)
        {
            self.asking = None;
            *locked(&self.shared.kind) = kind;
        }
        let mut moved = false;
        if self.is_short(now) && self.next <= now {
            self.next = after(now, PAUSE);
            let finding = Volunteer::find(Arc::clone(&self.shared));
            self.finding.push(Box::pin(finding));
            moved = true;
        }
        let mut place = 0;
        while let Some(finding) = self.finding.get_mut(place) {
            let Poll::Ready(found) = finding.as_mut().poll(cx) else {
                place = place.saturating_add(1);
                continue;
            };
            drop(self.finding.swap_remove(place));
            moved = true;
            match found {
                Ok(volunteer) => {
                    if self.opening.is_empty() && self.active.is_none() && self.failures == 0 {
                        // Later, so that it takes nothing from the first.
                        let shared = Arc::clone(&self.shared);
                        self.asking
                            .get_or_insert_with(|| Box::pin(seen::kind(shared)));
                    }
                    self.opening.push(volunteer);
                }
                Err(error) => self.failed(error, now)?,
            }
        }
        Ok(moved)
    }

    /// Notes that a volunteer was not found, or not reached.
    fn failed(&mut self, error: Error, now: Instant) -> Result<()> {
        self.failures = self.failures.saturating_add(1);
        let others = self.finding.len().saturating_add(self.opening.len());
        if !self.is_carrying && self.failures >= TRIES && others == 0 {
            return Err(error);
        }
        let doubled = 1_u32.checked_shl(self.failures.saturating_sub(1).min(9));
        let rest = FIRST_REST.saturating_mul(doubled.unwrap_or(1));
        self.next = self.next.max(after(now, rest.min(LONGEST_REST)));
        Ok(())
    }

    /// Returns whether there are fewer volunteers than there should be.
    fn is_short(&self, now: Instant) -> bool {
        let kept = if self.is_carrying { self.kept } else { 1 };
        let hopeful = self.opening.iter();
        let hopeful = hopeful.filter(|each| after(each.found, SLOW) > now).count();
        let good = usize::from(self.active.is_some() && !self.is_doubted(now));
        let coming = self.finding.len().saturating_add(self.opening.len());
        [hopeful, good, self.spares.len(), self.finding.len()]
            .into_iter()
            .fold(0, usize::saturating_add)
            < kept
            && coming < kept.saturating_add(BESIDE)
    }

    /// Returns whether the volunteer in use, or the bridge behind it, has been
    /// silent for too long.
    fn is_doubted(&self, now: Instant) -> bool {
        self.doubted_at().is_none_or(|at| at <= now)
    }

    fn doubted_at(&self) -> Option<Instant> {
        let active = self.active.as_ref()?;
        let owed = self.owed.map(|since| after(since, OWED));
        let quiet = after(self.heard, QUIET).min(after(active.heard, DOUBTED));
        Some(owed.map_or(quiet, |owed| owed.min(quiet)))
    }

    /// Goes on with the volunteers whose channels are not open yet. Returns
    /// whether one is now.
    fn open(&mut self, cx: &mut Context<'_>, now: Instant) -> Result<bool> {
        let mut moved = false;
        let mut place = 0;
        while let Some(volunteer) = self.opening.get_mut(place) {
            let polled = volunteer.poll(cx, now, |_| ());
            let failure = match polled {
                Ok(_) if volunteer.is_open() => None,
                Ok(_) if after(volunteer.found, PATIENCE) > now => {
                    place = place.saturating_add(1);
                    continue;
                }
                Ok(_) => Some(Error::new(
                    ErrorKind::TimedOut,
                    "the volunteer that snowflake's broker named was not reached",
                )),
                Err(error) => Some(error),
            };
            moved = true;
            let volunteer = self.opening.swap_remove(place);
            if let Some(failure) = failure {
                if volunteer.told == UNRESTRICTED {
                    self.shared.is_closed.store(true, Ordering::Relaxed);
                }
                self.failed(failure, now)?;
                continue;
            }
            self.failures = 0;
            if self.is_doubted(now) {
                self.take(cx, volunteer, 0, now)?;
            } else {
                self.spare(cx, volunteer, now);
            }
        }
        Ok(moved)
    }

    /// Keeps a volunteer for later, if another is wanted.
    fn spare(&mut self, cx: &mut Context<'_>, mut volunteer: Volunteer<C::Peers>, now: Instant) {
        if self.spares.len().saturating_add(1) < self.kept {
            self.spares.push(Spare {
                volunteer,
                greeted: 0,
                due: after(now, SPARED),
            });
        } else {
            volunteer.close(cx);
        }
    }

    /// Goes on through `volunteer`, which has had `greeted` bytes of the
    /// greeting.
    fn take(
        &mut self,
        cx: &mut Context<'_>,
        mut volunteer: Volunteer<C::Peers>,
        greeted: usize,
        now: Instant,
    ) -> Result<()> {
        let rest = self.greeting.get(greeted..).unwrap_or_default();
        volunteer.send(rest, now)?;
        if let Some(mut before) = self.active.replace(volunteer) {
            before.close(cx);
        }
        // What was on its way is lost.
        self.kcp.send_again(self.time(now));
        self.heard = now;
        self.owed = (!self.kcp.is_done()).then_some(now);
        Ok(())
    }

    /// Takes in what came through volunteers, and goes on through another if
    /// the one in use has gone. Returns whether anything came.
    fn hear(&mut self, cx: &mut Context<'_>, now: Instant) -> Result<bool> {
        let mut moved = false;
        self.spares.retain_mut(|spare| {
            if spare.due <= now
                // The last byte is kept: with it the bridge would use it.
                && let Some(byte) = self.greeting.get(spare.greeted..)
                && let [byte, _, ..] = byte
            {
                spare.greeted = spare.greeted.saturating_add(1);
                spare.due = after(now, SPARED);
                if spare.volunteer.send(&[*byte], now).is_err() {
                    return false;
                }
            }
            let polled = spare.volunteer.poll(cx, now, |_| ());
            // One that is still there answers.
            polled.is_ok() && after(spare.volunteer.heard, DOUBTED) > now
        });
        let time = self.time(now);
        if let Some(active) = &mut self.active {
            let kcp = &mut self.kcp;
            let mut spoke = false;
            let polled = active.poll(cx, now, |packet| {
                spoke = true;
                kcp.input(packet, time);
            });
            if spoke {
                (self.heard, self.answered) = (now, now);
                self.owed = (!self.kcp.is_done()).then_some(now);
                let data = self.kcp.received();
                self.stream.input(&data, &mut self.for_tor)?;
            }
            if let Ok(came) = polled {
                moved |= came;
            } else {
                self.give_up(cx);
                moved = true;
            }
        }
        if self.is_doubted(now)
            && let Some(spare) = self.spares.pop()
        {
            // One that cannot be used is left out, and the next is tried.
            let _ = self.take(cx, spare.volunteer, spare.greeted, now);
            moved = true;
        }
        Ok(moved)
    }

    /// Leaves the volunteer in use. It is told, or it would go on taking what
    /// the bridge has for the client.
    fn give_up(&mut self, cx: &mut Context<'_>) {
        if let Some(mut volunteer) = self.active.take() {
            volunteer.close(cx);
        }
    }

    /// Passes on what came to `far`, and takes in what `far` has.
    fn carry(
        &mut self,
        cx: &mut Context<'_>,
        far: &mut DuplexStream,
        now: Instant,
    ) -> Result<Carrying> {
        let mut carrying = Carrying::Waits;
        while !self.for_tor.is_empty() {
            let (first, _) = self.for_tor.as_slices();
            let Poll::Ready(written) = Pin::new(&mut *far).poll_write(cx, first) else {
                break;
            };
            let written = written?;
            self.for_tor.drain(..written.min(self.for_tor.len()));
            carrying = Carrying::Moved;
            if let Some(update) = self.stream.taken(written) {
                self.kcp.send(&update);
            }
        }
        if self.stream.has_ended() && self.for_tor.is_empty() {
            return Ok(Carrying::Done);
        }
        if now >= self.shows {
            self.shows = after(now, SHOWN);
            self.kcp.send(&Stream::nothing());
            carrying = Carrying::Moved;
        }
        if self.bridge_ended {
            // Until what was sent has arrived.
            return Ok(if self.kcp.is_done() {
                Carrying::Done
            } else {
                carrying
            });
        }
        let most = self.stream.room().min(FRAME);
        if most > 0 && self.kcp.waiting() < FRAME {
            let mut room = [0; FRAME];
            let mut buffer = ReadBuf::new(room.get_mut(..most).unwrap_or_default());
            if let Poll::Ready(read) = Pin::new(far).poll_read(cx, &mut buffer) {
                read?;
                let frame = if buffer.filled().is_empty() {
                    self.bridge_ended = true;
                    Stream::end()
                } else {
                    self.stream.data(buffer.filled())
                };
                self.kcp.send(&frame);
                carrying = Carrying::Moved;
            }
        }
        Ok(carrying)
    }

    /// Gives the volunteer in use as many packets as it may have. Returns
    /// whether it had any.
    fn send(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let time = self.time(now);
        let Some(active) = &mut self.active else {
            return false;
        };
        let mut moved = false;
        while active.room(now) >= channel::MESSAGE
            && let Some(packet) = self.kcp.packet(time)
        {
            let mut message = Vec::with_capacity(packet.len().saturating_add(3));
            frames::add(&packet, &mut message);
            if active.send(&message, now).is_err() {
                self.give_up(cx);
                return true;
            }
            moved = true;
        }
        if moved {
            if !self.kcp.is_done() {
                self.owed.get_or_insert(now);
            }
            active.pass_on(cx);
        }
        moved
    }

    /// Tells every volunteer that it is no longer needed.
    fn leave(&mut self, cx: &mut Context<'_>) {
        let spares = self.spares.iter_mut().map(|spare| &mut spare.volunteer);
        let all = self.active.iter_mut().chain(spares);
        for volunteer in all.chain(&mut self.opening) {
            volunteer.close(cx);
        }
    }

    /// When there is something to do though nothing comes.
    fn wakes(&mut self, now: Instant) -> Instant {
        let time = self.time(now);
        let mut wakes = after(now, SHOWN);
        let mut sooner = |at: Option<Instant>| wakes = at.map_or(wakes, |at| wakes.min(at));
        if self.is_carrying {
            sooner(Some(self.shows.min(after(self.answered, SILENT))));
        }
        if self.is_short(now) {
            sooner(Some(self.next));
        }
        for each in &self.opening {
            sooner(each.due(now));
            let slow = Some(after(each.found, SLOW)).filter(|at| *at > now);
            sooner(slow.or(Some(after(each.found, PATIENCE))));
        }
        for each in &self.spares {
            sooner(each.volunteer.due(now));
            let is_due = each.greeted.saturating_add(1) < self.greeting.len();
            sooner(is_due.then_some(each.due));
            sooner(Some(after(each.volunteer.heard, DOUBTED)));
        }
        sooner(self.doubted_at().filter(|at| *at > now));
        if let Some(active) = &mut self.active {
            sooner(active.due(now));
            if active.room(now) >= channel::MESSAGE {
                let due = self.kcp.due(time);
                sooner(due.map(|due| after(now, Duration::from_millis(due.into()))));
            }
        }
        // Never at once: what is due now was done, and a packet's time is in
        // whole milliseconds.
        wakes.max(after(now, Duration::from_millis(1)))
    }
}

/// What became of passing data on.
enum Carrying {
    Moved,
    Waits,
    Done,
}

fn silent() -> Error {
    Error::new(
        ErrorKind::TimedOut,
        "the bridge behind snowflake's volunteers did not answer in time",
    )
}

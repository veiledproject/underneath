//! dnstt: a connection carried by questions to a DNS resolver.
//!
//! Tor's bytes go out as names under a domain, in questions to a resolver over
//! HTTPS, TLS or UDP, and come back as text in the answers. The resolver
//! passes the questions on to the domain's name server, which is the tunnel's:
//! whoever watches sees the resolver asked, and nobody else.
//!
//! It follows David Fifield's dnstt, whose client and server define the
//! protocol. The packets in the questions and answers are those of
//! [`kcp`](crate::kcp), which makes a stream of them. In it is an encrypted one
//! ([`noise`]), and in that one stream of [`smux`](crate::smux). The server
//! speaks only when it is asked, so the client asks as long as there is
//! something to come, and less and less often after that.
//!
//! Questions are told from those of other clients by an identifier in each,
//! and not by the resolver they come from. So the client goes on through
//! another resolver when one fails, and loses nothing.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsConnector;

use self::ways::{ANSWERED, Dial, Heard, Way};
use crate::driven::Carried;
use crate::kcp::Kcp;
use crate::smux::{FIRST_ROOM, Stream};
use crate::web::{self, Address};
use crate::{Connect, Server};

mod dns;
mod noise;
#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail on a fault"
)]
mod tests;
mod ways;

/// The most resolvers one line can name.
const MOST_RESOLVERS: usize = 8;

/// How many questions may be without an answer at once: an answer comes when
/// the tunnel's server has something to say. The server has at most 64 packets
/// on their way, and puts one in each answer.
const MOST_QUESTIONS: usize = 96;

/// How many packets may be on their way in each direction, as the server has it.
const WINDOW: u32 = 64;

/// The longest body of a resolver's answer.
const MOST: usize = 0x1_0000;

/// How many answers in a row have to bring a packet before more questions are
/// kept with the server than were.
const ENOUGH: u32 = 8;

/// How many questions without a packet follow the last of what is sent, spread
/// over the time there and back. The server keeps one question at a time, and
/// spends it on saying that a packet has come, before it has the reply. Without
/// these, the reply would wait for a question that is asked only once that
/// answer is here.
const SPARE: usize = 4;

/// The time between two of them before the time there and back is known.
const SPREAD: Duration = Duration::from_millis(50);

/// For how long after anything came or went one question is always with the
/// server, so that what it has to say comes at once.
const ATTENDED: Duration = Duration::from_secs(10);

/// How long the client waits before it asks again though nothing came: until
/// then, and at most. After that time the wait doubles each time.
const FIRST_WAIT: Duration = Duration::from_millis(500);
const LONGEST_WAIT: Duration = Duration::from_secs(5);

/// How long a resolver may give no answer of the tunnel's server before
/// another is asked, or the same on new connections if it is the only one.
/// The server answers within a second.
const PATIENCE: Duration = Duration::from_secs(4);
const PATIENCE_ALONE: Duration = Duration::from_secs(10);

/// How often in a row a resolver may fail before another is asked, before it
/// has worked and after.
const MOST_FAILURES: u32 = 3;
const MOST_FAILURES_PROVEN: u32 = 10;

/// How long nothing is asked after every resolver failed in turn: the first
/// time, and at most. The wait doubles each time.
const FIRST_REST: Duration = Duration::from_millis(100);
const LONGEST_REST: Duration = Duration::from_secs(2);

/// How long the tunnel lasts without an answer of its server.
const SILENT: Duration = Duration::from_secs(30);

/// How long a resolver that asks to be left alone is, if it does not say, and
/// at most.
const PAUSE: Duration = Duration::from_secs(10);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// How often the client shows the server that it is there, which ends a
/// tunnel after two minutes without anything.
const SHOWN: Duration = Duration::from_secs(30);

/// The most bytes in one frame, and how many may wait to be sent.
const FRAME: usize = 4088;
const MOST_WAITING: usize = 4096;

/// A bridge, as its line describes it.
pub(super) struct Bridge {
    resolvers: Vec<Arc<Resolver>>,
    /// The hash of the resolvers' certificates, if the line gives it.
    pinned: Option<[u8; 32]>,
    /// The public key of the tunnel's server.
    key: [u8; 32],
    domain: dns::Domain,
}

/// A resolver.
struct Resolver {
    /// Where the connection is made to.
    host: String,
    port: u16,
    /// The name TLS asks for, and has a certificate for.
    name: Option<rustls::pki_types::ServerName<'static>>,
    protocol: Protocol,
}

/// How a resolver is asked.
enum Protocol {
    /// Over HTTPS, by the name the requests are for and their path.
    Https {
        host: String,
        path: String,
    },
    Tls,
    Udp,
}

impl Bridge {
    /// Reads the parameters of a bridge line: `doh`, `dot` and `udp`, each the
    /// address of a resolver over that protocol, or of several with commas in
    /// between, tried in this order; `pubkey`, the key of the tunnel's server;
    /// `domain`; and `cert` if a resolver's certificate is one that no
    /// authority of the web vouches for. Anything not known is left alone.
    pub(super) fn read<'a>(
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> std::result::Result<Self, &'static str> {
        let (mut doh, mut dot, mut udp) = (None, None, None);
        let (mut key, mut domain, mut cert) = (None, None, None);
        for (name, value) in parameters {
            let known = match name {
                "doh" => &mut doh,
                "dot" => &mut dot,
                "udp" => &mut udp,
                "pubkey" => &mut key,
                "domain" => &mut domain,
                "cert" => &mut cert,
                _ => continue,
            };
            known.get_or_insert(value);
        }
        let each = |given: Option<&'a str>| given.into_iter().flat_map(|all| all.split(','));
        let resolvers = each(doh)
            .map(|url| {
                Resolver::over_https(url)
                    .ok_or("the doh of a dnstt bridge line is not an https address")
            })
            .chain(each(dot).map(|at| {
                Resolver::at(at, 853, Protocol::Tls)
                    .ok_or("the dot of a dnstt bridge line is not a resolver's host and port")
            }))
            .chain(each(udp).map(|at| {
                Resolver::at(at, 53, Protocol::Udp)
                    .ok_or("the udp of a dnstt bridge line is not a resolver's host and port")
            }));
        // One more than may be shows that there are too many.
        let resolvers: Vec<Arc<Resolver>> = resolvers
            .take(MOST_RESOLVERS.saturating_add(1))
            .map(|resolver| resolver.map(Arc::new))
            .collect::<std::result::Result<_, _>>()?;
        if resolvers.is_empty() {
            return Err("a dnstt bridge line names no resolver: it has no doh, dot or udp");
        }
        if resolvers.len() > MOST_RESOLVERS {
            return Err("a dnstt bridge line names more than eight resolvers");
        }
        Ok(Self {
            resolvers,
            pinned: cert
                .map(|cert| {
                    web::pinned(cert).ok_or("the cert of a dnstt bridge line cannot be read")
                })
                .transpose()?,
            key: key
                .and_then(in_hex)
                .ok_or("a dnstt bridge line has no pubkey of 64 hexadecimal digits")?,
            domain: domain.and_then(dns::Domain::read).ok_or(
                "a dnstt bridge line has no domain, or one that is no name or leaves too little \
                 room for data",
            )?,
        })
    }

    pub(super) fn servers(&self) -> Vec<Server<'_>> {
        self.resolvers
            .iter()
            .map(|resolver| Server {
                host: &resolver.host,
                port: resolver.port,
                datagrams: matches!(resolver.protocol, Protocol::Udp),
            })
            .collect()
    }
}

impl Resolver {
    fn over_https(url: &str) -> Option<Self> {
        let Address { host, port, path } = Address::read(url)?;
        let name = web::name(host)?;
        Some(Self {
            host: host.to_owned(),
            port,
            protocol: Protocol::Https {
                host: web::host_header(&name, port),
                path: web::escaped(path)?,
            },
            name: Some(name),
        })
    }

    /// Reads a host, with `port` where it names none.
    fn at(text: &str, port: u16, protocol: Protocol) -> Option<Self> {
        let (host, port) = if let Ok(address) = text.parse::<std::net::IpAddr>() {
            (address.to_string(), port)
        } else if let Some((host, port)) = text.rsplit_once(':') {
            let host = host.strip_prefix('[').map_or(Some(host), |host| {
                let host = host.strip_suffix(']')?;
                host.parse::<std::net::Ipv6Addr>().ok().map(|_| host)
            })?;
            (host.to_owned(), port.parse().ok().filter(|port| *port > 0)?)
        } else {
            (text.to_owned(), port)
        };
        Some(Self {
            name: Some(web::name(&host)?),
            host,
            port,
            protocol,
        })
    }
}

/// Reads a key in hexadecimal digits.
fn in_hex(text: &str) -> Option<[u8; 32]> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let bytes: Option<Vec<u8>> = pairs
        .iter()
        .map(|[high, low]| u8::try_from(digit(*high)? << 4 | digit(*low)?).ok())
        .collect();
    <[u8; 32]>::try_from(bytes?)
        .ok()
        .filter(|_| rest.is_empty())
}

/// Reaches the tunnel's server of `bridge`, and returns the stream it carries.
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
    let (near, mut far) = tokio::io::duplex(MOST);
    let driver = async move { std::future::poll_fn(|cx| tunnel.poll(cx, Some(&mut far))).await };
    Ok(Carried::new(near, driver))
}

/// How far the encryption of the tunnel is.
enum Secrecy {
    Begun(noise::Handshake),
    Kept {
        send: noise::Cipher,
        receive: noise::Cipher,
        stream: Stream,
    },
    /// The handshake failed.
    Failed,
}

/// The client's end of a tunnel.
struct Tunnel<C: Connect> {
    dial: Arc<Dial<C>>,
    resolvers: Vec<Arc<Resolver>>,
    /// The way to the resolver that is asked, and its place.
    way: Way<C>,
    resolver: usize,
    domain: dns::Domain,
    /// What the server knows this client by.
    client: [u8; 8],
    began: Instant,
    kcp: Kcp,
    secrecy: Secrecy,
    /// A message of the server that has not come whole.
    message: Vec<u8>,
    /// What came for Tor, and whether Tor has no more to send.
    for_tor: VecDeque<u8>,
    bridge_ended: bool,

    /// Until when each resolver is left alone.
    paused: Vec<Option<Instant>>,
    /// Whether the resolver has given an answer of the server. Until then it
    /// is asked one question at a time.
    proven: bool,
    /// How often in a row it has failed.
    failures: u32,
    /// How many resolvers in a row were given up, and until when nothing is
    /// asked because every one was.
    given_up: usize,
    /// How many ways there have been.
    ways: u64,
    rests: Option<Instant>,
    /// Since when the server has owed an answer, and when it last gave one.
    owed: Option<Instant>,
    heard: Instant,
    /// Until when the first resolver that asked to be left alone since then is.
    spared: Option<Instant>,

    /// How many questions without a packet are due, and how many answers in a
    /// row brought a packet.
    due: usize,
    brought: u32,
    /// How many more are to follow what was sent last.
    spare: usize,
    spare_next: Instant,
    /// When data last came or went, when the next question without one is
    /// due if nothing else is asked, and how long the wait after it is.
    active: Instant,
    next: Instant,
    wait: Duration,
    /// When the client next shows that it is there.
    shows: Instant,
    timer: Pin<Box<Sleep>>,
}

impl<C: Connect> Tunnel<C> {
    fn begin(bridge: Bridge, roots: RootCertStore, connect: C) -> Result<Self> {
        let mut client = [0; 8];
        aws_lc_rs::rand::fill(&mut client).map_err(Error::other)?;
        let mut conversation = [0; 4];
        aws_lc_rs::rand::fill(&mut conversation).map_err(Error::other)?;
        let mut kcp = Kcp::new(
            u32::from_le_bytes(conversation),
            bridge.domain.longest,
            WINDOW,
        );
        let (handshake, first) = noise::Handshake::begin(&bridge.key)?;
        kcp.send(&with_length(&first)?);
        let now = Instant::now();
        let mut tls = web::configuration(bridge.pinned, roots)?;
        let mut https = tls.clone();
        tls.alpn_protocols = vec![b"dot".to_vec()];
        https.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let dial = Arc::new(Dial {
            connect,
            https: TlsConnector::from(Arc::new(https)),
            tls: TlsConnector::from(Arc::new(tls)),
        });
        let first = bridge.resolvers.first().ok_or(ErrorKind::InvalidInput)?;
        Ok(Self {
            way: Way::new(Arc::clone(&dial), Arc::clone(first), 0),
            dial,
            resolver: 0,
            domain: bridge.domain,
            client,
            began: now,
            kcp,
            secrecy: Secrecy::Begun(handshake),
            message: Vec::new(),
            for_tor: VecDeque::new(),
            bridge_ended: false,
            paused: vec![None; bridge.resolvers.len()],
            proven: false,
            failures: 0,
            given_up: 0,
            ways: 0,
            rests: None,
            owed: None,
            heard: now,
            spared: None,
            due: 0,
            spare: 0,
            spare_next: now,
            brought: 0,
            active: now,
            next: now.checked_add(FIRST_WAIT).unwrap_or(now),
            wait: FIRST_WAIT,
            shows: now.checked_add(SHOWN).unwrap_or(now),
            timer: Box::pin(tokio::time::sleep(FIRST_WAIT)),
            resolvers: bridge.resolvers,
        })
    }

    /// Goes on as far as it can. Without `far` it is done once the server has
    /// answered the handshake, and with it once either side has ended.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut far: Option<&mut DuplexStream>,
    ) -> Poll<Result<()>> {
        loop {
            let now = Instant::now();
            let mut moved = self.hear(cx, now)?;
            self.read(now)?;
            match &mut far {
                None if matches!(self.secrecy, Secrecy::Kept { .. }) => {
                    return Poll::Ready(Ok(()));
                }
                None => {}
                Some(far) => match self.carry(cx, far, now)? {
                    Carrying::Done => return Poll::Ready(Ok(())),
                    Carrying::Moved => moved = true,
                    Carrying::Waits => {}
                },
            }
            self.check(now)?;
            moved |= self.ask(now)?;
            if moved {
                continue;
            }
            let wakes = self.wakes(now);
            self.timer.as_mut().reset(wakes);
            ready!(self.timer.as_mut().poll(cx));
        }
    }

    /// The time as the packets have it.
    fn clock(&self, now: Instant) -> u32 {
        let passed = now.duration_since(self.began).as_millis();
        // It starts again at zero after the largest.
        u32::try_from(passed & u128::from(u32::MAX)).unwrap_or(0)
    }

    /// Takes in what the resolver has said. Returns whether it said anything.
    fn hear(&mut self, cx: &mut Context<'_>, now: Instant) -> Result<bool> {
        if let Some(since) = now.checked_sub(ANSWERED) {
            // What was in them comes again by itself.
            self.way.forget(since, now);
        }
        let Poll::Ready(all) = self.way.poll(cx, now) else {
            return Ok(false);
        };
        let way = self.ways;
        for heard in all {
            match heard {
                Heard::Answer(answer) => match dns::packets(&answer) {
                    Some(packets) => self.answered(&packets, now),
                    None => self.failed(
                        Error::new(
                            ErrorKind::ConnectionRefused,
                            "the resolver got no answer from the tunnel's server",
                        ),
                        now,
                    )?,
                },
                Heard::Lost(error) => self.failed(error, now)?,
                Heard::Refused(pause) => {
                    let pause = pause.map_or(PAUSE, Duration::from_secs).min(LONGEST_PAUSE);
                    if let Some(paused) = self.paused.get_mut(self.resolver) {
                        *paused = now.checked_add(pause);
                        self.spared = self.spared.or(*paused);
                    }
                    self.give_up(
                        Error::new(
                            ErrorKind::InvalidData,
                            "the resolver refuses the questions, or is none at the address of \
                             the bridge's line",
                        ),
                        now,
                    )?;
                }
            }
            if self.ways != way {
                // Given up: the rest was said of what is no longer asked.
                break;
            }
        }
        Ok(true)
    }

    /// Takes in an answer of the server, with `packets`.
    fn answered(&mut self, packets: &[Vec<u8>], now: Instant) {
        self.proven = true;
        self.failures = 0;
        self.given_up = 0;
        self.heard = now;
        self.spared = None;
        let asked = self.way.asked();
        self.owed = (asked > 0).then_some(now);
        if packets.is_empty() {
            // The server had more questions than it had to say.
            self.brought = 0;
            if asked == 0 && now.duration_since(self.active) < ATTENDED {
                self.due = self.due.max(1);
            }
            return;
        }
        // It may have more. As long as every question brings something, there
        // are too few of them.
        self.brought = self.brought.saturating_add(1);
        let more = if self.brought >= ENOUGH { 2 } else { 1 };
        self.due = self.due.saturating_add(more).min(MOST_QUESTIONS);
        let clock = self.clock(now);
        for packet in packets {
            self.kcp.input(packet, clock);
        }
    }

    /// Notes that the resolver failed with `error`.
    fn failed(&mut self, error: Error, now: Instant) -> Result<()> {
        self.failures = self.failures.saturating_add(1);
        let most = if self.proven {
            MOST_FAILURES_PROVEN
        } else {
            MOST_FAILURES
        };
        if self.failures < most {
            return Ok(());
        }
        self.give_up(error, now)
    }

    /// Goes on to the next resolver. Fails with `error` if every one was given
    /// up before the server was reached through any.
    fn give_up(&mut self, error: Error, now: Instant) -> Result<()> {
        self.given_up = self.given_up.saturating_add(1);
        let all = self.resolvers.len();
        if matches!(self.secrecy, Secrecy::Begun(_)) && self.given_up >= all {
            return Err(error);
        }
        if let Some(rounds) = self.given_up.checked_div(all).filter(|rounds| *rounds > 0) {
            let doubled = 1_u32.checked_shl(u32::try_from(rounds).unwrap_or(9).min(9));
            let rest = FIRST_REST.saturating_mul(doubled.unwrap_or(1) / 2);
            self.rests = now.checked_add(rest.min(LONGEST_REST));
        }
        self.proven = false;
        self.failures = 0;
        self.owed = None;
        self.brought = 0;
        // The next that is not to be left alone, or the first that will be
        // asked again.
        let later = (self.resolver.saturating_add(1)..all).chain(0..=self.resolver);
        let until = |place: &usize| {
            let paused = self.paused.get(*place).copied().flatten();
            paused.filter(|until| *until > now)
        };
        self.resolver = later.min_by_key(until).unwrap_or(0);
        self.ways = self.ways.wrapping_add(1);
        if let Some(next) = self.resolvers.get(self.resolver) {
            self.way = Way::new(Arc::clone(&self.dial), Arc::clone(next), self.resolver);
        }
        // What was on its way is lost.
        self.kcp.send_again(self.clock(now));
        Ok(())
    }

    /// Reads the messages of the server that have come whole.
    fn read(&mut self, now: Instant) -> Result<()> {
        self.message.append(&mut self.kcp.received());
        let mut rest = self.message.as_slice();
        while let Some((length, after)) = rest.split_first_chunk::<2>()
            && let Some((message, after)) =
                after.split_at_checked(u16::from_be_bytes(*length).into())
        {
            rest = after;
            self.secrecy = match std::mem::replace(&mut self.secrecy, Secrecy::Failed) {
                Secrecy::Begun(handshake) => {
                    let (mut send, receive) = handshake.end(message)?;
                    let (stream, open) = Stream::open(FIRST_ROOM);
                    self.kcp.send(&with_length(&send.seal(&[], &open)?)?);
                    self.shows = now.checked_add(SHOWN).unwrap_or(now);
                    Secrecy::Kept {
                        send,
                        receive,
                        stream,
                    }
                }
                Secrecy::Kept {
                    send,
                    mut receive,
                    mut stream,
                } => {
                    stream.input(&receive.open(&[], message)?, &mut self.for_tor)?;
                    Secrecy::Kept {
                        send,
                        receive,
                        stream,
                    }
                }
                Secrecy::Failed => return Err(ErrorKind::InvalidData.into()),
            };
        }
        let left = rest.len();
        self.message
            .drain(..self.message.len().saturating_sub(left));
        Ok(())
    }

    /// Passes on what came to `far`, and takes in what `far` has.
    fn carry(
        &mut self,
        cx: &mut Context<'_>,
        far: &mut DuplexStream,
        now: Instant,
    ) -> Result<Carrying> {
        let Secrecy::Kept { send, stream, .. } = &mut self.secrecy else {
            return Ok(Carrying::Waits);
        };
        let kcp = &mut self.kcp;
        let mut say = |frame: &[u8]| -> Result<()> {
            kcp.send(&with_length(&send.seal(&[], frame)?)?);
            Ok(())
        };
        let mut carrying = Carrying::Waits;
        while !self.for_tor.is_empty() {
            let (first, _) = self.for_tor.as_slices();
            let Poll::Ready(written) = Pin::new(&mut *far).poll_write(cx, first) else {
                break;
            };
            let written = written?;
            self.for_tor.drain(..written.min(self.for_tor.len()));
            carrying = Carrying::Moved;
            self.active = now;
            if let Some(update) = stream.taken(written) {
                say(&update)?;
            }
        }
        if stream.has_ended() && self.for_tor.is_empty() {
            return Ok(Carrying::Done);
        }
        if now >= self.shows {
            self.shows = now.checked_add(SHOWN).unwrap_or(now);
            say(&Stream::nothing())?;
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
        let most = stream.room().min(FRAME);
        if most > 0 && self.kcp.waiting() < MOST_WAITING {
            let mut room = [0; FRAME];
            let mut buffer = ReadBuf::new(room.get_mut(..most).unwrap_or_default());
            if let Poll::Ready(read) = Pin::new(far).poll_read(cx, &mut buffer) {
                read?;
                self.active = now;
                let frame = if buffer.filled().is_empty() {
                    self.bridge_ended = true;
                    Stream::end()
                } else {
                    stream.data(buffer.filled())
                };
                self.kcp.send(&with_length(&send.seal(&[], &frame)?)?);
                carrying = Carrying::Moved;
            }
        }
        Ok(carrying)
    }

    /// Goes on to another resolver, or ends, if the server has been silent for
    /// too long.
    fn check(&mut self, now: Instant) -> Result<()> {
        if self.ends() <= now && matches!(self.secrecy, Secrecy::Kept { .. }) {
            return Err(silent());
        }
        if self.owed_until().is_some_and(|until| until <= now) {
            self.give_up(silent(), now)?;
        }
        Ok(())
    }

    /// When the resolver is given up unless an answer comes.
    fn owed_until(&self) -> Option<Instant> {
        self.owed?.checked_add(if self.resolvers.len() > 1 {
            PATIENCE
        } else {
            PATIENCE_ALONE
        })
    }

    /// When the tunnel ends unless an answer comes.
    fn ends(&self) -> Instant {
        // A resolver that is left alone is not silent, but one that asks for
        // it again and again is of no use.
        let paused = self.spared.unwrap_or(self.heard);
        self.heard
            .checked_add(SILENT)
            .max(paused.checked_add(PATIENCE_ALONE))
            .unwrap_or(self.heard)
    }

    /// Until when the resolver is left alone, whether that has passed or not.
    fn pause(&self) -> Option<Instant> {
        self.paused.get(self.resolver).copied().flatten()
    }

    /// Until when nothing may be asked, if that has not passed.
    fn waits_until(&self, now: Instant) -> Option<Instant> {
        self.pause().max(self.rests).filter(|until| *until > now)
    }

    /// Returns whether another question may be asked now.
    fn may_ask(&self, now: Instant) -> bool {
        let most = if self.proven {
            MOST_QUESTIONS
        } else {
            1 + SPARE
        };
        self.way.asked() < most && self.waits_until(now).is_none()
    }

    /// Asks what is due. Returns whether anything was.
    fn ask(&mut self, now: Instant) -> Result<bool> {
        let mut asked = false;
        while self.may_ask(now) {
            let waiting = self.kcp.waiting();
            let packet = self.kcp.packet(self.clock(now));
            if waiting > 0 && self.kcp.waiting() == 0 && now.duration_since(self.active) < ATTENDED
            {
                // The last of what there is to send goes with it. What only
                // shows that the client is there has no reply.
                self.spare = SPARE;
                self.spare_next = self.spare_after(now);
            }
            let packet = match packet {
                // It is a question as well, in place of one without.
                Some(packet) => {
                    self.due = self.due.saturating_sub(1);
                    self.wait = FIRST_WAIT;
                    packet
                }
                None if self.due > 0 => {
                    self.due = self.due.saturating_sub(1);
                    self.wait = FIRST_WAIT;
                    Vec::new()
                }
                None if self.spare > 0 && self.spare_next <= now => {
                    self.spare = self.spare.saturating_sub(1);
                    self.spare_next = self.spare_after(now);
                    Vec::new()
                }
                None if self.next <= now => {
                    // The question before, or its answer, may have been lost.
                    if now.duration_since(self.active) >= ATTENDED {
                        self.wait = self.wait.saturating_mul(2).min(LONGEST_WAIT);
                    }
                    Vec::new()
                }
                None => break,
            };
            self.next = now.checked_add(self.wait).unwrap_or(now);
            self.owed.get_or_insert(now);
            let question = self.domain.question(self.client, &packet)?;
            self.way.ask(question, now);
            asked = true;
        }
        Ok(asked)
    }

    /// When the question after one asked now is to follow what was sent.
    fn spare_after(&self, now: Instant) -> Instant {
        let spread = self.kcp.round_trip().map_or(SPREAD, |took| {
            let parts = u32::try_from(SPARE).unwrap_or(1);
            Duration::from_millis(took.into())
                .checked_div(parts)
                .unwrap_or(SPREAD)
        });
        now.checked_add(spread).unwrap_or(now)
    }

    /// When there is something to do though nothing comes.
    fn wakes(&self, now: Instant) -> Instant {
        let mut wakes = self.ends().min(self.shows);
        let forgets = |since: Instant| since.checked_add(ANSWERED);
        let others = [self.owed_until(), self.way.oldest().and_then(forgets)];
        for other in others.into_iter().flatten() {
            wakes = wakes.min(other);
        }
        if self.may_ask(now) {
            wakes = wakes.min(self.next);
            if self.spare > 0 {
                wakes = wakes.min(self.spare_next);
            }
            let due = self.kcp.due(self.clock(now));
            if let Some(due) =
                due.and_then(|due| now.checked_add(Duration::from_millis(due.into())))
            {
                wakes = wakes.min(due);
            }
        } else if let Some(until) = self.waits_until(now) {
            wakes = wakes.min(until);
        }
        // Never at once: what is due now was done, and a packet's time is in
        // whole milliseconds.
        now.checked_add(Duration::from_millis(1))
            .map_or(wakes, |soon| wakes.max(soon))
    }
}

/// What became of passing data on.
enum Carrying {
    Moved,
    Waits,
    Done,
}

/// Returns `message` with its length before it.
fn with_length(message: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(message.len()).map_err(Error::other)?;
    Ok([&length.to_be_bytes(), message].concat())
}

fn silent() -> Error {
    Error::new(
        ErrorKind::TimedOut,
        "the tunnel's server did not answer in time",
    )
}

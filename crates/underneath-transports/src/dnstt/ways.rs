//! The ways questions go to a resolver: over HTTPS, over TLS and over UDP.
//!
//! None of them waits for an answer before the next question, since an answer
//! comes only once the tunnel's server has something to say.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::http::{Answer, exchange, is_quiet};
use crate::http2;
use crate::web;
use crate::{Connect, Datagrams as _};

use super::{MOST, MOST_QUESTIONS, Protocol, Resolver};

/// How many connections share the questions where each carries many. When a
/// packet is lost, the system holds back all that came after it on the same
/// connection, so with more of them less waits.
const CONNECTIONS: usize = 4;

/// How long a question is waited for. The server answers within a second.
pub(super) const ANSWERED: Duration = Duration::from_secs(5);

/// How many later questions have their answers before one without is taken for
/// lost, and makes room for another.
const PASSED: u32 = 3;

/// How many questions of one connection are remembered at most.
const MOST_KEPT: usize = 512;

/// How long a connection may take to be made.
const CONNECTED: Duration = Duration::from_secs(10);

/// How long a connection without a question is kept.
const KEPT: Duration = Duration::from_secs(20);

/// The longest datagram taken in.
const LONGEST: usize = 4096;

/// What comes back from a resolver.
pub(super) enum Heard {
    Answer(Vec<u8>),
    /// It refuses to be asked, and says how many seconds to wait, if it does.
    Refused(Option<u64>),
    Lost(Error),
}

/// What makes the connections.
pub(super) struct Dial<C> {
    pub(super) connect: C,
    /// For HTTPS, and for TLS alone.
    pub(super) https: TlsConnector,
    pub(super) tls: TlsConnector,
}

type Connecting<T> = Pin<Box<dyn Future<Output = Result<T>> + Send>>;

/// A question on its way.
struct Asked {
    question: Vec<u8>,
    since: Instant,
    /// How many questions asked later have had their answer.
    passed: u32,
}

impl Asked {
    /// Returns whether its answer is still likely to come. The server answers
    /// in order, so one that was passed was lost, or its answer was.
    const fn is_expected(&self) -> bool {
        self.passed < PASSED
    }
}

fn expected(asked: &[Asked]) -> usize {
    asked.iter().filter(|each| each.is_expected()).count()
}

/// Removes the question at `place`, which has its answer, from `asked`, which
/// is in the order they were asked in.
fn take(asked: &mut Vec<Asked>, place: usize) {
    for before in asked.iter_mut().take(place) {
        before.passed = before.passed.saturating_add(1);
    }
    if place < asked.len() {
        asked.remove(place);
    }
    // An answer may still come to one that was passed, but not to any number.
    if asked.len() > MOST_KEPT
        && let Some(oldest) = asked.iter().position(|each| !each.is_expected())
    {
        asked.remove(oldest);
    }
}

/// The way to one resolver.
pub(super) struct Way<C: Connect> {
    dial: Arc<Dial<C>>,
    /// The resolver, and its place among those of the line.
    resolver: Arc<Resolver>,
    place: usize,
    /// Questions no connection has taken yet.
    waiting: VecDeque<Asked>,
    connecting: Vec<Connecting<Open<C>>>,
    open: Vec<Open<C>>,
}

/// An open way, which may be one of several.
enum Open<C: Connect> {
    /// HTTP/1.1, which carries one question at a time.
    One {
        idle: Option<(Box<Kept<C>>, Instant)>,
        asking: Option<(Asked, Exchange<C>)>,
    },
    /// HTTP/2.
    Many {
        connection: Box<http2::Connection<TlsStream<C::Stream>>>,
        asked: Vec<(u32, Asked)>,
    },
    Framed(Box<Framed<TlsStream<C::Stream>>>),
    Datagrams {
        socket: C::Datagrams,
        /// Those that are not sent yet.
        unsent: VecDeque<Vec<u8>>,
        asked: Vec<Asked>,
    },
}

type Kept<C> = BufReader<TlsStream<<C as Connect>::Stream>>;

/// A question and its answer, with the connection if it stays open.
type Exchange<C> = Connecting<(Answer, Option<Box<Kept<C>>>)>;

impl<C: Connect> Way<C> {
    pub(super) fn new(dial: Arc<Dial<C>>, resolver: Arc<Resolver>, place: usize) -> Self {
        Self {
            dial,
            resolver,
            place,
            waiting: VecDeque::new(),
            connecting: Vec::new(),
            open: Vec::new(),
        }
    }

    /// Returns how many questions have no answer and may still get one.
    pub(super) fn asked(&self) -> usize {
        let open = self.open.iter().map(Open::asked);
        open.fold(self.waiting.len(), usize::saturating_add)
    }

    /// Returns when the oldest question was asked that has no answer.
    pub(super) fn oldest(&self) -> Option<Instant> {
        let open = self.open.iter().filter_map(Open::oldest);
        open.chain(self.waiting.iter().map(|each| each.since)).min()
    }

    /// Sends `question`, now or once there is a connection with room for it.
    pub(super) fn ask(&mut self, question: Vec<u8>, now: Instant) {
        self.waiting.push_back(Asked {
            question,
            since: now,
            passed: 0,
        });
        self.assign(now);
    }

    /// Gives the questions that wait to connections with room, and connects
    /// again where there is too little.
    fn assign(&mut self, now: Instant) {
        while let Some(asked) = self.waiting.pop_front() {
            let free = self
                .open
                .iter_mut()
                .filter(|open| open.has_room(asked.question.len()))
                // Of those that carry one each, the last used, so that the
                // others can go.
                .min_by_key(|open| (open.asked(), std::cmp::Reverse(open.used())));
            let Some(open) = free else {
                self.waiting.push_front(asked);
                break;
            };
            open.ask(asked, now, &self.dial, &self.resolver, self.place);
        }
        let wanted = match self.open.first() {
            // Before one is open, nothing says that there will be more.
            None => 1,
            Some(Open::One { .. }) => self
                .open
                .len()
                .saturating_add(self.waiting.len())
                .min(MOST_QUESTIONS),
            Some(Open::Many { .. } | Open::Framed(_)) if self.asked() > 1 => CONNECTIONS,
            Some(_) => 1,
        };
        while self.open.len().saturating_add(self.connecting.len()) < wanted {
            let (dial, resolver) = (Arc::clone(&self.dial), Arc::clone(&self.resolver));
            let opened = opened(dial, resolver, self.place);
            self.connecting.push(Box::pin(async move {
                tokio::time::timeout(CONNECTED, opened)
                    .await
                    .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))
            }));
        }
    }

    /// Goes on as far as it can. It is ready once something was heard.
    pub(super) fn poll(&mut self, cx: &mut Context<'_>, now: Instant) -> Poll<Vec<Heard>> {
        loop {
            let mut heard = Vec::new();
            let mut opened = false;
            self.connecting.retain_mut(|connecting| {
                let Poll::Ready(connected) = connecting.as_mut().poll(cx) else {
                    return true;
                };
                match connected {
                    Ok(open) => {
                        self.open.push(open);
                        opened = true;
                    }
                    // Without one more it goes on as before.
                    Err(_) if !self.open.is_empty() => {}
                    Err(error) => heard.push(Heard::Lost(error)),
                }
                false
            });
            let mut place = 0;
            while let Some(open) = self.open.get_mut(place) {
                match open.poll(cx, now, &mut heard) {
                    Ok(true) => {
                        place = place.saturating_add(1);
                    }
                    ended => {
                        // Its questions are asked again on another. One asked
                        // twice does no harm: its packet has a number.
                        let mut left = self.open.swap_remove(place).into_asked();
                        if let Err(error) = ended
                            && !left.is_empty()
                        {
                            heard.push(Heard::Lost(web::failed(error)));
                        }
                        left.append(&mut self.waiting);
                        self.waiting = left;
                        opened = true;
                    }
                }
            }
            if !heard.is_empty() {
                return Poll::Ready(heard);
            }
            if !opened && self.waiting.is_empty() {
                return Poll::Pending;
            }
            // What was assigned has to be polled, and so has a connection
            // that is being made.
            let before = (self.waiting.len(), self.connecting.len());
            self.assign(now);
            if !opened && before == (self.waiting.len(), self.connecting.len()) {
                return Poll::Pending;
            }
        }
    }

    /// Gives up the questions asked before `since`.
    pub(super) fn forget(&mut self, since: Instant, now: Instant) {
        self.waiting.retain(|each| each.since > since);
        self.open.retain_mut(|open| open.forget(since, now));
    }
}

/// Connects to `resolver`.
async fn opened<C: Connect>(
    dial: Arc<Dial<C>>,
    resolver: Arc<Resolver>,
    place: usize,
) -> Result<Open<C>> {
    if matches!(resolver.protocol, Protocol::Udp) {
        return Ok(Open::Datagrams {
            socket: dial.connect.datagrams(place).await?,
            unsent: VecDeque::new(),
            asked: Vec::new(),
        });
    }
    let stream = connected(&dial, &resolver, place).await?;
    let Protocol::Https { host, path } = &resolver.protocol else {
        return Ok(Open::Framed(Box::new(Framed::new(stream))));
    };
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Ok(Open::One {
            idle: Some((Box::new(BufReader::new(stream)), Instant::now())),
            asking: None,
        });
    }
    let target = http2::Target {
        host: host.clone(),
        path: path.clone(),
        media: "application/dns-message",
    };
    Ok(Open::Many {
        connection: Box::new(http2::Connection::new(stream, target, MOST)),
        asked: Vec::new(),
    })
}

async fn connected<C: Connect>(
    dial: &Dial<C>,
    resolver: &Resolver,
    place: usize,
) -> Result<TlsStream<C::Stream>> {
    let stream = dial.connect.stream(place).await?;
    let connector = if matches!(resolver.protocol, Protocol::Tls) {
        &dial.tls
    } else {
        &dial.https
    };
    let name = resolver.name.clone().ok_or(ErrorKind::InvalidInput)?;
    connector.connect(name, stream).await.map_err(web::failed)
}

/// Makes one exchange of HTTP/1.1, on `kept` if that is still open, and on a
/// new connection otherwise.
async fn asked_once<C: Connect>(
    dial: Arc<Dial<C>>,
    resolver: Arc<Resolver>,
    place: usize,
    mut open: Box<Kept<C>>,
    question: Vec<u8>,
) -> Result<(Answer, Option<Box<Kept<C>>>)> {
    let Protocol::Https { host, path } = &resolver.protocol else {
        return Err(ErrorKind::InvalidInput.into());
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Accept: application/dns-message\r\n\
         Content-Type: application/dns-message\r\n\
         Content-Length: {}\r\n\r\n",
        question.len()
    );
    // The resolver may close the connection as the question is sent.
    if is_quiet(&mut open).await
        && let Ok(answer) = exchange(&mut *open, &head, &question, MOST).await
    {
        let open = answer.stays.then_some(open);
        return Ok((answer, open));
    }
    let stream = connected(&dial, &resolver, place).await?;
    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        return Err(ErrorKind::ConnectionReset.into());
    }
    let mut open = Box::new(BufReader::new(stream));
    let answer = exchange(&mut *open, &head, &question, MOST)
        .await
        .map_err(web::failed)?;
    let open = answer.stays.then_some(open);
    Ok((answer, open))
}

impl<C: Connect> Open<C> {
    fn asked(&self) -> usize {
        match self {
            Self::One { asking, .. } => usize::from(asking.is_some()),
            Self::Many { asked, .. } => asked.len(),
            Self::Framed(framed) => expected(&framed.asked),
            Self::Datagrams { asked, .. } => expected(asked),
        }
    }

    fn oldest(&self) -> Option<Instant> {
        match self {
            Self::One { asking, .. } => asking.as_ref().map(|(asked, _)| asked.since),
            Self::Many { asked, .. } => asked.iter().map(|(_, asked)| asked.since).min(),
            Self::Framed(framed) => framed.asked.iter().map(|asked| asked.since).min(),
            Self::Datagrams { asked, .. } => asked.iter().map(|asked| asked.since).min(),
        }
    }

    /// When it was last used, if it is idle and carries one at a time.
    fn used(&self) -> Option<Instant> {
        match self {
            Self::One { idle, .. } => idle.as_ref().map(|(_, since)| *since),
            _ => None,
        }
    }

    /// Returns whether a question of `length` bytes can go on it.
    fn has_room(&self, length: usize) -> bool {
        match self {
            Self::One { idle, .. } => idle.is_some(),
            Self::Many { connection, .. } => connection.room(length) > 0,
            Self::Framed(_) | Self::Datagrams { .. } => true,
        }
    }

    fn ask(
        &mut self,
        ask: Asked,
        now: Instant,
        dial: &Arc<Dial<C>>,
        resolver: &Arc<Resolver>,
        place: usize,
    ) {
        match self {
            Self::One { idle, asking } => {
                if let Some((open, _)) = idle.take() {
                    let (dial, resolver) = (Arc::clone(dial), Arc::clone(resolver));
                    let exchange = asked_once(dial, resolver, place, open, ask.question.clone());
                    *asking = Some((ask, Box::pin(exchange)));
                }
            }
            Self::Many { connection, asked } => {
                asked.push((connection.ask(&ask.question), ask));
            }
            Self::Framed(framed) => framed.ask(ask),
            Self::Datagrams { unsent, asked, .. } => {
                unsent.push_back(ask.question.clone());
                asked.push(Asked {
                    since: now,
                    passed: 0,
                    ..ask
                });
            }
        }
    }

    /// Goes on as far as it can. Returns whether it is of further use.
    fn poll(&mut self, cx: &mut Context<'_>, now: Instant, heard: &mut Vec<Heard>) -> Result<bool> {
        match self {
            Self::One { idle, asking } => {
                if let Some((_, exchange)) = asking {
                    let Poll::Ready(exchanged) = exchange.as_mut().poll(cx) else {
                        return Ok(true);
                    };
                    let (answer, open) = exchanged?;
                    *asking = None;
                    *idle = open.map(|open| (open, now));
                    heard.push(told(answer));
                }
                Ok(idle.is_some())
            }
            Self::Many { connection, asked } => {
                while let Poll::Ready(came) = connection.poll(cx) {
                    for came in came? {
                        let (number, tells) = match came {
                            http2::Came::Answer(number, answer) => (number, told(answer)),
                            http2::Came::Refused(number) => (number, Heard::Lost(unanswered())),
                        };
                        // One the server did not take as it leaves is asked
                        // again elsewhere.
                        let leaves = connection.is_leaving() && matches!(tells, Heard::Lost(_));
                        if !leaves {
                            asked.retain(|(each, _)| *each != number);
                            heard.push(tells);
                        }
                    }
                }
                Ok(!connection.is_leaving() || connection.has_requests())
            }
            Self::Framed(framed) => framed.poll(cx, heard).map(|()| true),
            Self::Datagrams {
                socket,
                unsent,
                asked,
            } => {
                while let Some(first) = unsent.front() {
                    let Poll::Ready(sent) = socket.poll_send(cx, first) else {
                        break;
                    };
                    sent?;
                    unsent.pop_front();
                }
                loop {
                    let mut room = [0; LONGEST];
                    let mut buffer = ReadBuf::new(&mut room);
                    let Poll::Ready(received) = socket.poll_receive(cx, &mut buffer) else {
                        return Ok(true);
                    };
                    received?;
                    // Anyone could send one, but only the resolver knows the
                    // number of a question.
                    if let Some(place) = answered(asked, buffer.filled()) {
                        take(asked, place);
                        heard.push(Heard::Answer(buffer.filled().to_vec()));
                    }
                }
            }
        }
    }

    /// Gives up the questions asked before `since`. Returns whether it is of
    /// further use.
    fn forget(&mut self, since: Instant, now: Instant) -> bool {
        let kept = |asked: &Asked| asked.since > since;
        match self {
            Self::One { idle, asking } => match (asking, idle) {
                (Some((asked, _)), _) => kept(asked),
                (None, Some((_, used))) => now.duration_since(*used) < KEPT,
                (None, None) => false,
            },
            Self::Many { connection, asked } => {
                asked.retain(|(number, asked)| {
                    if !kept(asked) {
                        connection.forget(*number);
                    }
                    kept(asked)
                });
                true
            }
            Self::Framed(framed) => {
                framed.asked.retain(kept);
                true
            }
            Self::Datagrams { asked, .. } => {
                asked.retain(kept);
                true
            }
        }
    }

    fn into_asked(self) -> VecDeque<Asked> {
        match self {
            Self::One { asking, .. } => asking.into_iter().map(|(asked, _)| asked).collect(),
            Self::Many { asked, .. } => asked.into_iter().map(|(_, asked)| asked).collect(),
            Self::Framed(framed) => framed.asked.into(),
            Self::Datagrams { asked, .. } => asked.into(),
        }
    }
}

/// Returns what an answer over HTTPS says.
fn told(answer: Answer) -> Heard {
    match answer.status {
        200 => Heard::Answer(answer.body),
        // The resolver could not find out, and may the next time.
        500..=599 if answer.retry_after.is_none() => Heard::Lost(unanswered()),
        _ => Heard::Refused(answer.retry_after),
    }
}

fn unanswered() -> Error {
    Error::new(
        ErrorKind::ConnectionRefused,
        "the resolver failed to answer",
    )
}

/// Returns the place of the question that `answer` is for, by its number.
fn answered(asked: &[Asked], answer: &[u8]) -> Option<usize> {
    let number: &[u8; 2] = answer.first_chunk()?;
    asked
        .iter()
        .position(|each| each.question.first_chunk() == Some(number))
}

/// DNS over a stream, RFC 7858 and RFC 7766: each message after its length,
/// and the answers in any order.
struct Framed<S> {
    stream: S,
    read: Vec<u8>,
    write: Vec<u8>,
    unflushed: bool,
    asked: Vec<Asked>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            read: Vec::new(),
            write: Vec::new(),
            unflushed: false,
            asked: Vec::new(),
        }
    }

    fn ask(&mut self, ask: Asked) {
        let length = u16::try_from(ask.question.len()).unwrap_or(0);
        self.write.extend(length.to_be_bytes());
        self.write.extend(&ask.question);
        self.asked.push(Asked { passed: 0, ..ask });
    }

    fn poll(&mut self, cx: &mut Context<'_>, heard: &mut Vec<Heard>) -> Result<()> {
        loop {
            while !self.write.is_empty()
                && let Poll::Ready(written) = Pin::new(&mut self.stream).poll_write(cx, &self.write)
            {
                let written = written?;
                if written == 0 {
                    return Err(ErrorKind::WriteZero.into());
                }
                self.write.drain(..written.min(self.write.len()));
                self.unflushed = true;
            }
            if self.unflushed && Pin::new(&mut self.stream).poll_flush(cx)?.is_ready() {
                self.unflushed = false;
            }
            let mut room = [0; 16 * 1024];
            let mut buffer = ReadBuf::new(&mut room);
            let Poll::Ready(read) = Pin::new(&mut self.stream).poll_read(cx, &mut buffer) else {
                return Ok(());
            };
            read?;
            if buffer.filled().is_empty() {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            self.read.extend(buffer.filled());
            let read = std::mem::take(&mut self.read);
            let mut rest = read.as_slice();
            while let Some((length, after)) = rest.split_first_chunk::<2>()
                && let Some((answer, after)) =
                    after.split_at_checked(u16::from_be_bytes(*length).into())
            {
                rest = after;
                if let Some(place) = answered(&self.asked, answer) {
                    take(&mut self.asked, place);
                    heard.push(Heard::Answer(answer.to_vec()));
                }
            }
            self.read = rest.to_vec();
        }
    }
}

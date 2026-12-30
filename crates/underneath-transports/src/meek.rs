//! meek: a connection carried by requests to a website.
//!
//! Tor's bytes go to the server as the bodies of HTTPS requests on one
//! connection, and come back as those of the answers. The server the
//! connection is made to can be another than the one the requests are for:
//! a large provider's, which passes them on by the name inside, so that
//! whoever watches sees that provider's name alone.
//!
//! It follows David Fifield's meek, whose client and server define the
//! protocol. A session is told from others by an identifier in a header.
//! The server speaks only when it is asked, so the client keeps several
//! requests under way while there is something to carry, and asks less and
//! less often after that. A server answers the requests of one connection in
//! their order (RFC 9112, section 9.3.2), which keeps the bytes in theirs.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rustls::RootCertStore;
use tokio::io::{AsyncBufRead as _, AsyncRead, AsyncWrite, BufReader, DuplexStream, ReadBuf};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::driven::Carried;
use crate::http::{self, Answer};
use crate::web::{self, Address};

#[cfg(test)]
mod tests;

/// The most bytes in the body of a request or of an answer.
const MOST: usize = 0x1_0000;

/// How many requests may be under way at once. The server answers those of one
/// connection in their order, so each carries on where the one before it ends,
/// and a session is not held to one body in each round trip.
const MOST_OPEN: usize = 32;

/// How many of them may be so while nothing is carried.
const OPEN_IDLE: usize = 8;

/// How many requests with less than half of what one can carry are under way
/// before the next waits to be filled.
const SMALL_OPEN: usize = 4;

/// How long after a request the client asks the server with an empty one while
/// there is nothing to carry: the first time, how much longer each time after
/// that, and at most.
const FIRST_WAIT: Duration = Duration::from_millis(50);
const LONGER: f64 = 1.25;
const LONGEST_WAIT: Duration = Duration::from_secs(5);

/// How long an answer may take. The server gives each within 20 seconds.
const ANSWERED: Duration = Duration::from_secs(30);

/// How often a request is made that the server, or the provider before it,
/// cannot take, and the pause in between.
const TRIES: usize = 3;
const BETWEEN_TRIES: Duration = Duration::from_secs(5);

/// How many bytes are read from the connection at once.
const READ: usize = 32 * 1024;

/// A bridge, as its line describes it.
pub(super) struct Bridge {
    /// Where the connection is made to: the host and the port.
    server: (String, u16),
    /// The name TLS asks for, and has a certificate for.
    name: rustls::pki_types::ServerName<'static>,
    /// The name the requests are for.
    host: String,
    path: String,
    /// The hash of the server's certificates, if the line gives it. The
    /// server is then trusted by it alone, as webtunnel's is.
    pinned: Option<[u8; 32]>,
}

impl Bridge {
    /// Reads the parameters of a bridge line: `url`, `front` if the server
    /// connected to is another, and `cert` if its certificate is one that no
    /// authority of the web vouches for. `utls`, which has other clients
    /// imitate a browser, is left alone, as anything not known is.
    pub(super) fn read<'a>(
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> std::result::Result<Self, &'static str> {
        let (mut url, mut front, mut cert) = (None, None, None);
        for (key, value) in parameters {
            match key {
                "url" => url = url.or(Some(value)),
                "front" => front = front.or(Some(value)),
                "cert" => cert = cert.or(Some(value)),
                _ => {}
            }
        }
        let url = url.ok_or("a meek bridge line has no url")?;
        let Address { host, port, path } =
            Address::read(url).ok_or("the url of a meek bridge line is not an https address")?;
        let front = front.unwrap_or(host);
        Ok(Self {
            server: (front.to_owned(), port),
            name: web::name(front).ok_or("the front of a meek bridge line is not a name")?,
            host: web::host_header(
                &web::name(host).ok_or("the url of a meek bridge line names no server")?,
                port,
            ),
            path: web::escaped(path)
                .ok_or("the url of a meek bridge line is not an https address")?,
            pinned: cert
                .map(|cert| {
                    web::pinned(cert).ok_or("the cert of a meek bridge line cannot be read")
                })
                .transpose()?,
        })
    }

    pub(super) fn server(&self) -> (&str, u16) {
        (&self.server.0, self.server.1)
    }
}

/// Connects to the server, each time anew.
pub(super) type Connect<S> =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = Result<S>> + Send>> + Send + Sync>;

/// Asks the server of `bridge` for a session, and returns the stream it
/// carries.
pub(super) async fn shake_hands<S>(bridge: Bridge, connect: Connect<S>) -> Result<Carried>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    shake_hands_trusting(bridge, web::roots(), connect).await
}

async fn shake_hands_trusting<S>(
    bridge: Bridge,
    roots: RootCertStore,
    connect: Connect<S>,
) -> Result<Carried>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut identifier = [0; 32];
    aws_lc_rs::rand::fill(&mut identifier).map_err(Error::other)?;
    let server = Server {
        connector: TlsConnector::from(Arc::new(web::configuration(bridge.pinned, roots)?)),
        identifier: crate::base64::encode(&identifier),
        bridge,
        connect,
    };
    let mut session = Session::new(server);
    // Nothing else shows that the server is one of meek.
    std::future::poll_fn(|cx| session.poll(cx, None)).await?;
    let (near, mut far) = tokio::io::duplex(MOST);
    let driver = async move { std::future::poll_fn(|cx| session.poll(cx, Some(&mut far))).await };
    Ok(Carried::new(near, driver))
}

/// The server, and how it is asked.
struct Server<S> {
    bridge: Bridge,
    connector: TlsConnector,
    connect: Connect<S>,
    identifier: String,
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static> Server<S> {
    /// Adds a request with `body` to `requests`.
    fn request(&self, body: &[u8], requests: &mut Vec<u8>) {
        let head = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: Go-http-client/1.1\r\n\
             Content-Length: {}\r\n\
             X-Session-Id: {}\r\n\r\n",
            self.bridge.path,
            self.bridge.host,
            body.len(),
            self.identifier
        );
        requests.extend_from_slice(head.as_bytes());
        requests.extend_from_slice(body);
    }

    async fn connected(self: Arc<Self>) -> Result<TlsStream<BufReader<S>>> {
        let stream = (self.connect)().await?;
        let connected = self
            .connector
            .connect(self.bridge.name.clone(), web::buffered(stream));
        match tokio::time::timeout(ANSWERED, connected).await {
            Ok(connected) => connected.map_err(web::failed),
            Err(_) => Err(late()),
        }
    }
}

/// A connection, on which requests go out while answers come in.
struct Open<S> {
    writes: WriteHalf<TlsStream<BufReader<S>>>,
    /// The requests that are being written, and how much of them is.
    requests: Vec<u8>,
    written: usize,
    /// Whether what was written is still to be flushed.
    unflushed: bool,
    reads: Reads<S>,
    /// Whether it has answered a request.
    answered: bool,
}

type Later<T> = Pin<Box<dyn Future<Output = T> + Send>>;

type Reader<S> = BufReader<ReadHalf<TlsStream<BufReader<S>>>>;

enum Reads<S> {
    Idle(Reader<S>),
    /// An answer is being read.
    Answer(Later<(Reader<S>, Result<Answer>)>),
    /// Never seen from outside: the reader is on its way from one to the other.
    Between,
}

enum Link<S> {
    Closed,
    Connecting(Later<Result<TlsStream<BufReader<S>>>>),
    Open(Open<S>),
}

struct Session<S> {
    server: Arc<Server<S>>,
    link: Link<S>,
    /// The bodies of the requests without an answer, in their order, and how
    /// many of them the connection was given.
    open: VecDeque<Vec<u8>>,
    given: usize,
    /// How many may be under way at once on a connection. One that is lost
    /// with several under way may lead through a server that cannot take them,
    /// so each loss halves it, and answers raise it again.
    limit: usize,
    /// Whether the connection before this one was lost, so that this one has to
    /// answer one request before it is given more.
    doubted: bool,
    /// How many empty requests may be under way while the server has more to
    /// send.
    window: usize,
    /// Whether the last answer carried something.
    busy: bool,
    /// When a request was last made, and how long after it the next is due.
    asked: Instant,
    wait: Duration,
    /// Since when the first request under way is waited for.
    since: Instant,
    /// The bodies the server could not take, until they are sent again, and how
    /// often in a row it could not.
    refused: Vec<Vec<u8>>,
    failures: usize,
    /// Until when the server is left alone after that.
    rest: Option<Instant>,
    /// What is to be sent and is in no request yet.
    collected: Vec<u8>,
    /// Whether no more comes from this side.
    ended: bool,
    /// What was answered and is not taken yet, and how much of it is.
    answer: Vec<u8>,
    taken: usize,
    sleep: Pin<Box<Sleep>>,
}

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    fn new(server: Server<S>) -> Self {
        let now = Instant::now();
        Self {
            server: Arc::new(server),
            link: Link::Closed,
            open: VecDeque::from([Vec::new()]),
            given: 0,
            limit: MOST_OPEN,
            doubted: false,
            window: 2,
            busy: false,
            asked: now,
            wait: FIRST_WAIT,
            since: now,
            refused: Vec::new(),
            failures: 0,
            rest: None,
            collected: Vec::new(),
            ended: false,
            answer: Vec::new(),
            taken: 0,
            sleep: Box::pin(tokio::time::sleep_until(now)),
        }
    }

    /// Goes on as far as it can: carries what `far` is given to the server and
    /// what the server answers back, until `far` is shut down, or without `far`
    /// until the first request is answered.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut far: Option<&mut DuplexStream>,
    ) -> Poll<Result<()>> {
        loop {
            if let Some(far) = far.as_deref_mut() {
                self.deliver(cx, far)?;
                self.collect(cx, far)?;
            }
            self.watch(cx);
            let asked = far.is_some() && self.ask();
            let moved = self.go_on(cx)? || asked;
            if far.is_none() && self.open.is_empty() && self.refused.is_empty() {
                return Poll::Ready(Ok(()));
            }
            // The protocol has no word for an end: the server ends a session
            // that is not heard of.
            if self.ended
                && self.collected.is_empty()
                && self.open.iter().chain(&self.refused).all(Vec::is_empty)
            {
                return Poll::Ready(Ok(()));
            }
            if moved {
                continue;
            }
            let Some(due) = self.due() else {
                return Poll::Pending;
            };
            if self.sleep.deadline() != due {
                self.sleep.as_mut().reset(due);
            }
            ready!(self.sleep.as_mut().poll(cx));
            if self.is_late() {
                return Poll::Ready(Err(late()));
            }
        }
    }

    /// Hands out what was answered.
    fn deliver(&mut self, cx: &mut Context<'_>, far: &mut DuplexStream) -> Result<()> {
        while let Some(left) = self
            .answer
            .get(self.taken..)
            .filter(|left| !left.is_empty())
        {
            match Pin::new(&mut *far).poll_write(cx, left) {
                Poll::Ready(Ok(0)) => return Err(ErrorKind::WriteZero.into()),
                Poll::Ready(written) => self.taken = self.taken.saturating_add(written?),
                Poll::Pending => return Ok(()),
            }
        }
        if self.taken > 0 {
            self.answer = Vec::new();
            self.taken = 0;
            // The answers after it were not waited for until now.
            self.since = Instant::now();
        }
        Ok(())
    }

    /// Takes what is to be sent, up to what a request carries.
    fn collect(&mut self, cx: &mut Context<'_>, far: &mut DuplexStream) -> Result<()> {
        while !self.ended && self.collected.len() < MOST {
            let mut piece = [0; 8 * 1024];
            let room = MOST.saturating_sub(self.collected.len()).min(piece.len());
            let (piece, _) = piece.split_at_mut(room);
            let mut piece = ReadBuf::new(piece);
            match Pin::new(&mut *far).poll_read(cx, &mut piece) {
                Poll::Ready(read) => read?,
                Poll::Pending => break,
            }
            self.ended = piece.filled().is_empty();
            self.collected.extend_from_slice(piece.filled());
        }
        Ok(())
    }

    /// Lets go of a connection the server closes while nothing is under way,
    /// which has to show before a request is lost on it.
    fn watch(&mut self, cx: &mut Context<'_>) {
        if self.given == 0
            && let Link::Open(open) = &mut self.link
            && let Reads::Idle(reader) = &mut open.reads
            && Pin::new(reader).poll_fill_buf(cx).is_ready()
        {
            self.link = Link::Closed;
        }
    }

    /// Makes the requests that are due. Returns whether one took what was
    /// collected, so that more can be.
    fn ask(&mut self) -> bool {
        if self.rest.is_some() || !self.refused.is_empty() {
            return false;
        }
        let now = Instant::now();
        let limit = self.limit.min(MOST_OPEN);
        let small = |body: &&Vec<u8>| !body.is_empty() && body.len() < MOST / 2;
        let takes = !self.collected.is_empty()
            && self.open.len() < limit
            && (self.collected.len() >= MOST / 2
                || self.open.iter().filter(small).count() < SMALL_OPEN);
        if takes {
            let body = std::mem::take(&mut self.collected);
            self.made(body, now);
            self.wait = FIRST_WAIT;
        }
        // What is not taken yet is not asked for again.
        if self.ended || !self.answer.is_empty() {
            return takes;
        }
        if self.busy {
            while self.open.len() < self.window.min(limit) {
                self.made(Vec::new(), now);
            }
        } else if self.open.len() < OPEN_IDLE.min(limit) && now >= self.next_ask() {
            self.made(Vec::new(), now);
            self.wait = self.wait.mul_f64(LONGER).min(LONGEST_WAIT);
        }
        takes
    }

    fn made(&mut self, body: Vec<u8>, now: Instant) {
        if self.open.is_empty() {
            self.since = now;
        }
        self.asked = now;
        self.open.push_back(body);
    }

    fn next_ask(&self) -> Instant {
        self.asked.checked_add(self.wait).unwrap_or(self.asked)
    }

    /// Returns when something is to be done although nothing happens.
    fn due(&self) -> Option<Instant> {
        if self.rest.is_some() {
            return self.rest;
        }
        // An answer that nobody takes holds up those after it.
        if !self.answer.is_empty() {
            return None;
        }
        let late = if self.open.is_empty() {
            None
        } else {
            self.since.checked_add(ANSWERED)
        };
        let limit = OPEN_IDLE.min(self.limit);
        let idle = !self.busy && !self.ended && self.refused.is_empty() && self.open.len() < limit;
        late.into_iter().chain(idle.then(|| self.next_ask())).min()
    }

    fn is_late(&self) -> bool {
        self.rest.is_none() && !self.open.is_empty() && self.since.elapsed() >= ANSWERED
    }

    /// Connects, writes and reads. Returns whether something has changed that
    /// may let another step go on.
    fn go_on(&mut self, cx: &mut Context<'_>) -> Result<bool> {
        if self.rest.is_some_and(|rest| Instant::now() < rest) {
            return Ok(false);
        }
        if self.rest.take().is_some() {
            self.since = Instant::now();
        }
        let server = &self.server;
        match &mut self.link {
            Link::Closed if self.open.is_empty() => Ok(false),
            Link::Closed => {
                self.link = Link::Connecting(Box::pin(Arc::clone(server).connected()));
                Ok(true)
            }
            Link::Connecting(connecting) => {
                let Poll::Ready(stream) = connecting.as_mut().poll(cx) else {
                    return Ok(false);
                };
                let (reads, writes) = tokio::io::split(stream?);
                self.since = Instant::now();
                self.link = Link::Open(Open {
                    writes,
                    requests: Vec::new(),
                    written: 0,
                    unflushed: false,
                    reads: Reads::Idle(BufReader::with_capacity(READ, reads)),
                    answered: false,
                });
                Ok(true)
            }
            Link::Open(open) => {
                let limit = if !self.refused.is_empty() {
                    0
                } else if self.doubted && !open.answered {
                    1
                } else {
                    self.limit
                };
                for body in self.open.iter().take(limit).skip(self.given) {
                    server.request(body, &mut open.requests);
                    self.given = self.given.saturating_add(1);
                }
                if let Err(error) = open.write(cx) {
                    // What the server answered before it may still be read, and
                    // says more.
                    open.requests = Vec::new();
                    open.written = 0;
                    open.unflushed = false;
                    if self.given == 0 {
                        self.closed(Some(error))?;
                        return Ok(true);
                    }
                }
                if self.given == 0 || !self.answer.is_empty() {
                    return Ok(false);
                }
                let Poll::Ready(answer) = open.read(cx) else {
                    return Ok(false);
                };
                match answer {
                    Ok(answer) => self.answered(answer)?,
                    Err(error) => self.closed(Some(error))?,
                }
                Ok(true)
            }
        }
    }

    /// Takes the answer to the first request under way.
    ///
    /// One the server answers with an error of its own is made again, as
    /// meek's own client does. The protocol numbers nothing: if the server in
    /// front had passed the request on before it failed, the bridge takes the
    /// body twice. Tor's TLS inside then finds it changed and ends the
    /// connection, so nothing wrong is ever taken for right.
    fn answered(&mut self, answer: Answer) -> Result<()> {
        let body = self.open.pop_front().unwrap_or_default();
        self.given = self.given.saturating_sub(1);
        self.since = Instant::now();
        if let Link::Open(open) = &mut self.link {
            open.answered = true;
        }
        self.doubted = false;
        self.limit = self.limit.saturating_add(1).min(MOST_OPEN);
        match answer.status {
            200 => {
                if !body.is_empty() && !self.refused.is_empty() {
                    // What came before it did not arrive.
                    return Err(refused());
                }
                if self.refused.is_empty() {
                    self.failures = 0;
                }
                self.busy = !answer.body.is_empty();
                self.window = match answer.body.len() {
                    length if length >= MOST / 2 => self.window.saturating_add(1).min(MOST_OPEN),
                    length if length < MOST / 4 => self.window.saturating_sub(1).max(2),
                    _ => self.window,
                };
                if self.busy {
                    self.wait = FIRST_WAIT;
                }
                self.answer = answer.body;
            }
            500.. => self.refused.push(body),
            _ => return Err(refused()),
        }
        if !answer.stays {
            self.closed(None)?;
        }
        if self.given == 0 && !self.refused.is_empty() {
            self.failures = self.failures.saturating_add(1);
            if self.failures >= TRIES {
                return Err(refused());
            }
            // Everything again, in its order, and of the empty ones no more
            // than it takes to ask.
            let mut again = std::mem::take(&mut self.refused);
            again.extend(self.open.drain(..));
            again.retain(|body| !body.is_empty());
            if again.is_empty() {
                again.push(Vec::new());
            }
            self.open = again.into();
            self.rest = Instant::now().checked_add(BETWEEN_TRIES);
        }
        Ok(())
    }

    /// Lets go of the connection, whose server said with its last answer that it
    /// takes no more, or which `failed`. The requests under way are made again
    /// on another. If the server had taken one before a failure, what is
    /// carried comes out changed, as [`answered`](Self::answered) says.
    fn closed(&mut self, failed: Option<Error>) -> Result<()> {
        let Link::Open(open) = std::mem::replace(&mut self.link, Link::Closed) else {
            return Ok(());
        };
        if let Some(error) = failed {
            if !open.answered {
                return Err(web::failed(error));
            }
            self.doubted = true;
            self.limit = (self.limit / 2).max(1);
            for body in std::mem::take(&mut self.refused).into_iter().rev() {
                self.open.push_front(body);
            }
        }
        self.given = 0;
        self.since = Instant::now();
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static> Open<S> {
    /// Writes the requests.
    fn write(&mut self, cx: &mut Context<'_>) -> Result<()> {
        while let Some(left) = self
            .requests
            .get(self.written..)
            .filter(|left| !left.is_empty())
        {
            match Pin::new(&mut self.writes).poll_write(cx, left) {
                Poll::Ready(Ok(0)) => return Err(ErrorKind::WriteZero.into()),
                Poll::Ready(written) => self.written = self.written.saturating_add(written?),
                Poll::Pending => return Ok(()),
            }
            self.unflushed = true;
        }
        self.requests.clear();
        self.written = 0;
        if self.unflushed
            && let Poll::Ready(flushed) = Pin::new(&mut self.writes).poll_flush(cx)
        {
            flushed?;
            self.unflushed = false;
        }
        Ok(())
    }

    /// Reads the next answer.
    fn read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Answer>> {
        let mut reading = match std::mem::replace(&mut self.reads, Reads::Between) {
            Reads::Idle(mut reader) => Box::pin(async move {
                let answer = http::answer(&mut reader, MOST).await;
                (reader, answer)
            }),
            Reads::Answer(reading) => reading,
            Reads::Between => return Poll::Ready(Err(ErrorKind::UnexpectedEof.into())),
        };
        let Poll::Ready((reader, answer)) = reading.as_mut().poll(cx) else {
            self.reads = Reads::Answer(reading);
            return Poll::Pending;
        };
        self.reads = Reads::Idle(reader);
        Poll::Ready(answer)
    }
}

/// The error for a server that answers as a website does.
fn refused() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "the server answered as a website: the bridge's line may be wrong or out of date",
    )
}

fn late() -> Error {
    Error::new(ErrorKind::TimedOut, "the server did not answer in time")
}

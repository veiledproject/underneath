//! meek: a connection carried by requests to a website.
//!
//! Tor's bytes go to the server as the bodies of HTTPS requests, one after
//! the other, and come back as those of the answers. The server the
//! connection is made to can be another than the one the requests are for:
//! a large provider's, which passes them on by the name inside, so that
//! whoever watches sees that provider's name alone.
//!
//! It follows David Fifield's meek, whose client and server define the
//! protocol. A session is told from others by an identifier in a header.
//! The server speaks only when it is asked, so the client asks at once
//! while there is something to carry, and less and less often after that.

use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use rustls::RootCertStore;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
};
use tokio::io::{BufReader, DuplexStream, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::http::{Answer, exchange};
use crate::web::{self, Address};

#[cfg(test)]
mod tests;

/// The most bytes in the body of a request or of an answer.
const MOST: usize = 0x1_0000;

/// How long the client waits for something to send before it asks the server
/// with an empty request: the first time after the two have been busy, how
/// much longer each time after that, and at most.
const FIRST_WAIT: Duration = Duration::from_millis(100);
const LONGER: f64 = 1.5;
const LONGEST_WAIT: Duration = Duration::from_secs(5);

/// How long an answer may take. The server gives each within 20 seconds.
const ANSWERED: Duration = Duration::from_secs(30);

/// How often a request is made that the server, or the provider before it,
/// cannot take, and the pause in between.
const TRIES: usize = 3;
const BETWEEN_TRIES: Duration = Duration::from_secs(5);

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
    let mut session = Session {
        connector: TlsConnector::from(Arc::new(web::configuration(bridge.pinned, roots)?)),
        identifier: crate::base64::encode(&identifier),
        bridge,
        connect,
        open: None,
    };
    // Nothing else shows that the server is one of meek.
    let first = session.ask(&[]).await?;
    let (near, far) = tokio::io::duplex(MOST);
    Ok(Carried {
        near,
        driver: Mutex::new(Some(Box::pin(session.carry(first, far)))),
        waiting: Arc::default(),
        failed: None,
    })
}

struct Session<S> {
    bridge: Bridge,
    connector: TlsConnector,
    connect: Connect<S>,
    identifier: String,
    /// The connection, while it can take another request.
    open: Option<BufReader<TlsStream<S>>>,
}

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    /// Carries what `far` is given to the server, and what the server
    /// answers back, beginning with `first`, until `far` is shut down.
    async fn carry(mut self, first: Vec<u8>, mut far: DuplexStream) -> Result<()> {
        far.write_all(&first).await?;
        let mut busy = !first.is_empty();
        let mut wait = FIRST_WAIT;
        let mut buffer = vec![0; MOST];
        loop {
            let pause = if busy { Duration::ZERO } else { wait };
            let sent = match tokio::time::timeout(pause, far.read(&mut buffer)).await {
                // No more comes from this side. The protocol has no word for
                // it: the server ends a session that is not heard of.
                Ok(Ok(0)) => return Ok(()),
                Ok(sent) => sent?,
                Err(_) => 0,
            };
            let answer = self.ask(buffer.get(..sent).unwrap_or_default()).await?;
            far.write_all(&answer).await?;
            if sent > 0 || !answer.is_empty() {
                busy = true;
                wait = FIRST_WAIT;
            } else if busy {
                busy = false;
            } else {
                wait = wait.mul_f64(LONGER).min(LONGEST_WAIT);
            }
        }
    }

    /// Makes one request with `body`, and returns the body of the answer.
    ///
    /// One the server answers with an error of its own is made again, as
    /// meek's own client does. The protocol numbers nothing: if the server in
    /// front had passed the request on before it failed, the bridge takes
    /// `body` twice. Tor's TLS inside then finds it changed and ends the
    /// connection, so nothing wrong is ever taken for right.
    async fn ask(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        for tried in 1..=TRIES {
            if tried > 1 {
                tokio::time::sleep(BETWEEN_TRIES).await;
            }
            let answer = self.exchange(body).await?;
            if answer.status == 200 {
                return Ok(answer.body);
            }
            if answer.status < 500 {
                break;
            }
        }
        Err(Error::new(
            ErrorKind::InvalidData,
            "the server answered as a website: the bridge's line may be wrong or out of date",
        ))
    }

    async fn exchange(&mut self, body: &[u8]) -> Result<Answer> {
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
        // The server may have closed the connection since the last answer,
        // which has to show before a request is lost on it.
        let mut kept = self.open.take();
        if let Some(open) = &mut kept
            && !is_quiet(open).await
        {
            kept = None;
        }
        let mut open = match kept {
            Some(open) => open,
            None => self.connected().await?,
        };
        let answered = exchange(&mut open, &head, body, MOST);
        let answer = tokio::time::timeout(ANSWERED, answered)
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "the server did not answer in time"))?
            .map_err(web::failed)?;
        if answer.stays {
            self.open = Some(open);
        }
        Ok(answer)
    }

    async fn connected(&mut self) -> Result<BufReader<TlsStream<S>>> {
        let stream = (self.connect)().await?;
        let connected = self.connector.connect(self.bridge.name.clone(), stream);
        match tokio::time::timeout(ANSWERED, connected).await {
            Ok(connected) => Ok(BufReader::new(connected.map_err(web::failed)?)),
            Err(_) => Err(Error::new(
                ErrorKind::TimedOut,
                "the server did not answer in time",
            )),
        }
    }
}

/// Returns whether `open` is as the last answer left it: neither ended nor
/// with anything unasked for on it.
async fn is_quiet<S: AsyncRead + AsyncWrite + Unpin>(open: &mut BufReader<S>) -> bool {
    tokio::time::timeout(Duration::ZERO, open.fill_buf())
        .await
        .is_err()
}

/// A stream carried by requests. No task of its own makes them: they are made
/// while the stream is read, written or flushed, and end with it. A flush or
/// shutdown does not wait for a request to be answered, so what is written in
/// the last moment before the stream is dropped may be lost. Tor's protocol
/// ends its connections inside, and needs nothing of it.
pub(super) struct Carried {
    near: DuplexStream,
    /// What makes the requests, until it has ended. The lock is never
    /// contended: it only lets the stream be shared between threads.
    driver: Mutex<Option<Driver>>,
    /// Who is woken when the requests can go on.
    waiting: Arc<Waiting>,
    /// Why the requests ended, until it has been told.
    failed: Option<Error>,
}

type Driver = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// The tasks that read and write the stream, which may be two.
#[derive(Default)]
struct Waiting(Mutex<[Option<Waker>; 2]>);

/// Which of them polls.
#[derive(Clone, Copy)]
enum Side {
    Reads,
    Writes,
}

impl Waiting {
    fn wait(&self, side: Side, waker: &Waker) {
        let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let [reads, writes] = &mut *waiting;
        let place = match side {
            Side::Reads => reads,
            Side::Writes => writes,
        };
        match place {
            Some(known) => known.clone_from(waker),
            None => *place = Some(waker.clone()),
        }
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        let waiting = {
            let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *waiting)
        };
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

impl Carried {
    /// Has the requests go on as far as they can.
    fn drive(&mut self, side: Side, cx: &Context<'_>) {
        self.waiting.wait(side, cx.waker());
        let driver = self
            .driver
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let waker = Waker::from(Arc::clone(&self.waiting));
        if let Some(running) = driver
            && let Poll::Ready(ended) = running.as_mut().poll(&mut Context::from_waker(&waker))
        {
            // Its end of the stream goes with it, so both sides see an end.
            *driver = None;
            self.failed = ended.err();
        }
    }
}

impl AsyncRead for Carried {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        self.drive(Side::Reads, cx);
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.near).poll_read(cx, buffer);
        if matches!(polled, Poll::Ready(Ok(())))
            && buffer.filled().len() == before
            && buffer.remaining() > 0
            && let Some(error) = self.failed.take()
        {
            return Poll::Ready(Err(error));
        }
        polled
    }
}

impl AsyncWrite for Carried {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize>> {
        let written = Pin::new(&mut self.near).poll_write(cx, data);
        self.drive(Side::Writes, cx);
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.drive(Side::Writes, cx);
        Pin::new(&mut self.near).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let shut = Pin::new(&mut self.near).poll_shutdown(cx);
        self.drive(Side::Writes, cx);
        shut
    }
}

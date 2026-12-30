//! A client against a tunnel's server of the tests' own, through resolvers in
//! memory.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::agreement::{PrivateKey, X25519};
use rustls::version::TLS13;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, duplex};
use tokio::sync::mpsc;

use super::*;
use crate::site::Site;

const DOMAIN: &str = "t.example.net";

/// How a resolver is asked.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Speaks {
    #[default]
    Http2,
    Http1,
    Tls,
    Udp,
}

/// How a resolver behaves.
#[derive(Clone, Copy, Default)]
struct Manner {
    speaks: Speaks,
    /// How many questions in a hundred it loses, and answers as failed.
    loses: u64,
    /// After how many questions it does something else than answer.
    good_for: Option<usize>,
    then: Then,
    /// After how many answers it closes a connection of HTTP/1.1.
    closes: Option<usize>,
    /// One datagram in this many is lost.
    drops: Option<usize>,
}

#[derive(Clone, Copy, Default)]
enum Then {
    #[default]
    Refuses,
    Says(&'static str),
    Hangs,
    Fails,
    Rubbish,
}

/// The tunnel's server, which sends back what each client sends.
struct Server {
    key: PrivateKey,
    clients: Mutex<HashMap<[u8; 8], Peer>>,
    began: Instant,
    /// How many questions each resolver got, and how many connections.
    asked: [AtomicUsize; 2],
    connected: AtomicUsize,
    /// How many questions the server has had.
    turn: AtomicUsize,
    /// How many milliseconds it takes to have a reply to data.
    thinks: u32,
}

struct Peer {
    kcp: Kcp,
    ciphers: Option<(noise::Cipher, noise::Cipher)>,
    message: Vec<u8>,
    plain: Vec<u8>,
    came: u32,
    /// Replies, and when each is there.
    replies: VecDeque<(u32, Vec<u8>)>,
}

impl Server {
    fn new() -> Self {
        Self {
            key: PrivateKey::generate(&X25519).unwrap(),
            clients: Mutex::default(),
            began: Instant::now(),
            asked: Default::default(),
            connected: AtomicUsize::new(0),
            turn: AtomicUsize::new(0),
            thinks: 0,
        }
    }

    fn public(&self) -> [u8; 32] {
        let public = self.key.compute_public_key().unwrap();
        public.as_ref().try_into().unwrap()
    }

    /// Takes in a question, and returns the packets there are for its client.
    fn answered(&self, client: [u8; 8], packet: Option<&[u8]>) -> Vec<Vec<u8>> {
        let now = u32::try_from(self.began.elapsed().as_millis()).unwrap();
        let mut clients = self.clients.lock().unwrap();
        if packet.is_none() && !clients.contains_key(&client) {
            // It came before the first packet did.
            return Vec::new();
        }
        let first = || {
            let conversation = packet.unwrap().first_chunk().unwrap();
            Peer {
                kcp: Kcp::new(u32::from_le_bytes(*conversation), 900, 64),
                ciphers: None,
                message: Vec::new(),
                plain: Vec::new(),
                came: 0,
                replies: VecDeque::new(),
            }
        };
        let peer = clients.entry(client).or_insert_with(first);
        if let Some(packet) = packet {
            peer.kcp.input(packet, now);
        }
        peer.go_on(&self.key, now + self.thinks);
        while peer.replies.front().is_some_and(|(at, _)| *at <= now) {
            let (_, frame) = peer.replies.pop_front().unwrap();
            let sealed = peer.ciphers.as_mut().unwrap().0.seal(&[], &frame).unwrap();
            peer.kcp.send(&with_length(&sealed).unwrap());
        }
        peer.kcp.packet(now).into_iter().collect()
    }
}

impl Peer {
    fn go_on(&mut self, key: &PrivateKey, replies_at: u32) {
        self.message.extend(self.kcp.received());
        while let Some((length, rest)) = self.message.split_first_chunk() {
            let length = usize::from(u16::from_be_bytes(*length));
            if rest.len() < length {
                break;
            }
            let message = rest[..length].to_vec();
            self.message.drain(..length + 2);
            match &mut self.ciphers {
                None => {
                    // One for another key gets no answer.
                    let Some((ciphers, answer)) = noise::tests::answer(key, &message) else {
                        return;
                    };
                    self.kcp.send(&with_length(&answer).unwrap());
                    self.ciphers = Some(ciphers);
                }
                Some((_, receive)) => self.plain.extend(receive.open(&[], &message).unwrap()),
            }
        }
        while let Some((header, rest)) = self.plain.split_first_chunk::<8>() {
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            if rest.len() < length {
                break;
            }
            let frame: Vec<u8> = self.plain.drain(..length + 8).collect();
            // Data and the end go back as they came, and what was read of the
            // stream is told each time.
            let mut back = Vec::new();
            if matches!(frame[1], 1 | 2) {
                back.push(frame.clone());
            }
            if frame[1] == 2 {
                self.came = self.came.wrapping_add(u32::try_from(length).unwrap());
                let mut update = vec![2, 4, 8, 0, 3, 0, 0, 0];
                update.extend(self.came.to_le_bytes());
                update.extend(262_144_u32.to_le_bytes());
                back.push(update);
            }
            self.replies
                .extend(back.into_iter().map(|frame| (replies_at, frame)));
        }
    }
}

/// What a resolver says to a question: a status with what follows it, and an
/// answer.
type Says = (&'static str, Vec<u8>);

/// A resolver of the tests' own.
struct Resolves {
    site: Site,
    server: Arc<Server>,
    place: usize,
    manner: Manner,
}

impl Resolves {
    /// Returns what it says to `question`, or nothing if it closes the
    /// connection.
    async fn answer(&self, question: &[u8]) -> Option<Says> {
        let server = &self.server;
        let count = server.asked[self.place].fetch_add(1, Ordering::SeqCst);
        // As a resolver says that no server answered.
        let mut failed = dns::tests::answer(question, &[]);
        failed[3] |= 2;
        if self.manner.good_for.is_some_and(|most| count >= most) {
            return match self.manner.then {
                Then::Refuses => None,
                Then::Hangs => std::future::pending().await,
                Then::Says(says) => Some((says, Vec::new())),
                Then::Fails => Some(("200 OK", failed)),
                Then::Rubbish => {
                    let mut rubbish = vec![0x84; 40];
                    rubbish[..2].copy_from_slice(&question[..2]);
                    Some(("200 OK", rubbish))
                }
            };
        }
        if u64::try_from(count).unwrap().wrapping_mul(7_919) % 100 < self.manner.loses {
            return Some(("200 OK", failed));
        }
        // It takes 10 ms to the server, and as long back.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (client, packet) = dns::tests::carried(question, DOMAIN);
        let mut packets =
            server.answered(client, (!packet.is_empty()).then_some(packet.as_slice()));
        // The server waits for something to say, for up to a second, but not
        // once it has another question.
        let turn = server.turn.fetch_add(1, Ordering::SeqCst) + 1;
        for _ in 0..100 {
            if !packets.is_empty() || server.turn.load(Ordering::SeqCst) != turn {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            packets = server.answered(client, None);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        Some(("200 OK", dns::tests::answer(question, &packets)))
    }

    async fn serve(self: Arc<Self>, stream: DuplexStream) {
        let speaks = match self.manner.speaks {
            Speaks::Http2 => ["h2"],
            Speaks::Http1 => ["http/1.1"],
            Speaks::Tls | Speaks::Udp => ["dot"],
        };
        let accepted = self.site.accept_speaking(stream, &TLS13, &speaks);
        let Some(stream) = accepted.await else {
            return;
        };
        match self.manner.speaks {
            Speaks::Http2 => self.http2(stream).await,
            Speaks::Http1 => self.http1(stream).await,
            Speaks::Tls | Speaks::Udp => self.framed(stream).await,
        }
    }

    async fn http2<S: AsyncRead + AsyncWrite + Unpin>(self: Arc<Self>, stream: S) {
        let Ok(mut connection) = h2::server::handshake(stream).await else {
            return;
        };
        let (closes, mut closed) = mpsc::channel(1);
        loop {
            let accepted = tokio::select! {
                accepted = connection.accept() => accepted,
                _ = closed.recv() => return,
            };
            let Some(Ok((request, mut respond))) = accepted else {
                return;
            };
            let (this, closes) = (Arc::clone(&self), closes.clone());
            tokio::spawn(async move {
                assert_eq!(request.uri(), "https://dns.example/dns-query");
                assert_eq!(request.method(), "POST");
                for name in ["accept", "content-type"] {
                    assert_eq!(request.headers()[name], "application/dns-message");
                }
                let mut body = request.into_body();
                let mut question = Vec::new();
                while let Some(Ok(part)) = body.data().await {
                    body.flow_control().release_capacity(part.len()).unwrap();
                    question.extend(part);
                }
                let Some((says, answer)) = this.answer(&question).await else {
                    let _ = closes.send(()).await;
                    return;
                };
                let mut lines = says.lines();
                let mut answers = http::Response::builder().status(&lines.next().unwrap()[..3]);
                for line in lines {
                    let (name, value) = line.split_once(": ").unwrap();
                    answers = answers.header(name.to_lowercase(), value);
                }
                let answers = answers
                    .header("x-other", "a value of no use")
                    .body(())
                    .unwrap();
                if let Ok(mut send) = respond.send_response(answers, false) {
                    let _ = send.send_data(answer.into(), true);
                }
            });
        }
    }

    async fn framed<S>(self: Arc<Self>, stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (mut reads, mut writes) = tokio::io::split(stream);
        let (answers, mut answered) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        tokio::spawn(async move {
            while let Some(Some(answer)) = answered.recv().await {
                if writes
                    .write_all(&with_length(&answer).unwrap())
                    .await
                    .is_err()
                    || writes.flush().await.is_err()
                {
                    return;
                }
            }
            let _ = writes.shutdown().await;
        });
        while let Ok(length) = reads.read_u16().await {
            let mut question = vec![0; length.into()];
            reads.read_exact(&mut question).await.unwrap();
            let (this, answers) = (Arc::clone(&self), answers.clone());
            tokio::spawn(async move {
                let answer = this.answer(&question).await;
                let _ = answers.send(answer.map(|(_, answer)| answer));
            });
        }
    }

    async fn http1<S: AsyncRead + AsyncWrite + Unpin>(self: Arc<Self>, stream: S) {
        let mut stream = BufReader::new(stream);
        for answered in 1.. {
            let mut length = 0;
            let mut first = String::new();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.trim().parse().unwrap();
                }
                if first.is_empty() {
                    first.clone_from(&line);
                }
                if line == "\r\n" {
                    break;
                }
            }
            assert_eq!(first, "POST /dns-query HTTP/1.1\r\n");
            let mut question = vec![0; length];
            stream.read_exact(&mut question).await.unwrap();
            let Some((says, body)) = self.answer(&question).await else {
                return;
            };
            let head = format!("HTTP/1.1 {says}\r\nContent-Length: {}\r\n\r\n", body.len());
            let answer = [head.as_bytes(), &body].concat();
            if stream.write_all(&answer).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            if self.manner.closes == Some(answered) {
                return;
            }
        }
    }
}

/// A socket to a resolver, over which one datagram in fifty is lost.
struct Socket {
    asks: mpsc::UnboundedSender<Vec<u8>>,
    answers: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl crate::Datagrams for Socket {
    fn poll_send(&mut self, _: &mut Context<'_>, datagram: &[u8]) -> Poll<Result<()>> {
        let sent = self.asks.send(datagram.to_vec());
        Poll::Ready(sent.map_err(|_| ErrorKind::ConnectionRefused.into()))
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<Result<()>> {
        match ready!(self.answers.poll_recv(cx)) {
            Some(answer) => {
                buffer.put_slice(&answer);
                Poll::Ready(Ok(()))
            }
            None => Poll::Ready(Err(ErrorKind::ConnectionRefused.into())),
        }
    }
}

impl Connect for Vec<Arc<Resolves>> {
    type Stream = DuplexStream;
    type Datagrams = Socket;
    type Peers = crate::NoDatagrams;

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn addresses(&self, _: usize) -> Result<Vec<std::net::SocketAddr>> {
        Err(ErrorKind::Unsupported.into())
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn peers(&self, _: bool) -> Result<crate::NoDatagrams> {
        Err(ErrorKind::Unsupported.into())
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn stream(&self, server: usize) -> Result<DuplexStream> {
        let (near, far) = duplex(65_536);
        let resolver = Arc::clone(&self[server]);
        resolver.server.connected.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(resolver.serve(far));
        Ok(near)
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn datagrams(&self, server: usize) -> Result<Socket> {
        let (asks, mut asked) = mpsc::unbounded_channel::<Vec<u8>>();
        let (answers, answered) = mpsc::unbounded_channel();
        let resolver = Arc::clone(&self[server]);
        tokio::spawn(async move {
            let mut count = 0;
            while let Some(question) = asked.recv().await {
                count += 1;
                // One that nobody asked for changes nothing.
                let _ = answers.send(vec![0x84; 60]);
                if count % resolver.manner.drops.unwrap_or(50) == 0 {
                    continue;
                }
                let (resolver, answers) = (Arc::clone(&resolver), answers.clone());
                tokio::spawn(async move {
                    if let Some((_, answer)) = resolver.answer(&question).await {
                        let _ = answers.send(answer);
                    }
                });
            }
        });
        Ok(Socket {
            asks,
            answers: answered,
        })
    }
}

fn read(parameters: &[(&str, &str)]) -> std::result::Result<Bridge, &'static str> {
    Bridge::read(parameters.iter().copied())
}

/// Reaches `server`, whose key is `key`, through resolvers that behave as
/// `manners` say.
async fn reached(server: &Arc<Server>, key: [u8; 32], manners: &[Manner]) -> Result<Carried> {
    let site = || Site::new("dns.example", 2020..2120);
    let key: String = key
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|digit| char::from_digit(digit.into(), 16).unwrap())
        .collect();
    let addresses = |all: &[Speaks], address: &str| {
        let count = manners
            .iter()
            .filter(|each| all.contains(&each.speaks))
            .count();
        vec![address; count].join(",")
    };
    let https = addresses(
        &[Speaks::Http2, Speaks::Http1],
        "https://dns.example/dns-query",
    );
    let tls = addresses(&[Speaks::Tls], "dns.example");
    let udp = addresses(&[Speaks::Udp], "192.0.2.1:53");
    let line = [
        ("doh", &*https),
        ("dot", &*tls),
        ("udp", &*udp),
        ("pubkey", &*key),
        ("domain", DOMAIN),
    ];
    let line: Vec<_> = line
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect();
    let bridge = read(&line).unwrap_or_else(|mistake| panic!("{mistake}"));
    let mut roots = RootCertStore::empty();
    let resolvers: Vec<_> = manners
        .iter()
        .enumerate()
        .map(|(place, manner)| {
            let site = site();
            roots.extend(site.roots.roots.iter().cloned());
            Arc::new(Resolves {
                site,
                server: Arc::clone(server),
                place,
                manner: *manner,
            })
        })
        .collect();
    tokio::time::timeout(
        Duration::from_secs(30),
        shake_hands_trusting(bridge, roots, resolvers),
    )
    .await
    .unwrap_or_else(|_| Err(silent()))
}

/// Sends `length` bytes both ways at once, and checks that they come back.
async fn echoed(stream: Carried, length: usize) -> Result<Carried> {
    let sent: Vec<u8> = (0..251).cycle().take(length).collect();
    let (mut reads, mut writes) = tokio::io::split(stream);
    let mut back = vec![0; length];
    let (written, read) = tokio::join!(
        async {
            writes.write_all(&sent).await?;
            writes.flush().await
        },
        reads.read_exact(&mut back)
    );
    // Why the tunnel ended is told where it is read.
    read?;
    written?;
    assert!(back == sent, "other bytes came back");
    Ok(reads.unsplit(writes))
}

const GOOD: Manner = Manner {
    speaks: Speaks::Http2,
    loses: 0,
    good_for: None,
    then: Then::Refuses,
    closes: None,
    drops: None,
};

const EVERY: [Speaks; 4] = [Speaks::Http2, Speaks::Http1, Speaks::Tls, Speaks::Udp];

#[tokio::test(start_paused = true)]
async fn bytes_are_carried_both_ways_and_the_end_after_them() {
    for speaks in EVERY {
        let server = Arc::new(Server::new());
        let manner = Manner { speaks, ..GOOD };
        let stream = reached(&server, server.public(), &[manner]).await.unwrap();
        let began = Instant::now();
        // More than the room each side has at first.
        let mut stream = echoed(stream, 600_000).await.unwrap();
        let took = began.elapsed();
        // 64 packets of a hundred bytes for each round trip of 30 ms.
        assert!(took < Duration::from_secs(9), "{speaks:?} took {took:?}");
        let connected = server.connected.load(Ordering::SeqCst);
        let most = match speaks {
            Speaks::Http1 => MOST_QUESTIONS,
            Speaks::Udp => 0,
            Speaks::Http2 | Speaks::Tls => 4,
        };
        assert!(connected <= most, "{speaks:?} made {connected} connections");
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, []);
    }
}

#[tokio::test(start_paused = true)]
async fn a_resolver_that_loses_questions_and_closes_connections_is_enough() {
    for speaks in EVERY {
        let server = Arc::new(Server::new());
        let manner = Manner {
            speaks,
            loses: 5,
            closes: Some(3),
            ..GOOD
        };
        let stream = reached(&server, server.public(), &[manner]).await.unwrap();
        echoed(stream, 50_000).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn lost_questions_do_not_take_the_place_of_others() {
    let server = Arc::new(Server::new());
    let manner = Manner {
        speaks: Speaks::Udp,
        drops: Some(12),
        ..GOOD
    };
    let stream = reached(&server, server.public(), &[manner]).await.unwrap();
    let began = Instant::now();
    echoed(stream, 600_000).await.unwrap();
    let took = began.elapsed();
    assert!(took < Duration::from_secs(20), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_reply_finds_a_question_waiting_for_it() {
    for speaks in EVERY {
        // The server says that the data came before it has the reply.
        let server = Arc::new(Server {
            thinks: 15,
            ..Server::new()
        });
        let manner = Manner { speaks, ..GOOD };
        let stream = reached(&server, server.public(), &[manner]).await.unwrap();
        let mut stream = echoed(stream, 5_000).await.unwrap();
        let mut took = Vec::new();
        for _ in 0..9 {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let began = Instant::now();
            stream = echoed(stream, 50).await.unwrap();
            took.push(began.elapsed());
        }
        took.sort();
        // A round trip takes 20 ms.
        assert!(took[4] < Duration::from_millis(45), "{speaks:?}: {took:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_stream_goes_on_through_the_next_resolver() {
    let ways = [
        Then::Refuses,
        Then::Says("429 Too Many Requests"),
        Then::Hangs,
        Then::Fails,
        Then::Rubbish,
    ];
    let ways = ways
        .into_iter()
        .flat_map(|then| EVERY.map(|speaks| (then, speaks)))
        // The other two have no status.
        .filter(|(then, speaks)| {
            !matches!(then, Then::Says(_)) || matches!(speaks, Speaks::Http1 | Speaks::Http2)
        });
    for (then, speaks) in ways {
        // From the first question on, and in the middle.
        for good_for in [0, 60] {
            let server = Arc::new(Server::new());
            let bad = Manner {
                speaks,
                good_for: Some(good_for),
                then,
                ..GOOD
            };
            let good = Manner { speaks, ..GOOD };
            let stream = reached(&server, server.public(), &[bad, good])
                .await
                .unwrap();
            let began = Instant::now();
            echoed(stream, 50_000).await.unwrap();
            assert!(began.elapsed() < Duration::from_secs(15));
            assert!(server.asked[1].load(Ordering::SeqCst) > 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_cannot_be_reached_says_why() {
    let told = async |then, key: Option<[u8; 32]>| {
        let server = Arc::new(Server::new());
        let bad = Manner {
            good_for: key.is_none().then_some(0),
            then,
            ..GOOD
        };
        let key = key.unwrap_or(server.public());
        let error = reached(&server, key, &[bad, bad]).await.err().unwrap();
        (error.kind(), error.to_string())
    };
    let (kind, says) = told(Then::Says("404 Not Found"), None).await;
    assert_eq!(kind, ErrorKind::InvalidData, "{says}");
    let (kind, says) = told(Then::Fails, None).await;
    assert_eq!(kind, ErrorKind::ConnectionRefused, "{says}");
    assert!(says.contains("the tunnel's server"), "{says}");
    assert_eq!(
        told(Then::Refuses, None).await.0,
        ErrorKind::ConnectionRefused
    );
    assert_eq!(told(Then::Hangs, None).await.0, ErrorKind::TimedOut);
    // A server with another key does not answer the handshake.
    let another = Server::new().public();
    assert_eq!(
        told(Then::Refuses, Some(another)).await.0,
        ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn an_idle_tunnel_lasts_and_one_whose_server_is_gone_ends() {
    let server = Arc::new(Server::new());
    let stream = reached(&server, server.public(), &[GOOD]).await.unwrap();
    let mut stream = echoed(stream, 1_000).await.unwrap();
    let mut byte = [0; 1];
    let asked = || server.asked[0].load(Ordering::SeqCst);
    let before = asked();
    tokio::time::timeout(Duration::from_secs(300), stream.read_exact(&mut byte))
        .await
        .unwrap_err();
    let idle = asked() - before;
    assert!(
        (30..120).contains(&idle),
        "{idle} questions in five minutes"
    );
    echoed(stream, 1_000).await.unwrap();

    let server = Arc::new(Server::new());
    let hangs = Manner {
        good_for: Some(30),
        then: Then::Hangs,
        ..GOOD
    };
    let stream = reached(&server, server.public(), &[hangs]).await.unwrap();
    let began = Instant::now();
    let error = echoed(stream, 100_000).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(began.elapsed() < Duration::from_secs(45));
}

#[tokio::test(start_paused = true)]
async fn a_resolver_that_asks_for_a_pause_gets_it() {
    let server = Arc::new(Server::new());
    let busy = Manner {
        good_for: Some(20),
        then: Then::Says("429 Slow Down\r\nRetry-After: 40"),
        ..GOOD
    };
    let stream = reached(&server, server.public(), &[busy]).await.unwrap();
    let began = Instant::now();
    let error = echoed(stream, 100_000).await.err().unwrap();
    // It is asked again after the pause, and the tunnel ends after that.
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    let took = began.elapsed().as_secs();
    assert!((40..120).contains(&took), "{took} s");
    assert!(server.asked[0].load(Ordering::SeqCst) < 200);
}

#[test]
fn a_line_is_read_or_what_is_wrong_with_it_said() {
    let key = "0123456789abcdefABCDEF0123456789abcdef0123456789abcdef0123456789";
    let doh = "https://dns.example/dns-query";
    let right = [
        ("doh", doh),
        ("pubkey", key),
        ("domain", DOMAIN),
        ("x", "y"),
    ];
    let bridge = read(&right).unwrap_or_else(|mistake| panic!("{mistake}"));
    let servers = |bridge: &Bridge| -> Vec<(String, u16, bool)> {
        let servers = bridge.servers().into_iter();
        servers
            .map(|each| (each.host.to_owned(), each.port, each.datagrams))
            .collect()
    };
    assert_eq!(servers(&bridge), [("dns.example".to_owned(), 443, false)]);
    assert_eq!(bridge.key[..4], [0x01, 0x23, 0x45, 0x67]);
    let several = "https://a.example:8443/q,https://192.0.2.1/dns-query,https://[2001:db8::1]";
    let bridge = read(&[("doh", several), right[1], right[2]]).ok().unwrap();
    assert_eq!(
        servers(&bridge),
        [
            ("a.example".to_owned(), 8443, false),
            ("192.0.2.1".to_owned(), 443, false),
            ("2001:db8::1".to_owned(), 443, false)
        ]
    );
    let Protocol::Https { host, .. } = &bridge.resolvers[0].protocol else {
        panic!("another protocol");
    };
    assert_eq!(host, "a.example:8443");
    let others = [
        ("dot", "dns.example,[2001:db8::1]:8853"),
        ("udp", "192.0.2.1,2001:db8::1,dns.example:5353"),
        right[1],
        right[2],
    ];
    let bridge = read(&others).ok().unwrap();
    assert_eq!(
        servers(&bridge),
        [
            ("dns.example".to_owned(), 853, false),
            ("2001:db8::1".to_owned(), 8853, false),
            ("192.0.2.1".to_owned(), 53, true),
            ("2001:db8::1".to_owned(), 53, true),
            ("dns.example".to_owned(), 5353, true)
        ]
    );
    let many = [doh; 9].join(",");
    for (name, value, says) in [
        ("doh", None, "no resolver"),
        ("dot", Some("a.example:x"), "dot"),
        ("dot", Some("[a.example]:853"), "dot"),
        ("udp", Some("a example"), "udp"),
        ("udp", Some("a.example:0"), "udp"),
        ("doh", Some("http://dns.example/"), "https"),
        ("doh", Some("https://a.example/,"), "https"),
        ("doh", Some(&*many), "eight"),
        ("pubkey", None, "pubkey"),
        ("pubkey", Some(&key[1..]), "pubkey"),
        ("pubkey", Some(&key.replace('0', "g")), "pubkey"),
        ("domain", None, "domain"),
        ("domain", Some("a..b"), "domain"),
        ("cert", Some("abc"), "cert"),
    ] {
        let line: Vec<(&str, &str)> = right
            .into_iter()
            .filter(|(key, _)| *key != name)
            .chain(value.map(|value| (name, value)))
            .collect();
        let mistake = read(&line).err().unwrap();
        assert!(mistake.contains(says), "{name}: {mistake}");
    }
}

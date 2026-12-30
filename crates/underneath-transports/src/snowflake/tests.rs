//! A client against a broker, volunteers and a bridge of the tests' own, over a
//! network in memory.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicU64};

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, duplex};
use tokio::sync::mpsc;

use super::channel::Channel;
use super::frames::Reader;
use super::identity::Identity;
use super::sdp::Answer;
use super::stun::{Message, Writer};
use super::*;
use crate::site::Site;
use crate::{NoDatagrams, Peers};

/// How long a datagram takes.
const TAKES: Duration = Duration::from_millis(20);

/// The password of every volunteer.
const PASSWORD: &str = "0123456789abcdefghijklmn";

/// What a place on the network gets: where from, and what.
type Inbox = mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>;

/// What becomes of a request to the broker.
#[derive(Clone, Copy, Debug)]
enum Finds {
    /// A volunteer that lasts as long as it is needed.
    One,
    /// One that says nothing more after this many milliseconds, or ends the
    /// channel then.
    Vanishing(u64),
    Leaving(u64),
    /// One that cannot be reached.
    Unreachable,
    /// One that sends what is not of the protocol.
    Rubbish,
    Nobody,
}

/// The network, with the broker and the bridge in it.
struct World {
    site: Site,
    places: Mutex<HashMap<SocketAddr, Inbox>>,
    /// How many datagrams in a hundred are lost, and how many were sent.
    loses: AtomicU64,
    sent: Mutex<u64>,
    port: AtomicU16,
    /// What the broker finds, one after the other and then again the last.
    finds: Mutex<VecDeque<Finds>>,
    /// The kinds of address translation it was told.
    told: Mutex<Vec<String>>,
    clients: Mutex<HashMap<[u8; 8], Client>>,
    began: Instant,
}

/// What the bridge has of a client: it sends back what comes.
struct Client {
    kcp: Kcp,
    plain: Vec<u8>,
    came: u32,
}

fn stun_place(at: SocketAddr) -> bool {
    at.port() == 3478
}

impl World {
    fn new(loses: u64, finds: &[Finds]) -> Arc<Self> {
        Arc::new(Self {
            site: Site::new("broker.example", 2020..2120),
            places: Mutex::default(),
            loses: AtomicU64::new(loses),
            sent: Mutex::new(0),
            port: AtomicU16::new(1000),
            finds: Mutex::new(finds.iter().copied().collect()),
            told: Mutex::default(),
            clients: Mutex::default(),
            began: clock(),
        })
    }

    fn socket(self: &Arc<Self>, v6: bool) -> Socket {
        let port = self.port.fetch_add(1, Ordering::Relaxed);
        let at: SocketAddr = if v6 {
            format!("[2001:db8::1]:{port}").parse().unwrap()
        } else {
            format!("203.0.113.1:{port}").parse().unwrap()
        };
        let (sender, receiver) = mpsc::unbounded_channel();
        locked(&self.places).insert(at, sender);
        Socket {
            world: Arc::clone(self),
            at,
            receiver,
        }
    }

    fn send(self: &Arc<Self>, from: SocketAddr, to: SocketAddr, datagram: Vec<u8>) {
        let count = {
            let mut sent = locked(&self.sent);
            *sent += 1;
            *sent
        };
        if count.wrapping_mul(7_919) % 100 < self.loses.load(Ordering::Relaxed) {
            return;
        }
        let world = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(TAKES).await;
            if stun_place(to) {
                let asked = Message::read(&datagram).unwrap();
                let answer = Writer::new(stun::SUCCESS, asked.number).with_mapped(from);
                world.send(to, from, answer.plain());
            } else if let Some(place) = locked(&world.places).get(&to) {
                // One that is gone hears nothing.
                let _ = place.send((from, datagram));
            }
        });
    }

    /// Answers one request as the broker.
    async fn broker(self: Arc<Self>, stream: DuplexStream) {
        let version = &rustls::version::TLS13;
        let Some(stream) = self.site.accept(stream, version).await else {
            return;
        };
        let mut stream = BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                length = value.trim().parse().unwrap();
            }
            if line == "\r\n" {
                break;
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let body = String::from_utf8(body).unwrap();
        let body = body.strip_prefix("1.0\n").unwrap();
        let text = |object: &str, key| json::string(json::member(object, key).unwrap()).unwrap();
        assert_eq!(text(body, "fingerprint"), DEFAULT_BRIDGE);
        locked(&self.told).push(text(body, "nat"));
        let offer = text(&text(body, "offer"), "sdp");
        let finds = {
            let mut finds = locked(&self.finds);
            if finds.len() > 1 {
                finds.pop_front().unwrap()
            } else {
                finds[0]
            }
        };
        let answer = if let Finds::Nobody = finds {
            r#"{"error":"no snowflake proxies currently available"}"#.to_owned()
        } else {
            let answer = self.volunteer(&Answer::read(&offer).unwrap(), finds);
            let answer = format!(r#"{{"type":"answer","sdp":{}}}"#, json::quoted(&answer));
            format!(r#"{{"answer":{}}}"#, json::quoted(&answer))
        };
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}",
            answer.len()
        );
        stream.write_all(answer.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }

    /// Starts a volunteer, and returns its answer.
    fn volunteer(self: &Arc<Self>, offer: &Answer, finds: Finds) -> String {
        let identity = Identity::new().unwrap();
        let mut socket = self.socket(false);
        let hash = identity.fingerprint();
        let answer = sdp::offer(7, ("volunteer", PASSWORD), &hash, &[socket.at]);
        let answer = answer.replace("actpass", "active");
        if let Finds::Unreachable = finds {
            return answer;
        }
        assert_ne!(offer.addresses, []);
        let now = clock();
        let mut channel =
            Channel::new(identity, offer.fingerprint, true, String::new(), now).unwrap();
        channel.listens = true;
        let world = Arc::clone(self);
        tokio::spawn(async move {
            let mut client = None;
            let mut to_bridge = Relayed::default();
            let mut ticks = tokio::time::interval(Duration::from_millis(5));
            loop {
                let passed = now.elapsed_by(clock());
                match finds {
                    Finds::Vanishing(after) if passed >= after => return,
                    Finds::Leaving(after) if passed >= after => channel.close(),
                    _ => {}
                }
                let is_over = matches!(finds, Finds::Leaving(after) if passed >= after);
                while let Some(packet) = channel.packet() {
                    if let Some(client) = client {
                        world.send(socket.at, client, packet);
                    }
                }
                if is_over {
                    return;
                }
                tokio::select! {
                    datagram = socket.receiver.recv() => {
                        let Some((from, datagram)) = datagram else { return };
                        if let Some(message) = Message::read(&datagram) {
                            let key = stun::key(PASSWORD);
                            assert!(message.is_from(&key));
                            let answer = Writer::new(stun::SUCCESS, message.number);
                            let answer = answer.with_mapped(from).sealed(&key);
                            world.send(socket.at, from, answer);
                            client = Some(from);
                        } else if channel.input(&datagram, clock()).is_err() {
                            return;
                        }
                    }
                    _ = ticks.tick() => {
                        // It begins once it knows a way.
                        if client.is_some() && channel.tick(clock()).is_err() {
                            return;
                        }
                    }
                }
                to_bridge.input(&world, &channel.received());
                while channel.is_open()
                    && channel.on_the_way() < 200_000
                    && let Some(message) = to_bridge.packet(&world, finds)
                {
                    if channel.send(&message, clock()).is_err() {
                        return;
                    }
                }
            }
        });
        answer
    }
}

trait ElapsedBy {
    fn elapsed_by(&self, now: Instant) -> u64;
}

impl ElapsedBy for Instant {
    fn elapsed_by(&self, now: Instant) -> u64 {
        u64::try_from(now.duration_since(*self).as_millis()).unwrap()
    }
}

/// A connection of a volunteer to the bridge.
#[derive(Default)]
struct Relayed {
    greeting: Vec<u8>,
    reader: Reader,
}

impl Relayed {
    fn client(&self) -> Option<[u8; 8]> {
        self.greeting.get(8..16)?.try_into().ok()
    }

    fn input(&mut self, world: &World, mut data: &[u8]) {
        let missing = (16 - self.greeting.len()).min(data.len());
        let (greeting, rest) = data.split_at(missing);
        self.greeting.extend(greeting);
        data = rest;
        let Some(client) = self.client() else { return };
        assert_eq!(self.greeting[..8], TOKEN);
        let now = u32::try_from(world.began.elapsed_by(clock())).unwrap();
        let mut clients = locked(&world.clients);
        self.reader
            .input(data, |packet| {
                let first = || {
                    let conversation = u32::from_le_bytes(*packet.first_chunk().unwrap());
                    Client {
                        kcp: Kcp::new(conversation, 1_400, 2048),
                        plain: Vec::new(),
                        came: 0,
                    }
                };
                let client = clients.entry(client).or_insert_with(first);
                client.kcp.input(packet, now);
                client.go_on();
            })
            .unwrap();
    }

    fn packet(&self, world: &World, finds: Finds) -> Option<Vec<u8>> {
        let mut clients = locked(&world.clients);
        let client = clients.get_mut(&self.client()?)?;
        let now = u32::try_from(world.began.elapsed_by(clock())).unwrap();
        let packet = client.kcp.packet(now)?;
        let mut message = Vec::new();
        if let Finds::Rubbish = finds {
            message.extend([0xc0, 0x80, 0x80]);
        }
        frames::add(&packet, &mut message);
        Some(message)
    }
}

impl Client {
    fn go_on(&mut self) {
        self.plain.extend(self.kcp.received());
        while let Some((header, rest)) = self.plain.split_first_chunk::<8>() {
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            if rest.len() < length {
                break;
            }
            let frame: Vec<u8> = self.plain.drain(..length + 8).collect();
            // Data and the end go back as they came, and what was read of the
            // stream is told each time.
            if matches!(frame[1], 1 | 2) {
                self.kcp.send(&frame);
            }
            if frame[1] == 2 {
                self.came = self.came.wrapping_add(u32::try_from(length).unwrap());
                let mut update = vec![2, 4, 8, 0, 3, 0, 0, 0];
                update.extend(self.came.to_le_bytes());
                update.extend(0x10_0000_u32.to_le_bytes());
                self.kcp.send(&update);
            }
        }
    }
}

struct Socket {
    world: Arc<World>,
    at: SocketAddr,
    receiver: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>,
}

impl Peers for Socket {
    fn poll_send_to(
        &mut self,
        _: &mut Context<'_>,
        datagram: &[u8],
        to: SocketAddr,
    ) -> Poll<Result<()>> {
        self.world.send(self.at, to, datagram.to_vec());
        Poll::Ready(Ok(()))
    }

    fn poll_receive_from(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<SocketAddr>> {
        let (from, datagram) = ready!(self.receiver.poll_recv(cx)).unwrap();
        buffer.put_slice(&datagram);
        Poll::Ready(Ok(from))
    }
}

impl Connect for Arc<World> {
    type Stream = DuplexStream;
    type Datagrams = NoDatagrams;
    type Peers = Socket;

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn stream(&self, server: usize) -> Result<DuplexStream> {
        assert_eq!(server, 0);
        let (near, far) = duplex(65_536);
        tokio::spawn(Arc::clone(self).broker(far));
        Ok(near)
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn datagrams(&self, _: usize) -> Result<NoDatagrams> {
        Err(ErrorKind::Unsupported.into())
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn addresses(&self, server: usize) -> Result<Vec<SocketAddr>> {
        assert!((1..4).contains(&server));
        Ok(vec![
            format!("198.51.100.{server}:3478").parse().unwrap(),
            format!("[2001:db8::{server}]:3478").parse().unwrap(),
        ])
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn peers(&self, v6: bool) -> Result<Socket> {
        Ok(self.socket(v6))
    }
}

const LINE: &[(&str, &str)] = &[
    ("url", "https://broker.example/"),
    ("ice", "stun:a.example:3478,stun:b.example,stun:c.example"),
    ("utls-imitate", "hellorandomizedalpn"),
];

async fn reached(world: &Arc<World>, more: &[(&str, &str)]) -> Result<Carried> {
    let line = LINE.iter().chain(more).copied();
    let bridge = Bridge::read(line).unwrap_or_else(|mistake| panic!("{mistake}"));
    shake_hands_trusting(bridge, world.site.roots.clone(), Arc::clone(world)).await
}

/// Sends `length` bytes, and checks that they come back.
async fn echoed(stream: &mut Carried, length: usize) {
    let sent: Vec<u8> = (0..251).cycle().take(length).collect();
    let (mut reads, mut writes) = tokio::io::split(stream);
    let mut came = vec![0; length];
    let writing = async {
        writes.write_all(&sent).await.unwrap();
        writes.flush().await.unwrap();
    };
    let ((), read) = tokio::join!(writing, reads.read_exact(&mut came));
    read.unwrap();
    assert!(came == sent);
}

#[tokio::test(start_paused = true)]
async fn bytes_are_carried_both_ways_and_the_end_after_them() {
    let world = World::new(0, &[Finds::One]);
    let start = clock();
    let mut stream = reached(&world, &[]).await.unwrap();
    let reached = start.elapsed_by(clock());
    // STUN, the way, four flights of DTLS and four of SCTP, at 20 ms each.
    assert!(reached < 350, "{reached} ms");
    echoed(&mut stream, 10).await;
    let first = start.elapsed_by(clock()) - reached;
    assert!(first < 100, "{first} ms");
    let start = clock();
    echoed(&mut stream, 3_000_000).await;
    let took = start.elapsed_by(clock());
    assert!(took < 3_000, "{took} ms");
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(*locked(&world.told), [UNRESTRICTED]);
}

#[tokio::test(start_paused = true)]
async fn a_way_that_loses_datagrams_is_enough() {
    for loses in [2, 15] {
        let world = World::new(loses, &[Finds::One]);
        let mut stream = reached(&world, &[]).await.unwrap();
        echoed(&mut stream, 200_000).await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_stream_goes_on_through_the_next_volunteer() {
    for (finds, most) in [
        (Finds::Vanishing(2_000), 7_000),
        (Finds::Leaving(2_000), 1_500),
        (Finds::Rubbish, 3_000),
    ] {
        let world = World::new(0, &[finds, Finds::One]);
        let start = clock();
        let mut stream = reached(&world, &[]).await.unwrap();
        let mut longest = 0;
        while start.elapsed_by(clock()) < 12_000 {
            let start = clock();
            echoed(&mut stream, 20_000).await;
            longest = longest.max(start.elapsed_by(clock()));
        }
        assert!(longest < most, "{finds:?}: {longest} ms");
        assert_eq!(locked(&world.told).len(), 2);
        assert_eq!(locked(&world.clients).len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn one_that_is_kept_takes_the_place_at_once() {
    let finds = [Finds::Leaving(5_000), Finds::One];
    let world = World::new(0, &finds);
    let start = clock();
    let mut stream = reached(&world, &[("max", "2")]).await.unwrap();
    let mut longest = 0;
    while start.elapsed_by(clock()) < 9_000 {
        let start = clock();
        echoed(&mut stream, 1_000).await;
        longest = longest.max(start.elapsed_by(clock()));
    }
    assert!(longest < 400, "{longest} ms");
    // The third takes the place of the second.
    assert_eq!(locked(&world.told).len(), 3);
}

#[tokio::test(start_paused = true)]
async fn one_that_is_not_reached_is_not_waited_for() {
    let world = World::new(0, &[Finds::Unreachable, Finds::One]);
    let start = clock();
    let mut stream = reached(&world, &[]).await.unwrap();
    let took = start.elapsed_by(clock());
    assert!(took < 4_500, "{took} ms");
    echoed(&mut stream, 1_000).await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_without_volunteers_says_why() {
    let world = World::new(0, &[Finds::Nobody]);
    let failed = reached(&world, &[]).await.err().unwrap();
    assert_eq!(failed.kind(), ErrorKind::ConnectionRefused);
    assert_eq!(locked(&world.told).len(), 4);
    let world = World::new(0, &[Finds::Unreachable]);
    let failed = reached(&world, &[]).await.err().unwrap();
    assert_eq!(failed.kind(), ErrorKind::TimedOut);
    assert_eq!(locked(&world.told).last().unwrap(), "unknown");
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_lasts_and_one_whose_bridge_is_gone_ends() {
    let world = World::new(0, &[Finds::One]);
    let mut stream = reached(&world, &[]).await.unwrap();
    echoed(&mut stream, 1_000).await;
    let nothing = tokio::time::timeout(Duration::from_secs(300), stream.read(&mut [0])).await;
    assert!(nothing.is_err());
    echoed(&mut stream, 1_000).await;
    assert_eq!(locked(&world.told).len(), 1);
    *locked(&world.finds) = [Finds::Nobody].into();
    world.loses.store(100, Ordering::Relaxed);
    let start = clock();
    let failed = stream.read(&mut [0]).await.unwrap_err();
    assert_eq!(failed.kind(), ErrorKind::TimedOut);
    let took = start.elapsed_by(clock());
    assert!((45_000..75_000).contains(&took), "{took} ms");
}

/// What a volunteer sends cannot do more than end its channel.
#[test]
fn packets_that_are_changed_or_cut_never_panic() {
    let start = Instant::now();
    let packets = |turn: u64| {
        let [near, far] = [Identity::new().unwrap(), Identity::new().unwrap()];
        let (of_near, of_far) = (near.fingerprint(), far.fingerprint());
        let mut near = Channel::new(near, of_far, false, "label".into(), start).unwrap();
        let mut far = Channel::new(far, of_near, true, String::new(), start).unwrap();
        far.listens = true;
        let mut count = turn;
        for step in 0..200 {
            let now = start + Duration::from_millis(step * 10);
            let _ = (near.tick(now), far.tick(now));
            while let Some(packet) = near.packet() {
                let _ = far.input(&packet, now);
            }
            while let Some(mut packet) = far.packet() {
                count = count
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(turn | 1);
                let place = usize::try_from(count >> 40).unwrap() % packet.len();
                match (count >> 33) % 6 {
                    0 => packet[place] ^= 1 << (count % 8),
                    1 => packet.truncate(place),
                    _ => {}
                }
                let _ = near.input(&packet, now);
            }
            if near.is_open() {
                let _ = near.send(&[7; 100], now);
            }
        }
        near.is_open()
    };
    let open = (0..60).filter(|turn| packets(*turn)).count();
    assert!(open > 0, "none was ever open");
}

#[test]
fn a_line_is_read_or_what_is_wrong_with_it_said() {
    let read = |line: &[(&str, &str)]| Bridge::read(line.iter().copied());
    let url = ("url", "https://broker.example/");
    let bridge = read(LINE).ok().unwrap();
    let servers: Vec<_> = bridge
        .servers()
        .iter()
        .map(|server| (server.host.to_owned(), server.port, server.datagrams))
        .collect();
    assert_eq!(servers[0], ("broker.example".to_owned(), 443, false));
    assert_eq!(servers[2], ("b.example".to_owned(), 3478, true));
    assert_eq!((servers.len(), bridge.volunteers), (4, 1));
    let bridge = read(&[url, ("max", "99"), ("utls-nosni", "Yes")])
        .ok()
        .unwrap();
    assert!(bridge.volunteers == 8 && bridge.is_nameless && bridge.stun.is_empty());
    let six = read(&[url, ("ice", "stun:[2001:db8::1]:99,stun:[2001:db8::2]")])
        .ok()
        .unwrap();
    assert_eq!(six.stun[0], ("2001:db8::1".to_owned(), 99));
    assert_eq!(six.stun[1], ("2001:db8::2".to_owned(), 3478));
    for wrong in [
        &[][..],
        &[url, ("ice", "turn:a.example")],
        &[url, ("ice", "stun:a.example:0")],
        &[url, ("max", "two")],
        &[url, ("fingerprint", "2B28")],
        &[url, ("cert", "x")],
        &[("sqsqueue", "https://sqs.us-east-1.amazonaws.com/1/a")],
    ] {
        assert!(read(wrong).is_err(), "{wrong:?}");
    }
}

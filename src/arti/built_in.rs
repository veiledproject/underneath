//! The way from Arti to the transports built into the crate.
//!
//! Arti reaches a pluggable transport at an address, where it asks for the
//! bridge in the SOCKS protocol. For a transport built in, that address is
//! one nothing can listen at, port 0 on loopback, and Arti's runtime
//! answers the request itself: no socket is opened but the one to the
//! bridge, and nothing listens on this machine.

use std::future::Future;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};

use underneath_transports::{Client, Connect, Stream, Transport};

use super::entries::Entries;
use super::silence::Link;
use super::trial::Progress;
use crate::bridge::Stage as Passed;
use crate::direct::{ConnectRelay, RelayDatagrams, RelayPeers};
use crate::metrics::RoundTrip;

/// Returns the address Arti is given for `transport`.
pub(super) fn address_of(transport: Transport) -> Option<SocketAddr> {
    let place = Transport::ALL.iter().position(|each| *each == transport)?;
    let host = u8::try_from(place).ok()?.checked_add(1)?;
    Some(SocketAddr::from((Ipv4Addr::new(127, 0, 0, host), 0)))
}

/// Returns the transport whose address is `address`, if it is one's.
pub(super) fn at(address: SocketAddr) -> Option<Transport> {
    Transport::ALL
        .iter()
        .copied()
        .find(|transport| address_of(*transport) == Some(address))
}

/// The longest message Arti may write before the bridge is reached. The
/// longest it has is a name and a password of 255 bytes each.
const LONGEST_MESSAGE: usize = 1024;

/// A connection to a bridge through a transport built in, from Arti's
/// request for it on.
pub(super) struct Carried {
    transport: Transport,
    connect: Arc<dyn ConnectRelay>,
    entries: Entries,
    round_trip: RoundTrip,
    /// What Arti has written and is not yet answered.
    asked: Vec<u8>,
    /// The answer Arti has not yet read.
    answer: Vec<u8>,
    /// The parameters of the bridge's line, once Arti has given them.
    parameters: Vec<(String, String)>,
    stage: Stage,
    /// Where a trial of the bridge notes how far it has come.
    progress: Option<Arc<Progress>>,
}

/// The connection to the bridge being made. The lock is never contended:
/// it only lets the connection be shared between threads, as Arti asks.
struct Connecting {
    future: Mutex<Pin<Box<dyn Future<Output = std::io::Result<Stream>> + Send>>>,
    /// The address it last connected to, once there is one.
    at: Reached,
}

/// What comes next, in the order it comes.
enum Stage {
    /// Arti offers the ways it can log in by.
    Greeting,
    /// Arti logs in, with the bridge's parameters as its name.
    Credentials,
    /// Arti names the bridge.
    Request,
    /// The bridge is being reached.
    Connecting(Connecting),
    /// The bridge has been reached.
    Open(Stream),
}

impl Carried {
    pub(super) fn new(
        transport: Transport,
        connect: Arc<dyn ConnectRelay>,
        (entries, round_trip): (Entries, RoundTrip),
        progress: Option<Arc<Progress>>,
    ) -> Self {
        Self {
            transport,
            connect,
            entries,
            round_trip,
            asked: Vec::new(),
            answer: Vec::new(),
            parameters: Vec::new(),
            stage: Stage::Greeting,
            progress,
        }
    }

    /// Returns whether the bridge has been reached.
    pub(super) fn is_open(&self) -> bool {
        matches!(self.stage, Stage::Open(_))
    }

    /// Reads what Arti waits for: the answer to its request and, once the
    /// bridge is reached, what it sends. `reaching` is told the address the
    /// bridge is connected to at, once it is known.
    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
        reaching: impl FnOnce(SocketAddr),
    ) -> Poll<std::io::Result<()>> {
        if let Stage::Open(stream) = &mut self.stage
            && self.answer.is_empty()
        {
            return tokio::io::AsyncRead::poll_read(Pin::new(stream), cx, buffer);
        }
        if self.answer.is_empty() {
            ready!(self.poll_answer(cx, reaching))?;
        }
        let length = self.answer.len().min(buffer.remaining());
        buffer.put_slice(&self.answer[..length]);
        self.answer.drain(..length);
        Poll::Ready(Ok(()))
    }

    /// Answers what Arti has asked, which it writes whole before it reads
    /// the answer.
    fn poll_answer(
        &mut self,
        cx: &mut Context<'_>,
        reaching: impl FnOnce(SocketAddr),
    ) -> Poll<std::io::Result<()>> {
        let asked = std::mem::take(&mut self.asked);
        match &mut self.stage {
            Stage::Greeting => {
                let [5, count, methods @ ..] = asked.as_slice() else {
                    return Poll::Ready(Err(unasked()));
                };
                if methods.len() != usize::from(*count) {
                    return Poll::Ready(Err(unasked()));
                }
                // By name if Arti offers it, which it does when the bridge
                // has parameters.
                let (method, stage) = if methods.contains(&2) {
                    (2, Stage::Credentials)
                } else {
                    (0, Stage::Request)
                };
                self.stage = stage;
                self.answer.extend([5, method]);
                return Poll::Ready(Ok(()));
            }
            Stage::Credentials => {
                self.parameters = credentials(&asked).ok_or_else(unasked)?;
                self.stage = Stage::Request;
                self.answer.extend([1, 0]);
                return Poll::Ready(Ok(()));
            }
            Stage::Request => {
                let bridge = target(&asked).ok_or_else(unasked)?;
                let parameters = std::mem::take(&mut self.parameters);
                let client = self
                    .transport
                    .client(parameters.iter().map(|(key, value)| (&**key, &**value)))
                    .map_err(|error| Error::new(ErrorKind::InvalidInput, error))?;
                let connect = Arc::clone(&self.connect);
                let watched = (self.entries.clone(), self.round_trip.clone());
                let at = Reached::default();
                let reached = at.clone();
                self.stage = Stage::Connecting(Connecting {
                    future: Mutex::new(Box::pin(reach(client, bridge, connect, watched, reached))),
                    at,
                });
            }
            Stage::Connecting(_) | Stage::Open(_) => {}
        }
        if let Stage::Connecting(connecting) = &mut self.stage {
            let polled = connecting
                .future
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
                .poll(cx);
            if let Some(at) = *crate::locked(&connecting.at.0) {
                reaching(at);
            }
            let mut reached = ready!(polled);
            // The future is done, so a read after a failure must not find it.
            self.stage = Stage::Greeting;
            if let Some(progress) = &self.progress {
                reached = progress.note(reached);
                if reached.is_ok() {
                    progress.pass(Passed::Transport);
                }
            }
            self.stage = Stage::Open(reached?);
            self.answer.extend([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Stage::Open(stream) = &mut self.stage {
            return tokio::io::AsyncWrite::poll_write(Pin::new(stream), cx, data);
        }
        if self.asked.len().saturating_add(data.len()) > LONGEST_MESSAGE {
            return Poll::Ready(Err(unasked()));
        }
        self.asked.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    /// Writes several buffers as one, which a transport then hides the
    /// length of once.
    pub(super) fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if let Stage::Open(stream) = &mut self.stage {
            return tokio::io::AsyncWrite::poll_write_vectored(Pin::new(stream), cx, data);
        }
        let first = data.iter().find(|buffer| !buffer.is_empty());
        self.poll_write(cx, first.map_or(&[], |buffer| buffer))
    }

    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stage {
            Stage::Open(stream) => tokio::io::AsyncWrite::poll_flush(Pin::new(stream), cx),
            _ => Poll::Ready(Ok(())),
        }
    }

    pub(super) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stage {
            Stage::Open(stream) => tokio::io::AsyncWrite::poll_shutdown(Pin::new(stream), cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

/// The address a bridge was last connected to at. Datagrams connect to nothing,
/// so an address they go to is not among them.
#[derive(Clone, Default)]
pub(super) struct Reached(Arc<Mutex<Option<SocketAddr>>>);

/// Connects to `bridge`, the address of the line `client` is made of, or to
/// the servers the line names, and returns the stream the transport carries.
/// The address connected to is noted in `reached`.
pub(super) async fn reach(
    client: Client,
    bridge: SocketAddr,
    connect: Arc<dyn ConnectRelay>,
    (entries, round_trip): (Entries, RoundTrip),
    reached: Reached,
) -> std::io::Result<Stream> {
    let servers = places(&client, bridge)
        .into_iter()
        .map(Server::new)
        .collect();
    let ways = Ways {
        servers,
        connect,
        entries,
        round_trip,
        reached,
    };
    client.carry(ways).await
}

/// Where a server of a bridge is.
pub(super) enum Place {
    At(SocketAddr),
    /// To be looked up, with its port.
    Named(String, u16),
}

/// Returns where the servers of `client` are, in their order. The first is at
/// `bridge`, the address of the line, unless that is a placeholder and the line
/// names it.
pub(super) fn places(client: &Client, bridge: SocketAddr) -> Vec<Place> {
    let mut places: Vec<Place> = client
        .servers()
        .into_iter()
        .map(|server| match server.host.parse::<IpAddr>() {
            Ok(address) => Place::At(SocketAddr::new(address, server.port)),
            Err(_) => Place::Named(server.host.to_owned(), server.port),
        })
        .collect();
    if places.is_empty() {
        places.push(Place::At(bridge));
    } else if !client.is_placeholder(bridge.ip())
        && let Some(first) = places.first_mut()
    {
        *first = Place::At(bridge);
    }
    places
}

/// One server of a bridge, and what is known of where it is.
struct Server {
    place: Place,
    /// The address that took the first connection, which later ones go to.
    at: OnceLock<SocketAddr>,
    /// The addresses a lookup found, for datagrams.
    found: OnceLock<Vec<SocketAddr>>,
    /// How many sockets for datagrams were opened.
    opened: AtomicUsize,
}

impl Server {
    fn new(place: Place) -> Self {
        Self {
            place,
            at: OnceLock::new(),
            found: OnceLock::new(),
            opened: AtomicUsize::new(0),
        }
    }
}

/// Connects a transport to the servers of one bridge.
struct Ways {
    servers: Vec<Server>,
    connect: Arc<dyn ConnectRelay>,
    entries: Entries,
    round_trip: RoundTrip,
    reached: Reached,
}

impl Ways {
    fn server(&self, server: usize) -> std::io::Result<&Server> {
        let none = || Error::from(ErrorKind::InvalidInput);
        self.servers.get(server).ok_or_else(none)
    }
}

impl Connect for Ways {
    type Stream = Link;
    type Datagrams = RelayDatagrams;
    type Peers = RelayPeers;

    async fn stream(&self, server: usize) -> std::io::Result<Link> {
        let server = self.server(server)?;
        let (stream, at) = match (server.at.get(), &server.place) {
            (Some(at), _) | (None, Place::At(at)) => {
                *crate::locked(&self.reached.0) = Some(*at);
                self.entries.check(*at)?;
                (self.connect.connect(*at).await?, *at)
            }
            (None, Place::Named(host, port)) => {
                let addresses = self.connect.find_server(host, *port).await?;
                let stream = crate::direct::first(&*self.connect, &addresses, &server.at).await?;
                // The one of them that answered.
                let at = server
                    .at
                    .get()
                    .copied()
                    .map_or_else(|| stream.peer_addr(), Ok)?;
                *crate::locked(&self.reached.0) = Some(at);
                (stream, at)
            }
        };
        self.entries.knows(at);
        Ok(Link::new(
            stream,
            at,
            self.entries.clone(),
            Arc::clone(&self.connect),
            self.round_trip.clone(),
        ))
    }

    async fn datagrams(&self, server: usize) -> std::io::Result<RelayDatagrams> {
        let addresses = self.addresses(server).await?;
        let server = self.server(server)?;
        // Whether one answers shows only later. A socket that is opened again
        // takes the next.
        let opened = server.opened.fetch_add(1, Ordering::Relaxed);
        let first = opened.checked_rem(addresses.len()).unwrap_or(0);
        let mut failure = ErrorKind::NotFound.into();
        for at in addresses.iter().cycle().skip(first).take(addresses.len()) {
            match self.connect.datagrams(*at).await {
                Ok(socket) => return Ok(socket),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    async fn addresses(&self, server: usize) -> std::io::Result<Vec<SocketAddr>> {
        let server = self.server(server)?;
        Ok(match (&server.place, server.found.get()) {
            (Place::At(at), _) => vec![*at],
            (Place::Named(..), Some(found)) => found.clone(),
            (Place::Named(host, port), None) => {
                let found = self.connect.find_server(host, *port).await?;
                server.found.get_or_init(|| found).clone()
            }
        })
    }

    async fn peers(&self, v6: bool) -> std::io::Result<RelayPeers> {
        self.connect.peers(v6).await
    }
}

/// The error for a request that is not the one Arti makes.
fn unasked() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "not a request for a bridge that a built-in transport answers",
    )
}

/// Reads the bridge's parameters from the user name and password that
/// carry them.
fn credentials(asked: &[u8]) -> Option<Vec<(String, String)>> {
    let (&[1, length], rest) = asked.split_first_chunk()? else {
        return None;
    };
    let (name, rest) = rest.split_at_checked(length.into())?;
    let (&[length], password) = rest.split_first_chunk()?;
    if password.len() != usize::from(length) {
        return None;
    }
    // A password of one zero byte says that there is no more.
    let more = if password == [0] { &[] } else { password };
    parameters(std::str::from_utf8(&[name, more].concat()).ok()?)
}

/// Reads parameters written as `key=value;key=value`, where a backslash
/// stands before a character that would otherwise end the key or value.
fn parameters(text: &str) -> Option<Vec<(String, String)>> {
    let mut read = Vec::new();
    let mut key = None;
    let mut part = String::new();
    let mut rest = text.chars();
    while let Some(next) = rest.next() {
        match next {
            '\\' => part.push(rest.next()?),
            '=' if key.is_none() => key = Some(std::mem::take(&mut part)),
            ';' => read.push((key.take()?, std::mem::take(&mut part))),
            _ => part.push(next),
        }
    }
    read.push((key?, part));
    Some(read)
}

/// Reads the bridge's address from the request to connect to it.
fn target(asked: &[u8]) -> Option<SocketAddr> {
    let (&[5, 1, 0, kind], rest) = asked.split_first_chunk()? else {
        return None;
    };
    let (address, port) = rest.split_last_chunk()?;
    let address = match kind {
        1 => IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(address).ok()?)),
        4 => IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(address).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(address, u16::from_be_bytes(*port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_read_as_arti_writes_them() {
        let pairs = |pairs: &[(&str, &str)]| {
            Some(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            )
        };
        let long = "x".repeat(400);
        for (written, expected) in [
            (
                "cert=ab+/;iat-mode=0",
                pairs(&[("cert", "ab+/"), ("iat-mode", "0")]),
            ),
            ("a=b=c", pairs(&[("a", "b=c")])),
            (r"a\=b=c\;d;e=f\\", pairs(&[("a=b", "c;d"), ("e", r"f\")])),
            ("a=", pairs(&[("a", "")])),
            (&format!("a={long}"), pairs(&[("a", &long)])),
            ("a", None),
            ("a=b;", None),
            ("a=b;c", None),
            (r"a=b\", None),
        ] {
            // The name holds the first 255 bytes and the password the rest,
            // or a zero byte if there is none.
            let (name, password) = written.split_at(written.len().min(255));
            let password = if password.is_empty() { "\0" } else { password };
            let mut asked = vec![1, u8::try_from(name.len()).unwrap()];
            asked.extend(name.as_bytes());
            asked.push(u8::try_from(password.len()).unwrap());
            asked.extend(password.as_bytes());
            assert_eq!(credentials(&asked), expected, "{written}");
            // Cut short or with more after it, it is not a login.
            assert_eq!(credentials(&asked[..asked.len() - 1]), None);
            asked.push(0);
            assert_eq!(credentials(&asked), None);
        }
        assert_eq!(credentials(&[]), None);
    }

    #[test]
    fn the_bridge_named_is_read_and_only_a_connection_is_made() {
        let v4 = [5, 1, 0, 1, 192, 0, 2, 7, 1, 187];
        assert_eq!(target(&v4), Some("192.0.2.7:443".parse().unwrap()));
        let mut v6 = vec![5, 1, 0, 4];
        v6.extend(Ipv6Addr::LOCALHOST.octets());
        v6.extend([0, 80]);
        assert_eq!(target(&v6), Some("[::1]:80".parse().unwrap()));
        for length in 0..v4.len() {
            assert_eq!(target(&v4[..length]), None);
        }
        // To bind an address, and to connect to a name.
        assert_eq!(target(&[5, 2, 0, 1, 192, 0, 2, 7, 1, 187]), None);
        assert_eq!(target(&[5, 1, 0, 3, 2, b'a', b'b', 1, 187]), None);
    }

    /// A placeholder leads to the server the line names, by a lookup of its
    /// name or, if it is an address, without one. Any other address is
    /// connected to as it is, and nothing is looked up.
    #[cfg(feature = "webtunnel")]
    #[tokio::test]
    async fn only_a_placeholder_leads_to_the_server_the_line_names() {
        /// Notes what it is asked for. Only the second address answers a
        /// lookup, and none a connection.
        #[derive(Default)]
        struct Asked {
            names: Mutex<Vec<(String, u16)>>,
            connected: Mutex<Vec<SocketAddr>>,
        }
        impl ConnectRelay for Asked {
            fn connect(&self, relay: SocketAddr) -> crate::direct::RelayConnecting<'_> {
                crate::locked(&self.connected).push(relay);
                Box::pin(async { Err(ErrorKind::ConnectionRefused.into()) })
            }
            fn find_server<'a>(&'a self, server: &'a str, port: u16) -> crate::direct::Finding<'a> {
                crate::locked(&self.names).push((server.to_owned(), port));
                Box::pin(async move {
                    Ok(vec![
                        SocketAddr::from(([192, 0, 2, 1], port)),
                        SocketAddr::from(([192, 0, 2, 2], port)),
                    ])
                })
            }
        }
        let made_up = "[2001:db8:1:2::3]:443";
        let found = |port| [format!("192.0.2.1:{port}"), format!("192.0.2.2:{port}")];
        for (at, url, name, connected) in [
            (
                made_up,
                "https://bridge.example.com/path",
                Some(("bridge.example.com", 443)),
                found(443).to_vec(),
            ),
            (
                made_up,
                "https://bridge.example.com:8443/path",
                Some(("bridge.example.com", 8443)),
                found(8443).to_vec(),
            ),
            (
                made_up,
                "https://192.0.2.9:8443/path",
                None,
                vec!["192.0.2.9:8443".to_owned()],
            ),
            (
                "192.0.2.7:9443",
                "https://bridge.example.com/path",
                None,
                vec!["192.0.2.7:9443".to_owned()],
            ),
        ] {
            let asked = Arc::new(Asked::default());
            let connect = Arc::clone(&asked) as Arc<dyn ConnectRelay>;
            let mut carried = Carried::new(Transport::Webtunnel, connect, Default::default(), None);
            carried.parameters = vec![("url".to_owned(), url.to_owned())];
            carried.stage = Stage::Request;
            let at: SocketAddr = at.parse().unwrap();
            carried.asked = match at.ip() {
                IpAddr::V4(v4) => [&[5, 1, 0, 1][..], &v4.octets()].concat(),
                IpAddr::V6(v6) => [&[5, 1, 0, 4][..], &v6.octets()].concat(),
            };
            carried.asked.extend(at.port().to_be_bytes());
            let mut room = [0; 16];
            let mut told = None;
            let failed = std::future::poll_fn(|cx| {
                let mut buffer = tokio::io::ReadBuf::new(&mut room);
                carried.poll_read(cx, &mut buffer, |address| told = Some(address))
            })
            .await
            .unwrap_err();
            assert_eq!(failed.kind(), ErrorKind::ConnectionRefused);
            let names: Vec<(String, u16)> = name
                .into_iter()
                .map(|(host, port): (&str, u16)| (host.to_owned(), port))
                .collect();
            assert_eq!(*crate::locked(&asked.names), names, "{url}");
            let connected: Vec<SocketAddr> =
                connected.iter().map(|each| each.parse().unwrap()).collect();
            assert_eq!(*crate::locked(&asked.connected), connected, "{url}");
            // An address found by a lookup is told once it has answered.
            let known = name.is_none().then(|| connected[0]);
            assert_eq!(told, known, "{url}");
        }
    }

    /// A line's resolvers are asked where they are, by datagrams or a
    /// connection, and another of a resolver's addresses each time.
    #[cfg(feature = "dnstt")]
    #[tokio::test]
    async fn each_resolver_of_a_line_is_asked_where_it_is() {
        #[derive(Default)]
        struct Asked(Mutex<Vec<String>>);
        impl ConnectRelay for Asked {
            fn connect(&self, relay: SocketAddr) -> crate::direct::RelayConnecting<'_> {
                crate::locked(&self.0).push(format!("connect {relay}"));
                Box::pin(async { Err(ErrorKind::ConnectionRefused.into()) })
            }
            fn datagrams(&self, server: SocketAddr) -> crate::direct::RelayOpening<'_> {
                crate::locked(&self.0).push(format!("datagrams {server}"));
                Box::pin(async { Err(ErrorKind::ConnectionRefused.into()) })
            }
            fn find_server<'a>(&'a self, server: &'a str, port: u16) -> crate::direct::Finding<'a> {
                crate::locked(&self.0).push(format!("find {server}"));
                let found = move |last| SocketAddr::from(([192, 0, 2, last], port));
                Box::pin(async move { Ok(vec![found(1), found(2)]) })
            }
        }
        let key = format!("{:064x}", 9);
        let line = [
            ("doh", "https://dns.example.com/dns-query"),
            ("udp", "198.51.100.9,dns.example.net:5353"),
            ("pubkey", key.as_str()),
            ("domain", "t.example.com"),
        ];
        let ways = |bridge: &str| {
            let client = Transport::Dnstt.client(line).unwrap();
            let servers = places(&client, bridge.parse().unwrap());
            Ways {
                servers: servers.into_iter().map(Server::new).collect(),
                connect: Arc::new(Asked::default()),
                entries: Entries::default(),
                round_trip: RoundTrip::default(),
                reached: Reached::default(),
            }
        };
        let at = |ways: &Ways, server: usize| match &ways.servers[server].place {
            Place::At(address) => address.to_string(),
            Place::Named(host, port) => format!("{host}:{port}"),
        };
        let given = ways("192.0.2.4:80");
        assert_eq!(given.servers.len(), 3);
        assert_eq!(at(&given, 0), "dns.example.com:443");
        assert_eq!(at(&given, 1), "198.51.100.9:53");
        assert_eq!(at(&given, 2), "dns.example.net:5353");
        // An address that is no placeholder is the first one's.
        assert_eq!(at(&ways("198.51.100.1:443"), 0), "198.51.100.1:443");
        let asked = Arc::new(Asked::default());
        let ways = Ways {
            connect: Arc::clone(&asked) as Arc<dyn ConnectRelay>,
            ..given
        };
        assert!(ways.stream(0).await.is_err() && ways.datagrams(1).await.is_err());
        assert!(ways.datagrams(2).await.is_err() && ways.datagrams(2).await.is_err());
        assert!(ways.stream(3).await.is_err());
        assert_eq!(
            *crate::locked(&asked.0),
            [
                "find dns.example.com",
                "connect 192.0.2.1:443",
                "connect 192.0.2.2:443",
                "datagrams 198.51.100.9:53",
                "find dns.example.net",
                "datagrams 192.0.2.1:5353",
                "datagrams 192.0.2.2:5353",
                "datagrams 192.0.2.2:5353",
                "datagrams 192.0.2.1:5353",
            ]
        );
    }

    /// The addresses given to Arti are of no server, since none has port 0,
    /// and each leads back to its transport.
    #[test]
    fn a_built_in_transport_is_at_an_address_of_its_own() {
        for transport in Transport::ALL {
            let address = address_of(*transport).unwrap();
            assert!(address.ip().is_loopback() && address.port() == 0);
            assert_eq!(at(address), Some(*transport));
        }
        assert_eq!(at("127.0.0.1:443".parse().unwrap()), None);
        assert_eq!(at("127.0.0.250:0".parse().unwrap()), None);
    }
}

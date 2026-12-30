//! The pluggable transports built into
//! [Underneath](https://docs.rs/underneath), a networking library in which
//! every connection is anonymous by default.
//!
//! This crate is an internal part of Underneath: depend on `underneath`
//! instead. It is released with Underneath, at the same version, and its
//! interface may change in any release.
//!
//! A pluggable transport carries a connection to a bridge in a form a
//! censor does not recognize. [`Transport::client`] reads the parameters of
//! a bridge line, and [`Client::carry`] turns a stream to that bridge
//! into the stream that carries Tor. `Service` makes one request to a web
//! service, by which bridges are asked for. Each is a feature of the crate,
//! and none is on by default.
//!
//! # Promises
//!
//! - The crate opens no socket, looks up no name, starts no program and
//!   reads no environment variable or file. It is given a stream, and
//!   reaches nothing else.
//! - Everything a bridge sends is untrusted. No length it gives is used
//!   before it is checked, what is kept of it has a fixed limit, and none
//!   of it makes the crate panic.
//! - A handshake ends within 30 seconds, whatever the bridge does, but for
//!   the time it takes to connect.
//! - An error says what went wrong, and never gives the value of a parameter
//!   of the bridge.
//! - The server of webtunnel or meek, a resolver of dnstt, what leads to
//!   snowflake's broker, and a web service are known by a certificate for their
//!   name from the web's authorities, or by the one the bridge's line pins. The server behind a resolver is known
//!   by the key in the line. A volunteer of snowflake is known by the hash of
//!   its certificate, which the broker gives.
//! - It contains no unsafe code of its own.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(any(
    feature = "obfs4",
    feature = "webtunnel",
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake",
    all(test, feature = "fetch-bridges")
))]
mod base64;
#[cfg(feature = "dnstt")]
mod dnstt;
#[cfg(any(feature = "meek", feature = "dnstt", feature = "snowflake"))]
mod driven;
#[cfg(any(
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake",
    feature = "fetch-bridges"
))]
mod http;
#[cfg(feature = "dnstt")]
mod http2;
#[cfg(feature = "fetch-bridges")]
mod https;
#[cfg(any(feature = "dnstt", feature = "snowflake"))]
mod kcp;
#[cfg(feature = "meek")]
mod meek;
#[cfg(feature = "obfs4")]
mod obfs4;
#[cfg(all(
    test,
    any(
        feature = "webtunnel",
        feature = "meek",
        feature = "dnstt",
        feature = "snowflake",
        feature = "fetch-bridges"
    )
))]
#[expect(clippy::unwrap_used, reason = "tests fail on a fault")]
mod site;
#[cfg(any(feature = "dnstt", feature = "snowflake"))]
mod smux;
#[cfg(feature = "snowflake")]
mod snowflake;
#[cfg(any(
    feature = "webtunnel",
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake",
    feature = "fetch-bridges"
))]
mod web;
#[cfg(feature = "webtunnel")]
mod webtunnel;

#[cfg(feature = "fetch-bridges")]
#[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
pub use https::Service;

/// A transport built in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// obfs4, which makes a connection look like random bytes.
    #[cfg(feature = "obfs4")]
    Obfs4,
    /// webtunnel, which makes a connection look like one to a website.
    #[cfg(feature = "webtunnel")]
    Webtunnel,
    /// meek, which carries a connection by requests to a website.
    #[cfg(feature = "meek")]
    Meek,
    /// dnstt, which carries a connection by questions to a DNS resolver.
    #[cfg(feature = "dnstt")]
    Dnstt,
    /// snowflake, which carries a connection by volunteers, reached as in a
    /// call from a browser.
    #[cfg(feature = "snowflake")]
    Snowflake,
}

impl Transport {
    /// Every transport this build contains.
    pub const ALL: &[Self] = &[
        #[cfg(feature = "obfs4")]
        Self::Obfs4,
        #[cfg(feature = "webtunnel")]
        Self::Webtunnel,
        #[cfg(feature = "meek")]
        Self::Meek,
        #[cfg(feature = "dnstt")]
        Self::Dnstt,
        #[cfg(feature = "snowflake")]
        Self::Snowflake,
    ];

    /// The transports this crate can contain: the name each has in a bridge
    /// line, with the feature that builds it in.
    pub const FEATURES: &[(&str, &str)] = &[
        ("obfs4", "obfs4"),
        ("webtunnel", "webtunnel"),
        ("meek_lite", "meek"),
        ("dnstt", "dnstt"),
        ("snowflake", "snowflake"),
    ];

    /// Returns the name of the transport in a bridge line.
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "obfs4")]
            Self::Obfs4 => "obfs4",
            #[cfg(feature = "webtunnel")]
            Self::Webtunnel => "webtunnel",
            // As the Tor Project's client has it, and so its lines.
            #[cfg(feature = "meek")]
            Self::Meek => "meek_lite",
            #[cfg(feature = "dnstt")]
            Self::Dnstt => "dnstt",
            #[cfg(feature = "snowflake")]
            Self::Snowflake => "snowflake",
        }
    }

    /// Returns the transport a bridge line names `name`, if this build
    /// contains it.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|transport| transport.name() == name)
    }

    /// Returns the client for a bridge whose line has `parameters`, each a
    /// key and its value.
    ///
    /// # Errors
    ///
    /// Returns [`ParametersError`] if a parameter the transport needs is
    /// missing or cannot be read.
    #[cfg_attr(
        not(any(
            feature = "obfs4",
            feature = "webtunnel",
            feature = "meek",
            feature = "dnstt",
            feature = "snowflake"
        )),
        expect(
            unused_variables,
            clippy::needless_pass_by_value,
            reason = "there is no transport to give them to"
        )
    )]
    pub fn client<'a>(
        self,
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Client, ParametersError> {
        match self {
            #[cfg(feature = "obfs4")]
            Self::Obfs4 => obfs4::Bridge::read(parameters)
                .map(|bridge| Client(Kind::Obfs4(bridge)))
                .map_err(ParametersError),
            #[cfg(feature = "webtunnel")]
            Self::Webtunnel => webtunnel::Bridge::read(parameters)
                .map(|bridge| Client(Kind::Webtunnel(bridge)))
                .map_err(ParametersError),
            #[cfg(feature = "meek")]
            Self::Meek => meek::Bridge::read(parameters)
                .map(|bridge| Client(Kind::Meek(bridge)))
                .map_err(ParametersError),
            #[cfg(feature = "dnstt")]
            Self::Dnstt => dnstt::Bridge::read(parameters)
                .map(|bridge| Client(Kind::Dnstt(bridge)))
                .map_err(ParametersError),
            #[cfg(feature = "snowflake")]
            Self::Snowflake => snowflake::Bridge::read(parameters)
                .map(|bridge| Client(Kind::Snowflake(Box::new(bridge))))
                .map_err(ParametersError),
        }
    }
}

/// The client of one bridge, which makes one stream through it.
///
/// Its `Debug` form shows none of the bridge's parameters.
pub struct Client(Kind);

enum Kind {
    #[cfg(feature = "obfs4")]
    Obfs4(obfs4::Bridge),
    #[cfg(feature = "webtunnel")]
    Webtunnel(webtunnel::Bridge),
    #[cfg(feature = "meek")]
    Meek(meek::Bridge),
    #[cfg(feature = "dnstt")]
    Dnstt(dnstt::Bridge),
    #[cfg(feature = "snowflake")]
    Snowflake(Box<snowflake::Bridge>),
}

impl Client {
    /// Returns where the bridge's line says to connect, if it says so apart
    /// from the address the line has. The lines of webtunnel and meek name one
    /// server, and that of dnstt one resolver or more, in the order they are
    /// tried. That of snowflake names what leads to its broker, which is asked
    /// for a volunteer, and after that STUN servers.
    ///
    /// The crate looks nothing up: whoever connects decides what to do with
    /// the hosts, which are part of the secret line.
    pub fn servers(&self) -> Vec<Server<'_>> {
        // Matched in place: a build without transports has no kind, and a
        // match on a reference would need an arm all the same.
        match self.0 {
            #[cfg(feature = "obfs4")]
            Kind::Obfs4(_) => Vec::new(),
            #[cfg(feature = "webtunnel")]
            Kind::Webtunnel(ref bridge) => vec![bridge.server().into()],
            #[cfg(feature = "meek")]
            Kind::Meek(ref bridge) => vec![bridge.server().into()],
            #[cfg(feature = "dnstt")]
            Kind::Dnstt(ref bridge) => bridge.servers(),
            #[cfg(feature = "snowflake")]
            Kind::Snowflake(ref bridge) => bridge.servers(),
        }
    }

    /// Returns whether `address`, the one the bridge's line has, is a
    /// placeholder, one in a block for documentation where no server is, so
    /// that [`Client::servers`] says where to connect. The lines of webtunnel
    /// are given out with one of IPv6, and those of meek, dnstt and snowflake
    /// with one of IPv4. Any other address is that of the first server.
    pub fn is_placeholder(&self, address: std::net::IpAddr) -> bool {
        use std::net::IpAddr;
        let of_ipv4 = {
            #[cfg(any(feature = "meek", feature = "dnstt", feature = "snowflake"))]
            match self.0 {
                #[cfg(feature = "meek")]
                Kind::Meek(_) => true,
                #[cfg(feature = "dnstt")]
                Kind::Dnstt(_) => true,
                #[cfg(feature = "snowflake")]
                Kind::Snowflake(_) => true,
                #[cfg(any(feature = "obfs4", feature = "webtunnel"))]
                _ => false,
            }
            #[cfg(not(any(feature = "meek", feature = "dnstt", feature = "snowflake")))]
            false
        };
        !self.servers().is_empty()
            && match address {
                IpAddr::V6(v6) => v6.segments().starts_with(&[0x2001, 0xdb8]),
                IpAddr::V4(v4) => of_ipv4 && v4.octets().starts_with(&[192, 0, 2]),
            }
    }

    /// Connects to the bridge with `connect`, makes the transport's handshake
    /// over the connection, and returns the stream that carries Tor.
    ///
    /// What takes a while to compute is computed before it connects, so that
    /// the pause does not show on the connection. meek connects again when the
    /// server closes a connection, and makes the requests again that had no answer. dnstt has several
    /// connections at once, all to one resolver, the first alone until it has
    /// worked. snowflake connects to its broker for each volunteer it asks for,
    /// and exchanges datagrams with STUN servers and volunteers. Every other
    /// transport connects once.
    ///
    /// The stream `connect` gives must send each write at once, as a
    /// TCP connection does with `TCP_NODELAY`: the lengths and pauses of the
    /// writes are part of what hides the connection.
    ///
    /// It runs inside a tokio runtime with its timers enabled, as the
    /// stream returned does.
    ///
    /// # Errors
    ///
    /// Returns the error of `connect` or of its stream if either fails;
    /// `io::ErrorKind::ConnectionRefused` if the bridge ends the connection
    /// before it has answered, as it does when the parameters are not its
    /// own; `io::ErrorKind::InvalidData` if it answers with what is not the
    /// transport; and `io::ErrorKind::TimedOut` if the handshake takes
    /// longer than 30 seconds.
    #[cfg_attr(
        not(any(
            feature = "obfs4",
            feature = "webtunnel",
            feature = "meek",
            feature = "dnstt",
            feature = "snowflake"
        )),
        expect(unused_variables, reason = "there is no transport to carry it"),
        expect(clippy::unused_async, reason = "there is no transport to wait for")
    )]
    pub async fn carry<C: Connect>(self, connect: C) -> std::io::Result<Stream> {
        match self.0 {
            #[cfg(feature = "obfs4")]
            Kind::Obfs4(bridge) => {
                let keys = obfs4::Keys::generate()?;
                in_time(obfs4::shake_hands(bridge, keys, connect.stream(0).await?)).await
            }
            #[cfg(feature = "webtunnel")]
            Kind::Webtunnel(bridge) => {
                in_time(webtunnel::shake_hands(bridge, connect.stream(0).await?)).await
            }
            #[cfg(feature = "meek")]
            Kind::Meek(bridge) => {
                let connect = std::sync::Arc::new(connect);
                in_time(meek::shake_hands(
                    bridge,
                    Box::new(move || {
                        let connect = std::sync::Arc::clone(&connect);
                        Box::pin(async move { connect.stream(0).await })
                    }),
                ))
                .await
            }
            #[cfg(feature = "dnstt")]
            Kind::Dnstt(bridge) => in_time(dnstt::shake_hands(bridge, connect)).await,
            #[cfg(feature = "snowflake")]
            Kind::Snowflake(bridge) => in_time(snowflake::shake_hands(*bridge, connect)).await,
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "webtunnel", feature = "meek"))]
#[test]
fn a_placeholder_is_one_of_the_transports_own() {
    let line = [("url", "https://bridge.example/")];
    let [webtunnel, meek] =
        [Transport::Webtunnel, Transport::Meek].map(|each| each.client(line).unwrap());
    let is = |client: &Client, at: &str| client.is_placeholder(at.parse().unwrap());
    assert!(is(&webtunnel, "2001:db8::1") && is(&meek, "2001:db8::1"));
    assert!(is(&meek, "192.0.2.20") && !is(&webtunnel, "192.0.2.20"));
    assert!(!is(&meek, "198.51.100.1") && !is(&meek, "2001:db9::1"));
}

/// A server that a bridge's line names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Server<'a> {
    /// Its name or address.
    pub host: &'a str,
    /// Its port.
    pub port: u16,
    /// Whether it is reached by datagrams, and not by a stream.
    pub datagrams: bool,
}

/// Leaves out the host, which is part of the secret line.
impl std::fmt::Debug for Server<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("datagrams", &self.datagrams)
            .finish_non_exhaustive()
    }
}

#[cfg(any(feature = "webtunnel", feature = "meek"))]
impl<'a> From<(&'a str, u16)> for Server<'a> {
    fn from((host, port): (&'a str, u16)) -> Self {
        Self {
            host,
            port,
            datagrams: false,
        }
    }
}

/// What connects to a bridge, or to a server its line names. The crate opens
/// no socket itself.
///
/// Each method is told which of [`Client::servers`] to connect to, by its
/// place, and zero if there are none.
pub trait Connect: Send + Sync + 'static {
    /// A connection, such as one of TCP.
    type Stream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static;

    /// A socket for datagrams, such as one of UDP.
    type Datagrams: Datagrams;

    /// A socket for datagrams to and from any number of places.
    type Peers: Peers;

    /// Connects to `server`.
    fn stream(&self, server: usize) -> impl Future<Output = std::io::Result<Self::Stream>> + Send;

    /// Opens a socket that sends to `server` and receives from it alone. Only
    /// a server that asks for datagrams is reached by one.
    fn datagrams(
        &self,
        server: usize,
    ) -> impl Future<Output = std::io::Result<Self::Datagrams>> + Send;

    /// Returns the addresses of `server`, of which there is at least one.
    fn addresses(
        &self,
        server: usize,
    ) -> impl Future<Output = std::io::Result<Vec<SocketAddr>>> + Send;

    /// Opens a socket for datagrams to and from other machines, of IPv6 if
    /// `v6` and otherwise of IPv4.
    fn peers(&self, v6: bool) -> impl Future<Output = std::io::Result<Self::Peers>> + Send;
}

/// A socket that exchanges datagrams with several other machines, whose
/// addresses a STUN server, a broker or one of them gave.
///
/// These addresses are untrusted. The socket is to refuse those that are not on
/// the Internet, and to leave out what comes from them.
pub trait Peers: Send + Unpin + 'static {
    /// Sends `datagram` to `to`.
    ///
    /// # Errors
    ///
    /// Fails if this datagram cannot be sent. The next may be.
    fn poll_send_to(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &[u8],
        to: SocketAddr,
    ) -> Poll<std::io::Result<()>>;

    /// Receives a datagram into `buffer`, and returns where it came from. What
    /// does not fit is left out.
    ///
    /// # Errors
    ///
    /// Fails if nothing can be received. A socket that fails again and again is
    /// given up.
    fn poll_receive_from(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>>;
}

/// A socket that sends datagrams to one server and receives them from it.
pub trait Datagrams: Send + Unpin + 'static {
    /// Sends `datagram`.
    ///
    /// # Errors
    ///
    /// Fails if the socket is of no more use.
    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<std::io::Result<()>>;

    /// Receives a datagram into `buffer`. What does not fit is left out.
    ///
    /// # Errors
    ///
    /// Fails if the socket is of no more use.
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>>;
}

/// For what has no server that asks for datagrams: a socket that never is.
#[derive(Debug)]
pub enum NoDatagrams {}

impl Datagrams for NoDatagrams {
    fn poll_send(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<()>> {
        match *self {}
    }

    fn poll_receive(
        &mut self,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match *self {}
    }
}

impl Peers for NoDatagrams {
    fn poll_send_to(
        &mut self,
        _: &mut Context<'_>,
        _: &[u8],
        _: SocketAddr,
    ) -> Poll<std::io::Result<()>> {
        match *self {}
    }

    fn poll_receive_from(
        &mut self,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        match *self {}
    }
}

/// Waits for a handshake as long as one may take.
#[cfg(any(
    feature = "obfs4",
    feature = "webtunnel",
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake"
))]
async fn in_time<T: Carry + 'static>(
    connected: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<Stream> {
    match tokio::time::timeout(HANDSHAKE, connected).await {
        Ok(connected) => Ok(Stream(Box::new(connected?))),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the bridge did not answer in time",
        )),
    }
}

/// How long a handshake may take.
#[cfg(any(
    feature = "obfs4",
    feature = "webtunnel",
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake"
))]
const HANDSHAKE: std::time::Duration = std::time::Duration::from_secs(30);

/// The error returned when a bridge line's parameters cannot be used. It
/// says which one, and never its value, which is a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParametersError(&'static str);

impl std::fmt::Display for ParametersError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ParametersError {}

/// A stream through a transport.
///
/// What is written to it may be held back until it is flushed.
pub struct Stream(Box<dyn Carry>);

/// What a transport's stream does.
trait Carry: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> Carry for T {}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// For the tests: gives out one stream, once.
#[cfg(all(test, feature = "obfs4"))]
pub(crate) struct Once(pub(crate) std::sync::Mutex<Option<tokio::io::DuplexStream>>);

#[cfg(all(test, feature = "obfs4"))]
impl Connect for Once {
    type Stream = tokio::io::DuplexStream;
    type Datagrams = NoDatagrams;
    type Peers = NoDatagrams;

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn stream(&self, _: usize) -> std::io::Result<Self::Stream> {
        let mut only = self.0.lock().map_err(|_| std::io::ErrorKind::Other)?;
        only.take().ok_or(std::io::ErrorKind::NotFound.into())
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn datagrams(&self, _: usize) -> std::io::Result<NoDatagrams> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn addresses(&self, _: usize) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    #[expect(clippy::unused_async_trait_impl, reason = "it never waits")]
    async fn peers(&self, _: bool) -> std::io::Result<NoDatagrams> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

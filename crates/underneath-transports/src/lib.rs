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
//! into the stream that carries Tor. Each transport is a feature of the
//! crate, and none is on by default.
//!
//! # Promises
//!
//! - The crate opens no socket, looks up no name, starts no program and
//!   reads no environment variable or file. It is given a stream, and
//!   reaches nothing else.
//! - Everything a bridge sends is untrusted. No length it gives is used
//!   before it is checked, what is kept of it has a fixed limit, and none
//!   of it makes the crate panic.
//! - A handshake ends within 30 seconds, whatever the bridge does.
//! - An error says what went wrong and names no parameter of the bridge.
//! - webtunnel's server is known by a certificate for its name from the web's
//!   authorities, or by the one its line pins.
//! - It contains no unsafe code of its own.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(any(feature = "obfs4", feature = "webtunnel"))]
mod base64;
#[cfg(feature = "obfs4")]
mod obfs4;
#[cfg(feature = "webtunnel")]
mod webtunnel;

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
}

impl Transport {
    /// Every transport this build contains.
    pub const ALL: &[Self] = &[
        #[cfg(feature = "obfs4")]
        Self::Obfs4,
        #[cfg(feature = "webtunnel")]
        Self::Webtunnel,
    ];

    /// The names of the transports this crate can contain, each that of the
    /// feature which builds it in.
    pub const FEATURES: &[&str] = &["obfs4", "webtunnel"];

    /// Returns the name of the transport in a bridge line.
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "obfs4")]
            Self::Obfs4 => "obfs4",
            #[cfg(feature = "webtunnel")]
            Self::Webtunnel => "webtunnel",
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
        not(any(feature = "obfs4", feature = "webtunnel")),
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
        }
    }
}

/// The client of one bridge, which makes one connection to it.
///
/// Its `Debug` form shows none of the bridge's parameters.
pub struct Client(Kind);

enum Kind {
    #[cfg(feature = "obfs4")]
    Obfs4(obfs4::Bridge),
    #[cfg(feature = "webtunnel")]
    Webtunnel(webtunnel::Bridge),
}

impl Client {
    /// Returns where the bridge's line says its server is, if it says so
    /// apart from the address the line has: a host, which is a name or an
    /// address, and a port. webtunnel's lines do.
    ///
    /// The crate looks nothing up: whoever connects decides what to do with
    /// it. The host is part of the secret line.
    pub fn server(&self) -> Option<(&str, u16)> {
        // Matched in place: a build without transports has no kind, and a
        // match on a reference would need an arm all the same.
        match self.0 {
            #[cfg(feature = "obfs4")]
            Kind::Obfs4(_) => None,
            #[cfg(feature = "webtunnel")]
            Kind::Webtunnel(ref bridge) => Some(bridge.server()),
        }
    }

    /// Waits for `connecting`, which connects to the bridge, makes the
    /// transport's handshake over the connection, and returns the stream
    /// that carries Tor.
    ///
    /// What takes a while to compute is computed before `connecting` is
    /// polled, so that the pause does not show on the connection.
    ///
    /// The stream `connecting` returns must send each write at once, as a
    /// TCP connection does with `TCP_NODELAY`: the lengths and pauses of the
    /// writes are part of what hides the connection.
    ///
    /// It runs inside a tokio runtime with its timers enabled, as the
    /// stream returned does.
    ///
    /// # Errors
    ///
    /// Returns the error of `connecting` or of its stream if either fails;
    /// `io::ErrorKind::ConnectionRefused` if the bridge ends the connection
    /// before it has answered, as it does when the parameters are not its
    /// own; `io::ErrorKind::InvalidData` if it answers with what is not the
    /// transport; and `io::ErrorKind::TimedOut` if the handshake takes
    /// longer than 30 seconds.
    #[cfg_attr(
        not(any(feature = "obfs4", feature = "webtunnel")),
        expect(unused_variables, reason = "there is no transport to carry it"),
        expect(clippy::unused_async, reason = "there is no transport to wait for")
    )]
    pub async fn carry<C, S>(self, connecting: C) -> std::io::Result<Stream>
    where
        C: Future<Output = std::io::Result<S>>,
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    {
        match self.0 {
            #[cfg(feature = "obfs4")]
            Kind::Obfs4(bridge) => {
                let keys = obfs4::Keys::generate()?;
                in_time(obfs4::shake_hands(bridge, keys, connecting.await?)).await
            }
            #[cfg(feature = "webtunnel")]
            Kind::Webtunnel(bridge) => {
                in_time(webtunnel::shake_hands(bridge, connecting.await?)).await
            }
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// Waits for a handshake as long as one may take.
#[cfg(any(feature = "obfs4", feature = "webtunnel"))]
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
#[cfg(any(feature = "obfs4", feature = "webtunnel"))]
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

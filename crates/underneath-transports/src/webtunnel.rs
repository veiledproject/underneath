//! webtunnel: a connection that looks like one to a website.
//!
//! The client makes a TLS connection to a web server, asks it over HTTP to
//! switch to another protocol at a path that only the bridge's users know,
//! and from the answer on the connection carries Tor's bytes as they are.
//! To whoever does not know the path, the server is a website.
//!
//! It follows the Tor Project's webtunnel, whose client and server define
//! the protocol: there is no specification apart from them.

use std::fmt::Write as _;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::web::{Address, buffered, configuration, escaped, failed, roots, unanswered};

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests;

/// The longest answer to the request, up to the end of its headers.
const LONGEST_ANSWER: usize = 8 * 1024;

/// A bridge, as its line describes it.
pub(super) struct Bridge {
    /// The host and the port in the `url`: where the server is.
    server: (String, u16),
    /// The name the server is asked for and has a certificate for.
    name: ServerName<'static>,
    /// The same name, as the request gives it.
    host: String,
    /// The path the bridge is behind, with the slash it begins with.
    path: String,
    /// The hash of the certificates the server must have, if the line
    /// gives one: they are then not judged in any other way.
    pinned: Option<[u8; 32]>,
}

impl Bridge {
    /// Reads the parameters of a bridge line: `url`, and `servername` and
    /// `cert` if it has them.
    pub(super) fn read<'a>(
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> std::result::Result<Self, &'static str> {
        let mut url = None;
        let mut server_name = None;
        let mut cert = None;
        // The first of each counts, and what is not known is left alone, as
        // the Tor Project's client has it.
        for (key, value) in parameters {
            match key {
                "url" => url = url.or(Some(value)),
                "servername" => server_name = server_name.or(Some(value)),
                "cert" => cert = cert.or(Some(value)),
                _ => {}
            }
        }
        let url = url.ok_or("a webtunnel bridge line has no url")?;
        let Address { host, port, path } = Address::read(url)
            .ok_or("the url of a webtunnel bridge line is not an https address")?;
        let server = (host.to_owned(), port);
        let host = server_name.unwrap_or(host);
        let name = ServerName::try_from(host)
            .map_err(|_| "the server's name in a webtunnel bridge line is not one")?
            .to_owned();
        let pinned = cert
            .map(|cert| {
                crate::web::pinned(cert).ok_or("the cert of a webtunnel bridge line cannot be read")
            })
            .transpose()?;
        let host = match &name {
            ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)) => format!("[{host}]"),
            _ => host.to_owned(),
        };
        Ok(Self {
            server,
            name,
            host,
            path: escaped(path)
                .ok_or("the url of a webtunnel bridge line is not an https address")?,
            pinned,
        })
    }

    /// Returns where the line says the server is: its host, a name or an
    /// address without brackets, and its port.
    pub(super) fn server(&self) -> (&str, u16) {
        (&self.server.0, self.server.1)
    }
}

/// Makes the handshakes with `bridge` over `stream`: TLS, whose
/// certificates the web's authorities vouch for unless the line pins them,
/// and the request to switch.
pub(super) async fn shake_hands<S>(bridge: Bridge, stream: S) -> Result<TlsStream<BufReader<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    shake_hands_trusting(bridge, roots(), stream).await
}

async fn shake_hands_trusting<S>(
    bridge: Bridge,
    roots: RootCertStore,
    stream: S,
) -> Result<TlsStream<BufReader<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connector = TlsConnector::from(Arc::new(configuration(bridge.pinned, roots)?));
    let mut stream = connector
        .connect(bridge.name, buffered(stream))
        .await
        .map_err(failed)?;

    // The request of the Tor Project's client, header for header, so that
    // the server cannot tell the two apart by it. They differ for a server
    // named by an IPv6 address, which stands in brackets here, as HTTP asks.
    let mut request = String::new();
    write!(
        request,
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: Go-http-client/1.1\r\n\
         Connection: upgrade\r\n\
         Upgrade: websocket\r\n\r\n",
        bridge.path, bridge.host
    )
    .map_err(Error::other)?;
    stream.write_all(request.as_bytes()).await.map_err(failed)?;
    stream.flush().await.map_err(failed)?;

    // A byte at a time, from what TLS has already opened, so that nothing
    // after the answer is taken with it.
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= LONGEST_ANSWER {
            return Err(not_switched());
        }
        let mut byte = [0];
        if stream.read(&mut byte).await.map_err(failed)? == 0 {
            return Err(unanswered());
        }
        answer.extend_from_slice(&byte);
    }
    if !switched(&answer) {
        return Err(not_switched());
    }
    Ok(stream)
}

/// Returns whether `answer` agrees to switch, as the bridge does.
fn switched(answer: &[u8]) -> bool {
    let Ok(answer) = std::str::from_utf8(answer) else {
        return false;
    };
    let mut lines = answer.split("\r\n");
    let mut status = lines.next().unwrap_or_default().splitn(3, ' ');
    if status.next() != Some("HTTP/1.1") || status.next() != Some("101") {
        return false;
    }
    let (mut connection, mut upgrade) = (false, false);
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        let has = |word: &str| {
            value
                .split(',')
                .any(|each| each.trim().eq_ignore_ascii_case(word))
        };
        if name.eq_ignore_ascii_case("connection") {
            connection |= has("upgrade");
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade |= has("websocket");
        }
    }
    connection && upgrade
}

/// The error for a server that answers as a website does: the path is not
/// that of a bridge.
fn not_switched() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "the bridge's server answered as a website: its line may be wrong or out of date",
    )
}

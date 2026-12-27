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

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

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
        let (host, port, path) =
            split(url).ok_or("the url of a webtunnel bridge line is not an https address")?;
        let server = (host.to_owned(), port);
        let host = server_name.unwrap_or(host);
        let name = ServerName::try_from(host)
            .map_err(|_| "the server's name in a webtunnel bridge line is not one")?
            .to_owned();
        let pinned = match cert {
            None => None,
            Some(cert) => Some(
                cert.strip_suffix('=')
                    .and_then(crate::base64::decode)
                    .ok_or("the cert of a webtunnel bridge line cannot be read")?,
            ),
        };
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

/// Splits an `https` address into the host, without the brackets of an IPv6
/// address, the port, and the path: what follows it is not part of the
/// request. Returns `None` for any other text.
fn split(url: &str) -> Option<(&str, u16, &str)> {
    // Every character is a visible one, so nothing can end a line of the
    // request.
    if !url.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = rest.split(['?', '#']).next()?;
    let (authority, path) = match rest.find('/') {
        Some(place) => rest.split_at_checked(place)?,
        None => (rest, "/"),
    };
    let (host, after) = match authority.strip_prefix('[') {
        Some(inside) => inside.split_once(']')?,
        None => authority.split_at_checked(authority.find(':').unwrap_or(authority.len()))?,
    };
    let port = if after.is_empty() {
        443
    } else {
        after.strip_prefix(':')?.parse().ok()?
    };
    (!host.is_empty()).then_some((host, port, path))
}

/// Returns `path` with each character escaped that may not stand in a path
/// as it is, or `None` if it holds a `%` that begins no escape. The Tor
/// Project's client does the same, and the server compares the path as it is
/// sent.
fn escaped(path: &str) -> Option<String> {
    let mut sent = String::with_capacity(path.len());
    let mut rest = path.chars();
    while let Some(next) = rest.next() {
        match next {
            '%' => {
                let digits = rest.as_str().get(..2)?;
                if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                    return None;
                }
                sent.push(next);
            }
            '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}' => {
                write!(sent, "%{:02X}", u32::from(next)).ok()?;
            }
            _ => sent.push(next),
        }
    }
    Some(sent)
}

/// Makes the handshakes with `bridge` over `stream`: TLS, whose
/// certificates the web's authorities vouch for unless the line pins them,
/// and the request to switch.
pub(super) async fn shake_hands<S>(bridge: Bridge, stream: S) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    shake_hands_trusting(bridge, roots, stream).await
}

async fn shake_hands_trusting<S>(
    bridge: Bridge,
    roots: RootCertStore,
    stream: S,
) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connector = TlsConnector::from(Arc::new(configuration(bridge.pinned, roots)?));
    let mut stream = connector
        .connect(bridge.name, stream)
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

/// Returns the configuration of TLS, which trusts `roots`, or the
/// certificates `pinned` alone.
fn configuration(pinned: Option<[u8; 32]>, roots: RootCertStore) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier: Arc<dyn ServerCertVerifier> = match pinned {
        Some(hash) => Arc::new(Pinned {
            hash,
            provider: Arc::clone(&provider),
        }),
        None => WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(Error::other)?,
    };
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Accepts the certificates whose hash a bridge line gives, and no other.
/// That the server holds the first one's key is checked as always.
#[derive(Debug)]
struct Pinned {
    hash: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if hash_of(end_entity, intermediates) == self.hash {
            return Ok(ServerCertVerified::assertion());
        }
        Err(CertificateError::ApplicationVerificationFailure.into())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, signed, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, signed, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Returns the hash that stands for a server's certificates: the SHA-256
/// hash of the first and, for each that follows, the hash of the one so far
/// with the hash of that certificate after it.
fn hash_of(end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> [u8; 32] {
    let mut so_far = sha256(&[end_entity]);
    for certificate in intermediates {
        so_far = sha256(&[&so_far, &sha256(&[certificate])]);
    }
    so_far
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let mut hash = [0; 32];
    // The hash is as long, so all of it is taken.
    for (byte, place) in context.finish().as_ref().iter().zip(&mut hash) {
        *place = *byte;
    }
    hash
}

/// Returns the error for a handshake that failed with `error`. An error of
/// TLS can hold the server's name, which is a secret of the line, so what
/// it says is replaced.
fn failed(error: Error) -> Error {
    if matches!(
        error.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
    ) {
        return unanswered();
    }
    let Some(tls) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    else {
        return error;
    };
    let says = match tls {
        rustls::Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => {
            "the certificate of the bridge's server is not valid at this time: it may have \
             expired, or this machine's clock may be wrong"
        }
        rustls::Error::InvalidCertificate(_) => {
            "the certificate of the bridge's server is not the one its line asks for"
        }
        _ => "the bridge's server did not complete the TLS handshake",
    };
    Error::new(ErrorKind::InvalidData, says)
}

/// The error for a server that ends the connection without an answer.
fn unanswered() -> Error {
    Error::new(
        ErrorKind::ConnectionRefused,
        "the bridge's server ended the connection without an answer",
    )
}

/// The error for a server that answers as a website does: the path is not
/// that of a bridge.
fn not_switched() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "the bridge's server answered as a website: its line may be wrong or out of date",
    )
}

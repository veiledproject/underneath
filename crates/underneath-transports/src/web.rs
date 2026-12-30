//! What the transports that look like a website share: the address of a
//! server, TLS with it, and what its errors say.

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
#[cfg(any(feature = "webtunnel", feature = "meek"))]
use tokio::io::{AsyncRead, BufReader};

/// An `https` address: the host, without the brackets of an IPv6 address,
/// the port and the path.
pub(crate) struct Address<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) path: &'a str,
}

impl<'a> Address<'a> {
    /// Reads `url`. What follows the path is not part of the request. Returns
    /// `None` for any other text.
    pub(crate) fn read(url: &'a str) -> Option<Self> {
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
        (!host.is_empty()).then_some(Self { host, port, path })
    }
}

/// Returns `host` as the name a server is asked for and has a certificate
/// for, unless it can be none.
#[cfg(any(
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake",
    feature = "fetch-bridges"
))]
pub(crate) fn name(host: &str) -> Option<ServerName<'static>> {
    ServerName::try_from(host).ok().map(|name| name.to_owned())
}

/// Returns what a request names the server `name` by, on `port`.
#[cfg(any(
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake",
    feature = "fetch-bridges"
))]
pub(crate) fn host_header(name: &ServerName<'_>, port: u16) -> String {
    let host = match name {
        ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)) => format!("[{}]", name.to_str()),
        _ => name.to_str().into_owned(),
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Returns `stream`, a connection that TLS is to read from, with reads as long
/// as several of its records. TLS asks for 4 KiB at a time, and each would be a
/// call to the system.
#[cfg(any(feature = "webtunnel", feature = "meek"))]
pub(crate) fn buffered<S: AsyncRead>(stream: S) -> BufReader<S> {
    BufReader::with_capacity(64 * 1024, stream)
}

/// Returns the web's authorities.
pub(crate) fn roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// Returns `path` with each character escaped that may not stand in a path
/// as it is, or `None` if it holds a `%` that begins no escape. The Tor
/// Project's client does the same, and the server compares the path as it is
/// sent.
pub(crate) fn escaped(path: &str) -> Option<String> {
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

/// Reads the `cert` of a bridge line, the hash of the certificates that
/// [`hash_of`] returns, in Base64.
#[cfg(any(
    feature = "webtunnel",
    feature = "meek",
    feature = "dnstt",
    feature = "snowflake"
))]
pub(crate) fn pinned(cert: &str) -> Option<[u8; 32]> {
    cert.strip_suffix('=').and_then(crate::base64::decode)
}

/// Returns the configuration of TLS, which trusts `roots`, or the
/// certificates `pinned` alone.
pub(crate) fn configuration(
    pinned: Option<[u8; 32]>,
    roots: RootCertStore,
) -> Result<ClientConfig> {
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
pub(crate) fn hash_of(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> [u8; 32] {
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
pub(crate) fn failed(error: Error) -> Error {
    if matches!(
        error.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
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
            "the certificate of the server is not valid at this time: it may have \
             expired, or this machine's clock may be wrong"
        }
        rustls::Error::InvalidCertificate(_) => {
            "the server has another certificate than one for the name it is asked for"
        }
        _ => "the server did not complete the TLS handshake",
    };
    Error::new(ErrorKind::InvalidData, says)
}

/// The error for a server that ends the connection without an answer.
pub(crate) fn unanswered() -> Error {
    Error::new(
        ErrorKind::ConnectionRefused,
        "the server ended the connection without an answer",
    )
}

#[cfg(test)]
mod tests;

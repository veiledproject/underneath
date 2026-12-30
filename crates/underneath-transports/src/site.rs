//! A web server of the tests' own, over a stream in memory.

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::web::hash_of;

/// A server's certificates, with the authority that vouches for them.
pub(crate) struct Site {
    #[cfg_attr(
        not(any(
            feature = "webtunnel",
            feature = "meek",
            feature = "dnstt",
            feature = "snowflake"
        )),
        expect(dead_code, reason = "the service's own authorities are not replaced")
    )]
    pub(crate) roots: RootCertStore,
    certificates: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
}

impl Site {
    /// Makes one for `name`, valid between the two years.
    pub(crate) fn new(name: &str, years: std::ops::Range<i32>) -> Self {
        let mut authority = CertificateParams::default();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority =
            CertifiedIssuer::self_signed(authority, KeyPair::generate().unwrap()).unwrap();
        let mut site = CertificateParams::new([name.to_owned()]).unwrap();
        site.not_before = rcgen::date_time_ymd(years.start, 1, 1);
        site.not_after = rcgen::date_time_ymd(years.end, 1, 1);
        let key = KeyPair::generate().unwrap();
        let site = site.signed_by(&key, &authority).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(authority.der().clone()).unwrap();
        Self {
            roots,
            certificates: vec![site.der().clone(), authority.der().clone()],
            key: key.serialize_der(),
        }
    }

    /// Returns what a bridge line pins the certificates by.
    pub(crate) fn hash(&self) -> [u8; 32] {
        let (first, rest) = self.certificates.split_first().unwrap();
        hash_of(first, rest)
    }

    /// Returns the server's own certificate.
    pub(crate) fn certificate(&self) -> &CertificateDer<'static> {
        self.certificates.first().unwrap()
    }

    /// Returns the authority's certificate.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn authority(&self) -> &[u8] {
        self.certificates.last().unwrap()
    }

    /// Accepts a connection of TLS on `stream`, unless the client refuses.
    #[cfg(any(
        feature = "webtunnel",
        feature = "meek",
        feature = "snowflake",
        feature = "fetch-bridges"
    ))]
    pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Option<TlsStream<S>> {
        self.accept_speaking(stream, version, &[]).await
    }

    /// Accepts a connection as [`Site::accept`] does, and chooses the first
    /// of `protocols` that the client speaks too.
    pub(crate) async fn accept_speaking<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        version: &'static rustls::SupportedProtocolVersion,
        protocols: &[&str],
    ) -> Option<TlsStream<S>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                self.certificates.clone(),
                PrivatePkcs8KeyDer::from(self.key.clone()).into(),
            )
            .unwrap();
        config.alpn_protocols = protocols
            .iter()
            .map(|each| each.as_bytes().to_vec())
            .collect();
        TlsAcceptor::from(Arc::new(config))
            .accept(stream)
            .await
            .ok()
    }
}

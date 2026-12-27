//! One request to a web service.

use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio_rustls::TlsConnector;

use crate::http::exchange;
use crate::web;

/// Where a request goes: a web service known by a certificate for its name.
///
/// The crate looks nothing up: whoever connects finds the address of
/// [`Service::server`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Service {
    host: String,
    port: u16,
    path: String,
    /// The one authority trusted, in place of the web's.
    authority: Option<Vec<u8>>,
}

impl Service {
    /// Returns the service at `url`, an `https` address, or `None` if it is
    /// not one.
    pub fn new(url: &str) -> Option<Self> {
        let address = web::Address::read(url)?;
        web::name(address.host)?;
        Some(Self {
            host: address.host.to_owned(),
            port: address.port,
            path: web::escaped(address.path)?,
            authority: None,
        })
    }

    /// Returns the same service, whose certificate the authority with the
    /// certificate `der` vouches for, and no other.
    #[must_use]
    pub fn trusting(mut self, der: &[u8]) -> Self {
        self.authority = Some(der.to_vec());
        self
    }

    /// Returns the host, a name or an address, and the port.
    pub fn server(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    /// Sends `body`, which is JSON, over `stream`, a connection to the
    /// service, and returns the status and the body of the answer, which may
    /// have `most` bytes. Whoever calls it limits how long it takes.
    ///
    /// The request says nothing of who asks.
    ///
    /// # Errors
    ///
    /// Returns the error of `stream` if it fails,
    /// `io::ErrorKind::ConnectionRefused` if the service ends the connection
    /// without an answer, and `io::ErrorKind::InvalidData` if its
    /// certificate or its answer is not one it should have.
    pub async fn post<S>(&self, stream: S, body: &[u8], most: usize) -> Result<(u16, Vec<u8>)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let refused = || Error::new(ErrorKind::InvalidInput, "not a name or an authority");
        let mut roots = rustls::RootCertStore::empty();
        match &self.authority {
            Some(der) => roots
                .add(rustls::pki_types::CertificateDer::from(der.as_slice()).into_owned())
                .map_err(|_| refused())?,
            None => roots = web::roots(),
        }
        let name = web::name(&self.host).ok_or_else(refused)?;
        let head = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            self.path,
            web::host_header(&name, self.port),
            body.len()
        );
        let stream = TlsConnector::from(Arc::new(web::configuration(None, roots)?))
            .connect(name, stream)
            .await
            .map_err(web::failed)?;
        let answer = exchange(&mut BufReader::new(stream), &head, body, most)
            .await
            .map_err(web::failed)?;
        Ok((answer.status, answer.body))
    }
}

#[cfg(test)]
mod tests {
    use rustls::version::TLS13;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::site::Site;

    /// Asks `service` of `site`, which answers with `answer`, and returns
    /// the request with the outcome.
    async fn asked(
        service: &Service,
        site: &Site,
        answer: &[u8],
    ) -> (Option<String>, Result<(u16, Vec<u8>)>) {
        let (near, far) = tokio::io::duplex(4096);
        let serving = async {
            let mut stream = site.accept(far, &TLS13).await?;
            let mut request = Vec::new();
            while !request.ends_with(b"{}") {
                request.push(stream.read_u8().await.ok()?);
            }
            stream.write_all(answer).await.ok()?;
            stream.shutdown().await.ok()?;
            String::from_utf8(request).ok()
        };
        tokio::join!(serving, service.post(near, b"{}", 8))
    }

    #[tokio::test]
    async fn a_service_is_asked_once_and_says_who_it_is() {
        let site = Site::new("service.example", 2020..2120);
        let other = Site::new("service.example", 2020..2120);
        let service = Service::new("https://service.example/a/b").unwrap();
        assert_eq!(service.server(), ("service.example", 443));
        let service = service.trusting(site.authority());
        let good = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]";
        let (request, answer) = asked(&service, &site, good).await;
        assert_eq!(answer.unwrap(), (200, b"[]".to_vec()));
        assert_eq!(
            request.unwrap(),
            "POST /a/b HTTP/1.1\r\nHost: service.example\r\nContent-Type: application/json\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n{}"
        );
        let long = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789";
        let (_, answer) = asked(&service, &site, long).await;
        assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidData);
        let (_, answer) = asked(&service, &site, b"").await;
        assert_eq!(answer.unwrap_err().kind(), ErrorKind::ConnectionRefused);
        // Another server under the name, and the web's authorities.
        let (_, answer) = asked(&service, &other, good).await;
        assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidData);
        let public = Service::new("https://service.example/").unwrap();
        let (_, answer) = asked(&public, &site, good).await;
        assert_eq!(answer.unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(Service::new("http://service.example/").is_none());
        assert!(Service::new("https://a b/").is_none());
    }
}

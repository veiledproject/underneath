//! An async client that connects through Underneath and speaks TLS over the
//! stream with tokio-rustls. It is only compiled, never run.

use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use underneath::io::{AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = Session::new(Config::new("standalone-tls-client"))?;
    let stream = TcpStream::connect(&session.net(), "example.com:443").await?;

    // A real program adds the roots it trusts, such as those of the
    // webpki-roots crate.
    let roots = rustls::RootCertStore::empty();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let mut tls = connector
        .connect(ServerName::try_from("example.com")?, stream)
        .await?;

    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await?;
    let mut page = Vec::new();
    tls.take(1 << 20).read_to_end(&mut page).await?;
    println!("{}", String::from_utf8_lossy(&page));
    Ok(())
}

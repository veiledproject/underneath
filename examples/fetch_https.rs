//! Fetches a web page over HTTPS with `underneath::net::TcpStream` and
//! tokio-rustls.
//!
//! The program is written as it would be for `tokio::net`: only the imports
//! differ, and `connect` takes the session's handle first. TLS runs end to
//! end over the stream, so the exit relay sees only where the request goes,
//! and the server does not learn where the program runs. It sends an
//! HTTP/1.1 request for the host and path it is given, `example.com` by
//! default, and prints the response.
//!
//! ```text
//! cargo run --example fetch_https
//! cargo run --example fetch_https -- example.com/index.html
//! ```

#![expect(clippy::print_stdout, reason = "the example prints the response")]

use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> io::Result<()> {
    let url = std::env::args().nth(1);
    let url = url.as_deref().unwrap_or("example.com");
    let url = url.strip_prefix("https://").unwrap_or(url);
    let (host, path) = match url.find('/') {
        Some(slash) => url.split_at(slash),
        None => (url, "/"),
    };

    // The application's name keeps the state this program keeps between
    // runs apart from that of other programs.
    let session = Session::new(Config::new("underneath-examples"))?;

    // The first connection waits a few seconds while the session joins the
    // Tor network. What it learns there is kept, so later runs start
    // faster. The name is never looked up on this machine.
    let stream = TcpStream::connect(&session.net(), (host, 443)).await?;

    // The certificate is checked against Mozilla's roots, built into the
    // program, so nothing is fetched to check it.
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await?;

    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await?;

    // At most 1 MiB of the answer is read, whatever the server sends. Many
    // servers close the connection without TLS's closing message once the
    // answer is complete, which rustls reports as an unexpected end.
    let mut response = Vec::new();
    match tls.take(1 << 20).read_to_end(&mut response).await {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof && !response.is_empty() => {}
        result => {
            result?;
        }
    }
    println!("{}", String::from_utf8_lossy(&response));
    Ok(())
}

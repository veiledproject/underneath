//! Fetches a web page with `underneath::net::TcpStream`.
//!
//! The program is written as it would be for `tokio::net`: only the imports
//! differ, and `connect` takes the session's handle first. It sends an
//! HTTP/1.0 request for the host and path it is given, `example.com` by
//! default, and prints the response. It speaks plain HTTP only. A
//! connection to a host on the Internet is anonymous: the server does not
//! learn where the program runs. A host the hosts file gives a local
//! address is reached directly, as the gate reports.
//!
//! ```text
//! cargo run --example fetch
//! cargo run --example fetch -- example.com/index.html
//! ```

#![expect(clippy::print_stdout, reason = "the example prints the response")]

use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> io::Result<()> {
    let url = std::env::args().nth(1);
    let url = url.as_deref().unwrap_or("example.com");
    let url = url.strip_prefix("http://").unwrap_or(url);
    let (host, path) = match url.find('/') {
        Some(slash) => url.split_at(slash),
        None => (url, "/"),
    };

    // The application's name keeps the state this program keeps between
    // runs apart from that of other programs.
    let session = Session::new(Config::new("underneath-examples"))?;
    // Every constructor that can reach the network takes the session's
    // handle, so nothing reaches the network unless the program asks.
    let net = session.net();

    // The first connection waits a few seconds while the session joins the
    // Tor network. What it learns there is kept, so later runs start
    // faster. The name is never looked up on this machine.
    let mut stream = TcpStream::connect(&net, (host, 80)).await?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;

    // The request is plain HTTP, which the exit relay can read: use TLS
    // for anything that should stay private. At most 1 MiB of the answer
    // is read, whatever the server sends.
    let mut response = Vec::new();
    stream.take(1 << 20).read_to_end(&mut response).await?;
    println!("{}", String::from_utf8_lossy(&response));
    Ok(())
}

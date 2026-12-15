//! An echo server on loopback with `underneath::net::TcpListener`, which
//! serves each connection on a task of its own.
//!
//! It listens on `127.0.0.1:7000`, or on the port it is given. Connect to
//! it from another terminal, for example with `nc`:
//!
//! ```text
//! cargo run --example echo_server -- 7000
//! nc 127.0.0.1 7000
//! ```

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the example reports what it does"
)]

use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::{Config, Event, Session, runtime};

#[underneath::main]
async fn main() -> io::Result<()> {
    let port = match std::env::args().nth(1) {
        Some(port) => port
            .parse()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        None => 7000,
    };

    // A loopback address is reached directly, not anonymously, so the
    // session reports the listener as an exposure.
    // `.refuse(Exposure::Loopback)` on the configuration would make `bind`
    // fail instead.
    let config = Config::new("underneath-examples").on_event(|event| {
        if let Event::Exposed { exposure, to, .. } = event {
            eprintln!("exposure: {exposure}, at {to}");
        }
    });
    let session = Session::new(config)?;
    // Constructors take the session's handle, so nothing reaches the network
    // or the machine unless the program asks.
    let listener = TcpListener::bind(&session.net(), ("127.0.0.1", port)).await?;
    println!("echoing on {}", listener.local_addr()?);

    loop {
        let (mut stream, peer) = listener.accept().await?;
        runtime::spawn(async move {
            let (mut reader, mut writer) = stream.split();
            if let Err(error) = io::copy(&mut reader, &mut writer).await {
                eprintln!("{peer}: {error}");
            }
            let _ = stream.shutdown().await;
        });
    }
}

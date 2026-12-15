//! An echo server on loopback with `underneath::net::blocking::TcpListener`,
//! which serves each connection on a thread of its own.
//!
//! It listens on `127.0.0.1:7000`, or on the port it is given. Connect to
//! it from another terminal, for example with `nc`:
//!
//! ```text
//! cargo run --example blocking_echo_server -- 7000
//! nc 127.0.0.1 7000
//! ```

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the example reports what it does"
)]

use std::thread;

use underneath::io;
use underneath::net::blocking::TcpListener;
use underneath::{Config, Event, Session};

fn main() -> io::Result<()> {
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
    let listener = TcpListener::bind(&session.net(), ("127.0.0.1", port))?;
    println!("echoing on {}", listener.local_addr()?);

    for stream in listener.incoming() {
        let mut stream = stream?;
        let peer = stream.peer_addr()?;
        thread::spawn(move || {
            let echoed = stream
                .try_clone()
                .and_then(|mut reader| std::io::copy(&mut reader, &mut stream));
            if let Err(error) = echoed {
                eprintln!("{peer}: {error}");
            }
        });
    }
    Ok(())
}

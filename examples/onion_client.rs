//! Connects to an onion address, sends a line and prints the echo, with
//! `underneath::net::TcpStream`.
//!
//! Start `onion_server` first, and give this program the address and port
//! it prints:
//!
//! ```text
//! cargo run --example onion_server
//! cargo run --example onion_client -- <address>.onion:7000
//! ```

#![expect(clippy::print_stdout, reason = "the example prints the echo")]

use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::onion::OnionAddr;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> io::Result<()> {
    let Some(addr) = std::env::args().nth(1) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: onion_client <address>.onion:<port>",
        ));
    };
    let addr: OnionAddr = addr.parse()?;

    let session = Session::new(Config::new("underneath-examples"))?;
    // An onion address leads to the service itself: it is never looked up
    // as a name, and neither side learns where the other runs. The first
    // connection waits while the session joins the Tor network; later runs
    // start faster, from the state the session keeps.
    let mut stream = TcpStream::connect(&session.net(), &addr).await?;
    stream.write_all(b"hello\n").await?;

    // An anonymous stream cannot close one direction only, so the client
    // reads the six bytes it expects back rather than waiting for the end.
    let mut echo = [0; 6];
    stream.read_exact(&mut echo).await?;
    print!("{}", String::from_utf8_lossy(&echo));
    Ok(())
}

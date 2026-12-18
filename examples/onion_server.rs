//! An echo server on an onion address of its own, with
//! `underneath::net::TcpListener`.
//!
//! Run it first. It prints its address, waits until clients can reach it,
//! and says so with the command that runs `onion_client` against it:
//!
//! ```text
//! cargo run --example onion_server
//! cargo run --example onion_client -- <address>.onion:7000
//! ```
//!
//! The address stays the same from run to run on this machine.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the example reports what it does"
)]

use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::{Config, Error, ErrorKind, Session, runtime};

/// The port clients connect to on the onion address.
const PORT: u16 = 7000;

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("underneath-examples"))?;

    // The key owns the onion address. Keeping it under a fixed label gives
    // every run the same key, and so the same address.
    let key = session.keep_onion_key("onion-server")?;
    let addr = key.onion_addr(PORT);
    session.add_onion_key(key)?;

    // No port opens on this machine. Clients reach the address only
    // through the Tor network, and neither side learns where the other runs.
    let listener = TcpListener::bind(&session.net(), &addr).await?;
    println!("listening on {addr}");

    // Making the address reachable takes from seconds to a minute or more,
    // longer on the first run while the session joins the Tor network. If
    // an attempt fails, the session keeps trying, and `reachable` waits
    // again.
    while let Err(error) = listener.reachable().await {
        if Error::of(&error).map(Error::kind) != Some(ErrorKind::NotPublished) {
            return Err(error);
        }
        eprintln!("{error}; still trying");
    }
    println!("reachable: cargo run --example onion_client -- {addr}");

    loop {
        let (mut stream, _) = listener.accept().await?;
        runtime::spawn(async move {
            let (mut reader, mut writer) = stream.split();
            if let Err(error) = io::copy(&mut reader, &mut writer).await {
                eprintln!("{error}");
            }
            let _ = stream.shutdown().await;
        });
    }
}

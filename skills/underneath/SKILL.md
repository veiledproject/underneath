---
name: underneath
description: Read before adding or changing anything that uses the network in a Rust project that depends on the `underneath` crate, including an HTTP request, an API call, a download, a listener or a new dependency that connects. Every connection there must go through `underneath`, which uses Tor, so common choices such as reqwest reveal the user's address. Also use when moving code from `tokio::net` or `std::net` to `underneath`, serving an onion address, or handling its errors.
license: MIT OR Apache-2.0
---

# Using Underneath

Underneath has the items of `tokio::net` (as `underneath::net`) and
`std::net` (as `underneath::net::blocking`). Every connection to the
Internet goes through Tor, with the Tor client built in. The user of the
program relies on that for their anonymity, so code that compiles and
connects can still be wrong: one socket opened by another library, or one
name looked up on the machine, gives the user away.

## Rules

1. **Open every connection with Underneath.** In code that reaches the
   Internet, don't use `tokio::net`, `std::net`, or a library that opens
   its own sockets or resolves names itself, such as reqwest with its
   defaults, a DNS resolver, or a database, telemetry or crash-report
   client. Don't start a program that does, such as `curl`. Use a library
   that accepts a stream you give it.
2. **Never work around a failure by connecting directly.** `Unsupported`
   and refusals are the protection working. Report the error, or change
   the design.
3. **Give names as names.** Pass `"example.com:443"` or
   `("example.com", 443)` to `connect`. Don't resolve first, and never
   call `std::net::ToSocketAddrs` or `tokio::net::lookup_host`. If you need
   an address, use `underneath::names::lookup`.
4. **Create one `Session` for the program** and share it, or the `Net`
   handles from `session.net()`. Both are cheap to clone. A session for
   each request starts a Tor client for each.
5. **Use TLS for anything private.** Tor hides who is connecting, not
   what is sent: the exit relay reads plain HTTP. Onion addresses are
   encrypted end to end without it.
6. **Send nothing that identifies the user** unless they asked for it,
   such as a host name, a user name, a local path or a telling
   `User-Agent`. Underneath does not inspect what the program sends.

## Set up

```sh
cargo add underneath
```

It links the system's SQLite. Where that is missing, as on Windows, add
`--features static-sqlite`. No Tor daemon or proxy is needed.

```rust,no_run
use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> io::Result<()> {
    // The application's name: letters, digits, `-`, `_` and `.`.
    let session = Session::new(Config::new("myapp"))?;
    let net = session.net();

    // Every constructor that reaches the network takes `&net` first.
    let mut stream = TcpStream::connect(&net, ("example.com", 80)).await?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
        .await?;
    // Limit what is read, whatever the server sends.
    let mut page = Vec::new();
    stream.take(1 << 20).read_to_end(&mut page).await?;
    println!("{}", String::from_utf8_lossy(&page));
    Ok(())
}
```

- `#[underneath::main]` and `underneath::runtime` run async code without
  naming tokio. A program that has a tokio runtime keeps it: the types
  work in any tokio runtime.
- The first connection joins the Tor network, which takes from a few
  seconds to a minute. Call `session.start().await?` first to wait for it
  on its own. A short timeout around the first connection cancels the
  start each time, so it never succeeds.
- If the program needs nothing on this machine or its local network, use
  `Config::new("myapp").strict()`, which refuses every direct connection.
  By default those are allowed and reported to `Config::on_event`.

## Port code from tokio or std

1. Change the imports: `tokio::net` to `underneath::net`, `std::net`'s
   sockets to `underneath::net::blocking`. Address types such as
   `std::net::SocketAddr` stay.
2. Pass `&net` as the first argument of `connect`, `bind` and the other
   constructors.
3. Take I/O traits from `underneath::io`. They are tokio's own.
4. Search the project and its dependencies for sockets that remain:
   `tokio::net`, `std::net::TcpStream`, `UdpSocket`, `to_socket_addrs`,
   `reqwest`, `hyper_util::client::legacy::connect::HttpConnector`.

What behaves differently through Tor:

| Code | With Underneath |
|------|-----------------|
| UDP to the Internet, so QUIC, HTTP/3, WebRTC and DNS over UDP | Fails with `Unsupported`. Use a protocol over TCP. |
| Listening on `0.0.0.0`, `::` or a public address | Fails with `Unsupported`. Listen on an onion address, or on `127.0.0.1` for this machine only. |
| `shutdown()` to signal the end of a request | The far end sees no end until the stream is dropped. Use a length or a delimiter. |
| `as_raw_fd()`, `TryFrom<std::net::TcpStream>` | Not implemented. For code that needs a descriptor, use `underneath::io::system_socket(stream)`. |
| `local_addr()`, `set_nodelay()` and other socket options, on a stream through Tor | Fail with `Unsupported`. Leave them out: data is sent as it is written. |
| Short timeouts | Paths through Tor are slower. Allow tens of seconds to connect. |

## TLS and HTTP

A stream goes into any library that takes tokio's `AsyncRead` and
`AsyncWrite`. With tokio-rustls:

```rust,no_run
use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio_rustls::{TlsConnector, client::TlsStream};
use underneath::Net;
use underneath::io;
use underneath::net::TcpStream;

async fn connect_tls(
    net: &Net,
    config: Arc<rustls::ClientConfig>,
    host: &str,
) -> io::Result<TlsStream<TcpStream>> {
    let stream = TcpStream::connect(net, (host, 443)).await?;
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    TlsConnector::from(config).connect(name, stream).await
}
```

- **HTTP**: use hyper 1's `client::conn` on the TLS stream, wrapped in
  `hyper_util::rt::TokioIo`. A client that pools connections needs a
  connector that calls `underneath::net::TcpStream::connect`.
- **WebSocket**: use the function that takes a stream, such as
  tokio-tungstenite's `client_async`, not `connect_async`.
- **Any other protocol**: look for a function that takes a stream or a
  connector. If a library has neither, it cannot be used.

## Listen on an onion address

Clients reach it through Tor, with no open port or public address:

```rust,no_run
use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::{Config, Error, ErrorKind, Session, runtime};

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("myapp"))?;
    // The same label gives the same address on every run.
    let key = session.keep_onion_key("web")?;
    let addr = key.onion_addr(80);
    session.add_onion_key(key)?;

    let listener = TcpListener::bind(&session.net(), &addr).await?;
    // Publishing takes up to several minutes. After a failure the session
    // keeps trying, so wait again.
    while let Err(error) = listener.reachable().await {
        if Error::of(&error).map(Error::kind) != Some(ErrorKind::NotPublished) {
            return Err(error);
        }
    }
    println!("reachable at {addr}");
    loop {
        let (mut stream, _) = listener.accept().await?;
        runtime::spawn(async move {
            let _ = stream.write_all(b"hello\n").await;
        });
    }
}
```

The peer address of an accepted stream is unspecified: don't use it for
access control, rate limits or logs. An address that must outlive the
machine needs its key backed up with `OnionKey::write_service_dir`.

## Handle errors

Calls return `std::io::Error`. `Error::of` gives Underneath's own error,
where there is one:

```rust
use underneath::{Error, ErrorKind};

fn explain(error: &std::io::Error) -> &'static str {
    match Error::of(error).map(Error::kind) {
        Some(ErrorKind::TorUnreachable) => "the Tor network cannot be reached",
        Some(ErrorKind::Refused(_)) => "the configuration refuses this connection",
        Some(ErrorKind::LocalName) => "a local name, which is never sent to Tor",
        Some(ErrorKind::ExitRefused) => "the exit relay refuses this address or port",
        Some(ErrorKind::OnionNeedsKey) => "the onion service requires a client key",
        Some(_) => "the connection through Tor failed",
        None => "the input was wrong, or the system failed",
    }
}
```

- `LocalName`: a single label, or a name such as `printer.lan`. Give its
  address with `Config::resolve` or in the hosts file.
- `TimedOut`, `NoPath`, `Reset`: paths through Tor fail now and then. A
  few retries with a delay are reasonable.
- `ErrorKind` is `#[non_exhaustive]`: keep a wildcard arm.

## Keep users apart

Connections to one host may share a path through Tor. Where the program
acts for several users or identities, give each a handle of its own with
`net.isolated("alice")`. Use `net.keeping_exit()` for a site that expects
one client address during a login. Pass `net.strict()` to code that must
reach nothing but Tor.

## Test

Write tests with `#[underneath::test]` against a listener on
`127.0.0.1:0`. Loopback is direct, so no Tor client starts and no network
is needed; a strict configuration refuses it. Use
`Config::new("myapp-test").keep(Keep::Nothing)`, so that nothing is kept
between runs. Don't let the test suite depend on the live Tor
network.

## Find out more

Don't guess an item's name or signature. The crate's package holds
documentation that matches the version in use, in
`~/.cargo/registry/src/*/underneath-<version>/`:

- `interface.json` lists the public items with their signatures: search
  it for a name.
- `docs/GUIDE.md` is the guide, and `examples/` holds complete programs.

The same documents online describe the latest development version:

| Question | Read |
|----------|------|
| How does it differ from tokio and std? | [Compatibility](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#compatibility) |
| How is a session configured? | [Configuration](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#configuration) |
| What does an error mean? | [Errors](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#errors) |
| How are paths, exits and observers controlled? | [Advanced use](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#advanced-use) |
| How do onion addresses, client keys and bridges work? | [Tor's own features](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#tors-own-features) |
| What does it not protect against? | [Limitations](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#limitations) |
| Is there a complete program? | [fetch_https](https://github.com/veiledproject/underneath/blob/main/examples/fetch_https.rs), [onion_server](https://github.com/veiledproject/underneath/blob/main/examples/onion_server.rs) |

The interface of each item is on [docs.rs](https://docs.rs/underneath).

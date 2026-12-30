---
name: underneath
description: Read before adding or changing anything that uses the network in a Rust project that depends on the `underneath` crate, including an HTTP request, an API call, a download, a listener or a new dependency that connects. Every connection there must go through `underneath`, which uses Tor, so common choices such as reqwest reveal the user's address. Also use when moving code from `tokio::net` or `std::net` to `underneath`, serving an onion address, or handling its errors.
license: MIT OR Apache-2.0
---

# Using Underneath

Every connection to the Internet that a program makes with Underneath is
anonymous: it goes through Tor, with the Tor client built in. The user of the
program relies on that for their anonymity, so code that compiles and
connects can still be wrong: one socket opened by another library, or one
name looked up on the machine, gives the user away.

## Rules

They hold for the whole program. Where the code you are given breaks one,
fix it, or tell the user if the fix goes beyond what they asked for.

1. **Open every connection with Underneath.** In code that reaches the
   Internet, don't use `tokio::net`, `std::net`, or a library that opens
   its own sockets or resolves names itself, such as reqwest or ureq,
   however configured, a DNS resolver, or a database, telemetry or
   crash-report client. Don't start a program that does, such as `curl`.
   Use a library that accepts a stream you give it and opens nothing else.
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
5. **Open addresses the program did not choose with `net.strict()`**, such
   as redirects, links and feeds. That handle refuses this machine and the
   local network, which a server could otherwise send the program to.
6. **Use TLS for anything private.** Tor hides who is connecting, not
   what is sent: the exit relay reads plain HTTP. Onion addresses are
   encrypted end to end without it.
7. **Send nothing that identifies the user** unless they asked for it,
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
- The first connection joins the Tor network, which mostly takes from a few
  seconds to a minute, and can take minutes on a poor network. Call `session.start().await?` first to wait for it
  on its own. A timeout around the first connection cuts the start short,
  and the next call goes on with it: give each at least ten seconds. A start
  that gets nowhere fails by itself.
- Underneath limits how long opening a stream may take, not how long the
  far end may stay silent. Put `tokio::time::timeout` around handshakes
  and reads (`cargo add tokio --features time`).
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
4. Search the project for what remains: `std::net`, `tokio::net`, `net::{`,
   `lookup_host`, `ToSocketAddrs`, `HttpConnector`, `socket2` and
   `Command::new`. Check each use.
5. Look for libraries that connect by themselves with
   `cargo tree --edges normal --invert <crate>`: `reqwest`, `ureq`, `curl`,
   `hickory-resolver`, `quinn`, `native-tls`, `rustls-platform-verifier`.

What behaves differently through Tor:

| Code | With Underneath |
|------|-----------------|
| UDP to the Internet, so QUIC, HTTP/3, WebRTC and DNS over UDP | Fails with `Unsupported`. Use a protocol over TCP. |
| Listening on `0.0.0.0`, `::` or a public address | Fails with `Unsupported`. Listen on an onion address, or on `127.0.0.1` for this machine only. |
| `shutdown()` to signal the end of a request | The far end sees no end until the stream is dropped. Use a length or a delimiter. |
| Reading to the end of a stream to get a whole file | The end can come early without an error. Check the length the protocol states. |
| `as_raw_fd()`, `TryFrom<std::net::TcpStream>` | Not implemented. For code that needs a descriptor, use `underneath::io::system_socket(stream)`. |
| `local_addr()`, `set_nodelay()` and other socket options, on a stream through Tor | Fail with `Unsupported`. Leave them out: data is sent as it is written. |
| `net::blocking` through Tor inside an async runtime, `spawn_blocking` included | Fails. Use `underneath::net` there, or a thread from `std::thread::spawn`. |
| Short timeouts | Paths through Tor are slower. Allow tens of seconds to connect. |

## TLS and HTTP

A stream goes into any library that takes tokio's `AsyncRead` and
`AsyncWrite`. With tokio-rustls, and Mozilla's roots from webpki-roots:

```rust,no_run
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::{TlsConnector, client::TlsStream};
use underneath::Net;
use underneath::io;
use underneath::net::TcpStream;

fn tls_config() -> io::Result<Arc<ClientConfig>> {
    // Roots built into the program, so nothing is fetched to check a
    // certificate.
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

async fn connect_tls(
    net: &Net,
    config: Arc<ClientConfig>,
    host: &str,
) -> io::Result<TlsStream<TcpStream>> {
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    // Joining the Tor network is outside the timeout, which would cancel it.
    net.start().await?;
    tokio::time::timeout(Duration::from_secs(60), async {
        let stream = TcpStream::connect(net, (host, 443)).await?;
        TlsConnector::from(config).connect(name, stream).await
    })
    .await?
}
```

- **Certificates**: don't use `native-tls`, `tokio-native-tls` or
  `rustls-platform-verifier`, though they take a stream. The system may
  fetch revocation data or certificates to check one, outside Tor, which
  shows what the user visits.
- **HTTP**: use hyper 1's `client::conn` on the TLS stream, wrapped in
  `hyper_util::rt::TokioIo`. A client that pools connections needs a
  connector that calls `underneath::net::TcpStream::connect`.
- **WebSocket**: use the function that takes a stream, such as
  tokio-tungstenite's `client_async`, not `connect_async`. For `wss://`,
  give it the TLS stream: it adds no TLS itself, whatever the URL says.
- **Any other protocol**: look for a function that takes a stream or a
  connector. If a library has neither, it cannot be used.

## Listen on an onion address

Clients reach it through Tor, with no open port or public address:

```rust,no_run
use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::{Config, Session, runtime};

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("myapp"))?;
    // The same label gives the same address on every run.
    let key = session.keep_onion_key("web")?;
    let addr = key.onion_addr(80);
    session.add_onion_key(key)?;

    let listener = TcpListener::bind(&session.net(), &addr).await?;
    // Publishing takes up to several minutes, retries included. Don't call
    // this in a loop: an error is final for this listener.
    listener.reachable().await?;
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
access control, rate limits or logs. Limit the connections served at
once, for example with `tokio::sync::Semaphore`, and the time each may
take. An address that must outlive the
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
        Some(ErrorKind::Obsolete) => "the program needs a newer release to use Tor",
        Some(_) => "the connection through Tor failed",
        None if error.kind() == std::io::ErrorKind::Unsupported => "Tor cannot do this",
        None => "the input was wrong, or the system failed",
    }
}
```

- `LocalName`: a single label, or a name such as `printer.lan`. Give its
  address with `Config::resolve` or in the hosts file.
- `TimedOut`, `NoPath`, `Reset`: paths through Tor fail now and then, and
  `connect` has tried others by the time it fails. A few retries with a delay
  are reasonable. Send a request again only if
  repeating it does no harm: the first may have arrived.
- `ErrorKind` is `#[non_exhaustive]`: keep a wildcard arm.

## Keep users apart

Connections to one host may share a path through Tor. Where the program
acts for several users or identities, give each a handle of its own with
`net.isolated("alice")`, and a TLS configuration, HTTP client, connection
pool and cookies of its own too: a shared one links them, by resumed TLS
sessions or reused connections. Use `net.keeping_exit()` for a site that expects
one client address during a login. Pass `net.strict()` to code that must
reach nothing but Tor.

## Be quick

Through Tor a round trip takes a few hundred milliseconds, so save them.
Keep connections open and reuse them. Where the client speaks first and its
first data is safe to send twice, such as a TLS ClientHello,
`TcpStream::connect_early` sends it along with the request to connect and saves
about one round trip; its documentation says what it gives up. Give a large
transfer a handle of its own, such as `net.isolated("downloads")`, so that it
does not hold up short exchanges with the same host. Where the program acts
for several users, use a key for each user's downloads. `Session::metrics` says
how connections fare.

## Test

Write tests with `#[underneath::test]` against a listener on
`127.0.0.1:0`. Loopback is direct, so no Tor client starts and no network
is needed; a strict configuration refuses it. Use
`Config::new("myapp-test").keep(Keep::Nothing)`, so that nothing is kept
between runs. Don't let the test suite depend on the live Tor
network.

## Networks that block Tor

Ask the user for a bridge line, and give it to `Config::bridge(line.parse()?)`.
A plain line and one that begins with `obfs4`, `webtunnel`, `meek_lite`, `dnstt`
or `snowflake` need nothing else: all five are built in. For a webtunnel or meek
line that has a placeholder for its address, the library looks up the bridge's own
web server, for a dnstt line the DNS resolver it names, and for a snowflake line
the servers it names, which is part of reaching Tor. It does the same for the Tor
Project's service when bridges are fetched. It looks up no other name outside Tor.
`Config::bridge_lookup` says who answers:

| `bridge::Lookup` | Use it |
|---|---|
| `Lookup::system()` | By default. The session remembers the addresses it last gave, for when a later lookup fails |
| `Lookup::by(resolver)` | In a program with a name server of its own choosing, or one that answers the system's lookups itself, such as a VPN, whose resolver must not ask the system's |
| `Lookup::refused()` | If the user wants no such lookup |

If the answers are blocked, give the server's address with
`Bridge::with_addr`. If the program logs through the `log` crate at `debug`,
leave out the target `rustls`, which logs the server's name. A line of
another transport also needs a program the application ships, given with
`Config::transport`. A dnstt line can name another resolver, or several, where the
first is blocked: the guide says how. dnstt with `udp=` and snowflake use UDP
sockets, which `Config::on_relay_udp_socket` sets up. Never write a bridge line to
a log: it is a secret.

With `Config::bridge` the session uses the user's bridges and nothing else.
To fall back to Tor's own relays when they fail, and to bridges that the Tor
Project gives when the relays fail too, use
`Config::reach(Reach::automatic().prefer(bridges))`. Add
`.without_fetching()` before it is passed on if the user does not want the
Tor Project asked. Once the relays have
worked where the bridges did not, the next run begins with the relays. Ask
the user first: where it is dangerous to be seen reaching for Tor, a try of
the relays shows it.
A first start fails with `ErrorKind::TorUnreachable` when nothing works, and
does not try again by itself: say what `Event::NotReached` gave as the reason, and
let the user try again. An application that shows "offline" after
`Event::Offline` clears it on `Event::Online`.

To show how the connections fare, read `session.metrics()`, every second if
need be: it returns a `Metrics` with a `condition`, the bytes moved, how long
connections take to open, and more. The totals only grow, so a rate is the
difference of two readings. Don't open connections to measure with, and don't
add retries for a connection that is slow to open: the library already tries
other paths before it fails.

When the user gives a bridge while the program runs, call
`session.set_reach(Reach::bridges([bridge])).await`. The session, its handles
and its onion addresses stay. Its connections through Tor end, and a call
that was waiting fails with `ErrorKind::WayChanged`: make it again.

To tell the user whether a bridge works, call
`session.check_bridge(&bridge).await`. Try only the bridges the user
gives, or asked to have fetched: each one tried is seen by whoever watches the
network.

If the user has no bridge, use `Reach::automatic()`: the session asks the Tor
Project for some when nothing else works. If they want a bridge from the start,
use `Reach::automatic().without_relays()`: it never tries the relays, but the
request for bridges can be seen on the network. Where that is dangerous, use
`Reach::automatic().never_direct()`, with bridges to prefer or a meek bridge to
ask through. To show the user some, call
`session.fetch_bridges(&Request::new()).await` when they ask for it, not at
every start: the request is made outside Tor. The program has one list, which
each call returns for an hour, so to call it again brings no others. These
bridges are secrets too.

## Find out more

Don't guess an item's name or signature. The crate's package holds
documentation that matches the version in use. Its folder is that of its
`manifest_path` in `cargo metadata --format-version 1`:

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
| How does it reach Tor where that is blocked? How do bridges work? | [Reaching the Tor network](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#reaching-the-tor-network) |
| How do onion addresses and client keys work? | [Tor's own features](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#tors-own-features) |
| What does it not protect against? | [Limitations](https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#limitations) |
| Is there a complete program? | [fetch_https](https://github.com/veiledproject/underneath/blob/main/examples/fetch_https.rs), [onion_server](https://github.com/veiledproject/underneath/blob/main/examples/onion_server.rs) |

The interface of each item is on [docs.rs](https://docs.rs/underneath).

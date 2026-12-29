<img src="https://raw.githubusercontent.com/veiledproject/underneath/main/assets/underneath.svg" alt="" width="96" height="96">

# Underneath

[![crates.io](https://img.shields.io/crates/v/underneath?style=flat-square)](https://crates.io/crates/underneath)
[![docs.rs](https://img.shields.io/docsrs/underneath?style=flat-square)](https://docs.rs/underneath)
[![CI](https://img.shields.io/github/actions/workflow/status/veiledproject/underneath/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/veiledproject/underneath/actions/workflows/ci.yml)

**Website: [underneath.dev/rust](https://underneath.dev/rust/)**

Underneath is a networking library for Rust in which every connection is
anonymous by default. An application connects, listens and sends the way
networking code always has. The servers it reaches don't learn where it
runs, and no single point along the way sees both who it is and whom it
talks to. There is nothing to install, no proxy to configure and no server
of your own to run.

Every connection to the Internet travels through Tor™, with the Tor
client built in. The names an application uses are never looked up on the
machine, and anything that would step outside Tor's protection must first pass a single gate
that the application controls, which reports it or refuses it.

> Until 1.0, Underneath's interface may change between minor releases.
> The guide's [Limitations](docs/GUIDE.md#limitations) say what it does
> not protect against.

## Why Underneath

- **Anonymous by default.** Every connection an application makes to the
  Internet goes through Tor. The only ones that go directly are to this machine
  or its local network: to an address the application gives, or to a name that
  its address book or the hosts file gives such an address. Each passes the
  gate, and `Config::strict` refuses them all. Reaching Tor itself takes
  connections to its relays or bridges and, for some bridges and to fetch them,
  a lookup or a request to the Tor Project. Nothing of the application's is in
  these.
- **Nothing to set up.** There is no Tor daemon, proxy, account or
  configuration file. Create a session and connect.
- **A familiar interface.** Underneath has the networking interface that
  Rust programs already use, so existing code moves over by changing its
  imports and passing the session's handle.
- **Leak prevention built in.** Name lookups, direct connections and
  everything else that could give a user away are checked in one place,
  and each can be refused.
- **Reachable without a public address.** An application can listen on an
  onion address. Peers reach it through Tor, with no public IP address,
  open port or port forwarding.
- **A small footprint on the machine.** Tor's working files stay in memory
  where the system provides a place for them, unless the application
  names a folder for them, and otherwise are overwritten, where the system
  allows it, before they are removed. What is kept between runs is one
  sealed file, and a second for the onion keys an application keeps.

Underneath protects the network path. What the application itself sends
is still the application's to guard.

## Compatibility

Underneath has the networking interface that Rust programs already use:

| Module | Has the items of | For |
|--------|------------------|-----|
| `underneath::net` | `tokio::net` | async code, in any tokio runtime |
| `underneath::net::blocking` | `std::net` | blocking code |

Each item has the same name, arguments, return type and meaning, and in
`underneath::net` the same path as in `tokio::net`. Code moves over by
changing its imports and passing the session's handle:

```diff
-use tokio::net::TcpStream;
+use underneath::net::TcpStream;

-let stream = TcpStream::connect("example.com:80").await?;
+let stream = TcpStream::connect(&net, "example.com:80").await?;
```

Tests hold it to that: they compile the same code against both sides, run
the same scenarios through both and compare what a program observes, and a
check compares `net` with tokio's documentation item by item.

- Where Tor cannot do what a call asks, the call fails with
  `io::ErrorKind::Unsupported`; it never makes a value up. That, the
  gate's refusals and the differences the guide lists under
  "Compatibility" are the ways the behaviour differs. Among them, a stream
  through Tor has no file descriptor, so it lacks `AsFd` and the like, and
  the crate's `ToSocketAddrs` is its own, sealed trait.
- `underneath::io` re-exports the shared async I/O traits, so the streams
  work with libraries built on them, such as tokio-rustls, and hyper 1
  through `hyper_util::rt::TokioIo`.
- `underneath::runtime` and `#[underneath::main]` run async code, so a
  program never has to name tokio.
- It runs on Linux, macOS and Windows, and builds with Rust 1.92 or later.
  It links the system's SQLite; the `static-sqlite` feature compiles
  SQLite in instead, for a system without it.

## Example

Add Underneath to a project:

```sh
cargo add underneath
```

On a system without SQLite's development files, compile SQLite in:

```sh
cargo add underneath --features static-sqlite
```

Then connect as with any network library:

```rust
use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("myapp"))?;
    let mut stream = TcpStream::connect(&session.net(), ("example.com", 80)).await?;
    stream.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
    // At most 1 MiB of the answer, whatever the server sends.
    let mut page = Vec::new();
    stream.take(1 << 20).read_to_end(&mut page).await?;
    println!("{}", String::from_utf8_lossy(&page));
    Ok(())
}
```

This is ordinary networking code, and the connection is anonymous: the
name is never looked up on this machine, and the server does not learn
where the program runs. The request is plain HTTP, so the exit relay
that connects to the server can read it, as anyone on the path to a
server could without Tor; use TLS for anything that should stay private.

## Features

- **Onion services**: listening on onion addresses, with keys kept between
  runs or read from C Tor's files, client authorization with clients
  replaced while the address runs, and defences against floods of
  clients, including proof of work behind a feature.
- **Bridges and pluggable transports**, for networks that block Tor:
  obfs4, webtunnel, meek and dnstt are built in, and others, such as snowflake, run
  as programs. A session uses the bridges it is given alone, or goes by
  whatever way works, and can ask the Tor Project for bridges when nothing
  else does. A bridge can be tried before it is used. The guide lists
  [each transport and what it needs](docs/GUIDE.md#bridges).
- **Warm starts**: a sealed state lets the next run connect sooner, and is
  kept current while a service runs for months.
- **Quick to connect and to recover**: paths are built before they are
  needed, a slow or failing one is gone round, and on most systems a relay
  that goes silent is left in about ten seconds. [Metrics](docs/GUIDE.md#metrics) say how the
  connections fare.
- **The exposure gate**: each kind of exposure is reported, can be refused
  on its own, or all of them refused at once in strict mode.
- **Names the application keeps**: an address book, and the hosts file,
  read as a file.
- **Private Tor networks for testing**, behind a feature.

## Examples

Runnable programs in [`examples`](examples):

| Example | What it shows |
|---------|---------------|
| [`fetch`](examples/fetch.rs) | Fetching a web page, with `net` |
| [`fetch_https`](examples/fetch_https.rs) | Fetching a web page over HTTPS, with `net` and tokio-rustls |
| [`echo_server`](examples/echo_server.rs) | A server with a task per connection |
| [`blocking_fetch`](examples/blocking_fetch.rs) | Fetching a web page, with `net::blocking` |
| [`blocking_echo_server`](examples/blocking_echo_server.rs) | A server with a thread per connection |
| [`onion_server`](examples/onion_server.rs) | Listening on an onion address that stays the same between runs |
| [`onion_client`](examples/onion_client.rs) | Connecting to an onion address, such as `onion_server`'s |

From a clone of the repository, run one with
`cargo run --example fetch`. Start `onion_server` first: it prints the
command that runs `onion_client` against it.

## Documentation

- [The guide](docs/GUIDE.md) covers usage, the guarantees, configuration,
  reaching the Tor network, Tor's own features and the limitations.
- **Using a coding agent?** Add
  [one line to your project's instructions](docs/GUIDE.md#with-a-coding-agent),
  so that it reads the [Underneath skill](skills/underneath/SKILL.md)
  before it writes network code. An agent rarely finds the skill by itself.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, test and
  change it.
- [SECURITY.md](SECURITY.md) says what counts as a vulnerability and how
  to report one privately.
- [CHANGELOG.md](CHANGELOG.md) lists what each release changes.

## Licence

MIT or Apache-2.0, at your option: see [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE).

Underneath's Tor client is Arti, the
[Tor Project](https://www.torproject.org)'s Tor client in Rust, built in
and used as published. Its notice is in [NOTICE.md](NOTICE.md).

Tor is a trademark of The Tor Project; all rights reserved. This project
is not endorsed or sponsored by, or affiliated with, the Tor Project.

With the `proof-of-work` feature, the build links LGPL-licensed
dependencies.

Maintainers: see [MAINTAINERS.md](MAINTAINERS.md).

# Using Underneath

This guide describes how to use Underneath: how a program runs on it,
what it guarantees, how it is configured, how it reaches the Tor network,
Tor's own features, what it leaves on the machine and what it does not do. The
[README](../README.md) introduces it.

**Using a coding agent?** Set it up first, as
[With a coding agent](#with-a-coding-agent) says.

## Getting started

Add Underneath to a project:

```sh
cargo add underneath
```

It builds with Rust 1.92 or later and links the system's SQLite, which
holds the Tor client's directory cache, so install the SQLite library
for development (such as `libsqlite3-dev`). On a system without it,
compile SQLite in instead:

```sh
cargo add underneath --features static-sqlite
```

Create a session, then use the types in `net` as you would any network
library. `#[underneath::main]` runs `main` on the crate's runtime:

```rust,no_run
use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
use underneath::net::TcpStream;
use underneath::{Config, Session};

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("myapp"))?;
    let net = session.net();

    let mut stream = TcpStream::connect(&net, "example.com:80").await?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
        .await?;
    // At most 1 MiB of the answer, whatever the server sends.
    let mut page = Vec::new();
    stream.take(1 << 20).read_to_end(&mut page).await?;
    println!("{}", String::from_utf8_lossy(&page));
    Ok(())
}
```

The first connection through Tor starts the session's Tor client, which
mostly takes from a few seconds to a minute on a first run and less once a
state is kept; [How a start goes](#how-a-start-goes) gives the limits. The request is plain HTTP, which the exit relay can read, as
anyone on the path to the server could without Tor: use TLS for anything
that should stay private. A connection to `127.0.0.1` goes directly,
through the gate, and needs no network.

A server serves each connection on a task of its own, spawned with
`runtime::spawn`:

```rust,no_run
use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::{Config, Session, runtime};

#[underneath::main]
async fn main() -> io::Result<()> {
    let session = Session::new(Config::new("myapp"))?;
    let listener = TcpListener::bind(&session.net(), "127.0.0.1:8080").await?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        runtime::spawn(async move {
            let _ = stream.write_all(b"hello\n").await;
        });
    }
}
```

The blocking types work without async code:

```rust,no_run
use underneath::io::{self, Read, Write};
use underneath::net::blocking::TcpStream;
use underneath::{Config, Session};

fn fetch() -> io::Result<Vec<u8>> {
    let session = Session::new(Config::new("myapp"))?;
    let net = session.net();

    let mut stream = TcpStream::connect(&net, "example.com:80")?;
    stream.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")?;
    // At most 1 MiB of the answer, whatever the server sends.
    let mut page = Vec::new();
    stream.take(1 << 20).read_to_end(&mut page)?;
    Ok(page)
}
```

This is ordinary networking code, and the connection is anonymous: the
name is never looked up on this machine, and the server does not learn
where the program runs. The session joins the Tor network the first time
a connection needs it. What it keeps to start faster on the next run is
sealed while it runs, once the client has written it, and again when the
last handle to the session is dropped, so there is nothing else to call,
whether the program runs for a second or a service runs for months. A
seal that fails is tried again later; until one has worked, the next run
starts from what was sealed before, or cold.

`Config::new` takes the application's name, which keeps its state and
working folders separate from other applications'. The name, in lower
case, is the state's folder in the user's cache folder (`~/.cache/myapp` on Linux,
`~/Library/Caches/myapp` on macOS, `%LOCALAPPDATA%\myapp` on Windows), so
it must be a plain file name on every system: letters, digits, `-`, `_`
and `.`, at most 64 bytes, not starting or ending with a dot, and not a
name Windows reserves for a device, such as `con` or `nul`. With any other
name `Session::new` fails with `io::ErrorKind::InvalidInput`, holding the
crate's `ErrorKind::InvalidConfig`, as it does for every other mistake it
can see in a configuration before anything is created or opened.

Where the system has no cache folder the crate knows, or none the
application may write to, as in a container, on a serverless host where
only `/tmp` is writable, or on a phone that gives each application a
folder of its own, name the folder with `Config::state_folder`. The state
and its onion keys then go in a folder named after the application inside
it, which must belong to the user alone, as in the cache folder, and
`underneath::purge_in(folder, "myapp")` wipes them. The path must be
absolute, and on Windows a path on a drive, for the same reasons as the
hosts file's (below). On Windows the crate reads no permissions, so the
application's folder there has those it inherits from the folder named:
name one that only the user, the system and its administrators may
enter.

The state is sealed for an identity, which the crate detects from every
source the system offers: the user's name, the owner of the state's
folder, and whatever identifies the machine, such as systemd's
`machine-id` on Linux, `/etc/hostid` on FreeBSD, the hardware's UUID on
macOS and the identifier Windows makes when it is installed. A source
that does not answer is left out; nothing fails for it. On iOS and
Android no source of the machine's identity can be read, so the detected
identity is only the application, the user's name in the environment, if
any, and the owner of the app's folder, which Android assigns for each
installation. Give an identity there with `Config::identity(bytes)`,
which replaces the detected identity whole, on every system. A secret is
better than an identifier: 32 random bytes the application makes once
and keeps on this device only, in the Keychain on iOS, or on Android in
a file encrypted under a key of the Android Keystore, which never gives
its own keys out. If the secret is lost, what was kept for it cannot be
opened again. The identity and the application's name alone then make
the key, so the same two open the kept onion keys anywhere, and the Tor
state until it expires. Either identity goes into the key through HKDF
with the application's name and, for the Tor state alone, the week, and is
never kept or shown.

A host that gives the application a folder for its working files, such as iOS's
`tmp` or Android's `getCacheDir()`, names it with `Config::working_folder`; the
session's working folder is then made there, and the working folders of runs
that ended without removing theirs are looked for there alone. The folder must
exist already, and on Windows its permissions are the application's to choose,
since the working folder inherits them. A host that forbids starting programs,
such as the App Sandbox on macOS, wants `Config::sandboxed()`: the machine is
then identified only through the system's own interfaces and files, and a
`Transport`, which is a program, is a mistake in the configuration. obfs4,
webtunnel, meek, dnstt and snowflake, which are built in, work there. On iOS and
Apple's systems like it, every session is sandboxed.

### With a coding agent

A coding agent asked for an ordinary feature, such as an update check,
tends to add an HTTP library that opens its own sockets. The code
compiles and works, and connects outside Tor. The
[Underneath skill](../skills/underneath/SKILL.md) tells an agent how to
write code that stays inside, but an agent rarely finds it by itself. Add
this line to the file your agent reads its instructions from, such as
`AGENTS.md` at the root of your project:

```text
Before writing code that uses the network, read `skills/underneath/SKILL.md` in the source of the `underneath` crate. `cargo metadata --format-version 1` gives the crate's folder, as its `manifest_path`.
```

The agent then reads the skill of the version your project uses. If that
version's package holds no skill, give the address instead:

```text
Before writing code that uses the network, read https://raw.githubusercontent.com/veiledproject/underneath/main/skills/underneath/SKILL.md
```

If your agent has a folder for skills, you can copy the folder
`skills/underneath` there in place of the line, and copy it again when
you update the crate. Either way, review what
the agent adds to `Cargo.toml`: a crate that connects by itself is not
held to Underneath's guarantees.

## Async code and other libraries

`underneath::runtime` builds the runtime async code runs on and spawns
tasks: `Runtime`, `Builder`, `Handle`, `spawn`, `JoinHandle` and
`JoinError`, named as tokio names them, and nothing else. It is tokio's
runtime inside, with its I/O and time drivers on, so a library that calls
`tokio::spawn` or `tokio::time` runs in it unchanged, and a program that
wants timers or channels takes them from tokio itself. `#[underneath::main]`
and `#[underneath::test]`, from the default `macros` feature, run an
`async fn` on it. A program that already runs a tokio runtime keeps it:
the crate's types work in any tokio runtime, multi-threaded or
current-thread, with or without its I/O and time drivers. The crate does
its own background work on a runtime of its own, never on the
application's: its sockets are registered with that runtime, and the Tor
client's tasks and timers run there. It starts the first time it is
needed and runs until the process ends.

`underneath::io` re-exports the async I/O traits the ecosystem shares,
tokio's `AsyncRead`, `AsyncWrite` and their helpers, so the crate's
streams go straight into libraries built on them, such as TLS with
tokio-rustls. Hyper 1 has I/O traits of its own: pass it a stream wrapped
in `hyper_util::rt::TokioIo`.

## Guarantees

`underneath::net` has the items of `tokio::net`, at the same path, with
the same name, generic parameters, arguments, return types and meaning:
`TcpStream` and its halves, `TcpListener`, `TcpSocket`, `UdpSocket`,
`lookup_host`, the Unix socket types, Unix pipes and Windows' named
pipes. `underneath::net::blocking` has those of `std::net`: blocking
`TcpStream`, `TcpListener`, `UdpSocket` and `ToSocketAddrs`. Every
constructor that reaches the network or the machine takes the session's
handle first, so nothing starts Tor or reaches the network without the
application asking for it. Where Tor cannot do what a call asks, it fails
with `io::ErrorKind::Unsupported`, documented where it occurs. A few
methods that only Tor needs are added, each listed under "Additions" in
its type's documentation. Inputs have limits, documented where they apply:
a slice of more than 1024 addresses, for example, fails with
`io::ErrorKind::InvalidInput`.

### Compatibility

Besides the handle, the gate's refusals and `Unsupported`, code that moves
over meets these differences:

- `ToSocketAddrs`, in `net` and in `net::blocking`, is the crate's own,
  sealed trait. It takes the same forms as tokio's and std's, but no type
  of the application's can implement it, and the blocking one returns a
  `vec::IntoIter<SocketAddr>` for every input.
- A stream or listener that may run through Tor has no descriptor:
  `TcpStream` and `TcpListener` implement no `AsFd` or `AsRawFd` (nor
  `AsSocket` on Windows), and no type converts from the standard
  library's with `TryFrom`; use `from_std`. `TcpSocket` and `UnixSocket`
  are not made from a raw descriptor.
- `take_error` on a stream through Tor, and on a listener on an onion
  address, returns `Ok(None)`: there is no socket to ask.
- A datagram to a multicast or broadcast destination fails with
  `io::ErrorKind::InvalidInput`, as any address that is not a destination
  does. Enabling broadcast or joining a multicast group fails with
  `Unsupported`.
- A Windows named pipe server is created as the pipe's first instance
  unless told otherwise, and the calls that take a raw handle or raw
  security attributes are absent; both ends still lend their handle
  through `AsHandle` and `AsRawHandle`. "Windows named pipes are limited
  to this machine" below explains why.

The checks compare `net` with tokio's documentation item by item on Unix.
They do not compare `UnixDatagram`, which tokio's documentation hides, nor
Windows' named pipes.

What the crate adds is in modules of its own: `runtime` for running async
code, `names` for lookups, `gate` for the exposures and the zones of
addresses, `local` for what only connections outside Tor have, `onion`
for onion services and their keys, `bridge` for bridges and pluggable
transports, and, behind a feature, `private_network`. Behind these types:

- **Every connection to the Internet goes through Tor.** Only connections
  to this machine or its local network go directly: to an address the
  application gives, or to a name that `localhost`, the address book or the
  hosts file gives such an address. Each is an exposure the gate admits
  and reports, or refuses. By default the system's hosts file is read and
  every exposure is admitted; `Config::strict` and
  `Config::without_hosts_file` change that.

- **Reaching Tor is the one thing done without it.** The Tor client
  connects to its relays, or to the bridges the session is given, directly:
  there is no way through Tor yet. Some bridges are reached by datagrams. The name
  of a webtunnel or meek bridge's own server, of the resolver a dnstt bridge is
  reached through, or of a server in a snowflake bridge's line, is looked up in the
  same way, as `Config::bridge_lookup` says, when the line has no address for it. A session that may fetch
  bridges asks the Tor Project's service for them in the same way, once
  nothing else works or the application says so. These connections and lookups
  carry nothing of the application's: what it connects to, looks up or sends
  waits until there is a way through Tor, and fails if there is none. They are
  no exposures, so strict mode does not refuse them. What they show, and to
  whom:

  | Step | Who sees it | What they learn | To avoid it |
  |---|---|---|---|
  | A connection to a relay | Whoever watches the machine's network | That it uses Tor: the relays are listed publicly | Use a bridge |
  | A connection to a bridge | The same | The bridge's address. Without a transport it can be recognized as Tor's, and with a transport it is made to look like something else | |
  | The TLS handshake with a webtunnel bridge | The same | The web server's name, or the `servername` of the line in its place | A line with a `servername` |
  | The TLS handshake with a meek bridge | The same | The name of the website in front of it, the line's `front` | |
  | The questions of a dnstt bridge | The same, and the resolver they go to | To the resolver: the machine's address and the domain of the bridge's server, and so that this is a tunnel. To the network the same with `udp`, and with `doh` and `dot` the resolver's address and name | A line with `doh`, for the network. Nothing, for the resolver |
  | The request for a volunteer of a snowflake bridge | The same, and the website that leads to the broker | To the website, the machine's address. To the network, a connection to that website. The broker learns from which kind of network the client comes, and the addresses the STUN servers saw, so that a volunteer can answer | |
  | The STUN servers and volunteers of a snowflake bridge | The same, and each of them | The machine's address, and that something like a call between browsers is made, for hours and with one stranger after another | |
  | The lookup of the server of a webtunnel or meek bridge, of a dnstt bridge's resolver, or of a server in a snowflake bridge's line | Whoever runs the system's resolver, or watches the way to it | The name of that server | `Bridge::with_addr`, and `Lookup::refused` to rule the lookup out |
  | A request for bridges | Whoever watches the machine's network, and whoever runs the resolver | That it asks the Tor Project for bridges: the name of the service | `Request::by_meek` with `never_direct`; `Request::at` for the resolver; `without_fetching`, and no call of `fetch_bridges`, to make none |
  | The same | The Tor Project's service, or the website in front of meek | The machine's address. The service also learns the country, if the application gives it, and which transports the session has | `without_fetching`, and no call of `fetch_bridges` |

  The relay or bridge connected to learns the machine's address, and nothing
  of what is done through it. A transport's program makes connections and
  lookups of its own.

- **No name the application uses is looked up on this machine.** The
  crate's own `ToSocketAddrs` accepts the standard forms and calls no
  resolver: a name goes to a Tor exit relay, which looks it up for the
  stream, unless the
  application's own names answer it, and `localhost` is loopback.
  `lookup_host` asks an exit relay and drops any private address from
  the answer, so no lookup leads to a direct connection.

- **Only a valid host name is sent to an exit relay.** A host name is
  made of ASCII letters, digits, `-` and `_`, in labels of 1 to 63 bytes,
  253 bytes in total; the trailing dot of a fully qualified name is
  dropped. Nothing is decoded, and no non-ASCII character is accepted:
  write a name in another script as `xn--…`. A name whose last label is a
  number, in decimal or after `0x`, is either an IPv4 address in a form
  the standard library does not parse or a typo, such as `127.1`,
  `0x7f.0.0.1`, `2130706433` or `192.168.1.300`. It fails with
  `io::ErrorKind::InvalidInput` and is not sent anywhere.

- **Lookups report where their answers came from.** `names::lookup(&net,
  name)` answers a name from, in order: the name itself if it is an
  address, `localhost`, the application's address book, the hosts file
  (read as a file), or a Tor exit relay. Its `Lookup` says which
  (`Source`). Only answers that are not `Source::Tor` belong to the
  application and may be reached directly. `names::lookup_known` answers
  from every source except Tor, without asking anyone or starting
  anything. `net.without_hosts_file()` returns a handle that skips the
  hosts file, for applications that look names up their own way. An onion
  address is never looked up: a lookup of one fails with
  `io::ErrorKind::InvalidInput` before the client is started for it. No
  function in the crate takes the standard library's `ToSocketAddrs`, so
  no address can reach it from a resolver.

- **Lookups by address take the same steps.** `names::lookup_addr(&net,
  address)` returns an address's names: `localhost` for a loopback
  address, then the names the address book or the hosts file give it,
  then the names a Tor exit relay finds (its PTR records), under the
  same isolation key as a connection to the address. Its `NameLookup`
  says which. The hosts file's names come in the file's order, so the
  first is the address's canonical name; the address book's come in the
  order of the names; anything that is not a host name is left out. An
  IPv4-mapped IPv6 address is looked up as its IPv4 address. An
  address that is not public, such as one of this machine's network, is
  never sent to an exit relay, which would learn it: if the application's
  own names do not name it, the lookup fails with `NameNotFound`, and so
  does one of an address the Tor client would refuse to look up, such as
  one in the shared address space `100.64.0.0/10`.
  `names::lookup_addr_known` answers without Tor, and `names::blocking`
  has the blocking form. Tor's answers carry a time to live, which the
  Tor client does not pass on, so a lookup gives none.
  `net::lookup_host(&net, host)` matches tokio's, and
  `net::blocking::ToSocketAddrs::to_socket_addrs(&net)` matches std's,
  accepting the same forms and returning the same errors; a name whose
  every answer was dropped fails as a name with no addresses does. Every
  lookup, and every connection, listener and datagram socket created by
  name, goes through the same single step before Tor.

- **No local name is sent to an exit relay.** A single-label name, a name
  under `.local`, `.home.arpa`, `.lan`, `.home`, `.internal`, `.corp`,
  `.mail`, `.localdomain`, `.intranet`, `.private`, `.test`, `.invalid`,
  `.example`, `.alt`, `.i2p`, `.exit`, `.resolver.arpa`, `.service.arpa`
  or `.ipv4only.arpa`, or a reverse name under `.in-addr.arpa` or
  `.ip6.arpa`, fails at once with `ErrorKind::LocalName`
  (`io::ErrorKind::NotFound`) unless the address book or the hosts file
  gives it. This applies to lookups and connections by name alike. Sending
  such a name would tell an exit relay a name from this machine or its
  network, or one it cannot look up anyway. `onion` on its own is a
  single-label name and is treated as local like any other.

- **The gate's rules apply to names too.** An address from the address
  book, the hosts file or `localhost` that falls in a zone the handle
  refuses is dropped. A name whose addresses are all refused fails with
  the gate's refusal and is never sent to Tor instead.

- **Nothing reaches a public address outside Tor, and nothing is sent to
  a whole network.** A datagram to a public address, a listener or
  datagram socket bound to a public address or to every interface,
  enabling broadcast and joining a multicast group all fail with
  `io::ErrorKind::Unsupported` and say why. A multicast or broadcast
  destination is no destination at all, and fails with
  `io::ErrorKind::InvalidInput`. `local::udp_socket_for`
  binds to the local address that reaches a given private destination
  instead of to every interface. A network's broadcast address looks like
  any other private address on it, and the crate does not tell them
  apart; instead, broadcast is never enabled, on sockets the crate creates
  or on sockets it adopts with `UdpSocket::from_std`, so the system
  refuses datagrams to it. An adopted socket stays in the multicast groups
  it has joined until the application leaves them. A socket bound to an
  IPv6 address is IPv6-only, whatever the system default, and receives no
  IPv4; so is a socket created by `TcpSocket::new_v6`, which neither binds
  to nor reaches an IPv4 address written as an IPv6 one, the same as a
  socket for IPv4.

- **The gate is consulted for every datagram sent to an address.** A
  refusal applies to each one. A connected socket's peer is admitted when
  it connects, and its sends go to that peer alone. Admitted datagrams are
  reported once per host, whatever the port, for the 256 hosts a socket
  and its clones most recently sent to, and for at most 256 new hosts at
  once plus one more per second after that. A socket that answers whoever
  sends to it can neither grow without bound nor flood its observer. The
  gate decides before the system sends, so an event says a datagram was
  admitted, not that it was sent. A socket adopted with `from_std` is the
  crate's from then on: a clone or descriptor of it that the application
  keeps elsewhere is outside the crate, and what is done through it is
  the application's.

- **An address that embeds another is judged by the embedded address.** An
  IPv4-mapped IPv6 address is treated as the IPv4 address it holds: a
  private one is reached directly, a public one through Tor as IPv4. An
  IPv6 address that embeds a private IPv4 address, or one that is not a
  valid destination, in a translation or tunnelling form (IPv4-compatible,
  IPv4-translated, NAT64's well-known prefix, 6to4, Teredo, ISATAP) is not
  a valid destination: connecting to it fails with
  `io::ErrorKind::InvalidInput`, directly or through Tor, and an exit
  relay's answer containing one is dropped. No address under NAT64's
  prefix for local use, `64:ff9b:1::/48`, is a destination: a network may
  place the IPv4 address at several points in it, so what it embeds
  cannot be read. These rules judge an address that would go through Tor;
  one that is itself on this machine or its local network, such as the
  unique-local `fd00::5efe:10.0.0.1`, is reached directly through the
  gate, whatever it embeds. A link-local address belongs to the local
  network whatever interface it is scoped to.

- **Nothing from a public address reaches the application outside Tor.**
  Anything that arrives from a public source address at a listener or
  socket on a private address, for example through a router's forwarded
  port, is dropped unread and reported with `Event::Dropped`; none of it
  is left in the caller's buffer. Each source is reported once while it
  is among the last 256 dropped from, and at most 256 new ones at once
  and one more per second, so a flood does not flood the observer. A
  non-blocking call fails with `io::ErrorKind::WouldBlock` once it has
  dropped 64 of them, as more may be waiting, and a blocking datagram
  socket's read timeout covers the whole receive however many it drops.
  A router that rewrites the source to an address of its own cannot be
  told apart from a machine on the local network.

- **Operations Tor cannot perform fail with `io::ErrorKind::Unsupported`.**
  A stream through Tor has no local address and no local socket options.
  It still supports readiness, non-blocking reads, peeking, and
  readiness-driven I/O with `try_io` and `async_io` through its own
  `try_read` and `try_write`, like any stream. Its `peer_addr` is the
  address it was opened to, if it was opened to an address. Where an
  address is required and none exists, such as the far end of a stream
  accepted by an onion listener, the unspecified address is returned
  rather than a made-up one. Readiness reports a stream that has ended as
  read-closed, one whose writing was shut down as write-closed, and a
  failure held for the next write as an error.

- **Windows named pipes are limited to this machine.**
  `net::windows::named_pipe` opens and creates pipes with tokio's
  interface, each through the gate as `Exposure::NamedPipe`. Only names of
  the form `\\.\pipe\` followed by a name are accepted. A pipe on another
  machine (`\\server\pipe\…`, `\\localhost\pipe\…`) would be reached over
  SMB, outside Tor, and is refused with `io::ErrorKind::Unsupported`; any
  other spelling, which Windows could rewrite into one of those, is
  refused with `io::ErrorKind::InvalidInput`. A server never accepts a
  client from another machine. A server is created as the pipe's first
  instance unless `first_pipe_instance(false)` is set, as it is for each
  further instance of a pipe the application created; if the name is
  already taken it fails with `io::ErrorKind::PermissionDenied` rather
  than serving alongside another process's pipe. A client lets the server
  learn its identity and nothing more, unless configured otherwise. The
  calls that take a raw handle or raw security attributes are not
  provided, because they need unsafe code; both ends lend their own handle
  through `AsHandle` and `AsRawHandle`. In their place,
  `ServerOptions::admit` names the accounts that may open a pipe, by their
  SIDs: only they, the pipe's owner and the system can, and no one logged
  on over the network. An admitted account can also create instances of
  the pipe, and a client may connect to one of those in place of the
  server, so admit only accounts trusted as the server is. `NamedPipeServer::client_account` says which
  account connected, and with accounts named, `connect` disconnects a
  client of any other.

- **A stream through Tor cannot close one direction only.** `shutdown`
  sends what was written and refuses later writes with
  `io::ErrorKind::BrokenPipe`, while the far end's answer can still be
  read. The far end sees the stream end only when it is dropped, so a
  server that waits for the end of the request before it answers never
  gets one through Tor. Dropping an owned write half shuts writing down in
  the same way, unless it is forgotten. The blocking `TcpStream` supports
  peeking and shutting down reading through Tor, like the async one, and
  shutting down both directions ends the stream at once, for every handle
  on it. It can be made non-blocking, as can a listener on an onion
  address: reads, writes, peeks, flushes and accepts then return
  `io::ErrorKind::WouldBlock` at once. `shutdown` still waits for what was
  written to be sent, within the write timeout.

- **A stream through Tor sends data as it is written**, without a flush,
  and data written before the stream is dropped is still sent, for up to
  thirty seconds. After that the stream is ended, leaving unsent whatever
  the far end has not taken, at most one cell. Several tasks may wait on
  the same side of a stream, and each is woken. On the blocking
  `TcpStream`, the write timeout also limits a flush and a write shutdown,
  which then fail as a socket's timeout does, with
  `io::ErrorKind::WouldBlock`, or `io::ErrorKind::TimedOut` on Windows,
  and leave writing open; the read and write timeouts include time spent
  waiting for another thread using the same stream.

## Configuration

```rust,no_run
use underneath::gate::Exposure;
use underneath::{Config, Event, Keep};

let config = Config::new("myapp")
    // Keep nothing between runs: every run starts cold.
    .keep(Keep::Nothing)
    // Refuse direct connections to the local network, or all of them.
    .refuse(Exposure::LocalNetwork)
    // Be told of each exposure, to warn of it.
    .on_event(|event| {
        if let Event::Exposed { exposure, to, .. } = event {
            eprintln!("warning: {exposure}, to {to}");
        }
    });
```

`Config::strict` refuses every exposure, and `underneath::purge("myapp")`
wipes the kept state (`underneath::purge_in(folder, "myapp")` for a state
kept with `Config::state_folder`).

### The hosts file

The system's hosts file (`/etc/hosts` on Unix, and on Windows the one
under the system folder) is read as a file, the way the system resolver
reads it, with no setup. It is read again only when it has changed.
`Config::hosts_file(path)` reads a different file instead, and
`Config::without_hosts_file()` reads none.

- If the hosts file exists but cannot be read, connections to and lookups of a
  name fail, unless `localhost` or the address book answers it, so no name it
  might list is sent to an exit relay. A file that does not exist lists nothing.
- Anything that is not a regular file, such as a FIFO or a device, cannot
  be read, and neither can a file larger than 64 MiB, or one that lists more
  than 1,048,576 names.
- A name the file lists only with an address that cannot be parsed, such
  as one with a zone (`fe80::1%eth0`), fails with
  `io::ErrorKind::InvalidData`. It is not sent to Tor: it is listed, so it
  belongs to the user.
- The path given must be absolute, and on Windows written as a path on a
  drive (`X:\…` or `\\?\X:\…`). A relative path names a different file
  depending on where the process runs, and a path on another machine
  would be fetched over the network, outside Tor. With any other path
  `Session::new` fails. The check is of how the path is written: a drive
  letter that Windows maps to a share, or a folder mounted from another
  machine, is reached over the network all the same, so name a file on a
  disk of this machine, or read none.
- On Windows the system's file is looked for under the folder that
  `SystemRoot` names only if that is written as a path on a drive, and
  under `C:\Windows` otherwise. The same check, with the same limit,
  applies to the folders the state and the working files are kept in.

`names::lookup_known(&net, name)` answers a name from every source but
Tor: an address written as a name, `localhost`, the address book and the
hosts file, read the same way, for applications that decide for
themselves how to reach a host.

### Errors

A call that the gate refuses, or that fails in Tor or in the session,
fails with an `io::Error` that holds the crate's `Error`, which
`Error::of` extracts. One whose input is wrong, such as an address that
is no destination, or that fails in the system, carries the system's or
the standard library's error, and `Error::of` returns `None`; the example
below falls back on the `io::Error` for those. For example, a connection
through Tor can fail with `ErrorKind::TimedOut`, or
`ErrorKind::ExitRefused` when the policy of the exit relays tried refuses
the address or port. The errors tell a fault of this client's own path from
one of the destination: `ErrorKind::NoPath` means this client could not
build a path through the Tor network, and the destination was never
asked; `ErrorKind::OnionNotFound` and `ErrorKind::OnionNoAnswer` mean an
onion service was not published, or was published and did not answer.
Reading or writing a stream through Tor can fail with `Reset`, `Closed`,
`TimedOut` or `Failed`. The documentation of `ErrorKind` lists every kind.

```rust,no_run
use underneath::net::TcpStream;
use underneath::{Error, ErrorKind, Net};

async fn connect(net: &Net) -> std::io::Result<()> {
    match TcpStream::connect(net, "printer:631").await {
        Ok(_stream) => Ok(()),
        Err(error) => match Error::of(&error).map(Error::kind) {
            // A single label is local, and is never sent to an exit relay.
            Some(ErrorKind::LocalName) => Ok(eprintln!("printer is not in the hosts file")),
            Some(ErrorKind::Refused(exposure)) => Ok(eprintln!("refused {exposure}")),
            _ => Err(error),
        },
    }
}
```

## Features

- **The exposure gate.** A direct connection, listener or datagram socket
  on loopback, one on the local network, a Unix socket, a named pipe (a
  Windows named pipe or a Unix FIFO), a pluggable transport's program and
  a Multipath TCP socket are each an
  `Exposure`, the six in `Exposure::ALL`. By default each is admitted and
  reported with an `Event` so the application can warn about it. Each can
  be refused on its own, and strict mode refuses them all. The one socket
  on loopback that is not an exposure is the pair inside a system socket
  (`io::system_socket`), which joins two ends of the process: on Windows
  a listener for one connection, checked to be its own.

- **Names of the application's own**: an address book (`Config::resolve`,
  and `Session::resolve` while the session runs) and the hosts file, read
  as a file: the system's unless the application names another or none.
  Their addresses are never looked up, and the gate's rules still apply to
  them. The address book holds host names only, never an address,
  `localhost` or an onion address, since no lookup would ever consult it
  for those. `Session::resolve` fails for such a name with
  `io::ErrorKind::InvalidInput`. If `Config::resolve` is given one,
  `Session::new` fails, so a configuration mistake never sends the
  intended name to an exit relay.

- **Multipath TCP on Linux, as a separate exposure.**
  `local::multipath_v4` and `local::multipath_v6` ask the gate for
  `Exposure::Multipath` when the socket is created. A Multipath TCP socket
  the application created itself is checked when it is adopted with
  `from_std`, or, for a `TcpSocket`, when it connects or listens. What is
  left to the system is described under [Limitations](#limitations).

- **File checks that ask nothing outside the process.** The checks that
  files are private to the user trust no group, because finding the
  user's groups means asking a user database that may live on a network
  server, and they ignore the environment. The Tor client still asks it
  once, as it starts: see [Limitations](#limitations).

- **The interface is Underneath's own.** No type, error, configuration
  or log line of the Tor client appears in it. The Tor client logs only
  to a `tracing` subscriber the application installs; Underneath installs
  none, so its log reaches only an application that asks for it. The one
  exception is the message the client writes to the standard error
  stream when the network requires what the build lacks. The TLS of
  webtunnel, meek, dnstt, snowflake and the fetching of bridges logs to the `log`
  crate's logger instead. Both are described under [Limitations](#limitations). Nothing is recorded for the `metrics`
  crate in this build, so a `metrics` recorder the application installs
  receives nothing of Tor's: the figures an application may show come from
  [`Session::metrics`](#metrics). When the Tor client starts, the crate
  installs rustls's aws-lc-rs provider as the process's cryptography
  provider, which the client's TLS needs, if the application has not
  installed one; a provider the application installed is kept, so an
  application that wants another provider installs it before the session
  starts. The kept state is sealed with the same library as the TLS.
  Tor's own cryptography, such as its ed25519 and curve25519 keys, uses
  Rust crates of its own beside it, and so does what obfs4 needs and
  aws-lc-rs lacks: XSalsa20, Poly1305, SipHash and arithmetic on
  Curve25519. dnstt takes BLAKE2s from one. The TLS of webtunnel, meek, dnstt,
  snowflake and the fetching of bridges, and the DTLS of snowflake, use aws-lc-rs
  whatever provider the application installs, and the web's certificate authorities as Mozilla
  lists them, compiled in from the crate `webpki-roots`.

## Advanced use

- **A socket of the system's own**: `io::system_socket(stream)` turns a
  stream through Tor into a socket the system made, for code that needs a
  descriptor or a handle: OpenSSL's `SSL_set_fd`, Python's `ssl`, Go's
  netpoller, SwiftNIO. A task on the crate's runtime carries the data
  between them. A stream through Tor cannot pass a half-close on, so the
  task ends, and closes the stream, once the application closes its
  socket in full, even when the far end stays silent. On Unix the
  application may shut down its writing side and still read the answer;
  on Windows the crate cannot tell that shutdown from a close, so it ends
  the stream. A failure of the stream reaches the application only as its
  socket closing. On Unix a write to a socket whose other end is closed
  raises `SIGPIPE`: Rust programs ignore it, and a host in C that takes
  the socket should ignore it too. The `SystemSocket` it returns has
  the same methods everywhere, and gives its descriptor through the
  system's own traits. On Unix it is one end of a socket pair, with no
  address; on Windows a connection on loopback, to a listener that lives
  only for that one connection and checks it is its own. Either way it
  carries the application's own stream within its process, so the gate
  does not count it as an exposure.

- **Zones**: `gate::Zone::of(addr)` says where a connection to an address
  goes, nearest first: this machine, the local network, or through Tor.
  An application that follows one address to the next, as with a
  redirect, can use it to make sure it never moves nearer.

- **Per-task handles**: `net.observed(|event| …)` returns a handle on the
  same session whose calls, and those of everything created from it, are
  also reported to that observer: the exposures its connections made, and
  where a failed direct connection was made from (`Event::ConnectFailed`).
  This lets a task among many report what the network did for it alone.
  Each call of `observed`, and of `Config::on_event`, adds an observer, and
  every event goes to all of them in order. Events of the whole session,
  `Offline`, `Online`, `Outdated` and `Obsolete`, go to the session's
  observers alone. A refusal's error holds the crate's `Error`, with
  `ErrorKind::Refused` and the exposure, which `Error::of` extracts.

- **Tor's own connections to relays**: `Config::on_relay_socket` is called
  with each connection's `TcpSocket` and the `Relay`, whose `addr()` is
  the relay's address, before it connects, so the application can bind
  it to an interface, address or port, and tune it with the usual socket
  methods and those of `local`, such as `local::set_keepalive_probes`.
  Once a connection to a relay or bridge is made and kept, Underneath asks the
  system for more, whatever the call set: to send small data at once
  (`TCP_NODELAY`), on Linux 6.15 and later to wait at most six seconds before
  it sends again, and on Windows to go on sending again for two minutes
  (`TCP_MAXRT`), not about twenty seconds. A connection for which the system
  refuses one of these is used as it is.

  `local::bind_to_interface` binds the socket to an interface by its
  index, on Linux, Android and Apple's systems. `local::interface_index`
  finds the index from the interface's name without opening a socket, on
  Linux, Windows, Apple's systems and the BSDs, but not on Android.
  `local::set_mark` marks the socket's packets for the system's routing
  rules, on Linux and Android.
  A dnstt bridge whose line has `udp=`, and every snowflake bridge, is reached by
  datagrams. `Config::on_relay_udp_socket` is called with each such socket, a
  `bridge::RelayUdpSocket`, and the resolver's address, or for snowflake
  `0.0.0.0:0` or `[::]:0`, since its socket is for several machines: its
  `bind_to_interface`, `set_mark` and `bind` do the same for it.
  An application that installs routes through networks of its own uses
  them to keep Tor's connections on the machine's uplink. The function is
  called as each connection is made, so it can read the current uplink
  from a value the application updates as the network changes:

  ```rust,no_run
  use std::num::NonZeroU32;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicU32, Ordering};

  use underneath::{Config, Session, local};

  fn main() -> std::io::Result<()> {
      let uplink = Arc::new(AtomicU32::new(0));
      let current = Arc::clone(&uplink);
      let config = Config::new("myapp").on_relay_socket(move |socket, _relay| {
          match NonZeroU32::new(current.load(Ordering::Relaxed)) {
              Some(index) => local::bind_to_interface(socket, Some(index)),
              // No uplink is known: make no connection rather than one
              // that follows the routes.
              None => Err(std::io::Error::other("no uplink")),
          }
      });
      let _session = Session::new(config)?;
      // Elsewhere, whenever the uplink changes:
      uplink.store(4, Ordering::Relaxed);
      Ok(())
  }
  ```

  A connection takes the interface named when it is made; those made
  before keep theirs, and fail if that interface goes away, after which
  Tor makes new ones; `Session::reconnect` replaces them while they still
  work. Where the system refuses, or has no such option, as
  on Windows, the call fails, so that connection is not made and Tor
  tries another relay; no connection leaves unbound. A pluggable
  transport's program makes its own connections, which these calls do not
  reach.

  `gate::bootstrap_relays()` lists the relays the client may connect to
  before it has a directory: the public network's fallback directories,
  for a firewall rule or a check of what the process connects to. After
  that it connects to the relays the directory lists, which no fixed list
  holds.

- **Handles that reach only Tor**: `net.strict()` refuses every exposure
  on that handle and everything created from it, whatever the session
  allows. A handle gives no way back to its session, so code given only
  this handle cannot get around it. It does not affect the session:
  `Config::strict` applies to the whole session. A handle that refuses
  what the Tor client itself exposes neither starts the client nor uses
  it, even if another handle has started it: on a session given a
  transport's program, that program and the loopback address it is
  reached on; on a session with a bridge at a private address, that
  address; and on a private Tor network always, for a handle that refuses
  loopback or the local network. Every call that needs Tor then fails with
  the refusal, because Tor itself would go that way.

- **Circuit control per handle**, all optional: `net.isolated(isolation)`
  keeps a task's streams and lookups on circuits for its own key instead
  of the per-host ones, and never on the circuits the crate keeps for a
  host, whatever the key; a key longer than 255 bytes is held as its
  digest. `net.fresh()` gives every connection and lookup a circuit of
  its own, at the cost of building one each time, and of waiting for it when
  none is ready.
  `net.with_ip_version(IpVersion::V6)` makes its lookups return only IPv6
  addresses, dropping any other answer, and its connections by name go
  to an exit relay that reaches IPv6 and ask it for IPv6 alone. For a name
  left with none, a connection and `lookup_host` fail as for a name with no
  addresses, and `names::lookup` returns an empty list. An address
  written as such is returned as it is. `net.exit_allowing(&ports)`, with
  `net.sharing_exit()` for the later connections, keeps a server's later
  connections on the same exit, for protocols that open connections on
  ports the server announces later. Only connections to an address use
  it: connections to a name take their own path, and without such an
  exit a connection takes the path it otherwise would. More than 64 ports
  are refused.
  `stream.connect_beside(address)` opens a second connection on exactly
  the path an existing stream was opened on, through its exit, and fails
  with `ExitRefused` if that exit refuses the port rather than choosing
  another: FTP's passive data connections are its use.
  `net.keeping_exit()` keeps each host's connections, by name or by
  address, on the exit its first connection used, so a site sees one
  address for a client's requests. A path usually takes new connections
  for ten minutes; a kept one takes a host's connections for as long as
  they come at least once every thirty minutes. If it has closed, the
  next connection keeps a new one; if its exit refuses the port, the
  connection takes its usual path. A name that the address book or the
  hosts file gives a public address is connected to by that address,
  through Tor. It takes the name's own path on a handle without an
  isolation key, and the key's path on one with a key, as a connection to
  that address would. `exit_allowing` and `keeping_exit` treat it as a
  connection to an address, and the stream's `peer_addr` is that
  address. A session keeps paths for at most 256 hosts at once, and lets
  go of the one used longest ago to keep another. Each is a handle like
  any other, used with `TcpStream::connect` and
  `lookup_host`.

- **Writing before the connection is confirmed**:
  `TcpStream::connect_early(&net, addr)` returns a stream through Tor as
  soon as its connection is asked for. What is written at once, such as a
  TLS ClientHello, leaves with the request, which saves about one round
  trip through Tor. `stream.connected()` waits for the outcome, and fails
  as `connect` would have; so does every read and write once a failure is
  known. Data written to a connection that then fails is lost, and the
  program cannot tell how much of it arrived, so write only what is safe
  to send again until the connection is confirmed. Once an exit relay was
  asked, no other address and no other path is tried: it suits a
  destination that answered a moment ago. A connection to an onion
  service or a private address, one to an address (not a name) on a handle
  of `exit_allowing`, and one that sets up the path a handle of
  `keeping_exit` keeps are made before they are returned, as by `connect`,
  with its tries on other paths.

- **A large transfer beside short exchanges**: connections to one host may
  share a path through Tor, and a large transfer on it holds the others up.
  Give the transfer a handle of its own, such as `net.isolated("downloads")`,
  and it takes another path. Both still share this machine's network and its
  connection to the first relay, so the others are held up less, not left
  untouched.

- **Connecting to Tor in advance**: `Session::start()` connects the
  session to the Tor network and waits until connections through it can
  be made, as the first connection through Tor would, so the application
  can report the result before it connects. `Session::blocking_start()`
  does the same for an application without async code.
  `net.observed(..).start()` reports the progress to that handle's
  observer. If the network considers the build out of date as the client
  starts, an `Event::Outdated` reports it; a recommendation made later,
  while it runs, is not reported. A start that is cut short, for example by
  a timeout around it, ends the Tor client's tasks and connections that
  it began, and leaves its working folder for the next start.

- **A private Tor network for testing**: with the `private-network`
  feature, `Config::private_network(authorities)` puts a session on a
  private Tor network instead of the public one, each directory authority
  a `private_network::DirectoryAuthority` created from what C Tor writes
  about it. The client trusts only a consensus signed by those
  authorities, fetches the directory from their relays first, and knows
  none of the public network's; its relays may share an address block,
  as on a single machine. Its Tor state is kept apart from the public
  network's, in a folder named after the application followed by
  `.private-` and the first eight hexadecimal digits of the first
  authority's identity, unless the session keeps nothing
  (`Keep::Nothing`). `purge` and `purge_in` with the application's name
  leave that folder; give them its name with the suffix. No onion key is
  kept: `keep_onion_key` fails there, so the key of a public address is
  never published on a test network. A key the application gives the session
  itself is used as given: give a test network keys made for it, never
  the key of an address the public network knows. Whoever runs the
  authorities chooses every relay and so sees where its clients go: this
  is for testing, as in the lab, and protects only against those outside
  the network.

- **Choosing when a session ends**: `Session::stop` ends the client's
  tasks immediately, along with every stream through Tor, and
  `Session::close` seals the state one last time and reports whether that
  worked, for applications that choose the moment themselves.
  - A connection or lookup through Tor in progress when the client ends,
    and every later call that needs the client, fails with
    `ErrorKind::Stopped` (`io::ErrorKind::NotConnected`), or with
    `ErrorKind::Obsolete` if the network was the reason, or
    `ErrorKind::TorUnreachable` if the client ended for another. So do an
    `accept` on an onion address and a wait in `reachable`; for a
    listener these errors are final.
  - `stop` also ends a start in progress, whose call fails with
    `ErrorKind::Stopped`. A `close` made before that call has returned
    fails with `io::ErrorKind::ResourceBusy`, and the start removes the
    working folder as it fails.
  - `close` takes `&self` and blocks while it seals the state. From async
    code, call it on a thread of its own, as with `std::thread::spawn`.

## Reaching the Tor network

A session connects to the Tor network when it is first needed, or when
`Session::start` is called. By default it uses the relays that the network
lists publicly. Where those are blocked, or where using them would be noticed,
it goes through bridges: relays that are not listed. `Config::reach` takes a
`Reach`, which says what the session may try.

### Choosing a `Reach`

| What the application wants | `Reach` | Also needed |
|---|---|---|
| The ordinary case: nothing blocks Tor | `Reach::direct()`, the default | |
| To connect wherever the user is, without settings | `Reach::automatic()` | |
| The user's bridges first, and anything that works after them | `Reach::automatic().prefer(bridges)` | Bridges |
| The user's bridges and nothing else | `Reach::bridges(bridges)`, or `Config::bridge` for each | Bridges |
| A bridge, for a user who has none | `Reach::automatic().without_relays()` | The feature `fetch-bridges`, and the lookup of the service's name, or its address with `Request::at`; or bridges to prefer |
| Never to be seen connecting to a listed relay, or asking for bridges | `Reach::automatic().never_direct()` | Bridges to prefer, or a meek bridge to ask through |
| Automatic, without asking the Tor Project | `Reach::automatic().without_fetching()` | |

Some applications need more than that:

| Application | Also |
|---|---|
| A phone app, or a sandboxed one | On iOS and in a sandboxed session, only the transports built in work. Set `Config::state_folder` and `Config::identity`, so that the way that worked and the bridges are kept |
| One whose users may be at risk | Ask them before the first start, and use `Reach::bridges` or `never_direct`: a failed try of the relays shows whoever watches the network that the user reached for Tor, and so does an open request for bridges |
| One that takes the machine's traffic into a tunnel | `Config::on_relay_socket` and `Config::on_relay_udp_socket`, to keep Tor's connections out of the tunnel, and `Config::bridge_lookup` with `Lookup::by`, to keep the lookups that reaching Tor takes out of it |

```rust,no_run
use underneath::bridge::Bridge;
use underneath::{Config, Reach, Session};

/// The user's bridges if they work, and Tor's relays if not, unless the
/// user wants no one to see a connection to those.
fn reaching(bridges: Vec<Bridge>, hidden: bool) -> std::io::Result<Session> {
    let reach = if hidden {
        Reach::bridges(bridges)
    } else {
        Reach::automatic().prefer(bridges).into()
    };
    Session::new(Config::new("myapp").reach(reach))
}
```

### The order of the ways

| `Reach` | 1st | 2nd | 3rd | 4th |
|---|---|---|---|---|
| `Reach::direct()` | the relays | | | |
| `Reach::bridges([…])` | the bridges | | | |
| `Reach::automatic()` | the relays | kept | fetched | |
| `Reach::automatic().prefer([…])` | the bridges | the relays | kept | fetched |
| `Reach::automatic().without_relays()` | kept | fetched | | |
| `Reach::automatic().without_relays().prefer([…])` | the bridges | kept | fetched | |
| `Reach::automatic().never_direct()` | kept | fetched | | |
| `Reach::automatic().never_direct().prefer([…])` | the bridges | kept | fetched | |

| Way | `Way` | What it is | Passed over |
|---|---|---|---|
| The relays | `Way::Relays` | The relays the network lists, without a bridge | |
| The bridges | `Way::Bridges` | The bridges given. They count as one way: the Tor client goes from one to another by itself | |
| Kept | `Way::Kept` | Bridges the Tor Project gave earlier, in this run or in the state of one before | If there are none the session can use, with `without_fetching`, or without the feature `fetch-bridges` |
| Fetched | `Way::Fetched` | Bridges the Tor Project is asked for now | With `without_fetching`; without the feature `fetch-bridges`; with `never_direct`, unless `fetch_with` gives a meek bridge to ask through; if the session refuses the lookup of the service's name and has no address for it; or if the clock proved wrong. A meek bridge of `fetch_with` that needs no lookup serves in place of that address |

An automatic session that keeps its state begins with the way that worked last,
if it is given the same bridges in the same order as then, and tries the others
in the order of the table. With `without_relays` and `never_direct`, bridges
without a transport are left out of those kept and fetched, since a connection
to one can be recognized as Tor's. They differ in how the Tor Project is asked:
`without_relays` may ask openly, which whoever watches the network can see, and
`never_direct` asks through meek alone.

### How a start goes

| What happens | What the session does |
|---|---|
| A way gets nowhere for 30 seconds | Leaves it for the next |
| A way has not reached the Tor network after five minutes | Leaves it for the next |
| The machine has no network | Ends the start: every way needs one |
| The machine's clock proves wrong | Tries the other ways, but asks for no bridges, since none helps |
| No way is left | Ends the start with `ErrorKind::TorUnreachable`, and with it the connection it was made for |
| The application cuts the start short, as with a timeout | Goes on with the same way at the next call. Give each call at least ten seconds: shorter ones, made far apart, never get beyond the first way. If bridges were being fetched and the next call comes five minutes later or more, it begins with the first way |

The session does not start again by itself: the next call does, from the first
way. A session that had started and lost its way does so by itself, if it listens
on an onion address or has reported `Event::Offline`. It tries again after 30
seconds, and then less and less often, down to every ten minutes.

If a kept or fetched bridge answers and no connection to Tor comes of it, the
next one of them that works is used. The way is left once none does.

| Step | Takes at most |
|---|---|
| A way that gets nowhere | 30 seconds |
| A way in all | 5 minutes, and for kept and fetched bridges 5 more, to find those that work |
| A fetched or kept bridge that is tried in a start | 20 seconds, or 40 if its transport is not built in |
| A request for bridges | 30 seconds for each meek bridge to ask through, and 30 openly |
| `Session::check_bridge` | 45 seconds once it begins: four run at a time, and others wait |
| The lookup of a bridge's server | 8 seconds, or 2 if the session still remembers where the system's resolver found it |

A running session looks every ten seconds whether its connections bring
anything. One that is idle makes none while its relay answers, and is never
taken for one that fails:

| Connections are tried and bring nothing | What the session does |
|---|---|
| For 30 seconds | Reports `Event::Offline` |
| Not even to the relays used before, once one goes silent | Reports `Event::Offline` at once, at the next look |
| For three minutes | Goes another way, if it is automatic and has one |

These events report how it goes:

| Event | When |
|---|---|
| `Event::Trying` | A way is begun |
| `Event::NotReached` | A way was left, with a `Blockage` that says why |
| `Event::Ready` | Connections can be made, by the way it names, which `Session::way` returns too. Only an automatic session has connected by then for certain: another that starts from a kept state is ready before. To know that a bridge works, use `check_bridge` |
| `Event::Offline` | A session that had started lost the Tor network |
| `Event::Online` | It has it again, by the same way or, after another `Event::Ready`, by another |

What to show the user:

| Event or error | Show | Offer |
|---|---|---|
| `Event::Starting`, `Event::Trying` | "Connecting", and for `Way::Fetched` "Looking for a bridge" | To cancel |
| `Event::NotReached` | Nothing yet: keep its `why` | |
| `Event::Ready` | "Connected", and by its `way` whether through a bridge | |
| `ErrorKind::TorUnreachable` | What the last `why` means | To try again, or to enter a bridge |
| `Event::Offline` | "Connection lost", until `Event::Online` | |
| `ErrorKind::WayChanged` | Nothing | Nothing: make the call again |

| `Blockage` | What it means | What helps |
|---|---|---|
| `NoNetwork` | The machine has no network | Connect it to one |
| `Filtered` | Connections are made and fail as they start: the network seems to block Tor | Bridges. Check the clock too: a wrong one often shows as this at first |
| `TorUnreachable` | No connection is made, the way is too slow, or none of the bridges the Tor Project gave works | Bridges, or another network |
| `ClockSkewed` | The machine's clock is too far off | Set the clock |
| `NoRelayList` | The list of relays cannot be had | Try later, or by another way |
| `ServerNotFound` | The name of a bridge's server, or of the service that gives bridges, could not be looked up, and the session has no address from before | The resolver, if it is the application's; or the address, with `Bridge::with_addr` or `Request::at` |

### Changing the way while the session runs

`Session::set_reach` says anew how Tor is reached, such as when the user enters
a bridge.

| When | What happens |
|---|---|
| The session has not started | Nothing yet: its start will go by the new `Reach` |
| A start is under way | It goes over to the new `Reach`, and the call returns at once: the call that starts the session says how it went |
| The way in use is among those allowed, with the same bridges in the same order if it goes by those given | Nothing changes, and the call returns at once |
| The session cannot use the new `Reach`, such as one without a way | The call fails with `ErrorKind::InvalidConfig`, and nothing changes |
| It is not | The Tor client ends, and another starts by a way that is allowed. The call returns once it has started, or fails as `Session::start` does. The change goes on if the call is cut short |
| The way in use has carried nothing for three minutes while connections were tried | An automatic session goes by itself to another way, or to another of the bridges the Tor Project gave, unless the machine has no network. Any other goes on with the way it has |

Code that is not asynchronous calls `Session::blocking_set_reach`, and in the
same way `blocking_check_bridge` and `blocking_fetch_bridges`.

What becomes of what the session has open:

| | After a change |
|---|---|
| The session, its handles, keys and settings | They stay |
| Connections through Tor | They end with an error, never as if the other end had finished. Only an end that had arrived before the change is still read as one |
| Calls that were waiting | They fail, most of them with `ErrorKind::WayChanged` (`io::ErrorKind::ConnectionReset`): make them again |
| Listeners on onion addresses | They go on accepting, without the clients they had. The address answers once it is published again: `Event::Unreachable`, then `Event::Reachable` |
| Direct connections | They are not affected |

### Bridges

A `Bridge` is parsed from a line of the form Tor gives out. One without a
transport can be recognized as a relay by how it talks. A pluggable transport
gives the connection another form.

| Transport | In a bridge line | Provided by | What the network sees | Tested against, in the lab |
|---|---|---|---|---|
| None | The address first | The crate | Tor's own protocol | C Tor |
| obfs4 | `obfs4` | The crate, feature `obfs4`, on by default | Bytes without a pattern | obfs4proxy, as the bridge's side |
| webtunnel | `webtunnel` | The crate, feature `webtunnel`, on by default | A visit to a website | The Tor Project's server |
| meek | `meek_lite` | The crate, feature `meek`, on by default | A visit to a large website, whose servers pass it on | The Tor Project's server |
| dnstt | `dnstt` | The crate, feature `dnstt`, on by default | Questions to a DNS resolver, encrypted with `doh` and `dot` | dnstt's own server, behind resolvers of the lab's |
| snowflake | `snowflake` | The crate, feature `snowflake`, on by default | A call between browsers, and a visit to a website before it | Its own broker, volunteer and server; and its own client as a program |
| conjure | `conjure` | A program: its own client | | Not tested |
| Any other pluggable transport | The name it has | A program: its own client | | obfs4proxy, as the client's side |

What the difference means to an application:

| | Built in | A program |
|---|---|---|
| To ship | Nothing | The program, given with `Config::transport` |
| Strict mode | Works | Refused, as `Exposure::Transport` |
| Sandboxed session | Works | Refused by `Session::new` |
| `Config::on_relay_socket`, and `Config::on_relay_udp_socket` for datagrams | Set up its connections | Do not reach them |
| `Config::bridge_lookup` | Binds it | Does not |
| `Session::check_bridge` | Tries it | Tries it, through the program |
| At the end of the session | Ends with it | May run on, as `Transport` says |

What the network sees of each, and what can still give it away, is under
[Limitations](#limitations). The crate ships no program and no list of bridges.
A `Bridge`'s debug output shows only its transport's name, and it has no
`Display`: `Bridge::line` returns the secret line, for an application that
writes it back to where it keeps it.

```rust,no_run
use underneath::bridge::{Bridge, Transport};
use underneath::{Config, Session};

fn bridged() -> Result<Session, Box<dyn std::error::Error>> {
    let bridge: Bridge = "obfs4 192.0.2.7:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
                          iat-mode=0 \
                          cert=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNA"
        .parse()?;
    Ok(Session::new(Config::new("myapp").bridge(bridge))?)
}

fn like_a_website() -> Result<Session, Box<dyn std::error::Error>> {
    let bridge: Bridge = "webtunnel [2001:db8::1]:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
                          url=https://example.com/path"
        .parse()?;
    Ok(Session::new(Config::new("myapp").bridge(bridge))?)
}

fn through_a_program() -> Result<Session, Box<dyn std::error::Error>> {
    let bridge: Bridge = "conjure 192.0.2.3:80 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
                          url=https://example.com/path"
        .parse()?;
    let conjure = Transport::new("/usr/bin/conjure-client", ["conjure"])?;
    Ok(Session::new(Config::new("myapp").bridge(bridge).transport(conjure))?)
}
```

#### The transports built in

| | obfs4 | webtunnel | meek | dnstt | snowflake |
|---|---|---|---|---|---|
| The line must have | `cert`, `iat-mode` | `url`, which is `https` | `url`, which is `https` | `pubkey`, `domain`, and one or more of `doh`, `dot` and `udp` | `url`, which is `https`, or `sqsqueue` |
| It may have | | `servername`, `cert` | `front`, `cert` | `cert` | What [its own section](#snowflake-and-its-volunteers) lists |
| Has no effect | | | `utls`, which has other clients imitate a browser's TLS | The same | `utls-imitate`, and what begins with `covertdtls-` |
| The placeholder for an address | None: the line has the bridge's own | In `2001:db8::/32` | In `192.0.2.0/24` or `2001:db8::/32` | The same as meek's | The same as meek's |
| The name looked up for a placeholder | | That of the `url` | The `front`, or else that of the `url` | That of each resolver, as it is asked | That of the website that leads to the broker, and those of the STUN servers |
| The name the connection shows | None | The `servername`, or else that of the `url` | The `front`, or else that of the `url` | The resolver's, and with `udp` the `domain` | The website's, unless the line has `utls-nosni=true` |
| Use it | Where the network lets unknown protocols through | Where only the web gets through | Where the web gets through only to large sites: its operator pays for each byte, and may limit the speed | Where nothing gets out but names being looked up: it is slow | Where bridges are found and blocked, and datagrams get through: its speed is that of a volunteer |

A line that lacks what it must have fails in `Session::new`, as does one whose
parameters are longer than 510 bytes together, for a transport built in. A
session takes up to 256 bridges and 16 transports.

#### dnstt and its resolvers

dnstt carries Tor in questions to a DNS resolver, which passes them on to the
bridge's server as it does for any domain. The line names the resolver, and any
resolver that answers for the whole Internet will do:

| In the line | The resolver is asked | Written as |
|---|---|---|
| `doh` | Over HTTPS, by HTTP/2 or HTTP/1.1 as it prefers | Its address: `https://dns.example/dns-query` |
| `dot` | Over TLS | A host, with a port if it is not 853: `dns.example` |
| `udp` | In datagrams that anyone on the way can read | A host, with a port if it is not 53: `192.0.2.53` |

- **Another resolver.** Where the one in the line is blocked, write another in
  its place, and give the bridge the placeholder `192.0.2.4:80` for its address.
  `pubkey` and `domain` are the bridge's, and stay.
- **Several.** Each of the three takes a list with commas in between, up to eight
  resolvers together, and a line can have all three. They are tried in the order
  `doh`, `dot`, `udp`. When one fails, refuses or stays silent, the next is
  asked, and the connection through Tor goes on.
- **`cert`** is the hash of a certificate, as in a webtunnel line, for a resolver
  of one's own that has none from the web's authorities. It goes for every
  resolver of the line.
- An address that is no placeholder is that of the first resolver, which is
  then not looked up.

```text
dnstt 192.0.2.4:80 4352E58420E68F5E40BF7C74FADDCCD9D1349413 doh=https://dns.example/dns-query,https://other.example/dns-query dot=dns.example pubkey=<64 hexadecimal digits> domain=t.example.com
```

`Session::reconnect` leaves a connection by `udp` as it is.

#### snowflake and its volunteers

snowflake carries Tor through the machines of volunteers, most of them people who
keep a web page or a browser's extension open. There are many and they change, so
no address of a bridge can be blocked. The session asks a broker for a volunteer,
reaches it by datagrams as browsers reach each other in a call, and the volunteer
passes on what comes to the bridge. It cannot read what it carries.

A line as Tor gives it out needs no change. These are the parameters:

| In the line | What it does | Without it |
|---|---|---|
| `url` | The broker, over HTTPS | Needed, unless there is `sqsqueue` |
| `fronts`, or `front` for one | Up to sixteen websites, with commas in between, any of which leads to the broker. One is picked at random, and the next is tried when it fails | The broker is connected to under its own name |
| `ampcache` | A cache of AMP pages through which the broker is asked, with or without `fronts` | The broker is asked by itself |
| `sqsqueue`, `sqscreds` | A queue of Amazon's SQS through which it is asked, and the credentials to use it with | |
| `ice` | Up to 32 STUN servers, with commas in between, which tell the machine how it is seen from outside. About half of them are picked at random and asked | Only volunteers that can be reached without that can be used |
| `max` | How many volunteers are kept at a time, up to 8: one carries the connection, and the others stand by | One |
| `fingerprint` | The bridge the volunteer passes the connection on to | The Tor Project's first |
| `utls-nosni` | With `true`, no website's name is shown | It is shown |
| `cert` | The hash of a certificate, as in a webtunnel line, for a website of one's own | An authority of the web vouches for it |

- **A volunteer that goes** is replaced, and the connection through Tor goes on. A
  volunteer that answers nothing for three seconds is taken for gone. With `max`
  above one the next is ready.
- **The network has to let datagrams through** to addresses and ports that are not
  known beforehand. Where it does not, `check_bridge` fails at `Stage::Transport`.
- `Session::reconnect` leaves such a connection as it is.

#### Looking up a bridge's server

A placeholder leads to a server by its name, so the name is looked up. That is
done outside Tor, since there is no way through it yet, and
`Config::bridge_lookup` says who does it:

| `bridge::Lookup` | Who is asked | Use it |
|---|---|---|
| `Lookup::system()`, the default | The system's resolver, by the system's own ways, which `Config::on_relay_socket` does not set up. A question under way can outlast the session by some seconds | In an ordinary application |
| `Lookup::by(resolver)` | The application's own resolver. The system's is never asked, even if it fails | In an application with a name server of its own choosing, or where the system's resolver is of no use to it, as in a VPN that answers the system's lookups itself |
| `Lookup::refused()` | Nobody. `Session::new` and `check_bridge` fail for a bridge that needs a lookup, and say so | Where no such lookup may be seen |

Only these names are looked up in this way, whichever is chosen:

| Name | Looked up | Unless |
|---|---|---|
| The server of a webtunnel or meek bridge whose line has a placeholder | When the bridge is connected to or tried | The bridge has its server's address: `bridge.with_addr(addr)?`, with the port of the `url`, 443 if it has none |
| A resolver of a dnstt bridge | When it is asked | The line has its address in place of its name; or, for the first one, `bridge.with_addr(addr)?` with its port |
| The websites and STUN servers in a snowflake bridge's line | When a volunteer is looked for | The line has the addresses of STUN servers in place of their names, and `bridge.with_addr(addr)?` gives that of the first website |
| `bridges.torproject.org`, the service that gives bridges | When it is asked openly | The request has its address: `Request::at` |
| A name the application connects to or looks up | **Never.** It goes to an exit relay, through Tor | |

A session remembers the addresses the system's resolver last gave, in memory
alone, for when the resolver stops working while the server can still be
reached:

| | `Lookup::system()` | `Lookup::by(resolver)` |
|---|---|---|
| Asked | Each time the server is connected to | Each time |
| If the lookup fails | The addresses last found in this session are used, if there are any | The lookup fails |
| If it is slow | They are used after two seconds. The lookup goes on, and what it finds is used the next time | It has its eight seconds |
| Remembered | Until the session ends, a lookup finds others, or 512 later ones take its place | Nothing: a resolver that wants a cache keeps its own |

What a resolver of the application's returns is held to the same as the
system's answer:

| | |
|---|---|
| Is given | The name alone, without a final dot |
| Returns | IPv4 and IPv6 addresses, in the order to try them, or an error |
| Counted | Public addresses, the first four. One on the machine, on its network or in a block reserved for another use, such as 198.18.0.0/15 for testing networks, leads nowhere |
| Has | Eight seconds, and then its future is dropped |
| Runs | With a Tokio runtime entered. It must not block |
| If it fails or panics | The lookup fails, and nothing else does |
| Strict mode | Changes nothing: it is part of reaching Tor, and no exposure |

```rust,no_run
use std::net::IpAddr;

use underneath::bridge::Lookup;
use underneath::{Config, Reach, Session};

/// Asks the application's own name server.
async fn ask_our_server(name: &str) -> std::io::Result<Vec<IpAddr>> {
    todo!("ask it for the addresses of {name}")
}

fn with_our_resolver() -> std::io::Result<Session> {
    let lookup = Lookup::by(|name| async move { ask_our_server(&name).await });
    Session::new(Config::new("myapp").reach(Reach::automatic()).bridge_lookup(lookup))
}
```

Give the server's address instead where the resolver's answers are blocked or
false, and for a server on the local network, which no lookup leads to.

#### Transports that are programs

`Config::transport(Transport::new("/usr/bin/conjure-client", ["conjure"])?)` serves
the bridges whose lines name `conjure`. The Tor client starts the program, by
that absolute path, when such a bridge is needed. A program given for a
transport that is built in is used in its place. `Transport::arg` and
`Transport::args` add to its command line.

| The program must | Or else |
|---|---|
| Exist, and be a file that only the user or the administrator can change, as must every folder above it. A folder its group can write to, as `/usr/local/bin` is on some systems, is refused | The session does not start, and `check_bridge` fails |
| Have loopback and `Exposure::Transport` admitted, since the client talks to it there | `Session::new` fails |

A bridge at a loopback or local network address, and the loopback address a
transport's program reports for itself, are reached directly, so they are
`Exposure::Loopback` or `Exposure::LocalNetwork`, and `Session::new` fails if
the gate refuses them. A bridge the client connects to is reported the first
time for each address. One that a program connects to is reported as the client
starts, since the gate cannot see the program's connections.

### Fetching bridges

The Tor Project has a service that knows which bridges work in which country. An
automatic session asks it by itself, and `Session::fetch_bridges` returns what
it gives, for an application to show or use. Both need the feature
`fetch-bridges`, which is on by default.

**The program has one list of these bridges, good for an hour.** Bridges are
few, a censor who collects them blocks them, and the service gives a network the
same ones for a day or so, so to ask sooner gains nothing.

| | Is the service asked? | The bridges come from |
|---|---|---|
| The first `fetch_bridges` | Yes, once | The answer |
| A later one within the hour, in any session, whatever the `Request` says | No | The program's list |
| One after an automatic session has asked by itself | No | The program's list |
| One after an hour, or after the program was started again | Yes, once | The answer |
| One for which the list has no bridge it could use | Yes, once | The answer |
| One after a call that failed, or that returned none | Yes, once | The answer |
| An automatic session, while another way works | No | |
| An automatic session, once every other way has failed | Yes, once in a start, even within the hour, and once more for the defaults if there is nothing for the country | The answer |
| Any of these, once the program has used its allowance up | No | The program's list, however old, or what the session has kept |

The allowance is 10 answers, and one more every five minutes, for all sessions
of the program together. No ordinary use comes near it. A request that was not
answered is not counted, so an application can try again on a network that
blocks the service. List and allowance are in memory alone. A service of the
application's own, on a private network, has no allowance.

The bridges come in the order to try them in: one of each of the service's lists
in turn, and in each round those whose transport is built in first. An automatic
session tries up to four at a time until one works. Those the session could not
use are left out, as is a line without a fingerprint, which the service gives
for a meek bridge in some countries. Most of the bridges were given to this
network alone: don't write them to a log or send them anywhere.

A `bridge::Request` says what to ask, in `fetch_bridges` and in
`Automatic::fetch_with`:

| `Request` | What it does | Use it |
|---|---|---|
| `new()` | Asks for what works in the country the request comes from | By default |
| `country("de")` | Asks for another country | If the user names one, or is behind a VPN |
| `defaults()` | Asks for what the service gives where it has no advice. An automatic session does so by itself | After `NoneForCountry` or `CountryUnknown` |
| `at(addr)` | Connects to the service there, and looks no name up | With `Lookup::refused` |
| `by_meek(bridge)` | Asks through a meek bridge that leads to the service. Call it for several: the first that works is used, and the service is asked openly only if none does | Where the service is blocked, or the request is to be hidden |
| `never_direct()` | Never asks openly, and returns no bridge without a transport. A session with `Reach::automatic().never_direct()` makes every request so. One with `without_relays()` may ask openly, and returns no bridge without a transport either | With `by_meek`, where an open request is dangerous |

The crate has no meek bridge to ask through: the application has it from whoever
runs it.

What `fetch_bridges` returns when it has no bridges is an empty list, or
`ErrorKind::NoBridges` with a reason:

| Returned | What it means | What helps |
|---|---|---|
| An empty list | The country needs no bridge as far as the service knows | The relays, or `defaults()` |
| `Unreachable` | The service was not reached | `by_meek`, or a bridge from the user |
| `Refused` | It refused the request, or something else answered | Try later |
| `NoneForCountry` | It has nothing for the country that the session could use | `defaults()` |
| `CountryUnknown` | It cannot tell the country | `country(…)`, which the user names, or `defaults()` |
| `TooOften` | The allowance is used up, and the program has no list | Wait: one more request every five minutes |

To use what it returns, give the whole list to the session, whose Tor client goes
from one bridge to another by itself, or find one that works first, with
`first_that_works` of the next section:

```rust,no_run
use underneath::bridge::Request;
use underneath::{Reach, Session};

/// Has the session use the bridges the Tor Project gives. Returns whether
/// there were any.
async fn by_fetched_bridges(session: &Session) -> std::io::Result<bool> {
    let bridges = session.fetch_bridges(&Request::new()).await?;
    if bridges.is_empty() {
        return Ok(false);
    }
    session.set_reach(Reach::bridges(bridges)).await?;
    Ok(true)
}
```

### Trying a bridge

`session.check_bridge(&bridge).await` connects to a bridge as the session would,
shakes hands with it, closes the connection, and returns how long that took. The
bridge need not be one the session is given, and the Tor client is neither
started nor affected. If it does not work, `ErrorKind::Bridge` says how far it
came:

| `Stage` | What failed | The likely cause |
|---|---|---|
| `Connection` | The connection to the address, or the lookup of the server's name | The bridge is gone or blocked, or there is no network |
| `Transport` | The transport's handshake, or anything before Tor's with a program | A wrong line, a wrong clock, or something on the way interferes |
| `Handshake` | Tor's handshake | What answered is no Tor relay, or the clock is far ahead |
| `Identity` | The relay's identity | The fingerprint in the line is another relay's |

Whoever watches the machine's network sees each bridge tried, and many at once
can stand out to a censor, so try only those the user means to use. A session
tries at most four at a time. An application with a list starts a trial for each
and takes the first that works:

```rust,no_run
use underneath::Session;
use underneath::bridge::Bridge;

/// Returns the first of `bridges` that works. The trials still under
/// way then end.
async fn first_that_works(session: &Session, bridges: Vec<Bridge>) -> Option<Bridge> {
    let mut trials = tokio::task::JoinSet::new();
    for bridge in bridges {
        let session = session.clone();
        trials.spawn(async move {
            session.check_bridge(&bridge).await.ok().map(|_| bridge)
        });
    }
    while let Some(tried) = trials.join_next().await {
        if let Ok(Some(bridge)) = tried {
            return Some(bridge);
        }
    }
    None
}
```

## Tor's own features

Nothing in this section is needed to use the network. Each feature is
optional, for a program that wants more of Tor than private connections.

- **Listening on onion addresses like any other address**: keys
  generated in memory, kept between runs or read from C Tor's files,
  clients admitted by their keys, and a listener that reports when it is
  reachable.

- **Client authorization keys from Tor's files or from memory**: a
  `ClientOnionAuthDir` read the way C Tor reads it, a single file, the
  key's text, or its raw bytes, given when the session starts or added
  and removed while it runs. Keys are held in memory only and overwritten
  when dropped. A key is read only from a regular file of at most 4096
  bytes, and a folder with more than 16384 entries is not read.

- **Onion addresses defended against floods**:
  `key.with_defences(Defences::new().with_introduction_rate(25, 200).with_introduction_points(5))`
  asks the introduction points to pass on at most that many clients per
  second, and uses more of them, as Tor's onion services do. With the
  `proof-of-work` feature, `.with_proof_of_work()` asks clients for a
  proof of work under load and serves first those that did more of it; a
  client that brings none is still served when nothing else is waiting.
  Anything not set uses the Tor client's default. Defences describe how
  an address is run, not its key, and are not kept with it.

- **Paths separated by host**: on a handle without an isolation key, the
  connections to each host go through the Tor network on paths of their
  own (circuits), so an exit relay cannot tell from the circuit that
  traffic to two hosts comes from one client. On a handle with a key, the
  hosts it reaches share that key's circuits. Two circuits may still pass
  through the same relays. After `Session::renew_circuits`, no circuit a
  stream has used, the kept ones included, is used again: later
  connections go on other circuits, which may use the same relays as
  before. A circuit the client built ahead of need, which no stream has
  used, may still carry one. Streams already open keep theirs.

### Onion addresses

An onion address works like any other address: you connect to one, and
a listener listens on one, through Tor.

```rust,no_run
use underneath::io::{self, AsyncWriteExt};
use underneath::net::TcpListener;
use underneath::onion::OnionKey;
use underneath::{Config, Session};

async fn serve() -> io::Result<()> {
    let session = Session::new(Config::new("myapp"))?;
    let net = session.net();

    // An onion address of this session's own, its key held in memory.
    let key = OnionKey::generate()?;
    let addr = key.onion_addr(80);
    session.add_onion_key(key)?;

    let listener = TcpListener::bind(&net, &addr).await?;
    listener.reachable().await?;
    println!("reachable at {}", listener.onion_addr()?);
    loop {
        let (mut stream, _) = listener.accept().await?;
        stream.write_all(b"hello\n").await?;
    }
}
```

No port is opened on this machine, and only Tor reaches the address.
Several ports on one address are several listeners. An incoming stream
has no address: `accept` returns the unspecified address, and the
stream's `peer_addr` fails. A listener holds up to 64 streams waiting to
be accepted (its backlog). A stream beyond those, or to a port with no
listener, is refused by closing the client's circuit. Both cases get the
same answer, which tells a client the least and costs a client probing
ports a circuit per attempt. Several tasks may wait in `accept` on one
listener. The listener accepts streams immediately, but clients can find
the address only once its descriptor has reached the Tor network, which
takes from seconds to several minutes after the first listener is bound.
`reachable()` waits until the first client reaches the address or a
whole round of uploads of the descriptor has finished, whichever comes
first, and `Event::Reachable` reports it. A failed upload is tried again
meanwhile. It returns `ErrorKind::NotPublished` once Tor has given up
publishing the address, which `Event::Unreachable` reports too. A later
call then returns the same error at once: to try again, drop every
listener on the address and bind it anew.

Code that keys on the peer address, such as a rate limiter, an access log
or a session store, has nothing to key on there. A listener can report
each client's circuit in its place: with `set_circuit_addresses(true)`,
`accept` and the stream's `peer_addr` return an address in `100::/64`,
the block reserved for traffic to be discarded, which is the same for
every stream a client opens on one circuit. Every stream also has
`onion_circuit()`, the circuit as a value of its own. The value is
random, made when the client arrives: it says nothing about the client,
nothing links two circuits, and a later run practically never makes it
again. It identifies a circuit, not a person, since one client can open
many, so limiting by it slows a client but cannot bound one. It is off by
default, because an access log would then record a value that links one
client's requests, which the operator of an onion address may not want.
The address is RFC 6666's discard-only block, which nothing routes, with
port 0; the gate's `Zone` puts it in `Zone::Tor`. It is not loopback, and
not a unique local address, as C Tor's similar `fc00:dead:beef:4dad::/64`
is. Some checks, such as Python's `ipaddress`, count it as private, so
code that trusts private addresses may trust a client by it: grant no
trust by peer address on such a listener.

An address made with `OnionKey::generate` lasts as long as its key. To
keep an address from run to run, keep its key under a label the
application chooses:

```rust,no_run
use underneath::onion::OnionKey;
use underneath::{Config, Session};

fn web(session: &Session) -> std::io::Result<OnionKey> {
    // Made the first time, the same key every run after; given to the
    // session, so that a listener can be bound to its address.
    let key = session.keep_onion_key("web")?;
    session.add_onion_key(key.clone())?;
    Ok(key)
}
```

A kept key is sealed next to the Tor state, as described in
[STATE.md](STATE.md), and never expires; `wipe_onion_key` and
`purge` wipe it. If a file of kept keys exists but cannot be read or
opened, that is an error: no new key is made in its place, and nothing is
written over it. The file lives in the user's cache folder, or the folder
`Config::state_folder` names, and is sealed under a key derived from the
user and the machine, or from the identity the application gives
(`Config::identity`). A cleaner that empties that folder or a backup
that leaves it out loses the key, and the address with it, for good; so
does, with the detected identity, a reinstalled system or a changed user
name. For
an address that must last, write the key out with
`OnionKey::write_service_dir` in C Tor's `HiddenServiceDir` layout, store
it somewhere safe, and read it back with `OnionKey::read_service_dir`; or
keep its 64 bytes in a store of the application's own, such as a keychain,
with `OnionKey::to_expanded`, and make the key again with
`OnionKey::from_expanded`. The bytes are a copy the key no longer looks
after: clear them once they are stored.
Only the secret is kept: the clients an address admits and its defences
are the application's to keep and to give the key on each run, for
example with `ClientPublicKey::write_file` and `ClientPublicKey::read_dir`.

An address can admit only the clients it names: only they can read its
descriptor, which says how to reach it, so nobody else can find it. That
decides who can discover the address, not who may use it, as the next
paragraphs explain. Give the key its clients' public keys, read from C
Tor's `authorized_clients` folder or issued by the application:

```rust,no_run
use underneath::Session;
use underneath::onion::{ClientKey, OnionKey};

fn admit(session: &Session, key: OnionKey) -> std::io::Result<()> {
    // A key for a client, which the application hands to it. Its public
    // half is what the address admits.
    let client = ClientKey::generate(key.address())?;
    client.write_file("/home/me/for-alice.auth_private")?;
    session.add_onion_key(key.with_client(client.public_key()))?;
    Ok(())
}
```

`OnionKey::with_client` and `with_clients` add to the clients a key
admits; `without_clients` drops them, so
`key.without_clients().with_clients(admitted)` admits exactly those
given. `Session::set_onion_clients` replaces the clients an address
admits while it is listened on, and `Session::onion_clients` reads them.
The address does not go away: a new descriptor is published for the new
clients, at most once a minute, its introduction points stay, and the
connections already made to it continue. An address admits at most
`onion::MAX_CLIENTS` clients, 160, because a descriptor holds a copy of
what it tells its clients for each of them and the Tor network limits its
size.

`Session::is_onion_listened` says whether an address still runs with a
listener on it. Once it returns `false`, a key given again with
`Session::add_onion_key` takes effect at the next bind.

`Session::set_onion_published(address, false)` keeps an address running
without publishing its descriptor: its introduction points stay up, its
listeners keep accepting, and the connections already made continue, but
the Tor client uploads no descriptor until `true` is given again. A
descriptor already uploaded cannot be withdrawn and stays valid until it
expires, within three hours. Meanwhile `TcpListener::reachable` waits, and
the address is reported with `Event::Unreachable`, then `Event::Reachable`
once it is published again.

The clients an address admits decide who can discover it, not who may use
it. A client whose key is removed can no longer read a new descriptor, but
it may still reach the address for as long as it holds what it learned
before: a descriptor stays valid for up to three hours, and its
introduction points serve the address until they are replaced. An
application that must turn such a client away does so in its own
protocol.

`TcpStream::connect(&net, "xyz….onion:80")` reaches an onion address like
any host. If the service does not answer within twenty seconds, the client
asks it again beside the first attempt, on circuits of its own, up to
three times in all, and uses the first connection made. The first attempt
can go on for many minutes, so set a time limit of your own. For a service that requires client authorization,
supply its key:

```rust,no_run
use underneath::onion::ClientKey;
use underneath::{Config, Session};

fn session() -> Result<Session, Box<dyn std::error::Error>> {
    // Every key in a folder, as C Tor's ClientOnionAuthDir holds them.
    let keys = ClientKey::read_dir("/home/me/.tor/onion-auth")?;
    let session = Session::new(Config::new("myapp").client_keys(keys))?;

    // Or one key, from memory, for part of the session only. A key the
    // application made with ClientKey::generate gives its secret back
    // with ClientKey::to_bytes, for such a store.
    let mut secret = [0u8; 32]; // from the application's own store
    let key = ClientKey::from_bytes("xyz….onion", &mut secret)?;
    session.add_client_key(key)?;
    Ok(session)
}
```

A key for part of the session can also be given to a handle alone:
`net.with_client_key(key)` holds it in the client only while a
connection to its service through that handle is being made, and takes
it out after the last. The client holds one key per service, so another
key in use meanwhile fails the connection with
`ErrorKind::OnionKeyInUse`. An address that admits named clients pads
the client entries of its descriptor to the next multiple of 16, or to
the count `OnionKey::with_client_padding` sets, so the descriptor does
not show how many clients it admits.

An application that computes a service's ed25519 public key itself,
without its secret key, gets the address from `onion::address_of_public_key`,
or an `OnionAddr` to connect to from `OnionAddr::from_public_key`. Both
refuse 32 bytes that are not a public key.

## Long-running processes

A session suits a service that runs for months as well as a tool that
runs for a second, with nothing extra to call:

- **An application that the system suspends, or whose network changes,
  can say so.** `session.suspend()` puts the client to sleep while the
  application cannot use the network, such as an app sent to the
  background on a phone: the Tor client's background work stops, and the
  next connection wakes it, as `session.resume()` does. The session
  still looks at the client every ten seconds, and an onion address it
  listens on keeps its own work going. `session.network_changed()` puts
  new streams on circuits apart from those used over the old network, so
  they do not wait on paths that may be gone, and wakes the client.
  Nothing needs them: a client that is never told finds out as
  connections fail.

  `session.reconnect().await` goes further, for an application that wants
  its traffic to follow the machine's network while the old one still
  works, such as a laptop back on a cable while its Wi-Fi stays up. The
  Tor client otherwise keeps a connection to a relay for as long as it
  works. The call tries a new connection to each relay the client is
  connected to and, where that succeeds, closes the old one: every stream
  on it ends with an error, and the client connects again, to a guard of
  the set it already has. Where it fails, the old connection stays in use and the call
  returns the error. Underneath does not watch the machine's network and
  never reconnects by itself, so the application decides when its
  streams can be cut.

- **The state is sealed while the client runs**: shortly after it can
  build circuits, after each consensus it receives, and within ten
  minutes of a change to its guards, but never when nothing has changed.
  A process that is killed or crashes starts warm next time from the last
  seal that worked, losing at most the minutes since then. One killed
  before its first seal has nothing new to start from, and a seal whose
  directory could not be pruned leaves the directory out. The directory is
  read from a copy that SQLite makes of the client's database, which is
  itself never modified.
  [STATE.md](STATE.md) has the details.

- **When the network leaves the build behind, Tor stops, not the
  process.** The Tor network can start requiring features an old release
  lacks, and a Tor client would then exit the process. Underneath runs
  the client's tasks and timers on a runtime of its own, never on the
  application's. It reads the network's requirements from the client's
  directory itself, keeps the client from exiting, shuts it down, seals
  the state and reports `Event::Obsolete` with what is missing. From then
  on every connection through Tor fails with `ErrorKind::Obsolete`, and
  the application keeps running so it can report this in its own words;
  direct connections keep working. A session whose kept directory
  already has the requirement fails to start with the same error kind,
  and no event is sent: the failure itself reports it. Earlier, while
  the network only recommends what the build lacks, `Event::Outdated`
  reports it if the recommendation stands as the client starts. One
  thing of the client's remains: the message, of a few lines, that it
  writes to standard error before it would have exited.

- **The working folder is locked** for the life of the session on Unix,
  where its file system can lock a folder, so temporary-folder cleaners that honour a lock, including systemd's,
  skip it. Windows keeps a lock file beside it open, which no cleaner can
  remove while the session runs.

- **Loss and recovery of Tor connectivity are reported.** Once the client
  has started, `Event::Offline` reports that it has been unable to carry
  traffic for thirty seconds, or that neither its relay nor those used before
  answer, with a `Blockage`, and `Event::Online` that it can again, within about
  a second of the first connection that works. The client keeps retrying on its own; streams and lookups
  through Tor wait or fail in the meantime. An automatic session may go
  another way after three minutes:
  [How a start goes](#how-a-start-goes) lists the events and what each
  `Blockage` means.

- **A lost way into the Tor network is found again, by few relays.** Each
  relay that the client connects to learns the address it connects from, so
  it keeps to a few: it prefers six, in order, and uses the first of them that
  work, as many as the Tor network asks clients to. When none does:
  - up to three streams at a time go ahead to find one, and the others wait
    for them;
  - at most three relays new to the client are on trial or have answered
    within the last minute. One that fails makes room for another at once, and
    so does one that the client goes round after an outage, as below, up to
    six in all;
  - while the system reports that there is no network, no stream goes ahead.
    The relays used before are tried in turn, a quarter of a second after each
    failure, so streams go on soon after the network is back.

  None of this holds for bridges, which the application chose, nor for the
  relays a client starts by. A stream that has waited for a minute for others
  to find a relay fails with `ErrorKind::TorUnreachable`.

- **A relay that goes silent is left in about ten seconds.** Neither side
  closes a connection whose packets are lost on the way, and without more it
  would hang for many minutes. The system says what the relay has not
  acknowledged, so nothing is sent to find out. When that lasts five seconds,
  or one second if this machine no longer has the address the connection is
  from, new streams wait, and the relay and up to three others used before are
  tried with a plain connection:

  | What answers | What happens |
  |--------------|--------------|
  | Another relay, but not this one | The connection ends, and this relay is left alone for half a minute. If there may have been no network a moment before, it may have come back too late for this one, so both are tried once more first |
  | This relay, after less than ten seconds | The connection is kept until the system has sent again and three seconds more, or replaced at once if the system would not send within ten seconds. Where the system does not say when it sends, the connection has as long as it was silent, up to ten seconds, and three more |
  | This relay, after an outage of ten seconds or more | New streams enter by a relay the client had no connection to, for a minute, or longer if the client cannot change back then. The connection has up to a minute to go on, and the streams open on it with it |
  | This relay, but this machine's address has changed | The connection is replaced, since nothing reaches it any more |
  | None | The network is gone: the connection is kept for up to a minute, and open streams go on if it comes back |

  A connection is slow to go on after an outage because both ends wait longer
  each time before they send again. Underneath limits that wait to six seconds
  on this end, on Linux 6.15 and later, and cannot limit the relay's. An open
  stream that only receives may therefore get nothing for about as long as the
  outage lasted once the network is back: give a read a timeout if the
  application cannot wait that long. On Windows, Underneath asks the system to go on
  sending for two minutes, since it would otherwise end the connection, and the
  streams open on it, after about twenty seconds. The wait there has no limit
  that Underneath can set, so a stream that sends may take as long too.

  Any relay the client was connected to may be holding back so, without a sign
  of it, so new streams go round all of those, up to five. The one entered by
  instead is the next that the client prefers, and learns this machine's address
  as every entry relay does. With bridges, there may be no other way in, so new
  streams wait, and the connection is replaced if it does not go on within about
  ten seconds.

  A session that has lost its connection so, and has nothing to open, tries
  up to three of the relays used before again every ten seconds, so that it can
  say when it is back. A suspended one does not.

  Streams on a connection that ends fail, as they do when any relay goes away.
  Android and the BSDs do not say what is acknowledged in a form Underneath
  reads, and a transport's own program holds its connection itself; there,
  a silent relay is noticed only when the system gives the connection up.

- **A connection waits for no single path.** By default, each host's
  connections go on paths of their own, called circuits, and one takes a second or more to
  build. So the session builds some before they are needed, and goes round
  those that are slow or fail:

  | What happens | What the session does |
  |---|---|
  | A connection needs a circuit | It takes one built ahead, the fastest to build first, and another is built in its place. Two to ten are kept for ports 80 and 443, by how many were used in the last minute, and one for each of up to four other sets of ports used lately, until an hour after the last connection |
  | A circuit takes half as long again to build as they mostly do, between 750 milliseconds and five seconds | A second is begun beside it. The first to be ready is taken, and the other kept for later |
  | The exit relay does not answer for three times as long as connections mostly take to open, between two and five seconds | The connection is tried on another circuit as well, and the first to answer is used |
  | The exit relay fails, refuses the port, finds no address for the name or cannot reach the server | The connection is tried on another circuit, up to four in all. None is asked for later than ten seconds after the first |
  | The path itself goes away, as all do when the first relay does | The connection is tried on the next one, which is not counted as one of the four, up to eight in all |
  | The server refuses the connection | The call fails at once: another exit relay would not change it |

  Another circuit goes through another exit relay, unless too few allow the
  port. The limits hold for each address that is tried, and a handle of
  `exit_allowing` that finds no exit for all its ports begins again without
  them. A search that finds no circuit at all fails within a minute, and a
  stream that goes ahead to find a relay searches twice.

  A circuit that a connection has used is never given to another isolation
  key's, nor, on a handle without a key, to another host's. A server can see more than one connection
  arrive for one call, of which all but one close at once, as it can with any
  client that tries several addresses. One from `TcpStream::connect_early` is
  not tried again once it was returned, since its data may have been sent, nor is one that has to
  use the exit relay of another. Connections to onion services take circuits
  of their own.

- **How it fares can be read**, as [Metrics](#metrics) describes.

- **Loss of an onion address is reported.** `Event::Unreachable` reports
  that an address being listened on cannot be published, at once, or that
  trouble with its introduction points or uploads has lasted six minutes
  with no client reaching it. A new round of uploads does not count,
  since the last descriptor still stands. `Event::Reachable` reports
  when it is reachable again. Both go to the observer of the handle that
  first listened on it and to the session's.

### Metrics

`Session::metrics` returns a `Metrics`: how the session's connections fare at
that moment, for an application that shows it. It reads what the session knows,
waits for no network and starts nothing, so it can be read every second. The figures come from the traffic
that passes anyway; nothing is sent to measure.

```rust,no_run
use underneath::{Condition, Session};

fn show(session: &Session) {
    let metrics = session.metrics();
    let state = match metrics.condition {
        Condition::Online => "connected",
        Condition::Starting => "connecting",
        Condition::Stalled | Condition::Offline => "connection lost, trying again",
        _ => "not connected",
    };
    println!("{state}: {} bytes received", metrics.bytes_received);
    if let Some(round_trip) = metrics.relay_round_trip {
        println!("the first relay is {} ms away", round_trip.as_millis());
    }
}
```

| Field | What it says | Kind |
|---|---|---|
| `condition` | What the way into the Tor network is like, as below | Now |
| `relay_connections` | How many connections to relays are open. One or two are usual | Now |
| `relay_round_trip` | How long data takes to the first relay and back, as the system measures it. With several connections, that of the newest | Last known |
| `circuits_ready` | Paths built and not used yet, for any port | Now |
| `circuits_building` | Paths being built | Now |
| `circuits_built`, `circuits_failed` | Paths that were built, and that could not be | Total |
| `circuit_build_time` | How long a path takes to build | Median of the last 32 |
| `streams_opened`, `streams_failed` | Connections through an exit relay that opened, and that failed to, one for each address tried. Not lookups, nor a call the application stopped waiting for. One opened early counts as opened once it is returned | Total |
| `streams_retried` | How often another circuit was tried, for a connection or a lookup | Total |
| `stream_open_time` | How long a connection to one address takes to open, with all its tries, once the session has started. Not one that `connect_early` returned before it was confirmed | Median of the last 32 |
| `onion_streams_opened`, `onion_streams_failed` | The same of connections to onion services | Total |
| `onion_streams_retried` | How often an onion service was asked again, having not answered for twenty seconds | Total |
| `onion_stream_open_time` | How long a connection to an onion service takes to open, mostly longer than another | Median of the last 32 |
| `bytes_received`, `bytes_sent` | What came from relays and went to them, with all that Tor itself sends, but not what a bridge's transport adds | Total |

A total counts from the start of the session and never falls, also when the Tor
client is started again: for a rate, take the difference of two readings. A
time is `None` until there is something to go by. `relay_round_trip` is also
`None` while no relay is connected, and stays `None` where the system does not
say, as on Android and the BSDs, and behind a transport's own program. The
circuit figures are of paths to exit relays, not of those to onion services. They
rise in an application that uses onion services alone too, since the session
builds some ahead and replaces them as they age.

| `Condition` | What it means |
|---|---|
| `NotStarted` | The session has not started, or has stopped, or a change of its way failed and nothing tries again until the next connection |
| `Starting` | It is connecting to the Tor network |
| `Online` | It carries traffic, as far as it knows |
| `Stalled` | The relay went silent, and the session is finding out whether it or the network is gone. New connections wait, for a few seconds mostly |
| `Offline` | It cannot carry traffic, and keeps trying |
| `Suspended` | `Session::suspend` put it to sleep |

To be told of a change as it comes, use the events:
`Condition` has no event of its own for `Stalled`, which mostly passes before
a user would notice.

No figure names a server, a relay or an exit relay. Kept over time, they
still show when the application was used and how much it moved, so treat what
you store or send of them as you would a log. For the time and the bytes of
one connection, measure in the application, which holds it.

## Forensic footprint

What a Tor client leaves on a machine can later show that an application
ran, when and how often, to anyone who examines the disk, a backup or a
seized machine. Underneath uses every means the system offers to keep
that trace small, for every application built on it. It reduces the
footprint; it cannot remove it.

Out of the box, the Tor client keeps its files in the user's folders
indefinitely: its guards, its history of circuit build times, and a
directory cache that holds about a week of consensuses and the descriptors
they list, whose dates show, to the hour, when the client was in use. With
Underneath:

- **The Tor client works in memory where the system provides a place for
  it.** Its files are created in a folder belonging to the session,
  private to the user and locked while in use so temporary-folder cleaners
  skip it. The folder is removed when the session ends, or by the next
  session after a crash that looks in the same place. On Linux the folder
  is in memory when the user's runtime folder, `/dev/shm` or `/tmp` is
  memory-backed and has room, unless the application names the folder it
  is made in with `Config::working_folder`.
  Otherwise, and on other systems such as macOS and Windows, it is in the
  system's temporary folder on disk, and the files in it when the session
  ends are overwritten before they are removed, as far as the system allows and
  but for one larger than 64 MiB. A file the client removes
  itself while the session runs is not overwritten: an expired directory
  document, an obsolete state file, or a replay log of an onion service
  that is no longer needed. No RAM disk is created for it, since on macOS
  the system log would record that.

- **One file is kept, holding only what the next start needs**:

  | What | Kept by the session | For the application to store |
  |---|---|---|
  | The guards and the vanguards, and a directory reduced to one consensus and the descriptors it lists, with those that a newer consensus the client was still fetching also lists | Yes | |
  | The way that worked last | By an automatic session | |
  | The bridges the Tor Project gave an automatic session | Yes, until `purge`, even if none has worked. `without_fetching` leaves them unused | |
  | Where the system's resolver found a bridge's server, or the service that gives bridges | No: in memory, until the session ends | |
  | Bridges that `fetch_bridges` returned | No: in memory, for the program's list | Those the user takes, by `Bridge::line`, as a secret |
  | The user's own bridges | No, only a digest of them, beside the way that worked | `Bridge::line`, as a secret |
  | The `Reach` the user chose | No | The choice, for `Config::reach` in each run |

  The history of build times is not kept, nor any other consensus.
  A directory with a table or column that a later release of the Tor
  client adds is not kept at all until it has been reviewed, nor is one
  with a trigger or a view, which the client's has none of. An
  application that keeps onion keys has them in a second file beside it,
  sealed in the same way under a key that does not depend on the week, so
  they never expire.

- **That file reveals as little as possible.** Its contents are sealed,
  its size is padded to a multiple of 64 KiB, and the dates a program can
  set (last access and modification, and on Windows creation, of the file and
  of its folder) are
  set to the start of 2001. Only one hour is left in the directory inside:
  that of the consensus last used. It is sealed under a key derived from
  the user, the machine and the week, so a copy of the file alone opens
  on no other machine with another identifier, nor for another user, and
  it expires on its own after about a month. A system where no source of
  the machine's identity answers gives none to the key, so a copy opens
  on another such system for the same application, user name and user
  id; an application there gives an identity of its own. With one given,
  the key is derived from it, the application and the week alone. A file
  that is discarded or purged is overwritten first, and one replaced by a newer
  one right after. A replaced file of kept onion keys is overwritten only once its
  folder has been flushed to disk, which Windows provides no call for.

- **Nothing is kept at all if the application asks** (`Keep::Nothing`),
  and `purge` wipes what was kept.

The sealing is ChaCha20-Poly1305 under a key derived from the application, the
user, the machine and, for the Tor state, the week. It is obfuscation, with
expiry for that state, not secrecy from someone who can read the user's files:
every input to the key can be read or guessed by any account on the machine. An
identity the application gives, kept as a secret in the platform's key store,
makes it secrecy from anyone without that secret.

A state that cannot be used means a fresh start. It is discarded once
that start has succeeded, which `Event::StateDiscarded` reports. Until
then it is left exactly as it is, and nothing is sealed over it. If a
start from nothing fails too, for example with no route to the Tor
network or a clock that is far off, nothing shows that the state was the
problem, so blocking one start does not cost the guards.
`Event::Ready` says whether the client started from the kept state, in
`from_kept_state`, and how long the start took, in `took`, so an
application can show or test whether its state is being kept.

A session asked to keep its state that cannot do so on this run (with no
folder for it, or a folder that is not private to the user or cannot be
locked) reports `Event::StateNotKept` and reads, writes and wipes
nothing. A machine that nothing identifies is no such reason: the key is
then derived without it. A session that finds a kept state it cannot read
reports the same once its client has started, and seals nothing over it.
[STATE.md](STATE.md) describes what is kept, where, in what
format, and why.

What remains:

- The file's existence, and therefore that the application was used on
  the machine, and its size in multiples of 64 KiB.
- The dates the system sets itself, which no program can change. The time
  of the last metadata change of the file and of its folder shows, to the
  second, when a session last started from the state or sealed it, to
  anyone who can list the folder. On Unix, so does the file's creation time,
  on file systems that record one. The modification time of the user's cache
  folder shows when the state's folder was last created or removed.
- To someone who can read the user's files and derive the key: the week
  the file was written, that one hour, the guards with the dates the
  Tor client keeps for them, and, of an automatic session, the way that
  worked last and the lines of the bridges the Tor Project gave.
- Overwriting a file does not reach every copy the system may have made of
  it, on a solid-state drive, a copy-on-write file system or in swap.

Where no in-memory folder is available, as on macOS and Windows, the
working files are on disk while the session runs, exactly as the Tor
client writes them, including the whole directory cache with its dates.
They are overwritten when the session ends normally. A process that is
killed leaves them there, readable by the user, until the same user runs
the same application again with its working folder in the same place,
whose next session overwrites and removes them as its client starts. If it is killed between reading the kept file and
resetting its dates, the dates stay as the system last set them.

On macOS and Windows the machine identifier is read through the system's
own interface. Only if that gives nothing, and the session is not
sandboxed, is a system program run for it, `/usr/sbin/ioreg` or
`reg.exe`, once per process, with an empty environment (on Windows,
`SystemRoot` alone); this shows up in any record of the machine's
processes. On Windows `reg.exe` is run only if the system folder is
`C:\Windows`. On the BSDs a program may be run in the same way:
`kenv` on FreeBSD and DragonFly where `/etc/hostid` gives nothing, and
`sysctl` on OpenBSD and NetBSD. A source that gives nothing is left out
of the key, and the state is kept all the same. Full-disk encryption
covers what this cannot.

## Testing

The tests check the boundary and the gate offline, through the public
interface, on loopback.

A separate proof runs each scenario through the live Tor network under
`strace` and fails on:

- any connection that is not to a Tor relay or to a private address the
  scenario named, any datagram sent anywhere else, any resolver file or
  socket, and any `io_uring`;
- a socket bound to a public address, to a private address the scenario
  did not name, or to every interface, except for the route probe for
  datagrams, the local ports a scenario assigns to relay connections, and the
  check that this machine still has the address of a silent connection to a
  relay, whose socket neither connects nor listens;
- a listener on anything but the private address it was bound to;
- a second opening of a file of the user database (the first opening of
  each is the Tor client's single lookup of the user and their group at
  startup, which "Limitations" describes);
- a raw, packet or ICMP socket, and any call it cannot parse, such as a
  socket of an unknown family: anything not understood fails the run
  rather than being skipped;
- any program started other than the scenario's own and a transport it
  names, and any connection to where the proxy settings each scenario runs
  with would lead;
- anything a run leaves behind under the scenario's home, cache and
  temporary folders, or new in `/dev/shm`, other than the kept state and
  onion keys of an application the scenario keeps state for, and the
  files the scenario writes itself.

Source checks cover what a trace of one build cannot show. Every call
outside the one permitted module that opens, binds, connects, listens or
receives, under any `cfg`, must be on a reviewed list. So must every
program the crate runs and every environment variable it reads, none of
which may name a proxy, resolver options or a TLS key log file. The same
applies to every such call and every program run in the source of each
dependency, with all features enabled, and to every value a dependency
records for the `metrics` crate, which an application's recorder would
receive.

A lab repeats this on a private Tor network, for what the live network cannot
show the same way to everyone. In a container with no other network, the
distribution's C Tor runs three directory authorities, fourteen exit relays and a
bridge with an obfs4 port and the Tor Project's webtunnel and meek servers
behind a web server, alongside a destination for the exits, a stand-in for the
service that gives bridges, a resolver that gives the exits the destination's
name and one that gives the system the web server's, each on its own address on
the loopback interface. Each scenario is traced as in the proof, with the lab's
relays as the Tor network: a stream through an exit, a name looked up only by
the exit, a bridge as the only relay connected to, an obfs4 bridge reached by
the transport built in and through obfs4proxy, a webtunnel bridge reached by the
transport built in, by its address and by the name of its server, which is then
the only name the system is asked for, and by where that server was found
before, once the system looks no name up, a meek bridge reached in the same way,
bridges fetched on demand, by a session whose other ways all fail, and through
meek, a bridge behind dnstt's server, asked through a resolver over HTTPS, over
TLS and over UDP, and after one that does not answer, one reached by a volunteer
of snowflake with the transport built in, one through snowflake's own client and a
volunteer, a session that goes from a bridge that
is down to the relays, one that connects to nothing but the bridge it prefers
and one that rules the relays out and connects to none, bridges that are tried
and fail at each stage, onion services with their defences and with proof of
work, an onion address whose clients are replaced while a client holds a stream
open, and one kept from being published and published again while a client holds
a stream open, exits chosen by the options of a handle, data sent early on a
stream, clients told apart by their circuits, isolated streams over long links
that lose packets and through exits that fail them, streams whose relays fail
or go silent, or whose network does, a kept state started from, a session that
reconnects, and one that changes its way while it runs, when told to and by
itself. It needs only Docker, and no network once its image is built
and its dependencies are fetched. It cannot test a network that requires what
the build lacks, since C Tor's authorities require only what C Tor is built to
provide.

## Limitations

- **A stream can end early without an error.** An exit relay closes a stream
  in the same way whether the server had sent everything or had given up
  partway, as after a long outage, and a stream from an onion service may end
  without a reason. A protocol that has to know it received everything states
  the length or marks the end, as HTTP and TLS do.
- The Tor client looks the user and a group of the same name up once in
  each process, as it first starts: it builds a default configuration,
  whose file checks find that group, before it takes Underneath's. On a
  machine whose user database is on a network server, such as LDAP or
  NIS, that one lookup reaches the server outside Tor, and tells it the
  user started a program that uses Tor. Underneath cannot prevent it
  without changing the Tor client; it happens once, and the proof checks
  that it is never repeated.

- It does not decide what an application may send. What goes through Tor
  is the application's business; Underneath keeps the client's own
  traffic and files from giving the application away.

- On Windows it reads and sets no permissions, which safe code cannot do.
  It does not read the permissions of the state's folder: it trusts
  `%LOCALAPPDATA%`, which Windows reserves for the user, and refuses only
  a folder that is a link or a junction. The state's key is derived
  without the folder's owner there. Key files and folders are not checked
  for being private to the user when read, and a key file it writes takes
  its folder's permissions. A transport's program is only checked to be a
  file. A replaced file of kept onion keys is not overwritten. A named
  pipe is created with Windows' default security, which lets every user
  on the machine read from and connect to it, unless
  `ServerOptions::admit` names the accounts that may.

- It does not control who may connect to a Unix socket it binds. The
  system creates the socket's file with every permission the process's
  umask allows, and the crate narrows none by itself: with a umask of
  `022` only the user may connect, with `000` every user on the machine
  can. On Linux and Android an application can set the mode before it
  binds, with `UnixSocket::set_permissions`. Some systems
  do not check a socket's own permissions at all. A socket in a folder
  only the user can enter is private to the user on every system, so put
  it in one. An abstract name on Linux has no permissions at all.

- It does not control Multipath TCP subflows. The gate admits the one
  private address a Multipath TCP socket connects to or listens on. After
  that the system may open further connections for the stream, to
  addresses the peer announces, including public ones, if the machine's
  settings accept them, and accept subflows from sources that were never
  checked, without any event. The stream's data can then leave for a
  public address outside Tor at the peer's request. Strict mode refuses
  such sockets; open one only to a known peer on a machine whose
  Multipath TCP settings are known. Relay connections never use
  Multipath TCP, unless the machine is configured to make every TCP
  connection Multipath, which is outside the crate's control.

- A transport hides from whoever watches the network that a connection is
  Tor's, and not that there is one, how much it carries and when:

  | | obfs4 | webtunnel | meek | dnstt | snowflake |
  |---|---|---|---|---|---|
  | Looks like | Bytes without a pattern | A visit to a website | A visit to a large website | Names being looked up | A call between browsers |
  | Seen all the same | The bridge's address | The website's address, and its name, which TLS sends in the clear | The same, of the website in front | The same, of the resolver. With `udp`, every question, with the bridge's domain in it | The website's address and name, and those of STUN servers and volunteers |
  | Can tell it apart | It gives up on a bridge that does not answer after about ten seconds, against a minute of the Tor Project's own client | Its TLS handshake is no browser's | The same, and its steady requests while nothing is carried, one every five seconds at least. While something is, up to 32 requests are under way at once on one connection, where a browser waits for each answer | The same as webtunnel, and far more questions, and longer, than a person's browsing makes. With `udp`, the questions themselves | The same as webtunnel. Its DTLS handshake is no browser's either, and it carries far more than words and pictures of a call would, to one stranger after another |
  | Who else learns of it | | Whoever answers the lookup of the name, and can keep the bridge from being found | The same, and the website, which sees the machine's address, every request and which bridge they are for | Whoever answers the lookup of the resolver's name, and the resolver, which sees the machine's address and the bridge's domain, and can refuse either | Whoever answers the lookup of the names, the website, the STUN servers, and each volunteer, which sees the machine's address and which bridge it is for |
  | Also | A bridge answers only a client whose clock is within about an hour of its own. The paced modes a line can ask for blur the amount and the times, at the cost of speed | | | | |

- The bridges fetched are as good as the service that gives them. It learns
  the machine's address, and it chooses the bridges the session then uses.
  Its certificate has to be one that an authority of the web vouches for, so
  no one on the way can answer in its place without one.

- The TLS library of webtunnel, meek, dnstt, snowflake and the fetching of bridges,
  rustls, writes the name of the server it connects to to the logger an application
  installs for the `log` crate, at the level `debug`. The name is part of the secret line. An application that
  logs at that level and uses such a bridge leaves out what the target
  `rustls` logs. The path is never logged.

- A pluggable transport's program is not bound by the crate's rules: it
  makes its own connections, outside the gate. The lab traces obfs4proxy
  alongside the client and finds that it connects only to its bridge; any
  other program is the application's to trust. It is admitted as
  `Exposure::Transport`, refused in strict mode, and runs as the user,
  with the process's environment, including proxy settings, which an
  application that uses one must not set, and with the process's standard
  error, where its output appears.

- A transport's program is not stopped when the session ends. The Tor
  client stops it the next time the program writes to its standard output
  after the client has gone, which an idle transport does not do, or when
  the process exits. A process that creates many sessions with transports
  leaves one program running for each until then, and another for each
  that has tried bridges through one.

- It does not stop Arti from writing to standard error in one case: the
  message, of a few lines, that Arti writes when the network starts
  requiring what the build lacks, before the crate stops the client.

- On Windows, a datagram too long for the buffer it is received into is
  not judged by its sender: Windows reports it as an error with no sender,
  and the receive fails with that error, its bytes wiped, rather than
  drop it if it came from a public address. A buffer as large as the
  largest datagram the application accepts avoids it.

- Two receives at once on one blocking `UdpSocket`, through clones, share
  the socket's read timeout: while one has shortened it after dropping a
  datagram from a public address, the other may wait the shorter time.

- It cannot be built alongside Arti's `geoip` feature. Something else in
  the build that turns it on, such as an application's own Arti, adds a
  parameter to a call the crate makes, and the crate no longer compiles.
  Arti marks that parameter as one to be replaced.

## Building

Underneath runs on tokio. An application uses it from the runtime
`underneath::runtime` builds, or from any tokio runtime of its own, whichever
drivers that has; the crate's background work runs on its own runtime. An async
socket or listener that is opened outside any runtime returns an error rather
than panicking, and so does a blocking call that goes through Tor made inside
one. A `TcpSocket` needs no runtime until it connects or listens. It builds with
Rust 1.92 or later, the oldest Rust Arti builds with.

It is tested on every platform below, and supported on those alone:

| System | Architectures | How it is tested |
|---|---|---|
| Linux, glibc | x86_64, arm64 | the platform checks, on a machine of each; the shared checks, on x86_64 |
| Linux, musl | x86_64, arm64 | the offline tests of the workspace, with every feature and SQLite built in, in Alpine, on a machine of each |
| Linux, glibc | armv7, ppc64le, s390x | the offline tests of the crate, of `underneath-transports` and of `underneath-system`, with SQLite built in, under emulation, except the few the emulator cannot run |
| macOS | arm64, x86_64 | the platform checks, on a machine of each |
| Windows | x86_64, arm64 | the platform checks, on a machine of each, with SQLite built in; on x86_64, also built and linted with MinGW-w64 and tested under Wine |

The platform checks are those whose result can differ from one system to
another, because code is compiled for one system only: clippy, the
documentation and the tests of the workspace with the default features,
and clippy, the library's tests and the tests of host runtimes with the
optional features, and the interface catalogue. The shared checks run
once, on Linux on x86_64: the formatting, clippy for the release profile,
the build with the oldest supported Rust, the documentation, its examples
and the library's tests without the default features, the checks of the
crate's boundaries and dependencies, the network audit, and the comparison of `net` with `tokio::net`, whose
reviewed differences are Unix's. The oldest Rust, the release profile and
the build without the default features are therefore checked for Linux
alone.

Under emulation, four tests are skipped, each for a gap of QEMU's user
mode, and each runs on the native machines: two read back a socket's
read timeout, which QEMU does not report, and two bind a socket to an
interface, which QEMU does not implement. The proof and the lab, which
run in a container, run on Linux on x86_64 alone.

s390x is big-endian, the only one of them, so a mistake in byte order
shows there. Other systems may build it, but nothing shows that it works
there.

It requires exactly the Arti release it was built and checked against,
Arti 0.49.0: each Arti crate it names is pinned by `=`, and the others
follow Arti's own requirements. What the crate copies of arti-client's
private parts, and relies on to keep Arti from exiting the process, is
correct for that release only, so no later arti-client is pulled in
unreviewed. An application that also depends on one of the pinned
crates must ask for a version the pin satisfies, such as `0.49` for
Arti's `tor-` crates; a requirement only a later release of the same
series satisfies will not resolve alongside this crate. A requirement of
another series, such as `0.50`, resolves to a second copy of that crate.
An application's own Arti of a different release would be a second Tor
client in the build, and none of these guarantees apply to it.

Underneath answers for every crate it brings into an application's build.
Its own checks hold all of them to the network audit above, to the
security advisories, each one fixed or judged in Underneath's
`deny.toml` with its reason, and to the licences and sources it allows.
Its manifest pins the Arti release and requires the release of SQLite's
crate that Arti accepts, so an application's lock file follows by
`cargo update` alone. An application can therefore check
only what it adds: with `cargo deny`, the setting
`[graph] exclude = ["underneath"]` leaves out Underneath and every crate
that only Underneath brings in, and a crate the application also uses
itself is still checked.

Underneath's checks run on the versions in its own lock file. An
application's lock file resolves its own, within the ranges Underneath's
manifest allows, and may hold a later release of one of those crates, or
turn on one of its features, that Underneath's checks have not seen. An
application that leaves Underneath's crates out of its own checks trusts
Underneath's for them, and follows its releases; one that wants its own
view checks the whole graph, and can take the reasons Underneath gives in
its `deny.toml` for each advisory it judged.

liblzma, which the Tor client's directory downloads use, is built from
its bundled source into every application, so a prebuilt binary needs no
liblzma on the machine it runs on and links no library of the machine it
was built on. SQLite is the system's unless `static-sqlite` builds it in
too.

In an application, the crate and its dependencies start two programs and
no others: a pluggable transport the application names, and the system
tool that reports the machine identifier where the system's own
interface or files give none (on macOS and Windows) or have none (on
OpenBSD and NetBSD, and on FreeBSD and DragonFly without `/etc/hostid`),
once per process, and never in a sandboxed session. tokio's process support is compiled in, because the Tor client's
runtime enables it, but nothing in the build calls it.

Cargo features:

- `macros`, on by default, adds `#[underneath::main]` and
  `#[underneath::test]`, from the companion crate `underneath-macros`,
  which is released with this one at the same version.
- `obfs4`, `webtunnel`, `meek`, `dnstt` and `snowflake`, on by default, each build
  in the pluggable transport of that name, from the companion crate
  `underneath-transports`, which is released with this one at the same
  version.
- `fetch-bridges`, on by default, adds `Session::fetch_bridges`, and has an
  automatic session ask the Tor Project for bridges when nothing else works.
- `static-sqlite` compiles SQLite into the build instead of linking the
  system's.
- `proof-of-work` builds in Tor's proof of work for onion services, both
  requested from clients and computed for services that request it, and
  generates machine code at run time. With it, the build links
  LGPL-licensed dependencies.
- `private-network` adds `Config::private_network`, for testing.

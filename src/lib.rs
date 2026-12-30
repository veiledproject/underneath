//! Anonymous networking for Rust, through Tor™.
//!
//! Underneath is a networking library for Rust in which every connection
//! is anonymous by default, with nothing to set up. A program connects,
//! listens and sends datagrams as it would with any network library, and
//! its traffic to the Internet leaves the machine through Tor, where no one
//! on the way can see both who it is and where it goes; what it sends to
//! this machine or its network goes directly, through a gate the
//! application controls ([`gate`]). Leak prevention is built into the state
//! the library keeps, the connections it makes and the checks that enforce
//! both.
//!
//! [`net`] has the items of `tokio::net`, and [`net::blocking`] those of
//! `std::net`, with the same names and the same meaning, so code written
//! for those moves onto Tor by changing its imports. Every constructor that
//! reaches the network takes a session's [`Net`] handle first. What Tor
//! cannot do fails with `io::ErrorKind::Unsupported`. [`io`] has the traits
//! for reading and writing, and [`runtime`] runs async code, so a program
//! needs no other crate to use the network. The rest is in modules of the
//! crate's own:
//!
//! - [`names`]: lookups that never ask this machine's resolver, and say
//!   where their answers came from.
//! - [`gate`]: every way a connection can leave Tor's protection (the
//!   exposures), and the zones of addresses.
//! - [`local`]: what only connections outside Tor have, such as keepalive
//!   probes and Multipath TCP.
//! - [`onion`] and [`bridge`]: Tor's own features, which a program may use
//!   and does not need to: onion services, and bridges for networks that
//!   block Tor.
//! - `private_network`, behind a feature: a private Tor network for
//!   testing.
//!
//! **Using a coding agent?** Add [one line to your project's
//! instructions], so that it reads `skills/underneath/SKILL.md`, in the
//! crate's package, before it writes network code. An agent rarely finds
//! the skill by itself.
//!
//! [one line to your project's instructions]: https://github.com/veiledproject/underneath/blob/main/docs/GUIDE.md#with-a-coding-agent
//!
//! # Getting started
//!
//! A [`Session`] is the program's network. Its [`Net`] handle is what the
//! types in [`net`] are created from, and `#[underneath::main]` runs
//! `main` on the crate's [`runtime`]:
//!
#![cfg_attr(feature = "macros", doc = "```no_run")]
#![cfg_attr(not(feature = "macros"), doc = "```ignore")]
//! use underneath::io::{self, AsyncReadExt, AsyncWriteExt};
//! use underneath::net::TcpStream;
//! use underneath::{Config, Session};
//!
//! #[underneath::main]
//! async fn main() -> io::Result<()> {
//!     let session = Session::new(Config::new("myapp"))?;
//!     let net = session.net();
//!
//!     let mut stream = TcpStream::connect(&net, "example.com:80").await?;
//!     stream
//!         .write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
//!         .await?;
//!     // At most 1 MiB of the answer, whatever the server sends.
//!     let mut page = Vec::new();
//!     stream.take(1 << 20).read_to_end(&mut page).await?;
//!     println!("{}", String::from_utf8_lossy(&page));
//!     Ok(())
//! }
//! ```
//!
//! This is ordinary networking code, and the connection is anonymous: the
//! name is never looked up on this machine, and the server does not learn
//! where the program runs. The session joins the Tor network the first
//! time a connection needs it, and what it keeps between runs to start
//! faster is sealed while it runs, and again when the last handle to the
//! session is dropped.
//!
//! A server serves each connection on a task of its own, spawned with
//! [`runtime::spawn`]:
//!
#![cfg_attr(feature = "macros", doc = "```no_run")]
#![cfg_attr(not(feature = "macros"), doc = "```ignore")]
//! use underneath::io::{self, AsyncWriteExt};
//! use underneath::net::TcpListener;
//! use underneath::{Config, Session, runtime};
//!
//! #[underneath::main]
//! async fn main() -> io::Result<()> {
//!     let session = Session::new(Config::new("myapp"))?;
//!     let listener = TcpListener::bind(&session.net(), "127.0.0.1:8080").await?;
//!     loop {
//!         let (mut stream, _) = listener.accept().await?;
//!         runtime::spawn(async move {
//!             let _ = stream.write_all(b"hello\n").await;
//!         });
//!     }
//! }
//! ```
//!
//! For programs without async code, [`net::blocking`] provides blocking
//! `TcpStream`, `TcpListener` and `UdpSocket`, and
//! [`Session::blocking_start`] connects to the Tor network ahead of time.
//!
//! The crate's `examples` folder has complete programs for both, and for
//! onion services, each run with `cargo run --example <name>`.
//!
//! # Other libraries
//!
//! The streams implement the async I/O traits that [`io`] re-exports, the
//! ones the ecosystem shares, so libraries built on them take the streams
//! unchanged, such as TLS with tokio-rustls. Hyper 1 has I/O traits of its
//! own: pass it a stream wrapped in `hyper_util::rt::TokioIo`.
//! The [`runtime`] is tokio's inside, so a library that spawns tasks or
//! sets timers with tokio runs in it, and a program that already runs a
//! tokio runtime uses the crate's types there as they are, whichever
//! drivers that runtime has. The crate's own background work runs on a
//! runtime of its own, as [`runtime`] explains.
//!
//! # Guarantees
//!
//! - **Only private traffic leaves outside Tor.** Every connection to the
//!   Internet goes through Tor. Only connections to this machine or its
//!   local network go directly: to an address the application gives, or to
//!   a name that `localhost`, the address book or the hosts file gives such
//!   an address, each through the gate. Nothing reaches a
//!   public address outside Tor, and nothing is sent to every machine on a
//!   network by broadcast or multicast. Nothing listens on every interface.
//!   Anything that arrives from a public source address at a listener or
//!   socket on a private address, for example through a router's forwarded
//!   port, is dropped unread. Operations Tor cannot carry fail with
//!   `io::ErrorKind::Unsupported` and say why. A stream through Tor cannot
//!   close one direction only: `shutdown` sends what was written and
//!   refuses later writes, and the far end sees the stream end when it is
//!   dropped.
//! - **No name the application uses is looked up on this machine.** No
//!   resolver is asked: names go to an exit relay. A name the application gives an address for, with
//!   [`Config::resolve`] or in the hosts file, read as a file, belongs to
//!   the application and is never looked up. A lookup through Tor never
//!   leads to a direct connection.
//! - **Reaching Tor is the one thing done without it.** The Tor client
//!   connects to its relays or bridges directly, and reaches some bridges by
//!   datagrams. The names of a webtunnel or meek bridge's own server, of a dnstt
//!   bridge's resolver, of what a snowflake bridge's line leads to, and of the
//!   service that gives bridges, are looked up with the system's resolver, or as [`Config::bridge_lookup`]
//!   says. The Tor Project is asked for bridges by a session that is told to
//!   use whatever way works ([`Reach::automatic`]), when no other does, and
//!   by `Session::fetch_bridges`. Nothing of the
//!   application's is sent until there is a way through Tor.
//! - **Every exposure goes through one gate.** Each way a connection can
//!   leave Tor's protection is an [`Exposure`](gate::Exposure): a direct connection,
//!   listener or datagram socket on loopback or on the local network, a
//!   Unix socket, a named pipe or FIFO, a pluggable transport's program,
//!   and a Multipath TCP socket. Each one is reported with an [`Event`] so
//!   the application can warn about it, each can be refused on its own, and
//!   strict mode ([`Config::strict`]) refuses them all.
//! - **A small forensic footprint.** The Tor client's working files are
//!   kept in memory where the system allows it, overwritten where they are
//!   on disk, and removed when the session ends. Between runs, one sealed
//!   file holds only what Tor needs for a warm start, with the dates in
//!   Tor's cached list of relays removed, all but the one Tor needs, and a
//!   second the onion keys an application keeps ([`Keep`], [`purge`]).
//! - **The interface is Underneath's own.** No type, error or
//!   configuration of the Tor client appears in it, and the client's log
//!   reaches only a `tracing` subscriber the application installs. The one
//!   exception is a message the client writes to standard error when the
//!   network requires what the build lacks.
//!
//! # Configuring a session
//!
//! ```
//! use underneath::gate::Exposure;
//! use underneath::{Config, Event, Keep};
//!
//! let config = Config::new("myapp")
//!     // Keep nothing between runs.
//!     .keep(Keep::Nothing)
//!     // Refuse direct connections to the local network.
//!     .refuse(Exposure::LocalNetwork)
//!     // A name of the application's own, which is never looked up.
//!     .resolve("printer.lan", ["192.168.1.20".parse().unwrap()])
//!     // Be told of each exposure, to warn of it.
//!     .on_event(|event| {
//!         if let Event::Exposed { exposure, to, .. } = event {
//!             eprintln!("warning: {exposure}, to {to}");
//!         }
//!     });
//! # let _ = config;
//! ```
//!
//! # Handling failures
//!
//! Every call of the network types returns an `io::Error`; the key and
//! bridge types have errors of their own. When the failure is one of Tor's
//! or of the gate's, [`Error::of`] recovers the crate's [`Error`], whose
//! [`ErrorKind`] says what happened. Its `Display` already includes the
//! system's error that caused it, and for a refusal or a configuration
//! that cannot be used the endpoint it concerns. A reporter that walks the
//! chain of sources, such as anyhow's `{:#}`, prints each cause once. To
//! print it yourself, print the error alone:
//!
//! ```no_run
//! use underneath::net::TcpStream;
//! use underneath::gate::Exposure;
//! use underneath::{Config, Error, ErrorKind, Session};
//!
//! # async fn connect() -> std::io::Result<()> {
//! let session = Session::new(Config::new("myapp").refuse(Exposure::LocalNetwork))?;
//! match TcpStream::connect(&session.net(), "printer:631").await {
//!     Ok(_stream) => {}
//!     Err(error) => match Error::of(&error).map(Error::kind) {
//!         // A single label is local, and is never sent to an exit relay.
//!         Some(ErrorKind::LocalName) => eprintln!("printer is not in the hosts file"),
//!         Some(ErrorKind::Refused(exposure)) => eprintln!("refused {exposure}"),
//!         _ => return Err(error),
//!     },
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Tor's own features
//!
//! Nothing below is needed to use the network. Each is optional, for a
//! program that wants more of Tor than private connections.
//!
//! - **Isolation**: [`Net::isolated`] keeps the connections of one user or
//!   identity on paths through the Tor network of their own (circuits),
//!   which no other key's connections share.
//! - **New paths**: after [`Session::renew_circuits`], no path a stream
//!   has used is used again, so the next connections go on others, which
//!   may still pass through the same relays.
//! - **Metrics**: [`Session::metrics`] says how the connections fare, for an
//!   application that shows it.
//! - **New entry relays**: [`Keep::StateWithNewGuards`] starts a run that
//!   chooses its entry relays (guards) afresh, forgetting those of earlier
//!   runs; the new choice may pick the same relays, and a session with one
//!   bridge enters through it whatever it keeps.
//! - **One exit for a protocol's connections**: [`Net::exit_allowing`] and
//!   [`Net::sharing_exit`], for protocols such as FTP whose server expects
//!   later connections from the same address.
//! - **One exit for each host**: [`Net::keeping_exit`], for servers such as
//!   sites that expect a client's connections from one address, by name or
//!   by address.
//! - **A round trip saved**:
//!   [`TcpStream::connect_early`](net::TcpStream::connect_early) returns a
//!   stream that can be written before its connection is confirmed, for
//!   protocols whose client speaks first.
//!
//! # Bridges and pluggable transports
//!
//! On a network that blocks Tor, the session reaches it through bridges.
//! A bridge that names a transport is reached in a form a censor does not
//! recognize. obfs4, webtunnel, meek, dnstt and snowflake are built in, each with
//! the feature of its name, which is on by default. For any other, the application gives a
//! program, as a [`Transport`](bridge::Transport):
//!
//! ```no_run
//! use underneath::bridge::{Bridge, Transport};
//! use underneath::{Config, Session};
//!
//! # fn bridged() -> Result<(), Box<dyn std::error::Error>> {
//! let bridge: Bridge = "obfs4 192.0.2.7:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
//!                       iat-mode=0 \
//!                       cert=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNA"
//!     .parse()?;
//! let session = Session::new(Config::new("myapp").bridge(bridge))?;
//!
//! let bridge: Bridge = "webtunnel [2001:db8::1]:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
//!                       url=https://example.com/path"
//!     .parse()?;
//! let session = Session::new(Config::new("myapp").bridge(bridge))?;
//!
//! let bridge: Bridge = "conjure 192.0.2.3:80 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
//!                       url=https://example.com/path"
//!     .parse()?;
//! let conjure = Transport::new("/usr/bin/conjure-client", ["conjure"])?;
//! let session = Session::new(Config::new("myapp").bridge(bridge).transport(conjure))?;
//! # drop(session);
//! # Ok(())
//! # }
//! ```
//!
//! [`Session::check_bridge`] tries a bridge apart from the Tor client, and
//! says at which [`Stage`](bridge::Stage) one that does not work fails.
//!
//! # Onion services and client authorization
//!
//! A name ending in `.onion` is an onion service, which Tor finds by its
//! name. For a service that requires client authorization, the client keys
//! can be read from where Tor keeps them or supplied from the application's
//! memory, either when the session starts or while it runs. They are held in
//! memory only.
//!
//! ```no_run
//! use underneath::onion::ClientKey;
//! use underneath::{Config, Session};
//!
//! # fn keys() -> Result<(), Box<dyn std::error::Error>> {
//! let keys = ClientKey::read_dir("/home/me/.tor/onion-auth")?;
//! let session = Session::new(Config::new("myapp").client_keys(keys))?;
//!
//! // Later, for one part of the session only.
//! let key = ClientKey::read_file("/home/me/keys/one.auth_private")?;
//! let address = key.address().to_owned();
//! session.add_client_key(key)?;
//! session.remove_client_key(&address)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Listening on onion addresses
//!
//! The session listens on an onion address of its own like any other
//! address, once it has the address's [`OnionKey`](onion::OnionKey). The key can be generated
//! in memory, read from C Tor's files, or kept between runs under a label
//! the application chooses, in the user's cache folder or the folder
//! [`Config::state_folder`] names, for as long as that folder and the
//! machine last. No port is opened on the machine: only Tor
//! reaches the address, and if the key admits only some clients, only those
//! clients can find it. That decides who can discover the address, not who
//! may use it: [`Session::set_onion_clients`] says what a client keeps.
//!
//! ```no_run
//! use underneath::io::AsyncWriteExt as _;
//! use underneath::net::TcpListener;
//! use underneath::onion::ClientKey;
//! use underneath::{Config, Session};
//!
//! # async fn serve() -> std::io::Result<()> {
//! let session = Session::new(Config::new("myapp"))?;
//! let key = session.keep_onion_key("web")?;
//! // The client's key: its secret half goes to the client, by a channel
//! // of the application's own, and the address admits its public half.
//! let client = ClientKey::generate(key.address())?;
//! client.write_file("/home/me/for-alice.auth_private")?;
//! let addr = key.onion_addr(80);
//! session.add_onion_key(key.with_client(client.public_key()))?;
//!
//! let net = session.net();
//! let listener = TcpListener::bind(&net, &addr).await?;
//! listener.reachable().await?;
//! let (mut stream, _) = listener.accept().await?;
//! stream.write_all(b"hello\n").await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Feature flags
//!
//! - `macros`, on by default: `#[underneath::main]` and
//!   `#[underneath::test]`, which run an `async fn` on the crate's
//!   [`runtime`]. A function that is not `async` fails to compile:
//!
#![cfg_attr(feature = "macros", doc = "   ```compile_fail")]
#![cfg_attr(not(feature = "macros"), doc = "   ```ignore")]
//!   #[underneath::main]
//!   fn main() {}
//!   ```
//! - `obfs4`, `webtunnel`, `meek`, `dnstt` and `snowflake`, on by default: the
//!   transport of that name built in, for bridges whose line names it. Without it,
//!   they need a program.
//! - `fetch-bridges`, on by default: `Session::fetch_bridges`, which returns
//!   bridges the Tor Project gives, and an automatic session that asks for
//!   them when nothing else works.
//! - `static-sqlite`: compiles SQLite, which holds the Tor client's
//!   directory cache, into the build instead of linking the system's.
//! - `proof-of-work`: Tor's proof of work for onion services, both requested
//!   from clients by a defended address and computed for an address that
//!   requests it. With this feature the build links LGPL-licensed
//!   dependencies.
//! - `private-network`: `Config::private_network` and the
//!   `private_network` module, which put a session on a private Tor network
//!   for testing.
//!
//! # Platforms
//!
//! Linux, macOS and Windows. The working files are kept in memory on Linux
//! where a memory-backed folder has room for them, and on disk on other
//! systems and when there is no room, unless [`Config::working_folder`]
//! names the folder they are kept in. On Windows no permissions are read or
//! set: the state is kept in `%LOCALAPPDATA%`, which Windows reserves for
//! the user, and key files are not checked for being private to the user.
//! A folder named with [`Config::state_folder`] or
//! [`Config::working_folder`] keeps the permissions it has, which the
//! crate does not check.
//! Unix sockets and Unix pipes are available on Unix only, Windows' named
//! pipes on Windows only, and Multipath TCP on Linux only.
//!
//! # The Tor client
//!
//! Underneath's Tor client is [Arti], the [Tor Project]'s Tor client in
//! Rust, built in and used as published. None of its types, errors or
//! configuration appear in this crate's interface.
//!
//! Tor is a trademark of The Tor Project; all rights reserved. This project
//! is not endorsed or sponsored by, or affiliated with, the Tor Project.
//!
//! [Arti]: https://gitlab.torproject.org/tpo/core/arti
//! [Tor Project]: https://www.torproject.org

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod arti;
pub mod bridge;
mod client;
mod combinators;
mod config;
mod direct;
mod error;
#[cfg(feature = "fetch-bridges")]
mod fetch;
pub mod gate;
pub mod io;
pub mod local;
mod lookup;
#[cfg(test)]
mod mangle;
mod metrics;
pub mod names;
pub mod net;
pub mod onion;
mod pathfinder;
mod private;
#[cfg(feature = "private-network")]
#[cfg_attr(docsrs, doc(cfg(feature = "private-network")))]
pub mod private_network;
mod random;
mod reach;
pub mod runtime;
mod session;
mod state;
mod stream;
mod working_dir;

pub use client::IpVersion;
pub use config::{Config, Keep};
pub use error::{Error, ErrorKind};
pub use metrics::{Condition, Metrics};
pub use net::handle::Net;
pub use reach::{Automatic, Reach, Way};
pub use session::{Blockage, Event, Session};
pub use state::{purge, purge_in};
pub(crate) use stream::Stream;
#[cfg(feature = "macros")]
#[cfg_attr(docsrs, doc(cfg(feature = "macros")))]
pub use underneath_macros::{main, test};

/// Locks `mutex`, ignoring poisoning.
///
/// Every value the crate guards with a mutex is consistent between any two
/// of its calls, so a thread that panicked while holding the lock cannot
/// have left it half-updated.
pub(crate) fn locked<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A lock that makes tasks take turns, and guards no value.
///
/// With no value behind it, a panic while it is held leaves nothing
/// half-updated, so it is `UnwindSafe` and `RefUnwindSafe`, as the standard
/// library's mutex is.
#[derive(Debug, Default)]
pub(crate) struct Turn(tokio::sync::Mutex<()>);

impl std::panic::UnwindSafe for Turn {}
impl std::panic::RefUnwindSafe for Turn {}

impl Turn {
    /// Waits for this task's turn, which lasts until the guard is dropped.
    pub(crate) async fn take(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.lock().await
    }

    /// Takes this task's turn if no one has it, without waiting.
    pub(crate) fn try_take(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.0.try_lock().ok()
    }
}

/// The version of this crate, from its manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The examples of the skill for coding agents, compiled as documentation
/// tests. Those that would reach the network are never run.
#[cfg(all(doctest, feature = "macros"))]
#[doc = include_str!("../skills/underneath/SKILL.md")]
struct Skill;

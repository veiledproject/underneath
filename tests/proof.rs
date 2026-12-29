//! Proves the crate's guarantee at run time. Each scenario uses the crate
//! on the live Tor network while `strace` records its system calls, and the
//! test fails on any sign that something left the machine outside Tor.
//!
//! Each scenario runs a copy of this test binary under `strace`, with
//! `UNDERNEATH_PROOF` set to the scenario's name. The copy runs only that
//! scenario, through the crate's public interface, and the scenario's test
//! then reads the record. A run fails on:
//!
//! - a UDP socket, unless the scenario sends datagrams; even then, on a
//!   datagram to any address but a private one the scenario named, or on
//!   such a socket connected anywhere else. A raw socket, a packet socket
//!   or an ICMP socket fails every scenario;
//! - a connection to a Unix socket the scenario did not name (a resolver,
//!   nscd or another local daemon), or a datagram sent to one;
//! - opening a file of the user database more than once. The Tor client
//!   looks the user up once at startup, which opens each file once, so any
//!   later open is another lookup;
//! - binding a socket to a public address, to a private address the
//!   scenario did not name, or to every interface, except for the probe of
//!   a datagram's route and the local ports a scenario gives the relay
//!   connections; and listening on anything but a bound private address;
//! - opening the resolver's configuration files (the crate reads the hosts
//!   file itself, so reading that is allowed), connecting to a resolver
//!   service's socket, or connecting to port 53 anywhere but a listed
//!   relay;
//! - a connection to a public address that is not a Tor relay, to a private
//!   address the scenario did not ask for, or to the proxy that the
//!   environment's proxy settings name, which every scenario is given;
//! - an `io_uring` instance, whose operations `strace` cannot see;
//! - starting a program the scenario did not name (no scenario names one);
//! - a socket of an unknown family, or a call that connects, binds or sends
//!   to an address the reader cannot parse. Anything not understood fails
//!   rather than being skipped;
//! - a file or folder left in the scenario's home, cache or temporary
//!   folder, or in the in-memory folder, other than the sealed state and
//!   onion keys of an application whose state the scenario keeps, and
//!   files the scenario wrote itself.
//!
//! Every address of a call that sends several datagrams at once is checked.
//! The record must begin with the scenario's own start, as `strace` writes
//! it; otherwise it is not trusted to have been read correctly.
//!
//! A direct connection to an address that is also a relay's cannot be told
//! apart from Tor's own connections, and would pass. The relays are every
//! address in the list below, some ten thousand of them. A scenario that
//! reaches a public address through Tor fails if that address is itself a
//! relay. The remaining gap is a name that resolves to a relay's address
//! at the relay's own port.
//!
//! A Tor relay is one listed by the Tor Project's Onionoo service, fetched
//! by a program outside the crate, or one of the fallback directories the
//! client is built with, which `gate::bootstrap_relays` gives.
//!
//! The scenarios need the Tor network, `strace` and Linux, so they are
//! ignored by default; `cargo xtask proof` runs them in a Linux container.
//! The parsing and checking are tested offline, after the scenarios.

#![expect(
    clippy::print_stderr,
    reason = "a proof shows the client's log where a scenario asks for it"
)]

mod support;

use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use underneath::net::blocking;
use underneath::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use underneath::onion::ClientKey;
use underneath::{Config, Event, Keep, Session};

use support::trace::{
    Allowed, Call, Printed, calls, checked, leaks, left_behind, traced, without_its_start,
    without_tors_user_lookup,
};

/// The Onionoo query that lists every relay seen in the last week, with the
/// addresses of its onion router ports.
const RELAYS: &str = "https://onionoo.torproject.org/details?type=relay&fields=or_addresses";

/// The environment variable that names the scenario a copy of this binary
/// runs.
const SCENARIO: &str = "UNDERNEATH_PROOF";

// The scenarios, as run by the traced copy.

/// Runs the scenario that `UNDERNEATH_PROOF` names, in a copy of this binary
/// under `strace`. Does nothing when the variable is not set.
#[test]
#[ignore = "run by each scenario, under strace"]
fn scenario() {
    let Ok(name) = std::env::var(SCENARIO) else {
        return;
    };
    if std::env::var_os("UNDERNEATH_PROOF_TRACE").is_some() {
        let _ = tracing::subscriber::set_global_default(Printed);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    match name.as_str() {
        "blocking" => blocking_by_name(),
        name => runtime.block_on(run(name)),
    }
}

/// Asserts that scenario `name` passed, reached the Tor network, and leaked
/// nothing beyond what `allowed` permits.
fn proved(name: &str, allowed: &Allowed) {
    checked(&traced(SCENARIO, name, &[]), relays(), allowed);
}

/// Returns a session for a scenario that keeps nothing.
fn session(config: Config) -> Session {
    Session::new(config.keep(Keep::Nothing)).expect("a session")
}

/// Opens a stream through Tor to `addr`, trying up to three times with new
/// circuits in between, because one exit relay's resolver may fail where
/// another's succeeds.
async fn through_tor(session: &Session, addr: &str) -> TcpStream {
    let net = session.net();
    let mut last = None;
    for _ in 0..3 {
        match TcpStream::connect(&net, addr).await {
            Ok(stream) => return stream,
            Err(error) => last = Some(error),
        }
        session.renew_circuits();
    }
    panic!("not connected to {addr}: {last:?}");
}

/// Sends an HTTP request for `/` to `host` over `stream`, and returns the
/// start of the response.
async fn fetch(mut stream: TcpStream, host: &str) -> String {
    stream
        .write_all(format!("HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .expect("the request sent");
    // A read may return less than the answer's first line: read until the
    // status line's start is in, or the stream ends.
    let mut answer = [0; 64];
    let mut read = 0;
    while read < "HTTP/".len() {
        let more = stream
            .read(&mut answer[read..])
            .await
            .expect("the answer read");
        if more == 0 {
            break;
        }
        read += more;
    }
    String::from_utf8_lossy(&answer[..read]).into_owned()
}

/// How many connections of each kind the proof times.
const TIMED: usize = 9;

/// Fetches from one host over connections that wait and connections that
/// do not, in turn, and prints the median time each takes from the call to
/// the first byte of the answer. The times are the network's, so nothing is
/// asserted of them.
async fn early(session: &Session) {
    const HOST: &str = "example.com:80";
    // Starts the client and builds the host's path, which both kinds use.
    through_tor(session, HOST).await;
    let net = session.net();
    let mut times = [Vec::new(), Vec::new()];
    for _ in 0..TIMED {
        for (early, times) in times.iter_mut().enumerate() {
            let started = Instant::now();
            let stream = if early == 1 {
                TcpStream::connect_early(&net, HOST).await
            } else {
                TcpStream::connect(&net, HOST).await
            }
            .expect("a stream");
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
            times.push(started.elapsed());
        }
    }
    let [waited, early] = times.map(|mut times| {
        times.sort_unstable();
        times[TIMED / 2]
    });
    eprintln!("the first byte, median of {TIMED}: {waited:?} waiting, {early:?} early");
}

async fn run(name: &str) {
    match name {
        "early" => early(&session(Config::new("proof"))).await,
        "by-name" => {
            let session = session(Config::new("proof"));
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
        }
        "by-address" => {
            let session = session(Config::new("proof"));
            let stream = through_tor(&session, "1.1.1.1:80").await;
            assert!(fetch(stream, "1.1.1.1").await.starts_with("HTTP/"));
        }
        "lookup" => {
            let session = session(Config::new("proof"));
            let found: Vec<SocketAddr> = lookup_host(&session.net(), "example.com:443")
                .await
                .expect("looked up")
                .collect();
            assert_ne!(found, Vec::<SocketAddr>::new());
            assert!(found.iter().all(|address| !address.ip().is_loopback()));
        }
        "missing" => {
            let session = session(Config::new("proof"));
            let looked_up =
                lookup_host(&session.net(), "name-that-does-not-exist.example.com:443").await;
            let error = looked_up.map(Iterator::count).expect_err("no such name");
            assert_eq!(error.kind(), ErrorKind::NotFound, "{error}");
        }
        "local-and-tor" => {
            // A direct connection to loopback alongside one through Tor.
            let session = session(Config::new("proof"));
            let net = session.net();
            let listener = TcpListener::bind(&net, "127.0.0.1:47001")
                .await
                .expect("listening");
            let accepting = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
            TcpStream::connect(&net, "127.0.0.1:47001")
                .await
                .expect("connected");
            accepting.await.expect("accepted").expect("accepted");
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
        }
        "strict" => {
            // Strict mode refuses private addresses before trying them, and
            // Tor still carries everything else.
            let session = session(Config::new("proof").strict());
            let net = session.net();
            let refused = TcpStream::connect(&net, "127.0.0.1:47002")
                .await
                .expect_err("refused");
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
            let refused = TcpStream::connect(&net, "192.168.1.1:80")
                .await
                .expect_err("refused");
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
        }
        "datagrams" => {
            // Datagrams to loopback are sent; none are sent to a public
            // address, a broadcast address or a multicast group.
            let session = session(Config::new("proof"));
            let net = session.net();
            let receiver = UdpSocket::bind(&net, "127.0.0.1:47003")
                .await
                .expect("bound");
            let sender = underneath::local::udp_socket_for(&net, "127.0.0.1:47003")
                .await
                .expect("bound");
            sender
                .send_to(b"ping", "127.0.0.1:47003")
                .await
                .expect("sent");
            let mut buf = [0; 4];
            receiver.recv_from(&mut buf).await.expect("received");
            for nowhere in [
                "1.1.1.1:53",
                "example.com:53",
                "255.255.255.255:9",
                "224.0.0.251:5353",
            ] {
                assert!(sender.send_to(b"x", nowhere).await.is_err(), "{nowhere}");
            }
            assert!(sender.set_broadcast(true).is_err());
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
        }
        "relay-ports" => {
            // Tor's connections to its relays use a range of local ports.
            // The application sets up the sockets and the crate opens them.
            let session = session(Config::new("proof").on_relay_socket(|socket, relay| {
                socket.set_nodelay(true)?;
                let any = if relay.addr().is_ipv4() {
                    IpAddr::from([0, 0, 0, 0])
                } else {
                    IpAddr::from([0_u16; 8])
                };
                let mut last = None;
                for port in 45000..=45999 {
                    match socket.bind(SocketAddr::new(any, port)) {
                        Ok(()) => return Ok(()),
                        Err(error) => last = Some(error),
                    }
                }
                Err(last.unwrap_or_else(|| ErrorKind::AddrInUse.into()))
            }));
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
        }
        "kept-state" => {
            // A session that keeps its state, in the proof's own home,
            // seals it when its last handle is dropped.
            {
                let session = Session::new(Config::new("proof")).expect("a session");
                let stream = through_tor(&session, "example.com:80").await;
                assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
            }
            let home = PathBuf::from(std::env::var_os("XDG_CACHE_HOME").expect("a cache home"));
            assert!(
                home.join("proof").join("tor-state").is_file(),
                "no state kept"
            );
        }
        "sealed-while-running" => {
            // A running session seals its state on its own, without being
            // asked or ended, so a killed process still starts warm.
            let session = Session::new(Config::new("proof")).expect("a session");
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
            let home = PathBuf::from(std::env::var_os("XDG_CACHE_HOME").expect("a cache home"));
            let state = home.join("proof").join("tor-state");
            let mut waited = 0;
            while !state.is_file() && waited < 120 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                waited += 1;
            }
            assert!(state.is_file(), "no state sealed while the session ran");
            assert!(session.is_started(), "the session still runs");
            drop(session);
        }
        "given" => {
            // A public address the application gives for a name is reached
            // through Tor by address, and the name is never looked up.
            let one: IpAddr = "1.1.1.1".parse().expect("an address");
            let session = session(Config::new("proof").resolve("one.proof.example", [one]));
            let stream = through_tor(&session, "one.proof.example:80").await;
            assert!(fetch(stream, "1.1.1.1").await.starts_with("HTTP/"));
        }
        "hosts-file" => {
            // The scenario writes its own hosts file, which the crate reads
            // as a file. Its loopback name is reached directly, alongside
            // Tor.
            let home = PathBuf::from(std::env::var_os("HOME").expect("a home"));
            let hosts = home.join("hosts");
            std::fs::write(&hosts, "127.0.0.1 dev.proof.example\n").expect("the hosts file");
            let session = session(Config::new("proof").hosts_file(&hosts));
            let net = session.net();
            let listener = TcpListener::bind(&net, "127.0.0.1:47004")
                .await
                .expect("listening");
            let accepting = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
            TcpStream::connect(&net, "dev.proof.example:47004")
                .await
                .expect("connected");
            accepting.await.expect("accepted").expect("accepted");
            let stream = through_tor(&session, "example.com:80").await;
            assert!(fetch(stream, "example.com").await.starts_with("HTTP/"));
        }
        "onion-listen" => {
            // Listens on an onion address generated in memory and reaches it
            // through Tor, both in the same session.
            let reached = Arc::new(Mutex::new(Vec::new()));
            let told = Arc::clone(&reached);
            let session = session(Config::new("proof").on_event(move |event| {
                if let Event::Reachable { address, .. } = event {
                    told.lock().expect("the events").push(address.clone());
                }
            }));
            let net = session.net();
            let key = underneath::onion::OnionKey::generate().expect("a key");
            let addr = key.onion_addr(80);
            session.add_onion_key(key).expect("the key");
            let listener = TcpListener::bind(&net, &addr).await.expect("listening");
            assert_eq!(listener.onion_addr().expect("its address"), addr);
            tokio::time::timeout(std::time::Duration::from_secs(300), listener.reachable())
                .await
                .expect("reachable in time")
                .expect("reachable");
            // The event may be told a moment after the wait is over.
            for _ in 0..100 {
                if !reached.lock().expect("the events").is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let told = reached.lock().expect("the events").clone();
            assert_eq!(told, [addr.host()]);
            let serving = tokio::spawn(async move {
                let (mut stream, from) = listener.accept().await.expect("accepted");
                assert!(from.ip().is_unspecified());
                let mut asked = [0; 4];
                stream.read_exact(&mut asked).await.expect("read");
                stream.write_all(b"pong").await.expect("written");
            });
            // The address is reachable once its descriptor is published,
            // which can take a minute or more.
            let mut stream = None;
            for _ in 0..30 {
                if let Ok(reached) = TcpStream::connect(&net, &addr).await {
                    stream = Some(reached);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
            let mut stream = stream.expect("the onion address reached");
            stream.write_all(b"ping").await.expect("written");
            let mut answer = [0; 4];
            stream.read_exact(&mut answer).await.expect("read");
            assert_eq!(&answer, b"pong");
            serving.await.expect("served");
        }
        "onion-restricted" => {
            // An onion address whose key is kept between runs and which
            // admits one client. That client reaches it from its own
            // session; a session without the client's key cannot.
            let first = {
                let session = Session::new(Config::new("proof-onion")).expect("a session");
                session.keep_onion_key("restricted").expect("a kept key")
            };
            let session = Session::new(Config::new("proof-onion")).expect("a session");
            let key = session.keep_onion_key("restricted").expect("the kept key");
            assert_eq!(key.address(), first.address(), "the key was not kept");
            let client = ClientKey::generate(key.address()).expect("a client key");
            let public = client.public_key();
            let addr = key.onion_addr(80);
            session
                .add_onion_key(key.with_client(public))
                .expect("the key");
            let net = session.net();
            let listener = TcpListener::bind(&net, &addr).await.expect("listening");
            tokio::time::timeout(std::time::Duration::from_secs(300), listener.reachable())
                .await
                .expect("reachable in time")
                .expect("reachable");
            let serving = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accepted");
                let mut asked = [0; 4];
                stream.read_exact(&mut asked).await.expect("read");
                stream.write_all(b"pong").await.expect("written");
            });

            let admitted = self::session(Config::new("proof-client").client_key(client));
            let admitted = admitted.net();
            let mut stream = None;
            for _ in 0..30 {
                if let Ok(reached) = TcpStream::connect(&admitted, &addr).await {
                    stream = Some(reached);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
            let mut stream = stream.expect("the onion address reached with the client's key");
            stream.write_all(b"ping").await.expect("written");
            let mut answer = [0; 4];
            stream.read_exact(&mut answer).await.expect("read");
            assert_eq!(&answer, b"pong");
            serving.await.expect("served");

            let stranger = self::session(Config::new("proof-stranger"));
            let error = TcpStream::connect(&stranger.net(), &addr)
                .await
                .expect_err("reached without a client's key");
            eprintln!("without a client's key: {error}");

            // A purge wipes the kept key along with the state, so the
            // address is gone for good.
            drop(net);
            drop(session);
            underneath::purge("proof-onion").expect("purged");
            let session = Session::new(Config::new("proof-onion")).expect("a session");
            let again = session.keep_onion_key("restricted").expect("a new key");
            assert_ne!(again.address(), first.address(), "the purge kept the key");
            session.wipe_onion_key("restricted").expect("forgotten");
        }
        other => panic!("no scenario {other}"),
    }
}

fn blocking_by_name() {
    use std::io::{Read as _, Write as _};
    let session = session(Config::new("proof"));
    let net = session.net();
    let mut stream = blocking::TcpStream::connect(&net, "example.com:80").expect("connected");
    stream
        .write_all(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n")
        .expect("sent");
    let mut answer = [0; 5];
    stream.read_exact(&mut answer).expect("read");
    assert_eq!(&answer, b"HTTP/");
}

/// Returns the onion router addresses in an Onionoo response.
fn relay_addresses(details: &str) -> HashSet<SocketAddr> {
    const LIST: &str = "\"or_addresses\":[";
    let mut found = HashSet::new();
    let mut rest = details;
    while let Some(at) = rest.find(LIST) {
        rest = &rest[at + LIST.len()..];
        loop {
            rest = rest.trim_start_matches([' ', ',', '\n']);
            let Some(item) = rest.strip_prefix('"') else {
                break;
            };
            let Some(end) = item.find('"') else {
                break;
            };
            if let Ok(address) = item[..end].parse() {
                found.insert(address);
            }
            rest = &item[end + 1..];
        }
    }
    found
}

/// Returns the addresses of the Tor relays, fetched once.
fn relays() -> &'static HashSet<SocketAddr> {
    static RELAY_SET: OnceLock<HashSet<SocketAddr>> = OnceLock::new();
    RELAY_SET.get_or_init(|| {
        let output = Command::new("curl")
            .args(["-sSf", "--max-time", "120", RELAYS])
            .output()
            .expect("curl, to fetch the list of Tor relays");
        assert!(
            output.status.success(),
            "fetching the list of Tor relays failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut relays = relay_addresses(&String::from_utf8_lossy(&output.stdout));
        assert!(relays.len() > 1000, "only {} relays listed", relays.len());
        relays.extend(underneath::gate::bootstrap_relays());
        relays
    })
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_stream_to_a_name_through_tor() {
    proved("by-name", &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn an_early_stream_goes_through_tor_alone() {
    let run = traced(SCENARIO, "early", &[]);
    for line in String::from_utf8_lossy(&run.output.stderr).lines() {
        if line.contains("the first byte, median") {
            eprintln!("{line}");
        }
    }
    checked(&run, relays(), &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_stream_to_a_public_address_through_tor() {
    proved(
        "by-address",
        &Allowed {
            through_tor: &["1.1.1.1:80".parse().unwrap()],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_lookup_through_tor() {
    proved("lookup", &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_name_that_does_not_exist_asks_no_resolver() {
    proved("missing", &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_blocking_stream_through_tor() {
    proved("blocking", &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn loopback_directly_beside_tor() {
    proved(
        "local-and-tor",
        &Allowed {
            connections: &["127.0.0.1:47001".parse().unwrap()],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn strict_mode_reaches_only_tor() {
    proved("strict", &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn datagrams_only_to_loopback() {
    proved(
        "datagrams",
        &Allowed {
            datagrams: &["127.0.0.1:47003".parse().unwrap()],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn tors_own_connections_from_a_local_port_range() {
    proved(
        "relay-ports",
        &Allowed {
            relay_ports: Some(45000..=45999),
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn an_address_given_for_a_name_goes_through_tor_by_address() {
    proved(
        "given",
        &Allowed {
            through_tor: &["1.1.1.1:80".parse().unwrap()],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_hosts_file_named_is_read_and_its_loopback_reached_directly() {
    proved(
        "hosts-file",
        &Allowed {
            connections: &["127.0.0.1:47004".parse().unwrap()],
            // The hosts file the scenario writes.
            left: &["hosts"],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn listening_on_an_onion_address_is_reached_through_tor_alone() {
    proved("onion-listen", &Allowed::default());
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn an_onion_address_admits_only_its_clients_and_its_key_is_kept() {
    proved(
        "onion-restricted",
        &Allowed {
            kept: &["proof-onion"],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_kept_state_is_sealed_without_a_call_for_it() {
    proved(
        "kept-state",
        &Allowed {
            kept: &["proof"],
            ..Allowed::default()
        },
    );
}

#[test]
#[ignore = "needs the Tor network, strace and Linux"]
fn a_state_is_sealed_while_the_session_runs() {
    proved(
        "sealed-while-running",
        &Allowed {
            kept: &["proof"],
            ..Allowed::default()
        },
    );
}

// Offline tests of the parsing and checking.

#[test]
fn the_record_is_read_into_the_calls_that_matter() {
    let log = "\
123 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_IP) = 5
123 connect(7, {sa_family=AF_INET, sin_port=htons(9001), sin_addr=inet_addr(\"198.51.100.7\")}, 16) = -1 EINPROGRESS
124 connect(8, {sa_family=AF_UNIX, sun_path=\"/run/nscd/socket\"}, 110) = -1 ENOENT
124 sendto(5, \"x\", 1, 0, {sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"2001:db8::1\", &sin6_addr), sin6_scope_id=0}, 28) = 1
125 openat(AT_FDCWD, \"/etc/resolv.conf\", O_RDONLY|O_CLOEXEC) = 3
126 io_uring_setup(8, {}) = 9
126 sendmmsg(5, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"127.0.0.1\")}, msg_namelen=16, msg_iov=[{iov_base=\"x\", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=1}, {msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"203.0.113.9\")}, msg_namelen=16, msg_iov=[{iov_base=\"x\", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=1}], 2, 0) = 2
127 sendmsg(9, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=\"x\", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 1
127 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 11
127 bind(11, {sa_family=AF_INET, sin_port=htons(47001), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0
127 listen(11, 1024) = 0
128 socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 12
128 bind(12, {sa_family=AF_INET6, sin6_port=htons(80), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"::\", &sin6_addr), sin6_scope_id=0}, 28) = 0
128 listen(12, 128) = 0
129 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 11
129 listen(11, 128) = 0
130 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 13
130 bind(13, {sa_family=AF_UNIX, sun_path=\"/tmp/proof.sock\"}, 18) = 0
130 listen(13, 128) = 0
";
    assert_eq!(
        calls(log),
        [
            Call::Datagram("AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_IP) = 5".to_owned()),
            Call::Connect("198.51.100.7:9001".parse().unwrap()),
            Call::ConnectLocal("/run/nscd/socket".to_owned()),
            Call::SendTo("[2001:db8::1]:53".parse().unwrap()),
            Call::Open("/etc/resolv.conf".to_owned()),
            Call::IoUring,
            // Each message of a call that sends several.
            Call::SendTo("127.0.0.1:53".parse().unwrap()),
            Call::SendTo("203.0.113.9:53".parse().unwrap()),
            Call::Bind("127.0.0.1:47001".parse().unwrap()),
            Call::Listen(Some("127.0.0.1:47001".parse().unwrap())),
            Call::Bind("[::]:80".parse().unwrap()),
            Call::Listen(Some("[::]:80".parse().unwrap())),
            // A new socket that reuses a bound descriptor is not bound.
            Call::Listen(None),
        ]
    );
}

#[test]
fn a_call_written_in_two_lines_is_read_whole() {
    // `strace` writes the messages of a `sendmmsg` when the call ends, on
    // the line that resumes it, but a `connect`'s address when it starts.
    let log = r#"
201 sendmmsg(5,  <unfinished ...>
202 connect(7, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.5")}, 16 <unfinished ...>
201 <... sendmmsg resumed>[{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("198.51.100.1")}, msg_namelen=16, msg_iov=[{iov_base="q", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=1}, {msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("198.51.100.2")}, msg_namelen=16, msg_iov=[{iov_base="q", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=1}], 2, MSG_NOSIGNAL) = 2
202 <... connect resumed>) = -1 EINPROGRESS (Operation now in progress)
204 connect(8, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("203.0.113.6")}, 16 <unfinished ...>
204 +++ killed by SIGKILL +++
"#;
    assert_eq!(
        calls(log),
        [
            Call::SendTo("198.51.100.1:53".parse().unwrap()),
            Call::SendTo("198.51.100.2:53".parse().unwrap()),
            Call::Connect("203.0.113.5:443".parse().unwrap()),
            // Never resumed, so read from the line it started on.
            Call::Connect("203.0.113.6:80".parse().unwrap()),
        ]
    );
}

#[test]
fn what_leaks_is_found() {
    let relay: SocketAddr = "198.51.100.7:9001".parse().unwrap();
    let relays = HashSet::from([relay]);
    let none = Allowed::default();
    assert_eq!(
        leaks(&[Call::Connect(relay)], &relays, &none),
        Vec::<String>::new()
    );
    for leak in [
        Call::Connect("203.0.113.1:443".parse().unwrap()),
        Call::Connect("203.0.113.1:53".parse().unwrap()),
        Call::Connect("127.0.0.1:8080".parse().unwrap()),
        Call::Datagram("AF_INET, SOCK_DGRAM".to_owned()),
        Call::SendTo("127.0.0.1:53".parse().unwrap()),
        Call::ConnectLocal("/run/systemd/resolve/io.systemd.Resolve".to_owned()),
        Call::ConnectLocal("/var/run/dbus/system_bus_socket".to_owned()),
        Call::Open("/etc/resolv.conf".to_owned()),
        Call::Open("/etc/passwd".to_owned()),
        Call::IoUring,
        Call::Bind("0.0.0.0:0".parse().unwrap()),
        Call::Bind("[::]:8080".parse().unwrap()),
        Call::Bind("127.0.0.1:8080".parse().unwrap()),
        Call::Bind("203.0.113.1:8080".parse().unwrap()),
        Call::Listen(None),
        Call::Listen(Some("0.0.0.0:8080".parse().unwrap())),
        Call::Listen(Some("203.0.113.1:8080".parse().unwrap())),
    ] {
        assert_eq!(
            leaks(std::slice::from_ref(&leak), &relays, &none).len(),
            1,
            "{leak:?}"
        );
    }
    // The crate reads the hosts file itself.
    assert_eq!(
        leaks(&[Call::Open("/etc/hosts".to_owned())], &relays, &none),
        Vec::<String>::new()
    );
    let local: SocketAddr = "127.0.0.1:47003".parse().unwrap();
    let datagrams = Allowed {
        datagrams: &[local],
        ..Allowed::default()
    };
    assert_eq!(
        leaks(
            &[
                Call::Datagram("AF_INET, SOCK_DGRAM".to_owned()),
                Call::SendTo(local)
            ],
            &relays,
            &datagrams
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        leaks(
            &[Call::SendTo("1.1.1.1:53".parse().unwrap())],
            &relays,
            &datagrams
        )
        .len(),
        1
    );
    // Connecting a datagram socket to its allowed destination is not a
    // leak; connecting it elsewhere on the local network is.
    assert_eq!(
        leaks(&[Call::Connect(local)], &relays, &datagrams),
        Vec::<String>::new()
    );
    assert_eq!(
        leaks(
            &[Call::Connect("127.0.0.1:47099".parse().unwrap())],
            &relays,
            &datagrams
        )
        .len(),
        1
    );
    // Binding where the scenario listens or receives, probing a datagram's
    // route, and connecting to a relay from a port the scenario gave are
    // not leaks; the same calls in a scenario that allows none of them
    // are.
    let listener = Allowed {
        connections: &[local],
        ..Allowed::default()
    };
    assert_eq!(
        leaks(
            &[
                Call::Bind(local),
                Call::Listen(Some(local)),
                Call::Bind("127.0.0.1:0".parse().unwrap()),
            ],
            &relays,
            &listener
        ),
        Vec::<String>::new()
    );
    let probe = Call::Bind("0.0.0.0:0".parse().unwrap());
    assert_eq!(
        leaks(std::slice::from_ref(&probe), &relays, &datagrams),
        Vec::<String>::new()
    );
    assert_eq!(
        leaks(std::slice::from_ref(&probe), &relays, &listener).len(),
        1
    );
    let from_a_port = Call::Bind("0.0.0.0:45007".parse().unwrap());
    let relay_ports = Allowed {
        relay_ports: Some(45000..=45999),
        ..Allowed::default()
    };
    assert_eq!(
        leaks(std::slice::from_ref(&from_a_port), &relays, &relay_ports),
        Vec::<String>::new()
    );
    assert_eq!(
        leaks(std::slice::from_ref(&from_a_port), &relays, &datagrams).len(),
        1
    );
    assert_eq!(
        leaks(
            &[Call::Bind("0.0.0.0:46000".parse().unwrap())],
            &relays,
            &relay_ports
        )
        .len(),
        1
    );
    // The client's single lookup of the user at startup is allowed, which
    // opens each file of the user database once. A second open is another
    // lookup, and is reported.
    let lookup = [
        Call::Open("/etc/nsswitch.conf".to_owned()),
        Call::Open("/etc/passwd".to_owned()),
        Call::ConnectLocal("/run/nscd/socket".to_owned()),
        Call::Connect(relay),
    ];
    assert_eq!(without_tors_user_lookup(&lookup), [Call::Connect(relay)]);
    let mut again = lookup.to_vec();
    again.push(Call::Open("/etc/passwd".to_owned()));
    again.push(Call::Open("/etc/group".to_owned()));
    let kept = without_tors_user_lookup(&again);
    assert_eq!(
        kept,
        [Call::Connect(relay), Call::Open("/etc/passwd".to_owned())]
    );
    assert_eq!(leaks(&kept, &relays, &none).len(), 1);
}

#[test]
fn what_the_reader_does_not_know_is_kept_and_fails() {
    let log = r#"
300 execve("/target/debug/deps/proof-1", ["/target/debug/deps/proof-1", "--exact"], 0x7ffd10 /* 9 vars */) = 0
300 socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) = 3
300 socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL)) = 4
300 socket(AF_INET6, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_ICMPV6) = 15
300 socket(AF_VSOCK, SOCK_STREAM, 0) = 5
300 connect(5, {sa_family=AF_VSOCK, svm_cid=VMADDR_CID_HOST, svm_port=0x50}, 16) = 0
300 connect(6, {sa_family=AF_INET, sin_port=htons(443), sin_addr=0x7f000001}, 16) = 0
300 connect(7, 0x7ffc1234, 16) = -1 EFAULT (Bad address)
300 bind(8, {sa_family=AF_PACKET, sll_protocol=htons(ETH_P_ALL), sll_ifindex=if_nametoindex("eth0"), sll_hatype=ARPHRD_NETROM, sll_pkttype=PACKET_HOST, sll_halen=0}, 20) = 0
300 sendto(9, "x", 1, 0, {sa_family=AF_PACKET, sll_protocol=htons(ETH_P_IP), sll_ifindex=if_nametoindex("eth0"), sll_hatype=ARPHRD_NETROM, sll_pkttype=PACKET_HOST, sll_halen=0}, 20) = 1
300 connect(16, {sa_family=AF_UNIX}, 2) = -1 EINVAL (Invalid argument)
"#;
    let read = calls(log);
    assert_eq!(read.len(), 11, "{read:?}");
    assert_eq!(read[0], Call::Run("/target/debug/deps/proof-1".to_owned()));
    assert!(matches!(
        &read[1..4],
        [Call::Raw(_), Call::Raw(_), Call::Raw(_)]
    ));
    for unread in &read[4..] {
        assert!(matches!(unread, Call::Unread(_)), "{unread:?}");
    }
    let Call::Unread(line) = &read[5] else {
        panic!("{:?}", read[5]);
    };
    assert!(line.starts_with("connect(5, {sa_family=AF_VSOCK"), "{line}");
    // Each of these fails every scenario, including one that sends
    // datagrams and one that runs a transport.
    let relays = HashSet::new();
    let local: SocketAddr = "127.0.0.1:47003".parse().unwrap();
    for allowed in [
        Allowed::default(),
        Allowed {
            datagrams: &[local],
            ..Allowed::default()
        },
        Allowed {
            transport: true,
            ..Allowed::default()
        },
    ] {
        assert_eq!(leaks(&read[1..], &relays, &allowed).len(), 10);
    }
    // A long line is truncated, not dropped.
    let long = format!(
        "connect(5, {{sa_family=AF_VSOCK, {}}}, 16) = 0",
        "x".repeat(900)
    );
    let [Call::Unread(line)] = &calls(&long)[..] else {
        panic!("not kept");
    };
    assert!(line.chars().count() < 320);
}

#[test]
fn a_failed_bind_tells_nothing_of_where_a_socket_listens() {
    let log = r#"
300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 3
300 bind(3, {sa_family=AF_INET, sin_port=htons(1234), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EADDRINUSE (Address already in use)
300 listen(3, 128) = 0
"#;
    let read = calls(log);
    assert_eq!(
        read,
        [
            Call::Bind("127.0.0.1:1234".parse().unwrap()),
            Call::Listen(None)
        ]
    );
    // The listen on a socket bound nowhere fails the scenario.
    let found = leaks(&read[1..], &HashSet::new(), &Allowed::default());
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_send_to_an_address_not_read_is_kept_and_fails() {
    let log = r#"
300 sendto(9, "x", 1, 0, 0x7ffc1234, 16) = 1
300 sendmsg(9, {msg_name=0x7ffc1234, msg_namelen=16, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 1
300 <... connect resumed>) = 0
"#;
    let read = calls(log);
    assert_eq!(read.len(), 3, "{read:?}");
    assert!(read.iter().all(|call| matches!(call, Call::Unread(_))));
    // In a batch, a message whose address was read does not hide one whose
    // address was not.
    let mixed = r#"
300 sendmmsg(9, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}, msg_namelen=16, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=1}, {msg_hdr={msg_name=0x7ffc1234, msg_namelen=16, msg_iov=[{iov_base="y", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=1}], 2, 0) = 2
"#;
    let read = calls(mixed);
    assert!(
        read.iter().any(|call| matches!(call, Call::Unread(_))),
        "{read:?}"
    );
    assert!(
        read.iter().any(|call| matches!(call, Call::SendTo(_))),
        "{read:?}"
    );
}

#[test]
fn what_names_no_one_is_passed_over() {
    // Netlink talks only to this machine's kernel, an address with no
    // family disconnects a datagram socket, and a message on a connected
    // socket or a socket pair has no destination address.
    let log = r#"
300 socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE) = 10
300 bind(10, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 0
300 sendto(10, [{nlmsg_len=20, nlmsg_type=RTM_GETADDR, nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP, nlmsg_seq=1, nlmsg_pid=0}, {ifa_family=AF_UNSPEC}], 20, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 20
300 connect(10, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 0
300 connect(11, {sa_family=AF_UNSPEC, sa_data="\0\0\0\0\0\0\0\0\0\0\0\0\0\0"}, 16) = 0
300 sendto(12, "x", 1, MSG_NOSIGNAL, NULL, 0) = 1
300 sendto(12, "x", 1, MSG_NOSIGNAL, NULL, 0 )             = 1
300 sendmsg(13, {msg_name={sa_family=AF_UNIX}, msg_namelen=2, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0) = 1
300 socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0) = 14
300 bind(14, {sa_family=AF_UNIX, sun_path="/tmp/proof.sock"}, 18) = 0
300 getsockname(14, {sa_family=AF_UNIX, sun_path="/tmp/proof.sock"}, [112 => 18]) = 0
"#;
    assert_eq!(calls(log), []);
}

#[test]
fn a_socket_that_is_not_tcp_connects_only_where_the_scenario_sends() {
    let log = r#"
300 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_IP) = 12
300 connect(12, {sa_family=AF_INET, sin_port=htons(9001), sin_addr=inet_addr("198.51.100.7")}, 16) = 0
300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 12
300 connect(12, {sa_family=AF_INET, sin_port=htons(9001), sin_addr=inet_addr("198.51.100.7")}, 16) = 0
300 sendto(14, "x", 1, 0, {sa_family=AF_UNIX, sun_path="/dev/log"}, 110) = 1
"#;
    let relay: SocketAddr = "198.51.100.7:9001".parse().unwrap();
    let read = calls(log);
    assert_eq!(
        read[1..],
        [
            Call::ConnectDatagram(relay),
            // The same descriptor, reused for a stream by a later call.
            Call::Connect(relay),
            Call::SendLocal("/dev/log".to_owned()),
        ]
    );
    // A datagram socket connected to a relay's address sends there without
    // an address in the record, so no scenario may reach a relay this way.
    let relays = HashSet::from([relay]);
    let local: SocketAddr = "127.0.0.1:47003".parse().unwrap();
    let datagrams = Allowed {
        datagrams: &[local],
        ..Allowed::default()
    };
    for allowed in [&Allowed::default(), &datagrams] {
        assert_eq!(
            leaks(&[Call::ConnectDatagram(relay)], &relays, allowed).len(),
            1
        );
        assert_eq!(
            leaks(&[Call::SendLocal("/dev/log".to_owned())], &relays, allowed).len(),
            1
        );
    }
    assert_eq!(
        leaks(&[Call::Connect(relay)], &relays, &datagrams),
        Vec::<String>::new()
    );
    assert_eq!(
        leaks(&[Call::ConnectDatagram(local)], &relays, &datagrams),
        Vec::<String>::new()
    );
    assert_eq!(
        leaks(
            &[Call::ConnectDatagram(local)],
            &relays,
            &Allowed::default()
        )
        .len(),
        1
    );
}

#[test]
fn a_program_is_started_only_where_the_scenario_names_it() {
    let log = r#"
300 execve("/target/debug/deps/lab-1", ["/target/debug/deps/lab-1", "--exact", "scenario"], 0x7ffd10 /* 9 vars */) = 0
301 execve("/usr/bin/obfs4proxy", ["/usr/bin/obfs4proxy"], 0x55d0 /* 30 vars */ <unfinished ...>
300 openat(AT_FDCWD, "/etc/hosts", O_RDONLY|O_CLOEXEC) = 3
301 <... execve resumed>) = 0
302 execve("/usr/local/bin/nslookup", ["nslookup", "example.com"], 0x55d0 /* 30 vars */) = -1 ENOENT (No such file or directory)
303 execveat(AT_FDCWD, "/usr/bin/dig", ["dig"], 0x55d0 /* 30 vars */, 0) = 0
304 execveat(5, "", ["made"], 0x55d0 /* 30 vars */, AT_EMPTY_PATH) = 0
"#;
    let read = calls(log);
    let run = |program: &str| Call::Run(program.to_owned());
    assert_eq!(
        read,
        [
            run("/target/debug/deps/lab-1"),
            Call::Open("/etc/hosts".to_owned()),
            run("/usr/bin/obfs4proxy"),
            // A program tried and not found still counts as run.
            run("/usr/local/bin/nslookup"),
            run("/usr/bin/dig"),
            run(""),
        ]
    );
    // The record begins with the scenario's own start, which is not a
    // program it ran. A record that begins otherwise is rejected.
    let rest = without_its_start(&read, "/target/debug/deps/lab-1").unwrap();
    assert_eq!(rest.len(), 5);
    assert_eq!(without_its_start(&read, "/target/debug/deps/other"), None);
    assert_eq!(without_its_start(rest, "/target/debug/deps/lab-1"), None);
    assert_eq!(without_its_start(&[], "/target/debug/deps/lab-1"), None);
    let relays = HashSet::new();
    assert_eq!(leaks(rest, &relays, &Allowed::default()).len(), 4);
    let transport = Allowed {
        transport: true,
        programs: &["/usr/bin/obfs4proxy"],
        ..Allowed::default()
    };
    assert_eq!(leaks(rest, &relays, &transport).len(), 3);
    // Allowing a transport does not allow running any other program.
    let unnamed = Allowed {
        transport: true,
        ..Allowed::default()
    };
    assert_eq!(leaks(rest, &relays, &unnamed).len(), 4);
}

#[test]
fn a_transport_is_reached_where_it_listens_and_nowhere_else_on_loopback() {
    let log = r#"
301 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 3
301 bind(3, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
301 listen(3, 4096) = 0
301 getsockname(3, {sa_family=AF_INET, sin_port=htons(40123), sin_addr=inet_addr("127.0.0.1")}, [112 => 16]) = 0
300 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 9
300 connect(9, {sa_family=AF_INET, sin_port=htons(40123), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS (Operation now in progress)
301 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 7
301 connect(7, {sa_family=AF_INET, sin_port=htons(6000), sin_addr=inet_addr("198.18.0.20")}, 16) = -1 EINPROGRESS (Operation now in progress)
"#;
    let bridge: SocketAddr = "198.18.0.20:6000".parse().unwrap();
    let listener: SocketAddr = "127.0.0.1:40123".parse().unwrap();
    let relays = HashSet::from([bridge]);
    let transport = Allowed {
        transport: true,
        ..Allowed::default()
    };
    let read = calls(log);
    assert!(read.contains(&Call::Named(listener)), "{read:?}");
    assert_eq!(leaks(&read, &relays, &transport), Vec::<String>::new());
    // The same connection fails without a transport, as does one to a
    // loopback port that no socket of the run was given, or to the proxy
    // that the proxy settings name.
    assert_eq!(leaks(&read, &relays, &Allowed::default()).len(), 2);
    let elsewhere = Call::Connect("127.0.0.1:8118".parse().unwrap());
    assert_eq!(
        leaks(std::slice::from_ref(&elsewhere), &relays, &transport).len(),
        1
    );
    let bait: SocketAddr = "127.0.0.1:9".parse().unwrap();
    for followed in [
        vec![Call::Connect(bait)],
        vec![Call::Named(bait), Call::Connect(bait)],
        vec![Call::ConnectDatagram(bait)],
    ] {
        assert_eq!(
            leaks(&followed, &relays, &transport).len(),
            1,
            "{followed:?}"
        );
    }
    let named = Allowed {
        connections: &[bait],
        datagrams: &[bait],
        ..Allowed::default()
    };
    assert_eq!(leaks(&[Call::Connect(bait)], &relays, &named).len(), 1);
}

#[test]
fn a_run_leaves_only_what_its_scenario_keeps() {
    let left =
        |paths: &[&str]| -> Vec<String> { paths.iter().map(|path| (*path).to_owned()).collect() };
    let nothing = Allowed::default();
    assert_eq!(left_behind(&[], &nothing), Vec::<String>::new());
    let kept = Allowed {
        kept: &["proof"],
        left: &["hosts"],
        ..Allowed::default()
    };
    let state = left(&[
        "cache/proof/",
        "cache/proof/tor-state",
        "cache/proof/onion-keys",
        "cache/proof.private-6aaef07c/",
        "cache/proof.private-6aaef07c/tor-state",
        "hosts",
    ]);
    assert_eq!(left_behind(&state, &kept), Vec::<String>::new());
    // In a scenario that keeps nothing, each of these is a trace.
    assert_eq!(left_behind(&state, &nothing).len(), 6);
    for trace in [
        // Arti's own folders, a working folder, a file next to the state,
        // another application's state, and an in-memory folder.
        ".local/",
        ".local/share/arti/state/guards.json",
        "tmp/3f9a11c2/",
        "tmp/3f9a11c2/work/cache/dir.sqlite3",
        "cache/proof/.tor-state-41",
        "cache/proof/tor-state/",
        "cache/proof/guards.json",
        "cache/other/tor-state",
        "cache/proof-client/",
        "cache/proof.private-/tor-state",
        "cache/proof.private-net/tor-state",
        "cache/proof.privately/tor-state",
        "cache/proof.private-6aaef07c/guards.json",
        "/dev/shm/3f9a11c2",
        "hosts.bak",
    ] {
        assert_eq!(left_behind(&left(&[trace]), &kept).len(), 1, "{trace}");
    }
}

#[test]
fn relays_are_read_from_onionoos_answer() {
    let details = r#"{"relays":[{"or_addresses":["192.0.2.1:9001","[2001:db8::7]:443"]},{"or_addresses":["198.51.100.2:443"]}]}"#;
    assert_eq!(
        relay_addresses(details),
        HashSet::from([
            "192.0.2.1:9001".parse().unwrap(),
            "[2001:db8::7]:443".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        ])
    );
}

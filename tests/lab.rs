//! The lab: the crate on a private Tor network, for what the live Tor
//! network cannot show the same way for everyone: bridges, obfs4, and onion
//! services with their defences, proof of work, and clients replaced while
//! they run, whose figures each run prints. The network is built
//! from the distribution's C Tor in a container with no other network, so
//! the lab runs the same everywhere and, once its image is built, offline
//! (see `network.rs`).
//!
//! Each scenario runs a copy of this test binary under `strace`, with
//! `UNDERNEATH_LAB` set to the scenario's name and `UNDERNEATH_LAB_NETWORK`
//! to the folder that describes the network. The copy runs only that
//! scenario, through the crate's public interface, with a session on the
//! private network. The scenario's test then checks the record as the
//! proof does, with the lab's relays in place of the Tor network's, so a
//! connection to anything else fails it. A scenario through a bridge may
//! connect only to the bridge, and those with a transport's program may
//! also run it and connect to where it listens. The one that checks
//! bridges may also connect to a port of the bridge where nothing listens. Each scenario keeps its
//! state, and may leave nothing more.
//!
//! Every push runs the scenarios that show that nothing leaks and that each
//! feature works. Those that go by the clock are in the modules `recovery` and
//! `measure`, which run only when they are asked for, so that what a push waits
//! for stays short.
//!
//! The scenarios need the lab's container, which `cargo xtask lab` builds
//! before running them; they are ignored by default. One case the lab
//! cannot cover is a network that requires a protocol the build lacks,
//! because its authorities require only what C Tor itself supports.

#![expect(
    clippy::print_stderr,
    reason = "a lab shows the client's log where a scenario asks for it"
)]

mod lab {
    pub(crate) mod network;
}
mod support;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use underneath::bridge::{Bridge, Lookup, NotFetched, Request, Stage, Transport};
use underneath::names::{Source, lookup, lookup_addr};
use underneath::net::{TcpListener, TcpStream};
use underneath::onion::{ClientKey, Defences, OnionKey};
use underneath::private_network::DirectoryAuthority;
use underneath::{Config, Error, ErrorKind, Event, Keep, Net, Reach, Session, Way};

use lab::network::{
    self, ANSWER, CUT_PORT, DESTINATION, DESTINATION_NAME, ECHO_PORT, LARGE_PORT, PEER_PORTS,
};
use support::trace::{Allowed, Call, Printed, checked, traced};

/// The environment variables that name the scenario a copy of this binary
/// runs and the folder that describes the network.
const SCENARIO: &str = "UNDERNEATH_LAB";
const NETWORK: &str = "UNDERNEATH_LAB_NETWORK";

/// How long a scenario may take to reach its destination. An onion
/// service's first descriptor, or a bridge's first circuit, can take a
/// minute or more on a network this new.
const PATIENCE: Duration = Duration::from_secs(240);

/// The path of the obfs4 transport's program in the container.
const OBFS4: &str = "/usr/bin/obfs4proxy";

/// The path of snowflake's own client in the container.
const SNOWFLAKE: &str = "/usr/local/bin/snowflake-client";

// The scenarios, as run by the traced copy.

/// Runs the scenario that `UNDERNEATH_LAB` names, in a copy of this binary
/// under `strace`. Does nothing when the variable is not set.
#[test]
#[ignore = "run by each scenario, under strace"]
fn scenario() {
    let Ok(name) = std::env::var(SCENARIO) else {
        return;
    };
    if std::env::var_os("UNDERNEATH_LAB_TRACE").is_some() {
        let _ = tracing::subscriber::set_global_default(Printed);
    }
    let network = PathBuf::from(std::env::var_os(NETWORK).expect("the network's description"));
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(run(&name, &network));
}

/// Returns the stage at which `session` finds that `line` fails.
async fn failing(session: &Session, line: &str) -> Stage {
    let bridge = line.parse().expect("a bridge");
    let error = session
        .check_bridge(&bridge)
        .await
        .expect_err("a bridge that fails");
    match Error::of(&error).map(Error::kind) {
        Some(ErrorKind::Bridge(stage)) => stage,
        _ => panic!("not a bridge's failure: {error}"),
    }
}

/// Returns `line` with the character at `place` of its word `word` changed
/// to another, and not only to the other case: a fingerprint is the same in
/// both.
fn altered(line: &str, word: usize, place: usize) -> String {
    let mut words: Vec<String> = line.split(' ').map(str::to_owned).collect();
    let old = &words[word];
    let new = if old[place..].starts_with(['A', 'a']) {
        "B"
    } else {
        "A"
    };
    words[word] = format!("{}{new}{}", &old[..place], &old[place + 1..]);
    words.join(" ")
}

/// Tries bridges in a session that is given none and starts no program:
/// the lab's own, and lines that are wrong in one way each. A running
/// client, which has no bridge, goes on carrying connections.
async fn check_bridge(description: &Path) {
    let session = Session::new(on_network(description).sandboxed()).expect("a session");
    let plain = bridge(description, "bridge");
    let obfs4 = bridge(description, "bridge-obfs4");
    let paced: Bridge = obfs4
        .line()
        .replace("iat-mode=0", "iat-mode=2")
        .parse()
        .expect("a bridge");
    // The bridge may still be starting.
    patiently(&session, "the bridge", || session.check_bridge(&plain)).await;
    let webtunnel = bridge(description, "bridge-webtunnel");
    for bridge in [&plain, &obfs4, &paced, &webtunnel] {
        let took = session.check_bridge(bridge).await.expect("a bridge");
        eprintln!("figure: a bridge of {:?} in {took:?}", bridge.transport());
    }

    // The fingerprint, which follows the address.
    let (line, wrapped) = (plain.line(), obfs4.line());
    assert_eq!(
        failing(&session, &altered(line, 1, 5)).await,
        Stage::Identity
    );
    assert_eq!(
        failing(&session, &altered(wrapped, 2, 5)).await,
        Stage::Identity
    );
    // The bridge's key, in `cert=`: the bridge does not answer.
    let place = "cert=".len() + 40;
    assert_eq!(
        failing(&session, &altered(wrapped, 3, place)).await,
        Stage::Transport
    );
    // A port where nothing listens, and one where a relay speaks, but not
    // obfs4.
    let (addr, wrapped_at) = (plain.addr().to_string(), obfs4.addr().to_string());
    let closed = line.replace(&addr, &format!("{}:9", plain.addr().ip()));
    assert_eq!(failing(&session, &closed).await, Stage::Connection);
    let other = wrapped.replace(&wrapped_at, &addr);
    assert_eq!(failing(&session, &other).await, Stage::Transport);
    // A web server that has webtunnel at another path, one whose
    // certificate is not the one the line asks for, and a relay, which is
    // no web server.
    let tunnel = webtunnel.line();
    let (web_at, no_pin) = (webtunnel.addr().to_string(), tunnel.rfind(" cert="));
    for wrong in [
        tunnel.replace("/is/secret", "/is/other"),
        tunnel[..no_pin.expect("a pinned certificate")].to_owned(),
        tunnel.replace(&web_at, &addr),
    ] {
        assert_ne!(wrong, tunnel);
        assert_eq!(failing(&session, &wrong).await, Stage::Transport);
    }
    assert_eq!(
        failing(&session, &altered(tunnel, 2, 5)).await,
        Stage::Identity
    );
    // Where obfs4 is spoken, and no relay seen.
    let bare = line.replace(&addr, &wrapped_at);
    assert_eq!(failing(&session, &bare).await, Stage::Handshake);

    let destination = DESTINATION.to_string();
    assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
    assert_eq!(failing(&session, &closed).await, Stage::Connection);
    session.check_bridge(&obfs4).await.expect("a bridge");
    assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
}

/// A name of a web server that no resolver knows.
const NO_NAME: &str = "missing.example.net";

/// Reaches a webtunnel bridge by the line Tor gives out, whose server the
/// system looks up, and the destination by its name, which the system never
/// sees.
async fn webtunnel_named(description: &Path, destination: &str) {
    let given = bridge(description, "bridge-webtunnel-named");
    let missing = given.line().replace(network::WEB_NAME, NO_NAME);
    let config = on_network(description).sandboxed().bridge(given.clone());
    let session = Session::new(config).expect("a session");
    session.check_bridge(&given).await.expect("a bridge");
    assert_eq!(failing(&session, &missing).await, Stage::Connection);
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
    let named = format!("{DESTINATION_NAME}:{}", DESTINATION.port());
    assert_eq!(fetched(&session, &named).await.trim(), ANSWER);
}

/// Reaches a bridge through each kind of resolver, and says how long it took.
async fn dnstt(description: &Path, destination: &str) {
    let given = |way: &str| bridge(description, &format!("bridge-dnstt-{way}"));
    let config = on_network(description).sandboxed().bridge(given("other"));
    let session = Session::new(config).expect("a session");
    for way in ["https", "tls", "udp"] {
        let began = Instant::now();
        session.check_bridge(&given(way)).await.expect("a bridge");
        eprintln!(
            "figure: dnstt by {way} reaches a bridge in {:?}",
            began.elapsed()
        );
    }
    // Another key than the server's, which nothing answers to.
    let line = given("https").line().to_owned();
    let place = line
        .split(' ')
        .position(|word| word.starts_with("pubkey="))
        .expect("a key");
    let altered = altered(&line, place, "pubkey=".len() + 8);
    assert_eq!(failing(&session, &altered).await, Stage::Transport);
    // Its first resolver does not answer.
    let began = Instant::now();
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
    eprintln!("figure: a session by dnstt starts in {:?}", began.elapsed());
}

/// Reaches a bridge by a volunteer, and says how long it took.
async fn snowflake(description: &Path, destination: &str) {
    let given = bridge(description, "bridge-snowflake");
    let config = on_network(description).sandboxed().bridge(given.clone());
    let session = Session::new(config).expect("a session");
    let began = Instant::now();
    session.check_bridge(&given).await.expect("a bridge");
    eprintln!(
        "figure: snowflake reaches a bridge in {:?}",
        began.elapsed()
    );
    // No broker is there.
    let elsewhere = given.line().replace("/snowflake/", "/elsewhere/");
    assert_eq!(failing(&session, &elsewhere).await, Stage::Transport);
    let began = Instant::now();
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
    eprintln!(
        "figure: a session by snowflake starts in {:?}",
        began.elapsed()
    );
}

/// Keeps the system from looking any name up, until it is dropped: only the
/// hosts file answers.
struct NoResolver(Vec<u8>);

impl NoResolver {
    const SOURCES: &str = "/etc/nsswitch.conf";

    fn begin() -> Self {
        let before = std::fs::read(Self::SOURCES).expect("the system's sources of names");
        std::fs::write(Self::SOURCES, "hosts: files\n").expect("the hosts file alone");
        Self(before)
    }
}

impl Drop for NoResolver {
    fn drop(&mut self) {
        let _ = std::fs::write(Self::SOURCES, &self.0);
    }
}

/// Reaches the same bridge once more after the system's resolver has stopped
/// answering, where it was found before. Another session, which never found
/// it, does not.
async fn webtunnel_remembered(description: &Path, destination: &str) {
    let given = bridge(description, "bridge-webtunnel-named");
    let config = on_network(description).bridge(given.clone());
    let session = Session::new(config.clone()).expect("a session");
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
    let _none = NoResolver::begin();
    let other = Session::new(config).expect("a session");
    assert_eq!(failing(&other, given.line()).await, Stage::Connection);
    session.check_bridge(&given).await.expect("a bridge");
    session.reconnect().await.expect("a new connection");
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
}

/// Reaches the same bridge, and the service that gives bridges, by a resolver
/// of the application's, which hears of no other name, in strict mode.
async fn webtunnel_resolved(description: &Path, destination: &str) {
    let given = bridge(description, "bridge-webtunnel-named");
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let noted = std::sync::Arc::clone(&asked);
    let lookup = Lookup::by(move |name| {
        let found = match name.as_str() {
            network::WEB_NAME => Ok(vec![network::webtunnel_bridge().ip()]),
            network::SERVICE_NAME => Ok(vec![network::service().ip()]),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        };
        noted.lock().expect("the names").push(name);
        async move { found }
    });
    let config = on_network(description).strict().bridge_lookup(lookup);
    let session = Session::new(config.bridge(given.clone())).expect("a session");
    let request = service(description, "some");
    let bridges = session.fetch_bridges(&request).await.expect("bridges");
    assert_eq!(bridges.len(), 2);
    session.check_bridge(&given).await.expect("a bridge");
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
    let named = format!("{DESTINATION_NAME}:{}", DESTINATION.port());
    assert_eq!(fetched(&session, &named).await.trim(), ANSWER);
    let names: HashSet<String> = asked.lock().expect("the names").drain(..).collect();
    let expected = [network::WEB_NAME, network::SERVICE_NAME].map(str::to_owned);
    assert_eq!(names, HashSet::from(expected));
}

/// Returns a request to the lab's service that gives bridges, which answers
/// as `manner` says.
fn service(description: &Path, manner: &str) -> Request {
    let authority = std::fs::read(description.join("web/authority.der")).expect("the authority");
    let port = network::service().port();
    let url = format!("https://{}:{port}/{manner}/", network::SERVICE_NAME);
    Request::new().service(url, authority)
}

/// Asks for bridges in each manner, in a session that never starts, and
/// finds the one that works among them.
async fn fetch(description: &Path) {
    let session = Session::new(on_network(description).sandboxed()).expect("a session");
    let once = service(description, "once");
    let given = session.fetch_bridges(&once.clone().country("DE")).await;
    let given = given.expect("bridges");
    let mut worked = Vec::new();
    for bridge in &given {
        worked.push(session.check_bridge(bridge).await.is_ok());
    }
    assert_eq!(worked, [false, true]);
    // The program has its list: neither another country nor another session
    // has the service asked again.
    let other = Session::new(on_network(description)).expect("a session");
    for (session, country) in [(&session, "FR"), (&other, "DE")] {
        let again = session.fetch_bridges(&once.clone().country(country)).await;
        assert_eq!(again.expect("bridges"), given);
    }
    let unneeded = service(description, "unneeded");
    let bridges = session.fetch_bridges(&unneeded).await;
    assert_eq!(bridges.expect("an answer"), []);
    let none = service(description, "none");
    let error = session.fetch_bridges(&none).await.expect_err("no bridges");
    let kind = |error: &std::io::Error| Error::of(error).map(Error::kind);
    let expected = ErrorKind::NoBridges(NotFetched::NoneForCountry);
    assert_eq!(kind(&error), Some(expected));
    let defaults = session.fetch_bridges(&none.defaults()).await;
    assert_eq!(defaults.expect("bridges").len(), 2);
    // An authority of the web's does not vouch for the lab's service.
    let stranger = service(description, "some").service(
        format!(
            "https://{}:{}/some/",
            network::SERVICE_NAME,
            network::service().port()
        ),
        b"no certificate".as_slice(),
    );
    let error = session
        .fetch_bridges(&stranger)
        .await
        .expect_err("a stranger");
    let expected = ErrorKind::NoBridges(NotFetched::Unreachable);
    assert_eq!(kind(&error), Some(expected));
    assert!(!session.is_started());
}

/// Asks for bridges at an address that is given, in a session that looks no
/// name up.
async fn fetch_at(description: &Path) {
    let config = on_network(description).bridge_lookup(Lookup::refused());
    let session = Session::new(config).expect("a session");
    let request = service(description, "some");
    let error = session.fetch_bridges(&request).await.expect_err("a lookup");
    let kind = Error::of(&error).map(Error::kind);
    assert_eq!(kind, Some(ErrorKind::InvalidConfig));
    let request = request.at(network::service());
    let bridges = session.fetch_bridges(&request).await.expect("bridges");
    assert_eq!(bridges.len(), 2);
}

/// Returns `config` with every connection to a relay refused, as where they
/// are blocked.
fn without_relays(config: Config) -> Config {
    let relays = network::relays();
    config.on_relay_socket(move |_, relay| {
        if relays.contains(&relay.addr()) {
            return Err(std::io::Error::other("blocked"));
        }
        Ok(())
    })
}

/// Asks for bridges once the relays have failed, and starts by the one that
/// works; begins with it the next time, and does not ask again.
async fn reach_fetches(description: &Path, destination: &str) {
    let config = || {
        // Nothing works in the country, so the defaults are asked for.
        let reach = Reach::automatic().fetch_with(service(description, "blocked"));
        without_relays(on_network(description).reach(reach))
    };
    let (relays, kept, fetched) = (Way::Relays, Way::Kept, Way::Fetched);
    let started = Instant::now();
    let first = a_run_of(config(), destination).await;
    eprintln!(
        "figure: by a bridge asked for after {:?}",
        started.elapsed()
    );
    let went = [
        (relays, "tried"),
        (relays, "left"),
        (fetched, "tried"),
        (fetched, "used"),
    ];
    assert_eq!(ways(&first), went);
    let second = a_run_of(config(), destination).await;
    assert_eq!(ways(&second), [(kept, "tried"), (kept, "used")]);
    assert!(from_kept_state(&second), "{second:?}");
}

/// Asks for bridges through meek, and connects to nothing that is known to
/// lead to Tor or to give bridges.
async fn reach_fetches_hidden(description: &Path, destination: &str) {
    let reflector = bridge(description, "reflector");
    let request = service(description, "some").by_meek(reflector);
    let reach = Reach::automatic().never_direct().fetch_with(request);
    let events = a_run_of(on_network(description).reach(reach), destination).await;
    let fetched = Way::Fetched;
    assert_eq!(ways(&events), [(fetched, "tried"), (fetched, "used")]);
    // Nor is the service connected to where that is allowed, as long as one
    // of the meek bridges works.
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let noted = std::sync::Arc::clone(&seen);
    let config = on_network(description).on_relay_socket(move |_, relay| {
        noted.lock().expect("the addresses").push(relay.addr());
        Ok(())
    });
    let session = Session::new(config).expect("a session");
    let reflector = bridge(description, "reflector");
    let closed = SocketAddr::new(network::service().ip(), 9);
    let blocked = reflector.with_addr(closed).expect("an address");
    // What the automatic session was given is there for a call, which asks
    // nobody.
    let listed = session.fetch_bridges(&service(description, "some")).await;
    assert_eq!(listed.expect("bridges").len(), 2);
    assert!(seen.lock().expect("the addresses").is_empty());
    let request = service(description, "none")
        .defaults()
        .by_meek(blocked)
        .by_meek(reflector);
    let bridges = session.fetch_bridges(&request).await.expect("bridges");
    assert_eq!(bridges.len(), 2);
    let seen = seen.lock().expect("the addresses").clone();
    assert!(seen.contains(&closed), "{seen:?}");
    assert!(!seen.contains(&network::service()), "{seen:?}");
    // Without a bridge to go through, no session is made.
    let openly = service(description, "some");
    let reach = Reach::automatic().never_direct().fetch_with(openly);
    let refused = Session::new(on_network(description).reach(reach));
    assert!(refused.is_err());
}

/// Asks for bridges openly with none to begin with, though the relays would
/// do, and starts by the one that works; begins with it the next time.
async fn reach_fetches_without_relays(description: &Path, destination: &str) {
    let config = || {
        let reach = Reach::automatic().without_relays();
        on_network(description).reach(reach.fetch_with(service(description, "some")))
    };
    let (kept, fetched) = (Way::Kept, Way::Fetched);
    let first = a_run_of(config(), destination).await;
    assert_eq!(ways(&first), [(fetched, "tried"), (fetched, "used")]);
    let second = a_run_of(config(), destination).await;
    assert_eq!(ways(&second), [(kept, "tried"), (kept, "used")]);
}

/// Goes on by the other of two bridges once the client gets nowhere by the
/// one that answered a trial first, without asking again.
async fn reach_fetches_another(description: &Path, destination: &str) {
    let bridges = [network::bridge(), network::obfs4_bridge()];
    let seen = std::sync::Mutex::new((Vec::new(), None));
    let reach = Reach::automatic().fetch_with(service(description, "two"));
    let config = on_network(description)
        .reach(reach)
        .on_relay_socket(move |_, relay| {
            let addr = relay.addr();
            if addr == network::service() {
                return Ok(());
            }
            let (seen, failing) = &mut *seen.lock().expect("the addresses");
            if !bridges.contains(&addr) {
                return Err(std::io::Error::other("blocked"));
            }
            // The first connection to each is a trial, and the second one to
            // either is the client's.
            if seen.contains(&addr) && *failing.get_or_insert(addr) == addr {
                return Err(std::io::Error::other("cut off"));
            }
            seen.push(addr);
            Ok(())
        });
    let events = a_run_of(config, destination).await;
    let went = [
        (Way::Relays, "tried"),
        (Way::Relays, "left"),
        (Way::Fetched, "tried"),
        (Way::Fetched, "used"),
    ];
    assert_eq!(ways(&events), went);
}

/// Returns the lab's bridge at a port where nothing listens.
fn closed_bridge(description: &Path) -> Bridge {
    let bridge = bridge(description, "bridge");
    let closed = SocketAddr::new(bridge.addr().ip(), 9).to_string();
    bridge
        .line()
        .replace(&bridge.addr().to_string(), &closed)
        .parse()
        .expect("a bridge")
}

/// Returns what `events` say of the ways: each tried, and left or used.
fn ways(events: &[Event]) -> Vec<(Way, &'static str)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Trying { way, .. } => Some((*way, "tried")),
            Event::NotReached { way, .. } => Some((*way, "left")),
            Event::Ready { way, .. } => Some((*way, "used")),
            _ => None,
        })
        .collect()
}

/// Goes from a bridge that does not work to the relays, and begins with
/// those the next time.
async fn reach_falls_back(description: &Path, destination: &str) {
    let config = || {
        let closed = closed_bridge(description);
        let reach = Reach::automatic().prefer([closed]);
        on_network(description).reach(reach.fetch_with(service(description, "some")))
    };
    let (bridges, relays) = (Way::Bridges, Way::Relays);
    let first = a_run_of(config(), destination).await;
    let went = [
        (bridges, "tried"),
        (bridges, "left"),
        (relays, "tried"),
        (relays, "used"),
    ];
    assert_eq!(ways(&first), went);
    let second = a_run_of(config(), destination).await;
    assert_eq!(ways(&second), [(relays, "tried"), (relays, "used")]);
    assert!(from_kept_state(&second), "{second:?}");
}

/// Fails to reach a bridge that does not work, and tries nothing else,
/// though the relays would do.
async fn reach_never_direct(description: &Path) {
    let closed = closed_bridge(description);
    for reach in [
        Reach::from(Reach::automatic().never_direct().prefer([closed.clone()])),
        Reach::bridges([closed]),
    ] {
        let session = Session::new(on_network(description).reach(reach)).expect("a session");
        let started = tokio::time::timeout(Duration::from_secs(60), session.start())
            .await
            .expect("an end to the start");
        let error = started.expect_err("a start without a way");
        assert_eq!(
            Error::of(&error).map(Error::kind),
            Some(ErrorKind::TorUnreachable),
            "{error}"
        );
        session.close().expect("closed");
    }
}

/// The events a session has told.
type Told = std::sync::Arc<std::sync::Mutex<Vec<Event>>>;

/// Has `config` note each event in the list returned.
fn noting(config: Config) -> (Config, Told) {
    let told = Told::default();
    let noted = Told::clone(&told);
    let config = config.on_event(move |event| {
        noted.lock().expect("the events").push(event.clone());
    });
    (config, told)
}

/// Returns what has been told so far, and forgets it.
fn taken(told: &Told) -> Vec<Event> {
    std::mem::take(&mut told.lock().expect("the events"))
}

/// Serves an onion address in `session`, and returns it once it is reached.
async fn serving_onion(session: &Session) -> underneath::onion::OnionAddr {
    let net = session.net();
    let key = OnionKey::generate().expect("a key");
    let addr = key.onion_addr(80);
    session.add_onion_key(key).expect("the key");
    let listener = TcpListener::bind(&net, &addr).await.expect("listening");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"from the onion service\n").await;
            });
        }
    });
    answers(session, &addr).await;
    addr
}

/// Waits until the onion address `addr` of [`serving_onion`] answers.
async fn answers(session: &Session, addr: &underneath::onion::OnionAddr) {
    let net = session.net();
    let answer = patiently(session, "the onion service", || said(&net, addr)).await;
    assert_eq!(answer, "from the onion service\n");
}

/// Returns both ends of a connection to an onion address of `session`.
async fn onion_pair(session: &Session) -> (TcpStream, TcpStream) {
    let net = session.net();
    let key = OnionKey::generate().expect("a key");
    let addr = key.onion_addr(80);
    session.add_onion_key(key).expect("the key");
    let listener = TcpListener::bind(&net, &addr).await.expect("listening");
    let (connected, accepted) = tokio::join!(
        patiently(session, "the onion service", || TcpStream::connect(
            &net, &addr
        )),
        listener.accept(),
    );
    (connected, accepted.expect("a client").0)
}

/// Asserts that `held`, a stream of the way before, ends with an error.
async fn cut_off(held: &mut TcpStream) {
    let ended = tokio::time::timeout(Duration::from_secs(10), held.read(&mut [0; 1]))
        .await
        .expect("the end of the stream");
    assert!(ended.is_err(), "the stream ended as if in full: {ended:?}");
}

/// Goes from the relays to a bridge while the session runs and back, with a
/// stream open and an onion address listened on.
async fn reach_changed(description: &Path) {
    use std::sync::{Arc, Mutex};

    let connected = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&connected);
    let config = on_network(description).on_relay_socket(move |_, relay| {
        seen.lock().expect("the relays").push(relay.addr());
        Ok(())
    });
    let (config, told) = noting(config);
    let session = Session::new(config).expect("a session");
    let net = session.net();
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    let mut held = patiently(&session, "the echo", || TcpStream::connect(&net, echo)).await;
    let addr = serving_onion(&session).await;
    let (mut dialled, mut accepted) = onion_pair(&session).await;
    let bridge = bridge(description, "bridge");

    // What the session cannot use, and what allows the way it has.
    session
        .set_reach(Reach::bridges([]))
        .await
        .expect_err("a reach without a way");
    session.set_reach(Reach::automatic()).await.expect("kept");
    echoed(&mut held, "still\n").await;
    assert_eq!(session.way(), Some(Way::Relays));
    taken(&told);

    let began = Instant::now();
    let changed = session.set_reach(Reach::bridges([bridge.clone()]));
    // A connection made meanwhile waits for the new way or is told of it.
    let (changed, meanwhile) = tokio::join!(changed, TcpStream::connect(&net, echo));
    changed.expect("the bridge");
    eprintln!("figure: the way changed in {:?}", began.elapsed());
    if let Err(error) = meanwhile {
        eprintln!("figure: a connection made meanwhile failed: {error}");
    }
    assert_eq!(session.way(), Some(Way::Bridges));
    cut_off(&mut held).await;
    cut_off(&mut dialled).await;
    cut_off(&mut accepted).await;
    connected.lock().expect("the relays").clear();
    let mut next = patiently(&session, "the echo by the bridge", || {
        TcpStream::connect(&net, echo)
    })
    .await;
    echoed(&mut next, "by the bridge\n").await;
    answers(&session, &addr).await;
    eprintln!(
        "figure: the onion address answers after {:?}",
        began.elapsed()
    );
    let went = taken(&told);
    assert_eq!(
        ways(&went),
        [(Way::Bridges, "tried"), (Way::Bridges, "used")]
    );
    let address = addr.host().to_owned();
    let down = went.iter().filter(
        |event| matches!(event, Event::Unreachable { address: down, .. } if *down == address),
    );
    assert_eq!(down.count(), 1, "{went:?}");
    // Nothing but the bridge was connected to since.
    let since = connected.lock().expect("the relays").clone();
    assert!(
        since.iter().all(|relay| *relay == bridge.addr()),
        "{since:?}"
    );

    // Two changes at a time leave one client, on the way of the last.
    let (one, two) = tokio::join!(
        session.set_reach(Reach::direct()),
        session.set_reach(Reach::automatic().prefer([bridge.clone()]))
    );
    one.expect("the first");
    two.expect("the second");
    assert_eq!(session.way(), Some(Way::Bridges));
    session
        .set_reach(Reach::direct())
        .await
        .expect("the relays");
    assert_eq!(session.way(), Some(Way::Relays));
    answers(&session, &addr).await;
    // A stop during a change ends both.
    let (changed, ()) = tokio::join!(session.set_reach(Reach::bridges([bridge])), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        session.stop();
    });
    let error = changed.expect_err("a change cut short");
    assert_eq!(
        Error::of(&error).map(Error::kind),
        Some(ErrorKind::Stopped),
        "{error}"
    );
    session.close().expect("closed");
}

/// Leaves a bridge that fails while the session runs for the relays, by
/// itself. The bridge fails as if it had gone away: its connections end, and
/// none is made again.
async fn reach_leaves(description: &Path) {
    let bridge = bridge(description, "bridge-passing");
    let config = on_network(description).reach(Reach::automatic().prefer([bridge]));
    let (config, told) = noting(config);
    let session = Session::new(config).expect("a session");
    let net = session.net();
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    let mut stream = patiently(&session, "the echo", || TcpStream::connect(&net, echo)).await;
    echoed(&mut stream, "by the bridge\n").await;
    let addr = serving_onion(&session).await;
    assert_eq!(session.way(), Some(Way::Bridges));
    taken(&told);

    // The answer may be cut off with the rest, so it says nothing, and an
    // exit relay may refuse the stream.
    let cut = SocketAddr::new(DESTINATION.ip(), CUT_PORT);
    while !network::is_cut(description) {
        let _ = tokio::time::timeout(Duration::from_secs(10), said_at(&net, cut)).await;
    }
    let began = Instant::now();
    while session.way() != Some(Way::Relays) {
        assert!(
            began.elapsed() < Duration::from_secs(420),
            "{:?}",
            taken(&told)
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    eprintln!(
        "figure: the failed way was left after {:?}",
        began.elapsed()
    );
    cut_off(&mut stream).await;
    let went = taken(&told);
    assert_eq!(ways(&went), [(Way::Relays, "tried"), (Way::Relays, "used")]);
    assert!(
        went.iter()
            .any(|event| matches!(event, Event::Offline { .. })),
        "{went:?}"
    );
    assert_eq!(count(&went, &Event::Online), 1, "{went:?}");
    assert_eq!(
        fetched(&session, &DESTINATION.to_string()).await.trim(),
        ANSWER
    );
    answers(&session, &addr).await;
    session.close().expect("closed");
}

/// Tries bridges through a transport's program, which all of them share.
async fn check_bridge_by_program(description: &Path) {
    let transport = Transport::new(OBFS4, ["obfs4"]).expect("a transport");
    let session = Session::new(on_network(description).transport(transport)).expect("a session");
    let obfs4 = bridge(description, "bridge-obfs4");
    patiently(&session, "the bridge", || session.check_bridge(&obfs4)).await;
    let (one, two) = tokio::join!(session.check_bridge(&obfs4), session.check_bridge(&obfs4));
    one.expect("a bridge");
    two.expect("a bridge");
    assert_eq!(
        failing(&session, &altered(obfs4.line(), 2, 5)).await,
        Stage::Identity
    );
    let closed = obfs4.line().replace(
        &obfs4.addr().to_string(),
        &format!("{}:9", obfs4.addr().ip()),
    );
    assert_eq!(failing(&session, &closed).await, Stage::Transport);
    session.close().expect("closed");
}

/// Returns a configuration for the lab's network, from its description.
fn on_network(description: &Path) -> Config {
    let listed = std::fs::read_to_string(description.join("authorities")).expect("the authorities");
    let authorities = listed.lines().map(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        let [addr, v3, rsa, ed25519] = fields[..] else {
            panic!("an authority's line of four fields: {line}");
        };
        DirectoryAuthority::new(addr.parse().expect("an address"), v3, rsa, ed25519)
            .expect("an authority")
    });
    Config::new("lab").private_network(authorities)
}

/// Returns the bridge line in `file` of the network's description.
fn bridge(description: &Path, file: &str) -> Bridge {
    std::fs::read_to_string(description.join(file))
        .expect("a bridge line")
        .trim()
        .parse()
        .expect("a bridge")
}

/// Retries `attempt` until it succeeds, with new circuits in between,
/// because a network this new may not yet have what it needs.
async fn patiently<T, F: Future<Output = std::io::Result<T>>>(
    session: &Session,
    what: &str,
    mut attempt: impl FnMut() -> F,
) -> T {
    let started = Instant::now();
    loop {
        // Each attempt is given what is left of the patience, so one that
        // never returns fails in time too.
        let left = PATIENCE.saturating_sub(started.elapsed());
        let tried = match tokio::time::timeout(left, attempt()).await {
            Ok(tried) => tried,
            Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
        };
        match tried {
            Ok(done) => return done,
            Err(error) if started.elapsed() < PATIENCE => {
                eprintln!("{what}, not yet: {error}");
                session.renew_circuits();
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            Err(error) => panic!("{what}: {error}"),
        }
    }
}

/// Returns what the destination at `addr` answers through Tor, read until
/// the exit closes the stream.
async fn fetched(session: &Session, addr: &str) -> String {
    fetched_through(session, &session.net(), addr).await
}

/// Returns what the destination at `addr` answers through Tor on `net`, a
/// handle on `session`, read until the exit closes the stream.
async fn fetched_through(session: &Session, net: &Net, addr: &str) -> String {
    patiently(session, "the destination", || async {
        let mut stream = TcpStream::connect(net, addr).await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        Ok(answer)
    })
    .await
}

async fn run(name: &str, description: &Path) {
    let destination = DESTINATION.to_string();
    match name {
        "exit" => {
            let session = Session::new(on_network(description)).expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
            // Asleep, the next stream wakes the client; after a change of
            // network, streams take new circuits. Arti's mode cannot be
            // read from outside, so this shows only that streams still
            // work; the unit tests of `src/arti/` check what the calls
            // change.
            session.suspend();
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
            session.resume();
            session.network_changed();
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        "name" => {
            // The exit looks the name up; the session reads no hosts file.
            let session =
                Session::new(on_network(description).without_hosts_file()).expect("a session");
            let addr = format!("{DESTINATION_NAME}:{}", DESTINATION.port());
            assert_eq!(fetched(&session, &addr).await.trim(), ANSWER);
            // Streams to the name on a kept path: the first keeps it, the
            // second takes it, both by name.
            let keeping = session.net().isolated("kept").keeping_exit();
            for _ in 0..2 {
                assert_eq!(
                    fetched_through(&session, &keeping, &addr).await.trim(),
                    ANSWER
                );
            }
            let net = session.net();
            let found = patiently(&session, "the lookup", || lookup(&net, DESTINATION_NAME)).await;
            assert_eq!(found.source(), Source::Tor);
            assert_eq!(found.addresses(), [DESTINATION.ip()]);
            // The exit looks the address's name up too.
            let named = patiently(&session, "the lookup by address", || {
                lookup_addr(&net, DESTINATION.ip())
            })
            .await;
            assert_eq!(named.source(), Source::Tor);
            assert_eq!(named.names(), [DESTINATION_NAME]);
        }
        "bridge" => {
            let session =
                Session::new(on_network(description).bridge(bridge(description, "bridge")))
                    .expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        "obfs4" => {
            let transport = Transport::new(OBFS4, ["obfs4"]).expect("a transport");
            let session = Session::new(
                on_network(description)
                    .bridge(bridge(description, "bridge-obfs4"))
                    .transport(transport),
            )
            .expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        // The transport built in, at once and paced, in a session that
        // starts no program.
        "obfs4-built-in" | "obfs4-paced" => {
            let mut line = bridge(description, "bridge-obfs4").line().to_owned();
            if name == "obfs4-paced" {
                assert!(line.contains("iat-mode=0"), "{line}");
                line = line.replace("iat-mode=0", "iat-mode=2");
            }
            let session = Session::new(
                on_network(description)
                    .sandboxed()
                    .bridge(line.parse().expect("a bridge")),
            )
            .expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        "webtunnel" => {
            let session = Session::new(
                on_network(description)
                    .sandboxed()
                    .bridge(bridge(description, "bridge-webtunnel")),
            )
            .expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        "webtunnel-named" => webtunnel_named(description, &destination).await,
        "webtunnel-remembered" => webtunnel_remembered(description, &destination).await,
        "webtunnel-resolved" => webtunnel_resolved(description, &destination).await,
        "meek" => {
            let given = bridge(description, "bridge-meek");
            let config = on_network(description).sandboxed().bridge(given.clone());
            let session = Session::new(config).expect("a session");
            session.check_bridge(&given).await.expect("a bridge");
            let elsewhere = given.line().replace("/bridge/", "/elsewhere/");
            assert_eq!(failing(&session, &elsewhere).await, Stage::Transport);
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        "dnstt" => dnstt(description, &destination).await,
        "snowflake" => snowflake(description, &destination).await,
        "snowflake-client" => {
            let transport = Transport::new(SNOWFLAKE, ["snowflake"])
                .expect("a transport")
                .arg("-keep-local-addresses");
            let config = on_network(description)
                .transport(transport)
                .bridge(bridge(description, "bridge-snowflake-client"));
            let session = Session::new(config).expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
        }
        "fetch" => fetch(description).await,
        "fetch-at" => fetch_at(description).await,
        "reach-fetches" => reach_fetches(description, &destination).await,
        "reach-fetches-another" => reach_fetches_another(description, &destination).await,
        "reach-fetches-without-relays" => {
            reach_fetches_without_relays(description, &destination).await;
        }
        "reach-fetches-hidden" => reach_fetches_hidden(description, &destination).await,
        "reach-falls-back" => reach_falls_back(description, &destination).await,
        "reach-prefers" => {
            let reach = Reach::automatic().prefer([bridge(description, "bridge")]);
            let session = Session::new(on_network(description).reach(reach)).expect("a session");
            assert_eq!(fetched(&session, &destination).await.trim(), ANSWER);
            assert_eq!(session.way(), Some(Way::Bridges));
        }
        "reach-never-direct" => reach_never_direct(description).await,
        "reach-changed" => reach_changed(description).await,
        "reach-leaves" => reach_leaves(description).await,
        "check-bridge" => check_bridge(description).await,
        "check-bridge-program" => check_bridge_by_program(description).await,
        "onion" => {
            onion(
                description,
                Defences::new()
                    .with_introduction_rate(25, 200)
                    .with_introduction_points(3),
            )
            .await;
        }
        #[cfg(feature = "proof-of-work")]
        "proof-of-work" => onion(description, Defences::new().with_proof_of_work()).await,
        "clients" => clients(description).await,
        "circuits" => circuits(description).await,
        "kept" => kept(description).await,
        "exits" => tokio::time::timeout(Duration::from_secs(480), exits(description))
            .await
            .expect("the exits within eight minutes"),
        "early" => early(description).await,
        "unpublished" => unpublished(description).await,
        "reconnect" => reconnect(description).await,
        "entry-relays" => entry_relays(description).await,
        "outage" => outage(description).await,
        "silent-relay" => silent_relay(description).await,
        "silent-network" => silent_network(description).await,
        "downloads" => downloads(description).await,
        "moved" => moved(description).await,
        "far" => far(description).await,
        "latency" => latency(description).await,
        "bad-exits" => bad_exits(description).await,
        other => panic!("no scenario {other}"),
    }
}

/// Listens on an onion address defended by `defences` and reaches it from
/// the same session, reading what the listener writes until it closes the
/// stream; then listens on it again once the listener is gone.
async fn onion(description: &Path, defences: Defences) {
    let session = Session::new(on_network(description)).expect("a session");
    let key = OnionKey::generate().expect("a key").with_defences(defences);
    let addr = key.onion_addr(80);
    let address = key.address().to_owned();
    session.add_onion_key(key).expect("the key");
    let net = session.net();
    assert!(!session.is_onion_listened(&address));
    let listener = TcpListener::bind(&net, &addr).await.expect("listening");
    assert!(session.is_onion_listened(&address));
    let served = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = stream.write_all(b"from the onion service\n").await;
            });
        }
    });
    let answer = patiently(&session, "the onion service", || async {
        let mut stream = TcpStream::connect(&net, &addr).await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        Ok(answer)
    })
    .await;
    assert_eq!(answer, "from the onion service\n");
    // Its last listener gone, the address is listened on again at once,
    // in the same session, and reached again.
    served.abort();
    let _ = served.await;
    assert!(!session.is_onion_listened(&address));
    let listener = TcpListener::bind(&net, &addr)
        .await
        .expect("listening again");
    assert!(session.is_onion_listened(&address));
    let served = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = stream.write_all(b"again\n").await;
            });
        }
    });
    let answer = patiently(&session, "the onion service again", || async {
        let mut stream = TcpStream::connect(&net, &addr).await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        Ok(answer)
    })
    .await;
    assert_eq!(answer, "again\n");
    served.abort();
    // They are counted apart from streams through an exit relay.
    let metrics = session.metrics();
    assert!(metrics.onion_streams_opened >= 2, "{metrics:?}");
    assert!(metrics.onion_stream_open_time.is_some(), "{metrics:?}");
    assert_eq!(metrics.streams_opened, 0, "{metrics:?}");
    assert_eq!(metrics.stream_open_time, None, "{metrics:?}");
}

/// Listens on an onion address that reports its clients' circuits, and
/// reaches it over two circuits: streams on one circuit share an address in
/// `100::/64`, another circuit has another, and with the option off the
/// address is unspecified again, while the stream still knows its circuit.
async fn circuits(description: &Path) {
    let session = Session::new(on_network(description)).expect("a session");
    let key = OnionKey::generate().expect("a key");
    let addr = key.onion_addr(80);
    session.add_onion_key(key).expect("the key");
    let net = session.net();
    let listener = std::sync::Arc::new(TcpListener::bind(&net, &addr).await.expect("listening"));
    listener.set_circuit_addresses(true);
    assert!(listener.circuit_addresses());
    let serving = std::sync::Arc::clone(&listener);
    let served = tokio::spawn(async move {
        loop {
            let Ok((mut stream, from)) = serving.accept().await else {
                return;
            };
            // What the listener said, what the stream says, and its circuit
            // must agree.
            let circuit = stream.onion_circuit().expect("a stream with its circuit");
            let peer = stream.peer_addr();
            let line = if serving.circuit_addresses() {
                assert_eq!(peer.expect("a peer address"), from);
                assert_eq!(circuit.addr(), from);
                format!("{from}\n")
            } else {
                assert_eq!(peer.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
                assert!(from.ip().is_unspecified());
                format!("none {}\n", circuit.addr())
            };
            tokio::spawn(async move {
                let _ = stream.write_all(line.as_bytes()).await;
            });
        }
    });
    let answer = |net: Net| {
        let addr = addr.clone();
        async move {
            let mut stream = TcpStream::connect(&net, &addr).await?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await?;
            Ok(answer)
        }
    };
    let first = net.isolated("first");
    // The two streams are retried together: a retry renews the circuits,
    // so a second stream retried alone could come on another circuit.
    let (one, again) = patiently(&session, "two streams on the first circuit", || {
        let one = Box::pin(answer(first.clone()));
        let again = Box::pin(answer(first.clone()));
        async move { Ok((one.await?, again.await?)) }
    })
    .await;
    assert!(one.starts_with("[100::"), "{one}");
    assert_eq!(one, again, "two streams on one circuit");
    let second = net.isolated("second");
    let other = patiently(&session, "a second circuit", || answer(second.clone())).await;
    assert!(other.starts_with("[100::"), "{other}");
    assert_ne!(one, other, "two circuits");
    listener.set_circuit_addresses(false);
    let none = patiently(&session, "no circuit address", || answer(first.clone())).await;
    assert!(none.starts_with("none [100::"), "{none}");
    served.abort();
}

/// Starts a session on the lab's network that keeps its state, reaches the
/// destination, and ends it, sealing the state. Returns the events it
/// reported.
async fn a_run(description: &Path) -> Vec<Event> {
    a_run_of(on_network(description), &DESTINATION.to_string()).await
}

/// Runs a session of `config` as [`a_run`] does.
async fn a_run_of(config: Config, destination: &str) -> Vec<Event> {
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&events);
    let session =
        Session::new(config.on_event(move |event| seen.lock().unwrap().push(event.clone())))
            .expect("a session");
    assert_eq!(fetched(&session, destination).await.trim(), ANSWER);
    session
        .close()
        .expect("the state sealed as the session ends");
    drop(session);
    std::mem::take(&mut *events.lock().unwrap())
}

/// Returns how many of `events` are `wanted`.
fn count(events: &[Event], wanted: &Event) -> usize {
    events.iter().filter(|event| *event == wanted).count()
}

/// Returns whether the run whose `events` these are said it started from
/// the kept state, failing unless it said it was ready exactly once.
fn from_kept_state(events: &[Event]) -> bool {
    let ready: Vec<bool> = events
        .iter()
        .filter_map(|event| match event {
            Event::Ready {
                from_kept_state, ..
            } => Some(*from_kept_state),
            _ => None,
        })
        .collect();
    assert_eq!(ready.len(), 1, "{events:?}");
    ready[0]
}

/// Returns the file of the state kept on the lab's network, in the
/// scenario's own cache folder.
fn kept_state() -> PathBuf {
    let cache = PathBuf::from(std::env::var_os("XDG_CACHE_HOME").expect("a cache folder"));
    let folder = std::fs::read_dir(&cache)
        .expect("the cache folder")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("lab.private-"))
        })
        .expect("the private network's state folder");
    folder.join("tor-state")
}

/// The session's kept state, run after run: kept, started from, discarded
/// once a start from nothing shows it failed, and left alone when it
/// cannot be read at all.
async fn kept(description: &Path) {
    // The first run keeps its state.
    let first = a_run(description).await;
    assert_eq!(count(&first, &Event::StateDiscarded), 0, "{first:?}");
    assert_eq!(count(&first, &Event::StateNotKept), 0, "{first:?}");
    assert!(!from_kept_state(&first), "{first:?}");
    let state = kept_state();
    let sealed = std::fs::read(&state).expect("the sealed state");

    // The next starts from it: a state that did not open, or that the
    // client could not start with, would be discarded once a start from
    // nothing worked, and reported.
    let second = a_run(description).await;
    assert_eq!(count(&second, &Event::StateDiscarded), 0, "{second:?}");
    assert_eq!(count(&second, &Event::StateNotKept), 0, "{second:?}");
    assert!(from_kept_state(&second), "{second:?}");

    // A state made unreadable is discarded, once, when a start from
    // nothing works, and this run's state takes its place.
    std::fs::write(&state, vec![0; sealed.len()]).expect("a broken state");
    let third = a_run(description).await;
    assert_eq!(count(&third, &Event::StateDiscarded), 1, "{third:?}");
    assert!(!from_kept_state(&third), "{third:?}");
    let replaced = std::fs::read(&state).expect("the new state");
    assert!(
        replaced.iter().any(|byte| *byte != 0),
        "the broken state kept"
    );

    // Something in its place that cannot be opened as a file shows nothing
    // about a state: it is left alone, and the run keeps nothing.
    std::fs::remove_file(&state).expect("the state removed");
    std::fs::create_dir(&state).expect("a folder in its place");
    let fourth = a_run(description).await;
    assert_eq!(count(&fourth, &Event::StateNotKept), 1, "{fourth:?}");
    assert_eq!(count(&fourth, &Event::StateDiscarded), 0, "{fourth:?}");
    assert!(!from_kept_state(&fourth), "{fourth:?}");
    assert!(state.is_dir(), "the folder in its place was replaced");
    std::fs::remove_dir(&state).expect("the folder removed");
}

/// Returns the exit relay a stream to the destination's `port` on `net`
/// left through, as the destination saw it.
async fn exit_of(net: &Net, port: u16) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(net, SocketAddr::new(DESTINATION.ip(), port)).await?;
    let mut peer = String::new();
    stream.read_to_string(&mut peer).await?;
    // socat writes the address alone, which is the exit's.
    Ok(peer.trim().to_owned())
}

/// The options that choose a stream's exit keep the exits they promise,
/// and a stream through an exit behaves as the guide says: shut down for
/// writing while it still reads, ended once the far end ends it, peeked
/// at, and split into halves that work on tasks of their own.
async fn exits(description: &Path) {
    let session = Session::new(on_network(description)).expect("a session");
    let [first, second] = PEER_PORTS;

    // A kept exit carries every later stream to the host, on any port.
    let keeping = session.net().isolated("kept").keeping_exit();
    let kept = patiently(&session, "a kept exit", || exit_of(&keeping, first)).await;
    assert!(kept.starts_with("198.18.0."), "an exit's address: {kept}");
    for port in [first, second, first] {
        let again = exit_of(&keeping, port)
            .await
            .expect("a stream on the kept exit");
        assert_eq!(again, kept, "port {port}");
    }

    // An exit chosen to allow a later port carries the stream to it.
    let allowing = session.net().isolated("control").exit_allowing(&[second]);
    let control = patiently(&session, "an allowing exit", || exit_of(&allowing, first)).await;
    let data = exit_of(&allowing.sharing_exit(), second)
        .await
        .expect("a stream on the shared exit");
    assert_eq!(data, control);

    // A stream's own path carries a connection to another port beside it,
    // through the same exit, and never one to a private address.
    let beside = session.net().isolated("beside");
    let mut opened = patiently(&session, "a stream to go beside", || {
        TcpStream::connect(&beside, SocketAddr::new(DESTINATION.ip(), first))
    })
    .await;
    let mut its_exit = String::new();
    opened
        .read_to_string(&mut its_exit)
        .await
        .expect("the first stream's exit");
    let mut next = opened
        .connect_beside(SocketAddr::new(DESTINATION.ip(), second))
        .await
        .expect("a stream beside it");
    let mut next_exit = String::new();
    next.read_to_string(&mut next_exit)
        .await
        .expect("the second stream's exit");
    assert_eq!(next_exit.trim(), its_exit.trim());
    let private = opened
        .connect_beside(SocketAddr::from(([192, 168, 1, 1], second)))
        .await
        .expect_err("a private address through an exit");
    assert_eq!(
        private.kind(),
        std::io::ErrorKind::InvalidInput,
        "{private}"
    );

    // After a renewal nothing is kept: a new exit is chosen, which is
    // another one within a few renewals.
    let mut moved = false;
    for _ in 0..12 {
        session.renew_circuits();
        let now = patiently(&session, "a renewed exit", || exit_of(&keeping, first)).await;
        if now != kept {
            moved = true;
            break;
        }
    }
    assert!(moved, "every renewal kept {kept}");

    // A stream through an exit, shut down for writing, refuses later
    // writes and still reads the answer. Tor closes no direction alone, so
    // the far end sees no end until the stream is dropped.
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    let net = session.net();
    let mut stream = patiently(&session, "the echo", || TcpStream::connect(&net, echo)).await;
    stream.write_all(b"shut down\n").await.expect("a write");
    stream.shutdown().await.expect("a shutdown");
    let late = stream
        .write(b"late")
        .await
        .expect_err("a write after shutdown");
    assert_eq!(late.kind(), std::io::ErrorKind::BrokenPipe);
    let mut back = [0; 10];
    stream.read_exact(&mut back).await.expect("the echo");
    assert_eq!(&back, b"shut down\n");
    drop(stream);

    // A stream the far end ends reads to its end, and then its end again,
    // and is ready as closed for reading.
    let mut stream = TcpStream::connect(&net, DESTINATION)
        .await
        .expect("the destination");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .await
        .expect("the answer");
    assert_eq!(answer.trim(), ANSWER);
    let mut buf = [0; 8];
    assert_eq!(stream.read(&mut buf).await.expect("the end again"), 0);
    let ready = stream
        .ready(underneath::io::Interest::READABLE)
        .await
        .expect("readiness");
    assert!(ready.is_read_closed());

    // What has arrived is peeked at, and then read the same.
    let mut stream = TcpStream::connect(&net, echo).await.expect("the echo");
    stream.write_all(b"peeked\n").await.expect("a write");
    let mut seen = [0; 7];
    let mut peeked = 0;
    while peeked < seen.len() {
        peeked = stream.peek(&mut seen).await.expect("a peek");
    }
    let mut read = [0; 7];
    stream.read_exact(&mut read).await.expect("the read");
    assert_eq!((&seen, &read), (b"peeked\n", b"peeked\n"));

    // Halves on tasks of their own.
    let stream = TcpStream::connect(&net, echo).await.expect("the echo");
    let (mut reading, mut writing) = stream.into_split();
    let written = tokio::spawn(async move {
        writing.write_all(b"in halves\n").await?;
        writing.shutdown().await
    });
    let mut back = [0; 10];
    reading.read_exact(&mut back).await.expect("the echo");
    written.await.expect("the writer").expect("the write");
    assert_eq!(&back, b"in halves\n");
}

/// A stream returned before its connection is confirmed carries what is
/// written at once, on its own path and on a kept one, by address and by
/// name, and one that fails says why as a connection that waits does.
async fn early(description: &Path) {
    let session = Session::new(on_network(description).without_hosts_file()).expect("a session");
    let net = session.net();
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    // Builds the paths, so nothing below fails for want of one.
    let keeping = session.net().isolated("kept").keeping_exit();
    for net in [&net, &keeping] {
        patiently(&session, "the echo", || TcpStream::connect(net, echo)).await;
    }
    let by_name = format!("{DESTINATION_NAME}:{ECHO_PORT}");
    patiently(&session, "the echo by name", || {
        TcpStream::connect(&net, &by_name)
    })
    .await;

    // An exit of the lab refuses a stream now and then, and one returned early
    // has no second try.
    for net in [&net, &keeping] {
        let mut stream = patiently(&session, "an early stream", || {
            echoed_early(TcpStream::connect_early(net, echo))
        })
        .await;
        assert_eq!(stream.peer_addr().expect("the address"), echo);
        echoed(&mut stream, "and later\n").await;
    }
    patiently(&session, "an early stream by name", || {
        echoed_early(TcpStream::connect_early(&net, &by_name))
    })
    .await;

    // Nothing listens on the port, and no one has the name. An early stream
    // fails as one that waits does. For the name, an exit gives one of two
    // reasons, which can differ between two streams.
    let closed = format!("{}:9", DESTINATION.ip());
    for nowhere in [closed.as_str(), "missing.example.net:80"] {
        let waited = TcpStream::connect(&net, nowhere)
            .await
            .expect_err("a connection to nowhere");
        let mut stream = TcpStream::connect_early(&net, nowhere)
            .await
            .expect("a stream returned before the exit answers");
        let failed = stream.connected().await.expect_err("no connection");
        let read = stream.read(&mut [0; 8]).await.expect_err("no connection");
        let kind = |error| Error::of(error).map(Error::kind);
        assert_ne!(kind(&waited), None, "{nowhere}: {waited}");
        if nowhere == closed {
            assert_eq!(kind(&failed), kind(&waited), "{nowhere}: {failed}");
        } else {
            let either = [Some(ErrorKind::LookupFailed), Some(ErrorKind::Failed)];
            assert!(either.contains(&kind(&waited)), "{nowhere}: {waited}");
            assert!(either.contains(&kind(&failed)), "{nowhere}: {failed}");
        }
        assert_eq!(kind(&read), kind(&failed), "{nowhere}: {read}");
        eprintln!("figure: {nowhere} fails with {:?}", kind(&failed));
    }
}

/// Writes on the early stream that `connecting` gives before it is confirmed,
/// and returns it once the echo is back and it is.
async fn echoed_early(
    connecting: impl Future<Output = std::io::Result<TcpStream>>,
) -> std::io::Result<TcpStream> {
    let mut stream = connecting.await?;
    stream.write_all(b"at once\n").await?;
    let mut back = [0; 8];
    stream.read_exact(&mut back).await?;
    assert_eq!(&back, b"at once\n");
    stream.connected().await?;
    Ok(stream)
}

/// Serves each stream on the onion address `listener` listens on: a line
/// of greeting, then every line it reads, back.
fn serve(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if stream.write_all(b"hello\n").await.is_err() {
                    return;
                }
                let mut buffer = [0; 256];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    })
}

/// Returns a session on the lab's network that keeps nothing and holds the
/// client key `key`.
fn client(description: &Path, key: &ClientKey) -> Session {
    Session::new(
        on_network(description)
            .keep(Keep::Nothing)
            .client_keys([key.clone()]),
    )
    .expect("a session")
}

/// Opens a stream to `addr` and reads the greeting.
async fn greeted(session: &Session, addr: &str) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(&session.net(), addr).await?;
    let mut greeting = [0; 6];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(&greeting, b"hello\n");
    Ok(stream)
}

/// Sends `line` on `stream` and asserts it comes back.
async fn echoed(stream: &mut TcpStream, line: &str) {
    stream.write_all(line.as_bytes()).await.expect("a write");
    let mut back = vec![0; line.len()];
    stream.read_exact(&mut back).await.expect("the line back");
    assert_eq!(back, line.as_bytes());
}

/// Whether `error` is the refusal of a client whose key the address no
/// longer admits.
fn turned_away(error: &std::io::Error) -> bool {
    matches!(
        Error::of(error).map(Error::kind),
        Some(ErrorKind::OnionWrongKey | ErrorKind::OnionNeedsKey)
    )
}

/// Keeps an onion address that admits A from being published while A holds
/// a stream to it, then publishes it again. Checks that the address is
/// reported unreachable and waited for while it is not published, that
/// A's stream carries lines throughout, and that once it is published
/// again a new session with A's key reaches it and it is reported
/// reachable. The new session may find the descriptor uploaded before,
/// which stays valid, so it shows the address still serves, not that a
/// new descriptor was uploaded.
async fn unpublished(description: &Path) {
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = events.clone();
    let service = Session::new(on_network(description).on_event(move |event| match event {
        Event::Reachable { .. } => seen.lock().expect("the list").push((Instant::now(), true)),
        Event::Unreachable { .. } => seen.lock().expect("the list").push((Instant::now(), false)),
        _ => {}
    }))
    .expect("a session");
    let key = OnionKey::generate().expect("a key");
    let address = key.address().to_owned();
    let addr = key.onion_addr(80).to_string();
    let a = ClientKey::generate(&address).expect("a client key");
    let again = key.clone();
    service
        .add_onion_key(key.with_client(a.public_key()))
        .expect("the key");
    let listener = TcpListener::bind(&service.net(), &addr)
        .await
        .expect("listening");
    let served = serve(listener);
    let reachable_soon = || async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some((_, true)) = events.lock().expect("the list").last() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .is_ok()
    };

    // A client's introduction shows the address reachable, as a whole
    // round of uploads may not end on the lab's network.
    let for_a = client(description, &a);
    let mut held = patiently(&for_a, "A", || greeted(&for_a, &addr)).await;
    echoed(&mut held, "before\n").await;
    assert!(
        reachable_soon().await,
        "not reported reachable once A reached it"
    );

    let paused = Instant::now();
    service
        .set_onion_published(&address, false)
        .expect("kept from being published");
    let reported = |reachable: bool, since: Instant| {
        events
            .lock()
            .expect("the list")
            .iter()
            .find(|(at, was)| *at > since && *was == reachable)
            .map(|(at, _)| at.duration_since(since))
    };
    let unreachable = loop {
        if let Some(after) = reported(false, paused) {
            break after;
        }
        assert!(paused.elapsed() < PATIENCE, "never reported unreachable");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    echoed(&mut held, "during\n").await;

    let resumed = Instant::now();
    service
        .set_onion_published(&address, true)
        .expect("published again");
    let for_new = client(description, &a);
    drop(
        patiently(&for_new, "a new session with A's key", || {
            greeted(&for_new, &addr)
        })
        .await,
    );
    assert!(reachable_soon().await, "not reported reachable again");
    let reachable = reported(true, resumed).expect("reported reachable again");
    echoed(&mut held, "after\n").await;
    // The key given again with no clients waits for a new listener: the
    // running address keeps admitting A alone, published or not.
    service.add_onion_key(again).expect("the key");
    for published in [false, true] {
        service
            .set_onion_published(&address, published)
            .expect("published or not");
        assert_eq!(service.onion_clients(&address), Some(vec![a.public_key()]));
    }
    served.abort();
    eprintln!(
        "figure: reported unreachable {:.1} s after publishing stopped",
        unreachable.as_secs_f64()
    );
    eprintln!(
        "figure: reported reachable {:.1} s after publishing resumed",
        reachable.as_secs_f64()
    );
    eprintln!("figure: A's stream carried lines before, during and after");
}

/// Replaces the clients of an onion address while it is listened on: it
/// admits A and B, then A and C. Measures, from the change, when a client
/// with B's key that has not read a descriptor before is turned away, and
/// when C first connects; checks that A's open stream is untouched, that
/// the address never becomes unreachable, and records whether B's own
/// session, which read the old descriptor, can still connect.
async fn clients(description: &Path) {
    let unreachable = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = unreachable.clone();
    let service = Session::new(on_network(description).on_event(move |event| {
        if let Event::Unreachable { .. } = event {
            seen.lock().expect("the list").push(Instant::now());
        }
    }))
    .expect("a session");
    let key = OnionKey::generate().expect("a key");
    let address = key.address().to_owned();
    let addr = key.onion_addr(80).to_string();
    let [a, b, c] = [(); 3].map(|()| ClientKey::generate(&address).expect("a client key"));
    service
        .add_onion_key(key.with_clients([a.public_key(), b.public_key()]))
        .expect("the key");
    let listener = TcpListener::bind(&service.net(), &addr)
        .await
        .expect("listening");
    let served = serve(listener);

    let for_a = client(description, &a);
    let mut held = patiently(&for_a, "A", || greeted(&for_a, &addr)).await;
    echoed(&mut held, "before\n").await;
    let for_b = client(description, &b);
    drop(patiently(&for_b, "B", || greeted(&for_b, &addr)).await);

    let changed = Instant::now();
    service
        .set_onion_clients(&address, [a.public_key(), c.public_key()])
        .expect("the new clients");
    assert_eq!(
        service.onion_clients(&address),
        Some(vec![a.public_key(), c.public_key()])
    );
    echoed(&mut held, "during\n").await;

    // A session with B's key that has read no descriptor yet: admitted
    // while the old descriptor stands, turned away once the new one does.
    let mut admitted_fresh = 0;
    let refused = loop {
        assert!(
            changed.elapsed() < PATIENCE,
            "a new client with B's key was never turned away"
        );
        let fresh = client(description, &b);
        match greeted(&fresh, &addr).await {
            Ok(_) => admitted_fresh += 1,
            Err(error) if turned_away(&error) => {
                break (changed.elapsed(), Error::of(&error).map(Error::kind));
            }
            Err(error) => eprintln!("a new client with B's key, not yet decided: {error}"),
        }
        drop(fresh);
        tokio::time::sleep(Duration::from_secs(5)).await;
    };

    let for_c = client(description, &c);
    drop(patiently(&for_c, "C", || greeted(&for_c, &addr)).await);
    let c_connected = changed.elapsed();

    // B's own session holds the old descriptor and its introduction points.
    let old_b = match greeted(&for_b, &addr).await {
        Ok(_) => "connects".to_owned(),
        Err(error) => format!("fails: {error}"),
    };
    echoed(&mut held, "after\n").await;
    drop(patiently(&for_a, "A again", || greeted(&for_a, &addr)).await);

    let unreachable: Vec<Duration> = unreachable
        .lock()
        .expect("the list")
        .iter()
        .filter(|at| **at > changed)
        .map(|at| at.duration_since(changed))
        .collect();
    eprintln!("figure: new clients with B's key admitted after the change: {admitted_fresh}");
    eprintln!(
        "figure: a new client with B's key turned away {:.1} s after the change, as {:?}",
        refused.0.as_secs_f64(),
        refused.1
    );
    eprintln!(
        "figure: C first connected {:.1} s after the change",
        c_connected.as_secs_f64()
    );
    eprintln!(
        "figure: B's own session, {:.1} s after the change, {old_b}",
        changed.elapsed().as_secs_f64()
    );
    eprintln!("figure: A's stream carried lines before, during and after the change");
    eprintln!("figure: the address became unreachable after the change: {unreachable:?}");
    assert!(unreachable.is_empty(), "the address became unreachable");
    served.abort();
}

/// Reconnects a session to its relays: with no way to them, the call fails
/// and an open stream goes on; with one, that stream ends, and the next
/// goes over a connection made since. An onion address listened on is
/// reached again after it.
async fn reconnect(description: &Path) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let closed = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(Mutex::new(Vec::new()));
    let (way, seen) = (Arc::clone(&closed), Arc::clone(&connected));
    let config = on_network(description).on_relay_socket(move |_, relay| {
        if way.load(Ordering::SeqCst) {
            return Err(std::io::ErrorKind::NetworkUnreachable.into());
        }
        seen.lock().expect("the relays").push(relay.addr());
        Ok(())
    });
    let session = Session::new(config).expect("a session");
    // Nothing to replace before the client has started, which this does not
    // do.
    session.reconnect().await.expect("nothing to reconnect");
    assert!(!session.is_started());

    let net = session.net();
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    let mut held = patiently(&session, "the echo", || TcpStream::connect(&net, echo)).await;
    echoed(&mut held, "before\n").await;

    let key = OnionKey::generate().expect("a key");
    let addr = key.onion_addr(80);
    session.add_onion_key(key).expect("the key");
    let listener = TcpListener::bind(&net, &addr).await.expect("listening");
    let served = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"from the onion service\n").await;
            });
        }
    });
    let answer = patiently(&session, "the onion service", || said(&net, &addr)).await;
    assert_eq!(answer, "from the onion service\n");
    // Retries may have renewed the circuits, but not ended the stream.
    echoed(&mut held, "meanwhile\n").await;

    closed.store(true, Ordering::SeqCst);
    let error = session.reconnect().await.expect_err("no way to a relay");
    assert_eq!(
        Error::of(&error).map(Error::kind),
        Some(ErrorKind::TorUnreachable)
    );
    echoed(&mut held, "still\n").await;

    closed.store(false, Ordering::SeqCst);
    connected.lock().expect("the relays").clear();
    session.reconnect().await.expect("reconnected");
    let ended = tokio::time::timeout(Duration::from_secs(10), held.read(&mut [0; 1]))
        .await
        .expect("the end of the stream");
    assert!(ended.is_err(), "the stream ended as if in full: {ended:?}");
    // Each trial was set up as any connection to a relay is.
    assert!(!connected.lock().expect("the relays").is_empty());

    // Every connection from before is cut, so this one is new.
    let mut next = patiently(&session, "the echo again", || {
        TcpStream::connect(&net, echo)
    })
    .await;
    echoed(&mut next, "after\n").await;
    // The onion address is set up again over the new connections.
    let began = Instant::now();
    let answer = patiently(&session, "the onion service again", || said(&net, &addr)).await;
    assert_eq!(answer, "from the onion service\n");
    eprintln!("figure: reached again after {:?}", began.elapsed());
    served.abort();
}

/// Which relays a session can reach, and which it has.
#[derive(Default)]
struct Ways {
    /// The relays that a reconnect has tried, while one goes on.
    tried: Option<HashSet<SocketAddr>>,
    /// The relays that refuse connections.
    gone: HashSet<SocketAddr>,
    /// How many of the relays asked for next will refuse them from then on.
    going: usize,
    no_network: bool,
    reached: HashSet<SocketAddr>,
    /// What the session reported of its connection, and when.
    told: Vec<(Instant, Event)>,
}

impl Ways {
    /// Lets a connection to `relay` go ahead, or fails it.
    fn admit(&mut self, relay: SocketAddr) -> std::io::Result<()> {
        // The connections of a client are cut only once each relay is
        // reached again.
        if let Some(tried) = &mut self.tried
            && tried.insert(relay)
        {
            return Ok(());
        }
        if self.no_network {
            return Err(std::io::ErrorKind::NetworkUnreachable.into());
        }
        if self.going > 0 && self.gone.insert(relay) {
            self.going -= 1;
        }
        if self.gone.contains(&relay) {
            return Err(std::io::ErrorKind::ConnectionRefused.into());
        }
        self.reached.insert(relay);
        Ok(())
    }
}

/// Starts a session that reaches the relays as the ways it is returned with
/// say, then cuts its connections and changes the ways by `change`. Returns
/// also the relays it had reached.
async fn started_and_cut(
    description: &Path,
    change: impl FnOnce(&mut Ways),
) -> (
    Session,
    std::sync::Arc<std::sync::Mutex<Ways>>,
    HashSet<SocketAddr>,
) {
    let ways = std::sync::Arc::new(std::sync::Mutex::new(Ways::default()));
    let asked = std::sync::Arc::clone(&ways);
    let config = on_network(description)
        .on_relay_socket(move |_, relay| asked.lock().expect("the ways").admit(relay.addr()));
    let told = std::sync::Arc::clone(&ways);
    let config = config.on_event(move |event| {
        if matches!(event, Event::Offline { .. } | Event::Online) {
            let mut ways = told.lock().expect("the ways");
            ways.told.push((Instant::now(), event.clone()));
        }
    });
    let session = Session::new(config).expect("a session");
    let net = session.net();
    let answered = patiently(&session, "the destination", || said_at(&net, DESTINATION)).await;
    assert_eq!(answered.trim(), ANSWER);
    ways.lock().expect("the ways").tried = Some(HashSet::new());
    session.reconnect().await.expect("reconnected");
    let reached = {
        let mut ways = ways.lock().expect("the ways");
        ways.tried = None;
        change(&mut ways);
        std::mem::take(&mut ways.reached)
    };
    (session, ways, reached)
}

/// Has a client lose the relays it enters by while it carries many isolated
/// streams: it goes to few others.
async fn entry_relays(description: &Path) {
    let (session, ways, before) = started_and_cut(description, |ways| ways.going = 3).await;
    let took = many(&session).await;
    let reached = ways.lock().expect("the ways").reached.clone();
    let others = reached.difference(&before).count();
    eprintln!("figure: {others} other relays entered by, every stream served in {took:?}");
    assert!(others <= 3, "{others} other relays");
}

/// Has a client lose the network for ten seconds: its streams go on soon after
/// it is back, by few relays.
async fn outage(description: &Path) {
    const LASTS: Duration = Duration::from_secs(10);
    let (session, ways, before) = started_and_cut(description, |ways| ways.no_network = true).await;
    let (took, ()) = tokio::join!(many(&session), async {
        tokio::time::sleep(LASTS).await;
        ways.lock().expect("the ways").no_network = false;
    });
    let after = took.saturating_sub(LASTS);
    let reached = ways.lock().expect("the ways").reached.clone();
    let others = reached.difference(&before).count();
    eprintln!("figure: {others} other relays entered by, every stream served {after:?} after");
    assert!(others <= 3, "{others} other relays");
    // The Tor client leaves a relay that failed alone for half a minute.
    assert!(after < Duration::from_secs(20), "served {after:?} after");
}

/// Has the relays that a client entered by take in and send nothing more,
/// without a word: the streams on them end in seconds, and new ones go by
/// others.
async fn silent_relay(description: &Path) {
    let (session, ways, mut before) = started_and_cut(description, |_| ()).await;
    let mut held = held_stream(&session).await;
    let reached = ways.lock().expect("the ways").reached.clone();
    before.extend(&reached);
    // The one that carries the stream is the one it stops without.
    let mut silenced = None;
    for relay in reached {
        let began = Instant::now();
        network::silence(description, &HashSet::from([relay]));
        let echoed = tokio::time::timeout(Duration::from_secs(2), echoes(&mut held));
        if echoed.await.is_err() {
            silenced = Some(began);
            break;
        }
    }
    let began = silenced.expect("a relay that carries the stream");
    let ((), took) = tokio::join!(
        async {
            let ended = tokio::time::timeout(PATIENCE, async { while echoes(&mut held).await {} });
            ended.await.expect("the stream ended");
            eprintln!("figure: a stream ended after {:?}", began.elapsed());
            assert!(began.elapsed() < Duration::from_secs(20));
        },
        many(&session)
    );
    let reached = ways.lock().expect("the ways").reached.clone();
    let others = reached.difference(&before).count();
    eprintln!(
        "figure: {} relays known, {others} others entered by, every stream served in {took:?}",
        before.len()
    );
    assert!(others <= 3, "{others} other relays");
    assert!(took < Duration::from_secs(25), "served in {took:?}");
}

/// Has the machine move to another address while a stream is open: new streams
/// are served in seconds.
async fn moved(description: &Path) {
    network::move_to(description, 0);
    let home = std::sync::Arc::new(std::sync::Mutex::new(network::HOMES[0]));
    let at = std::sync::Arc::clone(&home);
    let config = on_network(description)
        .on_relay_socket(move |socket, _| socket.bind((*at.lock().expect("a home"), 0).into()));
    let session = Session::new(config).expect("a session");
    let mut held = held_stream(&session).await;
    let echoing = async {
        while echoes(&mut held).await {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(3), echoing).await;
    assert!(ended.is_err(), "the stream ended before the move");

    network::move_to(description, 1);
    *home.lock().expect("a home") = network::HOMES[1];
    let began = Instant::now();
    let (ended, took) = tokio::join!(
        async {
            let ended = tokio::time::timeout(PATIENCE, async { while echoes(&mut held).await {} });
            ended.await.expect("the stream ended");
            began.elapsed()
        },
        many(&session)
    );
    eprintln!("figure: a stream ended after {ended:?}, every new one served in {took:?}");
    assert!(took < Duration::from_secs(5), "served in {took:?}");
}

/// Has the network carry nothing for a few seconds, without a word: a stream
/// goes on after it, and new ones are served.
async fn silent_network(description: &Path) {
    const LASTS: Duration = Duration::from_secs(40);
    let (session, ways, _) = started_and_cut(description, |_| ()).await;
    let mut held = held_stream(&session).await;
    network::silence(description, &network::relays());
    let began = Instant::now();
    let (echoed, took, ()) = tokio::join!(
        async {
            let echoed = echoes(&mut held).await;
            eprintln!(
                "figure: the open stream went on: {echoed}, after {:?}",
                began.elapsed()
            );
            echoed
        },
        many(&session),
        async {
            tokio::time::sleep(LASTS).await;
            network::silence(description, &HashSet::new());
        }
    );
    eprintln!("figure: every stream served in {took:?}");
    assert!(echoed, "the open stream ended");
    assert!(took < LASTS + Duration::from_secs(5), "served in {took:?}");
    // The session looks every so often whether it is offline.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let told: Vec<(Duration, Event)> = {
        let ways = ways.lock().expect("the ways");
        let told = ways.told.iter();
        told.map(|(at, event)| (at.duration_since(began), event.clone()))
            .collect()
    };
    eprintln!("figure: told {told:?}");
    assert!(matches!(
        told.as_slice(),
        [(offline, Event::Offline { .. }), (_, Event::Online)] if *offline < LASTS
    ));
}

/// Reads on several streams through an outage, over links that take as long as
/// long ones do: every one goes on, though a relay may wait to send again for
/// as long as the outage lasted.
async fn downloads(description: &Path) {
    const LINKS: &str = "delay 25ms 5ms rate 40mbit";
    const LASTS: Duration = Duration::from_secs(40);
    let (session, _, _) = started_and_cut(description, |_| ()).await;
    network::slow(description, LINKS);
    session.reconnect().await.expect("reconnected");
    let large = SocketAddr::new(DESTINATION.ip(), LARGE_PORT);
    let mut streams = Vec::new();
    for number in 0..8 {
        let net = session.net().isolated(&format!("download {number}"));
        streams.push(patiently(&session, "the server", || TcpStream::connect(&net, large)).await);
    }
    let (returns, returned) = tokio::sync::watch::channel(None);
    let mut under_way = tokio::task::JoinSet::new();
    for mut stream in streams {
        let returned = returned.clone();
        under_way.spawn(async move {
            let mut data = vec![0; 16 * 1024];
            loop {
                let read = stream.read(&mut data).await.expect("the download goes on");
                assert!(read > 0, "the download ended");
                let back: Option<Instant> = *returned.borrow();
                if let Some(back) = back {
                    return back.elapsed();
                }
            }
        });
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    network::silence_beside(description, &network::relays(), LINKS);
    tokio::time::sleep(LASTS).await;
    network::slow(description, LINKS);
    returns.send_replace(Some(Instant::now()));
    let all = tokio::time::timeout(LASTS + Duration::from_secs(20), under_way.join_all());
    let mut took = all.await.expect("every download goes on");
    took.sort_unstable();
    eprintln!("figure: the downloads went on after {took:?}");
}

/// Opens isolated streams, one after another and many at once, over links that
/// take as long and lose as much as long ones do.
async fn far(description: &Path) {
    let (session, _, _) = started_and_cut(description, |_| ()).await;
    network::slow(description, "delay 25ms 10ms loss 0.5%");
    // Whatever was ready was built over fast links.
    session.reconnect().await.expect("reconnected");
    let net = session.net();
    patiently(&session, "the destination", || said_at(&net, DESTINATION)).await;
    let mut alone = Vec::new();
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let began = Instant::now();
        let opened = TcpStream::connect(&session.net().fresh(), DESTINATION).await;
        alone.push((began.elapsed(), opened.is_ok()));
    }
    let failed = shown("alone", alone);
    let together = at_once(&session, 30).await;
    let failed = failed + shown("together", together);
    let metrics = session.metrics();
    eprintln!("figure: {metrics:?}");
    assert_eq!(metrics.condition, underneath::Condition::Online);
    assert!(metrics.streams_opened >= 50 && metrics.circuits_built >= 50);
    assert!(metrics.relay_connections > 0 && metrics.circuits_ready > 0);
    assert!(metrics.bytes_received > 0 && metrics.bytes_sent > 0);
    // Two ways of 15 to 35 ms, and the system smooths what it measures.
    let round_trip = metrics.relay_round_trip.expect("a round trip");
    assert!(
        (20..200).contains(&round_trip.as_millis()),
        "{round_trip:?}"
    );
    assert!(failed <= 2, "{failed} failed");
}

/// Measures how long a small exchange takes over long links: on a stream
/// opened for it, with the data sent early or not, and beside a large transfer
/// on the same path and on another.
async fn latency(description: &Path) {
    let (session, _, _) = started_and_cut(description, |_| ()).await;
    network::slow(description, "delay 25ms 5ms rate 20mbit");
    session.reconnect().await.expect("reconnected");
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    let net = session.net().isolated("page");
    let mut held = patiently(&session, "the echo", || TcpStream::connect(&net, echo)).await;
    let (mut confirmed, mut early) = (Vec::new(), Vec::new());
    for _ in 0..20 {
        let began = Instant::now();
        let mut stream = TcpStream::connect(&net, echo).await.expect("a stream");
        exchange(&mut stream).await;
        confirmed.push(began.elapsed());
        let began = Instant::now();
        let mut stream = TcpStream::connect_early(&net, echo).await.expect("one");
        exchange(&mut stream).await;
        early.push(began.elapsed());
    }
    let (confirmed, early) = (median(confirmed), median(early));
    eprintln!("figure: a first answer after {confirmed:?}, and {early:?} with early data");

    let alone = median(exchanges(&mut held).await);
    let mut beside = Vec::new();
    for key in ["page", "download"] {
        let net = session.net().isolated(key);
        let large = patiently(&session, "the echo", || TcpStream::connect(&net, echo)).await;
        let (mut reader, mut writer) = large.into_split();
        let writing = tokio::spawn(async move {
            let data = vec![7; 16 * 1024];
            while writer.write_all(&data).await.is_ok() {}
        });
        let reading = tokio::spawn(async move {
            let mut data = vec![0; 16 * 1024];
            while reader.read(&mut data).await.is_ok_and(|read| read > 0) {}
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        beside.push(median(exchanges(&mut held).await));
        writing.abort();
        reading.abort();
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    eprintln!(
        "figure: an exchange takes {alone:?} alone, {:?} beside a transfer on its path, {:?} \
         beside one on another",
        beside[0], beside[1]
    );
    assert!(early < confirmed);
}

/// Sends a byte and waits for it to come back.
async fn exchange(stream: &mut TcpStream) {
    stream.write_all(b"x").await.expect("sent");
    stream.read_exact(&mut [0]).await.expect("an answer");
}

/// Returns how long each of a number of exchanges on `held` takes.
async fn exchanges(held: &mut TcpStream) -> Vec<Duration> {
    let mut took = Vec::new();
    for _ in 0..20 {
        let began = Instant::now();
        exchange(held).await;
        took.push(began.elapsed());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    took
}

fn median(mut took: Vec<Duration>) -> Duration {
    took.sort_unstable();
    took[took.len() / 2]
}

/// Opens isolated streams, each once, while some exit relays do not reach the
/// destination: others carry nearly all of them.
async fn bad_exits(description: &Path) {
    let (session, _, _) = started_and_cut(description, |_| ()).await;
    let mut relays: Vec<SocketAddr> = network::relays().into_iter().collect();
    relays.sort_unstable();
    network::keep_apart(description, &relays[relays.len() - 3..]);
    let failed = shown("together", at_once(&session, 30).await);
    assert!(failed <= 2, "{failed} failed");
}

/// Opens `count` isolated streams at once, each once, and returns how long each
/// took and whether it opened.
async fn at_once(session: &Session, count: usize) -> Vec<(Duration, bool)> {
    let opening: Vec<_> = (0..count)
        .map(|_| {
            let net = session.net().fresh();
            tokio::spawn(async move {
                let began = Instant::now();
                let opened = TcpStream::connect(&net, DESTINATION).await;
                (began.elapsed(), opened.is_ok())
            })
        })
        .collect();
    let mut all = Vec::new();
    for opened in opening {
        all.push(opened.await.expect("opened"));
    }
    all
}

/// Shows how long the streams took, and returns how many failed.
fn shown(what: &str, streams: Vec<(Duration, bool)>) -> usize {
    let failed = streams.iter().filter(|(_, opened)| !opened).count();
    let mut took: Vec<Duration> = streams.into_iter().map(|(took, _)| took).collect();
    took.sort_unstable();
    eprintln!(
        "figure: {what}: median {:?}, 90% {:?}, longest {:?}, {failed} of {} failed",
        took[took.len() / 2],
        took[took.len() * 9 / 10],
        took[took.len() - 1],
        took.len()
    );
    failed
}

/// Opens a stream to the echo server, on a circuit that works.
async fn held_stream(session: &Session) -> TcpStream {
    let net = session.net().isolated("held");
    let echo = SocketAddr::new(DESTINATION.ip(), ECHO_PORT);
    let mut held = patiently(session, "the echo", || TcpStream::connect(&net, echo)).await;
    assert!(echoes(&mut held).await);
    held
}

/// Returns whether a byte comes back on `held`, a moment later.
async fn echoes(held: &mut TcpStream) -> bool {
    tokio::time::sleep(Duration::from_millis(500)).await;
    held.write_all(b"x").await.is_ok() && held.read_exact(&mut [0]).await.is_ok()
}

/// Connects forty isolated streams at once, each again until it is answered,
/// and returns how long that took.
async fn many(session: &Session) -> Duration {
    let began = Instant::now();
    let mut streams = tokio::task::JoinSet::new();
    for number in 0..40 {
        let net = session.net().isolated(&format!("stream {number}"));
        streams.spawn(async move {
            // A stream cut short may end as if it were whole.
            while !said_at(&net, DESTINATION)
                .await
                .is_ok_and(|said| said.trim() == ANSWER)
            {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            began.elapsed()
        });
    }
    let mut first = None;
    let all = async {
        while let Some(served) = streams.join_next().await {
            first.get_or_insert(served.expect("served"));
        }
    };
    tokio::time::timeout(PATIENCE, all)
        .await
        .expect("every stream served");
    eprintln!(
        "figure: the first stream served after {:?}",
        first.expect("one")
    );
    began.elapsed()
}

/// Returns what the server at `at` writes until it ends the stream.
async fn said_at(net: &Net, at: SocketAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(net, at).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

/// Returns what the listener on `addr` writes until it ends the stream.
async fn said(net: &Net, addr: &underneath::onion::OnionAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(net, addr).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

// The scenarios, as the lab traces them.

/// What every lab scenario is allowed: the state its session keeps under
/// the application's name.
fn keeping_its_state() -> Allowed<'static> {
    Allowed {
        kept: &["lab"],
        ..Allowed::default()
    }
}

/// Asserts that scenario `name` passed, reached `relays`, and leaked
/// nothing beyond what `allowed` permits, with no connection except to
/// `relays`.
fn proved(name: &str, relays: &HashSet<SocketAddr>, allowed: &Allowed) {
    let network = network::network();
    let run = traced(
        SCENARIO,
        name,
        &[(NETWORK, network.description().as_os_str())],
    );
    network::hear_all(network.description());
    checked(&run, relays, allowed);
    let said = String::from_utf8_lossy(&run.output.stderr);
    let all = std::env::var_os("UNDERNEATH_LAB_TRACE").is_some();
    for line in said.lines() {
        if all || line.starts_with("figure: ") {
            eprintln!("{name}: {line}");
        }
    }
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_stream_leaves_the_private_network_through_its_exit() {
    proved("exit", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_name_is_looked_up_by_the_exit_alone() {
    proved("name", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn the_exit_options_keep_their_exits_and_a_stream_through_one_is_a_tcp_stream() {
    proved("exits", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn an_early_stream_carries_data_at_once_and_says_why_it_failed() {
    proved("early", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_kept_state_is_started_from_discarded_once_shown_broken_and_left_when_unread() {
    proved("kept", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_bridge_is_the_only_relay_connected_to() {
    let bridge = network::bridge();
    proved("bridge", &HashSet::from([bridge]), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn an_obfs4_bridge_is_reached_through_its_transport_alone() {
    let bridge = network::obfs4_bridge();
    proved(
        "obfs4",
        &HashSet::from([bridge]),
        &Allowed {
            transport: true,
            programs: &[OBFS4],
            ..keeping_its_state()
        },
    );
}

/// No program is allowed, and no connection but to the bridge.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn an_obfs4_bridge_is_reached_by_the_transport_built_in() {
    let bridge = network::obfs4_bridge();
    for scenario in ["obfs4-built-in", "obfs4-paced"] {
        proved(scenario, &HashSet::from([bridge]), &keeping_its_state());
    }
}

/// The bridge's web server is the only thing connected to: the line has its
/// address, so its name is not looked up.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_webtunnel_bridge_is_reached_by_the_transport_built_in() {
    let bridge = network::webtunnel_bridge();
    proved("webtunnel", &HashSet::from([bridge]), &keeping_its_state());
}

/// The system looks up the names of webtunnel's servers and no other: not
/// the destination's, which the application reaches by name, and none made
/// of a server's name and the domain of the local network.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn only_the_name_of_a_bridges_server_is_looked_up_outside_tor() {
    let web = HashSet::from([network::webtunnel_bridge()]);
    proved_to_look_up("webtunnel-named", &web, &[NO_NAME, network::WEB_NAME]);
}

/// A session finds a bridge's server where it was, once the system's resolver
/// no longer answers.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_bridges_server_is_remembered_for_when_its_lookup_fails() {
    let web = HashSet::from([network::webtunnel_bridge()]);
    proved_to_look_up("webtunnel-remembered", &web, &[network::WEB_NAME]);
}

/// With a resolver of the application's, the system's is asked nothing: the
/// run has no leave to reach it, and it hears of no name.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn the_systems_resolver_is_not_asked_beside_the_applications() {
    let before = network::network().names_asked().len();
    let web = HashSet::from([network::webtunnel_bridge(), network::service()]);
    proved("webtunnel-resolved", &web, &keeping_its_state());
    assert_eq!(network::network().names_asked().len(), before);
}

/// Asserts what [`proved`] does of scenario `name`, and that it had the
/// system look up `names` and no other.
fn proved_to_look_up(name: &str, reached: &HashSet<SocketAddr>, names: &[&str]) {
    let before = network::network().names_asked().len();
    let allowed = Allowed {
        resolvers: &[network::system_resolver()],
        ..keeping_its_state()
    };
    proved(name, reached, &allowed);
    let asked: HashSet<String> = network::network().names_asked().drain(before..).collect();
    assert_eq!(asked, names.iter().map(|&name| name.to_owned()).collect());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_meek_bridge_is_reached_by_the_transport_built_in() {
    let web = HashSet::from([network::webtunnel_bridge()]);
    proved_to_look_up("meek", &web, &[network::WEB_NAME]);
}

/// The session connects to the resolvers of the bridges' lines, and the
/// system looks up the name of the one that has one.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_dnstt_bridge_is_reached_through_every_kind_of_resolver() {
    let [https, tls, udp] = network::dnstt_resolvers();
    let nobody = SocketAddr::new(tls.ip(), 9);
    let allowed = Allowed {
        resolvers: &[network::system_resolver(), udp, nobody],
        ..keeping_its_state()
    };
    let before = network::network().names_asked().len();
    proved("dnstt", &HashSet::from([https, tls]), &allowed);
    let asked: HashSet<String> = network::network().names_asked().drain(before..).collect();
    assert_eq!(asked, HashSet::from([network::WEB_NAME.to_owned()]));
}

/// The session connects to the broker, and sends datagrams to the server that
/// tells it its address and to the volunteer. The system looks up the name in
/// the bridge's line and no other.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_snowflake_bridge_is_reached_by_the_transport_built_in() {
    let allowed = Allowed {
        resolvers: &[network::system_resolver()],
        volunteers: true,
        ..keeping_its_state()
    };
    let before = network::network().names_asked().len();
    let web = HashSet::from([network::webtunnel_bridge()]);
    proved("snowflake", &web, &allowed);
    let asked: HashSet<String> = network::network().names_asked().drain(before..).collect();
    assert_eq!(asked, HashSet::from([network::WEB_NAME.to_owned()]));
}

/// The program makes its own connections, to a broker and a volunteer, and so
/// the calls of the run are not judged, as they are in the scenario of
/// obfs4's program: this one shows that snowflake's client is run as it
/// expects, and carries a session.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_bridge_is_reached_through_snowflakes_client() {
    let network = network::network();
    let run = traced(
        SCENARIO,
        "snowflake-client",
        &[(NETWORK, network.description().as_os_str())],
    );
    let said = String::from_utf8_lossy(&run.output.stderr);
    assert!(run.output.status.success(), "the scenario failed:\n{said}");
    let started = |call: &Call| matches!(call, Call::Run(program) if program == SNOWFLAKE);
    assert!(run.calls.iter().any(started), "never ran the program");
}

/// Returns the bridges the service gives: where the first would be, and the
/// one that works.
fn given() -> [SocketAddr; 2] {
    let works = network::obfs4_bridge();
    [SocketAddr::new(works.ip(), 9), works]
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn bridges_are_fetched_and_tried_without_a_client() {
    let mut reached = HashSet::from(given());
    reached.insert(network::service());
    proved_to_look_up("fetch", &reached, &[network::SERVICE_NAME]);
    let asked = ["POST /once/settings HTTP/1.1"];
    assert_eq!(network::network().requests("once"), asked);
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn bridges_are_fetched_at_an_address_without_a_lookup() {
    let service = HashSet::from([network::service()]);
    proved("fetch-at", &service, &keeping_its_state());
}

/// The service is asked twice, for the country and by default, in two runs.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_whose_ways_all_fail_fetches_bridges_once() {
    let mut reached = HashSet::from(given());
    reached.insert(network::service());
    proved_to_look_up("reach-fetches", &reached, &[network::SERVICE_NAME]);
    let asked = ["settings", "defaults"].map(|what| format!("POST /blocked/{what} HTTP/1.1"));
    assert_eq!(network::network().requests("blocked"), asked);
}

/// A bridge that answers and carries nothing does not hide the others.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_goes_on_by_another_of_the_bridges_fetched() {
    let reached = HashSet::from([
        network::bridge(),
        network::obfs4_bridge(),
        network::service(),
    ]);
    proved_to_look_up("reach-fetches-another", &reached, &[network::SERVICE_NAME]);
    let asked = ["POST /two/settings HTTP/1.1"];
    assert_eq!(network::network().requests("two"), asked);
}

/// No relay is connected to, though none is blocked.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_without_relays_fetches_bridges_openly() {
    let mut reached = HashSet::from(given());
    reached.insert(network::service());
    proved_to_look_up(
        "reach-fetches-without-relays",
        &reached,
        &[network::SERVICE_NAME],
    );
}

/// Neither a relay nor the service is connected to.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_that_hides_fetches_bridges_through_meek() {
    let mut reached = HashSet::from(given());
    reached.insert(network::webtunnel_bridge());
    proved_to_look_up("reach-fetches-hidden", &reached, &[network::WEB_NAME]);
}

/// Bridges are not asked for either, since the relays work.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_that_prefers_a_bridge_falls_back_to_the_relays() {
    let mut reached = network::relays();
    reached.insert(SocketAddr::new(network::bridge().ip(), 9));
    proved("reach-falls-back", &reached, &keeping_its_state());
}

/// No relay is connected to while the bridge works, not even beside it.
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_that_prefers_a_bridge_connects_to_it_alone() {
    let bridge = HashSet::from([network::bridge()]);
    proved("reach-prefers", &bridge, &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_that_rules_out_the_relays_connects_to_none() {
    let closed = SocketAddr::new(network::bridge().ip(), 9);
    proved(
        "reach-never-direct",
        &HashSet::from([closed]),
        &keeping_its_state(),
    );
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_that_is_changed_in_a_running_session_takes_its_listeners_along() {
    let mut reached = network::relays();
    reached.insert(network::bridge());
    proved("reach-changed", &reached, &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reach_whose_way_fails_in_a_running_session_goes_another() {
    let mut reached = network::relays();
    reached.insert(network::passing_bridge());
    proved("reach-leaves", &reached, &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_bridge_is_checked_and_fails_at_the_stage_that_is_wrong() {
    let mut reached = network::relays();
    reached.extend([
        network::bridge(),
        network::obfs4_bridge(),
        network::webtunnel_bridge(),
    ]);
    reached.insert(SocketAddr::new(network::bridge().ip(), 9));
    proved("check-bridge", &reached, &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_bridge_is_checked_through_its_transports_program() {
    let bridge = network::obfs4_bridge();
    proved(
        "check-bridge-program",
        &HashSet::from([bridge, SocketAddr::new(bridge.ip(), 9)]),
        &Allowed {
            transport: true,
            programs: &[OBFS4],
            ..keeping_its_state()
        },
    );
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn an_onion_service_with_defences_is_reached() {
    proved("onion", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn the_clients_of_a_listened_address_are_replaced_while_it_runs() {
    proved("clients", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_listener_reports_its_clients_circuits_only_when_asked() {
    proved("circuits", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn an_address_kept_from_being_published_keeps_running() {
    proved("unpublished", &network::relays(), &keeping_its_state());
}

#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn a_reconnect_replaces_the_connections_to_relays_it_can_reach_again() {
    proved("reconnect", &network::relays(), &keeping_its_state());
}

#[cfg(feature = "proof-of-work")]
#[test]
#[ignore = "needs the lab's container: cargo xtask lab"]
fn an_onion_service_that_asks_for_proof_of_work_is_reached() {
    proved("proof-of-work", &network::relays(), &keeping_its_state());
}

/// How soon streams go on when a relay or the network fails, by the clock.
/// `cargo xtask lab recovery` runs these.
mod recovery {
    use super::*;

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn a_client_whose_relays_fail_enters_by_few_others() {
        proved("entry-relays", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn streams_go_on_soon_after_an_outage() {
        proved("outage", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn streams_go_round_exits_that_fail_them() {
        proved("bad-exits", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn a_silent_relay_is_left_in_seconds() {
        proved("silent-relay", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn streams_go_on_soon_after_a_move_to_another_address() {
        proved("moved", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn downloads_go_on_after_an_outage() {
        proved("downloads", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn an_open_stream_outlasts_a_silent_network() {
        proved("silent-network", &network::relays(), &keeping_its_state());
    }
}

/// Figures to compare one version of the crate with another by.
/// `cargo xtask lab measure` runs these.
mod measure {
    use super::*;

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn isolated_streams_open_soon_over_long_links() {
        proved("far", &network::relays(), &keeping_its_state());
    }

    #[test]
    #[ignore = "needs the lab's container: cargo xtask lab"]
    fn early_data_brings_the_first_answer_sooner() {
        proved("latency", &network::relays(), &keeping_its_state());
    }
}

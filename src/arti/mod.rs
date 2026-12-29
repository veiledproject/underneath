//! Arti, the Tor client. This is the only module that may use it, and
//! nothing of Arti leaves it: no type, error, configuration or log line.

mod again;
mod around;
mod built_in;
mod circuits;
mod early;
mod ending;
mod entries;
mod guards;
mod listen;
mod mistrust;
mod protocols;
mod relays;
mod runtime;
mod silence;
mod trial;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime};

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{ErrorKind as ArtiKind, HasKind, StreamPrefs, TorAddr, TorClient};
use tor_circmgr::isolation::{IsolationHelper, StreamIsolation};
use tor_circmgr::{ClientDataTunnel, TargetPort};
use tor_config::ExplicitOrAuto;
use tor_hscrypto::pk::{HsClientDescEncKey, HsClientDescEncSecretKey, HsId};
use tor_keymgr::KeystoreSelector;
use tor_keymgr::config::ArtiKeystoreKind;
use tor_linkspec::RelayIds;
use tor_llcrypto::pk::curve25519::StaticSecret;
use tor_netdir::DirEvent;
use tor_netdir::{NetDir, Timeliness};
use tor_netdoc::doc::netstatus::ProtoStatuses;
use tor_netdoc::types::policy::PortPolicy;
use tor_proto::client::stream::{IpVersionPreference, StreamParameters};
use tor_rtcompat::{CompoundRuntime, PreferredRuntime};

pub(crate) use listen::{
    Listening, Publication, address_of, address_of_public, client_public_of, expand, public_of,
};
pub(crate) use mistrust::{check_private, check_program};
pub(crate) use relays::Vain;
pub(crate) use trial::{Programs, try_bridge};

use crate::client::{IpVersion, Opens};
use crate::direct::ConnectRelay;
use crate::error::{Error, ErrorKind};
use crate::locked;
use crate::metrics::{Counts, Holding, StreamKind};
use crate::onion::ClientKey;
use crate::stream::{Opening, Stream};

/// How long a stream may take to open where Arti sets no limit itself, on a
/// circuit chosen for its exit or returned before its connection is
/// confirmed: Arti's own default for every stream.
const STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How many circuits are kept for later streams at once. Most of them are
/// one circuit kept for several hosts of one isolation key, and a session
/// does not hold a circuit open for every host it ever reached.
const KEPT_CIRCUITS: usize = 256;

/// How long a kept circuit is kept without taking a stream: as long as
/// C Tor's `TrackHostExitsExpire`, which keeps a host's exit relay for the
/// same purpose. A circuit stops taking new streams from Tor after ten
/// minutes; a kept one takes a host's streams for as long as they come at
/// least this often.
const KEPT_IDLE: std::time::Duration = std::time::Duration::from_mins(30);

/// The name of the empty folder, in the working folder, from which an onion
/// address kept from being published reads the client keys it admits.
pub(crate) const ADMITTED: &str = "admitted";

/// Ends a client from outside, whether it is running or still starting:
/// every Arti task ends where it waits, and everything waiting on it fails.
#[derive(Clone, Debug)]
pub(crate) struct Ender(runtime::Held);

impl Ender {
    /// Ends the client.
    pub(crate) fn end(&self) {
        self.0.end();
    }

    /// Waits for the client's tasks that were ended to stop, up to a short
    /// limit, so that none of them still works in the client's folder, and
    /// returns whether they all did. It blocks, in async code too.
    pub(crate) fn wait(&self) -> bool {
        self.0.wait_ended()
    }

    /// Waits as [`Ender::wait`] does, and blocks nothing.
    pub(crate) async fn ended(&self) -> bool {
        crate::runtime::on_own(self.0.ended())
            .await
            .unwrap_or(false)
    }

    /// Returns whether the client's tasks that were ended have stopped.
    pub(crate) fn has_ended(&self) -> bool {
        self.0.has_ended()
    }

    /// Returns how many of the client's tasks have not ended.
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.0.running()
    }
}

/// A client's hold on its folder, which outlasts the client's tasks while
/// anything still holds a part of the client.
pub(crate) struct FolderHeld(Pin<Box<dyn Future<Output = ()> + Send + Sync>>);

/// How long a client that was left has to let its folder go.
const LET_GO: std::time::Duration = std::time::Duration::from_millis(500);

impl FolderHeld {
    /// Waits, briefly, for the client to let the folder go, and returns
    /// whether it has.
    pub(crate) async fn let_go(self) -> bool {
        crate::runtime::on_own(async { tokio::time::timeout(LET_GO, self.0).await })
            .await
            .is_ok_and(|gone| gone.is_ok())
    }

    /// Waits as [`FolderHeld::let_go`] does, but blocks, in async code too.
    pub(crate) fn wait(mut self) -> bool {
        let until = Instant::now() + LET_GO;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        while self.0.as_mut().poll(&mut cx).is_pending() {
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        true
    }
}

/// The circuits a stream may use: those of one isolation key since the
/// circuits were last renewed.
///
/// Streams with the same value may share a circuit, and streams with
/// different values never do. Arti is given it with each stream, so
/// nothing is kept for a key but the circuits built for it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Apart {
    /// How many times the session's circuits had been renewed.
    renewed: u64,
    key: Arc<str>,
    /// Which attempt to connect to an onion service they are for, one that
    /// had no answer being tried again on circuits of its own.
    attempt: u32,
}

impl std::fmt::Debug for Apart {
    /// Shows no key, since a key names a host and Arti may write this to
    /// its log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Apart").finish_non_exhaustive()
    }
}

impl IsolationHelper for Apart {
    fn compatible_same_type(&self, other: &Self) -> bool {
        self == other
    }

    fn join_same_type(&self, other: &Self) -> Option<Self> {
        (self == other).then(|| self.clone())
    }
}

/// What a kept circuit's streams lead to: an address, or a name that the
/// exit relay looks up. Names are compared without regard to case.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Toward {
    Address(IpAddr),
    Name(String),
}

/// The circuits kept for later streams, by isolation key and what they lead
/// to: those chosen for their exits' ports, and those a stream kept so that
/// later streams to the same host leave through the same exit relay.
///
/// At most `limit` are kept; the one used longest ago is dropped to make
/// room for a new one. One that has not taken a stream for [`KEPT_IDLE`] is
/// dropped too, so a kept circuit carries a host's streams only while they
/// keep coming.
struct Kept<T> {
    limit: usize,
    /// Each with the turn and time it was last kept or used; the turn
    /// identifies the one used longest ago.
    circuits: HashMap<(String, Toward), (u64, Instant, T)>,
    turn: u64,
}

impl<T: Clone> Kept<T> {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            circuits: HashMap::new(),
            turn: 0,
        }
    }

    /// Keeps `circuit` for `key`, replacing any kept for it. Circuits that
    /// `closed` reports as closed carry nothing more, and are dropped, as
    /// are those idle for longer than [`KEPT_IDLE`] at `now`.
    fn keep(
        &mut self,
        key: (String, Toward),
        circuit: T,
        now: Instant,
        closed: impl Fn(&T) -> bool,
    ) {
        self.circuits.retain(|_, (_, used, kept)| {
            !closed(kept) && now.saturating_duration_since(*used) < KEPT_IDLE
        });
        self.circuits.remove(&key);
        while self.circuits.len() >= self.limit.max(1) {
            let Some(longest) = self
                .circuits
                .iter()
                .min_by_key(|(_, (turn, _, _))| *turn)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.circuits.remove(&longest);
        }
        self.turn += 1;
        self.circuits.insert(key, (self.turn, now, circuit));
    }

    /// Returns the circuit kept for `key`, unless it has been idle for
    /// longer than [`KEPT_IDLE`] at `now`.
    fn get(&self, key: &(String, Toward), now: Instant) -> Option<T> {
        self.circuits
            .get(key)
            .filter(|(_, used, _)| now.saturating_duration_since(*used) < KEPT_IDLE)
            .map(|(_, _, kept)| kept.clone())
    }

    /// Records that the circuit kept for `key` took a stream at `now`.
    fn used(&mut self, key: &(String, Toward), now: Instant) {
        self.turn += 1;
        if let Some((turn, used, _)) = self.circuits.get_mut(key) {
            *turn = self.turn;
            *used = now;
        }
    }

    fn clear(&mut self) {
        self.circuits.clear();
    }
}

/// The Tor client, with its circuits kept apart by isolation key.
pub(crate) struct Tor {
    /// Arti's client, on a runtime whose connections to relays the
    /// application makes and which has no other sockets to give.
    #[cfg(unix)]
    #[expect(
        clippy::type_complexity,
        reason = "the boundary of this module forbids a type alias in it"
    )]
    client: Arc<
        TorClient<
            CompoundRuntime<
                runtime::Held,
                runtime::Held,
                PreferredRuntime,
                relays::Relays,
                relays::Nothing,
                PreferredRuntime,
                relays::Nothing,
            >,
        >,
    >,
    /// Arti's client, as above, on systems without Unix sockets, where the
    /// system's runtime has none to give.
    #[cfg(not(unix))]
    #[expect(
        clippy::type_complexity,
        reason = "the boundary of this module forbids a type alias in it"
    )]
    client: Arc<
        TorClient<
            CompoundRuntime<
                runtime::Held,
                runtime::Held,
                PreferredRuntime,
                relays::Relays,
                PreferredRuntime,
                PreferredRuntime,
                relays::Nothing,
            >,
        >,
    >,
    /// What Arti's tasks and timers run on, which ends them when the client
    /// is dropped, whoever still holds the runtime.
    runtime: runtime::Ending,
    /// The connections to relays that Arti holds.
    relays: relays::Relays,
    /// How many times the circuits were renewed: streams from before and
    /// after a renewal never share a circuit.
    renewed: Arc<AtomicU64>,
    /// Whether the session put the client to sleep and nothing has woken
    /// it since, as far as the session knows.
    asleep: Arc<AtomicBool>,
    /// The circuits of each isolation key, and those built ahead.
    circuits: circuits::Circuits<Exits>,
    /// The circuits kept for later streams.
    kept: Arc<Mutex<Kept<Leave>>>,
    /// The attempts to connect to onion services that wait for an answer.
    attempts: Mutex<again::Attempts>,
    /// The folder of client keys that an onion address kept from being
    /// published reads, which is empty.
    admitted: std::path::PathBuf,
}

/// Shows how a client that is being started fares, once there is one.
#[derive(Default)]
pub(crate) struct Gauge(std::sync::OnceLock<Box<dyn Fn() -> Fares + Send + Sync>>);

/// How a client fares.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Fares {
    /// How far it has come, from 0 to 1.
    pub(crate) fraction: f32,
    /// Whether it is connected to a relay and can carry traffic.
    pub(crate) ready: bool,
    /// What it finds wrong, if anything.
    pub(crate) blockage: Option<crate::Blockage>,
    /// The bytes that have arrived from relays.
    pub(crate) arrived: u64,
    /// What it has.
    pub(crate) holding: Holding,
}

impl Gauge {
    pub(crate) fn read(&self) -> Fares {
        self.0.get().map_or_else(Fares::default, |read| read())
    }
}

impl Tor {
    /// Starts Arti with its state and cache in `dir`, on the crate's own
    /// runtime, and waits until it can build circuits.
    ///
    /// `begun` is given the means to end the client as soon as there is
    /// anything to end, so a start in progress can be ended from outside. A
    /// start that is cut short, by its future being dropped at any point,
    /// ends what it began: no Arti task is left, and no connection.
    /// `gauge` shows how the client fares, for as long as it exists.
    ///
    /// Client authorization keys go in an in-memory key store, never on
    /// disk; they are added and removed after the client has started.
    pub(crate) async fn start(
        dir: &Path,
        (relays, counts): (Arc<dyn ConnectRelay>, Arc<Counts>),
        ways: Ways<'_>,
        begun: &(dyn Fn(Ender) + Sync),
        gauge: &Gauge,
    ) -> Result<Self, Error> {
        // Arti's TLS takes the process's default cryptography provider, and
        // panics when it builds its configuration if there is none. A
        // provider the application installed stays.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        guards::forget_moved(&dir.join(crate::state::ARTI_STATE), ways.bridges);
        let by_relays = ways.bridges.is_empty();
        // Both fail on this machine, not on the network, and say so.
        let configured = configured(dir, ways);
        let (configured, config) = configured
            .and_then(|made| Some((made.clone(), made.build().ok()?)))
            .ok_or_else(|| Error::new(ErrorKind::InvalidConfig))?;
        let held = runtime::Held::new().map_err(|error| Error::io(ErrorKind::Failed, error))?;
        let relays = relays::Relays::new(relays, Arc::clone(&counts));
        // From here on, whatever ends this call ends the client with it,
        // whether a failure or the caller giving up, as at its own time
        // limit. Only a client that started is handed on, with its ending.
        let ending = runtime::Ending(held.clone());
        begun(Ender(held.clone()));
        let client = {
            let _entered = held.enter();
            TorClient::with_runtime(runtime_of(&held, relays.clone()))
                .config(config)
                .create_unbootstrapped()
                .map_err(|error| local_failure(&error))?
        };
        let (gauged, connected) = (Arc::downgrade(&client), relays.clone());
        let _ = gauge.0.set(Box::new(move || {
            let Some(client) = gauged.upgrade() else {
                return Fares::default();
            };
            let status = client.bootstrap_status();
            let (relay_connections, relay_round_trip) = connected.count();
            Fares {
                fraction: status.as_frac(),
                ready: status.ready_for_traffic(),
                blockage: status.blocked().map(|why| blockage_of(&why.kind())),
                arrived: connected.arrived(),
                holding: Holding {
                    relay_connections,
                    relay_round_trip,
                    ..Holding::default()
                },
            }
        }));
        // Watched from before it starts: its directory is created as the
        // start begins, before any consensus arrives, and a consensus that
        // requires what the build lacks then keeps Arti's timers from
        // firing. The client holds the runtime, which holds this, so it is
        // held weakly here and the two do not keep each other alive.
        let watched = Arc::downgrade(&client);
        let directory = std::sync::OnceLock::new();
        held.watch_obsolete(move || {
            if directory.get().is_none()
                && let Some(made) = watched.upgrade().and_then(|client| client.dirmgr().ok())
            {
                let _ = directory.set(Arc::downgrade(&made));
            }
            directory
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|directory| directory.protocol_statuses())
                .is_some_and(|(published, statuses)| {
                    protocols::required_and_lacking(published, &statuses).is_some()
                })
        });
        // A consensus that requires what the build lacks may arrive while
        // the client starts, and holds the timers the start waits on. The
        // start then fails, as it does when ended from outside.
        held.unless_stopped(async {
            client
                .bootstrap()
                .await
                .map_err(|error| start_failure(&error))
        })
        .await?;
        // Every bridge is one the session chose to use.
        if by_relays {
            relays.limit();
        }
        let asleep = Arc::new(AtomicBool::new(false));
        let tor = Self {
            circuits: circuits::Circuits::new(
                Exits {
                    launch: launch_by(&client, &counts),
                    runtime: held.clone(),
                    relays: relays.clone(),
                    asleep: Arc::clone(&asleep),
                    begun: AtomicU64::new(0),
                },
                counts,
            ),
            client,
            runtime: ending,
            relays,
            renewed: Arc::default(),
            asleep,
            kept: Arc::new(Mutex::new(Kept::new(KEPT_CIRCUITS))),
            attempts: Mutex::default(),
            admitted: dir.join(ADMITTED),
        };
        // What the consensus taken by this start requires is read here,
        // once: anyone following the directory's changes from now on hears
        // only of later ones.
        if tor.required_and_lacking().is_some() {
            return Err(Error::new(ErrorKind::Obsolete));
        }
        // As Tor's clients do, a few are built before anything asks.
        if by_relays {
            tor.goes_round(configured);
        }
        let _ = tor
            .unless_ended(async {
                tor.circuits.expect();
                Ok(())
            })
            .await;
        Ok(tor)
    }

    /// Has the client, which `config` configured, go round a relay when the
    /// way by it is in doubt. With bridges there may be no other way.
    fn goes_round(&self, config: TorClientConfigBuilder) {
        let client = Arc::downgrade(&self.client);
        let circuits = self.circuits.downgrade();
        let (kept, renewed) = (Arc::clone(&self.kept), Arc::clone(&self.renewed));
        self.relays
            .go_round_by(Box::new(move |relays: &[SocketAddr]| {
                let goes = around::go(&client, &config, relays);
                // Any circuit so far may enter by one of the relays.
                if goes
                    && !relays.is_empty()
                    && let Some(circuits) = circuits()
                {
                    renewed.fetch_add(1, Ordering::SeqCst);
                    locked(&kept).clear();
                    circuits.leave_all();
                }
                goes
            }));
    }

    /// Returns a client that is never started, in `dir`, for the tests.
    /// Nothing is reached.
    #[cfg(test)]
    pub(crate) fn unstarted(dir: &Path) -> Self {
        struct NoRelays;
        impl ConnectRelay for NoRelays {
            fn connect(&self, _: SocketAddr) -> crate::direct::RelayConnecting<'_> {
                Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::Unsupported)) })
            }
        }
        let held = runtime::Held::new().unwrap();
        let relays = relays::Relays::new(Arc::new(NoRelays), Arc::default());
        let client = {
            let _entered = held.enter();
            TorClient::with_runtime(runtime_of(&held, relays.clone()))
                .config(config(dir, Ways::default()).unwrap())
                .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
                .create_unbootstrapped()
                .unwrap()
        };
        let asleep = Arc::new(AtomicBool::new(false));
        Self {
            circuits: circuits::Circuits::new(
                Exits {
                    launch: launch_by(&client, &Arc::default()),
                    runtime: held.clone(),
                    relays: relays.clone(),
                    asleep: Arc::clone(&asleep),
                    begun: AtomicU64::new(0),
                },
                Arc::default(),
            ),
            client,
            runtime: runtime::Ending(held),
            relays,
            renewed: Arc::default(),
            asleep,
            kept: Arc::new(Mutex::new(Kept::new(KEPT_CIRCUITS))),
            attempts: Mutex::default(),
            admitted: dir.join(ADMITTED),
        }
    }

    /// Returns whether the key store holds a key for `service`, an onion
    /// address without `.onion`.
    #[cfg(test)]
    pub(crate) fn has_key(&self, service: &str) -> bool {
        let service: HsId = format!("{service}.onion").parse().unwrap();
        self.client
            .get_service_discovery_key(service)
            .unwrap()
            .is_some()
    }

    /// Puts `key` in the in-memory key store, replacing any key for its
    /// service.
    pub(crate) fn insert_key(&self, key: &ClientKey) -> Result<(), Error> {
        let service = key
            .address()
            .parse::<HsId>()
            .map_err(|_| Error::new(ErrorKind::InvalidOnion))?;
        let secret = HsClientDescEncSecretKey::from(StaticSecret::from(key.secret));
        let public = HsClientDescEncKey::from(&secret);
        let held = self
            .client
            .get_service_discovery_key(service)
            .map_err(|_| Error::new(ErrorKind::Failed))?;
        match held {
            // The same key given again: a caller that adds its key before
            // each connection must not fail on the second.
            Some(held) if held == public => return Ok(()),
            // Arti refuses to insert over a key it holds.
            Some(_) => {
                self.client
                    .remove_service_discovery_key(KeystoreSelector::Primary, service)
                    .map_err(|_| Error::new(ErrorKind::Failed))?;
            }
            None => {}
        }
        self.client
            .insert_service_discovery_key(KeystoreSelector::Primary, service, secret)
            .map(|_| ())
            .map_err(|_| Error::new(ErrorKind::Failed))
    }

    /// Removes the key of `service`, an onion address, from the key store.
    pub(crate) fn remove_key(&self, service: &str) -> Result<(), Error> {
        let service = format!("{}.onion", service.trim_end_matches(".onion"))
            .parse::<HsId>()
            .map_err(|_| Error::new(ErrorKind::InvalidOnion))?;
        self.client
            .remove_service_discovery_key(KeystoreSelector::Primary, service)
            .map(|_| ())
            .map_err(|_| Error::new(ErrorKind::Failed))
    }

    /// Returns the subprotocols that the Tor network recommends or requires
    /// of clients and this build's Arti lacks, in Tor's notation, if any.
    /// Arti reports this only in a log line.
    pub(crate) fn lacking_protocols(&self) -> Option<String> {
        let (_, statuses) = self.client.dirmgr().ok()?.protocol_statuses()?;
        protocols::lacking(&statuses.client.recommended, &statuses.client.required)
    }

    /// Returns what keeps the client from carrying traffic now, if
    /// anything.
    ///
    /// This is read on request rather than followed: Arti's status changes
    /// many times a second while it fetches its directory, and following
    /// each change would take runtime its other tasks need.
    pub(crate) fn blockage(&self) -> Option<crate::Blockage> {
        let status = self.client.bootstrap_status();
        if status.ready_for_traffic() {
            return None;
        }
        Some(
            status
                .blocked()
                .map_or(crate::Blockage::TorUnreachable, |blockage| {
                    blockage_of(&blockage.kind())
                }),
        )
    }

    /// Returns whether no relay answers any more, neither the one in use nor
    /// others that were tried, though nothing has failed.
    pub(crate) fn unanswered(&self) -> bool {
        self.relays.unanswered()
    }

    /// Tries the relays again if none answered, once in a while: with no
    /// stream to open, nothing else would find out that one does.
    pub(crate) fn look_again(&self) {
        if !self.is_asleep() {
            self.relays.look_again();
        }
    }

    /// Returns the connections to relays begun in vain, if there were any
    /// since something last came.
    pub(crate) fn vain(&self) -> Option<Vain> {
        self.relays.vain()
    }

    /// Returns the subprotocols the network requires of clients that this
    /// build lacks, as its directory stands, if that stops the client.
    fn required_and_lacking(&self) -> Option<String> {
        let (published, statuses) = self.client.dirmgr().ok()?.protocol_statuses()?;
        protocols::required_and_lacking(published, &statuses)
    }

    /// Returns the changes in the client's directory as it runs: each
    /// consensus it takes, and whether the network requires what the build
    /// lacks, both now and as it changes.
    pub(crate) fn changes(&self) -> Changes {
        let Ok(directory) = self.client.dirmgr() else {
            return Changes {
                first: None,
                events: None,
                obsolete: Box::new(|| None),
            };
        };
        let weak = Arc::downgrade(&directory);
        changes_of(directory.events(), move || {
            weak.upgrade()
                .and_then(|directory| directory.protocol_statuses())
        })
    }

    /// Ends the client now: every Arti task ends where it waits, every
    /// stream through Tor ends with it, and everything waiting on it for
    /// the application fails with [`ErrorKind::Stopped`].
    pub(crate) fn end(&self) {
        self.runtime.0.end();
    }

    /// Returns what ends this client from outside, and waits for its tasks
    /// to stop once they have been ended.
    pub(crate) fn ender(&self) -> Ender {
        Ender(self.runtime.0.clone())
    }

    /// Ends the client like [`Tor::end`], because the network requires what
    /// the build lacks. Everything waiting on it fails with
    /// [`ErrorKind::Obsolete`].
    pub(crate) fn end_obsolete(&self) {
        self.runtime.0.end_obsolete();
    }

    /// Returns the client's hold on its folder, to wait for its end after the
    /// client is dropped.
    pub(crate) fn folder_held(&self) -> FolderHeld {
        FolderHeld(Box::pin(self.client.wait_for_stop()))
    }

    /// Ends the client like [`Tor::end`], because the session leaves it for
    /// another. Everything waiting on it fails with
    /// [`ErrorKind::WayChanged`].
    pub(crate) fn end_left(&self) {
        self.runtime.0.end_left();
    }

    /// Runs `task` on the client's runtime, alongside the client: it does
    /// not end with the client.
    pub(crate) fn spawn_beside(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.runtime.0.spawn_beside(task);
    }

    /// Returns what Arti produces for the application from `work`, unless
    /// the client ends first. Once it has ended, Arti's own time limits run
    /// on timers that never run out, so nothing else would report it.
    async fn unless_ended<T>(
        &self,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        self.runtime.0.unless_stopped(work).await
    }

    /// Looks `host` up through Tor, by an exit relay, on the circuit of
    /// `isolation`.
    pub(crate) async fn resolve(&self, isolation: &str, host: &str) -> Result<Vec<IpAddr>, Error> {
        // Its port is never used.
        let target = TorAddr::from((host, 1)).map_err(|error| failure(error.kind()))?;
        let mut addresses = match target.as_ip_address() {
            Some(address) => vec![*address],
            None => {
                self.on_circuit(isolation, &[], |exit| async move {
                    within_limit(exit.tunnel.resolve(host)).await
                })
                .await?
            }
        };
        // An exit relay has no say about this machine or its network.
        addresses.retain(|address| !refuses_reverse_lookup(*address));
        if addresses.is_empty() {
            return Err(Error::new(ErrorKind::NameNotFound));
        }
        Ok(addresses)
    }

    /// Looks up the names of `address` through Tor, by an exit relay, on the
    /// circuit of `isolation`: the exit relay asks for its PTR records.
    pub(crate) async fn resolve_ptr(
        &self,
        isolation: &str,
        address: IpAddr,
    ) -> Result<Vec<String>, Error> {
        if refuses_reverse_lookup(address) {
            return Err(Error::new(ErrorKind::NameNotFound));
        }
        self.on_circuit(isolation, &[], |exit| async move {
            within_limit(exit.tunnel.resolve_ptr(address)).await
        })
        .await
    }

    /// Does `attempt`, a stream or a lookup, on a circuit of `isolation` whose
    /// exit relay allows `ports`, and on another if that one fails it, as
    /// [`circuits::Circuits::on_one`] describes.
    async fn on_circuit<T, F>(
        &self,
        isolation: &str,
        ports: &[TargetPort],
        attempt: impl Fn(Leave) -> F,
    ) -> Result<T, Error>
    where
        F: Future<Output = Result<T, circuits::Failure>>,
    {
        let apart = self.apart(isolation);
        self.enter(&apart, ports).await?;
        self.unless_ended(async {
            self.circuits
                .on_one(&apart, ports, || self.enter(&apart, ports), &attempt)
                .await
                .map_err(|failure| failure.error)
        })
        .await
    }

    /// Connects to `address` through Tor, on the circuit of `isolation`,
    /// returning the stream as `opens` says.
    pub(crate) async fn connect(
        &self,
        isolation: &str,
        address: SocketAddr,
        opens: Opens,
    ) -> Result<Stream, Error> {
        // Refuses what no stream leads to, such as port 0.
        TorAddr::dangerously_from(address).map_err(|_| Error::new(ErrorKind::InvalidAddress))?;
        self.open(isolation, &Leading::Address(address), opens)
            .await
    }

    /// Opens a stream to `leading` through an exit relay, on a circuit of
    /// `isolation`, and returns it as `opens` says. The stream keeps its
    /// circuit, for [`Exit::connect`].
    ///
    /// One returned early has no second try, since the application may have
    /// written by the time it fails. The circuit that failed it is let go, so
    /// that the application's own next try takes another.
    async fn open(
        &self,
        isolation: &str,
        leading: &Leading<'_>,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let apart = self.apart(isolation);
        self.on_circuit(isolation, &[leading.port()], |exit| {
            let (circuits, apart) = (self.circuits.downgrade(), apart.clone());
            async move {
                let lost = Arc::clone(&exit.tunnel);
                let failed = move || {
                    if let Some(circuits) = circuits() {
                        circuits.leave(&apart, |other| Arc::ptr_eq(&other.tunnel, &lost));
                    }
                };
                begin(&exit, leading, opens, failed)
                    .await
                    .map_err(circuits::Failure::from)
            }
        })
        .await
    }

    /// Opens a stream to an onion service, as `prefs` say, unless the client
    /// ends first. Arti returns it once it is confirmed.
    async fn open_onion(&self, target: TorAddr, prefs: StreamPrefs) -> Result<Stream, Error> {
        self.unless_ended(async {
            let stream = self
                .client
                .connect_with_prefs(target, &prefs)
                .await
                .map_err(|error| failure(error.kind()))?;
            wrapped(stream, None, Opens::Confirmed, || {})
        })
        .await
    }

    /// Connects to port `port` of the onion service `host`, by name, on the
    /// circuit of `isolation`. The name is never looked up: Tor finds the
    /// service itself. An attempt with no answer is tried again beside it,
    /// as [`again`] describes.
    pub(crate) async fn connect_onion(
        &self,
        isolation: &str,
        host: &str,
        port: u16,
    ) -> Result<Stream, Error> {
        let target =
            TorAddr::from((host, port)).map_err(|_| Error::new(ErrorKind::InvalidOnion))?;
        let service = service_of(host).ok_or_else(|| Error::new(ErrorKind::InvalidOnion))?;
        let toward = (isolation.to_owned(), service);
        let scout = self.enter_for_onion(&self.apart(isolation)).await?;
        let open = |attempt| {
            let mut apart = self.apart(isolation);
            apart.attempt = attempt;
            let mut prefs = StreamPrefs::new();
            prefs.set_isolation(apart);
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
            self.open_onion(target.clone(), prefs)
        };
        let asked_again = || self.circuits.counts().asked_again();
        let answered = again::answered(&self.attempts, &toward, open, asked_again);
        let connected = self.unless_ended(answered).await;
        if let Some(scout) = scout.filter(|_| shows_a_relay(&connected)) {
            scout.found();
        }
        connected
    }

    /// Connects to port `port` of `host` through Tor, on the circuit of
    /// `isolation`. The exit relay looks the name up, or Tor finds the
    /// onion service it names; the name is never looked up here. A stream
    /// through an exit relay is returned as `opens` says, and one to an
    /// onion service once it is confirmed.
    pub(crate) async fn connect_host(
        &self,
        isolation: &str,
        host: &str,
        port: u16,
        version: IpVersion,
        opens: Opens,
    ) -> Result<Stream, Error> {
        if crate::net::names_onion(host) {
            return self.connect_onion(isolation, host, port).await;
        }
        let target =
            TorAddr::from((host, port)).map_err(|_| Error::new(ErrorKind::InvalidAddress))?;
        // An address written as a name is one.
        let leading = match target.as_ip_address() {
            Some(ip) => Leading::Address(SocketAddr::new(*ip, port)),
            None => Leading::Name(host, port, version),
        };
        self.open(isolation, &leading, opens).await
    }

    /// Connects to `address` through Tor, on a circuit of `isolation` whose
    /// exit relay also allows `ports`, and keeps that circuit for
    /// [`Tor::connect_beside`]. If no such exit relay is available, this
    /// connects as [`Tor::connect`] does.
    pub(crate) async fn connect_with_ports(
        &self,
        isolation: &str,
        address: SocketAddr,
        ports: &[u16],
    ) -> Result<Stream, Error> {
        let ports: Vec<TargetPort> = std::iter::once(address.port())
            .chain(ports.iter().copied())
            .map(|port| target_port(address.is_ipv6(), port))
            .collect();
        let toward = Toward::Address(address.ip());
        match self
            .keep_new(isolation, toward, &Leading::Address(address), &ports)
            .await?
        {
            Some(stream) => stream,
            None => self.connect(isolation, address, Opens::Confirmed).await,
        }
    }

    /// Connects to `address` through Tor, on the circuit that
    /// [`Tor::connect_with_ports`] or [`Tor::connect_keeping`] kept for
    /// `isolation` and that address, if it is still kept and open and its
    /// exit relay allows the port; otherwise as [`Tor::connect`] does.
    ///
    /// A stream returned early on the kept circuit is returned before the
    /// exit relay could refuse the port, so it then fails with that.
    pub(crate) async fn connect_beside(
        &self,
        isolation: &str,
        address: SocketAddr,
        opens: Opens,
    ) -> Result<Stream, Error> {
        self.wake();
        let key = (isolation.to_owned(), Toward::Address(address.ip()));
        let kept = self.kept_tunnels().get(&key, Instant::now());
        if let Some(exit) = kept.filter(|exit| !exit.tunnel.is_closed()) {
            match self.begin(&exit, &Leading::Address(address), opens).await? {
                Ok(stream) => {
                    self.kept_tunnels().used(&key, Instant::now());
                    return Ok(stream);
                }
                // It would refuse another exit relay too.
                Err(Some(ArtiKind::RemoteConnectionRefused)) => {
                    return Err(Error::new(ErrorKind::ConnectionRefused));
                }
                Err(_) => {}
            }
        }
        self.connect(isolation, address, opens).await
    }

    /// Connects to `address` through Tor on the circuit kept for `isolation`
    /// and that address, and keeps the circuit it uses when none is, so that
    /// later streams to the address leave through the same exit relay.
    ///
    /// If the kept circuit has closed, a new one is kept in its place. If its
    /// exit relay refuses the port, this connects as [`Tor::connect`] does
    /// and the kept circuit stays. A stream is returned as `opens` says,
    /// under the terms of [`Tor::keeping`].
    pub(crate) async fn connect_keeping(
        &self,
        isolation: &str,
        address: SocketAddr,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let leading = Leading::Address(address);
        let ports = [target_port(address.is_ipv6(), address.port())];
        match self
            .keeping(
                isolation,
                Toward::Address(address.ip()),
                &leading,
                &ports,
                opens,
            )
            .await?
        {
            Some(stream) => stream,
            None => self.connect(isolation, address, opens).await,
        }
    }

    /// Connects to port `port` of `host` through Tor as
    /// [`Tor::connect_keeping`] connects to an address: on the circuit kept
    /// for `isolation` and that name, keeping one when none is. The exit
    /// relay looks the name up. An onion service has no exit relay, and is
    /// reached as [`Tor::connect_host`] reaches it.
    pub(crate) async fn connect_host_keeping(
        &self,
        isolation: &str,
        host: &str,
        port: u16,
        version: IpVersion,
        opens: Opens,
    ) -> Result<Stream, Error> {
        if crate::net::names_onion(host) {
            return self.connect_onion(isolation, host, port).await;
        }
        let target =
            TorAddr::from((host, port)).map_err(|_| Error::new(ErrorKind::InvalidAddress))?;
        // An address written as a name is kept as the address.
        if let Some(ip) = target.as_ip_address() {
            return self
                .connect_keeping(isolation, SocketAddr::new(*ip, port), opens)
                .await;
        }
        let name = host.to_ascii_lowercase();
        let leading = Leading::Name(&name, port, version);
        let ports = [target_port(version == IpVersion::V6, port)];
        if let Some(stream) = self
            .keeping(
                isolation,
                Toward::Name(name.clone()),
                &leading,
                &ports,
                opens,
            )
            .await?
        {
            return stream;
        }
        self.open(isolation, &leading, opens).await
    }

    /// Opens a stream to `leading` on the circuit kept for `isolation` and
    /// `toward`, or on a new one whose exit relay allows `ports`, which is
    /// then kept. Returns `None` where the stream should take its usual
    /// path instead.
    ///
    /// On a circuit already kept, the stream is returned as `opens` says.
    /// One returned early fails with a refusal of its exit relay's, since
    /// that comes too late to take the usual path. On a new circuit it is
    /// confirmed first, so that only a circuit that carried a stream is
    /// kept.
    async fn keeping(
        &self,
        isolation: &str,
        toward: Toward,
        leading: &Leading<'_>,
        ports: &[TargetPort],
        opens: Opens,
    ) -> Result<Option<Result<Stream, Error>>, Error> {
        self.wake();
        let key = (isolation.to_owned(), toward);
        let kept = self.kept_tunnels().get(&key, Instant::now());
        if let Some(exit) = kept.filter(|exit| !exit.tunnel.is_closed()) {
            return Ok(match self.begin(&exit, leading, opens).await? {
                Ok(stream) => {
                    self.kept_tunnels().used(&key, Instant::now());
                    Some(Ok(stream))
                }
                Err(Some(ArtiKind::RemoteConnectionRefused)) => {
                    Some(Err(Error::new(ErrorKind::ConnectionRefused)))
                }
                // Its exit relay refuses the port, or the stream failed on
                // the circuit. The circuit stays kept for the host's other
                // streams, and this one takes its usual path.
                Err(_) => None,
            });
        }
        self.keep_new(isolation, key.1, leading, ports).await
    }

    /// Opens a stream to `leading` on a circuit of `isolation` whose exit
    /// relay allows `ports`, and keeps that circuit for `toward`. Returns
    /// `None` if no such circuit is available or the stream failed on it
    /// for a reason of the circuit's.
    async fn keep_new(
        &self,
        isolation: &str,
        toward: Toward,
        leading: &Leading<'_>,
        ports: &[TargetPort],
    ) -> Result<Option<Result<Stream, Error>>, Error> {
        self.wake();
        let renewed = self.renewed.load(Ordering::SeqCst);
        let opened = self.on_circuit(isolation, ports, |exit| async move {
            begin(&exit, leading, Opens::Confirmed, || {})
                .await
                .map(|stream| (stream, exit))
                .map_err(circuits::Failure::from)
        });
        Ok(match opened.await {
            Ok((stream, exit)) => {
                let mut kept = self.kept_tunnels();
                // A circuit chosen before the circuits were renewed is not
                // kept for the streams after. The count is read under the
                // lock that the renewal clears the kept circuits under.
                if self.renewed.load(Ordering::SeqCst) == renewed {
                    kept.keep(
                        (isolation.to_owned(), toward),
                        exit,
                        Instant::now(),
                        |kept| kept.tunnel.is_closed(),
                    );
                }
                Some(Ok(stream))
            }
            // The destination itself refused, so it would on another circuit
            // too, and no other circuit is to be had for its port alone.
            Err(error) if ports.len() == 1 || error.kind() == ErrorKind::ConnectionRefused => {
                Some(Err(error))
            }
            Err(_) => None,
        })
    }

    /// Waits until a stream may ask for a circuit. While no relay is known to
    /// work, one that goes ahead of the others first builds a circuit of
    /// `apart` to `ports`, which shows that the relay does.
    async fn enter(&self, apart: &Apart, ports: &[TargetPort]) -> Result<(), Error> {
        if let Some(scout) = self.go_ahead().await? {
            self.scout(apart, ports).await?;
            scout.found();
        }
        Ok(())
    }

    /// Does as [`Tor::enter`], for a stream to an onion service. That needs no
    /// exit relay, so where none fits, the stream itself shows whether the relay
    /// works, and this returns what the others wait for.
    async fn enter_for_onion(&self, apart: &Apart) -> Result<Option<entries::Scout>, Error> {
        let Some(scout) = self.go_ahead().await? else {
            return Ok(None);
        };
        match self.scout(apart, &[]).await {
            Ok(()) => scout.found(),
            Err(error) if error.is_no_exit() => return Ok(Some(scout)),
            Err(error) => return Err(error),
        }
        Ok(None)
    }

    /// Waits until a stream may ask for a circuit, and returns a scout if it goes
    /// ahead of the others.
    async fn go_ahead(&self) -> Result<Option<entries::Scout>, Error> {
        let entering = async {
            let entered = self.relays.enter().await;
            entered.map_err(|error| Error::io(ErrorKind::TorUnreachable, error))
        };
        let entered = self.unless_ended(entering).await?;
        self.wake();
        Ok(match entered {
            entries::Enter::First(scout) => Some(scout),
            entries::Enter::Freely => None,
        })
    }

    /// Builds a circuit of `apart` to `ports`. It asks a second time before a
    /// scout makes room for the next, which would otherwise go ahead beside it.
    async fn scout(&self, apart: &Apart, ports: &[TargetPort]) -> Result<(), Error> {
        let mut built = self
            .unless_ended(self.circuits.get(apart, ports, &[]))
            .await;
        if built.is_err() {
            built = self
                .unless_ended(self.circuits.get(apart, ports, &[]))
                .await;
        }
        built.map(|_| ())
    }

    /// Opens a stream to `leading` on the circuit `exit`, as [`begin`] does, unless
    /// the client ends first, which is the outer failure.
    async fn begin(
        &self,
        exit: &Leave,
        leading: &Leading<'_>,
        opens: Opens,
    ) -> Result<Result<Stream, Option<ArtiKind>>, Error> {
        self.unless_ended(async { Ok(begin(exit, leading, opens, || {}).await) })
            .await
    }

    /// Puts the client to sleep, or wakes it. Asleep, its background work,
    /// such as keeping the directory fresh, stops; the next stream or lookup
    /// wakes it.
    pub(crate) fn sleep(&self, asleep: bool) {
        self.asleep.store(asleep, Ordering::SeqCst);
        self.client.set_dormant(if asleep {
            arti_client::DormantMode::Soft
        } else {
            arti_client::DormantMode::Normal
        });
    }

    /// Wakes the client if the session put it to sleep.
    ///
    /// Arti wakes a sleeping client only when a stream or lookup goes
    /// through the client itself. The kept circuits are asked of the
    /// circuit manager, and their streams begun on the circuit, which wakes
    /// nothing, so those paths wake the client here. Each change of mode
    /// restarts Arti's periodic tasks, so the client is told only when the
    /// session put it to sleep.
    fn wake(&self) {
        if self.asleep.swap(false, Ordering::SeqCst) {
            self.client.set_dormant(arti_client::DormantMode::Normal);
        }
    }

    /// Returns whether the session put the client to sleep and nothing has
    /// woken it since.
    pub(crate) fn is_asleep(&self) -> bool {
        self.asleep.load(Ordering::SeqCst)
    }

    /// Makes the next streams of every isolation key take circuits apart
    /// from those before, and lets the kept circuits go. No circuit a
    /// stream has used is used again. A circuit built before but never
    /// used, such as one Arti built ahead of need without isolation, may
    /// still be given to a later stream.
    pub(crate) fn renew_circuits(&self) {
        self.renewed.fetch_add(1, Ordering::SeqCst);
        self.kept_tunnels().clear();
        self.circuits.renew();
        locked(&self.attempts).clear();
    }

    /// Returns what the client has now.
    pub(crate) fn holding(&self) -> Holding {
        let (circuits_ready, circuits_building) = self.circuits.count();
        let (relay_connections, relay_round_trip) = self.relays.count();
        Holding {
            relay_connections,
            relay_round_trip,
            circuits_ready,
            circuits_building,
        }
    }

    /// Returns whether the way into the Tor network is in doubt.
    pub(crate) fn is_stalled(&self) -> bool {
        self.relays.stalled()
    }

    /// Has Arti connect to its relays anew: cuts the connection to each
    /// relay that a new connection reaches, and with it the circuits and
    /// streams it carries. Arti gives a connection that is open to every new
    /// circuit, and offers no way to keep one for its open streams alone.
    ///
    /// A relay that no new connection reaches keeps the one it has, and
    /// the first such failure is returned.
    pub(crate) async fn reconnect(&self) -> Result<(), Error> {
        self.unless_ended(async {
            let (reached, failure) = self.relays.try_again().await;
            if !reached.is_empty() {
                // Before the cut, so no stream opened meanwhile takes a
                // circuit about to close.
                self.renew_circuits();
                self.relays.cut(&reached).await;
            }
            self.sleep(false);
            failure.map_or(Ok(()), |error| {
                Err(Error::io(ErrorKind::TorUnreachable, error))
            })
        })
        .await
    }

    fn kept_tunnels(&self) -> MutexGuard<'_, Kept<Leave>> {
        locked(&self.kept)
    }

    /// Returns the circuits a stream of `isolation` may use.
    fn apart(&self, isolation: &str) -> Apart {
        Apart {
            renewed: self.renewed.load(Ordering::SeqCst),
            key: Arc::from(isolation),
            attempt: 0,
        }
    }
}

/// Builds the circuits that leave Tor through an exit relay.
struct Exits {
    /// Has Arti build a circuit that allows the ports, isolated as it says.
    launch: Box<dyn Fn(Vec<TargetPort>, StreamIsolation) -> Launching + Send + Sync>,
    runtime: runtime::Held,
    relays: relays::Relays,
    asleep: Arc<AtomicBool>,
    /// How many were begun, which tells each from the others.
    begun: AtomicU64,
}

/// A circuit being built.
struct Launching(Pin<Box<dyn Future<Output = Result<Leave, ArtiKind>> + Send>>);

/// Returns how `client` builds a circuit.
fn launch_by<R: tor_rtcompat::Runtime>(
    client: &Arc<TorClient<R>>,
    counts: &Arc<Counts>,
) -> Box<dyn Fn(Vec<TargetPort>, StreamIsolation) -> Launching + Send + Sync> {
    let (client, counts) = (Arc::clone(client), Arc::clone(counts));
    Box::new(move |ports, isolation| {
        let (client, counts) = (Arc::clone(&client), Arc::clone(&counts));
        Launching(Box::pin(async move {
            let directory = client.dirmgr().map_err(|error| error.kind())?;
            let circuits = client.circmgr().map_err(|error| error.kind())?;
            let netdir = directory
                .netdir(Timeliness::Timely)
                .map_err(|error| error.kind())?;
            let tunnel = circuits
                .get_or_launch_exit(netdir.as_ref().into(), &ports, isolation)
                .await
                .map_err(|error| error.kind())?;
            Ok(Leave::new(tunnel, &ports, &netdir, counts))
        }))
    })
}

/// A circuit through an exit relay.
#[derive(Clone)]
struct Leave {
    tunnel: Arc<ClientDataTunnel>,
    /// The ports its exit relay was chosen for.
    chosen_for: Arc<[TargetPort]>,
    /// Its exit relay, if Arti says which that is.
    exit: Option<Arc<RelayIds>>,
    /// What its exit relay allows over IPv4 and over IPv6, if the directory
    /// has the relay.
    allows: Option<[Arc<PortPolicy>; 2]>,
    /// Where the session counts its streams.
    counts: Arc<Counts>,
}

impl Leave {
    fn new(
        tunnel: ClientDataTunnel,
        chosen_for: &[TargetPort],
        netdir: &NetDir,
        counts: Arc<Counts>,
    ) -> Self {
        let built: &tor_proto::ClientTunnel = tunnel.as_ref();
        let exit = built.last_hop_info().ok().flatten();
        let allows = exit.as_ref().and_then(|exit| {
            let relay = netdir.by_ids(exit)?;
            let relay = relay.low_level_details();
            Some([relay.ipv4_policy(), relay.ipv6_policy()])
        });
        Self {
            tunnel: Arc::new(tunnel),
            chosen_for: chosen_for.into(),
            exit: exit.map(|exit| Arc::new(RelayIds::from_relay_ids(&exit))),
            allows,
            counts,
        }
    }
}

/// The ports whose streams tend to last, for which Tor builds circuits of
/// relays that stay up: those of Tor's `LongLivedPorts`.
const LONG_LIVED: [u16; 12] = [
    21, 22, 706, 1863, 5050, 5190, 5222, 5223, 6523, 6667, 6697, 8300,
];

impl circuits::Build for Exits {
    type Circuit = Leave;

    async fn build(&self, ports: Vec<TargetPort>) -> Result<Leave, Error> {
        // Each is isolated from all others, and then given to one key.
        let number = self.begun.fetch_add(1, Ordering::SeqCst);
        let apart = Apart {
            renewed: 0,
            key: format!("s\0{number}").into(),
            attempt: 0,
        };
        let isolation = StreamIsolation::builder()
            .stream_isolation(Box::new(apart))
            .build()
            .map_err(|_| Error::new(ErrorKind::Failed))?;
        let launch = |ports| (self.launch)(ports, isolation.clone()).0;
        self.runtime
            .unless_stopped(async {
                let built = by_an_exit(ports, launch).await;
                built.map_err(|kind| match kind {
                    ArtiKind::NoPath => Error::no_exit(),
                    _ => failure(kind),
                })
            })
            .await
    }

    fn is_same(one: &Leave, other: &Leave) -> bool {
        Arc::ptr_eq(&one.tunnel, &other.tunnel)
    }

    fn is_same_exit(one: &Leave, other: &Leave) -> bool {
        one.exit.is_some() && one.exit == other.exit
    }

    fn is_open(&self, exit: &Leave) -> bool {
        !exit.tunnel.is_closed()
    }

    fn allows(&self, exit: &Leave, ports: &[TargetPort]) -> bool {
        ports.iter().all(|port| {
            let allows = exit.allows.as_ref().map(|[v4, v6]| {
                let policy = if port.ipv6 { v6 } else { v4 };
                policy.allows_port(port.port)
            });
            allows.unwrap_or(false) || exit.chosen_for.contains(port)
        })
    }

    fn is_long_lived(&self, ports: &[TargetPort]) -> bool {
        ports.iter().any(|port| LONG_LIVED.contains(&port.port))
    }

    fn is_asleep(&self) -> bool {
        self.asleep.load(Ordering::SeqCst) || !self.relays.work()
    }

    fn is_in_doubt(&self) -> bool {
        self.relays.stalled()
    }
}

/// Builds a circuit with `launch` whose exit relay allows `ports`. If there are
/// none, it allows the common ones, or whatever it does if no exit relay allows
/// those.
async fn by_an_exit<T, F>(
    ports: Vec<TargetPort>,
    launch: impl Fn(Vec<TargetPort>) -> F,
) -> Result<T, ArtiKind>
where
    F: Future<Output = Result<T, ArtiKind>>,
{
    if !ports.is_empty() {
        return launch(ports).await;
    }
    match launch(circuits::COMMON.map(TargetPort::ipv4).to_vec()).await {
        Err(ArtiKind::NoPath) => launch(ports).await,
        built => built,
    }
}

/// Returns whether `connected`, which a connection to an onion service gave,
/// shows that the relay it went by works.
fn shows_a_relay<T>(connected: &Result<T, Error>) -> bool {
    connected.as_ref().map_or_else(
        |error| {
            matches!(
                error.kind(),
                ErrorKind::OnionNotFound
                    | ErrorKind::OnionNoAnswer
                    | ErrorKind::OnionNeedsKey
                    | ErrorKind::OnionWrongKey
            )
        },
        |_| true,
    )
}

/// Returns what a lookup on a circuit gives, within Arti's limit for one.
async fn within_limit<T>(
    lookup: impl Future<Output = tor_circmgr::Result<T>>,
) -> Result<T, circuits::Failure> {
    let kind = match tokio::time::timeout(STREAM_TIMEOUT, lookup).await {
        Ok(Ok(found)) => return Ok(found),
        Ok(Err(error)) => Some(error.kind()),
        Err(_) => None,
    };
    Err(circuits::Failure::from(kind))
}

impl From<Option<ArtiKind>> for circuits::Failure {
    /// Takes the kind that Arti gives, or none if there was no answer in time.
    /// Another exit relay may do better where Tor's own clients try another.
    fn from(kind: Option<ArtiKind>) -> Self {
        let fault = match kind {
            Some(ArtiKind::CircuitCollapse) => circuits::Fault::Lost,
            Some(kind) if !is_of_the_circuit(kind) => circuits::Fault::Destination,
            _ => circuits::Fault::Exit,
        };
        let error = kind.map_or_else(|| Error::new(ErrorKind::TimedOut), failure);
        Self { error, fault }
    }
}

/// Returns whether a stream that failed so may do better on another circuit.
fn is_of_the_circuit(kind: ArtiKind) -> bool {
    matches!(
        kind,
        ArtiKind::RemoteStreamError
            | ArtiKind::RemoteHostResolutionFailed
            | ArtiKind::RemoteNetworkFailed
            | ArtiKind::RelayTooBusy
            | ArtiKind::ExitPolicyRejected
            | ArtiKind::ExitTimeout
            | ArtiKind::TorProtocolViolation
    )
}

/// Returns the runtime Arti is given, on `held`: its tasks and timers are
/// the crate's, its connections to relays are made by `relays`, and it
/// provides no other socket.
#[cfg(unix)]
fn runtime_of(
    held: &runtime::Held,
    relays: relays::Relays,
) -> CompoundRuntime<
    runtime::Held,
    runtime::Held,
    PreferredRuntime,
    relays::Relays,
    relays::Nothing,
    PreferredRuntime,
    relays::Nothing,
> {
    let plain = held.plain();
    CompoundRuntime::new(
        held.clone(),
        held.clone(),
        plain.clone(),
        relays,
        relays::Nothing,
        plain,
        relays::Nothing,
    )
}

/// Returns the runtime Arti is given, as above, on systems without Unix
/// sockets, where the system's runtime has none to give.
#[cfg(not(unix))]
fn runtime_of(
    held: &runtime::Held,
    relays: relays::Relays,
) -> CompoundRuntime<
    runtime::Held,
    runtime::Held,
    PreferredRuntime,
    relays::Relays,
    PreferredRuntime,
    PreferredRuntime,
    relays::Nothing,
> {
    let plain = held.plain();
    CompoundRuntime::new(
        held.clone(),
        held.clone(),
        plain.clone(),
        relays,
        plain.clone(),
        plain,
        relays::Nothing,
    )
}

/// Returns the changes in a directory that reports its changes through
/// `events` and what the network asks of clients through `statuses`: each
/// consensus taken, and whether the network requires what the build lacks.
///
/// `events` is subscribed to before `statuses` is first read, and that
/// first reading is reported first, so a requirement that came before
/// anyone subscribed is not missed: the directory tells a subscriber only
/// of changes after it subscribed.
fn changes_of(
    events: impl futures_core::Stream<Item = DirEvent> + Send + 'static,
    statuses: impl Fn() -> Option<(SystemTime, Arc<ProtoStatuses>)> + Send + 'static,
) -> Changes {
    let obsolete = move || {
        statuses()
            .and_then(|(published, statuses)| protocols::required_and_lacking(published, &statuses))
            .map(Change::Obsolete)
    };
    Changes {
        first: obsolete(),
        events: Some(Box::pin(events)),
        obsolete: Box::new(obsolete),
    }
}

/// The changes in a running client's directory, as a stream: what the
/// network requires that the build lacks, as first read, and then each
/// change as the directory reports it.
pub(crate) struct Changes {
    /// The first reading of what the network requires, told before any
    /// event.
    first: Option<Change>,
    /// The directory's events, or none once they have ended or for a
    /// client without a directory.
    events: Option<Pin<Box<dyn futures_core::Stream<Item = DirEvent> + Send>>>,
    /// Reads what the network requires that the build lacks, as the
    /// directory stands.
    obsolete: Box<dyn Fn() -> Option<Change> + Send>,
}

impl futures_core::Stream for Changes {
    type Item = Change;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Change>> {
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(first));
        }
        loop {
            let Some(events) = self.events.as_mut() else {
                return Poll::Ready(None);
            };
            match std::task::ready!(events.as_mut().poll_next(cx)) {
                Some(DirEvent::NewConsensus) => return Poll::Ready(Some(Change::Consensus)),
                Some(DirEvent::NewProtocolRecommendation) => {
                    if let Some(change) = (self.obsolete)() {
                        return Poll::Ready(Some(change));
                    }
                }
                Some(_) => {}
                None => self.events = None,
            }
        }
    }
}

/// Converts a failure that Arti reports into this crate's kinds.
fn failure(kind: ArtiKind) -> Error {
    Error::new(match kind {
        ArtiKind::RemoteHostNotFound => ErrorKind::NameNotFound,
        ArtiKind::RemoteHostResolutionFailed => ErrorKind::LookupFailed,
        ArtiKind::RemoteConnectionRefused => ErrorKind::ConnectionRefused,
        ArtiKind::ExitPolicyRejected => ErrorKind::ExitRefused,
        ArtiKind::ExitTimeout | ArtiKind::RemoteNetworkTimeout => ErrorKind::TimedOut,
        // This client's own path: its guards could not be reached, no path
        // fits, or its own circuits timed out.
        ArtiKind::TorAccessFailed | ArtiKind::NoPath | ArtiKind::TorNetworkTimeout => {
            ErrorKind::NoPath
        }
        ArtiKind::RemoteStreamReset => ErrorKind::Reset,
        ArtiKind::RemoteStreamClosed => ErrorKind::Closed,
        // An address Arti will not ask an exit relay for, as one of this
        // machine or its network: no circuit reaches it.
        ArtiKind::ForbiddenStreamTarget => ErrorKind::InvalidAddress,
        ArtiKind::OnionServiceAddressInvalid | ArtiKind::InvalidStreamTarget => {
            ErrorKind::InvalidOnion
        }
        ArtiKind::OnionServiceMissingClientAuth => ErrorKind::OnionNeedsKey,
        ArtiKind::OnionServiceWrongClientAuth => ErrorKind::OnionWrongKey,
        ArtiKind::OnionServiceNotFound | ArtiKind::OnionServiceNotRunning => {
            ErrorKind::OnionNotFound
        }
        // The service is published, and this client reached the Tor
        // network: the service, or a relay it is reached through, failed.
        ArtiKind::OnionServiceConnectionFailed | ArtiKind::OnionServiceProtocolViolation => {
            ErrorKind::OnionNoAnswer
        }
        _ => ErrorKind::Failed,
    })
}

/// Returns the relay addresses of the fallback directories the client is
/// built with, which it may contact before it has a directory.
pub(crate) fn fallback_relays() -> Vec<SocketAddr> {
    #[expect(
        clippy::expect_used,
        reason = "the default network configuration is Arti's own and always builds"
    )]
    let network = arti_client::config::dir::NetworkConfigBuilder::default()
        .build()
        .expect("the default network configuration builds");
    network
        .fallback_caches()
        .iter()
        .flat_map(tor_linkspec::HasAddrs::addrs)
        .collect()
}

/// Returns Arti's configuration, with its state and cache in `dir` and its
/// key store in memory, or `None` if Arti rejects it.
#[cfg(test)]
fn config(dir: &Path, ways: Ways<'_>) -> Option<arti_client::TorClientConfig> {
    configured(dir, ways)?.build().ok()
}

/// Returns what makes the configuration of [`config`].
fn configured(dir: &Path, ways: Ways<'_>) -> Option<TorClientConfigBuilder> {
    let mut builder = TorClientConfigBuilder::from_directories(
        dir.join(crate::state::STATE),
        dir.join(crate::state::CACHE),
    );
    // By default Arti trusts the group named after the user, and finds it
    // by asking the system's user database for the user's name, groups and
    // entry. A user database on a network server (LDAP, NIS) is then asked
    // outside Tor. The working folder is private to the user, so a trusted
    // group adds nothing: the permission checks still refuse any folder the
    // group or others can write or read.
    #[cfg(all(
        target_family = "unix",
        not(target_os = "ios"),
        not(target_os = "android"),
        not(target_os = "tvos"),
    ))]
    builder.storage().permissions().trust_no_group_id();
    // The checks apply whatever the environment says: no variable may let
    // another user's folder hold the Tor client's files.
    builder.storage().permissions().ignore_environment();
    // By default Arti's key store is a folder of files in its state. Here
    // it is held in memory only, so keys given at any time leave nothing on
    // disk; C Tor's folders are read by the crate, not by Arti.
    builder
        .storage()
        .keystore()
        .primary()
        .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
    // The circuits built ahead are the crate's own, in `circuits.rs`.
    builder.preemptive_circuits().disable_at_threshold(0);
    // Arti enters by the first of its preferred relays that works, and by any
    // other relay for one circuit at a time only. With as many again as the
    // network asks for, a client whose first ones fail goes on at full speed
    // with the next, and still enters by no more than the network asks for.
    builder
        .override_net_params()
        .insert("guard-n-primary-guards".to_owned(), PREFERRED_RELAYS);
    // If there are bridges, Tor's connections go to them alone.
    for bridge in ways.bridges {
        builder
            .bridges()
            .bridges()
            .push(bridge.line().parse().ok()?);
    }
    // Each transport by its literal path, so nothing in it is expanded,
    // started only when one of its bridges needs it.
    for transport in ways.transports {
        builder.bridges().transports().push(program(transport)?);
    }
    // The transports built in, for the bridges no program is given for.
    for transport in underneath_transports::Transport::ALL {
        let name = transport.name();
        if ways.transports.iter().any(|given| given.serves(name))
            || !ways
                .bridges
                .iter()
                .any(|bridge| bridge.transport() == Some(name))
        {
            continue;
        }
        builder.bridges().transports().push(built_in(name)?);
    }
    #[cfg(feature = "private-network")]
    if let Some(authorities) = ways.network {
        private_network(&mut builder, authorities)?;
    }
    Some(builder)
}

/// How many relays Arti prefers to enter by, in order.
const PREFERRED_RELAYS: i32 = 6;

/// Returns Arti's configuration of `transport`, a program, or `None` if
/// Arti rejects it.
fn program(transport: &crate::bridge::Transport) -> Option<TransportConfigBuilder> {
    let mut made = TransportConfigBuilder::default();
    made.protocols(
        transport
            .names()
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .ok()?,
    )
    .path(arti_client::config::CfgPath::new_literal(
        transport.program(),
    ))
    .arguments(transport.arguments().map(str::to_owned).collect())
    .run_on_startup(false);
    Some(made)
}

/// Returns Arti's configuration of the transport built in that is called
/// `name`, if one is.
fn built_in(name: &str) -> Option<TransportConfigBuilder> {
    let transport = underneath_transports::Transport::named(name)?;
    let mut made = TransportConfigBuilder::default();
    made.protocols(vec![name.parse().ok()?])
        .proxy_addr(built_in::address_of(transport)?);
    Some(made)
}

/// Puts the client on the private network of `authorities` in place of the
/// public one.
///
/// Only their signatures make a consensus, and their relays are the only
/// caches the directory is first fetched from. The public network's
/// authorities are not configured at all, so nothing is ever sent to them.
/// A private network runs its relays on one or a few machines, often in
/// one address block, which Arti would never put in one circuit, so every
/// relay is treated as being in a block of its own.
#[cfg(feature = "private-network")]
fn private_network(
    builder: &mut TorClientConfigBuilder,
    authorities: &[crate::private_network::DirectoryAuthority],
) -> Option<()> {
    use tor_llcrypto::pk::ed25519::Ed25519Identity;
    use tor_llcrypto::pk::rsa::RsaIdentity;
    let network = builder.tor_network();
    let contacts = network.authorities();
    contacts.set_v3idents(
        authorities
            .iter()
            .map(|authority| RsaIdentity::from_hex(authority.v3_identity()))
            .collect::<Option<Vec<_>>>()?,
    );
    contacts.set_uploads(Vec::new());
    contacts.set_downloads(Vec::new());
    contacts.set_votes(Vec::new());
    let mut caches = Vec::new();
    for authority in authorities {
        let mut cache = arti_client::config::dir::FallbackDir::builder();
        cache
            .rsa_identity(RsaIdentity::from_hex(authority.rsa_identity())?)
            .ed_identity(Ed25519Identity::from_base64(authority.ed25519_identity())?)
            .orports()
            .push(authority.addr());
        caches.push(cache);
    }
    network.set_fallback_caches(caches);
    // Wider than any address, so no two relays share a block.
    builder
        .path_rules()
        .ipv4_subnet_family_prefix(33)
        .ipv6_subnet_family_prefix(129);
    Some(())
}

/// Returns whether the client refuses to look up the names of `address`
/// through an exit relay, as it does after it has started.
///
/// This is arti-client's own rule for a reverse lookup, its
/// `is_globally_reachable_unicast`, copied so that the crate refuses the
/// same addresses before it starts the client: loopback, private, shared
/// (RFC 6598), link-local, unspecified, broadcast and multicast IPv4
/// addresses, and loopback, unspecified, unique local, link-local and
/// multicast IPv6 addresses, an IPv4-mapped address judged as its IPv4
/// address. The client is never told to look up local addresses.
pub(crate) fn refuses_reverse_lookup(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_unspecified()
                || v4.is_link_local()
                || (first == 100 && second & 0b1100_0000 == 0b0100_0000)
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

/// Returns whether `hex` is an RSA identity in Tor's notation: 40
/// hexadecimal digits.
#[cfg(feature = "private-network")]
pub(crate) fn is_rsa_identity(hex: &str) -> bool {
    tor_llcrypto::pk::rsa::RsaIdentity::from_hex(hex).is_some()
}

/// Returns whether `base64` is an Ed25519 identity in Tor's notation.
#[cfg(feature = "private-network")]
pub(crate) fn is_ed25519_identity(base64: &str) -> bool {
    tor_llcrypto::pk::ed25519::Ed25519Identity::from_base64(base64).is_some()
}

/// How the client reaches the Tor network when it does not do so on its
/// own: the bridges it uses exclusively, the transports that carry the
/// connections to bridges that name one, and the private network it uses
/// in place of the public one.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Ways<'a> {
    pub(crate) bridges: &'a [crate::bridge::Bridge],
    pub(crate) transports: &'a [crate::bridge::Transport],
    #[cfg(feature = "private-network")]
    pub(crate) network: Option<&'a [crate::private_network::DirectoryAuthority]>,
}

/// Returns whether `name` is a pluggable transport name, as Tor reads one.
pub(crate) fn is_transport_name(name: &str) -> bool {
    name.parse::<arti_client::config::PtTransportName>().is_ok()
}

/// A change in a running client's directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// The client took a new consensus.
    Consensus,
    /// The network now requires what the build lacks, in Tor's notation.
    Obsolete(String),
}

/// Converts what Arti finds blocking the client into the crate's terms.
fn blockage_of(kind: &arti_client::status::BlockageKind) -> crate::Blockage {
    use arti_client::status::BlockageKind as Kind;
    match kind {
        Kind::Offline => crate::Blockage::NoNetwork,
        Kind::Filtering => crate::Blockage::Filtered,
        Kind::ClockSkewed => crate::Blockage::ClockSkewed,
        Kind::CantBootstrap => crate::Blockage::NoRelayList,
        _ => crate::Blockage::TorUnreachable,
    }
}

/// Converts a failure to build the client, before it reaches the network,
/// into the crate's terms: a fault of this machine, such as its working
/// folder, not of the network. Arti's own error is not passed on; its
/// message names the folder.
fn local_failure(error: &arti_client::Error) -> Error {
    let what = match error.kind() {
        ArtiKind::FsPermissions => "the Tor client's working folder is not the user's alone",
        ArtiKind::PersistentStateAccessFailed | ArtiKind::CacheAccessFailed => {
            "the Tor client could not use its working folder"
        }
        ArtiKind::InvalidConfig | ArtiKind::InvalidConfigTransition => {
            "the Tor client refused its configuration"
        }
        _ => "the Tor client could not be built on this machine",
    };
    Error::io(ErrorKind::Failed, std::io::Error::other(what))
}

/// Returns the crate's error for a client that could not start:
/// [`ErrorKind::Obsolete`] if the directory it kept already requires what
/// the build lacks, and [`ErrorKind::TorUnreachable`] otherwise.
fn start_failure(error: &arti_client::Error) -> Error {
    if error.kind() == ArtiKind::SoftwareDeprecated {
        Error::new(ErrorKind::Obsolete)
    } else {
        Error::new(ErrorKind::TorUnreachable)
    }
}

/// Reads `text` as Tor reads a bridge line, returning the bridge's address,
/// the transport it names, if any, and the line in Tor's format.
pub(crate) fn read_bridge(
    text: &str,
) -> Result<(SocketAddr, Option<String>, String), crate::bridge::BridgeError> {
    use arti_client::config::{ChannelMethod, HasChanMethod as _};
    use tor_guardmgr::bridge::BridgeConfig;
    let malformed = crate::bridge::BridgeError::Malformed;
    let bridge = text.parse::<BridgeConfig>().map_err(|_| malformed)?;
    let (addr, transport) = match bridge.chan_method() {
        ChannelMethod::Direct(addrs) => (addrs.first().copied().ok_or(malformed)?, None),
        ChannelMethod::Pluggable(target) => match target.addr() {
            tor_linkspec::PtTargetAddr::IpPort(addr) => {
                (*addr, Some(target.transport().to_string()))
            }
            // A bridge known by a host name, or by no address at all, which
            // some transports accept: the crate gives every bridge an
            // address.
            _ => return Err(malformed),
        },
        _ => return Err(malformed),
    };
    Ok((addr, transport, bridge.to_string()))
}

/// Checks the parameters of `bridge`'s line for the transport built in that
/// carries it.
///
/// Returns `None` if no transport built in does, and otherwise what is wrong
/// with the parameters or the address, if anything is, or whether the name of
/// the bridge's server has to be looked up.
pub(crate) fn check_built_in(bridge: &crate::bridge::Bridge) -> Option<Result<bool, String>> {
    use arti_client::config::{ChannelMethod, HasChanMethod as _};
    let transport = underneath_transports::Transport::named(bridge.transport()?)?;
    let read: tor_guardmgr::bridge::BridgeConfig = bridge.line().parse().ok()?;
    let ChannelMethod::Pluggable(target) = read.chan_method() else {
        return None;
    };
    // Arti hands them over in a name and a password of 255 bytes each, as
    // `key=value` joined by semicolons, with a backslash before a character
    // that would end either.
    let escaped = |text: &str, ends: &[char]| {
        let more = text.matches(ends).count();
        text.len().saturating_add(more).saturating_add(1)
    };
    let length = target.settings().fold(0_usize, |length, (key, value)| {
        length
            .saturating_add(escaped(key, &['\\', ';', '=']))
            .saturating_add(escaped(value, &['\\', ';']))
    });
    if length.saturating_sub(1) > 2 * 255 {
        return Some(Err(
            "the parameters of the bridge's line are too long".to_owned()
        ));
    }
    let client = match transport.client(target.settings()) {
        Ok(client) => client,
        Err(mistake) => return Some(Err(mistake.to_string())),
    };
    // The servers are then looked for by the hosts the line names. A name that
    // is no public one would be asked of the local network for nothing, and
    // an address there is the application's to give, through the gate.
    let placeholder = client.is_placeholder(bridge.addr().ip());
    let servers = client.servers();
    let mut named = servers
        .iter()
        // The address of the line is that of the first.
        .skip(usize::from(!placeholder))
        .map(|server| server.host);
    if !named.clone().all(is_public_host) {
        return Some(Err(if placeholder {
            "the server that a bridge line names is not on the Internet: give its address with \
             Bridge::with_addr"
        } else {
            "a server that a bridge line names beside the first is not on the Internet"
        }
        .to_owned()));
    }
    Some(Ok(named.any(|host| host.parse::<IpAddr>().is_err())))
}

/// Returns the addresses that `bridge` is connected to at: that of its line,
/// and those the line gives its servers, in place of a placeholder or beside
/// it. A server that the line names is not among them.
pub(crate) fn addresses_of(bridge: &crate::bridge::Bridge) -> Vec<SocketAddr> {
    use arti_client::config::{ChannelMethod, HasChanMethod as _};
    let client = || {
        let transport = underneath_transports::Transport::named(bridge.transport()?)?;
        let read: tor_guardmgr::bridge::BridgeConfig = bridge.line().parse().ok()?;
        let ChannelMethod::Pluggable(target) = read.chan_method() else {
            return None;
        };
        transport.client(target.settings()).ok()
    };
    let Some(client) = client() else {
        return vec![bridge.addr()];
    };
    built_in::places(&client, bridge.addr())
        .into_iter()
        .filter_map(|place| match place {
            built_in::Place::At(address) => Some(address),
            built_in::Place::Named(..) => None,
        })
        .collect()
}

/// Returns whether `bridge` goes by the meek built in and, if it does,
/// whether the name of its server has to be looked up.
#[cfg(feature = "fetch-bridges")]
pub(crate) fn by_meek(bridge: &crate::bridge::Bridge) -> Option<bool> {
    // Named here alone: without the feature there is no such transport.
    let meek = bridge.transport().is_some_and(|name| name == "meek_lite");
    check_built_in(bridge).filter(|_| meek)?.ok()
}

/// Connects through `bridge`, of a transport built in, to what is behind it.
#[cfg(feature = "fetch-bridges")]
pub(crate) async fn through(
    bridge: &crate::bridge::Bridge,
    connect: Arc<dyn ConnectRelay>,
) -> std::io::Result<underneath_transports::Stream> {
    use arti_client::config::{ChannelMethod, HasChanMethod as _};
    let none = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let transport = bridge
        .transport()
        .and_then(underneath_transports::Transport::named)
        .ok_or_else(none)?;
    let read: tor_guardmgr::bridge::BridgeConfig = bridge.line().parse().map_err(|_| none())?;
    let ChannelMethod::Pluggable(target) = read.chan_method() else {
        return Err(none());
    };
    let client = transport.client(target.settings()).map_err(|_| none())?;
    built_in::reach(
        client,
        bridge.addr(),
        connect,
        Default::default(),
        built_in::Reached::default(),
    )
    .await
}

/// Returns whether `host` is a public address, or a name that the public
/// DNS can have an address for.
fn is_public_host(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        return crate::net::zone::is_public(address);
    }
    crate::net::host_name(host)
        .is_ok_and(|name| !crate::names::is_local_name(name) && !crate::net::names_onion(name))
}

/// Where a stream on a given circuit leads: an address, or a name with its
/// port, which the exit relay looks up.
enum Leading<'a> {
    Address(SocketAddr),
    /// A name for the exit relay to look up, its port, and the IP version
    /// the stream asks for.
    Name(&'a str, u16, IpVersion),
}

impl Leading<'_> {
    /// Returns the port that the circuit's exit relay must allow.
    fn port(&self) -> TargetPort {
        match self {
            Self::Address(address) => target_port(address.is_ipv6(), address.port()),
            Self::Name(_, port, version) => target_port(*version == IpVersion::V6, *port),
        }
    }
}

impl IpVersion {
    /// Returns the preference a stream's `BEGIN` states for this version,
    /// or none for any.
    fn preference(self) -> Option<IpVersionPreference> {
        match self {
            Self::Any => None,
            Self::V4 => Some(IpVersionPreference::Ipv4Only),
            Self::V6 => Some(IpVersionPreference::Ipv6Only),
        }
    }
}

/// Returns the port a circuit's exit relay must allow, for IPv6 or IPv4.
fn target_port(ipv6: bool, port: u16) -> TargetPort {
    if ipv6 {
        TargetPort::ipv6(port)
    } else {
        TargetPort::ipv4(port)
    }
}

/// Opens a stream to `leading` on the circuit `exit` as Arti opens one, within its
/// time limit, and returns it as `opens` says. A failure carries its kind,
/// if Arti reports one. `failed` is called if the circuit fails one that was
/// returned early.
async fn begin(
    exit: &Leave,
    leading: &Leading<'_>,
    opens: Opens,
    failed: impl FnOnce() + Send + Sync + 'static,
) -> Result<Stream, Option<ArtiKind>> {
    let (host, port) = match leading {
        Leading::Address(address) => {
            // Arti refuses to ask an exit relay for an address of this
            // machine or its network when it opens a stream itself. Here the
            // stream is opened on a given circuit, where Arti does not
            // check.
            if crate::net::zone::zone_of(*address) != crate::net::zone::Zone::Tor {
                return Err(Some(ArtiKind::ForbiddenStreamTarget));
            }
            (address.ip().to_string(), address.port())
        }
        // A name that is an address is led here as the address, so this
        // is a name for the exit relay to look up.
        Leading::Name(name, port, _) => ((*name).to_owned(), *port),
    };
    let mut parameters = StreamParameters::new();
    if let Leading::Name(_, _, version) = leading
        && let Some(preference) = version.preference()
    {
        parameters.ip_version(preference);
    }
    parameters.optimistic(opens == Opens::Early);
    let opening = exit.tunnel.begin_stream(&host, port, Some(parameters));
    match tokio::time::timeout(STREAM_TIMEOUT, opening).await {
        Ok(Ok(stream)) => wrapped(stream, Some(&exit.counts), opens, failed).map_err(|_| None),
        Ok(Err(error)) => Err(Some(error.kind())),
        Err(_) => Err(None),
    }
}

/// Wraps Arti's `stream` as the crate's, keeping its circuit if it leaves
/// through an exit relay, with where the session `counts` its streams. One that Arti `opens` early learns whether
/// its connection is made, and calls `failed` if it is not for a reason of its
/// circuit's.
///
/// Fails only if Arti gives no way to tell, which it always does with the
/// features the crate is built with.
fn wrapped(
    stream: tor_proto::client::stream::DataStream,
    counts: Option<&Arc<Counts>>,
    opens: Opens,
    failed: impl FnOnce() + Send + Sync + 'static,
) -> Result<Stream, Error> {
    let ctrl = stream.client_stream_ctrl().map(Arc::clone);
    let wrapped = match opens {
        Opens::Confirmed => ending::stream(stream),
        Opens::Early => {
            let ctrl = ctrl.clone().ok_or_else(|| Error::new(ErrorKind::Failed))?;
            let opening = Arc::new(Opening::default());
            let wrapped = ending::stream(early::Early::new(
                stream,
                move || ctrl.is_connected(),
                STREAM_TIMEOUT,
                Arc::clone(&opening),
                failed,
            ));
            wrapped.opens_by(opening);
            wrapped
        }
    };
    if let (Some(ctrl), Some(counts)) = (ctrl, counts) {
        wrapped.left_through(Exit(Mutex::new(ctrl), Arc::clone(counts)));
    }
    Ok(wrapped)
}

/// The circuit a stream through an exit relay was opened on. It does not
/// keep the circuit open: once every stream on it is gone, so is it.
///
/// Behind a lock, which a panic poisons, so the stream that holds it stays
/// unwind-safe as the crate's I/O types promise.
pub(crate) struct Exit(
    Mutex<Arc<tor_proto::client::stream::ClientDataStreamCtrl>>,
    Arc<Counts>,
);

impl Exit {
    /// Opens a stream to `address` on this circuit, through the same exit
    /// relay, within Arti's time limit for a stream.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidAddress`] for an address an exit relay is never
    /// asked for, of this machine or its network; [`ErrorKind::Closed`] if
    /// the circuit has closed; [`ErrorKind::ExitRefused`] if the exit relay
    /// refuses the port or the address; [`ErrorKind::TimedOut`] past the
    /// limit; and what else the exit relay answers.
    pub(crate) async fn connect(&self, address: SocketAddr) -> Result<Stream, Error> {
        let exit = StreamKind::Exit { early: false };
        self.1.stream(exit, self.open(address)).await
    }

    async fn open(&self, address: SocketAddr) -> Result<Stream, Error> {
        use tor_proto::client::stream::ClientStreamCtrl as _;
        if crate::net::zone::zone_of(address) != crate::net::zone::Zone::Tor {
            return Err(Error::new(ErrorKind::InvalidAddress));
        }
        let ctrl = Arc::clone(&locked(&self.0));
        let tunnel = ctrl
            .tunnel()
            .filter(|tunnel| !tunnel.is_closed())
            .ok_or_else(|| Error::new(ErrorKind::Closed))?;
        let version = if address.is_ipv6() {
            IpVersion::V6
        } else {
            IpVersion::V4
        };
        let mut parameters = StreamParameters::new();
        if let Some(preference) = version.preference() {
            parameters.ip_version(preference);
        }
        let host = address.ip().to_string();
        let opening = tunnel.begin_stream(&host, address.port(), Some(parameters));
        match tokio::time::timeout(STREAM_TIMEOUT, opening).await {
            Ok(Ok(stream)) => wrapped(stream, Some(&self.1), Opens::Confirmed, || {}),
            Ok(Err(error)) => Err(failure(error.kind())),
            Err(_) => Err(Error::new(ErrorKind::TimedOut)),
        }
    }
}

/// Returns whether `host` names a valid onion service.
pub(crate) fn is_onion_address(host: &str) -> bool {
    service_of(host).is_some()
}

/// Returns the onion service `host` names, if it is valid, judged by its
/// last two labels, as Tor reads it.
fn service_of(host: &str) -> Option<HsId> {
    let service = host
        .rmatch_indices('.')
        .nth(1)
        .map_or(host, |(at, _)| &host[at + 1..]);
    service.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_asks_for_itself_alone() {
        assert_eq!(IpVersion::Any.preference(), None);
        assert_eq!(
            IpVersion::V4.preference(),
            Some(IpVersionPreference::Ipv4Only)
        );
        assert_eq!(
            IpVersion::V6.preference(),
            Some(IpVersionPreference::Ipv6Only)
        );
        assert_eq!(target_port(true, 443), TargetPort::ipv6(443));
        assert_eq!(target_port(false, 443), TargetPort::ipv4(443));
    }

    #[test]
    fn the_fallback_relays_are_public_tor_relays() {
        let relays = fallback_relays();
        assert!(relays.len() > 100, "only {} fallback relays", relays.len());
        for relay in &relays {
            assert_eq!(
                crate::net::zone::zone(relay.ip()),
                crate::gate::Zone::Tor,
                "{relay}"
            );
            assert_ne!(relay.port(), 0, "{relay}");
        }
    }

    /// Reaches no relay, and counts how many it was asked for.
    #[derive(Default)]
    struct NoRelays(std::sync::atomic::AtomicUsize);

    impl ConnectRelay for NoRelays {
        fn connect(&self, _: SocketAddr) -> crate::direct::RelayConnecting<'_> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::Unsupported)) })
        }
    }

    /// Returns a folder belonging to the user alone, for a test client.
    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("underneath-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        dir
    }

    /// Waits until `done` returns true, for a few seconds at most.
    /// How long a test waits for what a slow machine may take a while to
    /// do. It is only a guard: each wait ends as soon as what it waits for
    /// has happened.
    const LONG: std::time::Duration = std::time::Duration::from_secs(60);

    /// Returns whether `done` became true within [`LONG`], checked often.
    async fn patiently(done: impl Fn() -> bool) -> bool {
        let until = tokio::time::Instant::now() + LONG;
        while tokio::time::Instant::now() < until {
            if done() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        done()
    }

    async fn eventually(done: impl Fn() -> bool) -> bool {
        for _ in 0..500 {
            if done() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        done()
    }

    /// What the lifecycle calls do to the client, on one that is never
    /// bootstrapped, so nothing is reached: a stream on the kept circuits'
    /// path wakes a client the session put to sleep, and a renewal puts
    /// the next streams apart from those before. Arti's own mode cannot be read back, so the session's record of
    /// it is checked.
    #[tokio::test]
    async fn the_lifecycle_calls_change_what_the_client_does() {
        let dir = folder("lifecycle");
        let tor = Tor::unstarted(&dir);
        assert!(!tor.is_asleep());
        tor.sleep(true);
        assert!(tor.is_asleep());
        tor.sleep(false);
        assert!(!tor.is_asleep());
        // The kept circuits' path wakes the client before it asks the
        // circuit manager, which has no directory here and gives nothing.
        tor.sleep(true);
        let address = SocketAddr::from(([192, 0, 2, 7], 80));
        let kept = tor
            .keeping(
                "key",
                Toward::Address(address.ip()),
                &Leading::Address(address),
                &[target_port(false, 80)],
                Opens::Early,
            )
            .await
            .unwrap();
        assert!(kept.is_some_and(|kept| kept.is_err()));
        assert!(!tor.is_asleep());
        // A renewal: the same key's next streams share no circuit with the
        // streams before.
        let before = tor.apart("key");
        assert!(before.compatible_same_type(&tor.apart("key")));
        tor.renew_circuits();
        assert!(!before.compatible_same_type(&tor.apart("key")));
        drop(tor);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key is added to the client's store while it runs, given again,
    /// replaced and removed, on a client that is never bootstrapped, so
    /// nothing is reached.
    #[tokio::test]
    async fn keys_come_and_go_while_the_client_runs() {
        let dir = folder("keystore");
        let tor = Tor::unstarted(&dir);
        let service = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
        let mut secret = [7; 32];
        let key = ClientKey::from_bytes(service, &mut secret).unwrap();
        assert!(!tor.has_key(service));
        tor.insert_key(&key).unwrap();
        assert!(tor.has_key(service));
        // The same key again, and then another key for the same service,
        // which replaces it.
        tor.insert_key(&key).unwrap();
        let mut other = [8; 32];
        let replacing = ClientKey::from_bytes(service, &mut other).unwrap();
        tor.insert_key(&replacing).unwrap();
        assert!(tor.has_key(service));
        tor.remove_key(&format!("{service}.onion")).unwrap();
        assert!(!tor.has_key(service));
        // Nothing of the key was written to disk.
        let mut written = Vec::new();
        let mut folders = vec![dir.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
                if entry.path().is_dir() {
                    folders.push(entry.path());
                } else {
                    written.push(entry.path());
                }
            }
        }
        // Arti's lock files and its directory database, and nothing of a
        // key.
        assert!(
            written.iter().all(|path| {
                let below = path.strip_prefix(&dir).unwrap_or(path);
                !below.to_string_lossy().contains("key")
            }),
            "{written:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A start goes as far as the unreachable network allows: it waits for
    /// relays, and does not fail before it has tried them, as a start that
    /// read the client too early would.
    #[tokio::test]
    async fn a_start_waits_for_the_network() {
        let dir = folder("start");
        let gauge = Gauge::default();
        let starting = Tor::start(
            &dir,
            (Arc::new(NoRelays::default()), Arc::default()),
            Ways::default(),
            &|_| {},
            &gauge,
        );
        let waited = tokio::time::timeout(std::time::Duration::from_secs(2), starting).await;
        assert!(
            waited.is_err(),
            "the start ended: {:?}",
            waited.map(Result::err)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A start whose caller gives up, as at its own time limit, ends what it
    /// began: no Arti task is left, no relay is asked for any more, and
    /// nothing holds the client's tasks once the caller has dropped its
    /// means of ending them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_cut_short_leaves_nothing_running() {
        let dir = folder("cut-short");
        let relays = Arc::new(NoRelays::default());
        let begun = Mutex::new(None);
        let took = |ender| *locked(&begun) = Some(ender);
        let gauge = Gauge::default();
        let mut starting = Box::pin(Tor::start(
            &dir,
            (relays.clone(), Arc::default()),
            Ways::default(),
            &took,
            &gauge,
        ));
        // Cut short once it has asked for a relay, however long a slow
        // machine takes to get there; a minute is only a guard.
        let asked_in_time = tokio::time::timeout(LONG, async {
            loop {
                tokio::select! {
                    _ = &mut starting => panic!("the start ended with no network"),
                    () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {
                        if relays.0.load(Ordering::SeqCst) > 0 {
                            break;
                        }
                    }
                }
            }
        })
        .await;
        assert!(asked_in_time.is_ok(), "the start asked for no relay");
        drop(starting);
        let ender = locked(&begun).take().unwrap();
        assert!(patiently(|| ender.running() == 0).await);
        // Asked for while it started, and never again.
        let asked = relays.0.load(Ordering::SeqCst);
        assert!(asked > 0);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(relays.0.load(Ordering::SeqCst), asked);
        let held = ender.0.held();
        drop(ender);
        assert!(eventually(|| !held()).await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A start in progress can be ended from outside, and then fails, where
    /// it would otherwise have waited for the network forever.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_ended_from_outside_fails_at_once() {
        let dir = folder("ended");
        let relays = Arc::new(NoRelays::default());
        let (begun, mut ender) = tokio::sync::mpsc::unbounded_channel();
        let starting = {
            let dir = dir.clone();
            let relays = Arc::clone(&relays);
            tokio::spawn(async move {
                Tor::start(
                    &dir,
                    (relays, Arc::default()),
                    Ways::default(),
                    &move |ender| {
                        let _ = begun.send(ender);
                    },
                    &Gauge::default(),
                )
                .await
                .map(|_| ())
            })
        };
        let ender = ender.recv().await.unwrap();
        // Ended once it is truly under way, asking for relays.
        assert!(patiently(|| relays.0.load(Ordering::SeqCst) > 0).await);
        ender.end();
        let failed = tokio::time::timeout(LONG, starting)
            .await
            .expect("the start went on")
            .unwrap()
            .unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::Stopped);
        assert!(eventually(|| ender.running() == 0).await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lookup or connection in progress when the client ends fails, and so
    /// does one made afterwards: Arti's own time limits never run out then.
    #[tokio::test]
    async fn what_waits_on_a_client_that_ends_fails() {
        let dir = folder("waits");
        let tor = Arc::new(Tor::unstarted(&dir));
        let waiting = {
            let tor = Arc::clone(&tor);
            tokio::spawn(async move {
                tor.unless_ended(std::future::pending::<Result<(), Error>>())
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        tor.end();
        let failed = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("it waits on")
            .unwrap()
            .unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::Stopped);
        let limit = std::time::Duration::from_secs(5);
        let address = "192.0.2.7:443".parse().unwrap();
        let connected =
            tokio::time::timeout(limit, tor.connect("a", address, Opens::Confirmed)).await;
        assert_eq!(
            connected.expect("it waits").map(|_| ()).unwrap_err().kind(),
            ErrorKind::Stopped
        );
        let looked_up = tokio::time::timeout(limit, tor.resolve("a", "example.com")).await;
        assert_eq!(
            looked_up.expect("it waits").unwrap_err().kind(),
            ErrorKind::Stopped
        );
        // Ended because the network left the build behind, it says so.
        let obsolete = Tor::unstarted(&dir);
        obsolete.end_obsolete();
        let connected =
            tokio::time::timeout(limit, obsolete.connect("a", address, Opens::Confirmed)).await;
        assert_eq!(
            connected.expect("it waits").map(|_| ()).unwrap_err().kind(),
            ErrorKind::Obsolete
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Streams of one isolation key may share a circuit, those of two never
    /// do, and none shares a circuit built before the circuits were
    /// renewed; nothing is kept for a key.
    #[tokio::test]
    async fn isolation_keys_keep_circuits_apart_and_renewing_starts_anew() {
        use tor_circmgr::isolation::Isolation as _;
        let dir = folder("apart");
        let tor = Tor::unstarted(&dir);
        let one = tor.apart("k\0one");
        assert!(one.compatible(&tor.apart("k\0one")));
        assert!(one.join(&tor.apart("k\0one")).is_some());
        assert!(!one.compatible(&tor.apart("k\0two")));
        assert!(one.join(&tor.apart("h\0one")).is_none());
        tor.renew_circuits();
        assert!(!one.compatible(&tor.apart("k\0one")));
        assert!(tor.apart("k\0one").compatible(&tor.apart("k\0one")));
        // Arti may write it to its log, so the key is not shown.
        assert!(!format!("{one:?}").contains("one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_more_circuits_are_kept_than_the_limit() {
        let now = Instant::now();
        let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
        let key = |last: u8| ("a".to_owned(), Toward::Address(ip(last)));
        let mut kept = Kept::new(3);
        for last in 1..=3 {
            kept.keep(key(last), last, now, |_| false);
        }
        // A circuit kept again counts as the most recent.
        kept.keep(key(1), 1, now, |_| false);
        kept.keep(key(4), 4, now, |_| false);
        assert_eq!(kept.circuits.len(), 3);
        assert_eq!(kept.get(&key(2), now), None);
        assert_eq!(kept.get(&key(1), now), Some(1));
        // Circuits that have closed are dropped first.
        kept.keep(key(5), 5, now, |circuit| *circuit == 3);
        assert_eq!(kept.get(&key(3), now), None);
        assert_eq!(kept.get(&key(1), now), Some(1));
        assert_eq!(kept.circuits.len(), 3);
        for last in 6..=200 {
            kept.keep(key(last), last, now, |_| false);
        }
        assert_eq!(kept.circuits.len(), 3);
        kept.clear();
        assert_eq!(kept.get(&key(200), now), None);
    }

    #[test]
    fn a_circuit_used_lately_is_kept_longest() {
        let now = Instant::now();
        let name = |name: &str| ("a".to_owned(), Toward::Name(name.to_owned()));
        let mut kept = Kept::new(2);
        kept.keep(name("one.example"), 1, now, |_| false);
        kept.keep(name("two.example"), 2, now, |_| false);
        kept.used(&name("one.example"), now);
        kept.keep(name("three.example"), 3, now, |_| false);
        assert_eq!(kept.get(&name("one.example"), now), Some(1));
        assert_eq!(kept.get(&name("two.example"), now), None);
        // Names and addresses, and isolation keys, are kept apart.
        let address = (
            "a".to_owned(),
            Toward::Address(IpAddr::from([192, 0, 2, 1])),
        );
        assert_eq!(kept.get(&address, now), None);
        assert_eq!(
            kept.get(
                &("b".to_owned(), Toward::Name("one.example".to_owned())),
                now
            ),
            None
        );
    }

    #[test]
    fn a_circuit_idle_too_long_is_no_longer_kept() {
        let start = Instant::now();
        let later = |seconds| start + std::time::Duration::from_secs(seconds);
        let key = ("a".to_owned(), Toward::Name("example.com".to_owned()));
        let mut kept = Kept::new(4);
        kept.keep(key.clone(), 1, start, |_| false);
        assert_eq!(kept.get(&key, later(KEPT_IDLE.as_secs() - 1)), Some(1));
        // Each stream it takes keeps it longer, past the circuit's own ten
        // minutes and past the idle limit counted from the start.
        kept.used(&key, later(KEPT_IDLE.as_secs() - 1));
        assert_eq!(kept.get(&key, later(KEPT_IDLE.as_secs() + 600)), Some(1));
        assert_eq!(kept.get(&key, later(2 * KEPT_IDLE.as_secs() - 1)), None);
        // An idle one is dropped when another is kept.
        let other = ("a".to_owned(), Toward::Name("example.org".to_owned()));
        kept.keep(other.clone(), 2, later(3 * KEPT_IDLE.as_secs()), |_| false);
        assert_eq!(kept.circuits.len(), 1);
        assert_eq!(kept.get(&other, later(3 * KEPT_IDLE.as_secs())), Some(2));
    }

    /// The given bridges go into Arti's configuration, and Arti then
    /// reaches the network through them alone.
    #[test]
    fn bridges_given_are_the_ones_arti_uses() {
        use tor_guardmgr::GuardMgrConfig as _;
        let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        let bridges: Vec<crate::bridge::Bridge> = ["192.0.2.7:443", "[2001:db8::7]:9001"]
            .iter()
            .map(|addr| format!("{addr} {fingerprint}").parse().unwrap())
            .collect();
        let made = config(
            Path::new("/nonexistent"),
            Ways {
                bridges: &bridges,
                ..Ways::default()
            },
        )
        .unwrap();
        assert!(made.bridges_enabled());
        let used: &[tor_guardmgr::bridge::BridgeConfig] = made.as_ref();
        let used: Vec<String> = used.iter().map(ToString::to_string).collect();
        let given: Vec<&str> = bridges.iter().map(crate::bridge::Bridge::line).collect();
        assert_eq!(used, given);
        let none = config(Path::new("/nonexistent"), Ways::default()).unwrap();
        assert!(!none.bridges_enabled());
    }

    /// A bridge of a transport built in is connected to by the crate's own
    /// connection to a relay, at the bridge's address, and nothing else is
    /// reached.
    #[cfg(feature = "obfs4")]
    #[tokio::test]
    async fn a_built_in_transport_reaches_its_bridge_alone() {
        struct Way(Mutex<Vec<SocketAddr>>);
        impl ConnectRelay for Way {
            fn connect(&self, relay: SocketAddr) -> crate::direct::RelayConnecting<'_> {
                locked(&self.0).push(relay);
                Box::pin(async move { crate::direct::relay(relay, None).await })
            }
        }
        struct Local;
        impl crate::direct::Inbound for Local {
            fn takes(&self, from: SocketAddr) -> bool {
                from.ip().is_loopback()
            }
        }
        let listener = crate::direct::std_listen(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let address = listener.local_addr().unwrap();
        let bridge: crate::bridge::Bridge = format!(
            "obfs4 {address} 4352E58420E68F5E40BF7C74FADDCCD9D1349413 iat-mode=0 \
             cert=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNA"
        )
        .parse()
        .unwrap();
        let dir = folder("built-in-transport");
        let way = Arc::new(Way(Mutex::default()));
        let relays = Arc::clone(&way) as Arc<dyn ConnectRelay>;
        let start = tokio::spawn({
            let dir = dir.clone();
            async move {
                let ways = Ways {
                    bridges: &[bridge],
                    ..Ways::default()
                };
                Tor::start(
                    &dir,
                    (relays, Arc::default()),
                    ways,
                    &|_| {},
                    &Gauge::default(),
                )
                .await
                .map(drop)
            }
        });
        // The shortest request obfs4 makes, of random bytes.
        let mut asked = [0; 149];
        let accepted = tokio::task::spawn_blocking(move || {
            use std::io::Read as _;
            let (mut stream, _) = crate::direct::std_accept(&listener, &Local, false).unwrap();
            stream.read_exact(&mut asked).unwrap();
            asked
        });
        let asked = tokio::time::timeout(LONG, accepted).await.unwrap().unwrap();
        start.abort();
        let _ = std::fs::remove_dir_all(&dir);
        // Nothing of Tor's own greeting, in TLS, is on the connection.
        assert_ne!(asked[..3], [22, 3, 1]);
        assert!(locked(&way.0).iter().all(|reached| *reached == address));
    }

    #[test]
    fn transports_given_are_the_ones_arti_starts() {
        use tor_guardmgr::GuardMgrConfig as _;
        let fingerprint = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        let bridges: Vec<crate::bridge::Bridge> = vec![
            format!("obfs4 192.0.2.7:443 {fingerprint} cert=abc iat-mode=0")
                .parse()
                .unwrap(),
        ];
        let transports = vec![
            crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["obfs4"])
                .unwrap()
                .arg("-enableLogging"),
        ];
        let made = config(
            Path::new("/nonexistent"),
            Ways {
                bridges: &bridges,
                transports: &transports,
                #[cfg(feature = "private-network")]
                network: None,
            },
        )
        .unwrap();
        assert!(made.bridges_enabled());
        // What Arti was given, as it prints its own configuration back.
        let written = format!("{made:?}");
        assert!(written.contains("lyrebird"), "{written}");
        assert!(written.contains("-enableLogging"), "{written}");
        assert!(written.contains("obfs4"), "{written}");
        // Arti rejects a bridge whose transport is neither given nor built
        // in.
        let unknown = format!("snowflake 192.0.2.7:443 {fingerprint} url=https://example.com/");
        for (line, built_in) in [
            (bridges[0].line(), cfg!(feature = "obfs4")),
            (&unknown, false),
        ] {
            let made = config(
                Path::new("/nonexistent"),
                Ways {
                    bridges: &[line.parse().unwrap()],
                    ..Ways::default()
                },
            );
            assert_eq!(made.is_some(), built_in, "{line}");
        }
    }

    /// A private network's authorities are the only ones Arti trusts, and
    /// their relays the only caches it starts from.
    #[cfg(feature = "private-network")]
    #[test]
    fn a_private_network_replaces_the_public_one() {
        let authorities = [crate::private_network::DirectoryAuthority::new(
            "198.18.0.1:5000".parse().unwrap(),
            "6AAEF07C151A471448123805617269B2C0E8D788",
            "88584302E35882D30E4D42861FBEE0486276BC39",
            "lHnbJGPofM3jXXeMasE7lNSpS8MI7aH8X4l6RQXPRwo",
        )
        .unwrap()];
        let made = config(
            Path::new("/nonexistent"),
            Ways {
                network: Some(&authorities),
                ..Ways::default()
            },
        )
        .unwrap();
        // What Arti was given, as it prints its own configuration back,
        // next to what it uses for the public network.
        let written = format!("{made:?}");
        let public = format!(
            "{:?}",
            config(Path::new("/nonexistent"), Ways::default()).unwrap()
        );
        assert!(written.contains("198.18.0.1:5000"), "{written}");
        assert!(
            written.contains("ipv4_subnet_family_prefix: 33"),
            "{written}"
        );
        assert!(public.contains("ipv4_subnet_family_prefix: 16"), "{public}");
        // One authority, and none of the public network's.
        let v3 = |text: &str| {
            text.split("v3idents")
                .nth(1)
                .and_then(|rest| rest.split(']').next())
                .map(str::to_owned)
        };
        assert_ne!(v3(&written), v3(&public));
        assert!(
            v3(&written).is_some_and(|ids| ids.matches("RsaIdentity").count() == 1),
            "{written}"
        );
    }

    /// Onion service keys are held in memory, and Arti reads no folder of
    /// keys: it keeps no key file of its own.
    #[test]
    fn keys_are_held_in_memory_alone() {
        let config = config(Path::new("/nonexistent"), Ways::default()).unwrap();
        assert_eq!(
            config.keystore().primary_kind(),
            Some(ArtiKeystoreKind::Ephemeral)
        );
        assert_eq!(config.keystore().ctor_client_stores().count(), 0);
        assert_eq!(config.keystore().ctor_svc_stores().count(), 0);
    }

    /// Returns the ports that a circuit asked for with `ports` ends with, where
    /// those that no exit relay allows are `lacking`, and how often it was tried.
    async fn exits_by(ports: &[u16], lacking: &[&[u16]]) -> (Result<Vec<u16>, ArtiKind>, usize) {
        let tried = AtomicU64::new(0);
        let ports = ports.iter().copied().map(TargetPort::ipv4).collect();
        let built = by_an_exit(ports, |ports| {
            tried.fetch_add(1, Ordering::SeqCst);
            let ports: Vec<u16> = ports.iter().map(|port| port.port).collect();
            let lacks = lacking.contains(&ports.as_slice());
            async move {
                if lacks {
                    Err(ArtiKind::NoPath)
                } else {
                    Ok(ports)
                }
            }
        });
        let built = built.await;
        (built, usize::try_from(tried.into_inner()).unwrap())
    }

    #[tokio::test]
    async fn a_circuit_for_no_port_goes_by_any_exit_relay_if_it_has_to() {
        let common: &[u16] = &circuits::COMMON;
        assert_eq!(exits_by(&[], &[]).await, (Ok(common.to_vec()), 1));
        assert_eq!(exits_by(&[], &[common]).await, (Ok(Vec::new()), 2));
        let none = Err(ArtiKind::NoPath);
        assert_eq!(exits_by(&[], &[common, &[]]).await, (none.clone(), 2));
        // One for a port is never by a relay that refuses it.
        assert_eq!(exits_by(&[22], &[&[22]]).await, (none, 1));
    }

    #[tokio::test]
    async fn a_relay_that_cannot_be_reached_is_not_tried_twice_for_no_port() {
        let tried = AtomicU64::new(0);
        let built = by_an_exit(Vec::new(), |_| {
            tried.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(ArtiKind::TorAccessFailed) }
        });
        assert_eq!(built.await, Err(ArtiKind::TorAccessFailed));
        assert_eq!(tried.into_inner(), 1);
    }

    #[test]
    fn an_onion_service_that_answers_nothing_still_shows_that_the_relay_works() {
        let shows = |kind| shows_a_relay::<()>(&Err(Error::new(kind)));
        assert!(shows_a_relay(&Ok(())));
        assert!(shows(ErrorKind::OnionNotFound) && shows(ErrorKind::OnionNoAnswer));
        assert!(!shows(ErrorKind::NoPath) && !shows(ErrorKind::TimedOut));
    }

    /// A fault of this client's own path and a fault of the service it
    /// dials are told apart, and both from a timeout at the destination.
    #[test]
    fn a_path_is_told_from_a_service() {
        let kind = |k| failure(k).kind();
        for k in [
            ArtiKind::TorAccessFailed,
            ArtiKind::NoPath,
            ArtiKind::TorNetworkTimeout,
        ] {
            assert_eq!(kind(k), ErrorKind::NoPath);
        }
        for k in [
            ArtiKind::OnionServiceNotFound,
            ArtiKind::OnionServiceNotRunning,
        ] {
            assert_eq!(kind(k), ErrorKind::OnionNotFound);
        }
        for k in [
            ArtiKind::OnionServiceConnectionFailed,
            ArtiKind::OnionServiceProtocolViolation,
        ] {
            assert_eq!(kind(k), ErrorKind::OnionNoAnswer);
        }
        assert_eq!(kind(ArtiKind::ExitTimeout), ErrorKind::TimedOut);
        assert_eq!(kind(ArtiKind::CircuitCollapse), ErrorKind::Failed);
    }
}

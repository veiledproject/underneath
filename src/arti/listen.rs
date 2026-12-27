//! Listening on onion addresses: an address is launched with its key, and
//! the streams its clients open are handed to the listener of the port each
//! asks for.
//!
//! A stream that cannot be handed over, because no listener is on its port
//! or the listener has no room for it, is refused by closing the client's
//! circuit. This is how C Tor, by default, refuses a stream to a port the
//! address does not answer on, so the two cases cannot be told apart, the
//! address cannot be told apart from most others, and each port a client
//! tries costs it a circuit.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tor_cell::relaycell::msg::Connected;
use tor_hscrypto::pk::HsIdKeypair;
use tor_hsservice::{HsNickname, RunningOnionService, StreamRequest};
use tor_llcrypto::pk::ed25519;
use tor_proto::stream::IncomingStreamRequest;

use super::Tor;
use crate::combinators::next;
use crate::error::{Error, ErrorKind};
use crate::locked;
use crate::stream::Stream;

/// The listener that the streams to each port of an address go to.
#[derive(Clone, Default)]
pub(crate) struct Ports(Arc<Mutex<Listeners>>);

struct Listeners {
    by_port: HashMap<u16, tokio::sync::mpsc::Sender<Stream>>,
    /// Whether the address is no longer listened on. Its listeners are
    /// handed no more streams, and are told so.
    closed: bool,
    /// The number of the launch that serves the address, or of the last
    /// change if none does. A launch that was left has another, and
    /// neither closes the ports nor says how reachable the address is.
    launch: u64,
    /// How close the address is to being reachable.
    publication: tokio::sync::watch::Sender<Publication>,
}

impl Default for Listeners {
    fn default() -> Self {
        Self {
            by_port: HashMap::new(),
            closed: false,
            launch: 0,
            publication: tokio::sync::watch::Sender::new(Publication::Publishing),
        }
    }
}

/// Closes the ports it holds when dropped, unless its launch was left for
/// another.
///
/// The task that accepts an address's clients holds this, so however that
/// task ends, with the client or on its own, no listener is left waiting
/// for a stream that cannot come.
struct Closing(Ports, u64);

impl Drop for Closing {
    fn drop(&mut self) {
        let mut ports = locked(&self.0.0);
        if ports.launch == self.1 {
            ports.close();
        }
    }
}

impl Listeners {
    /// Marks the address as no longer listened on: each listener finds that
    /// no more streams come.
    fn close(&mut self) {
        self.closed = true;
        self.by_port.clear();
        self.publication.send_replace(Publication::Ended);
    }
}

impl Ports {
    /// Gives `port` its listener, which takes its streams from `streams`.
    /// Returns `false` if the port already has one or the address is no
    /// longer listened on.
    pub(crate) fn add(&self, port: u16, streams: tokio::sync::mpsc::Sender<Stream>) -> bool {
        let mut ports = locked(&self.0);
        if ports.closed || ports.by_port.contains_key(&port) {
            return false;
        }
        ports.by_port.insert(port, streams);
        true
    }

    /// Removes `port`'s listener, and returns whether no port has one left.
    pub(crate) fn remove(&self, port: u16) -> bool {
        let mut ports = locked(&self.0);
        ports.by_port.remove(&port);
        ports.by_port.is_empty()
    }

    /// Returns whether the address is no longer listened on, as when the
    /// client has ended.
    pub(crate) fn is_closed(&self) -> bool {
        locked(&self.0).closed
    }

    /// Leaves the launch that serves the address, and returns the number of
    /// the next one, with how reachable the address was.
    fn leave(&self) -> (u64, Publication) {
        let mut ports = locked(&self.0);
        ports.launch += 1;
        let was = *ports.publication.borrow();
        if !ports.closed {
            ports.publication.send_replace(Publication::Publishing);
        }
        (ports.launch, was)
    }

    /// Takes in how close the address is to being reachable, as `launch`
    /// has it, and returns whether that launch still serves the address.
    fn tell(&self, launch: u64, publication: Publication) -> bool {
        let ports = locked(&self.0);
        let serves = ports.launch == launch && !ports.closed;
        if serves {
            ports.publication.send_replace(publication);
        }
        serves
    }

    fn get(&self, port: u16) -> Option<tokio::sync::mpsc::Sender<Stream>> {
        locked(&self.0).by_port.get(&port).cloned()
    }

    /// Reserves a place for one stream among those `port`'s listener has
    /// yet to accept.
    ///
    /// The place is taken before the stream is accepted, so no more streams
    /// are accepted than the listener has room for, as a TCP listener
    /// accepts none beyond its backlog.
    fn place(&self, port: Option<u16>) -> Result<tokio::sync::mpsc::OwnedPermit<Stream>, Refusal> {
        let listener = port
            .and_then(|port| self.get(port))
            .ok_or(Refusal::NoListener)?;
        listener.try_reserve_owned().map_err(|full| match full {
            tokio::sync::mpsc::error::TrySendError::Full(_) => Refusal::Full,
            tokio::sync::mpsc::error::TrySendError::Closed(_) => Refusal::NoListener,
        })
    }
}

/// Why a stream requested of an address is refused. The client gets the
/// same answer in either case.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// No listener is on the port.
    NoListener,
    /// The port's listener already has as many streams waiting as it holds.
    Full,
}

/// How close an address being listened on is to being reachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Publication {
    /// Its descriptor is not yet published, or the trouble with it has
    /// lasted too long for clients to be likely to reach it.
    Publishing,
    /// Clients can reach it: its descriptor has been published and its
    /// introduction points are up, or a client has reached it.
    Reachable,
    /// The Tor client has found that it cannot be published at all.
    Broken,
    /// It is no longer listened on.
    Ended,
}

/// An onion address being listened on, with the listeners of its ports. It
/// outlasts the Tor client that serves it: another can take it over.
pub(crate) struct Listening {
    key: crate::onion::OnionKey,
    ports: Ports,
    served: Mutex<Served>,
    /// Called with `true` each time the address becomes reachable, and with
    /// `false` each time it stops being so or turns out not to be
    /// publishable at all.
    reached: Arc<dyn Fn(bool) + Send + Sync>,
}

/// How an onion address is served.
struct Served {
    /// The clients it admits and whether it is published. A key given to
    /// the session again does not change them; only [`Listening::admit`]
    /// does.
    admits: (Vec<[u8; 32]>, bool),
    launch: Option<Launch>,
}

/// An onion address as a Tor client runs it: the running address, and the
/// tasks that end with it, which hand its streams to the listeners of their
/// ports and follow how close it is to being reachable.
struct Launch {
    running: Arc<RunningOnionService>,
    /// The name Arti files it under.
    name: String,
    /// The empty folder of client keys it reads while it is not published.
    admitted: std::path::PathBuf,
    /// What the task that follows its reachability takes in.
    inputs: tokio::sync::mpsc::Sender<Input>,
    handing: tokio::task::AbortHandle,
    forwarding: tokio::task::AbortHandle,
    watching: tokio::task::AbortHandle,
}

impl Drop for Launch {
    fn drop(&mut self) {
        self.handing.abort();
        self.forwarding.abort();
        self.watching.abort();
    }
}

impl Listening {
    /// Returns the address that `key` owns, served by no client yet,
    /// admitting its clients and published if it says so.
    pub(crate) fn new(
        key: crate::onion::OnionKey,
        reached: impl Fn(bool) + Send + Sync + 'static,
    ) -> Self {
        let clients = key.clients().iter().map(|client| client.public).collect();
        Self {
            served: Mutex::new(Served {
                admits: (clients, key.published()),
                launch: None,
            }),
            key,
            ports: Ports::default(),
            reached: Arc::new(reached),
        }
    }

    /// Leaves the client that serves the address, whose listeners then wait
    /// for the next one. Returns what to call, with nothing locked, if the
    /// address was reachable.
    pub(crate) fn leave(&self) -> Option<Arc<dyn Fn(bool) + Send + Sync>> {
        let mut served = locked(&self.served);
        let (_, was) = self.ports.leave();
        served.launch = None;
        (was == Publication::Reachable).then(|| Arc::clone(&self.reached))
    }

    /// Returns whether a client serves the address.
    pub(crate) fn is_served(&self) -> bool {
        locked(&self.served).launch.is_some()
    }

    /// Reports that the address cannot be reached. Call it with nothing
    /// locked.
    pub(crate) fn report_unreachable(&self) {
        (self.reached)(false);
    }

    /// Ends the listeners: no client serves the address any more.
    pub(crate) fn close(&self) {
        let mut served = locked(&self.served);
        locked(&self.ports.0).close();
        served.launch = None;
    }

    /// Returns the listeners of the address's ports.
    pub(crate) fn ports(&self) -> &Ports {
        &self.ports
    }

    /// Returns how close the address is to being reachable, as it changes.
    pub(crate) fn reach(&self) -> tokio::sync::watch::Receiver<Publication> {
        locked(&self.ports.0).publication.subscribe()
    }

    /// Replaces the clients the address admits with `clients`, and whether
    /// its descriptor is published with `published`, while it runs.
    ///
    /// The Tor client builds the address's descriptor again for the new
    /// clients and publishes it, at most once a minute, or uploads nothing
    /// while it is not to be published. Its introduction points stay, and
    /// so do the circuits and streams of clients already connected. An
    /// address that no client serves is launched with them.
    pub(crate) fn admit(&self, clients: &[[u8; 32]], published: bool) -> Result<(), Error> {
        let mut served = locked(&self.served);
        if let Some(launch) = &served.launch {
            let config = service_config(
                &launch.name,
                clients,
                &self.key.defences(),
                self.key.client_padding(),
                (!published).then_some(launch.admitted.as_path()),
            )?;
            launch
                .running
                .reconfigure(config, tor_config::Reconfigure::AllOrNothing)
                .map_err(|_| Error::new(ErrorKind::Failed))?;
        }
        served.admits = (clients.to_vec(), published);
        if published && let Some(launch) = &served.launch {
            // The Tor client reports the address as not published until its
            // next upload; meanwhile a client that reaches it shows it is
            // reachable again. Dropped only when statuses fill the queue,
            // which report the upload themselves.
            let _ = launch.inputs.try_send(Input::Published);
        }
        Ok(())
    }

    /// Returns the clients the address admits, and whether it is
    /// published, as the Tor client runs it.
    pub(crate) fn admits(&self) -> (Vec<[u8; 32]>, bool) {
        locked(&self.served).admits.clone()
    }
}

/// Returns the configuration of the onion service Arti files under `name`,
/// admitting only `clients`, or any client if there are none, and defended
/// by `defences`; or, if it is `unpublished`, admitting only the clients
/// whose keys are in that folder, which is empty. Named clients are
/// listed with entries for keys no one holds, up to [`padded`] in all.
///
/// Arti has no way to keep an onion service running without publishing
/// its descriptor. With restricted discovery on and no client admitted, its
/// publisher uploads nothing and reports
/// `FatalError::RestrictedDiscoveryNoClients`, while the service keeps its
/// introduction points and its circuits. Given clients again, it publishes
/// a descriptor for them. Arti refuses restricted discovery with no source
/// of keys at all, so the keys are read from an empty folder, made here.
fn service_config(
    name: &str,
    clients: &[[u8; 32]],
    defences: &crate::onion::Defences,
    padding: Option<usize>,
    unpublished: Option<&std::path::Path>,
) -> Result<tor_hsservice::OnionServiceConfig, Error> {
    let failed = || Error::new(ErrorKind::Failed);
    let nickname = HsNickname::new(name.to_owned()).map_err(|_| failed())?;
    let mut builder = tor_hsservice::config::OnionServiceConfigBuilder::default();
    builder.nickname(nickname);
    if let Some(folder) = unpublished {
        match crate::private::folder_builder().create(folder) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(failed());
            }
            _ => {}
        }
        let mut keys =
            tor_hsservice::config::restricted_discovery::DirectoryKeyProviderBuilder::default();
        keys.path(arti_client::config::CfgPath::new_literal(folder));
        // Checked as the client's own folders are: no trusted group, which
        // would be looked up in the user database, and no variable.
        #[cfg(all(
            target_family = "unix",
            not(target_os = "ios"),
            not(target_os = "android"),
            not(target_os = "tvos"),
        ))]
        keys.permissions().trust_no_group_id();
        keys.permissions().ignore_environment();
        let restricted = builder.restricted_discovery();
        restricted.enabled(true);
        restricted.key_dirs().access().push(keys);
    } else if !clients.is_empty() {
        // Only the named clients can read the address's descriptor, and so
        // find it.
        let restricted = builder.restricted_discovery();
        restricted.enabled(true);
        for (number, client) in clients.iter().enumerate() {
            let name = format!("client{number}")
                .parse::<tor_hsservice::config::restricted_discovery::HsClientNickname>()
                .map_err(|_| failed())?;
            let key = tor_hscrypto::pk::HsClientDescEncKey::from(
                tor_llcrypto::pk::curve25519::PublicKey::from(*client),
            );
            restricted.static_keys().access().push((name, key));
        }
        // Entries for keys whose secret keys are dropped at once, which
        // look the same as a client's in the descriptor.
        let fillers = padded(clients.len(), padding).saturating_sub(clients.len());
        for number in 0..fillers {
            let name = format!("pad{number}")
                .parse::<tor_hsservice::config::restricted_discovery::HsClientNickname>()
                .map_err(|_| failed())?;
            let mut bytes = [0; 32];
            if !crate::random::fill(&mut bytes) {
                return Err(failed());
            }
            let secret = tor_llcrypto::pk::curve25519::StaticSecret::from(bytes);
            zeroize::Zeroize::zeroize(&mut bytes);
            let key = tor_hscrypto::pk::HsClientDescEncKey::from(
                tor_llcrypto::pk::curve25519::PublicKey::from(&secret),
            );
            restricted.static_keys().access().push((name, key));
        }
    }
    defend(&mut builder, defences);
    builder.build().map_err(|_| failed())
}

/// Returns how many entries a descriptor lists for `clients` named
/// clients: at least `padding`, if set, or else the next multiple of 16, as
/// C Tor pads them, and never more than a descriptor can hold, nor fewer
/// than the clients.
fn padded(clients: usize, padding: Option<usize>) -> usize {
    let wanted = padding.unwrap_or_else(|| clients.next_multiple_of(16));
    wanted.min(crate::onion::MAX_CLIENTS).max(clients)
}

/// Sets `defences` in an onion service's configuration, leaving anything
/// not set at Arti's default. The values are within the ranges Arti
/// accepts, as [`crate::onion::Defences`] keeps them.
fn defend(
    builder: &mut tor_hsservice::config::OnionServiceConfigBuilder,
    defences: &crate::onion::Defences,
) {
    if defences.proof_of_work() {
        builder.enable_pow(true);
    }
    if let Some((per_second, burst)) = defences.introduction_rate() {
        builder.rate_limit_at_intro(Some(tor_hsservice::config::TokenBucketConfig::new(
            per_second, burst,
        )));
    }
    if let Some(count) = defences.introduction_points() {
        builder.num_intro_points(count);
    }
}

/// What the Tor client's status of an address says about whether clients
/// can reach it.
///
/// The client's state describes its own work on the address, not what
/// clients see. It reports a new round of uploads of the descriptor as
/// bootstrapping, and can stay there until the next consensus when a round
/// has nothing to upload, while the descriptor from the last round still
/// stands on the directories, for up to three hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// The descriptor is published and the introduction points are up.
    Reachable,
    /// A round of uploads is scheduled or under way, and nothing is wrong.
    Uploading,
    /// A problem the client may recover from: introduction points failing
    /// or being replaced, or uploads failing.
    Troubled,
    /// The client has found that the address cannot be published at all.
    Broken,
    /// The address is kept from being published, by the application.
    Unpublished,
    /// The address is not launched, or no longer is.
    Stopped,
}

/// Returns what `status` says about whether clients can reach its address.
fn seen(status: &tor_hsservice::status::OnionServiceStatus) -> Seen {
    use tor_hsservice::status::State;
    let state = status.state();
    if state.is_fully_reachable() {
        return Seen::Reachable;
    }
    match state {
        State::Broken if unpublished(status) => Seen::Unpublished,
        State::Broken => Seen::Broken,
        State::Shutdown => Seen::Stopped,
        // A trouble with the introduction points is reported as
        // bootstrapping while an upload is pending, with its problem.
        State::Bootstrapping if status.current_problem().is_none() => Seen::Uploading,
        _ => Seen::Troubled,
    }
}

/// Returns whether `status` says the address is kept from being published:
/// it admits no client, as [`service_config`] configures it then.
fn unpublished(status: &tor_hsservice::status::OnionServiceStatus) -> bool {
    matches!(
        status.current_problem(),
        Some(tor_hsservice::status::Problem::Runtime(
            tor_hsservice::FatalError::RestrictedDiscoveryNoClients
        ))
    )
}

/// How long trouble with an address that has been reachable may last
/// before the address is reported unreachable, unless a client reaches it
/// in that time. Uploads are held back for up to a minute after the last
/// round, and a round is given up to five minutes, so a round that
/// recovers ends within this time.
const GRACE: std::time::Duration = std::time::Duration::from_mins(6);

/// Follows how close an address is to being reachable, from what the Tor
/// client reports over time and from the clients that reach it.
///
/// A client's introduction proves that the address is reachable: the
/// client found the descriptor and reached an introduction point. Once the
/// address has been reachable, it stays reachable while a new round of
/// uploads runs, and while trouble lasts less than [`GRACE`] since the
/// trouble began or since the last client reached it.
#[derive(Debug)]
struct Follow {
    reach: Publication,
    /// What the client reported last.
    last: Seen,
    /// Since when the client has reported trouble with an address that is
    /// reachable, or since a client last reached it during that trouble.
    troubled: Option<std::time::Instant>,
}

impl Follow {
    fn new() -> Self {
        Self {
            reach: Publication::Publishing,
            last: Seen::Uploading,
            troubled: None,
        }
    }

    /// Takes in what the client reports at `now`, and returns how close the
    /// address is to being reachable.
    fn see(&mut self, seen: Seen, now: std::time::Instant) -> Publication {
        self.last = seen;
        let reachable = self.reach == Publication::Reachable;
        self.reach = match seen {
            Seen::Reachable => Publication::Reachable,
            Seen::Broken => Publication::Broken,
            Seen::Unpublished | Seen::Stopped => Publication::Publishing,
            Seen::Uploading if reachable => Publication::Reachable,
            Seen::Troubled if reachable => {
                let since = *self.troubled.get_or_insert(now);
                if now.saturating_duration_since(since) < GRACE {
                    Publication::Reachable
                } else {
                    Publication::Publishing
                }
            }
            Seen::Uploading | Seen::Troubled => Publication::Publishing,
        };
        if seen != Seen::Troubled || self.reach != Publication::Reachable {
            self.troubled = None;
        }
        self.reach
    }

    /// Takes in that a client introduced itself to the address at `now`,
    /// and returns how close the address is to being reachable.
    ///
    /// An address that the client found broken, or that is stopped, stays
    /// so: the client maintains nothing of it any more. So does one kept
    /// from being published, which a client may still reach from a
    /// descriptor it read before, but no new client can find.
    fn introduced(&mut self, now: std::time::Instant) -> Publication {
        if matches!(self.last, Seen::Broken | Seen::Unpublished | Seen::Stopped) {
            return self.reach;
        }
        self.reach = Publication::Reachable;
        self.troubled = (self.last == Seen::Troubled).then_some(now);
        self.reach
    }

    /// Takes in that time has passed until `now`, as when the trouble being
    /// followed outlasts its grace, and returns how close the address is
    /// to being reachable.
    fn recheck(&mut self, now: std::time::Instant) -> Publication {
        self.see(self.last, now)
    }

    /// Takes in that the address is to be published again at `now`, and
    /// returns how close it is to being reachable: being published, unless
    /// the Tor client reports otherwise first.
    fn published(&mut self, now: std::time::Instant) -> Publication {
        if self.last == Seen::Unpublished {
            self.see(Seen::Uploading, now)
        } else {
            self.reach
        }
    }

    /// Returns when the trouble being followed would make the address
    /// unreachable, if any is.
    fn deadline(&self) -> Option<std::time::Instant> {
        self.troubled.map(|since| since + GRACE)
    }
}

/// What the task that follows an address's reachability takes in.
enum Input {
    /// What the Tor client reports of the address.
    Status(Seen),
    /// A client introduced itself to the address.
    Introduced,
    /// The address is to be published again.
    Published,
    /// The Tor client reports nothing more of the address.
    Ended,
}

/// Returns the address that an expanded ed25519 secret key owns: its 56
/// characters in lower case, without `.onion`. Returns `None` if the bytes
/// are not such a key.
pub(crate) fn address_of(secret: &[u8; 64]) -> Option<String> {
    let keypair = ed25519::ExpandedKeypair::from_secret_key_bytes(*secret)?;
    Some(service_of_public(*keypair.public()))
}

/// Returns the onion address, without `.onion`, of the ed25519 public key
/// `public`, or `None` if the bytes are not a point on the curve.
pub(crate) fn address_of_public(public: &[u8; 32]) -> Option<String> {
    ed25519::PublicKey::from_bytes(public)
        .ok()
        .map(service_of_public)
}

/// Returns the onion address of `public`, without `.onion`.
fn service_of_public(public: ed25519::PublicKey) -> String {
    let id = tor_hscrypto::pk::HsIdKey::from(public).id();
    let written = safelog::DisplayRedacted::display_unredacted(&id).to_string();
    written.trim_end_matches(".onion").to_owned()
}

/// Returns the public key of the expanded ed25519 secret key `secret`.
pub(crate) fn public_of(secret: &[u8; 64]) -> Option<[u8; 32]> {
    let keypair = ed25519::ExpandedKeypair::from_secret_key_bytes(*secret)?;
    Some(keypair.public().to_bytes())
}

/// Returns the public x25519 key of an onion address's client whose secret
/// is `secret`: the key the address admits.
pub(crate) fn client_public_of(secret: &[u8; 32]) -> [u8; 32] {
    let secret = tor_llcrypto::pk::curve25519::StaticSecret::from(*secret);
    tor_llcrypto::pk::curve25519::PublicKey::from(&secret).to_bytes()
}

/// Returns the expanded secret key of the ed25519 seed `seed`, in the form
/// C Tor keeps it.
pub(crate) fn expand(seed: &[u8; 32]) -> [u8; 64] {
    let keypair = ed25519::Keypair::from(seed);
    ed25519::ExpandedKeypair::from(&keypair).to_secret_key_bytes()
}

impl Tor {
    /// Serves the onion address `listening`, admitting its clients and
    /// defended by its defences, launched by
    /// Arti from the session's own working folder: its descriptor is
    /// published and its introduction points are maintained. No client may
    /// serve it already.
    ///
    /// `name` is what Arti files the address under: its key in the
    /// in-memory key store and a folder of its working files. It is a
    /// letter followed by letters and digits, and reveals nothing about the
    /// address, since the working folder may be on a disk. It must be one
    /// never given before: Arti's tasks of an earlier launch hold that
    /// name's files for some time after the launch is dropped, and its key
    /// stays filed under it. Unless the address is
    /// published, its descriptor is not uploaded until [`Listening::admit`]
    /// says it is to be. How reachable it is is told from a separate task,
    /// never from this call.
    ///
    /// The tasks that accept its clients end with the client, and its
    /// listeners then find that no more streams come.
    pub(crate) fn listen(&self, name: &str, listening: &Listening) -> Result<(), Error> {
        let failed = || Error::new(ErrorKind::Failed);
        let ended = || Error::new(ErrorKind::Stopped);
        let held = self.runtime.0.clone();
        let key = &listening.key;
        let mut served = locked(&listening.served);
        let (clients, published) = &served.admits;
        let config = service_config(
            name,
            clients,
            &key.defences(),
            key.client_padding(),
            (!published).then_some(self.admitted.as_path()),
        )?;
        // Launching starts the address's tasks and timers, which belong to
        // the client's runtime.
        let _entered = held.enter();
        let keypair =
            ed25519::ExpandedKeypair::from_secret_key_bytes(key.secret).ok_or_else(failed)?;
        let (running, requests) = self
            .client
            .launch_onion_service_with_hsid(config, HsIdKeypair::from(keypair))
            .map_err(|_| failed())?
            .ok_or_else(failed)?;
        let requests: Pin<Box<dyn futures_core::Stream<Item = _> + Send>> = Box::pin(requests);
        let ports = listening.ports.clone();
        let (number, _) = ports.leave();
        let hands = held.clone();
        // Statuses are never dropped. An introduction is dropped when the
        // queue is full, which only delays the news of one.
        let (inputs, mut taken) = tokio::sync::mpsc::channel(16);
        let introductions = inputs.clone();
        let told_inputs = inputs.clone();
        // Made before the task, so a task dropped before it first runs, as
        // when the client ends at once, still closes the ports.
        let closing = Closing(ports.clone(), number);
        let handing = held
            .spawn(async move {
                let closing = closing;
                let mut requests = requests;
                // Each client is served by a task of its own, which keeps
                // its circuit for as long as the client does. The streams
                // accepted on it outlive the listener, as a TCP listener's
                // connections outlive it. They end with the Tor client.
                while let Some(request) = next(&mut requests).await {
                    let _ = introductions.try_send(Input::Introduced);
                    hands.spawn(rendezvous(request, closing.0.clone(), hands.clone()));
                }
            })
            .ok_or_else(ended)?;
        let mut follow = Follow::new();
        let mut was = follow.see(seen(&running.status()), std::time::Instant::now());
        ports.tell(number, was);
        let reached = Arc::clone(&listening.reached);
        let mut statuses = running.status_events();
        let forwarding = held.spawn(async move {
            while let Some(status) = next(&mut statuses).await {
                if inputs.send(Input::Status(seen(&status))).await.is_err() {
                    return;
                }
            }
            let _ = inputs.send(Input::Ended).await;
        });
        let Some(forwarding) = forwarding else {
            handing.abort();
            return Err(ended());
        };
        let watching = held.spawn(async move {
            // Reported from here and not when the address is launched,
            // because whoever launches it may hold what `reached` needs.
            if was == Publication::Reachable {
                reached(true);
            }
            loop {
                let input = match follow.deadline() {
                    Some(at) => {
                        let wait = at.saturating_duration_since(std::time::Instant::now());
                        tokio::time::timeout(wait, taken.recv()).await
                    }
                    None => Ok(taken.recv().await),
                };
                let now = std::time::Instant::now();
                let now = match input {
                    Ok(Some(Input::Status(seen))) => follow.see(seen, now),
                    Ok(Some(Input::Introduced)) => follow.introduced(now),
                    Ok(Some(Input::Published)) => follow.published(now),
                    Ok(Some(Input::Ended) | None) => break,
                    // The trouble outlasted its grace: seen again, it now
                    // makes the address unreachable.
                    Err(_) => follow.recheck(now),
                };
                if now != was {
                    if !ports.tell(number, now) {
                        return;
                    }
                    match now {
                        Publication::Reachable => reached(true),
                        Publication::Broken => reached(false),
                        // "Not yet published" is not news; "no longer" is.
                        Publication::Publishing if was == Publication::Reachable => reached(false),
                        Publication::Publishing | Publication::Ended => {}
                    }
                    was = now;
                }
            }
            ports.tell(number, Publication::Ended);
        });
        let Some(watching) = watching else {
            handing.abort();
            forwarding.abort();
            return Err(ended());
        };
        served.launch = Some(Launch {
            running,
            name: name.to_owned(),
            admitted: self.admitted.clone(),
            inputs: told_inputs,
            handing,
            forwarding,
            watching,
        });
        Ok(())
    }
}

/// Meets the client of `request` at its rendezvous point, and hands each
/// stream it asks for to the listener of its port until the client is gone.
/// The circuit lasts as long as the streams requested on it.
async fn rendezvous(request: tor_hsservice::RendRequest, ports: Ports, held: super::runtime::Held) {
    // One identifier for the client's circuit, shared by every stream on
    // it. It is random, so it says nothing of the client, nothing links it
    // to another circuit, and a later run practically never makes it again.
    // Without a random source the client is turned away, rather than given
    // streams with no circuit to report.
    let mut circuit = [0; 8];
    if !crate::random::fill(&mut circuit) {
        let _ = request.reject().await;
        return;
    }
    let Ok(mut streams) = request.accept().await else {
        return;
    };
    while let Some(stream) = next(&mut streams).await {
        held.spawn(hand(stream, ports.clone(), circuit));
    }
}

/// Hands the stream `request` asks for to the listener of its port.
///
/// If the port has no listener, or its listener already has as many
/// streams waiting as it holds, the stream is refused by closing the
/// client's circuit. The answer is the same in both cases, and is the one
/// an onion address commonly gives for a port it does not answer on.
async fn hand(request: StreamRequest, ports: Ports, circuit: [u8; 8]) {
    let port = match request.request() {
        IncomingStreamRequest::Begin(begin) => Some(begin.port().get()),
        _ => None,
    };
    let place = match ports.place(port) {
        Ok(place) => place,
        Err(Refusal::NoListener | Refusal::Full) => {
            let _ = request.shutdown_circuit();
            return;
        }
    };
    if let Ok(stream) = request.accept(Connected::new_empty()).await {
        let stream = super::ending::stream(stream);
        stream.came_on(circuit);
        place.send(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::{Duration, Instant};

    #[test]
    fn a_new_round_of_uploads_leaves_a_reachable_address_reachable() {
        let start = Instant::now();
        let mut follow = Follow::new();
        assert_eq!(follow.see(Seen::Uploading, start), Publication::Publishing);
        assert_eq!(follow.see(Seen::Reachable, start), Publication::Reachable);
        // However long the round takes, the last descriptor still stands.
        let later = start + Duration::from_secs(3600);
        assert_eq!(follow.see(Seen::Uploading, later), Publication::Reachable);
        assert_eq!(follow.deadline(), None);
    }

    #[test]
    fn trouble_makes_an_address_unreachable_only_once_it_outlasts_its_grace() {
        let start = Instant::now();
        let mut follow = Follow::new();
        follow.see(Seen::Reachable, start);
        let troubled = start + Duration::from_secs(10);
        assert_eq!(follow.see(Seen::Troubled, troubled), Publication::Reachable);
        assert_eq!(follow.deadline(), Some(troubled + GRACE));
        // Trouble seen again keeps the time it started.
        let again = troubled + GRACE / 2;
        assert_eq!(follow.see(Seen::Troubled, again), Publication::Reachable);
        assert_eq!(follow.deadline(), Some(troubled + GRACE));
        assert_eq!(
            follow.see(Seen::Troubled, troubled + GRACE),
            Publication::Publishing
        );
        assert_eq!(follow.deadline(), None);
        // It stays unreachable until the client reports it reachable.
        let after = troubled + GRACE * 2;
        assert_eq!(follow.see(Seen::Uploading, after), Publication::Publishing);
        assert_eq!(follow.see(Seen::Troubled, after), Publication::Publishing);
        assert_eq!(follow.deadline(), None);
        assert_eq!(follow.see(Seen::Reachable, after), Publication::Reachable);
    }

    #[test]
    fn trouble_that_clears_starts_its_grace_anew() {
        let start = Instant::now();
        let mut follow = Follow::new();
        follow.see(Seen::Reachable, start);
        follow.see(Seen::Troubled, start);
        let recovered = start + GRACE.saturating_sub(Duration::from_secs(1));
        assert_eq!(
            follow.see(Seen::Uploading, recovered),
            Publication::Reachable
        );
        assert_eq!(follow.deadline(), None);
        let troubled = recovered + Duration::from_secs(1);
        assert_eq!(follow.see(Seen::Troubled, troubled), Publication::Reachable);
        assert_eq!(follow.deadline(), Some(troubled + GRACE));
    }

    #[test]
    fn a_broken_or_stopped_address_is_unreachable_at_once() {
        let start = Instant::now();
        let mut follow = Follow::new();
        assert_eq!(follow.see(Seen::Troubled, start), Publication::Publishing);
        assert_eq!(follow.deadline(), None);
        assert_eq!(follow.see(Seen::Broken, start), Publication::Broken);
        // The client tries again after it found the address broken.
        assert_eq!(follow.see(Seen::Uploading, start), Publication::Publishing);
        follow.see(Seen::Reachable, start);
        follow.see(Seen::Troubled, start);
        assert_eq!(follow.see(Seen::Broken, start), Publication::Broken);
        assert_eq!(follow.deadline(), None);
        follow.see(Seen::Reachable, start);
        assert_eq!(follow.see(Seen::Stopped, start), Publication::Publishing);
    }

    #[test]
    fn an_address_kept_from_being_published_waits_until_it_is_again() {
        let start = Instant::now();
        let mut follow = Follow::new();
        follow.see(Seen::Reachable, start);
        // Not a failure, and no trouble with a grace: the address is no
        // longer published, and no client makes it so.
        assert_eq!(
            follow.see(Seen::Unpublished, start),
            Publication::Publishing
        );
        assert_eq!(follow.deadline(), None);
        assert_eq!(follow.introduced(start), Publication::Publishing);
        // Published again, it is reachable once the uploads end, or once a
        // client reaches it.
        assert_eq!(follow.published(start), Publication::Publishing);
        assert_eq!(follow.introduced(start), Publication::Reachable);
        follow.see(Seen::Unpublished, start);
        follow.published(start);
        assert_eq!(follow.see(Seen::Reachable, start), Publication::Reachable);
        // Told so while it is published, nothing changes.
        assert_eq!(follow.published(start), Publication::Reachable);
    }

    #[test]
    fn a_client_that_reaches_an_address_makes_it_reachable_before_the_uploads_end() {
        let start = Instant::now();
        let mut follow = Follow::new();
        assert_eq!(follow.see(Seen::Uploading, start), Publication::Publishing);
        assert_eq!(follow.introduced(start), Publication::Reachable);
        assert_eq!(follow.deadline(), None);
        // The round still under way does not change that.
        assert_eq!(follow.see(Seen::Uploading, start), Publication::Reachable);
        assert_eq!(follow.see(Seen::Reachable, start), Publication::Reachable);
    }

    #[test]
    fn a_client_that_reaches_an_address_in_trouble_starts_its_grace_anew() {
        let start = Instant::now();
        let mut follow = Follow::new();
        follow.see(Seen::Reachable, start);
        follow.see(Seen::Troubled, start);
        let reached = start + GRACE.saturating_sub(Duration::from_secs(1));
        assert_eq!(follow.introduced(reached), Publication::Reachable);
        assert_eq!(follow.deadline(), Some(reached + GRACE));
        assert_eq!(follow.recheck(start + GRACE), Publication::Reachable);
        assert_eq!(follow.recheck(reached + GRACE), Publication::Publishing);
        assert_eq!(follow.deadline(), None);
        // A client that reaches it later makes it reachable again, for as
        // long as the grace lasts.
        let again = reached + GRACE * 2;
        assert_eq!(follow.introduced(again), Publication::Reachable);
        assert_eq!(follow.deadline(), Some(again + GRACE));
        assert_eq!(follow.recheck(again + GRACE), Publication::Publishing);
    }

    #[test]
    fn a_client_does_not_make_a_broken_or_stopped_address_reachable() {
        let start = Instant::now();
        let mut follow = Follow::new();
        follow.see(Seen::Broken, start);
        assert_eq!(follow.introduced(start), Publication::Broken);
        follow.see(Seen::Stopped, start);
        assert_eq!(follow.introduced(start), Publication::Publishing);
    }

    #[tokio::test]
    async fn a_listener_is_handed_no_more_streams_than_it_has_room_for() {
        let ports = Ports::default();
        assert_eq!(ports.place(Some(80)).unwrap_err(), Refusal::NoListener);
        assert_eq!(ports.place(None).unwrap_err(), Refusal::NoListener);
        let (listener, mut streams) = tokio::sync::mpsc::channel(2);
        assert!(ports.add(80, listener));
        // One stream handed over, and one being accepted.
        let handed = ports.place(Some(80)).unwrap();
        handed.send(Stream::new(tokio::io::duplex(1).0));
        let accepting = ports.place(Some(80)).unwrap();
        assert_eq!(ports.place(Some(80)).unwrap_err(), Refusal::Full);
        // The listener accepts one, and has room for one more.
        assert!(streams.recv().await.is_some());
        assert!(ports.place(Some(80)).is_ok());
        // A stream whose acceptance failed gives its place back.
        drop(accepting);
        assert!(ports.place(Some(80)).is_ok());
        // A dropped listener counts as none.
        drop(streams);
        assert_eq!(ports.place(Some(80)).unwrap_err(), Refusal::NoListener);
    }

    #[tokio::test]
    async fn the_listeners_of_an_address_no_longer_listened_on_are_told() {
        let ports = Ports::default();
        let (listener, mut streams) = tokio::sync::mpsc::channel::<Stream>(2);
        assert!(ports.add(80, listener));
        assert!(!ports.is_closed());
        // As when the task that accepts the address's clients ends, with
        // the Tor client or otherwise.
        let (left, _) = ports.leave();
        let (number, _) = ports.leave();
        // The one before it closes nothing.
        drop(Closing(ports.clone(), left));
        assert!(!ports.is_closed() && !ports.tell(left, Publication::Reachable));
        drop(Closing(ports.clone(), number));
        assert!(ports.is_closed());
        assert!(streams.recv().await.is_none());
        assert_eq!(ports.place(Some(80)).unwrap_err(), Refusal::NoListener);
        let (listener, _streams) = tokio::sync::mpsc::channel(2);
        assert!(!ports.add(81, listener));
    }

    /// Returns an onion service's configuration with `defences`, as Arti
    /// writes it out.
    fn configured(defences: &crate::onion::Defences) -> String {
        let mut builder = tor_hsservice::config::OnionServiceConfigBuilder::default();
        builder.nickname("proof".parse().unwrap());
        defend(&mut builder, defences);
        format!("{:?}", builder.build().unwrap())
    }

    #[test]
    fn defences_reach_arti_and_what_is_not_set_stays_its_default() {
        let plain = configured(&crate::onion::Defences::new());
        assert!(plain.contains("enable_pow: false"), "{plain}");
        assert!(plain.contains("num_intro_points: 3"), "{plain}");
        assert!(plain.contains("rate_limit_at_intro: None"), "{plain}");
        let defended = configured(
            &crate::onion::Defences::new()
                .with_introduction_rate(25, 200)
                .with_introduction_points(5),
        );
        assert!(defended.contains("enable_pow: false"), "{defended}");
        assert!(defended.contains("num_intro_points: 5"), "{defended}");
        assert!(defended.contains("rate: 25"), "{defended}");
        assert!(defended.contains("burst: 200"), "{defended}");
        // Values beyond Tor's limits are clamped to them, so the
        // configuration is always one Arti accepts.
        let bounded = configured(
            &crate::onion::Defences::new()
                .with_introduction_rate(u32::MAX, u32::MAX)
                .with_introduction_points(200),
        );
        assert!(bounded.contains("num_intro_points: 20"), "{bounded}");
        assert!(
            bounded.contains(&format!("rate: {}", i32::MAX)),
            "{bounded}"
        );
        assert!(
            configured(&crate::onion::Defences::new().with_introduction_points(1))
                .contains("num_intro_points: 3")
        );
    }

    #[test]
    fn an_address_not_published_admits_no_client() {
        let defences = crate::onion::Defences::new();
        // As Arti writes the configuration out: whether restricted
        // discovery is on, and how many clients it admits.
        let folder =
            std::env::temp_dir().join(format!("underneath-admitted-{}", std::process::id()));
        let _ = std::fs::remove_dir(&folder);
        let config = |clients: &[[u8; 32]], published: bool| {
            let unpublished = (!published).then_some(folder.as_path());
            let config = service_config("proof", clients, &defences, Some(0), unpublished).unwrap();
            let written = format!("{config:?}");
            let restricted = &written[written.find("restricted_discovery").unwrap()..];
            (
                restricted.contains("enabled: true"),
                restricted.matches("HsClientNickname").count(),
            )
        };
        assert_eq!(config(&[], true), (false, 0));
        assert_eq!(config(&[[1; 32], [2; 32]], true), (true, 2));
        assert_eq!(config(&[], false), (true, 0));
        assert_eq!(config(&[[1; 32], [2; 32]], false), (true, 0));
        // The folder is made empty, for the user alone, and made only once.
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&folder).unwrap().permissions()
            ) & 0o777,
            0o700
        );
        std::fs::remove_dir(&folder).unwrap();
    }

    #[test]
    fn named_clients_are_padded_and_any_client_is_not() {
        assert_eq!(padded(1, None), 16);
        assert_eq!(padded(16, None), 16);
        assert_eq!(padded(17, None), 32);
        assert_eq!(padded(150, None), crate::onion::MAX_CLIENTS);
        assert_eq!(padded(3, Some(128)), 128);
        assert_eq!(padded(130, Some(128)), 130);
        assert_eq!(padded(3, Some(0)), 3);
        assert_eq!(padded(3, Some(usize::MAX)), crate::onion::MAX_CLIENTS);
        // As Arti writes the configuration out: how many clients it lists,
        // and that no filler repeats a key.
        let defences = crate::onion::Defences::new();
        let listed = |clients: &[[u8; 32]], padding| {
            let config = service_config("proof", clients, &defences, padding, None).unwrap();
            format!("{config:?}").matches("HsClientNickname").count()
        };
        assert_eq!(listed(&[[1; 32]], None), 16);
        assert_eq!(listed(&[[1; 32], [2; 32]], Some(40)), 40);
        assert_eq!(listed(&[], Some(40)), 0);
        let config = service_config("proof", &[[1; 32]], &defences, Some(8), None).unwrap();
        let written = format!("{config:?}");
        let keys: std::collections::HashSet<&str> = written
            .match_indices("HsClientDescEncKey")
            .map(|(at, _)| &written[at..at + 120])
            .collect();
        assert_eq!(keys.len(), 8, "{written}");
    }

    #[cfg(feature = "proof-of-work")]
    #[test]
    fn a_proof_of_work_asked_for_reaches_arti() {
        let asked = configured(&crate::onion::Defences::new().with_proof_of_work());
        assert!(asked.contains("enable_pow: true"), "{asked}");
    }
}

//! The handle to a session's network, which every type of the crate's
//! networking is created from.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use super::lookup::{self, Lookup};
use super::target::{self, Target};
use super::{TorTarget, Zone, names_onion, zone};
use crate::IpVersion;
use crate::client::Client;
use crate::gate::Exposure;
use crate::session::{Observer, Shared};

/// A handle to a session's network, from which every type in this module is
/// created.
///
/// It is cheap to clone, and every clone shares the session's Tor client and
/// exposure gate. A handle gives no way back to its
/// [`Session`](crate::Session): code given only a handle can neither stop
/// the session, change its keys, nor make a handle that refuses less than
/// this one.
#[derive(Clone)]
pub struct Net {
    pub(crate) shared: Arc<Shared>,
    /// The observer set by [`Net::observed`], for this handle's calls and
    /// those of handles made from it.
    pub(crate) observer: Option<Observer>,
    /// What this handle refuses on top of what the session refuses.
    pub(crate) refused: Arc<crate::gate::Gate>,
    /// Which circuits streams and lookups through Tor share: each host's
    /// own, those of the key set by [`Net::isolated`], or none, as
    /// [`Net::fresh`] sets.
    pub(crate) isolation: Isolation,
    /// The IP version that lookups through Tor ask for.
    pub(crate) version: IpVersion,
    /// How streams to addresses through Tor choose their circuit.
    pub(crate) circuit: Circuit,
    /// Whether lookups read the session's hosts file.
    pub(crate) hosts_file: bool,
    /// The client key set by [`Net::with_client_key`], held for each
    /// connection to its service while the connection is made.
    pub(crate) client_key: Option<Arc<crate::onion::ClientKey>>,
}

/// The most ports a handle of [`Net::exit_allowing`] asks an exit relay to
/// allow besides a connection's own.
pub(crate) const MOST_PORTS: usize = 64;

/// The longest path or name of an endpoint on this machine, in bytes:
/// `PATH_MAX` on Linux.
const LONGEST_PATH: usize = 4096;

/// The longest isolation key held as it is given, in bytes. A longer one
/// is held as its digest, so no key of any length is copied or passed on
/// whole.
const LONGEST_KEY: usize = 255;

/// Which streams and lookups through Tor share a circuit.
#[derive(Clone, Default)]
pub(crate) enum Isolation {
    /// Those to one host, as the crate keys them.
    #[default]
    Host,
    /// Those under the application's key, of at most [`LONGEST_KEY`] bytes.
    Key(Arc<str>),
    /// Those under the application's key longer than [`LONGEST_KEY`], held
    /// as its SHA-256 digest.
    Digest([u8; 32]),
    /// None: each takes a circuit of its own.
    Fresh,
}

impl Isolation {
    /// Returns the isolation key for one stream or lookup, whose host is
    /// written as `host` gives it: a lower-case name or an address.
    pub(crate) fn key(&self, host: impl FnOnce() -> String) -> String {
        match self {
            Self::Host => crate::client::host_isolation(&host()),
            Self::Key(key) => crate::client::key_isolation(key),
            Self::Digest(digest) => crate::client::digest_isolation(digest),
            Self::Fresh => crate::client::fresh_isolation(),
        }
    }
}

/// How a handle's streams through Tor choose their circuit.
#[derive(Clone, Default)]
pub(crate) enum Circuit {
    /// The isolation key's own circuit.
    #[default]
    Own,
    /// A circuit whose exit relay also allows these ports, kept for
    /// [`Circuit::Beside`].
    WithPorts(Arc<[u16]>),
    /// The circuit a [`Circuit::WithPorts`] or [`Circuit::Keep`] stream kept
    /// for the same key and address, if it is still open and its exit allows
    /// the port.
    Beside,
    /// The circuit kept for the same key and host, address or name; one is
    /// kept when none is.
    Keep,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Net").finish_non_exhaustive()
    }
}

impl Net {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            observer: None,
            refused: Arc::default(),
            isolation: Isolation::Host,
            version: IpVersion::Any,
            circuit: Circuit::Own,
            hosts_file: true,
            client_key: None,
        }
    }

    /// Returns a handle on the same session that also reports its events to
    /// `observer`.
    ///
    /// Events from this handle and everything created from it go to
    /// `observer` as well as to the session's observer. This lets one task
    /// among many on a session see what the network did for it alone, such
    /// as the exposures its connections made and the attempts that failed.
    /// The session's observer still sees every event, and so does any
    /// observer of the handle this one is made from, before `observer`.
    /// [`Config::on_event`](crate::Config::on_event) adds observers to the
    /// session in the same way.
    ///
    /// Events of the whole session, [`Event::Offline`](crate::Event::Offline),
    /// [`Event::Online`](crate::Event::Online),
    /// [`Event::Outdated`](crate::Event::Outdated) and
    /// [`Event::Obsolete`](crate::Event::Obsolete), go to the session's
    /// observer alone. Each [`Event`](crate::Event) variant says which
    /// observers receive it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::net::TcpStream;
    /// use underneath::{Config, Event, Session};
    ///
    /// # async fn connect() -> std::io::Result<()> {
    /// let session = Session::new(Config::new("myapp"))?;
    /// let net = session.net().observed(|event| {
    ///     if let Event::Exposed { exposure, to, .. } = event {
    ///         eprintln!("this task made {exposure}, to {to}");
    ///     }
    /// });
    /// let stream = TcpStream::connect(&net, "192.168.1.20:631").await?;
    /// # drop(stream);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn observed(&self, observer: impl Fn(&crate::Event) + Send + Sync + 'static) -> Self {
        let observer = match &self.observer {
            Some(earlier) => earlier.then(observer),
            None => Observer::new(observer),
        };
        Self {
            observer: Some(observer),
            ..self.clone()
        }
    }

    /// Returns a handle on the same session that also refuses `exposure`.
    ///
    /// This is for a task whose rules are stricter than the session's. A
    /// handle may refuse more than its session, never less.
    ///
    /// The refusal applies to this handle and to every handle, socket,
    /// stream and listener created from it. On a session given a
    /// [`Transport`](crate::bridge::Transport), a handle that refuses
    /// [`Exposure::Transport`] neither starts nor uses the Tor client: every
    /// call that needs the client fails with the refusal, even if another
    /// handle has started it.
    ///
    /// The refusal does not apply to the session: the handle that
    /// [`Session::net`](crate::Session::net) returns refuses only what the
    /// session refuses. To forbid something for the whole application,
    /// refuse it on the session with
    /// [`Config::refuse`](crate::Config::refuse). A handle's refusal binds
    /// code that is given only that handle, since no handle leads back to
    /// the session or to a handle that refuses less.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::net::TcpStream;
    /// use underneath::gate::Exposure;
    /// use underneath::{Config, Error, ErrorKind, Session};
    ///
    /// # async fn connect() -> std::io::Result<()> {
    /// let session = Session::new(Config::new("myapp"))?;
    /// // Code given this handle reaches nothing on the local network.
    /// let net = session.net().refusing(Exposure::LocalNetwork);
    /// let error = TcpStream::connect(&net, "192.168.1.20:631").await.unwrap_err();
    /// assert_eq!(
    ///     Error::of(&error).map(Error::kind),
    ///     Some(ErrorKind::Refused(Exposure::LocalNetwork))
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn refusing(&self, exposure: Exposure) -> Self {
        let mut refused = (*self.refused).clone();
        refused.refuse(exposure);
        Self {
            refused: Arc::new(refused),
            ..self.clone()
        }
    }

    /// Returns a handle on the same session that refuses every exposure.
    ///
    /// Through this handle, and every handle, socket, stream and listener
    /// created from it, nothing goes anywhere except through Tor, whatever
    /// the session admits. On a session given a
    /// [`Transport`](crate::bridge::Transport), whose program is itself an
    /// exposure, the handle reaches nothing at all, because Tor would go
    /// through that program. Nor does it on a private Tor network, whose
    /// relays may be on this machine or its network.
    ///
    /// As with [`Net::refusing`], this binds code given only this handle,
    /// and does not apply to the session. Use
    /// [`Config::strict`](crate::Config::strict) for that.
    #[must_use]
    pub fn strict(&self) -> Self {
        let mut refused = crate::gate::Gate::default();
        refused.refuse_all();
        Self {
            refused: Arc::new(refused),
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose connections and lookups
    /// through Tor use paths of their own, kept for `isolation`, instead of
    /// each host's own path (its circuit, in Tor's terms).
    ///
    /// This is optional: by default each host already gets a path of its
    /// own. An application gains by it when it acts for several users or
    /// identities at once. Connections under different isolation keys never
    /// share a path, so the relay that connects to the destination (the
    /// exit relay) cannot tell from the path that traffic sent under one key
    /// and traffic sent under another come from the same client. Two paths
    /// may still pass through the same relays. Keys are compared exactly; a
    /// key longer than 255 bytes is held as its SHA-256 digest, never whole.
    /// Direct connections have no path through Tor.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::net::TcpStream;
    /// use underneath::{Config, Session};
    ///
    /// # async fn connect() -> std::io::Result<()> {
    /// let session = Session::new(Config::new("myapp"))?;
    /// // Each account's traffic leaves through circuits of its own, which
    /// // the other's never shares.
    /// let alice = session.net().isolated("alice");
    /// let bob = session.net().isolated("bob");
    /// let one = TcpStream::connect(&alice, "example.com:443").await?;
    /// let two = TcpStream::connect(&bob, "example.com:443").await?;
    /// # drop((one, two));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn isolated(&self, isolation: &str) -> Self {
        let isolation = if isolation.len() > LONGEST_KEY {
            let digest =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, isolation.as_bytes());
            let mut bytes = [0; 32];
            bytes.copy_from_slice(digest.as_ref());
            Isolation::Digest(bytes)
        } else {
            Isolation::Key(Arc::from(isolation))
        };
        Self {
            isolation,
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose connections to the onion
    /// service of `key` use it, and no other connections.
    ///
    /// The key is put in the client while such a connection is being made,
    /// and taken out once the last of them has been made, whether or not
    /// it worked: no key outlives the connections it is for, and nothing
    /// is kept to remove later. A stream already made needs no key. As
    /// with [`Session::remove_client_key`](crate::Session::remove_client_key),
    /// a descriptor the client read with it may remain until it expires.
    ///
    /// The client holds one key per service. A connection fails with
    /// [`ErrorKind::OnionKeyInUse`](crate::ErrorKind::OnionKeyInUse) while
    /// another key for the service is in use: one given with
    /// [`Session::add_client_key`](crate::Session::add_client_key), or one
    /// another handle holds for a connection being made. The same key, by
    /// any handle or the session, is shared.
    #[must_use]
    pub fn with_client_key(&self, key: crate::onion::ClientKey) -> Self {
        Self {
            client_key: Some(Arc::new(key)),
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose every connection and
    /// lookup through Tor takes a path (circuit) of its own, which no other
    /// connection or lookup shares, through this handle or any other.
    ///
    /// This is optional, and slower where connections are many: each takes a
    /// circuit built for it alone, and waits for one if none is ready. An
    /// application gains by it when no two of its
    /// connections should be linkable by their path, such as dials on
    /// behalf of different peers. It replaces any key set by
    /// [`Net::isolated`], and [`Net::isolated`] on the handle it returns
    /// replaces it in turn. A circuit the client built ahead of need may
    /// carry one such connection, as with
    /// [`Session::renew_circuits`](crate::Session::renew_circuits); two
    /// circuits may still pass through the same relays. Direct connections
    /// have no path through Tor.
    #[must_use]
    pub fn fresh(&self) -> Self {
        Self {
            isolation: Isolation::Fresh,
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose lookups return only
    /// addresses of `version`, and whose connections by name reach only
    /// addresses of `version`.
    ///
    /// Lookups give those through Tor, and those the session knows of a
    /// name, from its address book or hosts file. Whatever an exit relay
    /// answers, the addresses of other versions are dropped. For a name the
    /// session knows, or an exit relay answers, with none of that version,
    /// [`names::lookup`](crate::names::lookup) gives an empty list, while
    /// [`lookup_host`](crate::net::lookup_host) fails as for a name with no
    /// addresses. An address written as such is returned as it is, as
    /// `lookup_host` returns it.
    ///
    /// A connection by name through Tor goes to an exit relay that can
    /// reach `version`, and asks it to connect to an address of that
    /// version alone; it fails if the name has none. A connection to an
    /// address is made to that address, whatever its version.
    #[must_use]
    pub fn with_ip_version(&self, version: IpVersion) -> Self {
        Self {
            version,
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose lookups and connections by
    /// name do not read the session's hosts file, and whose lookups by
    /// address ([`names::lookup_addr`](crate::names::lookup_addr)) do not
    /// read it either.
    ///
    /// This is for an application that looks names up its own way, through
    /// Tor, and treats the hosts file as belonging to the system's lookups
    /// only. The address book still answers.
    #[must_use]
    pub fn without_hosts_file(&self) -> Self {
        Self {
            hosts_file: false,
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose connections to addresses
    /// through Tor use a path whose exit relay, the relay that connects to
    /// the destination, also allows `ports`, kept for
    /// [`Net::sharing_exit`].
    ///
    /// This is optional, for a protocol that opens more connections to the
    /// same server on ports it learns later, such as FTP's data
    /// connections, which the server may accept only from the address the
    /// first came from. If no such exit relay is available, the connection
    /// uses the path it would otherwise take. Connections to names use
    /// their own path. Each port counts once; with more than 64, a
    /// connection through the handle fails with `io::ErrorKind::InvalidInput`.
    #[must_use]
    pub fn exit_allowing(&self, ports: &[u16]) -> Self {
        // Each port once, and at most one past the limit, so a connection
        // can refuse too many without holding them all.
        let mut unique: Vec<u16> = Vec::new();
        for port in ports {
            if !unique.contains(port) {
                unique.push(*port);
                if unique.len() > MOST_PORTS {
                    break;
                }
            }
        }
        Self {
            circuit: Circuit::WithPorts(Arc::from(unique)),
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose connections to addresses
    /// through Tor use the path that an [`Net::exit_allowing`] or
    /// [`Net::keeping_exit`] connection kept for the same isolation and
    /// address.
    ///
    /// This is optional. The server then sees both connections come from
    /// the same address, that of one exit relay. If that path is no longer
    /// kept or has closed, or its exit relay refuses the port, the
    /// connection uses the path it would otherwise take.
    #[must_use]
    pub fn sharing_exit(&self) -> Self {
        Self {
            circuit: Circuit::Beside,
            ..self.clone()
        }
    }

    /// Returns a handle on the same session whose connections through Tor
    /// keep leaving through one exit relay for each host, by address or by
    /// name.
    ///
    /// This is optional, for an application whose server expects a client's
    /// connections to come from one address, as a site may for the requests
    /// of one login. The first connection to a host keeps its path, for its
    /// isolation and the host; later connections through such a handle to
    /// the same host use that path, and the server sees them all come from
    /// the address of its exit relay. A name is the host as written, so
    /// connections to a name and to its address do not share a path.
    ///
    /// A path usually takes new connections for ten minutes. A kept path
    /// takes them for as long as they come at least once every thirty
    /// minutes, and is then let go. If the kept path has closed, the
    /// connection keeps a new one, through another exit relay. If its exit
    /// relay refuses the port, the connection uses the path it would
    /// otherwise take, and the kept path stays for the host's other ports.
    /// A connection to an onion service has no exit relay, and uses its own
    /// path. [`Session::renew_circuits`](crate::Session::renew_circuits)
    /// lets go of every kept path.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use underneath::net::TcpStream;
    /// use underneath::{Config, Session};
    ///
    /// # async fn connect() -> std::io::Result<()> {
    /// let session = Session::new(Config::new("myapp"))?;
    /// let net = session.net().isolated("alice").keeping_exit();
    /// // The site sees both requests come from the same address.
    /// let login = TcpStream::connect(&net, "example.com:443").await?;
    /// let next = TcpStream::connect(&net, "example.com:443").await?;
    /// # drop((login, next));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn keeping_exit(&self) -> Self {
        Self {
            circuit: Circuit::Keep,
            ..self.clone()
        }
    }

    /// Returns the isolation for a stream to `target`: this handle's key, or
    /// the target's own.
    pub(crate) fn isolation_of(&self, target: &TorTarget) -> String {
        self.isolation.key(|| target.isolation())
    }

    /// Returns the error for a client that has ended under this handle's
    /// listener: the session has stopped, or the network requires what the
    /// build lacks.
    pub(crate) fn ended(&self) -> std::io::Error {
        self.shared.ended().into()
    }

    /// Connects the session to the Tor network, if it has not connected, as
    /// [`Session::start`](crate::Session::start) does.
    ///
    /// Progress is reported to this handle's observer as well as the
    /// session's.
    ///
    /// # Errors
    ///
    /// Fails as [`Session::start`](crate::Session::start) does, and
    /// with the gate's refusal if this handle refuses what starting would
    /// expose: the program of the session's pluggable transport.
    pub async fn start(&self) -> std::io::Result<()> {
        self.client().await.map(|_| ())
    }

    /// Connects the session to the Tor network, blocking the current
    /// thread, as [`Net::start`] does.
    ///
    /// # Errors
    ///
    /// Fails as [`Net::start`] does, and if called from inside an async
    /// runtime.
    pub fn blocking_start(&self) -> std::io::Result<()> {
        self.block_on(self.start())?
    }

    /// Fails if this handle may not start or use the session's client.
    ///
    /// That is the case if the handle refuses what the client exposes as it
    /// starts and runs: the program of each transport, which would be
    /// started for it or already carries its streams, the loopback address
    /// it is reached on, a bridge at a private address, and on a private
    /// Tor network its relays, which may be anywhere on this machine or its
    /// network. It is also the case if the configuration holds something
    /// unusable, such as a name the address book cannot hold or a hosts
    /// file without a full path, which is reported before anything starts.
    /// No event is sent here: the session admits what it starts as it
    /// starts it.
    fn may_start(&self) -> std::io::Result<()> {
        let reach = self.shared.reach();
        self.refused.refuses_none(crate::gate::at_start(
            self.shared.transports(),
            &reach.bridges,
        ))?;
        self.refused
            .refuses_none(self.shared.private_network_exposures())?;
        self.shared.names().fault()
    }

    /// Returns the session's client, starting it if needed and reporting
    /// progress to this handle's observer.
    pub(crate) async fn client(&self) -> std::io::Result<Arc<Client>> {
        self.may_start()?;
        let observer = self.observer.clone();
        self.shared
            .client(&mut |event| {
                if let Some(observer) = &observer {
                    observer.tell(&event);
                }
            })
            .await
            .map_err(std::io::Error::from)
    }

    /// Runs `future` to completion on the current thread, for the blocking
    /// types, with the crate's own runtime entered.
    ///
    /// Fails inside an async runtime, whose thread it would block.
    #[expect(
        clippy::unused_self,
        reason = "the blocking types reach the crate's runtime through their handle"
    )]
    pub(crate) fn block_on<F: Future>(&self, future: F) -> std::io::Result<F::Output> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(std::io::Error::other(
                "a blocking call made inside an async runtime, where underneath::net serves",
            ));
        }
        Ok(crate::runtime::own()?.block_on(future))
    }

    /// Starts listening on `addr`, one of the session's onion addresses.
    pub(crate) async fn listen_onion(
        &self,
        addr: crate::onion::OnionAddr,
    ) -> std::io::Result<crate::session::OnionIncoming> {
        self.may_start()?;
        // This handle's observer also sees the events: the client's start
        // and the address's reachability.
        self.shared.listen_onion(self.observer.clone(), addr).await
    }

    /// Returns the targets `addresses` names, with each name the application
    /// gave addresses for replaced by those addresses.
    ///
    /// A hosts file that exists but cannot be read makes this fail, so no
    /// name the file might list goes to Tor. The file is read on the calling
    /// thread. The blocking calls use this method, and the async ones
    /// [`Net::placed`].
    pub(crate) fn targets(
        &self,
        addresses: &(impl target::sealed::Targets + ?Sized),
    ) -> std::io::Result<Vec<Target>> {
        let mut targets = Vec::new();
        for target in target::sealed::Targets::targets(addresses)? {
            match target {
                Target::Name(name, port) if !names_onion(&name) => {
                    let known = lookup::known(self, &name)?;
                    place(&mut targets, name, port, known);
                }
                // An address, or an onion address, which is reached by its
                // name, never by an address from a book or file.
                other => targets.push(other),
            }
        }
        Ok(targets)
    }

    /// Works as [`Net::targets`] on `named`, the targets as written, for the
    /// async calls. The hosts file is read off the task's thread.
    pub(crate) async fn placed(&self, named: Vec<Target>) -> std::io::Result<Vec<Target>> {
        let mut targets = Vec::new();
        for target in named {
            match target {
                Target::Name(name, port) if !names_onion(&name) => {
                    let known = lookup::known_off_thread(self, &name).await?;
                    place(&mut targets, name, port, known);
                }
                other => targets.push(other),
            }
        }
        Ok(targets)
    }

    /// Reports a failed direct connection to `to`, with the address it was
    /// made from, and returns its error.
    pub(crate) fn failed(&self, to: SocketAddr, failed: crate::direct::Failed) -> std::io::Error {
        let (error, from) = failed;
        self.report(&crate::Event::ConnectFailed { to, from });
        error
    }

    /// Reports `event` to this handle's observer and the session's.
    pub(crate) fn report(&self, event: &crate::Event) {
        if let Some(observer) = &self.observer {
            observer.tell(event);
        }
        self.shared.report(event);
    }

    /// Returns whether a connection or datagram from `from` may be accepted.
    ///
    /// Only sources on this machine or the local network are accepted. A
    /// public source address means the traffic came from outside Tor; it is
    /// dropped and the observer is told, once for each source within a
    /// budget, as [`Event::Dropped`](crate::Event::Dropped) says. A router
    /// that rewrites the source of forwarded traffic to its own address
    /// hides the public address, and nothing here can detect it.
    pub(crate) fn takes_from(&self, from: SocketAddr) -> bool {
        let inside = zone::zone_of(from) != Zone::Tor;
        if !inside && self.shared.should_report_drop(from) {
            self.report(&crate::Event::Dropped { from });
        }
        inside
    }

    /// Returns whether this handle refuses `exposure`, either because the
    /// session does or because the handle itself does.
    pub(crate) fn refuses(&self, exposure: Exposure) -> bool {
        self.refused.refuses(exposure) || self.shared.gate().refuses(exposure)
    }

    /// Admits `exposure` to `to` and reports it to the observers, or refuses
    /// it.
    pub(crate) fn admit(
        &self,
        exposure: Exposure,
        to: impl Into<crate::gate::Endpoint>,
    ) -> std::io::Result<()> {
        let to = to.into();
        // Every path and name the system is asked for is held to the
        // longest any system takes, whatever the system would answer.
        let length = match &to {
            crate::gate::Endpoint::Unix(path)
            | crate::gate::Endpoint::Fifo(path)
            | crate::gate::Endpoint::Program(path) => path.as_os_str().len(),
            crate::gate::Endpoint::Abstract(name) => name.len(),
            crate::gate::Endpoint::Name(name) | crate::gate::Endpoint::NamedPipe(name) => {
                name.len()
            }
            _ => 0,
        };
        if length > LONGEST_PATH {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a path or name longer than 4096 bytes",
            ));
        }
        if self.refused.refuses(exposure) {
            return Err(crate::gate::refusal(exposure, &to));
        }
        self.shared
            .gate()
            .admit(exposure, &to, &|event| self.report(&event))
    }
}

/// Adds `name` at `port` to `targets`, using what is `known` of it.
///
/// That is the addresses the application's own names give it, or else the
/// name itself, for the exit relay to look up when the stream opens.
fn place(targets: &mut Vec<Target>, name: String, port: u16, known: Option<Lookup>) {
    match known {
        Some(known) => targets.extend(
            known
                .into_addresses()
                .into_iter()
                .map(|address| Target::Given(name.clone(), SocketAddr::new(address, port))),
        ),
        None => targets.push(Target::Name(name, port)),
    }
}

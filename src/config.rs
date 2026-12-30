//! The configuration a session starts with: the application's name, what
//! is kept between runs, how relays are reached and through which bridges
//! and transports, onion service keys, what the exposure gate refuses, and
//! who is told what happens.

use std::sync::Arc;

use crate::bridge::{Relay, RelayUdpSocket};
use crate::gate::{Exposure, Gate};
use crate::lookup::Lookup;
use crate::names::Names;
use crate::net::TcpSocket;
use crate::onion::ClientKey;
use crate::reach::{MOST_BRIDGES, Mode, Reach};
use crate::session::Event;

/// Sets up each of Tor's own connections to its relays: application code,
/// given with [`Config::on_relay_socket`], or of the UDP sockets by which a
/// bridge is reached, given with [`Config::on_relay_udp_socket`].
///
/// Every call is made under `catch_unwind` by [`RelaySetup::call`], so a
/// panic in it fails that one connection and leaves nothing half-updated
/// that a caller could see. That is why the type is `UnwindSafe` and
/// `RefUnwindSafe`.
pub(crate) struct RelaySetup<Socket>(Arc<SetUp<Socket>>);

// Derived, it would ask that the socket can be cloned.
impl<Socket> Clone for RelaySetup<Socket> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// The application's code that a [`RelaySetup`] calls.
type SetUp<Socket> = dyn Fn(&Socket, &Relay) -> std::io::Result<()> + Send + Sync;

impl<Socket> std::panic::UnwindSafe for RelaySetup<Socket> {}
impl<Socket> std::panic::RefUnwindSafe for RelaySetup<Socket> {}

impl<Socket> RelaySetup<Socket> {
    /// Sets up `socket` for the connection to `relay`. If the setup
    /// panics, the panic is contained and the connection fails.
    pub(crate) fn call(&self, socket: &Socket, relay: &Relay) -> std::io::Result<()> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)(socket, relay)))
            .unwrap_or_else(|_| {
                Err(std::io::Error::other(
                    "what sets up the connections to relays panicked",
                ))
            })
    }
}

/// What is kept between runs of the application.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Keep {
    /// What the session learned of the Tor network, sealed in one file, so
    /// the next run connects much faster than a first run does: the list of
    /// the network's relays (its directory) and the relays the session
    /// enters it through (its guards).
    #[default]
    State,
    /// The sealed state, but this run chooses the relays it enters the Tor
    /// network through afresh (new guard and vanguard sets), and keeps only
    /// those.
    ///
    /// This is optional. An application gains by it when the relays it
    /// entered through before could link this run to earlier ones, as
    /// after moving to another network or another identity. The fresh
    /// choice may pick some of the same relays, and a session given one
    /// bridge enters through it either way. Choosing guards afresh also
    /// gives up what keeping them protects against: an adversary's relay
    /// being chosen as a guard sooner or later.
    StateWithNewGuards,
    /// Nothing: no state is read and none is written, and each run
    /// connects as a first run does.
    Nothing,
}

/// The most client keys a session holds, given in its configuration or
/// later, so a caller that adds keys in a loop fails rather than filling
/// memory.
pub(crate) const MOST_CLIENT_KEYS: usize = 1024;

/// The most onion keys a session holds.
pub(crate) const MOST_ONION_KEYS: usize = 1024;

/// The most pluggable transports a configuration names.
const MOST_TRANSPORTS: usize = 16;

/// Extends `list` with `items` up to `most` in all, and returns whether
/// more were given. At most one item past the limit is taken from `items`,
/// so an endless iterator is never drained.
pub(crate) fn bounded_extend<T>(
    list: &mut Vec<T>,
    items: impl IntoIterator<Item = T>,
    most: usize,
) -> bool {
    let mut items = items.into_iter();
    while list.len() < most {
        match items.next() {
            Some(item) => list.push(item),
            None => return false,
        }
    }
    items.next().is_some()
}

/// What is wrong with more bridges than a session takes.
const TOO_MANY_BRIDGES: &str = "more than 256 bridges are given";

/// The configuration a [`Session`](crate::Session) starts with.
#[derive(Clone)]
pub struct Config {
    pub(crate) application: String,
    pub(crate) keep: Keep,
    pub(crate) state_folder: Option<std::path::PathBuf>,
    pub(crate) working_folder: Option<std::path::PathBuf>,
    pub(crate) identity: Option<Given>,
    pub(crate) sandboxed: bool,
    pub(crate) relay_setup: Option<RelaySetup<TcpSocket>>,
    pub(crate) relay_udp_setup: Option<RelaySetup<RelayUdpSocket>>,
    /// Who looks up the names of bridges' own servers.
    pub(crate) bridge_lookup: Lookup,
    pub(crate) mode: Mode,
    pub(crate) bridges: Vec<crate::bridge::Bridge>,
    /// What an automatic session asks the Tor Project for, if it may.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) request: Option<crate::fetch::Request>,
    pub(crate) transports: Vec<crate::bridge::Transport>,
    pub(crate) client_keys: Vec<ClientKey>,
    pub(crate) gate: Gate,
    pub(crate) observer: Option<crate::session::Observer>,
    pub(crate) names: Names,
    pub(crate) onion_keys: Vec<crate::onion::OnionKey>,
    #[cfg(feature = "private-network")]
    pub(crate) network: Option<Vec<crate::private_network::DirectoryAuthority>>,
}

impl std::fmt::Debug for Config {
    /// Shows the application and what is kept, but not the keys.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("application", &self.application)
            .field("keep", &self.keep)
            .field("state_folder", &self.state_folder)
            .field("working_folder", &self.working_folder)
            .field("identity", &self.identity.as_ref().map(|_| "given"))
            .field("sandboxed", &self.sandboxed)
            .field("relay_setup", &self.relay_setup.is_some())
            .field("relay_udp_setup", &self.relay_udp_setup.is_some())
            .field("bridge_lookup", &self.bridge_lookup)
            .field("mode", &self.mode)
            .field("bridges", &self.bridges.len())
            .field("transports", &self.transports.len())
            .field("client_keys", &self.client_keys.len())
            .field("gate", &self.gate)
            .field("private_network", &self.on_private_network())
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Creates a configuration for `application`.
    ///
    /// The session keeps its state, reads the system's hosts file, admits
    /// every exposure without reporting it to anyone, and makes its
    /// connections to the relays itself, untuned.
    ///
    /// The application's name keeps its state and working folders apart
    /// from those of every other application, and is part of the key the
    /// state is sealed with. It is also the name of the state's folder in
    /// the user's cache folder, so it should be the application's own name.
    /// It is folded to lower case, so `MyApp` and `myapp` are one
    /// application on every system, as they would be on a file system that
    /// ignores case, such as macOS's and Windows'. It must be a plain file
    /// name on every system: letters,
    /// digits, `-`, `_` and `.`, at most 64 bytes, not starting or ending
    /// with a dot, and not a name Windows reserves for a device, such as
    /// `con`, `nul` or `com1`, with any extension. With any other name
    /// [`Session::new`](crate::Session::new) fails, and says why.
    pub fn new(application: &str) -> Self {
        Self {
            application: application.to_ascii_lowercase(),
            keep: Keep::default(),
            state_folder: None,
            working_folder: None,
            identity: None,
            sandboxed: false,
            relay_setup: None,
            relay_udp_setup: None,
            bridge_lookup: Lookup::default(),
            mode: Mode::default(),
            bridges: Vec::new(),
            #[cfg(feature = "fetch-bridges")]
            request: None,
            transports: Vec::new(),
            client_keys: Vec::new(),
            gate: Gate::default(),
            observer: None,
            names: {
                let mut names = Names::default();
                names.read_hosts_file(crate::names::system_hosts_file());
                names
            },
            onion_keys: Vec::new(),
            #[cfg(feature = "private-network")]
            network: None,
        }
    }

    /// Fails if the configuration cannot be used, as far as can be seen
    /// without touching the file system or the network.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig)
    /// for the first mistake found.
    pub(crate) fn check(&self) -> Result<(), crate::Error> {
        use crate::Error;
        use crate::gate::Endpoint;
        crate::state::check_application(&self.application)?;
        if let Some(folder) = &self.state_folder
            && !crate::names::names_a_local_file(folder)
        {
            return Err(Error::invalid_config(
                "the folder for the state is not named by a full path on this machine",
            ));
        }
        if let Some(folder) = &self.working_folder
            && !crate::names::names_a_local_file(folder)
        {
            return Err(Error::invalid_config(
                "the base of the working folder is not named by a full path on this machine",
            ));
        }
        if let Some(identity) = &self.identity
            && !(Given::SHORTEST..=Given::LONGEST).contains(&identity.as_ref().len())
        {
            return Err(Error::invalid_config(
                "the identity given is shorter than 16 bytes or longer than 1 KiB",
            ));
        }
        if self
            .transports
            .iter()
            .any(crate::bridge::Transport::refused)
        {
            return Err(Error::invalid_config(
                "a pluggable transport is given more than 64 arguments, or one longer than \
                 4096 bytes or with a NUL byte",
            ));
        }
        if self.is_sandboxed() && !self.transports.is_empty() {
            return Err(Error::invalid_config(
                "a pluggable transport is a program, which a sandboxed session never starts",
            ));
        }
        if let Some(why) = self.names.mistake() {
            return Err(Error::invalid_config(why));
        }
        #[cfg(feature = "private-network")]
        if let Some(authorities) = &self.network {
            if authorities.is_empty() {
                return Err(Error::invalid_config(
                    "a private network is given no directory authority",
                ));
            }
            if let Some(authority) = authorities
                .iter()
                .find(|authority| !crate::net::zone::is_destination(authority.addr().ip()))
            {
                return Err(Error::invalid_config(
                    "a directory authority is at an address no connection can be made to",
                )
                .concerning(Endpoint::Inet(authority.addr())));
            }
        }
        for transport in &self.transports {
            let program = || Endpoint::Program(transport.program().to_owned());
            if self.gate.refuses(Exposure::Transport) {
                return Err(Error::invalid_config(
                    "a pluggable transport is given to a session that refuses them",
                )
                .concerning(program()));
            }
            // The Tor client reaches a transport's program at a loopback
            // address the program gives it.
            if self.gate.refuses(Exposure::Loopback) {
                return Err(Error::invalid_config(
                    "a pluggable transport is given to a session that refuses loopback, \
                     where the Tor client reaches its program",
                )
                .concerning(program()));
            }
        }
        self.check_reach(&self.how_to_reach())
    }

    /// Returns how the session reaches the Tor network as it begins.
    pub(crate) fn how_to_reach(&self) -> Reach {
        Reach {
            mode: self.mode,
            bridges: self.bridges.clone(),
            too_many: false,
            #[cfg(feature = "fetch-bridges")]
            request: self.request.clone(),
        }
    }

    /// Checks that a session of this configuration can go by `reach`.
    pub(crate) fn check_reach(&self, reach: &Reach) -> Result<(), crate::Error> {
        if reach.too_many {
            return Err(crate::Error::invalid_config(TOO_MANY_BRIDGES));
        }
        #[cfg(feature = "fetch-bridges")]
        reach.check_request(self)?;
        if !reach.has_a_way(self) {
            return Err(crate::Error::invalid_config(
                "the session may use bridges alone, is given none, and cannot ask the Tor \
                 Project for any",
            ));
        }
        reach
            .bridges
            .iter()
            .try_for_each(|bridge| self.check_bridge(bridge))
    }

    /// Checks that a session of this configuration can make `request`.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn check_request(
        &self,
        request: &crate::fetch::Request,
    ) -> Result<(), crate::Error> {
        // A private network's session never asks for bridges of the public
        // one.
        #[cfg(feature = "private-network")]
        if self.on_private_network() && !request.is_of_a_private_network() {
            return Err(crate::error::Error::invalid_config(
                "a session on a private network asks for bridges only at a service of its own",
            ));
        }
        request.check()?;
        #[cfg(feature = "private-network")]
        self.check_service(request)?;
        request.check_kinds(&self.transport_names())?;
        request.check_lookup(self.bridge_lookup.is_allowed())
    }

    /// Fails if `request` is made to a service of a private network's by a
    /// session that is on none: its connection would be one outside Tor to
    /// wherever the application says.
    #[cfg(all(feature = "fetch-bridges", feature = "private-network"))]
    pub(crate) fn check_service(
        &self,
        request: &crate::fetch::Request,
    ) -> Result<(), crate::Error> {
        if request.is_of_a_private_network() && !self.on_private_network() {
            return Err(crate::error::Error::invalid_config(
                "only a session on a private network asks for bridges at a service of its own",
            ));
        }
        Ok(())
    }

    /// Returns the names of the transports the session has, those built in
    /// and those its programs serve.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn transport_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = underneath_transports::Transport::ALL
            .iter()
            .map(|transport| transport.name())
            .chain(
                self.transports
                    .iter()
                    .flat_map(crate::bridge::Transport::names),
            )
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Checks that a session of this configuration can reach `bridge`.
    pub(crate) fn check_bridge(&self, bridge: &crate::bridge::Bridge) -> Result<(), crate::Error> {
        use crate::error::Error;
        use crate::gate::Endpoint;
        let at = || Endpoint::Inet(bridge.addr());
        // An unspecified, broadcast or multicast address, or one that
        // wraps a private address, would be reached on this machine or
        // its network without the gate knowing. A bridge's address is a
        // secret, so the error does not name it.
        if !crate::net::zone::is_destination(bridge.addr().ip()) {
            return Err(Error::invalid_config(
                "a bridge is at an address no connection can be made to",
            ));
        }
        // A bridge at a private address is connected to directly, by
        // the client or by a transport's program, which the session
        // may refuse.
        if let Some(exposure) = Exposure::of(crate::net::zone::zone_of(bridge.addr()))
            && self.gate.refuses(exposure)
        {
            return Err(Error::invalid_config(format!(
                "a bridge is reached by {exposure}, which the session refuses"
            ))
            .concerning(at()));
        }
        if let Some(name) = bridge.transport()
            && !self
                .transports
                .iter()
                .any(|transport| transport.serves(name))
        {
            // The bridge is named by its transport alone: its address
            // is a secret, and an error's message ends up in logs.
            match crate::arti::check_built_in(bridge) {
                Some(Ok(true)) if !self.bridge_lookup.is_allowed() => {
                    return Err(Error::invalid_config(
                        "a bridge needs the lookup of its server's name, which the session \
                         refuses: give the server's address with Bridge::with_addr",
                    ));
                }
                Some(Ok(_)) => {}
                Some(Err(mistake)) => return Err(Error::invalid_config(mistake)),
                None => {
                    let could = underneath_transports::Transport::FEATURES
                        .iter()
                        .find(|(transport, _)| *transport == name);
                    if let Some((_, feature)) = could {
                        return Err(Error::invalid_config(format!(
                            "no transport is given for the bridges of {name}, and the feature \
                             `{feature}` of underneath, which builds it in, is off"
                        )));
                    }
                    return Err(Error::invalid_config(format!(
                        "no transport is given for the bridges of {name}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Returns whether the session is on a private network of the
    /// application's own.
    #[cfg(feature = "private-network")]
    pub(crate) fn on_private_network(&self) -> bool {
        self.network.is_some()
    }

    /// Returns the name the Tor state is kept under, or `None` if it is
    /// not kept: the application's own, and on a private network a name of
    /// that network's, so its state never replaces the public network's
    /// or another private network's.
    #[cfg(feature = "private-network")]
    pub(crate) fn state_name(&self) -> Option<String> {
        if self.keep == Keep::Nothing {
            return None;
        }
        let Some(authorities) = &self.network else {
            return Some(self.application.clone());
        };
        let first = authorities.first()?.v3_identity().to_ascii_lowercase();
        let name = format!("{}.private-{}", self.application, first.get(..8)?);
        crate::state::is_plain_name(&name).then_some(name)
    }

    /// Returns the name the Tor state is kept under, or `None` if it is
    /// not kept.
    #[cfg(not(feature = "private-network"))]
    pub(crate) fn state_name(&self) -> Option<String> {
        (self.keep != Keep::Nothing).then(|| self.application.clone())
    }

    /// Returns whether the session is on a private network, which is never
    /// the case in a build without them.
    #[cfg(not(feature = "private-network"))]
    #[expect(
        clippy::unused_self,
        reason = "the same call as in a build with private networks"
    )]
    pub(crate) fn on_private_network(&self) -> bool {
        false
    }

    /// Gives the session `key`, so a listener can be bound to the onion
    /// address it owns like any other address of the session.
    #[must_use]
    pub fn onion_key(self, key: crate::onion::OnionKey) -> Self {
        self.onion_keys(std::iter::once(key))
    }

    /// Gives the session each of `keys`, as [`Config::onion_key`] does.
    #[must_use]
    pub fn onion_keys(mut self, keys: impl IntoIterator<Item = crate::onion::OnionKey>) -> Self {
        let full = bounded_extend(&mut self.onion_keys, keys, MOST_ONION_KEYS);
        if full {
            self.names.fail("more than 1024 onion keys are given");
        }
        self
    }

    /// Gives `addresses` for `name`, as a hosts file would, so a connection
    /// to it on any port looks nothing up.
    ///
    /// They count as the application's own addresses: a private address is
    /// reached directly, as the gate admits, and a public one through Tor,
    /// by address, on the name's circuit.
    /// [`Session::resolve`](crate::Session::resolve) changes them while the
    /// session runs.
    ///
    /// The name is a host name, in any letter case, with or without a
    /// final dot. A name that no connection or lookup would ever find in
    /// the address book is treated as a mistake: anything that is not a
    /// host name (such as a name with a port, a scheme, a space, or a
    /// non-ASCII letter; a name in another script is given as `xn--…`), an
    /// address, `localhost` or a name under it, which is always loopback,
    /// and an onion address, which Tor reaches by name. With such a name
    /// [`Session::new`](crate::Session::new) fails, and says why, so a slip
    /// in the configuration never sends the intended name to an exit relay.
    /// It fails the same way for more than 64 addresses for a name, of
    /// which at most 65 are taken from `addresses`, and for more than 4096
    /// names.
    #[must_use]
    pub fn resolve(
        mut self,
        name: &str,
        addresses: impl IntoIterator<Item = std::net::IpAddr>,
    ) -> Self {
        // One more than the book holds is enough to refuse too many; an
        // endless iterator is never drained.
        let addresses = addresses
            .into_iter()
            .take(crate::names::MOST_ADDRESSES + 1)
            .collect();
        if let Err(why) = self.names.add(name, addresses) {
            self.names.fail(why);
        }
        self
    }

    /// Reads `path` as the hosts file for the names it lists, in place of
    /// the system's.
    ///
    /// The file is read as a file each time a name is looked for, never
    /// through the system's resolver. Its addresses count as the
    /// application's own, like those from [`Config::resolve`], and come
    /// after them.
    ///
    /// Unless this names another file or [`Config::without_hosts_file`]
    /// asks for none, the system's hosts file is read: `/etc/hosts` on Unix,
    /// and on Windows the one under the system folder.
    ///
    /// A missing file lists nothing. A file that exists but cannot be read
    /// fails, with the system's error, every connection to and lookup of a
    /// name that [`Config::resolve`] gave no addresses for: the file may
    /// list the name as the application's own, and the name is not sent to
    /// an exit relay because the file could not be opened. Anything
    /// other than a regular file, such as a folder, a FIFO or a device,
    /// cannot be read, and neither can a file larger than 64 MiB, or one that
    /// lists more than 1,048,576 names. A name the
    /// file lists only with an address that cannot be read, such as one
    /// with a zone (`fe80::1%eth0`), also fails, with
    /// `io::ErrorKind::InvalidData`, because being listed makes it the
    /// user's own. The file is read again only when it has changed.
    ///
    /// The path must be absolute: a relative path would name a different
    /// file depending on where the process runs, and is not resolved. On
    /// Windows it must be written as a path on a drive, `X:\…` or
    /// `\\?\X:\…`, because a path on another machine, `\\server\share\…`,
    /// would be fetched over the network, outside Tor. With any other path
    /// [`Session::new`](crate::Session::new) fails, and says why. The check
    /// is of how the path is written: a drive letter that Windows maps to
    /// a share, or a folder mounted from another machine on any system, is
    /// reached over the network all the same. Name a file on a disk of this
    /// machine, or read none with [`Config::without_hosts_file`].
    #[must_use]
    pub fn hosts_file(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.names
            .read_hosts_file(Some(crate::names::HostsFile::at(path.into())));
        self
    }

    /// Reads no hosts file. Names are answered by the address book, and
    /// otherwise by a Tor exit relay, or by no one if they are local.
    /// [`Net::without_hosts_file`](crate::Net::without_hosts_file)
    /// does the same for one handle.
    #[must_use]
    pub fn without_hosts_file(mut self) -> Self {
        self.names.read_hosts_file(None);
        self
    }

    /// Sets up each of Tor's own connections to its relays with `setup`
    /// before it is made.
    ///
    /// `setup` is given the socket and the [`Relay`]. It can bind the
    /// socket to an interface, address or port of this machine, public ones
    /// included, since these connections leave this machine for the Tor
    /// network, and tune it with [`TcpSocket`]'s methods. It cannot connect
    /// or listen on the socket. If `setup` fails, that connection fails and
    /// Tor tries another relay.
    ///
    /// Once a connection to a relay or bridge is made and kept, the system is
    /// asked to send small data at once (`TCP_NODELAY`), on Linux 6.15 and later
    /// to wait at most six seconds before it sends again, and on Windows to go
    /// on sending again for two minutes (`TCP_MAXRT`).
    ///
    /// It also sets up the connection to the service that gives bridges, and
    /// is given its address as a relay's.
    ///
    /// It does not cover the lookup of a webtunnel or meek bridge's server, of a
    /// dnstt bridge's resolver, of the servers in a snowflake bridge's line or of
    /// that service, which the system's resolver makes by its own ways. An
    /// application that takes the machine's traffic into a tunnel of its own,
    /// or keeps Tor's connections to one interface, makes that lookup itself,
    /// with [`Config::bridge_lookup`]. Nor does it cover the UDP sockets of a
    /// dnstt or snowflake bridge, which [`Config::on_relay_udp_socket`] sets up.
    #[must_use]
    pub fn on_relay_socket(
        mut self,
        setup: impl Fn(&TcpSocket, &Relay) -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.relay_setup = Some(RelaySetup(Arc::new(setup)));
        self
    }

    /// Sets up each UDP socket by which a bridge is reached with `setup`,
    /// before anything is sent on it.
    ///
    /// Tor's own connections are TCP, which [`Config::on_relay_socket`] sets
    /// up. A dnstt bridge whose line has `udp=` is reached by datagrams to a
    /// DNS resolver, and a snowflake bridge by datagrams to STUN servers and
    /// volunteers. `setup` is given the socket and, as a [`Relay`], the
    /// resolver's address or, for the several machines of a snowflake bridge,
    /// the unspecified address of the socket's family ([`Relay::addr`]). A
    /// snowflake bridge has a socket for IPv4 and one for IPv6 for each volunteer
    /// that is looked for. An application that keeps Tor's connections to one
    /// interface, or out of a tunnel of its own, does the same for these
    /// sockets here. If `setup` fails, the socket is not used.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::Config;
    ///
    /// let interface = underneath::local::interface_index("lo").ok();
    /// # let interface = interface.and_then(std::num::NonZeroU32::new);
    /// let config = Config::new("myapp")
    ///     .on_relay_socket(move |socket, _| underneath::local::bind_to_interface(socket, interface))
    ///     .on_relay_udp_socket(move |socket, _| socket.bind_to_interface(interface));
    /// ```
    #[must_use]
    pub fn on_relay_udp_socket(
        mut self,
        setup: impl Fn(&RelayUdpSocket, &Relay) -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.relay_udp_setup = Some(RelaySetup(Arc::new(setup)));
        self
    }

    /// Sets who looks up the names that reaching Tor takes: the system's
    /// resolver, which is the default, a resolver of the application's, or
    /// nobody.
    ///
    /// [`Lookup`] says which names these are. A lookup is no exposure, since
    /// it is part of reaching Tor and carries nothing of the application's, so
    /// strict mode changes nothing here. It shows the name to whoever answers
    /// it, or watches.
    ///
    /// It does not bind the program of a
    /// [`Transport`](crate::bridge::Transport), which makes its own lookups.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::bridge::Lookup;
    /// use underneath::{Config, Session};
    ///
    /// // A bridge that needs a lookup is refused.
    /// let session = Session::new(Config::new("myapp").bridge_lookup(Lookup::refused()))?;
    /// # drop(session);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn bridge_lookup(mut self, lookup: Lookup) -> Self {
        self.bridge_lookup = lookup;
        self
    }

    /// Sets how the session reaches the Tor network, in place of what was set
    /// before, with the bridges given before.
    ///
    /// By default it is [`Reach::direct`]. [`Reach`] lists what each choice
    /// tries, in what order, and when it fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::{Config, Reach};
    ///
    /// let config = Config::new("myapp").reach(Reach::automatic());
    /// # let _ = config;
    /// ```
    #[must_use]
    pub fn reach(mut self, reach: impl Into<Reach>) -> Self {
        let reach = reach.into();
        if reach.too_many {
            self.names.fail(TOO_MANY_BRIDGES);
        }
        self.mode = reach.mode;
        self.bridges = reach.bridges;
        #[cfg(feature = "fetch-bridges")]
        {
            self.request = reach.request;
        }
        self
    }

    /// Reaches the Tor network through `bridge`, along with any other
    /// bridges given.
    ///
    /// This is short for [`Config::reach`] with [`Reach::bridges`]: Tor's own
    /// connections go to the bridges alone and never to a relay listed in
    /// the directory, for networks that block those. In a session that is
    /// [`Reach::automatic`] already, it adds the bridge to those preferred.
    ///
    /// A bridge without a transport, or with one that is built in, is
    /// reached like any of Tor's connections, set up by
    /// [`Config::on_relay_socket`]; a bridge whose transport is served by a
    /// [`Config::transport`] is reached by that program. A bridge is still a
    /// relay: its operator sees the address the application connects from,
    /// as a first relay's operator does.
    #[must_use]
    pub fn bridge(self, bridge: crate::bridge::Bridge) -> Self {
        self.bridges(std::iter::once(bridge))
    }

    /// Reaches the Tor network through each of `bridges`, as
    /// [`Config::bridge`] does.
    ///
    /// An empty list changes nothing: a session given no bridge uses the
    /// relays. [`Reach::bridges`] with an empty list is refused instead. With
    /// more than 256 bridges in all, [`Session::new`](crate::Session::new)
    /// fails.
    #[must_use]
    pub fn bridges(mut self, bridges: impl IntoIterator<Item = crate::bridge::Bridge>) -> Self {
        if bounded_extend(&mut self.bridges, bridges, MOST_BRIDGES) {
            self.names.fail(TOO_MANY_BRIDGES);
        }
        if self.mode == Mode::Direct && !self.bridges.is_empty() {
            self.mode = Mode::Bridges;
        }
        self
    }

    /// Puts the session on the private Tor network of `authorities` in
    /// place of the public one, for testing.
    ///
    /// The client accepts only a consensus signed by those authorities,
    /// fetches the directory first from their relays, and never contacts
    /// the public network's. The network's relays may share an address
    /// block, as on one machine, and are still used together in a circuit.
    /// The Tor state of the network is kept apart from the public
    /// network's, as [`Config::keep`] says, under the application's name
    /// followed by `.private-` and the start of the first authority's
    /// identity; if that is no plain file name, nothing is kept. Onion keys
    /// are not kept on a private network, whose authorities learn every
    /// address published on it.
    ///
    /// Whoever runs a network's authorities chooses every relay its clients
    /// use, and so sees where they go: a private network protects only
    /// against those outside it. Its relays may be at any address, so a handle
    /// that refuses loopback or the local network, such as one of
    /// [`Net::strict`](crate::Net::strict), never uses the client. With no
    /// authorities,
    /// [`Session::new`](crate::Session::new) fails.
    #[cfg(feature = "private-network")]
    #[cfg_attr(docsrs, doc(cfg(feature = "private-network")))]
    #[must_use]
    pub fn private_network(
        mut self,
        authorities: impl IntoIterator<Item = crate::private_network::DirectoryAuthority>,
    ) -> Self {
        self.network = Some(authorities.into_iter().collect());
        self
    }

    /// Gives the session the pluggable transport `transport`, which carries
    /// the connections to the bridges that name one of its transports.
    ///
    /// The Tor client starts the program when such a bridge is first
    /// needed. The program reaches the network itself, so
    /// [`Exposure::Transport`] is admitted and reported when the client
    /// starts, and when
    /// [`Session::check_bridge`](crate::Session::check_bridge) tries a bridge
    /// through it. A handle that refuses it starts no client and uses none.
    ///
    /// The Tor client reaches the program at a loopback address the program
    /// gives, which is [`Exposure::Loopback`], reported the first time for
    /// each address. [`Session::new`](crate::Session::new) fails for a
    /// session given a transport that refuses either exposure, as in strict
    /// mode, and for one given a bridge that names a transport that is
    /// neither given nor built in.
    ///
    /// When the session starts, or tries a bridge through it, the program
    /// must exist and be a file that only the user or the system's
    /// administrator may change, as must every folder above it. A missing program, or one in a folder its
    /// group may write to, as `/usr/local/bin` is on some systems, keeps the
    /// session from starting. On Windows the only check is that it is a
    /// file. The program runs with the process's environment and standard
    /// error, and is not ended with the session, as
    /// [`Transport`](crate::bridge::Transport) explains.
    #[must_use]
    pub fn transport(self, transport: crate::bridge::Transport) -> Self {
        self.transports(std::iter::once(transport))
    }

    /// Gives the session each of `transports`, as [`Config::transport`]
    /// does. With more than 16 in all, [`Session::new`](crate::Session::new)
    /// fails.
    #[must_use]
    pub fn transports(
        mut self,
        transports: impl IntoIterator<Item = crate::bridge::Transport>,
    ) -> Self {
        if bounded_extend(&mut self.transports, transports, MOST_TRANSPORTS) {
            self.names
                .fail("more than 16 pluggable transports are given");
        }
        self
    }

    /// Refuses `exposure`: anything that would cause it fails with
    /// `io::ErrorKind::PermissionDenied`.
    #[must_use]
    pub fn refuse(mut self, exposure: Exposure) -> Self {
        self.gate.refuse(exposure);
        self
    }

    /// Turns on strict mode, which refuses every exposure, so nothing leaves
    /// this machine except through Tor and nothing reaches it except
    /// through Tor.
    ///
    /// What it takes to reach Tor is no exposure: the Tor client's
    /// connections to its relays and bridges, the datagrams by which a dnstt or
    /// snowflake bridge is reached, the lookup of a name in a bridge's line
    /// ([`Bridge::with_addr`](crate::bridge::Bridge::with_addr)), which goes as
    /// [`Config::bridge_lookup`] says, and a request for bridges,
    /// which only an automatic session makes by itself.
    ///
    /// A system socket's own pair
    /// ([`io::system_socket`](crate::io::system_socket)), which joins two
    /// ends of the process, on Windows by a connection on loopback, is no
    /// exposure, and strict mode does not refuse it.
    #[must_use]
    pub fn strict(mut self) -> Self {
        self.gate.refuse_all();
        self
    }

    /// Adds `observer` to the session's observers, which are told of every
    /// [`Event`]: how the client starts, and each exposure admitted, so the
    /// application can warn about it.
    ///
    /// Each call adds one more observer, and every event goes to all of
    /// them, in the order they were added, as
    /// [`Net::observed`](crate::Net::observed) adds observers to a
    /// handle. An observer is called on the task that caused the event, and
    /// must not block. If it panics, the panic is contained, and the other
    /// observers are still told.
    #[must_use]
    pub fn on_event(mut self, observer: impl Fn(&Event) + Send + Sync + 'static) -> Self {
        self.observer = Some(match &self.observer {
            Some(earlier) => earlier.then(observer),
            None => crate::session::Observer::new(observer),
        });
        self
    }

    /// Sets what is kept between runs.
    #[must_use]
    pub fn keep(mut self, keep: Keep) -> Self {
        self.keep = keep;
        self
    }

    /// Keeps the state in `folder` instead of the user's cache folder.
    ///
    /// The state and the onion keys kept with it go in a folder named after
    /// the application inside `folder`, as they would in the cache folder,
    /// and a session on a private network keeps its own beside it. Name a
    /// folder where the system has no cache folder the crate knows, or
    /// none it may write to, such as a container's or a serverless host's,
    /// or a folder the host gives the application, such as Android's
    /// `getNoBackupFilesDir()`. The folder is created if it is missing, and
    /// the application's folder inside it must belong to the user alone, as
    /// in the cache folder. [`purge_in`](crate::purge_in) removes what is
    /// kept there.
    ///
    /// On Windows the crate reads no permissions: it creates the
    /// application's folder with those it inherits from `folder`, and does
    /// not check who else may enter it. Name a folder that only the user,
    /// the system and its administrators may enter, as in the user's
    /// profile.
    ///
    /// The path must be absolute, and on Windows a path on a drive, for the
    /// same reasons as [`Config::hosts_file`]'s: a relative path would name
    /// a different folder depending on where the process runs, and a folder
    /// on another machine would be reached over the network, outside Tor.
    /// With any other path [`Session::new`](crate::Session::new) fails, and
    /// says why.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::Config;
    ///
    /// // On a host where only /tmp may be written.
    /// let config = Config::new("myapp").state_folder("/tmp/state");
    /// # let _ = config;
    /// ```
    #[must_use]
    pub fn state_folder(mut self, folder: impl Into<std::path::PathBuf>) -> Self {
        self.state_folder = Some(folder.into());
        self
    }

    /// Names the folder the session's working folder is made in, in place
    /// of the place the crate chooses: memory where the system offers it,
    /// such as Linux's runtime folder or `/dev/shm`, and otherwise the
    /// system's temporary folder. A host that gives the application a
    /// folder for such files names it here, such as iOS's `tmp` or
    /// Android's `getCacheDir()`.
    ///
    /// The folder must exist already: it is not created, and the session
    /// fails as its client starts if it is missing. The working folder is
    /// made inside it, only the user may enter it, and it is removed when
    /// the session ends, as always. The working folders that runs which
    /// ended without removing theirs left are looked for in this folder
    /// alone, not in the places the crate would choose: those left in
    /// another folder, as before the application named this one, stay
    /// until a run looks there again. On Windows the crate reads no
    /// permissions, so the working folder has those it inherits from this
    /// one: name a folder that only the user, the system and its
    /// administrators may enter.
    ///
    /// The path must be absolute, and on Windows a path on a drive, as
    /// [`Config::state_folder`]'s must. With any other path
    /// [`Session::new`](crate::Session::new) fails, and says why.
    #[must_use]
    pub fn working_folder(mut self, folder: impl Into<std::path::PathBuf>) -> Self {
        self.working_folder = Some(folder.into());
        self
    }

    /// Gives the identity the kept state and onion keys are sealed for, in
    /// place of the one the crate detects.
    ///
    /// The crate detects one from every source the system offers: the
    /// user's name, the owner of the state's folder, and whatever
    /// identifies the machine, such as systemd's `machine-id`, the
    /// hardware's UUID on macOS or the identifier Windows makes when it is
    /// installed. Sources that do not answer are left out. On iOS and
    /// Android no source of the machine's identity can be read, so a state
    /// is kept only for the application, the user's name in the
    /// environment, if any, and the owner of the app's folder. Nothing
    /// then ties it to the device, and whether a copy opens on another
    /// depends on what the system there assigns: Android gives each
    /// installation of an app a user of its own, which can differ from
    /// device to device.
    ///
    /// `identity` replaces all of that. It is hashed into the key with the
    /// application's name, never used as it is, kept or shown. It may be a
    /// public identifier, such as iOS's `identifierForVendor`, but a secret
    /// is better: 32 random bytes the application makes once and keeps on
    /// this device only, in the Keychain on iOS, or on Android in a file
    /// encrypted under a key of the Android Keystore, which never gives its
    /// own keys out. Then a copy of the state opens nowhere else, and no
    /// one who knows an identifier can derive the key; if the secret is
    /// lost, as when the Keystore's key is, what was kept for it cannot be
    /// opened again. It must be 16 bytes to 1 KiB; with any other length
    /// [`Session::new`](crate::Session::new) fails.
    ///
    /// The crate clears its own copies of `identity` from memory once the
    /// last configuration and session that hold it are dropped. A copy the
    /// application keeps is the application's to clear.
    ///
    /// The key then depends on `identity` and the application's name
    /// alone, so the same two open the kept onion keys on any run and any
    /// machine, wherever the state's folder is found; and the Tor state too,
    /// until it expires, about a month after a run last kept it. Whoever
    /// has the folder and the identity can open it, which is why a secret
    /// in a key store is better than an identifier. A state kept for
    /// another identity does not open: it is discarded, with
    /// [`Event::StateDiscarded`](crate::Event::StateDiscarded), and kept
    /// onion keys sealed for it cannot be read.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::Config;
    ///
    /// let secret: Vec<u8> = vec![7; 32]; // from the platform's key store
    /// let config = Config::new("myapp").identity(secret);
    /// # let _ = config;
    /// ```
    #[must_use]
    pub fn identity(mut self, identity: impl Into<Vec<u8>>) -> Self {
        self.identity = Some(Given::new(identity.into()));
        self
    }

    /// Makes the session start no program: the machine is identified only
    /// through the system's own interfaces and files, and a
    /// [`Config::transport`], which is a program, is a mistake in the
    /// configuration. A transport built in works as in any session.
    /// For a host that forbids starting programs, such as the App Sandbox
    /// on macOS. On iOS, tvOS, watchOS and visionOS every session is
    /// sandboxed.
    #[must_use]
    pub fn sandboxed(mut self) -> Self {
        self.sandboxed = true;
        self
    }

    /// Returns whether the session starts no program: when asked, and on
    /// every system that allows none.
    pub(crate) fn is_sandboxed(&self) -> bool {
        self.sandboxed
            || cfg!(any(
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos"
            ))
    }

    /// Returns what the state is sealed for: the identity given, or the
    /// detected one.
    pub(crate) fn basis(&self) -> crate::state::Basis {
        match &self.identity {
            Some(given) => crate::state::Basis::Given(given.clone()),
            None => crate::state::Basis::Detected {
                sandboxed: self.is_sandboxed(),
            },
        }
    }

    /// Adds the client key for an onion service that requires client
    /// authorization. If two keys are added for one service, the last is
    /// used. Keys are held in memory only.
    #[must_use]
    pub fn client_key(self, key: ClientKey) -> Self {
        self.client_keys(std::iter::once(key))
    }

    /// Adds each of `keys`, as [`Config::client_key`] does: for example,
    /// those that [`ClientKey::read_dir`] read from a `ClientOnionAuthDir`.
    #[must_use]
    pub fn client_keys(mut self, keys: impl IntoIterator<Item = ClientKey>) -> Self {
        if bounded_extend(&mut self.client_keys, keys, MOST_CLIENT_KEYS) {
            self.names.fail("more than 1024 client keys are given");
        }
        self
    }
}

/// An identity the application gives, cleared from memory when the last
/// configuration and session that hold it are dropped.
#[derive(Clone)]
pub(crate) struct Given(Arc<Secret>);

/// The bytes of a [`Given`] identity.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl Given {
    /// The shortest identity accepted, in bytes.
    pub(crate) const SHORTEST: usize = 16;
    /// The longest identity accepted, in bytes.
    pub(crate) const LONGEST: usize = 1024;

    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Secret(bytes)))
    }
}

impl AsRef<[u8]> for Given {
    fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

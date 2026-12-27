//! How a session reaches the Tor network: directly, through the bridges it
//! is given, or by whatever way works.

use crate::bridge::Bridge;

/// How a session reaches the Tor network, given to
/// [`Config::reach`](crate::Config::reach).
///
/// The ways each one tries, in order:
///
/// | | 1st | 2nd | 3rd | 4th |
/// |---|---|---|---|---|
/// | [`Reach::direct()`](Reach::direct) | the relays | | | |
/// | [`Reach::bridges([…])`](Reach::bridges) | the bridges | | | |
/// | [`Reach::automatic()`](Reach::automatic) | the relays | kept | fetched | |
/// | [`Reach::automatic().prefer([…])`](Automatic::prefer) | the bridges | the relays | kept | fetched |
/// | [`Reach::automatic().never_direct()`](Automatic::never_direct) | kept | fetched | | |
/// | [`Reach::automatic().never_direct().prefer([…])`](Automatic::never_direct) | the bridges | kept | fetched | |
///
/// "The relays" are those the Tor network's directory lists, reached without
/// a bridge: [`Way::Relays`]. "The bridges" are those given:
/// [`Way::Bridges`]. "Fetched" are bridges the Tor Project is asked for
/// ([`Way::Fetched`]), and "kept" are those it gave an earlier time
/// ([`Way::Kept`]).
///
/// - **The Tor Project is asked only when nothing else works**: every way
///   before it has been tried and failed, on a machine that has a network
///   and a clock that is right. It is asked once in a start, and how often to
///   start is the application's to decide, but a program gets 10 answers, and
///   one more every five minutes, for all its sessions together. Beyond that,
///   a start goes on with the bridges it was given before. The bridges are
///   tried a few at a time until one works, those of the transports built in
///   first.
///   `without_fetching` rules it out, as does a session that refuses the
///   lookup of the service's name
///   ([`Config::without_bridge_lookup`](crate::Config::without_bridge_lookup)).
///   It needs the feature `fetch-bridges`, which is on by default.
/// - **The bridges given are one way**, not several. The Tor client chooses
///   among them, and goes to another when one fails.
/// - **An automatic session begins with the way that worked last**, if it
///   keeps its state ([`Keep`](crate::Keep)) and is given the same bridges
///   as then, and goes on in the order of the table.
/// - **A way that gets nowhere for 30 seconds is left**, and so is one that
///   has not reached the Tor network after five minutes.
/// - **When every way has failed, so does the start**, and the connection it
///   was made for, with
///   [`ErrorKind::TorUnreachable`](crate::ErrorKind::TorUnreachable) and
///   what is wrong in its message. Once a missing network shows, it fails
///   without trying the ways left, since every way needs one. The next call
///   begins again with the first way: when to make it is the application's
///   to decide.
/// - **A start that is cut short**, as by a timeout around it, is gone on
///   with by the next, on the way it was at. Give each at least ten seconds:
///   shorter ones, made far apart, never get beyond the first way.
/// - **A way that fails in a running session is tried on**, and
///   [`Event::Offline`](crate::Event::Offline) reports it. An automatic
///   session with another way leaves it after three minutes, unless the
///   machine has no network at the time, and goes on as a start does:
///   every stream ends, and listeners on onion addresses go on, as with
///   [`Session::set_reach`](crate::Session::set_reach), which changes the
///   way at any time.
///
/// Except for the automatic ways, a session is ready once it can build
/// circuits, which with a kept state can be before it has connected to any
/// relay. An automatic one is ready once it has connected.
///
/// [`Event::Trying`](crate::Event::Trying) and
/// [`Event::NotReached`](crate::Event::NotReached) say how it goes, and
/// [`Session::way`](crate::Session::way) which way is in use.
///
/// # Direct connections
///
/// A session that never uses the relays makes that a promise: its own
/// connections to the Tor network go to its bridges alone, and any other is
/// refused as it is about to be made. A pluggable transport that is a
/// program makes its own connections, which nothing here sees, and may go on
/// after its bridges were left
/// ([`Transport`](crate::bridge::Transport)). A bridge given to
/// [`Session::check_bridge`](crate::Session::check_bridge) is connected to
/// whether or not it is one of the session's.
///
/// Where it is dangerous to be seen to reach for Tor, even a failed try of
/// the relays shows it. No default can know that: an application whose users
/// may be in such a place asks them before the first start, and uses
/// [`Reach::bridges`] or [`Automatic::never_direct`].
///
/// # Examples
///
/// ```
/// use underneath::bridge::Bridge;
/// use underneath::{Config, Reach};
///
/// let bridge: Bridge = "192.0.2.7:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413".parse()?;
///
/// // This bridge if it works, and the relays if it does not.
/// let config = Config::new("myapp").reach(Reach::automatic().prefer([bridge.clone()]));
///
/// // This bridge or nothing.
/// let config = Config::new("myapp").reach(Reach::bridges([bridge]));
/// # let _ = config;
/// # Ok::<(), underneath::bridge::BridgeError>(())
/// ```
#[derive(Clone)]
pub struct Reach {
    pub(crate) mode: Mode,
    pub(crate) bridges: Vec<Bridge>,
    /// Whether more bridges were given than a session takes.
    pub(crate) too_many: bool,
    /// What an automatic session asks the Tor Project for, if it may.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) request: Option<crate::fetch::Request>,
}

/// What a session may try.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The relays alone.
    #[default]
    Direct,
    /// The bridges given alone.
    Bridges,
    /// Every way there is, but the relays if they are ruled out.
    Automatic { never_direct: bool },
}

/// The most bridges a session takes.
pub(crate) const MOST_BRIDGES: usize = 256;

impl Reach {
    /// Reaches the Tor network by the relays its directory lists, and by no
    /// bridge. This is the default.
    #[must_use]
    pub fn direct() -> Self {
        Self::new(Mode::Direct)
    }

    /// Reaches the Tor network through `bridges` alone. If none of them
    /// works, neither does the session: nothing else is tried.
    ///
    /// With no bridges, [`Session::new`](crate::Session::new) fails.
    #[must_use]
    pub fn bridges(bridges: impl IntoIterator<Item = Bridge>) -> Self {
        let mut reach = Self::new(Mode::Bridges);
        reach.add(bridges);
        reach
    }

    /// Reaches the Tor network by whatever way works, trying each in turn.
    #[must_use]
    pub fn automatic() -> Automatic {
        Automatic(Self::new(Mode::Automatic {
            never_direct: false,
        }))
    }

    fn new(mode: Mode) -> Self {
        Self {
            mode,
            bridges: Vec::new(),
            too_many: false,
            #[cfg(feature = "fetch-bridges")]
            request: matches!(mode, Mode::Automatic { .. }).then(Default::default),
        }
    }

    /// Returns the ways this may use, in the order they are tried, given
    /// whether there are bridges `kept` from the Tor Project, and whether it
    /// may be asked for some now.
    pub(crate) fn ways(&self, kept: bool, fetch: bool) -> Vec<Way> {
        self.mode.ways(!self.bridges.is_empty(), kept, fetch)
    }

    /// Returns whether a session of `config` can ever have a way.
    pub(crate) fn has_a_way(&self, config: &crate::Config) -> bool {
        !self.ways(false, self.fetches(config)).is_empty()
    }

    /// Returns whether this allows `way` with `bridges`, the ones it goes
    /// by if it goes by any.
    pub(crate) fn allows(&self, way: Way, bridges: &[Bridge], config: &crate::Config) -> bool {
        let fetches = self.fetches(config);
        self.ways(self.keeps(), fetches).contains(&way)
            && match way {
                Way::Relays => true,
                Way::Bridges => self.bridges == bridges,
                Way::Kept | Way::Fetched => bridges.iter().all(|bridge| self.takes(bridge)),
            }
    }

    /// Returns whether bridges the Tor Project gave an earlier time are used.
    pub(crate) fn keeps(&self) -> bool {
        #[cfg(feature = "fetch-bridges")]
        return self.request.is_some();
        #[cfg(not(feature = "fetch-bridges"))]
        {
            let _ = self;
            false
        }
    }

    /// Returns whether a session of `config` asks the Tor Project for
    /// bridges when nothing else works.
    pub(crate) fn fetches(&self, config: &crate::Config) -> bool {
        #[cfg(feature = "fetch-bridges")]
        return self.request(config).is_some();
        #[cfg(not(feature = "fetch-bridges"))]
        {
            let _ = (self, config);
            false
        }
    }

    /// Returns what a session of `config` asks the Tor Project for, unless it
    /// may not or cannot.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn request(&self, config: &crate::Config) -> Option<crate::fetch::Request> {
        let mut request = self.request.clone()?;
        if self.mode == (Mode::Automatic { never_direct: true }) {
            request = request.never_direct();
        }
        config.check_request(&request).ok().map(|()| request)
    }

    /// Fails if the application gave a request that nobody could make.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn check_request(&self) -> Result<(), crate::Error> {
        self.request
            .as_ref()
            .map_or(Ok(()), crate::fetch::Request::check)
    }

    /// Returns whether a session takes `bridge` from the Tor Project. One
    /// without a transport is seen to lead to Tor, as a relay is.
    pub(crate) fn takes(&self, bridge: &Bridge) -> bool {
        bridge.transport().is_some() || self.mode != (Mode::Automatic { never_direct: true })
    }

    fn add(&mut self, bridges: impl IntoIterator<Item = Bridge>) {
        self.too_many |= crate::config::bounded_extend(&mut self.bridges, bridges, MOST_BRIDGES);
    }
}

impl Default for Reach {
    /// Returns [`Reach::direct`].
    fn default() -> Self {
        Self::direct()
    }
}

impl std::fmt::Debug for Reach {
    /// Shows how many bridges there are, and none of them.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reach")
            .field("mode", &self.mode)
            .field("bridges", &self.bridges.len())
            .finish_non_exhaustive()
    }
}

/// A [`Reach`] that tries each way in turn, from [`Reach::automatic`].
#[derive(Clone, Debug)]
pub struct Automatic(Reach);

impl Automatic {
    /// Tries `bridges`, along with those given before, ahead of the relays.
    ///
    /// The one exception is a session that keeps its state, was given the
    /// same bridges and last reached the Tor network by the relays: it
    /// begins with those. [`never_direct`](Automatic::never_direct) rules
    /// them out.
    #[must_use]
    pub fn prefer(mut self, bridges: impl IntoIterator<Item = Bridge>) -> Self {
        self.0.add(bridges);
        self
    }

    /// Never connects to a relay the directory lists, only to bridges.
    ///
    /// The Tor Project is then asked for bridges through meek alone, since a
    /// connection to its service shows whoever watches that the user looks
    /// for Tor. Without bridges to prefer, and without a request that has a
    /// meek bridge to go through, [`Session::new`](crate::Session::new)
    /// fails.
    #[must_use]
    pub fn never_direct(mut self) -> Self {
        self.0.mode = Mode::Automatic { never_direct: true };
        self
    }

    /// Asks the Tor Project for bridges as `request` says, where nothing else
    /// works: for a country the user names, at an address the application
    /// gives, or through meek.
    #[cfg(feature = "fetch-bridges")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
    #[must_use]
    pub fn fetch_with(mut self, request: crate::bridge::Request) -> Self {
        self.0.request = Some(request);
        self
    }

    /// Never asks the Tor Project for bridges, and uses none it gave before.
    #[cfg(feature = "fetch-bridges")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
    #[must_use]
    pub fn without_fetching(mut self) -> Self {
        self.0.request = None;
        self
    }
}

impl From<Automatic> for Reach {
    fn from(automatic: Automatic) -> Self {
        automatic.0
    }
}

/// A way to the Tor network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Way {
    /// The relays the Tor network's directory lists, without a bridge.
    Relays,
    /// The bridges the session is given.
    Bridges,
    /// Bridges that the Tor Project gave an earlier time, kept in the
    /// session's state.
    Kept,
    /// Bridges that the Tor Project is asked for now.
    Fetched,
}

impl Way {
    /// Returns whether it goes through bridges.
    pub(crate) fn is_by_bridges(self) -> bool {
        self != Self::Relays
    }
}

impl Mode {
    /// Returns the ways of this mode in the order they are tried, given
    /// whether there are any `bridges`, any `kept` from the Tor Project, and
    /// whether it may be asked to `fetch` some.
    pub(crate) fn ways(self, bridges: bool, kept: bool, fetch: bool) -> Vec<Way> {
        let direct = !matches!(self, Self::Bridges | Self::Automatic { never_direct: true });
        let automatic = matches!(self, Self::Automatic { .. });
        [
            (Way::Bridges, bridges && self != Self::Direct),
            (Way::Relays, direct),
            (Way::Kept, kept && automatic),
            (Way::Fetched, fetch && automatic),
        ]
        .into_iter()
        .filter_map(|(way, tried)| tried.then_some(way))
        .collect()
    }
}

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
/// | [`Reach::automatic().without_relays()`](Automatic::without_relays) | kept | fetched | | |
/// | [`Reach::automatic().without_relays().prefer([…])`](Automatic::without_relays) | the bridges | kept | fetched | |
/// | [`Reach::automatic().never_direct()`](Automatic::never_direct) | kept | fetched | | |
/// | [`Reach::automatic().never_direct().prefer([…])`](Automatic::never_direct) | the bridges | kept | fetched | |
///
/// | Way | [`Way`] | What it is |
/// |---|---|---|
/// | the relays | [`Way::Relays`] | Those the Tor network's directory lists, without a bridge |
/// | the bridges | [`Way::Bridges`] | Those given. They are one way: the Tor client goes from one to another by itself |
/// | kept | [`Way::Kept`] | Bridges the Tor Project gave an earlier time |
/// | fetched | [`Way::Fetched`] | Bridges the Tor Project is asked for now |
///
/// `never_direct` differs from `without_relays` in how the Tor Project is
/// asked: through meek alone, and never openly.
///
/// A way the session does not have is passed over. An automatic session that
/// keeps its state ([`Keep`](crate::Keep)) begins with the way that worked
/// last, if it is given the same bridges in the same order as then, and goes
/// on in the order of the table.
///
/// # How a start goes
///
/// | What happens | What the session does |
/// |---|---|
/// | A way gets nowhere for 30 seconds, or has not reached the Tor network after five minutes | Leaves it for the next |
/// | The machine has no network | Ends the start, since every way needs one |
/// | The machine's clock proves wrong | Tries the other ways, but asks for no bridges |
/// | A bridge the Tor Project gave answers, and no connection to Tor comes of it | Goes on by the next of them that works, on the same way |
/// | No way is left | Ends the start, and the connection it was made for, with [`ErrorKind::TorUnreachable`](crate::ErrorKind::TorUnreachable). The next call begins again with the first way |
/// | The start is cut short, as by a timeout around it | Goes on with the same way at the next call. Give each at least ten seconds: shorter ones, made far apart, never get beyond the first way. If bridges were being fetched and the next call comes five minutes later or more, it begins with the first way |
/// | The way in use fails in a running session | Tries it on, and reports [`Event::Offline`](crate::Event::Offline). An automatic session with another way, or another of the bridges the Tor Project gave, leaves it after three minutes, unless the machine has no network, and goes on as after [`Session::set_reach`](crate::Session::set_reach) |
///
/// # When the Tor Project is asked for bridges
///
/// When the application calls `Session::fetch_bridges`, and by an automatic
/// session: once in a start, when every way before has been tried and failed,
/// and once more for its defaults if it has nothing for the country. The
/// bridges it gives are tried a few at a time until one works, in the order
/// `Session::fetch_bridges` returns them in. A program gets 10
/// answers, and one more every five minutes, for all its sessions together:
/// beyond that, a start goes on with the bridges it was given before.
///
/// A start never asks it with `without_fetching`, or without the feature
/// `fetch-bridges`, which is on by default. Nor does a session that refuses
/// the lookup of the service's name
/// ([`Lookup::refused`](crate::bridge::Lookup::refused)), unless it has the
/// address of the service, or a meek bridge to ask through that needs no
/// lookup.
///
/// # When the session is ready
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
    /// Every way there is, but the `relays` if they are ruled out. Whether
    /// the Tor Project may be asked for bridges `openly` is apart from that.
    Automatic { relays: bool, openly: bool },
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
    /// With no bridges, or more than 256, [`Session::new`](crate::Session::new)
    /// fails.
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
            relays: true,
            openly: true,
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
    pub(crate) fn allows(&self, way: Way, bridges: &[Bridge]) -> bool {
        // Bridges once fetched are used where those kept are.
        self.ways(self.keeps(), self.keeps()).contains(&way)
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
        let request = self.restricted(self.request.clone()?);
        config.check_request(&request).ok().map(|()| request)
    }

    /// Returns `request` made no more openly than this allows, and for no
    /// bridge it would not take.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn restricted(&self, request: crate::fetch::Request) -> crate::fetch::Request {
        match self.mode {
            Mode::Automatic { openly: false, .. } => request.never_direct(),
            Mode::Automatic { relays: false, .. } => request.with_transports_alone(),
            _ => request,
        }
    }

    /// Fails if the application gave a request that nobody could make, or
    /// that is made on a private network alone, and `config` is for none.
    #[cfg(feature = "fetch-bridges")]
    pub(crate) fn check_request(&self, config: &crate::Config) -> Result<(), crate::Error> {
        let Some(request) = &self.request else {
            return Ok(());
        };
        request.check()?;
        #[cfg(feature = "private-network")]
        config.check_service(request)?;
        #[cfg(not(feature = "private-network"))]
        let _ = config;
        Ok(())
    }

    /// Returns whether a session takes `bridge` from the Tor Project. One
    /// without a transport is seen to lead to Tor, as a relay is.
    pub(crate) fn takes(&self, bridge: &Bridge) -> bool {
        bridge.transport().is_some() || !matches!(self.mode, Mode::Automatic { relays: false, .. })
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
    /// The exception is a session that keeps its state and was given the same
    /// bridges in the same order: it begins with the way that worked last,
    /// which can be the relays, or bridges the Tor Project gave.
    /// [`without_relays`](Automatic::without_relays) and
    /// [`never_direct`](Automatic::never_direct) rule out the relays.
    ///
    /// [`Session::new`](crate::Session::new) fails with more than 256 bridges
    /// in all.
    #[must_use]
    pub fn prefer(mut self, bridges: impl IntoIterator<Item = Bridge>) -> Self {
        self.0.add(bridges);
        self
    }

    /// Never connects to a relay the directory lists, only to bridges, and
    /// asks the Tor Project for some if none it has works.
    ///
    /// Use it for a user who wants a bridge and has none. The request can be
    /// made openly, so whoever watches the network can see that the user asks
    /// for bridges, though not which ones they are given. Where that is
    /// dangerous, use [`never_direct`](Automatic::never_direct), which holds
    /// if both are called.
    ///
    /// Bridges without a transport are neither asked for nor taken from the
    /// Tor Project, since a connection to one can be recognized as Tor's.
    /// Without bridges to prefer, and where the Tor Project cannot be asked,
    /// [`Session::new`](crate::Session::new) fails.
    #[must_use]
    pub fn without_relays(mut self) -> Self {
        if let Mode::Automatic { relays, .. } = &mut self.0.mode {
            *relays = false;
        }
        self
    }

    /// Never connects to a relay the directory lists, only to bridges, and
    /// never asks for bridges openly.
    ///
    /// The Tor Project is then asked for bridges through meek alone, since a
    /// connection to its service shows whoever watches that the user looks
    /// for Tor. That holds for `Session::fetch_bridges` as well. Bridges
    /// without a transport are neither asked for nor taken from the Tor
    /// Project, since a connection to one can be recognized as Tor's.
    ///
    /// Without bridges to prefer, and without a request that has a
    /// meek bridge to go through, [`Session::new`](crate::Session::new)
    /// fails.
    #[must_use]
    pub fn never_direct(mut self) -> Self {
        self.0.mode = Mode::Automatic {
            relays: false,
            openly: false,
        };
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
        let direct = !matches!(self, Self::Bridges | Self::Automatic { relays: false, .. });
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

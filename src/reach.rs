//! How a session reaches the Tor network: directly, through the bridges it
//! is given, or by whatever way works.

use crate::bridge::Bridge;

/// How a session reaches the Tor network, given to
/// [`Config::reach`](crate::Config::reach).
///
/// The ways each one tries, in order:
///
/// | | 1st | 2nd |
/// |---|---|---|
/// | [`Reach::direct()`](Reach::direct) | the relays | |
/// | [`Reach::bridges([…])`](Reach::bridges) | the bridges | |
/// | [`Reach::automatic()`](Reach::automatic) | the relays | |
/// | [`Reach::automatic().prefer([…])`](Automatic::prefer) | the bridges | the relays |
/// | [`Reach::automatic().never_direct().prefer([…])`](Automatic::never_direct) | the bridges | |
///
/// "The relays" are those the Tor network's directory lists, reached without
/// a bridge: [`Way::Relays`]. "The bridges" are those given:
/// [`Way::Bridges`].
///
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
        }
    }

    /// Returns the ways this may use, in the order they are tried.
    pub(crate) fn ways(&self) -> Vec<Way> {
        self.mode.ways(!self.bridges.is_empty())
    }

    /// Returns whether this allows `way` with `bridges`, the ones it goes
    /// by if it goes by any.
    pub(crate) fn allows(&self, way: Way, bridges: &[Bridge]) -> bool {
        self.ways().contains(&way) && (way != Way::Bridges || self.bridges == bridges)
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
    /// Without bridges, [`Session::new`](crate::Session::new) fails.
    #[must_use]
    pub fn never_direct(mut self) -> Self {
        self.0.mode = Mode::Automatic { never_direct: true };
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
}

impl Mode {
    /// Returns the ways of this mode in the order they are tried, given
    /// whether there are any bridges.
    pub(crate) fn ways(self, bridges: bool) -> Vec<Way> {
        let direct = !matches!(self, Self::Bridges | Self::Automatic { never_direct: true });
        [
            (Way::Bridges, bridges && self != Self::Direct),
            (Way::Relays, direct),
        ]
        .into_iter()
        .filter_map(|(way, tried)| tried.then_some(way))
        .collect()
    }
}

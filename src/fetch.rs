//! Bridges asked for from the Tor Project.
//!
//! The Tor Project gives bridges to those who cannot reach its network
//! without one, by a web service called Moat. A session asks it over a
//! connection of its own outside Tor, as it connects to a relay. What comes
//! back is outside data: its length is bounded before it is read, and each
//! line in it is judged as one a user types in.
//!
//! The program has one list of the bridges it was given, and an application
//! gets that list for as long as it is fresh, whichever session asked and
//! whatever for. Only an automatic session that has nothing else left asks
//! before that. So no program on Underneath is a tool for collecting bridges.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde_json::Value;
use underneath_transports::Service;

use crate::bridge::Bridge;
use crate::direct::ConnectRelay;
use crate::error::Error;
use crate::reach::MOST_BRIDGES;
use crate::session::{Tried, Tries};

/// Where the service is.
const SERVICE: &str = "https://bridges.torproject.org/moat/circumvention/";

/// How long one request may take, from the lookup of the service's name to
/// the end of its answer.
const ASKING: Duration = Duration::from_secs(30);

/// The most bytes of an answer. The longest known has a few thousand.
pub(crate) const LONGEST_ANSWER: usize = 64 * 1024;

/// How many answered requests the program may make at once, and how long until
/// it may make one more.
///
/// A start asks once or twice, and one that fails takes a minute or so: no
/// user comes near this, and whoever collects bridges does.
const AT_ONCE: u32 = 10;
const ONE_MORE: Duration = Duration::from_mins(5);

/// What the program has left to ask the Tor Project, whichever of its sessions
/// asks. It hinders nobody who writes a client of their own, but keeps this one
/// from being the easy way to collect bridges.
static ALLOWANCE: Mutex<Allowance> = Mutex::new(Allowance {
    spent: 0,
    since: None,
});

/// How many requests were answered, less one for each [`ONE_MORE`] since.
struct Allowance {
    spent: u32,
    /// When the time to the next one given back began, if any is spent.
    since: Option<Instant>,
}

impl Allowance {
    /// Takes one request at `now`, and returns whether there was one.
    fn take(&mut self, now: Instant) -> bool {
        if let Some(since) = self.since {
            let passed = now.saturating_duration_since(since);
            let back = u32::try_from(passed.as_secs() / ONE_MORE.as_secs()).unwrap_or(u32::MAX);
            self.spent = self.spent.saturating_sub(back);
            self.since = since.checked_add(ONE_MORE.saturating_mul(back));
        }
        if self.spent == 0 {
            self.since = Some(now);
        }
        let any = self.spent < AT_ONCE;
        self.spent += u32::from(any);
        any
    }

    /// Gives back a request that was not answered.
    fn give_back(&mut self) {
        self.spent = self.spent.saturating_sub(1);
    }
}

/// One request taken from an allowance, given back when dropped unless it was
/// answered.
struct Taken<'a> {
    from: &'a Mutex<Allowance>,
    answered: bool,
}

impl<'a> Taken<'a> {
    fn new(from: &'a Mutex<Allowance>) -> Option<Self> {
        let any = crate::locked(from).take(Instant::now());
        // Made only if there was one, since dropping it gives one back.
        any.then(|| Self {
            from,
            answered: false,
        })
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if !self.answered {
            crate::locked(self.from).give_back();
        }
    }
}

/// For how long the application is given the list the program has. The service
/// gives a network the same bridges for longer than this.
const FRESH_FOR: Duration = Duration::from_hours(1);

/// The bridges the program was given last.
static LIST: Mutex<Option<List>> = Mutex::new(None);

/// Held while an application's call asks, so that another one made meanwhile
/// waits for the list in place of asking too. It holds what the last came to,
/// for the calls that waited for it. Only a task of the crate's own takes it,
/// so that a call nobody polls keeps no other waiting.
static ONE_CALL: tokio::sync::Mutex<Option<Call>> = tokio::sync::Mutex::const_new(None);

/// A task that ends with the wait for it.
struct WhileAwaited<T>(tokio::task::JoinHandle<T>);

impl<T> Future for WhileAwaited<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl<T> Drop for WhileAwaited<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A call that has asked.
struct Call {
    request: Request,
    transports: Vec<String>,
    ended: Instant,
    came_to: Result<Vec<Bridge>, NotFetched>,
}

impl Call {
    /// Returns what the call came to, if one that `began` before it ended
    /// asked for the same.
    fn shared(
        &self,
        request: &Request,
        transports: &[&str],
        began: Instant,
    ) -> Option<Result<Vec<Bridge>, NotFetched>> {
        let same = self.request == *request && self.transports == transports;
        (same && began < self.ended).then(|| self.came_to.clone())
    }
}

/// Bridges that were given, by which service and when.
struct List {
    /// Another service than the Tor Project's, as in [`Request`].
    service: Option<(String, Vec<u8>)>,
    given: Instant,
    bridges: Vec<Bridge>,
}

impl List {
    /// Returns the bridges, if `service` gave them and they are fresh at
    /// `now`.
    fn fresh(&self, service: Option<&(String, Vec<u8>)>, now: Instant) -> Option<Vec<Bridge>> {
        let fresh = now.saturating_duration_since(self.given) < FRESH_FOR;
        fresh.then(|| self.of(service))?
    }

    /// Returns the bridges, if `service` gave them.
    fn of(&self, service: Option<&(String, Vec<u8>)>) -> Option<Vec<Bridge>> {
        (self.service.as_ref() == service).then(|| self.bridges.clone())
    }
}

/// What to ask the Tor Project for, given to
/// [`Session::fetch_bridges`](crate::Session::fetch_bridges) or to
/// [`Automatic::fetch_with`](crate::Automatic::fetch_with).
///
/// By default the service is asked for what works in the country the request
/// comes from, which it finds from the address it sees. It is asked for
/// bridges of every transport the session has, those built in and those of
/// its programs, and for bridges without one.
///
/// # Examples
///
/// ```
/// use underneath::bridge::Request;
///
/// // The user says where they are.
/// let request = Request::new().country("de");
/// # let _ = request;
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Request {
    country: Option<String>,
    defaults: bool,
    at: Option<SocketAddr>,
    meek: Vec<Bridge>,
    too_many: bool,
    asked: Asked,
    /// Another service than the Tor Project's, with the certificate of the
    /// authority that vouches for it.
    #[cfg(feature = "private-network")]
    service: Option<(String, Vec<u8>)>,
}

/// How the service is asked, from the least strict to the strictest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Asked {
    /// Openly, for bridges of every kind.
    #[default]
    ForAll,
    /// Openly, for no bridge without a transport.
    ForTransports,
    /// Through meek alone, and for no bridge without a transport.
    ThroughMeek,
}

impl Request {
    /// Returns a request for what works where the request comes from.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks for what works in `country`, a code of two letters as ISO 3166-1
    /// has it, such as `de`.
    ///
    /// Use it when the user says where they are: the service cannot always
    /// find it, and finds the wrong one behind a VPN. Any other text fails
    /// with [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig)
    /// when the request is used.
    #[must_use]
    pub fn country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// Asks for what the service gives where it has no advice for the
    /// country, or does not know which one it is.
    #[must_use]
    pub fn defaults(mut self) -> Self {
        self.defaults = true;
        self
    }

    /// Connects to the service at `addr`, and looks nothing up.
    ///
    /// Otherwise the service's name, `bridges.torproject.org`, is looked up
    /// outside Tor, as
    /// [`Config::bridge_lookup`](crate::Config::bridge_lookup) says. The service is known by its certificate in both cases.
    #[must_use]
    pub fn at(mut self, addr: SocketAddr) -> Self {
        self.at = Some(addr);
        self
    }

    /// Asks through `bridge`, a meek bridge that leads to the service in
    /// place of a relay, and openly only if that fails.
    ///
    /// Call it again for each further one, at most 256: they are gone through
    /// in the order given, so that one that no longer works, or is blocked,
    /// costs some time and no more. More fail with
    /// [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig) when the
    /// request is used.
    ///
    /// Whoever watches the network then sees a connection to the website the
    /// line gives as `front`. The request is encrypted for the service
    /// inside it. Such a line begins with `meek_lite` and needs the feature
    /// `meek`. The crate has none: they belong to whoever pays for them, and
    /// change. The line's fingerprint is that of no relay here, and is not
    /// looked at.
    #[must_use]
    pub fn by_meek(mut self, bridge: Bridge) -> Self {
        if self.meek.len() < MOST_BRIDGES {
            self.meek.push(bridge);
        } else {
            self.too_many = true;
        }
        self
    }

    /// Never asks openly, only as [`Request::by_meek`] says.
    ///
    /// A connection to the service shows whoever watches the network that
    /// the user looks for a bridge. Neither are bridges without a transport
    /// asked for then, since a connection to one can be recognized as Tor's.
    #[must_use]
    pub fn never_direct(mut self) -> Self {
        self.asked = Asked::ThroughMeek;
        self
    }

    /// Asks for no bridge without a transport, and takes none.
    pub(crate) fn with_transports_alone(mut self) -> Self {
        self.asked = self.asked.max(Asked::ForTransports);
        self
    }

    /// Asks the service at `url` in place of the Tor Project's, for a
    /// private network. `authority` is the certificate, in DER, of the
    /// authority that vouches for it. A session on no private network fails
    /// with [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig).
    #[cfg(feature = "private-network")]
    #[cfg_attr(docsrs, doc(cfg(feature = "private-network")))]
    #[must_use]
    pub fn service(mut self, url: impl Into<String>, authority: impl Into<Vec<u8>>) -> Self {
        self.service = Some((url.into(), authority.into()));
        self
    }

    /// Returns whether the request is made to another service than the Tor
    /// Project's.
    #[cfg(feature = "private-network")]
    pub(crate) fn is_of_a_private_network(&self) -> bool {
        self.service.is_some()
    }

    /// Fails if nobody could make the request.
    pub(crate) fn check(&self) -> Result<(), Error> {
        if let Some(country) = &self.country
            && !(country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_alphabetic()))
        {
            return Err(Error::invalid_config(
                "the country to ask for bridges in is not a code of two letters",
            ));
        }
        if let Some(at) = self.at
            && (at.port() == 0 || !crate::net::zone::is_destination(at.ip()))
        {
            return Err(Error::invalid_config(
                "the address of the service that gives bridges is none to connect to",
            ));
        }
        #[cfg(feature = "private-network")]
        if let Some((url, _)) = &self.service
            && Service::new(url).is_some_and(|service| {
                let host = service.server().0.trim_end_matches('.');
                SERVICE.contains(&format!("/{}/", host.to_ascii_lowercase()))
            })
        {
            return Err(Error::invalid_config(
                "the service of a private network is the Tor Project's own",
            ));
        }
        if self.too_many {
            return Err(Error::invalid_config(
                "there are more than 256 bridges to ask for bridges through",
            ));
        }
        if self
            .meek
            .iter()
            .any(|bridge| crate::arti::by_meek(bridge).is_none())
        {
            return Err(Error::invalid_config(
                "the bridge to ask for bridges through is not one the meek built in can use",
            ));
        }
        self.reached(self.defaults).map(|_| ())
    }

    /// Fails if a session that looks a server's name up as `lookup` says has
    /// no way to the service.
    pub(crate) fn check_lookup(&self, lookup: bool) -> Result<(), Error> {
        let usable = |bridge| crate::arti::by_meek(bridge).is_some_and(|name| lookup || !name);
        if self.meek.iter().any(usable) {
            return Ok(());
        }
        if self.asked == Asked::ThroughMeek {
            return Err(Error::invalid_config(
                "a request for bridges that is never made openly has no meek bridge to go through",
            ));
        }
        if !lookup && self.at.is_none() {
            return Err(Error::invalid_config(
                "asking for bridges needs the lookup of the service's name, which the session \
                 refuses: give its address with Request::at",
            ));
        }
        Ok(())
    }

    /// Returns the service that is asked, unless it is the Tor Project's own.
    #[cfg_attr(
        not(feature = "private-network"),
        expect(
            clippy::unused_self,
            reason = "another service is asked on a private network"
        )
    )]
    fn other_service(&self) -> Option<&(String, Vec<u8>)> {
        #[cfg(feature = "private-network")]
        return self.service.as_ref();
        #[cfg(not(feature = "private-network"))]
        None
    }

    /// Returns the service, for the country or by default.
    #[cfg_attr(
        not(feature = "private-network"),
        expect(
            clippy::unused_self,
            reason = "another service is asked on a private network"
        )
    )]
    fn reached(&self, defaults: bool) -> Result<Service, Error> {
        let (base, authority) = (SERVICE, None::<&[u8]>);
        #[cfg(feature = "private-network")]
        let (base, authority) = match &self.service {
            Some((url, authority)) => (url.as_str(), Some(authority.as_slice())),
            None => (base, authority),
        };
        let asked = if defaults { "defaults" } else { "settings" };
        let service = Service::new(&format!("{base}{asked}")).ok_or_else(|| {
            Error::invalid_config("the service that gives bridges has no https address")
        })?;
        Ok(match authority {
            Some(authority) => service.trusting(authority),
            None => service,
        })
    }

    /// Returns whether the request is for what the service gives by default.
    pub(crate) fn is_for_defaults(&self) -> bool {
        self.defaults
    }

    /// Fails if there is no kind of bridge to ask for in a session that has
    /// `transports`: the user would be seen to ask, for nothing.
    pub(crate) fn check_kinds(&self, transports: &[&str]) -> Result<(), Error> {
        if self.kinds(transports).is_empty() {
            return Err(Error::invalid_config(
                "the session has no transport to ask for bridges of",
            ));
        }
        Ok(())
    }

    /// Returns what the service calls the kinds of bridges to ask for, where
    /// the session has `transports`.
    fn kinds<'a>(&self, transports: &[&'a str]) -> Vec<&'a str> {
        let mut kinds = Vec::new();
        for &transport in transports {
            match transport {
                // It gives lines that begin with `meek_lite` under both.
                "meek_lite" => kinds.extend(["meek", "meek-azure"]),
                other => kinds.push(other),
            }
        }
        if self.asked == Asked::ForAll {
            kinds.push("vanilla");
        }
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    }

    /// Returns the ways to ask, in their order: through each meek bridge,
    /// which hides what is asked for, and then openly.
    fn ways(&self) -> Vec<Option<&Bridge>> {
        let openly = (self.asked < Asked::ThroughMeek).then_some(None);
        self.meek.iter().map(Some).chain(openly).collect()
    }

    /// Returns those of the bridges the program has listed that the session
    /// `takes`, while the list is fresh, and otherwise asks as
    /// [`Request::ask`] does. A list with none of them is no answer.
    pub(crate) async fn listed_or_ask(
        &self,
        transports: &[&str],
        connect: Arc<dyn ConnectRelay>,
        takes: impl Fn(&Bridge) -> bool,
    ) -> Result<Vec<Bridge>, NotFetched> {
        let usable = |mut bridges: Vec<Bridge>| {
            let any = !bridges.is_empty();
            bridges.retain(|bridge| self.wants(bridge) && takes(bridge));
            if any && bridges.is_empty() {
                Err(NotFetched::NoneForCountry)
            } else {
                Ok(bridges)
            }
        };
        let began = Instant::now();
        let transports: Vec<_> = transports.iter().map(ToString::to_string).collect();
        // When the list was given that has none for this session.
        let mut useless = None;
        loop {
            if let Some((given, bridges)) = self.listed()
                && useless != Some(given)
            {
                if let Ok(bridges) = usable(bridges) {
                    return Ok(bridges);
                }
                useless = Some(given);
            }
            let call = self
                .clone()
                .call(transports.clone(), Arc::clone(&connect), began, useless);
            let task = crate::runtime::own()
                .map_err(|_| NotFetched::Refused)?
                .spawn(call);
            if let Some(came_to) = WhileAwaited(task).await.map_err(|_| NotFetched::Refused)? {
                return came_to.and_then(usable);
            }
        }
    }

    /// Returns the program's list, while it is fresh, and when it was given.
    fn listed(&self) -> Option<(Instant, Vec<Bridge>)> {
        let list = crate::locked(&LIST);
        let list = list.as_ref()?;
        let bridges = list.fresh(self.other_service(), Instant::now())?;
        Some((list.given, bridges))
    }

    /// Waits its turn and asks, or returns what a call that `began` earlier
    /// came to if that asked for the same. Returns `None` if there is a list
    /// by then other than the `useless` one.
    async fn call(
        self,
        transports: Vec<String>,
        connect: Arc<dyn ConnectRelay>,
        began: Instant,
        useless: Option<Instant>,
    ) -> Option<Result<Vec<Bridge>, NotFetched>> {
        let transports: Vec<_> = transports.iter().map(String::as_str).collect();
        let mut last = ONE_CALL.lock().await;
        if let Some(came_to) = last
            .as_ref()
            .and_then(|call| call.shared(&self, &transports, began))
        {
            return Some(came_to);
        }
        if self
            .listed()
            .is_some_and(|(given, _)| useless != Some(given))
        {
            return None;
        }
        let came_to = self.ask(&transports, connect, &Tries::default()).await;
        *last = Some(Call {
            transports: transports.iter().map(ToString::to_string).collect(),
            request: self,
            ended: Instant::now(),
            came_to: came_to.clone(),
        });
        Some(came_to)
    }

    /// Returns whether a bridge the program was given is one that whoever
    /// makes this request wants.
    fn wants(&self, bridge: &Bridge) -> bool {
        self.asked == Asked::ForAll || bridge.transport().is_some()
    }

    /// Asks for bridges a session with `transports` can use, over connections
    /// made by `connect`, in each way that is not over in `tries`, and lists
    /// them for the program. Once its allowance is used up, returns those
    /// listed before, however old they are.
    pub(crate) async fn ask(
        &self,
        transports: &[&str],
        connect: Arc<dyn ConnectRelay>,
        tries: &Tries,
    ) -> Result<Vec<Bridge>, NotFetched> {
        let service = self
            .reached(self.defaults)
            .map_err(|_| NotFetched::Refused)?;
        let mut body = serde_json::Map::new();
        if let Some(country) = &self.country {
            body.insert("country".to_owned(), country.to_ascii_lowercase().into());
        }
        body.insert("transports".to_owned(), self.kinds(transports).into());
        let body = Value::Object(body).to_string();
        let mut taken = None;
        if self.other_service().is_none() {
            taken = Taken::new(&ALLOWANCE);
            if taken.is_none() {
                return crate::locked(&LIST)
                    .as_ref()
                    .and_then(|list| list.of(None))
                    .ok_or(NotFetched::TooOften);
            }
        }
        for meek in self.ways() {
            let way = meek.map_or(Tried::AskingOpenly, |bridge| {
                Tried::AskingThrough(bridge.clone())
            });
            if tries.is_over(&way) {
                continue;
            }
            let this = tries.begin(way);
            let asking = self.post(&service, meek, body.as_bytes(), &connect);
            let asked = crate::runtime::on_own(tokio::time::timeout(ASKING, Box::pin(asking)))
                .await
                .map_err(|_| NotFetched::Refused)?
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
            this.ended(asked.is_ok());
            if let Some(taken) = &mut taken {
                taken.answered = asked.is_ok();
            }
            match asked {
                Ok((200, answer)) => {
                    let bridges = read(&answer)?;
                    // With none, the defaults may be asked for next.
                    if !bridges.is_empty() {
                        *crate::locked(&LIST) = Some(List {
                            service: self.other_service().cloned(),
                            given: Instant::now(),
                            bridges: bridges.clone(),
                        });
                    }
                    return Ok(bridges);
                }
                // Something on the way may have answered in its place, though
                // none that has its certificate.
                Ok(_) => return Err(NotFetched::Refused),
                Err(_) => {}
            }
        }
        Err(NotFetched::Unreachable)
    }

    async fn post(
        &self,
        service: &Service,
        meek: Option<&Bridge>,
        body: &[u8],
        connect: &Arc<dyn ConnectRelay>,
    ) -> std::io::Result<(u16, Vec<u8>)> {
        if let Some(bridge) = meek {
            let stream = crate::arti::through(bridge, Arc::clone(connect)).await?;
            return service.post(stream, body, LONGEST_ANSWER).await;
        }
        let (host, port) = service.server();
        let addresses = match self.at {
            Some(at) => vec![at],
            None => connect.find_server(host, port).await?,
        };
        let stream = crate::direct::first(&**connect, &addresses, &OnceLock::new()).await?;
        service.post(stream, body, LONGEST_ANSWER).await
    }
}

impl std::fmt::Debug for Request {
    /// Shows the country and how the service is asked, and no address.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("country", &self.country)
            .field("defaults", &self.defaults)
            .field("asked", &self.asked)
            .finish_non_exhaustive()
    }
}

/// Why no bridges were fetched, in
/// [`ErrorKind::NoBridges`](crate::ErrorKind::NoBridges).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotFetched {
    /// The service was not reached. It may be blocked: ask through meek
    /// ([`Request::by_meek`]), or ask the user for a bridge.
    Unreachable,
    /// The program has asked too often, and has no bridges from before. The
    /// service was not connected to. A program gets 10 answers, and one more
    /// every five minutes.
    TooOften,
    /// The service refused the request, or answered with what is not an
    /// answer.
    Refused,
    /// The service has nothing for the country that the session can use, with
    /// the transports it has and as the request asks. [`Request::defaults`]
    /// may get some that work.
    NoneForCountry,
    /// The service does not know which country the request came from. Ask the
    /// user, and give it with [`Request::country`], or use
    /// [`Request::defaults`].
    CountryUnknown,
}

impl NotFetched {
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::Unreachable => "the service that gives bridges was not reached",
            Self::TooOften => "the program has asked for bridges too often",
            Self::Refused => "the service that gives bridges refused the request",
            Self::NoneForCountry => "there are no bridges for the country the session could use",
            Self::CountryUnknown => "the country to ask for bridges in is not known",
        }
    }

    pub(crate) fn io_kind(self) -> std::io::ErrorKind {
        match self {
            Self::Unreachable => std::io::ErrorKind::HostUnreachable,
            Self::TooOften => std::io::ErrorKind::QuotaExceeded,
            Self::Refused => std::io::ErrorKind::ConnectionRefused,
            Self::NoneForCountry | Self::CountryUnknown => std::io::ErrorKind::NotFound,
        }
    }
}

/// Reads the service's answer, and returns the bridges in the order to try
/// them in. There are none if none is needed in the country.
fn read(answer: &[u8]) -> Result<Vec<Bridge>, NotFetched> {
    let answer: Value = serde_json::from_slice(answer).map_err(|_| NotFetched::Refused)?;
    if let Some(errors) = answer.get("errors") {
        let code = errors.get(0).and_then(|error| error.get("code")?.as_u64());
        return Err(match code {
            Some(404) => NotFetched::NoneForCountry,
            Some(406) => NotFetched::CountryUnknown,
            _ => NotFetched::Refused,
        });
    }
    let settings = answer
        .get("settings")
        .and_then(Value::as_array)
        .ok_or(NotFetched::Refused)?;
    let mut lists = Vec::new();
    for setting in settings {
        let lines = setting
            .get("bridges")
            .and_then(|bridges| bridges.get("bridge_strings")?.as_array());
        let list: Vec<Bridge> = lines
            .into_iter()
            .flatten()
            .filter_map(|line| line.as_str()?.parse().ok())
            .take(MOST_BRIDGES)
            .collect();
        if !list.is_empty() {
            lists.push(list);
        }
    }
    Ok(in_turn(lists))
}

/// Returns the bridges of `lists`, one of each in turn, beginning with the
/// lists whose transport needs no program.
///
/// Each list is of one kind of bridge, and a kind that is blocked is blocked
/// as a whole, as the public ones are first: whoever goes through the first
/// few should meet every kind.
fn in_turn(mut lists: Vec<Vec<Bridge>>) -> Vec<Bridge> {
    lists.sort_by_key(|list| list.first().is_some_and(crate::session::by_program));
    let longest = lists.iter().map(Vec::len).max().unwrap_or_default();
    let mut bridges: Vec<Bridge> = Vec::new();
    for turn in 0..longest {
        for bridge in lists.iter().filter_map(|list| list.get(turn)) {
            if bridges.len() == MOST_BRIDGES {
                return bridges;
            }
            if !bridges.contains(bridge) {
                bridges.push(bridge.clone());
            }
        }
    }
    bridges
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str =
        "obfs4 192.0.2.7:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413 cert=a iat-mode=0";
    const TWO: &str = "192.0.2.8:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413";

    #[test]
    fn an_answer_is_read_whatever_else_is_in_it() {
        let answer = format!(
            r#"{{"settings": [
                {{"bridges": {{"type": "obfs4", "source": "bridgedb", "bridge_strings":
                    ["{ONE}", "obfs4 x.x.x.x:x", 7, "{ONE}"]}}}},
                {{"other": 1}},
                {{"bridges": {{"type": "", "source": "builtin", "bridge_strings": ["{TWO}"]}}}}
            ], "country": "DE"}}"#
        );
        let bridges = read(answer.as_bytes()).unwrap();
        let mut expected = [ONE, TWO].map(|line| line.parse::<Bridge>().unwrap());
        if cfg!(not(feature = "obfs4")) {
            // It needs a program, and the other needs none.
            expected.reverse();
        }
        assert_eq!(bridges, expected);
        assert_eq!(read(br#"{"settings": [], "country": "se"}"#), Ok(vec![]));
    }

    /// The kinds the session has built in come first, and no long list keeps
    /// another waiting.
    #[test]
    fn every_kind_of_bridge_has_its_turn() {
        let line = |kind: &str, last: u32| {
            let id = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
            format!("{kind} 192.0.2.{last}:443 {id} a=b")
        };
        let list = |kind: &str, lasts: std::ops::Range<u32>| {
            let lines: Vec<_> = lasts
                .map(|last| format!("{:?}", line(kind, last)))
                .collect();
            format!(
                r#"{{"bridges": {{"bridge_strings": [{}]}}}}"#,
                lines.join(",")
            )
        };
        let answer = format!(
            r#"{{"settings": [{}, {}, {}]}}"#,
            list("snowflake", 1..3),
            list("obfs4", 10..50),
            list("obfs4", 100..102),
        );
        let order: Vec<_> = read(answer.as_bytes())
            .unwrap()
            .iter()
            .map(|bridge| bridge.addr().ip().to_string())
            .map(|ip| ip.rsplit('.').next().unwrap().parse::<u32>().unwrap())
            .collect();
        #[cfg(feature = "obfs4")]
        assert_eq!(order[..8], [10, 100, 1, 11, 101, 2, 12, 13]);
        #[cfg(not(feature = "obfs4"))]
        assert_eq!(order[..8], [1, 10, 100, 2, 11, 101, 12, 13]);
        assert_eq!(order.len(), 44);
    }

    /// Asked by its name in a line, the service has no meek bridge.
    #[test]
    fn the_service_is_asked_by_its_own_names_for_the_kinds() {
        let transports = ["meek_lite", "obfs4", "snowflake"];
        let kinds = ["meek", "meek-azure", "obfs4", "snowflake", "vanilla"];
        assert_eq!(Request::new().kinds(&transports), kinds);
        // A bridge without a transport is seen to be Tor's.
        let hidden = Request::new().never_direct();
        assert_eq!(hidden.kinds(&transports), kinds[..4]);
    }

    /// Connects to nothing, and says so after a while.
    struct Nowhere;

    impl ConnectRelay for Nowhere {
        fn connect(&self, _: SocketAddr) -> crate::direct::RelayConnecting<'_> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Err(std::io::ErrorKind::ConnectionRefused.into())
            })
        }
    }

    /// An application can begin a call, turn to another one, and come back to
    /// the first later or never.
    #[tokio::test]
    async fn a_call_nobody_polls_keeps_no_other_waiting() {
        let request = |country: &str| {
            let at = "192.0.2.1:443".parse().unwrap();
            Request::new().at(at).country(country)
        };
        let [first, second] = ["de", "fr"].map(request);
        let ask = |request: Request| async move {
            request
                .listed_or_ask(&["obfs4"], Arc::new(Nowhere), |_| true)
                .await
        };
        let mut left = std::pin::pin!(ask(first));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut left)
                .await
                .is_err()
        );
        let came_to = tokio::time::timeout(Duration::from_secs(20), ask(second)).await;
        assert_eq!(came_to.unwrap(), Err(NotFetched::Unreachable));
        assert_eq!(left.await, Err(NotFetched::Unreachable));
    }

    /// What the session's `Reach` rules out, no request of its has.
    #[test]
    fn a_request_is_made_as_the_reach_allows() {
        use crate::Reach;
        let [with, without]: [Bridge; 2] = [ONE, TWO].map(|line| line.parse().unwrap());
        let automatic = Reach::automatic;
        // Whether it is made openly, and whether for bridges without a
        // transport.
        for (reach, openly, plain) in [
            (Reach::direct(), true, true),
            (automatic().into(), true, true),
            (automatic().without_relays().into(), true, false),
            (automatic().never_direct().into(), false, false),
            // The stricter holds, in either order.
            (
                automatic().without_relays().never_direct().into(),
                false,
                false,
            ),
            (
                automatic().never_direct().without_relays().into(),
                false,
                false,
            ),
        ] {
            let request = reach.restricted(Request::new());
            assert_eq!(request.ways().contains(&None), openly, "{reach:?}");
            assert_eq!(request.kinds(&[]).contains(&"vanilla"), plain, "{reach:?}");
            assert_eq!(request.wants(&without), plain, "{reach:?}");
            assert_eq!(reach.takes(&without), plain, "{reach:?}");
            assert!(request.wants(&with) && reach.takes(&with), "{reach:?}");
            // With no transport, only a bridge without one is any use.
            assert_eq!(request.check_kinds(&[]).is_ok(), plain, "{reach:?}");
        }
    }

    #[test]
    fn only_answered_requests_are_counted_and_each_comes_back_in_time() {
        let mut allowance = Allowance {
            spent: 0,
            since: None,
        };
        let begun = Instant::now();
        let second = Duration::from_secs(1);
        assert!((0..AT_ONCE).all(|_| allowance.take(begun)));
        assert!(!allowance.take(begun + ONE_MORE.saturating_sub(second)));
        // One more for each interval, and no more than that.
        assert!(allowance.take(begun + ONE_MORE));
        assert!(!allowance.take(begun + ONE_MORE + second));
        assert!(!allowance.take(begun + (2 * ONE_MORE).saturating_sub(second)));
        assert!(allowance.take(begun + 2 * ONE_MORE));
        // None is saved up beyond the most.
        let later = begun + 1000 * ONE_MORE;
        assert!((0..AT_ONCE).all(|_| allowance.take(later)));
        assert!(!allowance.take(later));

        let shared = Mutex::new(allowance);
        crate::locked(&shared).give_back();
        for _ in 0..2 * AT_ONCE {
            drop(Taken::new(&shared).expect("one that was not answered is given back"));
        }
        Taken::new(&shared).expect("the last").answered = true;
        assert!(Taken::new(&shared).is_none());
    }

    #[test]
    fn a_list_is_the_programs_until_it_is_an_hour_old() {
        let given = Instant::now();
        let bridges: Vec<Bridge> = vec![ONE.parse().unwrap()];
        let list = List {
            service: None,
            given,
            bridges: bridges.clone(),
        };
        let second = Duration::from_secs(1);
        let last = given + FRESH_FOR.saturating_sub(second);
        assert_eq!(list.fresh(None, last), Some(bridges.clone()));
        assert_eq!(list.fresh(None, given + FRESH_FOR), None);
        // It is still there for a session that may not ask.
        assert_eq!(list.of(None), Some(bridges));
        let other = ("https://192.0.2.1/".to_owned(), Vec::new());
        assert_eq!(list.fresh(Some(&other), given), None);
        assert_eq!(list.of(Some(&other)), None);
    }

    /// Were each to ask for itself, the last of several would wait for all.
    #[test]
    fn calls_made_at_once_share_what_one_came_to() {
        let began = Instant::now();
        let call = Call {
            request: Request::new(),
            transports: vec!["obfs4".to_owned()],
            ended: began + Duration::from_secs(30),
            came_to: Err(NotFetched::Unreachable),
        };
        let shared = |request: &Request, transports: &[&str], began| {
            call.shared(request, transports, began).is_some()
        };
        let same = Request::new();
        assert!(shared(&same, &["obfs4"], began));
        // One made afterwards asks again, and so does another request.
        assert!(!shared(&same, &["obfs4"], call.ended));
        assert!(!shared(&same, &[], began));
        assert!(!shared(&Request::new().country("de"), &["obfs4"], began));
    }

    #[test]
    fn no_bridge_without_a_transport_is_given_to_a_request_never_made_openly() {
        let [with, without]: [Bridge; 2] = [ONE, TWO].map(|line| line.parse().unwrap());
        let open = Request::new();
        assert!(open.wants(&with) && open.wants(&without));
        let hidden = open.never_direct();
        assert!(hidden.wants(&with) && !hidden.wants(&without));
    }

    #[test]
    fn the_service_is_asked_through_meek_first() {
        let [one, two]: [Bridge; 2] = [ONE, TWO].map(|line| line.parse().unwrap());
        let request = Request::new().by_meek(one.clone()).by_meek(two.clone());
        assert_eq!(request.ways(), [Some(&one), Some(&two), None]);
        let hidden = request.never_direct();
        assert_eq!(hidden.ways().len(), 2);
        assert_eq!(Request::new().ways().len(), 1);
        let many =
            (0..=MOST_BRIDGES).fold(Request::new(), |request, _| request.by_meek(one.clone()));
        assert_eq!(many.ways().len(), MOST_BRIDGES + 1);
        assert!(many.too_many && many.check().is_err());
    }

    /// Lines as the service gives them: long ones, with addresses that stand
    /// for none, and parameters of the Tor Project's own clients.
    #[test]
    fn every_form_of_line_the_service_gives_is_read() {
        let id = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";
        let ice = "stun:stun.example.net:3478,".repeat(12);
        for line in [
            format!("192.0.2.3:443 {id}"),
            format!("webtunnel [2001:db8::7]:443 {id} url=https://example.net/a ver=0.0.3"),
            format!(
                "snowflake 192.0.2.3:80 {id} fingerprint={id} url=https://a.example.net/ \
                 fronts=b.example.net,c.example.net ice={ice} utls-imitate=hellorandomizedalpn"
            ),
            format!(
                "meek_lite 192.0.2.20:80 {id} url=https://a.example.net front=b.example.net \
                 utls=HelloRandomizedALPN"
            ),
        ] {
            let answer =
                format!(r#"{{"settings": [{{"bridges": {{"bridge_strings": [{line:?}]}}}}]}}"#);
            let bridges = read(answer.as_bytes()).unwrap();
            assert_eq!(bridges.len(), 1, "{line}");
            let at = bridges[0].addr();
            assert!(crate::net::zone::is_public(at.ip()), "{at}");
        }
    }

    #[test]
    fn an_error_says_which_it_is_and_another_answer_is_refused() {
        let error = |code: u32| format!(r#"{{"errors": [{{"code": {code}, "detail": "x"}}]}}"#);
        let why = |answer: &str| read(answer.as_bytes()).unwrap_err();
        assert_eq!(why(&error(400)), NotFetched::Refused);
        assert_eq!(why(&error(404)), NotFetched::NoneForCountry);
        assert_eq!(why(&error(406)), NotFetched::CountryUnknown);
        let deep = "[".repeat(50_000);
        for other in [
            "",
            "[]",
            "{}",
            "<html>",
            r#"{"settings": 1}"#,
            r#"{"errors": 1}"#,
            &deep,
        ] {
            assert_eq!(why(other), NotFetched::Refused, "{other:.20}");
        }
    }

    #[test]
    fn no_more_bridges_are_taken_than_a_session_holds() {
        let lines: Vec<String> = (1..400)
            .map(|port| {
                format!(
                    "\"192.0.2.8:{} 4352E58420E68F5E40BF7C74FADDCCD9D1349413\"",
                    port + 1
                )
            })
            .collect();
        let answer = format!(
            r#"{{"settings": [{{"bridges": {{"bridge_strings": [{}]}}}}]}}"#,
            lines.join(",")
        );
        assert_eq!(read(answer.as_bytes()).unwrap().len(), MOST_BRIDGES);
    }

    #[test]
    fn a_request_that_cannot_be_made_is_refused_before_it_is() {
        assert!(Request::new().check().is_ok());
        assert!(Request::new().country("de").check().is_ok());
        for country in ["", "deu", "d1", "é"] {
            assert!(
                Request::new().country(country).check().is_err(),
                "{country}"
            );
        }
        #[cfg(feature = "private-network")]
        for (url, of_its_own) in [
            ("https://moat.example.net/", true),
            (SERVICE, false),
            ("https://Bridges.TorProject.org.:443/x", false),
        ] {
            let request = Request::new().service(url, [1]);
            assert_eq!(request.check().is_ok(), of_its_own, "{url}");
        }
        // The lookup of the service's name is refused as a bridge's is.
        assert!(Request::new().check_lookup(false).is_err());
        let at = |at: &str| Request::new().at(at.parse().unwrap());
        assert!(at("192.0.2.1:443").check_lookup(false).is_ok());
        assert!(at("192.0.2.1:0").check().is_err());
        assert!(at("0.0.0.0:443").check().is_err());
        assert!(Request::new().never_direct().check_lookup(true).is_err());
        let obfs4 = Request::new().by_meek(ONE.parse().unwrap());
        assert!(obfs4.check().is_err());
        #[cfg(feature = "meek")]
        {
            let line = "meek_lite 192.0.2.20:80 4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
                        url=https://a.example.net/ front=b.example.net";
            let meek = Request::new().by_meek(line.parse().unwrap()).never_direct();
            assert!(meek.check().is_ok() && meek.check_lookup(true).is_ok());
            assert!(meek.check_lookup(false).is_err());
        }
    }
}

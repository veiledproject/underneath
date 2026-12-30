//! Who looks up a name that reaching the Tor network takes.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, RefUnwindSafe, UnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

/// The application's resolver, at work.
type Answering = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;

/// Who looks up the names that reaching the Tor network takes, given with
/// [`Config::bridge_lookup`](crate::Config::bridge_lookup).
///
/// | `Lookup` | Who is asked |
/// |---|---|
/// | [`Lookup::system`], the default | The system's resolver |
/// | [`Lookup::by`] | The application's own resolver, and never the system's |
/// | [`Lookup::refused`] | Nobody: a bridge that needs a lookup is refused |
///
/// These are the names: that of the web server of a webtunnel or meek bridge
/// whose line has a placeholder for its address, those of the resolvers a dnstt
/// bridge is reached through, those of the websites that lead to a snowflake
/// bridge's broker and of the STUN servers in its line, and that of the service
/// that gives bridges, `bridges.torproject.org`. They are looked up outside Tor,
/// as there is no way through it yet.
///
/// **No other name comes here.** A name the application connects to or looks up
/// goes to an exit relay, whichever of these is chosen.
#[derive(Clone, Default)]
pub struct Lookup(How);

/// How a [`Lookup`] is made.
#[derive(Clone)]
pub(crate) enum How {
    System(Remembered),
    By(Resolver),
    Refused,
}

impl Default for How {
    fn default() -> Self {
        Self::System(Remembered::default())
    }
}

/// The addresses the system's resolver last gave for the servers a session
/// looks up, for when it fails: a server can still be reached then, and the
/// system's resolver may work again only once Tor does.
///
/// It is in memory alone. A clone is the same memory.
#[derive(Clone, Default)]
pub(crate) struct Remembered(Arc<Mutex<VecDeque<Server>>>);

/// A server, by its name and port, and its addresses.
struct Server {
    name: String,
    port: u16,
    at: Vec<SocketAddr>,
}

/// How many servers are remembered: one for each bridge a session takes, and
/// as many again for those it is given instead. Only a dnstt or snowflake bridge
/// has more than one server. The one found longest ago is forgotten first.
const MOST_REMEMBERED: usize = 2 * crate::reach::MOST_BRIDGES;

impl Remembered {
    /// Remembers that `name` was found `at` these addresses, in place of
    /// those it was found at before.
    pub(crate) fn note(&self, name: &str, port: u16, at: Vec<SocketAddr>) {
        let mut servers = crate::locked(&self.0);
        servers.retain(|server| !server.is(name, port));
        while servers.len() >= MOST_REMEMBERED {
            servers.pop_front();
        }
        servers.push_back(Server {
            name: name.to_owned(),
            port,
            at,
        });
    }

    /// Returns where `name` was last found.
    pub(crate) fn last(&self, name: &str, port: u16) -> Option<Vec<SocketAddr>> {
        crate::locked(&self.0)
            .iter()
            .find(|server| server.is(name, port))
            .map(|server| server.at.clone())
    }
}

impl Server {
    fn is(&self, name: &str, port: u16) -> bool {
        self.port == port && self.name.eq_ignore_ascii_case(name)
    }
}

impl Lookup {
    /// The system's resolver is asked. This is the default.
    ///
    /// The session remembers the addresses it last gave for a server, in
    /// memory alone, for the last 512 servers. It uses them if a later lookup of that server fails, or
    /// has no answer within two seconds.
    ///
    /// It asks by its own ways, which
    /// [`Config::on_relay_socket`](crate::Config::on_relay_socket) does not
    /// set up.
    pub fn system() -> Self {
        Self(How::default())
    }

    /// `resolver` is asked, and never the system's: if it fails, so does the
    /// lookup.
    ///
    /// It is for an application that has a name server of its own choosing, or
    /// where the system's resolver is of no use to it, as in one that is a VPN
    /// and answers the system's lookups itself.
    ///
    /// `resolver` is given the name, without a final dot, and returns its IPv4
    /// and IPv6 addresses, in the order to try them.
    ///
    /// - Only public addresses count, and the first four of them.
    /// - It has eight seconds. Then, or once the answer is not needed, its
    ///   future is dropped.
    /// - It can be asked for several names at once, and for one name again:
    ///   the crate keeps no answer.
    /// - It is polled with a Tokio runtime entered, so it can use Tokio's
    ///   sockets and timers. It must not block.
    /// - If it panics, that lookup fails, and nothing else does.
    ///
    /// Whoever it asks learns the name, and so may whoever watches. What it
    /// connects to is the application's own doing, and the crate cannot see
    /// it.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::IpAddr;
    ///
    /// use underneath::bridge::Lookup;
    /// use underneath::{Config, Session};
    ///
    /// /// Asks the application's own name server.
    /// async fn ask_our_server(name: &str) -> std::io::Result<Vec<IpAddr>> {
    ///     # let _ = name;
    ///     # Ok(Vec::new())
    /// }
    ///
    /// let lookup = Lookup::by(|name| async move { ask_our_server(&name).await });
    /// let session = Session::new(Config::new("myapp").bridge_lookup(lookup))?;
    /// # drop(session);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn by<F, Fut>(resolver: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        Self(How::By(Resolver(Arc::new(move |name| {
            Box::pin(resolver(name)) as Answering
        }))))
    }

    /// Nobody is asked, so no lookup is ever made.
    ///
    /// [`Session::new`](crate::Session::new) and
    /// [`Session::check_bridge`](crate::Session::check_bridge) fail with
    /// [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig) for a
    /// bridge that needs one, and say why. Give it its server's address with
    /// [`Bridge::with_addr`](crate::bridge::Bridge::with_addr) instead. The
    /// connection to the bridge still shows the server's name to whoever
    /// watches it, unless the line has a `servername`.
    ///
    /// `Session::fetch_bridges` fails in the same way for a request without
    /// the address of the service, unless it has a meek bridge to go through
    /// that needs no lookup. An automatic session makes no such request.
    pub fn refused() -> Self {
        Self(How::Refused)
    }

    /// Returns whether a lookup can be made at all.
    pub(crate) fn is_allowed(&self) -> bool {
        !matches!(self.0, How::Refused)
    }

    /// Returns the same choice for a session of its own, which remembers
    /// nothing of another's.
    pub(crate) fn for_a_session(&self) -> Self {
        Self(match &self.0 {
            How::System(_) => How::default(),
            other => other.clone(),
        })
    }

    /// Returns how the lookup is made, for the one place that makes it.
    pub(crate) fn how(&self) -> &How {
        &self.0
    }
}

impl std::fmt::Debug for Lookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            How::System(_) => "Lookup::system",
            How::By(_) => "Lookup::by",
            How::Refused => "Lookup::refused",
        })
    }
}

/// The application's resolver.
///
/// Every call and poll of it is made under `catch_unwind`, as its future is
/// dropped, and what panicked
/// is not used again, so nothing half-updated is seen. That is why the type
/// is `UnwindSafe` and `RefUnwindSafe`.
#[derive(Clone)]
pub(crate) struct Resolver(Arc<dyn Fn(String) -> Answering + Send + Sync>);

impl UnwindSafe for Resolver {}
impl RefUnwindSafe for Resolver {}

impl Resolver {
    /// Asks the application for the addresses of `name`.
    pub(crate) async fn ask_application(&self, name: String) -> std::io::Result<Vec<IpAddr>> {
        let panicked = || std::io::Error::other("the application's resolver panicked");
        let answering =
            catch_unwind(AssertUnwindSafe(|| (self.0)(name))).map_err(|_| panicked())?;
        let mut answering = Dropped(Some(answering));
        std::future::poll_fn(move |cx| {
            let Some(asked) = &mut answering.0 else {
                return std::task::Poll::Ready(Err(panicked()));
            };
            catch_unwind(AssertUnwindSafe(|| asked.as_mut().poll(cx)))
                .unwrap_or_else(|_| std::task::Poll::Ready(Err(panicked())))
        })
        .await
    }
}

/// Drops the application's future without letting a panic of its through: it
/// is dropped in a task of the Tor client's, or in another call of the
/// application's.
struct Dropped(Option<Answering>);

impl Drop for Dropped {
    fn drop(&mut self) {
        let asked = self.0.take();
        let _ = catch_unwind(AssertUnwindSafe(|| drop(asked)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_found_longest_ago_is_forgotten_first() {
        let remembered = Remembered::default();
        let at = |last: u8| vec![SocketAddr::from(([8, 8, 8, last], 443))];
        for server in 0..MOST_REMEMBERED {
            remembered.note(&format!("{server}.example.net"), 443, at(1));
        }
        remembered.note("0.EXAMPLE.net", 443, at(2));
        remembered.note("another.example.net", 443, at(3));
        assert_eq!(crate::locked(&remembered.0).len(), MOST_REMEMBERED);
        assert_eq!(remembered.last("0.example.net", 443), Some(at(2)));
        assert_eq!(remembered.last("0.example.net", 80), None);
        assert_eq!(remembered.last("1.example.net", 443), None);
        assert_eq!(remembered.last("another.example.net", 443), Some(at(3)));
    }

    #[test]
    fn a_session_remembers_nothing_of_another() {
        let given = Lookup::system();
        let [one, other] = [given.for_a_session(), given.for_a_session()];
        let remembered = |lookup: &Lookup| match lookup.how() {
            How::System(remembered) => remembered.clone(),
            _ => panic!("not the system's"),
        };
        let at = vec![SocketAddr::from(([8, 8, 8, 8], 443))];
        remembered(&one).note("a.example.net", 443, at.clone());
        assert_eq!(
            remembered(&one.clone()).last("a.example.net", 443),
            Some(at)
        );
        for lookup in [&given, &other] {
            assert_eq!(remembered(lookup).last("a.example.net", 443), None);
        }
    }

    #[tokio::test]
    async fn a_panic_as_the_answer_is_dropped_is_not_let_through() {
        struct Panics;
        impl Drop for Panics {
            fn drop(&mut self) {
                panic!("as it is dropped");
            }
        }
        let lookup = Lookup::by(|_| async {
            let _held = Panics;
            std::future::pending().await
        });
        let How::By(resolver) = lookup.how() else {
            panic!("no resolver of the application's");
        };
        let asking = resolver.ask_application("bridge.example.net".to_owned());
        let waited = tokio::time::timeout(std::time::Duration::from_millis(50), asking).await;
        assert!(waited.is_err());
    }
}

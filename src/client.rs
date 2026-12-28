//! The started Tor client: streams and lookups through Tor, on circuits
//! kept apart by isolation key.

use std::net::{IpAddr, SocketAddr};

use crate::arti::Tor;
use crate::error::Error;
use crate::metrics::StreamKind;
use crate::stream::Stream;

/// The addresses a lookup asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IpVersion {
    /// IPv4 or IPv6.
    #[default]
    Any,
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
}

/// When a connection through an exit relay is returned to its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opens {
    /// Once the exit relay has confirmed that it is made.
    Confirmed,
    /// As soon as it is asked for.
    Early,
}

impl IpVersion {
    /// Returns whether `address` is of this version.
    pub(crate) fn admits(self, address: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::V4 => address.is_ipv4(),
            Self::V6 => address.is_ipv6(),
        }
    }
}

/// Returns the isolation key for the streams and lookups of a handle the
/// application gave the key `key`.
///
/// It never equals a [`host_isolation`] key. The names an application
/// gives its circuits may come from elsewhere, such as an account name, and
/// must not be able to put its traffic on the circuits the crate keeps for
/// a host of the same name.
pub(crate) fn key_isolation(key: &str) -> String {
    format!("k\0{key}")
}

/// Returns the isolation key for a handle whose key was longer than the
/// crate holds, by the key's SHA-256 `digest`. It never equals another
/// kind of key.
pub(crate) fn digest_isolation(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    digest
        .iter()
        .fold(String::from("d\0"), |mut written, byte| {
            let _ = write!(written, "{byte:02x}");
            written
        })
}

/// Returns the isolation key the crate gives the streams to `host`, and
/// the lookups of it, on a handle the application gave no key. `host` is a
/// lower-case host name or an address as written.
pub(crate) fn host_isolation(host: &str) -> String {
    format!("h\0{host}")
}

/// Returns an isolation key no other stream or lookup has had in this
/// process, for a handle of [`Net::fresh`](crate::Net::fresh). It never
/// equals a [`key_isolation`] or [`host_isolation`] key.
pub(crate) fn fresh_isolation() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // 2^64 streams would take far longer than any process runs.
    format!("f\0{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// The Tor client, once started by a [`Session`](crate::Session).
///
/// Every stream and lookup names an isolation key. Streams with different
/// keys never share a circuit, so an exit relay cannot tell from the
/// circuit that traffic under one key and traffic under another come from
/// one client. Keys are compared exactly; an application that keeps a
/// circuit per host must write the host in one case.
pub(crate) struct Client {
    pub(crate) tor: Tor,
    /// How it reaches the Tor network.
    pub(crate) way: crate::reach::Way,
    /// The bridges it was given, if it goes by those.
    pub(crate) bridges: Vec<crate::bridge::Bridge>,
    /// How its connections to relays went.
    pub(crate) went: std::sync::Arc<crate::session::Went>,
    /// Where the session counts.
    pub(crate) counts: std::sync::Arc<crate::metrics::Counts>,
}

/// Returns how a stream through an exit relay that `opens` so is counted.
fn through_exit(opens: Opens) -> StreamKind {
    StreamKind::Exit {
        early: opens == Opens::Early,
    }
}

/// Returns how a stream to `host` that `opens` so is counted.
fn kind_of(host: &str, opens: Opens) -> StreamKind {
    if crate::net::names_onion(host) {
        StreamKind::Onion
    } else {
        through_exit(opens)
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Looks `host` up through Tor, by an exit relay, on the circuit of
    /// `isolation`. Tor's request names no IP version, so the exit relay may
    /// answer with addresses of any.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NameNotFound`](crate::ErrorKind::NameNotFound)
    /// if the name does not exist,
    /// [`ErrorKind::LookupFailed`](crate::ErrorKind::LookupFailed) if the
    /// exit relay could not look it up, and another kind otherwise.
    pub(crate) async fn resolve(&self, isolation: &str, host: &str) -> Result<Vec<IpAddr>, Error> {
        Box::pin(self.tor.resolve(isolation, host)).await
    }

    /// Looks up the names of `address` through Tor, by an exit relay, on
    /// the circuit of `isolation`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NameNotFound`](crate::ErrorKind::NameNotFound)
    /// if the address has no name,
    /// [`ErrorKind::LookupFailed`](crate::ErrorKind::LookupFailed) if the
    /// exit relay could not look it up, and another kind otherwise.
    pub(crate) async fn resolve_ptr(
        &self,
        isolation: &str,
        address: IpAddr,
    ) -> Result<Vec<String>, Error> {
        Box::pin(self.tor.resolve_ptr(isolation, address)).await
    }

    // The futures that open streams are large, and a caller holds them in its
    // own, so each is boxed.

    /// Connects to `address` through Tor, on the circuit of `isolation`,
    /// from an exit relay that supports the address's IP version.
    ///
    /// The address must be one the application was given, or one that
    /// [`Client::resolve`] found. An address from the system's resolver
    /// would already have told the network what was looked up.
    ///
    /// # Errors
    ///
    /// Returns
    /// [`ErrorKind::ConnectionRefused`](crate::ErrorKind::ConnectionRefused)
    /// if the destination refused, and another kind otherwise.
    pub(crate) async fn connect(
        &self,
        isolation: &str,
        address: SocketAddr,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let opening = Box::pin(self.tor.connect(isolation, address, opens));
        self.counts.stream(through_exit(opens), opening).await
    }

    /// Connects to port `port` of `host` through Tor, by name, on the
    /// circuit of `isolation`.
    ///
    /// The exit relay looks the name up for the stream, or Tor finds the
    /// onion service the name refers to. The name is never looked up on
    /// this machine. With a `version` other than any, the exit relay is
    /// chosen to reach it and asked for it alone.
    ///
    /// # Errors
    ///
    /// The same as [`Client::connect`], or as a connection to an onion
    /// service.
    pub(crate) async fn connect_host(
        &self,
        isolation: &str,
        host: &str,
        port: u16,
        version: IpVersion,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let opening = Box::pin(self.tor.connect_host(isolation, host, port, version, opens));
        self.counts.stream(kind_of(host, opens), opening).await
    }

    /// Connects to `address` through Tor like [`Client::connect`], but on a
    /// circuit whose exit relay also allows `ports`, which is kept for
    /// [`Client::connect_beside`].
    ///
    /// This is for protocols that open more connections to the same server
    /// on ports it names later, such as FTP's data connections. If no such
    /// exit relay is available, the circuit is the one [`Client::connect`]
    /// uses.
    ///
    /// # Errors
    ///
    /// The same as [`Client::connect`].
    pub(crate) async fn connect_with_ports(
        &self,
        isolation: &str,
        address: SocketAddr,
        ports: &[u16],
    ) -> Result<Stream, Error> {
        let opening = Box::pin(self.tor.connect_with_ports(isolation, address, ports));
        self.counts
            .stream(through_exit(Opens::Confirmed), opening)
            .await
    }

    /// Connects to `address` through Tor on the circuit that
    /// [`Client::connect_with_ports`] kept for `isolation` and that address,
    /// so the server sees both connections from the same exit relay.
    ///
    /// If that circuit has closed or its exit relay refuses the port, this
    /// connects as [`Client::connect`] does.
    ///
    /// # Errors
    ///
    /// The same as [`Client::connect`].
    pub(crate) async fn connect_beside(
        &self,
        isolation: &str,
        address: SocketAddr,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let opening = Box::pin(self.tor.connect_beside(isolation, address, opens));
        self.counts.stream(through_exit(opens), opening).await
    }

    /// Connects to `address` through Tor on the circuit kept for
    /// `isolation` and that address, keeping the one it uses when none is,
    /// so later streams to the address leave through the same exit relay.
    ///
    /// If the kept circuit has closed, a new one is kept. If its exit relay
    /// refuses the port, this connects as [`Client::connect`] does.
    ///
    /// # Errors
    ///
    /// The same as [`Client::connect`].
    pub(crate) async fn connect_keeping(
        &self,
        isolation: &str,
        address: SocketAddr,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let opening = Box::pin(self.tor.connect_keeping(isolation, address, opens));
        self.counts.stream(through_exit(opens), opening).await
    }

    /// Connects to port `port` of `host` through Tor as
    /// [`Client::connect_keeping`] connects to an address, keeping the
    /// circuit for `isolation` and that name. The exit relay looks the name
    /// up; an onion service is reached as [`Client::connect_host`] reaches
    /// it.
    ///
    /// # Errors
    ///
    /// The same as [`Client::connect_host`].
    pub(crate) async fn connect_host_keeping(
        &self,
        isolation: &str,
        host: &str,
        port: u16,
        version: IpVersion,
        opens: Opens,
    ) -> Result<Stream, Error> {
        let opening = Box::pin(
            self.tor
                .connect_host_keeping(isolation, host, port, version, opens),
        );
        self.counts.stream(kind_of(host, opens), opening).await
    }

    /// Puts the next streams and lookups on circuits apart from those any
    /// stream has used.
    pub(crate) fn renew_circuits(&self) {
        self.tor.renew_circuits();
    }

    /// Has the client connect to its relays anew.
    pub(crate) async fn reconnect(&self) -> Result<(), Error> {
        self.tor.reconnect().await
    }

    /// Puts the client to sleep, or wakes it.
    pub(crate) fn sleep(&self, asleep: bool) {
        self.tor.sleep(asleep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_the_application_gives_is_never_a_hosts_own() {
        assert_ne!(key_isolation("example.com"), host_isolation("example.com"));
        assert_ne!(key_isolation("192.0.2.7"), host_isolation("192.0.2.7"));
        // Nor can one be written so that it is mistaken for the other.
        assert_ne!(
            key_isolation("h\0example.com"),
            host_isolation("example.com")
        );
        assert_eq!(key_isolation("a"), key_isolation("a"));
        let digest = digest_isolation(&[0xab; 32]);
        assert_eq!(digest.len(), 2 + 64);
        assert!(digest.starts_with("d\0ab"));
        let (one, two) = (fresh_isolation(), fresh_isolation());
        assert_ne!(one, two);
        assert!(one.starts_with("f\0") && !one.starts_with("k\0"));
        assert_ne!(key_isolation("a"), key_isolation("A"));
    }
}

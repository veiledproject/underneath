//! Errors, in this crate's own terms: none of Arti's errors or messages
//! reaches the application.

/// The kind of failure an [`Error`] represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The configuration cannot be used as given, such as an application
    /// name that is not a plain file name, or a bridge that names a
    /// transport that is neither built in nor served by a
    /// [`Transport`](crate::bridge::Transport).
    ///
    /// [`Session::new`](crate::Session::new) and [`purge`](crate::purge)
    /// return it before anything is created or opened, and starting the
    /// client, or trying a bridge, returns it for a pluggable transport's
    /// program that is not safe to run. The error's source says what is wrong, and its endpoint
    /// names the bridge or program at fault, if any.
    InvalidConfig,
    /// The folder the session works in while it runs could not be created.
    /// The error's source says why.
    WorkingDir,
    /// The session could not connect to the Tor network, so no connection
    /// through it can be made yet.
    ///
    /// This machine may be offline, or its network may block Tor:
    /// [`Event::NotReached`](crate::Event::NotReached) says which as the
    /// session starts, and [`Event::Offline`](crate::Event::Offline) later,
    /// as far as it can tell. A later call tries again.
    TorUnreachable,
    /// A bridge that [`Session::check_bridge`](crate::Session::check_bridge)
    /// tried does not work: it failed at the stage given. The error's
    /// source says why, where this machine knows.
    Bridge(crate::bridge::Stage),
    /// The Tor Project gave no bridges, for this reason, from
    /// [`Session::fetch_bridges`](crate::Session::fetch_bridges).
    #[cfg(feature = "fetch-bridges")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
    NoBridges(crate::bridge::NotFetched),
    /// The session has stopped, by [`Session::stop`](crate::Session::stop)
    /// or [`Session::close`](crate::Session::close), and nothing starts its
    /// Tor client again.
    ///
    /// A call that needs the client fails with it once the session has
    /// stopped, and so does a start that a stop cut short.
    Stopped,
    /// The session went over to another way to the Tor network, by
    /// [`Session::set_reach`](crate::Session::set_reach) or because the
    /// one it used failed, and what waited on the one before ended.
    ///
    /// Make the call again: it uses the new way.
    WayChanged,
    /// The Tor network no longer accepts this release of the crate.
    ///
    /// Connections through Tor fail until the application is built with a
    /// newer release. Direct connections continue.
    Obsolete,
    /// The address is not one anything can be reached at, such as an
    /// unspecified address.
    InvalidAddress,
    /// The name does not exist: the lookup through Tor (by the exit relay)
    /// found no address for it.
    NameNotFound,
    /// The name belongs to this machine or its network, and neither the
    /// address book nor the hosts file gives it an address.
    ///
    /// Such a name has a single label or ends in a suffix that belongs to
    /// no one on the Internet, such as `.local` or `.home.arpa`. It is not
    /// looked up through Tor, because the relay that looks names up would
    /// learn it.
    LocalName,
    /// The name could not be looked up through Tor, for a reason other than
    /// its not existing (the exit relay failed). Trying again may succeed.
    LookupFailed,
    /// The destination refused the connection, as it would a direct one.
    ConnectionRefused,
    /// The Tor network would not make the connection: the relay that
    /// connects to the destination on the program's behalf (the exit relay)
    /// does not allow that address or port.
    ///
    /// [`TcpStream::connect`](crate::net::TcpStream::connect) has then tried
    /// others already where it could, up to four in all. A connection that has
    /// to use one exit relay, or was returned early, tried only its own.
    ExitRefused,
    /// The connection through Tor took too long: the destination, or the
    /// relay that connects to it, did not answer in time.
    TimedOut,
    /// This client could not build a path through the Tor network: it
    /// could not reach the relays it enters by (its guards), no path fits
    /// what was asked, or its own circuits timed out.
    ///
    /// The fault is on this side, not the destination's, which was never
    /// asked. Trying again later, or once this machine's network has
    /// changed, may succeed.
    NoPath,
    /// A connection through Tor was reset, by its destination or because
    /// its path through the Tor network (its circuit) closed.
    Reset,
    /// A connection through Tor was closed, and neither sends nor receives
    /// anything more.
    Closed,
    /// The session or the handle refuses what was asked, because it would
    /// have gone outside Tor: a direct connection to this machine or its
    /// network, a Unix socket, a named pipe, or another of the
    /// [`Exposure`](crate::gate::Exposure)s it holds.
    Refused(crate::gate::Exposure),
    /// The name is not a valid onion address.
    InvalidOnion,
    /// The onion service could not be found: its descriptor is not
    /// published, or the service is not running.
    OnionNotFound,
    /// The onion service is published, but did not answer: no introduction
    /// to it, or no rendezvous with it, succeeded.
    ///
    /// The service, or a relay it is introduced or met through, is at
    /// fault, as far as this client can tell; its own path to the Tor
    /// network worked.
    OnionNoAnswer,
    /// The onion service requires client authorization, and no key was
    /// given for it.
    OnionNeedsKey,
    /// The onion service requires client authorization, and it does not
    /// accept the key given for it.
    OnionWrongKey,
    /// Another client key for the onion service is in use, given to the
    /// session or held for the connections of another handle, and the
    /// Tor client holds one key for a service at a time. Retry once those
    /// connections have been made, or give the same key.
    OnionKeyInUse,
    /// The onion address could not be announced on the Tor network (its
    /// descriptor was not published), and the Tor client has given it up, so
    /// clients cannot reach it. To try again, drop every listener on the
    /// address and bind it anew.
    NotPublished,
    /// The clients given for an onion address cannot be admitted: there
    /// are none, where an address that admits only the clients it names
    /// must name one, or more than
    /// [`onion::MAX_CLIENTS`](crate::onion::MAX_CLIENTS), which its
    /// descriptor cannot hold.
    InvalidClients,
    /// The Tor client failed for another reason: a relay on a connection's
    /// path failed (its circuit failed), or the client could not start or
    /// set up an onion address on this machine, in which case the error's
    /// source says why. Trying a connection again may succeed.
    Failed,
}

impl ErrorKind {
    /// Returns a short description, as used in messages.
    fn description(self) -> &'static str {
        match self {
            Self::Refused(_) => "refused an exposure",
            Self::InvalidConfig => "the configuration cannot be used",
            Self::WorkingDir => "could not make the working folder",
            Self::TorUnreachable => "could not reach the Tor network",
            Self::Bridge(stage) => stage.failure(),
            #[cfg(feature = "fetch-bridges")]
            Self::NoBridges(why) => why.description(),
            Self::Stopped => "the session has stopped",
            Self::WayChanged => "the session changed its way to the Tor network",
            Self::Obsolete => {
                "the Tor network no longer accepts this build: a newer release is needed"
            }
            Self::InvalidAddress => "not an address anything can be reached at",
            Self::NameNotFound => "the name does not exist",
            Self::LocalName => "the name is local, and is not looked up through Tor",
            Self::LookupFailed => "the name could not be looked up through Tor",
            Self::ConnectionRefused => "the connection was refused",
            Self::ExitRefused => {
                "the Tor network does not connect to that address or port (the exit relay \
                 refuses it)"
            }
            Self::TimedOut => "the connection through Tor timed out",
            Self::NoPath => "this client could not build a path through the Tor network",
            Self::Reset => "the connection through Tor was reset",
            Self::Closed => "the connection through Tor was closed",
            Self::InvalidOnion => "not a valid onion address",
            Self::OnionNotFound => "the onion service could not be found",
            Self::OnionNoAnswer => "the onion service is published, but did not answer",
            Self::OnionNeedsKey => {
                "the onion service asks for client authorization, and no key was given for it"
            }
            Self::OnionWrongKey => {
                "the onion service asks for client authorization, and the key given for it is \
                 not one it accepts"
            }
            Self::OnionKeyInUse => "another client key for the onion service is in use",
            Self::NotPublished => "the onion address could not be announced on the Tor network",
            Self::InvalidClients => "the onion address cannot admit these clients",
            Self::Failed => "the operation through Tor failed",
        }
    }
}

impl std::fmt::Display for ErrorKind {
    /// Writes a short description of the kind. A refusal names the
    /// exposure refused.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(exposure) => write!(f, "refused {exposure}"),
            other => f.write_str(other.description()),
        }
    }
}

/// An error from this crate.
///
/// It has a kind, the system's error if one caused it, and the endpoint it
/// concerns, if any. Every call returns it inside an `io::Error`, from
/// which [`Error::of`] recovers it.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    endpoint: Option<crate::gate::Endpoint>,
    source: Option<std::io::Error>,
}

/// Why there is no path where no exit relay fits.
#[derive(Debug)]
struct NoExit;

impl std::fmt::Display for NoExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no exit relay fits")
    }
}

impl std::error::Error for NoExit {}

impl Error {
    pub(crate) fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            endpoint: None,
            source: None,
        }
    }

    pub(crate) fn io(kind: ErrorKind, source: std::io::Error) -> Self {
        Self {
            kind,
            endpoint: None,
            source: Some(source),
        }
    }

    /// Returns the failure of a circuit for which no exit relay fits.
    pub(crate) fn no_exit() -> Self {
        Self::io(ErrorKind::NoPath, std::io::Error::other(NoExit))
    }

    /// Returns whether it is one of [`Error::no_exit`].
    pub(crate) fn is_no_exit(&self) -> bool {
        let source = self.source.as_ref().and_then(std::io::Error::get_ref);
        source.is_some_and(<dyn std::error::Error + Send + Sync>::is::<NoExit>)
    }

    /// Returns the failure of a configuration that cannot be used, because
    /// of `why`.
    pub(crate) fn invalid_config(why: impl Into<String>) -> Self {
        Self::io(
            ErrorKind::InvalidConfig,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, why.into()),
        )
    }

    /// Returns the same failure, concerning `endpoint`.
    pub(crate) fn concerning(mut self, endpoint: crate::gate::Endpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Returns a failure of `kind` concerning `endpoint`.
    pub(crate) fn at(kind: ErrorKind, endpoint: crate::gate::Endpoint) -> Self {
        Self {
            kind,
            endpoint: Some(endpoint),
            source: None,
        }
    }

    /// Returns the endpoint the failure concerns, if any: where an operation
    /// the gate refused would have gone, the bridge or program at fault in
    /// the configuration, or the name that is local or was not found.
    pub fn endpoint(&self) -> Option<&crate::gate::Endpoint> {
        self.endpoint.as_ref()
    }

    /// Returns the kind of failure.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the crate's error carried by `error`, if it carries one.
    ///
    /// Every call of this crate that fails for a reason of Tor's returns an
    /// `io::Error` that holds one, with the closest `io::ErrorKind`. A
    /// stream through Tor that fails while being read or written holds one
    /// too, with the `io::ErrorKind` the Tor client gave it.
    pub fn of(error: &std::io::Error) -> Option<&Self> {
        error.get_ref().and_then(|inner| inner.downcast_ref())
    }
}

impl std::fmt::Display for Error {
    /// Writes the kind's description, followed by the source, and the
    /// endpoint of a refusal or of a configuration that cannot be used.
    /// Print the error alone: it already holds them. The name of a
    /// [`ErrorKind::LocalName`] or [`ErrorKind::NameNotFound`] is left out,
    /// and [`Error::endpoint`] gives it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let ErrorKind::Refused(exposure) = self.kind {
            return match &self.endpoint {
                Some(endpoint) => write!(f, "refused {exposure}, to {endpoint}"),
                None => write!(f, "refused {exposure}"),
            };
        }
        let what = self.kind.description();
        match &self.source {
            Some(source) => write!(f, "{what}: {source}")?,
            None => f.write_str(what)?,
        }
        match &self.endpoint {
            Some(endpoint) if self.kind == ErrorKind::InvalidConfig => write!(f, " ({endpoint})"),
            _ => Ok(()),
        }
    }
}

impl From<Error> for std::io::Error {
    /// Converts the failure into an I/O error of the closest kind, which
    /// keeps it as its source.
    fn from(error: Error) -> Self {
        use std::io::ErrorKind as Io;
        let kind = match error.kind {
            ErrorKind::WorkingDir => error
                .source
                .as_ref()
                .map_or(Io::Other, std::io::Error::kind),
            ErrorKind::TorUnreachable | ErrorKind::NoPath => Io::NetworkUnreachable,
            ErrorKind::OnionNoAnswer | ErrorKind::Bridge(_) => Io::HostUnreachable,
            #[cfg(feature = "fetch-bridges")]
            ErrorKind::NoBridges(why) => why.io_kind(),
            ErrorKind::Stopped => Io::NotConnected,
            ErrorKind::WayChanged => Io::ConnectionReset,
            ErrorKind::Obsolete => Io::Unsupported,
            ErrorKind::InvalidConfig
            | ErrorKind::InvalidAddress
            | ErrorKind::InvalidOnion
            | ErrorKind::InvalidClients => Io::InvalidInput,
            ErrorKind::NameNotFound | ErrorKind::LocalName | ErrorKind::OnionNotFound => {
                Io::NotFound
            }
            ErrorKind::ConnectionRefused | ErrorKind::ExitRefused => Io::ConnectionRefused,
            ErrorKind::TimedOut => Io::TimedOut,
            ErrorKind::Reset => Io::ConnectionReset,
            ErrorKind::Closed => Io::ConnectionAborted,
            ErrorKind::Refused(_) | ErrorKind::OnionNeedsKey | ErrorKind::OnionWrongKey => {
                Io::PermissionDenied
            }
            ErrorKind::OnionKeyInUse => Io::ResourceBusy,
            ErrorKind::LookupFailed | ErrorKind::NotPublished | ErrorKind::Failed => Io::Other,
        };
        std::io::Error::new(kind, error)
    }
}

impl std::error::Error for Error {
    /// Returns the source of the system's error that caused this one, if it
    /// has one.
    ///
    /// The system's error itself is not returned: [`Display`] already
    /// writes it, and a reporter that walks the chain of sources would
    /// print it twice. Each message in the chain appears once.
    ///
    /// [`Display`]: std::fmt::Display
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().and_then(std::error::Error::source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::{Endpoint, Exposure};
    use std::io::ErrorKind as Io;

    /// Every kind, with the I/O kind it becomes. The match fails to
    /// compile when a kind is added, so none is left out.
    fn every_kind() -> Vec<(ErrorKind, Io)> {
        let kinds = [
            ErrorKind::InvalidConfig,
            ErrorKind::WorkingDir,
            ErrorKind::TorUnreachable,
            ErrorKind::Bridge(crate::bridge::Stage::Connection),
            #[cfg(feature = "fetch-bridges")]
            ErrorKind::NoBridges(crate::bridge::NotFetched::Unreachable),
            #[cfg(feature = "fetch-bridges")]
            ErrorKind::NoBridges(crate::bridge::NotFetched::NoneForCountry),
            #[cfg(feature = "fetch-bridges")]
            ErrorKind::NoBridges(crate::bridge::NotFetched::TooOften),
            ErrorKind::Stopped,
            ErrorKind::WayChanged,
            ErrorKind::Obsolete,
            ErrorKind::InvalidAddress,
            ErrorKind::NameNotFound,
            ErrorKind::LocalName,
            ErrorKind::LookupFailed,
            ErrorKind::ConnectionRefused,
            ErrorKind::ExitRefused,
            ErrorKind::TimedOut,
            ErrorKind::NoPath,
            ErrorKind::Reset,
            ErrorKind::Closed,
            ErrorKind::Refused(Exposure::Loopback),
            ErrorKind::InvalidOnion,
            ErrorKind::OnionNotFound,
            ErrorKind::OnionNoAnswer,
            ErrorKind::OnionNeedsKey,
            ErrorKind::OnionWrongKey,
            ErrorKind::OnionKeyInUse,
            ErrorKind::NotPublished,
            ErrorKind::InvalidClients,
            ErrorKind::Failed,
        ];
        kinds
            .into_iter()
            .map(|kind| {
                let io = match kind {
                    ErrorKind::InvalidConfig
                    | ErrorKind::InvalidAddress
                    | ErrorKind::InvalidOnion
                    | ErrorKind::InvalidClients => Io::InvalidInput,
                    // Without a source; with one, the source's kind.
                    ErrorKind::WorkingDir | ErrorKind::LookupFailed | ErrorKind::NotPublished => {
                        Io::Other
                    }
                    ErrorKind::Failed => Io::Other,
                    ErrorKind::TorUnreachable | ErrorKind::NoPath => Io::NetworkUnreachable,
                    ErrorKind::Stopped => Io::NotConnected,
                    ErrorKind::WayChanged => Io::ConnectionReset,
                    ErrorKind::Obsolete => Io::Unsupported,
                    ErrorKind::NameNotFound | ErrorKind::LocalName | ErrorKind::OnionNotFound => {
                        Io::NotFound
                    }
                    ErrorKind::ConnectionRefused | ErrorKind::ExitRefused => Io::ConnectionRefused,
                    ErrorKind::TimedOut => Io::TimedOut,
                    ErrorKind::Reset => Io::ConnectionReset,
                    ErrorKind::Closed => Io::ConnectionAborted,
                    ErrorKind::OnionNoAnswer | ErrorKind::Bridge(_) => Io::HostUnreachable,
                    #[cfg(feature = "fetch-bridges")]
                    ErrorKind::NoBridges(why) => match why {
                        crate::bridge::NotFetched::Unreachable => Io::HostUnreachable,
                        crate::bridge::NotFetched::Refused => Io::ConnectionRefused,
                        crate::bridge::NotFetched::TooOften => Io::QuotaExceeded,
                        _ => Io::NotFound,
                    },
                    ErrorKind::OnionKeyInUse => Io::ResourceBusy,
                    ErrorKind::Refused(_) | ErrorKind::OnionNeedsKey | ErrorKind::OnionWrongKey => {
                        Io::PermissionDenied
                    }
                };
                (kind, io)
            })
            .collect()
    }

    #[test]
    fn a_chain_of_sources_names_each_cause_once() {
        #[derive(Debug)]
        struct Deeper;
        impl std::fmt::Display for Deeper {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the disk is read-only")
            }
        }
        impl std::error::Error for Deeper {}
        #[derive(Debug)]
        struct Cause(Deeper);
        impl std::fmt::Display for Cause {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("no room")
            }
        }
        impl std::error::Error for Cause {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        // Each error's message, followed by those of its sources.
        fn chain(error: &dyn std::error::Error) -> Vec<String> {
            std::iter::successors(Some(error), |error| error.source())
                .map(ToString::to_string)
                .collect()
        }
        let error = Error::io(ErrorKind::WorkingDir, std::io::Error::other(Cause(Deeper)));
        let expected = [
            "could not make the working folder: no room",
            "the disk is read-only",
        ];
        assert_eq!(chain(&error), expected);
        // The same holds for the `io::Error` that carries it to the caller.
        let carried = std::io::Error::from(error);
        assert_eq!(chain(&carried), expected);
        // A cause with no source of its own ends the chain.
        let error = Error::io(ErrorKind::WorkingDir, std::io::Error::other("full"));
        assert_eq!(chain(&error), ["could not make the working folder: full"]);
    }

    #[test]
    fn every_kind_becomes_the_io_kind_applications_match_on() {
        for (kind, io) in every_kind() {
            let error: std::io::Error = Error::new(kind).into();
            assert_eq!(error.kind(), io, "{kind:?}");
            // The crate's error is kept, and found again.
            assert_eq!(Error::of(&error).map(Error::kind), Some(kind));
            assert_ne!(error.to_string(), "");
        }
        // The working folder's failure takes its kind from the system's.
        let denied = std::io::Error::from(Io::PermissionDenied);
        let error: std::io::Error = Error::io(ErrorKind::WorkingDir, denied).into();
        assert_eq!(error.kind(), Io::PermissionDenied);
        // Another error that is not the crate's is no crate error.
        assert!(Error::of(&std::io::Error::other("elsewhere")).is_none());
    }

    #[test]
    fn a_message_says_what_happened_and_hides_what_it_should() {
        let to = Endpoint::Inet("127.0.0.1:9".parse().unwrap());
        assert_eq!(
            Error::at(ErrorKind::Refused(Exposure::Loopback), to.clone()).to_string(),
            "refused a direct connection to this machine, to 127.0.0.1:9"
        );
        // A refusal with no endpoint names the exposure alone.
        assert_eq!(
            Error::new(ErrorKind::Refused(Exposure::Loopback)).to_string(),
            "refused a direct connection to this machine"
        );
        // A name that was not found is left out of the message, which ends
        // up in logs; the endpoint gives it.
        let name = Endpoint::Name("secret.example".to_owned());
        let error = Error::at(ErrorKind::NameNotFound, name.clone());
        assert_eq!(error.to_string(), "the name does not exist");
        assert_eq!(error.endpoint(), Some(&name));
        // Only a configuration names where it went wrong.
        assert_eq!(
            Error::invalid_config("no").concerning(to).to_string(),
            "the configuration cannot be used: no (127.0.0.1:9)"
        );
        let source = std::io::Error::other("the cause");
        assert_eq!(
            Error::io(ErrorKind::Failed, source).to_string(),
            "the operation through Tor failed: the cause"
        );
    }
}

//! The exposure gate: every way a connection can leave Tor's protection,
//! and the zones of addresses that decide it.
//!
//! The crate asks the gate before it does anything that exposes the
//! application. If the configuration does not refuse the exposure, the
//! operation goes ahead and the application gets an
//! [`Event::Exposed`](crate::Event::Exposed) so it can warn the user;
//! otherwise it fails with `io::ErrorKind::PermissionDenied`.
//! [`Config::refuse`](crate::Config::refuse) and
//! [`Net::refusing`](crate::Net::refusing) refuse one [`Exposure`], and
//! strict mode refuses them all.
//!
//! An address's [`Zone`] says how a connection to it goes: through Tor, or
//! directly as one of the exposures. The Tor client's own connections go
//! to relays, and [`bootstrap_relays`] lists those it may reach before it
//! has a directory.

use std::collections::HashSet;

pub use crate::net::zone::{Zone, is_destination};

/// Returns the addresses of the relays the Tor client may connect to before
/// it has a list of the network's relays: the public Tor network's fallback
/// directories, as the client is built with them.
///
/// Once the client has a directory, it connects to the relays the directory
/// lists, which change hourly and which no fixed list holds; a check of what
/// a process connects to takes those from the directory itself. A session
/// with bridges connects to its bridges alone, and one on a private network
/// to that network's relays, so neither uses these.
pub fn bootstrap_relays() -> Vec<std::net::SocketAddr> {
    crate::arti::fallback_relays()
}

/// A way a connection leaves Tor's protection: by going directly to this
/// machine or the local network, or through something the crate cannot
/// see into.
///
/// Each exposure is admitted and reported with
/// [`Event::Exposed`](crate::Event::Exposed), unless the configuration
/// refuses it. They are ordered as they are declared, the order of
/// [`Exposure::ALL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Exposure {
    /// A connection, listener or datagram socket on a loopback address,
    /// outside Tor. It stays on this machine.
    ///
    /// The one listener on loopback that is not an exposure is a system
    /// socket's own pair on Windows
    /// ([`io::system_socket`](crate::io::system_socket)): a listener for
    /// one connection, checked to come from the same process, which joins
    /// two ends of it.
    Loopback,
    /// A connection, listener or datagram socket on a local network
    /// address, outside Tor. The local network sees it, and a VPN or a
    /// gateway can carry it further.
    LocalNetwork,
    /// A Unix socket, outside Tor. It leads wherever the process at the
    /// other end takes it.
    UnixSocket,
    /// A named pipe on this machine, outside Tor: a Windows named pipe, or
    /// a FIFO on Unix opened by its path. It leads wherever the process at
    /// the other end takes it. A Windows pipe on another machine is never
    /// reached, since that would go over the network.
    NamedPipe,
    /// A pluggable transport: a program the Tor client starts, which makes
    /// its own connections to the network, outside the crate's connections
    /// to relays and outside what the gate can see. A transport built in,
    /// such as obfs4, is not this exposure: the crate makes its connection
    /// as it does any other to a relay.
    Transport,
    /// Multipath TCP requested on a direct connection. The system may open
    /// further subflows to addresses the far side announces, which the
    /// crate cannot check.
    Multipath,
}

impl Exposure {
    /// Every exposure, in declaration order.
    ///
    /// It is a slice: a new exposure in a later release changes its length,
    /// not its type.
    pub const ALL: &'static [Self] = &Self::LISTED;

    /// The array [`Exposure::ALL`] lends, built from [`Exposure::after`].
    const LISTED: [Self; 6] = {
        let mut all = [Self::Loopback; 6];
        let mut listed = 0;
        let mut next = Some(Self::Loopback);
        while let Some(exposure) = next {
            all[listed] = exposure;
            listed += 1;
            next = exposure.after();
        }
        assert!(listed == all.len(), "an exposure is missing from the list");
        all
    };

    /// Returns the exposure declared after this one, or `None` after the
    /// last.
    ///
    /// Every variant is matched by name, with no catch-all arm, so a new
    /// variant does not compile until it has its place here. The same goes
    /// for [`Exposure::ALL`], which is built from this and fails to compile
    /// if its length is not the number of variants.
    const fn after(self) -> Option<Self> {
        match self {
            Self::Loopback => Some(Self::LocalNetwork),
            Self::LocalNetwork => Some(Self::UnixSocket),
            Self::UnixSocket => Some(Self::NamedPipe),
            Self::NamedPipe => Some(Self::Transport),
            Self::Transport => Some(Self::Multipath),
            Self::Multipath => None,
        }
    }

    /// Returns a short description, as used in messages.
    pub fn description(self) -> &'static str {
        match self {
            Self::Loopback => "a direct connection to this machine",
            Self::LocalNetwork => "a direct connection to the local network",
            Self::UnixSocket => "a Unix socket",
            Self::NamedPipe => "a named pipe",
            Self::Transport => "a pluggable transport, a program that reaches the network itself",
            Self::Multipath => {
                "Multipath TCP, which may connect to addresses the far side announces"
            }
        }
    }

    /// Returns the exposure of a direct connection to an address in
    /// `zone`, or `None` for an address reached through Tor.
    pub(crate) fn of(zone: Zone) -> Option<Self> {
        match zone {
            Zone::Loopback => Some(Self::Loopback),
            Zone::LocalNetwork => Some(Self::LocalNetwork),
            Zone::Tor => None,
        }
    }
}

impl std::fmt::Display for Exposure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.description())
    }
}

/// Where a connection or socket that the gate admits or refuses goes: an
/// address, a Unix socket, a named pipe or a FIFO.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Endpoint {
    /// An address and port.
    Inet(std::net::SocketAddr),
    /// A Unix socket, by its path.
    Unix(std::path::PathBuf),
    /// A Unix socket in Linux's abstract namespace, by its name.
    Abstract(Vec<u8>),
    /// A Unix socket bound to no name.
    Unnamed,
    /// A host name: one whose every address a lookup would return is in a
    /// refused zone, or one that is local or was not found.
    Name(String),
    /// A Windows named pipe, by its name in the form `\\.\pipe\name`.
    NamedPipe(String),
    /// A FIFO, a Unix named pipe, by its path.
    Fifo(std::path::PathBuf),
    /// A program, by its path: a pluggable transport's.
    Program(std::path::PathBuf),
}

impl std::fmt::Display for Endpoint {
    /// Writes an address as addresses are written, a path as a path, and an
    /// abstract name after `@`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inet(address) => address.fmt(f),
            Self::Unix(path) => path.display().fmt(f),
            Self::Abstract(name) => write!(f, "@{}", String::from_utf8_lossy(name)),
            Self::Unnamed => f.write_str("an unnamed socket"),
            Self::Name(name) => f.write_str(name),
            Self::NamedPipe(name) => f.write_str(name),
            Self::Fifo(path) => path.display().fmt(f),
            Self::Program(path) => path.display().fmt(f),
        }
    }
}

impl From<std::net::SocketAddr> for Endpoint {
    fn from(address: std::net::SocketAddr) -> Self {
        Self::Inet(address)
    }
}

impl From<&std::path::Path> for Endpoint {
    fn from(path: &std::path::Path) -> Self {
        Self::Unix(path.to_owned())
    }
}

/// Returns the error for refusing `exposure` to `to`.
pub(crate) fn refusal(exposure: Exposure, to: &Endpoint) -> std::io::Error {
    crate::Error::at(crate::ErrorKind::Refused(exposure), to.clone()).into()
}

/// Returns what the Tor client exposes as it starts and runs, before any of
/// it starts: the program of each of `transports`, which the client starts,
/// which reaches the network itself, and which the client reaches on
/// loopback; and each of `bridges` at a private address, which the client
/// or a transport's program connects to directly.
///
/// The session admits each through its gate as it is used, and a handle
/// that refuses one neither starts the client nor uses it.
pub(crate) fn at_start<'a>(
    transports: &'a [crate::bridge::Transport],
    bridges: &'a [crate::bridge::Bridge],
) -> impl Iterator<Item = (Exposure, Endpoint)> + 'a {
    let programs = transports.iter().flat_map(|transport| {
        let program = || Endpoint::Program(transport.program().to_owned());
        [
            (Exposure::Transport, program()),
            (Exposure::Loopback, program()),
        ]
    });
    let private = bridges.iter().filter_map(|bridge| {
        Exposure::of(crate::net::zone::zone_of(bridge.addr()))
            .map(|exposure| (exposure, Endpoint::Inet(bridge.addr())))
    });
    programs.chain(private)
}

/// The exposures a configuration or a handle refuses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Gate {
    /// Strict mode: every exposure is refused, whatever is listed, including
    /// any added to the crate later.
    all: bool,
    refused: HashSet<Exposure>,
}

impl Gate {
    pub(crate) fn refuse(&mut self, exposure: Exposure) {
        self.refused.insert(exposure);
    }

    pub(crate) fn refuse_all(&mut self) {
        self.all = true;
    }

    pub(crate) fn refuses(&self, exposure: Exposure) -> bool {
        self.all || self.refused.contains(&exposure)
    }

    /// Fails with the refusal of the first of `exposures` that this
    /// refuses. Nothing is reported; whoever goes ahead admits each one.
    pub(crate) fn refuses_none(
        &self,
        exposures: impl IntoIterator<Item = (Exposure, Endpoint)>,
    ) -> std::io::Result<()> {
        match exposures
            .into_iter()
            .find(|(exposure, _)| self.refuses(*exposure))
        {
            Some((exposure, to)) => Err(refusal(exposure, &to)),
            None => Ok(()),
        }
    }

    /// Admits `exposure` and reports it to `report`, or refuses it. `to`
    /// names where it goes, for the event and the error.
    pub(crate) fn admit(
        &self,
        exposure: Exposure,
        to: &Endpoint,
        report: &dyn Fn(crate::Event),
    ) -> std::io::Result<()> {
        if self.refuses(exposure) {
            return Err(refusal(exposure, to));
        }
        report(crate::Event::Exposed {
            exposure,
            to: to.clone(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn ep(address: &str) -> Endpoint {
        Endpoint::Inet(address.parse().unwrap())
    }

    #[test]
    fn an_exposure_is_reported_or_refused_by_name() {
        let seen = Mutex::new(Vec::new());
        let report = |event| seen.lock().unwrap().push(event);
        let mut gate = Gate::default();
        assert!(
            gate.admit(Exposure::Loopback, &ep("127.0.0.1:80"), &report)
                .is_ok()
        );
        gate.refuse(Exposure::LocalNetwork);
        let refused = gate
            .admit(Exposure::LocalNetwork, &ep("10.0.0.1:80"), &report)
            .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        let why = crate::Error::of(&refused).unwrap();
        assert_eq!(
            why.kind(),
            crate::ErrorKind::Refused(Exposure::LocalNetwork)
        );
        assert_eq!(why.endpoint(), Some(&ep("10.0.0.1:80")));
        assert_eq!(
            refused.to_string(),
            "refused a direct connection to the local network, to 10.0.0.1:80"
        );
        assert!(
            gate.admit(Exposure::Loopback, &ep("[::1]:80"), &report)
                .is_ok()
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [
                crate::Event::Exposed {
                    exposure: Exposure::Loopback,
                    to: ep("127.0.0.1:80")
                },
                crate::Event::Exposed {
                    exposure: Exposure::Loopback,
                    to: ep("[::1]:80")
                },
            ]
        );
    }

    /// Returns every exposure, listed by a match the compiler checks for
    /// completeness: a variant added to the crate but not here fails to
    /// compile, and one left out of [`Exposure::ALL`] fails the tests that
    /// iterate over it.
    fn every_exposure() -> Vec<Exposure> {
        let place = |exposure| match exposure {
            Exposure::Loopback => 0,
            Exposure::LocalNetwork => 1,
            Exposure::UnixSocket => 2,
            Exposure::NamedPipe => 3,
            Exposure::Transport => 4,
            Exposure::Multipath => 5,
        };
        let mut all = Exposure::ALL.to_vec();
        all.sort_by_key(|exposure| place(*exposure));
        all.dedup();
        assert_eq!(
            all.iter()
                .map(|exposure| place(*exposure))
                .collect::<Vec<_>>(),
            (0..all.len()).collect::<Vec<_>>()
        );
        all
    }

    #[test]
    fn every_exposure_is_listed_once_and_named() {
        let all = every_exposure();
        assert_eq!(all.len(), Exposure::ALL.len());
        assert_eq!(all, Exposure::ALL);
        let names: HashSet<&str> = all.iter().map(|exposure| exposure.description()).collect();
        assert_eq!(names.len(), all.len());
        assert_eq!(
            Exposure::Multipath.to_string(),
            "Multipath TCP, which may connect to addresses the far side announces"
        );
    }

    #[test]
    fn strict_mode_refuses_every_exposure() {
        let mut gate = Gate::default();
        for exposure in every_exposure() {
            assert!(
                gate.admit(exposure, &ep("127.0.0.1:9"), &|_| {}).is_ok(),
                "{exposure:?}"
            );
        }
        gate.refuse_all();
        let told = Mutex::new(Vec::new());
        for exposure in every_exposure() {
            assert!(gate.refuses(exposure), "{exposure:?}");
            let refused = gate
                .admit(exposure, &ep("127.0.0.1:9"), &|event| {
                    told.lock().unwrap().push(event);
                })
                .unwrap_err();
            assert_eq!(
                crate::Error::of(&refused).map(crate::Error::kind),
                Some(crate::ErrorKind::Refused(exposure)),
                "{exposure:?}"
            );
        }
        // Nothing refused is reported as admitted.
        assert!(told.lock().unwrap().is_empty());
        // Strict mode is not a list of the exposures that existed when it
        // was written: it refuses on its own, with nothing listed.
        assert!(gate.refused.is_empty());
    }

    #[test]
    fn each_exposure_is_refused_on_its_own() {
        for refused in every_exposure() {
            let mut gate = Gate::default();
            gate.refuse(refused);
            for exposure in every_exposure() {
                assert_eq!(gate.refuses(exposure), exposure == refused);
            }
        }
    }

    #[test]
    fn what_a_start_exposes_is_refused_before_it() {
        let transport = crate::bridge::Transport::new(crate::bridge::A_PROGRAM, ["obfs4"]).unwrap();
        let transports = [transport];
        let program = || Endpoint::Program(crate::bridge::A_PROGRAM.into());
        let exposed: Vec<_> = at_start(&transports, &[]).collect();
        assert_eq!(
            exposed,
            [
                (Exposure::Transport, program()),
                (Exposure::Loopback, program())
            ]
        );
        assert_eq!(at_start(&[], &[]).count(), 0);
        let mut gate = Gate::default();
        assert!(gate.refuses_none(at_start(&transports, &[])).is_ok());
        gate.refuse(Exposure::Transport);
        let refused = gate.refuses_none(at_start(&transports, &[])).unwrap_err();
        assert_eq!(
            crate::Error::of(&refused).map(crate::Error::kind),
            Some(crate::ErrorKind::Refused(Exposure::Transport))
        );
        // The client reaches a transport's program on loopback.
        let mut loopback = Gate::default();
        loopback.refuse(Exposure::Loopback);
        assert!(loopback.refuses_none(at_start(&transports, &[])).is_err());
        assert!(gate.refuses_none(at_start(&[], &[])).is_ok());
        let mut strict = Gate::default();
        strict.refuse_all();
        assert!(strict.refuses_none(at_start(&transports, &[])).is_err());
        // A bridge at a private address is reached directly; one at a
        // public address through nothing a gate refuses.
        let bridge = |addr: &str| -> crate::bridge::Bridge {
            format!("{addr} 4352E58420E68F5E40BF7C74FADDCCD9D1349413")
                .parse()
                .unwrap()
        };
        let private = [bridge("127.0.0.1:9001")];
        assert_eq!(
            at_start(&[], &private).collect::<Vec<_>>(),
            [(
                Exposure::Loopback,
                Endpoint::Inet("127.0.0.1:9001".parse().unwrap())
            )]
        );
        assert!(strict.refuses_none(at_start(&[], &private)).is_err());
        assert!(
            strict
                .refuses_none(at_start(&[], &[bridge("192.0.2.7:443")]))
                .is_ok()
        );
    }
}

//! Bridges, pluggable transports, and the relays the Tor client connects
//! to.
//!
//! A bridge is a relay that is not listed in the Tor network's directory,
//! through which a client reaches the network where the listed relays are
//! blocked. A pluggable transport carries connections to bridges in a form a
//! censor does not recognize. obfs4, webtunnel, meek, dnstt and snowflake are
//! built in, each with the feature of its name, which is on by default; any other
//! is a program, given as a [`Transport`]. A session given bridges with
//! [`Config::bridge`](crate::Config::bridge) or
//! [`Reach::bridges`](crate::Reach::bridges) makes Tor's own connections to
//! them alone. [`Session::check_bridge`](crate::Session::check_bridge) tries a
//! bridge before it is used, and `Session::fetch_bridges` returns some that
//! the Tor Project gives. A [`Relay`] is what
//! [`Config::on_relay_socket`](crate::Config::on_relay_socket) is told of
//! each connection to a relay, and
//! [`Config::on_relay_udp_socket`](crate::Config::on_relay_udp_socket) of each
//! [`RelayUdpSocket`].

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub use crate::direct::RelayUdpSocket;
#[cfg(feature = "fetch-bridges")]
#[cfg_attr(docsrs, doc(cfg(feature = "fetch-bridges")))]
pub use crate::fetch::{NotFetched, Request};
pub use crate::lookup::Lookup;

/// A bridge, read from a bridge line in Tor's format.
///
/// The format is `[Bridge] [transport] address:port fingerprint [options]`,
/// where the fingerprint is the bridge's RSA identity in hexadecimal.
///
/// A bridge without a transport is reached like any relay, through the
/// crate's own connections. A bridge that names a transport, such as
/// `obfs4`, is reached through the [`Transport`] the session is given for
/// that name or, without one, through the transport built in.
///
/// A bridge line is a secret shared with those who need it: anyone who
/// learns it can have the bridge blocked. The `Debug` form shows only that
/// this is a bridge and which transport it names, and there is no
/// `Display` form. [`Bridge::line`] reveals the line, for an application
/// that writes it back to where it keeps it. The TLS library that webtunnel,
/// meek, dnstt and snowflake use logs the name of the server it connects to, as
/// the guide's Limitations say.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Bridge {
    addr: SocketAddr,
    transport: Option<String>,
    /// The line in Tor's format, without the word `Bridge`.
    line: String,
}

impl Bridge {
    /// Returns the address in the bridge's line: where Tor's connection goes
    /// or, with a transport that is a program, where most programs connect.
    /// That of a webtunnel, meek, dnstt or snowflake bridge can be a placeholder,
    /// as [`Bridge::with_addr`] says.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the name of the pluggable transport the bridge is reached
    /// through, if it names one.
    pub fn transport(&self) -> Option<&str> {
        self.transport.as_deref()
    }

    /// Returns the bridge line in Tor's format, without the word `Bridge`,
    /// which [`Bridge::from_str`](FromStr::from_str) reads back.
    ///
    /// This reveals the secret line: the bridge's address, its fingerprint
    /// and its transport's parameters. Keep it out of logs and away from
    /// anyone who should not know the bridge.
    pub fn line(&self) -> &str {
        &self.line
    }

    /// Returns this bridge at the address `addr`, with everything else as
    /// its line has it.
    ///
    /// A webtunnel bridge line names its web server in `url=`, and is given
    /// out with a placeholder in `2001:db8::/32` for the address. A meek
    /// line names the website in front of its server in `front=`, and its
    /// placeholder is in `192.0.2.0/24` or `2001:db8::/32`, as is that of a
    /// dnstt line, which names DNS resolvers, and of a snowflake line, which
    /// names what leads to its broker, and STUN servers. The address of a dnstt
    /// bridge is that of the first resolver in its line, and that of a snowflake
    /// bridge is the first website's that leads to the broker. The transport
    /// built in then has the name looked up outside Tor, since that is how
    /// Tor is reached. The system's resolver sends that question by its own
    /// ways, which
    /// [`Config::on_relay_socket`](crate::Config::on_relay_socket) does not
    /// set up. [`Config::bridge_lookup`](crate::Config::bridge_lookup) has the
    /// application make the lookup instead, or refuses a line that needs it.
    ///
    /// With the server's address in the line, its name is not looked up. The
    /// port is that of the `url`, which is 443 if it has none. The names of
    /// other resolvers, and of a snowflake line's other websites and STUN
    /// servers, still are.
    ///
    /// # Errors
    ///
    /// Fails with [`BridgeError::Malformed`] if the line would be longer
    /// than 4096 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use underneath::bridge::Bridge;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let given: Bridge = "webtunnel [2001:db8::1]:443 \
    ///                      4352E58420E68F5E40BF7C74FADDCCD9D1349413 \
    ///                      url=https://example.com/path"
    ///     .parse()?;
    /// let bridge = given.with_addr("192.0.2.7:443".parse()?)?;
    /// assert_eq!(bridge.addr(), "192.0.2.7:443".parse()?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_addr(&self, addr: SocketAddr) -> Result<Self, BridgeError> {
        // The line is Arti's own form of it: the transport, if any, and
        // the address, each followed by one space.
        let place = usize::from(self.transport.is_some());
        let addr = addr.to_string();
        let words: Vec<&str> = self
            .line
            .split(' ')
            .enumerate()
            .map(|(index, word)| if index == place { &addr } else { word })
            .collect();
        words.join(" ").parse()
    }
}

impl FromStr for Bridge {
    type Err = BridgeError;

    fn from_str(text: &str) -> Result<Self, BridgeError> {
        // Judged here, before Arti's parser reads it: a bridge line is one
        // line of text, and none is longer.
        if text.len() > LONGEST_LINE || text.contains(['\0', '\n', '\r']) {
            return Err(BridgeError::Malformed);
        }
        let (addr, transport, line) = crate::arti::read_bridge(text)?;
        Ok(Self {
            addr,
            transport,
            line,
        })
    }
}

impl std::fmt::Debug for Bridge {
    /// Shows the transport the bridge names, but not its address, its
    /// fingerprint or its transport's parameters, because debugging output
    /// ends up in logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// A stage of reaching a bridge, in the order they come. The one a bridge
/// failed at is in
/// [`ErrorKind::Bridge`](crate::ErrorKind::Bridge).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stage {
    /// The connection to the bridge: its address does not answer, or
    /// refuses, a name in the line that leads to it, such as that of a webtunnel
    /// bridge's server or a dnstt bridge's resolver, has no public address, or
    /// this machine has no network.
    Connection,
    /// The handshake of the bridge's pluggable transport: what is at the
    /// address does not speak it, the line's parameters are not the
    /// bridge's, or something on the way interferes.
    ///
    /// A transport's program does not say how far it came, so every
    /// failure up to Tor's handshake is this one, a program that does not
    /// run included, and so is a bridge that never answers in Tor's
    /// handshake.
    Transport,
    /// Tor's handshake: what was reached does not answer as a Tor relay, or
    /// this machine's clock is so far ahead that the bridge's certificate
    /// has expired by it, which the error's source then says.
    Handshake,
    /// The identity: a relay answered, and it is not the one whose
    /// fingerprint is in the line.
    Identity,
}

impl Stage {
    /// Returns what a failure at this stage is called in messages.
    pub(crate) fn failure(self) -> &'static str {
        match self {
            Self::Connection => "the bridge could not be connected to",
            Self::Transport => "the bridge did not answer through its transport",
            Self::Handshake => "the bridge did not answer as a Tor relay",
            Self::Identity => "the bridge is not the one its line names",
        }
    }
}

/// The error returned when a bridge line cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BridgeError {
    /// The line is not a bridge line: it lacks an address and port, or has
    /// an invalid fingerprint, an invalid transport name, or options that a
    /// bridge without a transport cannot take; or it is longer than 4096
    /// bytes, or holds a NUL byte or a line break.
    Malformed,
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => {
                "not a bridge line: a transport's name, if any, an address and port, then a \
                 fingerprint"
            }
        })
    }
}

impl std::error::Error for BridgeError {}

impl From<BridgeError> for std::io::Error {
    /// Converts the error into an I/O error of kind
    /// `io::ErrorKind::InvalidInput`, which keeps it as its source.
    fn from(error: BridgeError) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, error)
    }
}

/// A pluggable transport: a program the Tor client starts to carry the
/// connections to bridges that name one of its transports.
///
/// A bridge of a transport built in, which are obfs4, webtunnel, meek, dnstt and
/// snowflake, needs no program. One given for it all the same is used in place of the one
/// built in. The guide's section on bridges lists each transport, and what a
/// program does not have that one built in does.
///
/// The program makes its own connections to the network, outside the
/// crate's connections to relays and outside the exposure gate's view. It
/// is [`Exposure::Transport`](crate::gate::Exposure::Transport), which is
/// admitted when the client starts and when
/// [`Session::check_bridge`](crate::Session::check_bridge) tries a bridge
/// through it, or refused, as in strict mode. A handle that refuses it,
/// such as those from [`Net::strict`](crate::Net::strict) and
/// [`Net::refusing`](crate::Net::refusing), starts no client, and uses none
/// on a session that has one. The Tor client reaches the program
/// at a loopback address the program gives, which is also
/// [`Exposure::Loopback`](crate::gate::Exposure::Loopback): a session that
/// refuses loopback cannot use one, and `Session::new` fails.
///
/// The program runs as the user, with the process's environment plus the
/// variables of the pluggable transport protocol. What it does with the
/// rest of the environment, including any proxy setting, is up to the
/// program. Its standard error is the process's, so whatever it writes
/// there appears alongside the application's own. An application that
/// wants neither can give a program of its own that sets them up and runs
/// the transport.
///
/// The program is started when one of its bridges is first needed, and is
/// not ended with the session. The Tor client ends it the next time the
/// program writes to its standard output after the client has gone, which
/// an idle transport does not do, or when the process ends and its
/// standard input closes. Nor is it ended when a start leaves its bridges
/// for another way. A process therefore has one program left running, until
/// then, for each start of a session that went by such a bridge, and another
/// for each session that has tried bridges through one.
///
/// When the session starts, the program must be a file that only the user
/// or the system's administrator may change, and so must every folder
/// above it and every folder a symbolic link on the way leads through. A
/// folder that its group may write to, as `/usr/local/bin` is on some
/// systems, does not qualify. On Windows the only check is that it is a
/// file, since the system's permissions are not read there.
///
/// It is built like a [`std::process::Command`]: the program, then its
/// arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transport {
    program: PathBuf,
    names: Vec<String>,
    arguments: Vec<String>,
    /// Whether an argument was refused: more than [`MOST_ARGUMENTS`], one
    /// longer than [`LONGEST_ARGUMENT`], or one with a NUL byte. A session
    /// given the transport then fails to start, and says why.
    refused: bool,
}

/// The longest bridge line read, in bytes.
pub(crate) const LONGEST_LINE: usize = 4096;

/// The longest path of a transport's program, in bytes.
const LONGEST_PROGRAM: usize = 4096;

/// The most transports one program serves.
const MOST_NAMES: usize = 16;

/// The longest name of a transport, in bytes.
const LONGEST_NAME: usize = 64;

/// The most arguments a transport's program is started with.
const MOST_ARGUMENTS: usize = 64;

/// The longest argument of a transport's program, in bytes.
const LONGEST_ARGUMENT: usize = 4096;

impl Transport {
    /// Creates the transport for the program at `program`, serving the
    /// transports `names`, such as `obfs4`.
    ///
    /// `program` must be an absolute path, so nothing is looked up on the
    /// system's search path.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::RelativePath`] if the path is not
    /// absolute, or longer than 4096 bytes, or holds a NUL byte;
    /// [`TransportError::NoName`] if no names are given; and
    /// [`TransportError::InvalidName`] if a name is not a valid transport
    /// name in Tor's terms, a letter or `_` followed by letters, digits and
    /// `_`, at most 64 bytes, or if more than 16 are given.
    pub fn new(
        program: impl Into<PathBuf>,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, TransportError> {
        let program = program.into();
        let path = program.as_os_str();
        if !program.is_absolute()
            || path.len() > LONGEST_PROGRAM
            || path.as_encoded_bytes().contains(&0)
        {
            return Err(TransportError::RelativePath);
        }
        // One more than the most is enough to refuse too many.
        let names: Vec<String> = names
            .into_iter()
            .take(MOST_NAMES + 1)
            .map(Into::into)
            .collect();
        if names.is_empty() {
            return Err(TransportError::NoName);
        }
        let named = |name: &String| {
            let mut bytes = name.bytes();
            (1..=LONGEST_NAME).contains(&name.len())
                && bytes
                    .next()
                    .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                && crate::arti::is_transport_name(name)
        };
        if names.len() > MOST_NAMES || !names.iter().all(named) {
            return Err(TransportError::InvalidName);
        }
        Ok(Self {
            program,
            names,
            arguments: Vec::new(),
            refused: false,
        })
    }

    /// Adds `argument` to the arguments the program is started with.
    ///
    /// A session given the transport fails to start, and says why, if it
    /// has more than 64 arguments, or one longer than 4096 bytes or with a
    /// NUL byte; such an argument is not kept.
    #[must_use]
    pub fn arg(self, argument: impl Into<String>) -> Self {
        self.args(std::iter::once(argument))
    }

    /// Adds each of `arguments`, as [`Transport::arg`] does. At most one
    /// past the most it holds is taken from `arguments`.
    #[must_use]
    pub fn args(mut self, arguments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        for argument in arguments.into_iter().map(Into::into) {
            if self.arguments.len() >= MOST_ARGUMENTS
                || argument.len() > LONGEST_ARGUMENT
                || argument.contains('\0')
            {
                self.refused = true;
                break;
            }
            self.arguments.push(argument);
        }
        self
    }

    /// Returns whether an argument given was refused, which keeps a session
    /// from starting with the transport.
    pub(crate) fn refused(&self) -> bool {
        self.refused
    }

    /// Returns the program.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Returns the transports the program serves.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }

    /// Returns the arguments the program is started with.
    pub fn arguments(&self) -> impl Iterator<Item = &str> {
        self.arguments.iter().map(String::as_str)
    }

    /// Returns whether the program serves the transport `name`.
    pub(crate) fn serves(&self, name: &str) -> bool {
        self.names.iter().any(|served| served == name)
    }
}

/// The error returned when a [`Transport`] cannot be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportError {
    /// The program's path is not absolute.
    RelativePath,
    /// No transport was named.
    NoName,
    /// A name is not a valid transport name.
    InvalidName,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RelativePath => "a transport's program is given by its absolute path",
            Self::NoName => "a transport serves at least one transport, by its name",
            Self::InvalidName => {
                "not a transport's name: a letter or `_`, then letters, digits and `_`"
            }
        })
    }
}

impl std::error::Error for TransportError {}

impl From<TransportError> for std::io::Error {
    /// Converts the error into an I/O error of kind
    /// `io::ErrorKind::InvalidInput`, which keeps it as its source.
    fn from(error: TransportError) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, error)
    }
}

/// A relay that the Tor client is about to connect to, as
/// [`Config::on_relay_socket`](crate::Config::on_relay_socket) is told of it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Relay {
    addr: SocketAddr,
}

impl Relay {
    pub(crate) fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }

    /// Returns the address connected to: a relay's from the Tor network's
    /// directory, a bridge's, or that of the service that gives bridges. A
    /// webtunnel or meek bridge's and the service's can come from a lookup, a
    /// dnstt bridge's is that of the resolver asked, and a snowflake bridge's
    /// that of the website that leads to its broker.
    ///
    /// The UDP sockets of a snowflake bridge are for several machines, which are
    /// not known when a socket is made. For them it is the unspecified address
    /// of the socket's family, `0.0.0.0:0` or `[::]:0`.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

#[cfg(test)]
pub(crate) const A_PROGRAM: &str = if cfg!(windows) {
    r"C:\Tor\lyrebird.exe"
} else {
    "/usr/bin/lyrebird"
};

#[cfg(test)]
mod tests {
    use super::*;

    const FINGERPRINT: &str = "4352E58420E68F5E40BF7C74FADDCCD9D1349413";

    #[test]
    fn a_bridge_is_moved_to_another_address_with_the_rest_of_its_line() {
        let v6: SocketAddr = "[2001:db8::7]:8443".parse().unwrap();
        for line in [
            format!("192.0.2.7:443 {FINGERPRINT}"),
            format!(
                "Bridge webtunnel [2001:db8::1]:443 {FINGERPRINT} url=https://a.example/b ver=1"
            ),
        ] {
            let bridge: Bridge = line.parse().unwrap();
            let moved = bridge.with_addr(v6).unwrap();
            assert_eq!(moved.addr(), v6);
            assert_eq!(moved.transport(), bridge.transport());
            assert_ne!(moved, bridge);
            assert_eq!(moved.with_addr(bridge.addr()).unwrap(), bridge);
        }
        // The longest line there is has no room for a longer address.
        let line = format!("webtunnel 192.0.2.7:443 {FINGERPRINT} url=");
        let long = "x".repeat(LONGEST_LINE - line.len());
        let bridge: Bridge = format!("{line}{long}").parse().unwrap();
        assert_eq!(bridge.with_addr(v6), Err(BridgeError::Malformed));
    }

    #[test]
    fn a_bridge_line_is_read_as_tor_writes_it() {
        let bridge: Bridge = format!("Bridge 192.0.2.7:443 {FINGERPRINT}")
            .parse()
            .unwrap();
        assert_eq!(bridge.addr(), "192.0.2.7:443".parse().unwrap());
        assert_eq!(bridge.transport(), None);
        let again: Bridge = bridge.line().parse().unwrap();
        assert_eq!(again, bridge);
        assert!(!bridge.line().starts_with("Bridge"));
        let v6: Bridge = format!("[2001:db8::7]:9001 {FINGERPRINT}").parse().unwrap();
        assert_eq!(v6.addr(), "[2001:db8::7]:9001".parse().unwrap());
    }

    #[test]
    fn a_bridge_line_names_its_transport_and_keeps_its_options() {
        let line = format!("obfs4 192.0.2.7:443 {FINGERPRINT} cert=abc iat-mode=0");
        let bridge: Bridge = line.parse().unwrap();
        assert_eq!(bridge.transport(), Some("obfs4"));
        assert_eq!(bridge.addr(), "192.0.2.7:443".parse().unwrap());
        assert_eq!(bridge.line().parse::<Bridge>().unwrap(), bridge);
        assert!(bridge.line().contains("cert=abc"));
        let snowflake: Bridge = format!("Bridge snowflake 192.0.2.3:80 {FINGERPRINT}")
            .parse()
            .unwrap();
        assert_eq!(snowflake.transport(), Some("snowflake"));
    }

    #[test]
    fn a_bridge_written_for_debugging_shows_no_more_than_its_transport() {
        let bridge: Bridge = format!("obfs4 192.0.2.7:443 {FINGERPRINT} cert=abc iat-mode=0")
            .parse()
            .unwrap();
        let shown = format!("{bridge:?} {:?}", vec![bridge.clone()]);
        assert!(shown.contains("obfs4"), "{shown}");
        for secret in ["192.0.2.7", "443", FINGERPRINT, "cert", "abc", "iat-mode"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        let plain: Bridge = format!("192.0.2.7:443 {FINGERPRINT}").parse().unwrap();
        assert_eq!(format!("{plain:?}"), "Bridge { transport: None, .. }");
        // The line itself is written only when asked for.
        assert!(bridge.line().contains("cert=abc"));
    }

    #[test]
    fn what_is_no_bridge_line_is_refused() {
        for line in [
            String::new(),
            "Bridge".to_owned(),
            "192.0.2.7 4352E58420E68F5E40BF7C74FADDCCD9D1349413".to_owned(),
            "192.0.2.7:443".to_owned(),
            "192.0.2.7:443 not-a-fingerprint".to_owned(),
            format!("192.0.2.7:443 {FINGERPRINT} cert=abc"),
            format!("192.0.2.7:443 {FINGERPRINT} {FINGERPRINT}"),
            format!("bridge.example:443 {FINGERPRINT}"),
            format!("obfs-4 192.0.2.7:443 {FINGERPRINT}"),
        ] {
            assert_eq!(
                line.parse::<Bridge>(),
                Err(BridgeError::Malformed),
                "{line}"
            );
        }
    }

    #[test]
    fn a_transport_is_a_program_by_its_absolute_path_with_names_tor_takes() {
        let transport = Transport::new(A_PROGRAM, ["obfs4", "webtunnel"])
            .unwrap()
            .arg("-enableLogging")
            .args(["-logLevel", "ERROR"]);
        assert_eq!(transport.program(), Path::new(A_PROGRAM));
        assert_eq!(
            transport.names().collect::<Vec<_>>(),
            ["obfs4", "webtunnel"]
        );
        assert_eq!(
            transport.arguments().collect::<Vec<_>>(),
            ["-enableLogging", "-logLevel", "ERROR"]
        );
        assert!(transport.serves("webtunnel"));
        assert!(!transport.serves("snowflake"));
        assert_eq!(
            Transport::new("lyrebird", ["obfs4"]),
            Err(TransportError::RelativePath)
        );
        assert_eq!(
            Transport::new(A_PROGRAM, Vec::<String>::new()),
            Err(TransportError::NoName)
        );
        for bad in ["", "obfs-4", "4obfs", "ob fs"] {
            assert_eq!(
                Transport::new(A_PROGRAM, [bad]),
                Err(TransportError::InvalidName),
                "{bad}"
            );
        }
    }
}

//! Bridges, pluggable transports, and the relays the Tor client connects
//! to.
//!
//! A bridge is a relay that is not listed in the Tor network's directory,
//! through which a client reaches the network where the listed relays are
//! blocked. A pluggable transport is a program that carries connections to
//! bridges in a form a censor does not recognize. A session given bridges
//! makes Tor's own connections to them alone. A [`Relay`] is what
//! [`Config::on_relay_socket`](crate::Config::on_relay_socket) is told of
//! each such connection.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// A bridge, read from a bridge line in Tor's format.
///
/// The format is `[Bridge] [transport] address:port fingerprint [options]`,
/// where the fingerprint is the bridge's RSA identity in hexadecimal.
///
/// A bridge without a transport is reached like any relay, through the
/// crate's own connections. A bridge that names a transport, such as
/// `obfs4`, is reached through the [`Transport`] the session has for that
/// name.
///
/// A bridge line is a secret shared with those who need it: anyone who
/// learns it can have the bridge blocked. The `Debug` form shows only that
/// this is a bridge and which transport it names, and there is no
/// `Display` form. [`Bridge::line`] reveals the line, for an application
/// that writes it back to where it keeps it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Bridge {
    addr: SocketAddr,
    transport: Option<String>,
    /// The line in Tor's format, without the word `Bridge`.
    line: String,
}

impl Bridge {
    /// Returns the address of the bridge: where Tor's connection goes or,
    /// with a transport, where the transport's program connects.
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
}

impl FromStr for Bridge {
    type Err = BridgeError;

    fn from_str(text: &str) -> Result<Self, BridgeError> {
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

/// The error returned when a bridge line cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BridgeError {
    /// The line is not a bridge line: it lacks an address and port, or has
    /// an invalid fingerprint, an invalid transport name, or options that a
    /// bridge without a transport cannot take.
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
/// The program makes its own connections to the network, outside the
/// crate's connections to relays and outside the exposure gate's view. It
/// is [`Exposure::Transport`](crate::gate::Exposure::Transport), which is
/// admitted when the client starts, or refused, as in strict mode. A handle
/// that refuses it, such as those from
/// [`Net::strict`](crate::Net::strict) and
/// [`Net::refusing`](crate::Net::refusing), starts no client, and
/// uses none on a session that has one. The Tor client reaches the program
/// at a loopback address the program gives, which is also
/// [`Exposure::Loopback`](crate::gate::Exposure::Loopback): a session that
/// refuses loopback cannot use a transport, and says so when it starts.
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
/// standard input closes. A process that creates many sessions with
/// transports therefore has one program left running for each until then.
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
}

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
    /// absolute, [`TransportError::NoName`] if no names are given, and
    /// [`TransportError::InvalidName`] if a name is not a valid transport name
    /// in Tor's terms: a letter or `_`, followed by letters, digits and `_`.
    pub fn new(
        program: impl Into<PathBuf>,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, TransportError> {
        let program = program.into();
        if !program.is_absolute() {
            return Err(TransportError::RelativePath);
        }
        let names: Vec<String> = names.into_iter().map(Into::into).collect();
        if names.is_empty() {
            return Err(TransportError::NoName);
        }
        if !names
            .iter()
            .all(|name| crate::arti::is_transport_name(name))
        {
            return Err(TransportError::InvalidName);
        }
        Ok(Self {
            program,
            names,
            arguments: Vec::new(),
        })
    }

    /// Adds `argument` to the arguments the program is started with.
    #[must_use]
    pub fn arg(mut self, argument: impl Into<String>) -> Self {
        self.arguments.push(argument.into());
        self
    }

    /// Adds each of `arguments`, as [`Transport::arg`] does.
    #[must_use]
    pub fn args(mut self, arguments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.arguments.extend(arguments.into_iter().map(Into::into));
        self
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

    /// Returns the relay's address: one from the Tor network's directory,
    /// or a bridge's, never one that was looked up.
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

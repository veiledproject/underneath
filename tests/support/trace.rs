//! Runs a scenario in a copy of the test binary under `strace`, and finds
//! every sign in the record that something left the machine outside Tor.
//! Shared by the proof, which runs on the live Tor network, and the lab,
//! which runs on a private one.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Output};

/// The system calls to record: those that open sockets and files, bind and
/// listen on sockets, report the address the system gave a socket, and
/// start programs.
const TRACED: &str = "trace=socket,bind,listen,connect,sendto,sendmsg,sendmmsg,getsockname,\
                      open,openat,openat2,io_uring_setup,execve,execveat";

/// The proxy address in the environment a scenario runs with. Nothing
/// listens there, and nothing may connect to it.
const BAIT: &str = "127.0.0.1:9";

/// The socket families whose calls are parsed and checked: IP, Unix
/// sockets, and netlink, which talks only to this machine's kernel. A
/// socket of any other family fails the scenario.
const FAMILIES: &[&str] = &["AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK"];

/// Address families that name no peer: `AF_UNSPEC`, which disconnects a
/// datagram socket, and netlink, which reaches only the kernel.
const NO_ONE: &[&str] = &["AF_UNSPEC", "AF_NETLINK"];

/// The files of a kept state, in the application's folder under the cache
/// folder: the sealed state and the application's onion keys.
const KEPT_FILES: &[&str] = &["tor-state", "onion-keys"];

/// The in-memory folder where a working folder may be created, besides the
/// temporary folder the scenario is given.
const SHARED_MEMORY: &str = "/dev/shm";

/// Files that a resolver reads and the crate does not. The crate reads the
/// hosts file itself, so `/etc/hosts` is not listed; glibc's resolver reads
/// these whenever it reads that one.
const RESOLVER_FILES: &[&str] = &["/etc/resolv.conf", "/etc/host.conf", "/etc/gai.conf"];

/// The socket of systemd-resolved, which only answers host lookups.
const RESOLVER_SOCKETS: &[&str] = &["/run/systemd/resolve/"];

/// nscd's socket, which a host or user lookup would try.
const NSCD: &[&str] = &["/var/run/nscd/socket", "/run/nscd/socket"];

/// The files of the system's user database and its search configuration.
const USER_DATABASE_FILES: &[&str] = &["/etc/passwd", "/etc/group", "/etc/nsswitch.conf"];

/// Prints the Tor client's log to standard error, for a scenario run with
/// `UNDERNEATH_PROOF_TRACE` or `UNDERNEATH_LAB_TRACE`.
pub(crate) struct Printed;

impl tracing::Subscriber for Printed {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::DEBUG
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Line(String);
        impl tracing::field::Visit for Line {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write as _;
                let _ = write!(self.0, " {}={value:?}", field.name());
            }
        }
        static BEGAN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let began = BEGAN.get_or_init(std::time::Instant::now);
        let mut line = Line(String::new());
        event.record(&mut line);
        eprintln!(
            "{:.3} {} {}:{}",
            began.elapsed().as_secs_f64(),
            event.metadata().level(),
            event.metadata().target(),
            line.0
        );
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// A recorded system call that the checks care about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    /// An IP socket that is not a stream.
    Datagram(String),
    /// A raw, packet or ICMP socket. None may ever be created.
    Raw(String),
    /// The line of a call whose socket family or address the reader does
    /// not know or could not parse. It is never assumed to be harmless.
    Unread(String),
    Connect(SocketAddr),
    /// A socket that is not a stream, connected to an address. What it
    /// sends afterwards is recorded without an address.
    ConnectDatagram(SocketAddr),
    /// A datagram sent to an address.
    SendTo(SocketAddr),
    /// A datagram sent to a Unix socket.
    SendLocal(String),
    ConnectLocal(String),
    /// The address the system reports for a socket, which a program reads
    /// to learn the port it was given.
    Named(SocketAddr),
    /// The path of a program started.
    Run(String),
    /// A socket bound to an IP address.
    Bind(SocketAddr),
    /// A TCP socket bound to an address at any port, which reaches nothing
    /// until it listens or connects, and shows whether the machine has the
    /// address.
    Claim(SocketAddr),
    /// A socket listened on, with the IP address it was bound to, if any.
    Listen(Option<SocketAddr>),
    Open(String),
    IoUring,
}

/// Returns the file descriptor a call is made on, its first argument.
fn descriptor(arguments: &str) -> Option<u32> {
    arguments.split([',', ')']).next()?.trim().parse().ok()
}

/// Returns the file descriptor a call returns, as `strace` writes it after
/// the call.
fn returned(line: &str) -> Option<u32> {
    line.rsplit_once(" = ")?
        .1
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// How long a traced scenario may run before it is stopped and fails:
/// longer than any scenario's own patience, so a scenario that hangs ends
/// with a report of its own rather than with the job's time limit.
const LONGEST_RUN: std::time::Duration = std::time::Duration::from_mins(20);

/// Runs `command` to its end, or stops it once `limit` has passed and
/// fails, and returns what it wrote and how it ended.
fn output_within(command: &mut Command, limit: std::time::Duration) -> Output {
    use std::io::Read as _;
    use std::process::Stdio;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("strace, to trace the scenario");
    // Read while it runs, so a full pipe never holds it up. What it said is
    // collected as it comes, so a run that is stopped still shows it.
    let reader = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let filling = std::sync::Arc::clone(&said);
        let done = std::thread::spawn(move || {
            if let Some(mut pipe) = pipe {
                let mut chunk = [0; 4096];
                while let Ok(read @ 1..) = pipe.read(&mut chunk) {
                    filling.lock().unwrap().extend_from_slice(&chunk[..read]);
                }
            }
        });
        (said, done)
    };
    let stdout = reader(child.stdout.take().map(|pipe| Box::new(pipe) as _));
    let stderr = reader(child.stderr.take().map(|pipe| Box::new(pipe) as _));
    let until = std::time::Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().expect("the scenario's state") {
            break status;
        }
        if std::time::Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            let said = String::from_utf8_lossy(&stderr.0.lock().unwrap()).into_owned();
            panic!(
                "the scenario was still running after {limit:?}, and was stopped; it said:\n{said}"
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let _ = stdout.1.join();
    let _ = stderr.1.join();
    let taken = |said: std::sync::Arc<std::sync::Mutex<Vec<u8>>>| {
        std::mem::take(&mut *said.lock().unwrap())
    };
    Output {
        status,
        stdout: taken(stdout.0),
        stderr: taken(stderr.0),
    }
}

/// Returns the calls of a trace, each as one line without its thread id.
///
/// With `-f`, a call interrupted by another thread's call is written as two
/// lines, `connect(3, … <unfinished ...>` and later `<... connect
/// resumed>) = 0`, each prefixed by its thread id. What the system fills in
/// when the call ends, such as the messages of a `sendmmsg` with their
/// addresses, is on the second line. The two are joined at the position of
/// the second. A call that is never resumed, because the process ended
/// during it, is returned as its first line has it.
fn whole(log: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut unfinished: Vec<(&str, String)> = Vec::new();
    for line in log.lines() {
        let text = line.trim_start();
        let digits = text.len() - text.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let (thread, text) = text.split_at(digits);
        let text = text.trim_start();
        if let Some(start) = text.strip_suffix("<unfinished ...>") {
            unfinished.retain(|(other, _)| *other != thread);
            unfinished.push((thread, start.to_owned()));
            continue;
        }
        let resumed = text
            .strip_prefix("<... ")
            .and_then(|rest| rest.split_once(" resumed>"));
        match resumed {
            Some((name, end)) => {
                if let Some(at) = unfinished.iter().position(|(other, _)| *other == thread) {
                    lines.push(unfinished.swap_remove(at).1 + end);
                } else {
                    // The end of a call whose start the record does not
                    // hold: kept as a call that cannot be read.
                    lines.push(format!("{UNMATCHED}({name} resumed>{end}"));
                }
            }
            None => lines.push(text.to_owned()),
        }
    }
    lines.extend(unfinished.into_iter().map(|(_, start)| start));
    lines
}

/// The name given to the end of a call whose start the record does not
/// hold, which [`calls`] keeps as a call that cannot be read.
const UNMATCHED: &str = "unmatched";

/// Returns the family of the address in `arguments`, as `strace` writes it,
/// or an empty string if there is none.
fn family(arguments: &str) -> &str {
    arguments
        .split_once("sa_family=")
        .and_then(|(_, rest)| rest.split([',', '}']).next())
        .unwrap_or("")
        .trim()
}

/// Returns a line of the record, truncated to fit in a message.
fn shown(name: &str, rest: &str) -> String {
    let line = format!("{name}({rest}");
    match line.char_indices().nth(300) {
        Some((end, _)) => format!("{}…", &line[..end]),
        None => line,
    }
}

/// Parses `strace`'s record into the calls the checks care about, each from
/// the line where it starts. A call with an address the reader cannot
/// parse, or on a socket of an unknown family, becomes [`Call::Unread`], so
/// that nothing not understood is skipped.
pub(crate) fn calls(log: &str) -> Vec<Call> {
    let mut found = Vec::new();
    // What each socket is bound to, by file descriptor, which all threads
    // of the scenario's single process share: an IP address, or `None` for
    // another kind of address, such as a Unix socket's.
    let mut bound = std::collections::HashMap::new();
    // Whether each socket is a stream, by file descriptor.
    let mut streams = std::collections::HashMap::new();
    for line in whole(log) {
        let Some((name, rest)) = line.split_once('(') else {
            continue;
        };
        match name {
            "socket" => {
                let of = rest.split([',', ')']).next().unwrap_or("").trim();
                let ip = of == "AF_INET" || of == "AF_INET6";
                let stream = rest.contains("SOCK_STREAM");
                // A new socket that reuses a descriptor is not bound yet.
                if let Some(socket) = returned(rest) {
                    bound.remove(&socket);
                    streams.insert(socket, stream);
                }
                // Netlink sockets have the raw type, but reach only the
                // kernel.
                let raw = of == "AF_PACKET"
                    || rest.contains("SOCK_PACKET")
                    || (ip && (rest.contains("SOCK_RAW") || rest.contains("IPPROTO_ICMP")));
                if raw {
                    found.push(Call::Raw(rest.to_owned()));
                } else if !FAMILIES.contains(&of) {
                    found.push(Call::Unread(shown(name, rest)));
                } else if ip && !stream {
                    found.push(Call::Datagram(rest.to_owned()));
                }
            }
            "bind" => {
                let address = socket_address(rest);
                // The attempt is checked whatever came of it, but only a
                // bind that worked tells where the socket listens.
                if let Some(socket) = descriptor(rest)
                    && returned(rest) == Some(0)
                {
                    bound.insert(socket, address);
                }
                match address {
                    Some(address)
                        if address.port() == 0
                            && !address.ip().is_unspecified()
                            && descriptor(rest).and_then(|socket| streams.get(&socket))
                                == Some(&true) =>
                    {
                        found.push(Call::Claim(address));
                    }
                    Some(address) => found.push(Call::Bind(address)),
                    // A Unix socket's path, or a netlink address.
                    None if matches!(family(rest), "AF_UNIX" | "AF_NETLINK") => {}
                    None => found.push(Call::Unread(shown(name, rest))),
                }
            }
            "listen" => match descriptor(rest).and_then(|socket| bound.get(&socket)) {
                Some(Some(address)) => found.push(Call::Listen(Some(*address))),
                // A Unix socket, which the network cannot reach.
                Some(None) => {}
                None => found.push(Call::Listen(None)),
            },
            "sendto" | "sendmsg" | "sendmmsg" => {
                found.extend(sent_to(name, rest));
            }
            "connect" => {
                let stream = descriptor(rest).and_then(|socket| streams.get(&socket));
                if let Some(path) = quoted_after(rest, "sun_path=") {
                    found.push(Call::ConnectLocal(path));
                } else if let Some(address) = socket_address(rest) {
                    found.push(if stream == Some(&false) {
                        Call::ConnectDatagram(address)
                    } else {
                        Call::Connect(address)
                    });
                } else if !NO_ONE.contains(&family(rest)) {
                    found.push(Call::Unread(shown(name, rest)));
                }
            }
            "getsockname" => {
                if let Some(address) = socket_address(rest) {
                    found.push(Call::Named(address));
                }
            }
            "open" | "openat" | "openat2" => {
                if let Some(path) = quoted_after(rest, "") {
                    found.push(Call::Open(path));
                }
            }
            "execve" | "execveat" => {
                // A program with no path, such as one run from an open
                // file, cannot be one the scenario named.
                found.push(Call::Run(quoted_after(rest, "").unwrap_or_default()));
            }
            "io_uring_setup" => found.push(Call::IoUring),
            UNMATCHED => found.push(Call::Unread(shown(name, rest))),
            _ => {}
        }
    }
    found
}

/// Returns the first quoted string after `marker`.
fn quoted_after(text: &str, marker: &str) -> Option<String> {
    let start = text.find(marker)? + marker.len();
    let rest = &text[start..];
    let open = rest.find('"')? + 1;
    let close = rest[open..].find('"')? + open;
    Some(rest[open..close].to_owned())
}

/// Returns the IPv4 or IPv6 address of a call, as `strace` writes it.
fn socket_address(arguments: &str) -> Option<SocketAddr> {
    let port = arguments
        .split_once("_port=htons(")?
        .1
        .split_once(')')?
        .0
        .parse()
        .ok()?;
    let ip: IpAddr = if arguments.contains("sa_family=AF_INET6") {
        quoted_after(arguments, "inet_pton(AF_INET6, ")?
            .parse()
            .ok()?
    } else if arguments.contains("sa_family=AF_INET") {
        quoted_after(arguments, "inet_addr(")?.parse().ok()?
    } else {
        return None;
    };
    Some(SocketAddr::new(ip, port))
}

/// Returns the destination of each message a sending call sends, as
/// `strace` writes it: one for `sendto` and `sendmsg`, and one per message
/// of a `sendmmsg`. A message on a connected socket has no address and
/// yields nothing.
fn sent_to(name: &str, arguments: &str) -> Vec<Call> {
    let starts: Vec<usize> = arguments
        .match_indices("sa_family=")
        .map(|(at, _)| at)
        .collect();
    // An address that `strace` could not read is written as a pointer, not
    // as `NULL`: no address read is not the same as no address given.
    let addressless = match name {
        // A call `strace` wrote in two parts has a blank before the `)`.
        "sendto" => arguments
            .match_indices("NULL, 0")
            .any(|(at, found)| arguments[at + found.len()..].trim_start().starts_with(')')),
        _ => !arguments.contains("msg_name=0x"),
    };
    if starts.is_empty() && !addressless {
        return vec![Call::Unread(shown(name, arguments))];
    }
    // A message among several whose address was not read: the others are
    // read, and this one is kept as a call that cannot be.
    let mut read = Vec::new();
    if name != "sendto" && arguments.contains("msg_name=0x") {
        read.push(Call::Unread(shown(name, arguments)));
    }
    read.extend(starts.iter().enumerate().filter_map(|(index, start)| {
        let end = starts.get(index + 1).copied().unwrap_or(arguments.len());
        let address = &arguments[*start..end];
        if let Some(to) = socket_address(address) {
            Some(Call::SendTo(to))
        } else if let Some(path) = quoted_after(address, "sun_path=") {
            Some(Call::SendLocal(path))
        } else if NO_ONE.contains(&family(address)) || family(address) == "AF_UNIX" {
            // The kernel, or the unnamed peer of a socket pair.
            None
        } else {
            Some(Call::Unread(shown(name, arguments)))
        }
    }));
    read
}

/// Returns whether an address is in a private range, which is reached
/// directly.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

/// What a scenario allows besides Tor.
#[derive(Default)]
pub(crate) struct Allowed<'a> {
    /// Private addresses it connects to and listens on.
    pub(crate) connections: &'a [SocketAddr],
    /// Private addresses it sends datagrams to and receives them on.
    pub(crate) datagrams: &'a [SocketAddr],
    /// The resolvers it asks: that of the system, for the name of a bridge's
    /// own server, and one that a bridge is reached through. What they are
    /// asked is checked by whoever runs them.
    pub(crate) resolvers: &'a [SocketAddr],
    /// Whether a bridge is reached by volunteers, to which it sends datagrams
    /// at whatever addresses and ports they give: in the lab, any of its
    /// network's block.
    pub(crate) volunteers: bool,
    /// The local ports it binds Tor's relay connections to, on every
    /// interface, since those connections leave this machine.
    pub(crate) relay_ports: Option<std::ops::RangeInclusive<u16>>,
    /// Whether it runs a pluggable transport, whose program listens on a
    /// loopback address for the Tor client to connect to.
    pub(crate) transport: bool,
    /// The paths of the programs it starts, such as a transport's.
    pub(crate) programs: &'a [&'a str],
    /// The public addresses it names and reaches through Tor. None may be a
    /// relay's, or a direct connection there would pass for one of Tor's.
    pub(crate) through_tor: &'a [SocketAddr],
    /// The applications whose state it keeps, and whose sealed state and
    /// onion keys it may leave in the cache folder.
    pub(crate) kept: &'a [&'a str],
    /// The files it writes in its home folder, which it may leave there.
    pub(crate) left: &'a [&'a str],
}

/// Returns whether `ip` is in 198.18.0.0/15, the block for testing networks.
fn is_of_the_lab(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if matches!(ip.octets(), [198, 18 | 19, ..]))
}

/// Returns what is wrong with the calls of one run, if anything.
pub(crate) fn leaks(
    calls: &[Call],
    relays: &HashSet<SocketAddr>,
    allowed: &Allowed,
) -> Vec<String> {
    let mut wrong = Vec::new();
    let bait = BAIT.parse().ok();
    let is_named = |address: &SocketAddr| {
        let mut named = allowed.connections.iter().chain(allowed.datagrams);
        (allowed.transport && address.ip().is_loopback())
            || named.any(|named| named.ip() == address.ip())
    };
    // The loopback addresses the system gave this run's sockets. A
    // transport's program reads the one it listens on, to tell the Tor
    // client where to connect.
    let given: HashSet<SocketAddr> = calls
        .iter()
        .filter_map(|call| match call {
            Call::Named(address) if address.ip().is_loopback() => Some(*address),
            _ => None,
        })
        .collect();
    for call in calls {
        match call {
            Call::Connect(address) | Call::ConnectDatagram(address) if Some(*address) == bait => {
                wrong.push(format!(
                    "connected to {address}, where the proxy settings of the environment lead"
                ));
            }
            // The system's lookup of a bridge's server: its files, and
            // questions to its resolver.
            Call::ConnectDatagram(address) | Call::SendTo(address)
                if allowed.resolvers.contains(address) => {}
            Call::SendTo(address) if allowed.volunteers && is_of_the_lab(address.ip()) => {}
            Call::Open(path)
                if !allowed.resolvers.is_empty()
                    && (RESOLVER_FILES.contains(&path.as_str())
                        || path == "/etc/nsswitch.conf") => {}
            Call::Raw(arguments) => {
                wrong.push(format!("a raw or packet socket: {arguments}"));
            }
            Call::Unread(line) => {
                wrong.push(format!(
                    "a call the record does not let be read, which is not taken for harmless: \
                     {line}"
                ));
            }
            Call::Run(program) if !allowed.programs.contains(&program.as_str()) => {
                wrong.push(format!(
                    "started the program {program:?}, which the scenario did not name"
                ));
            }
            Call::Run(_) | Call::Named(_) => {}
            // What it sends afterwards is recorded without an address, so
            // the address it is connected to is where it sends.
            Call::ConnectDatagram(address)
                if !(is_private(address.ip()) && allowed.datagrams.contains(address)) =>
            {
                wrong.push(format!(
                    "connected a socket that is not TCP to {address}, which it was not asked \
                     to send to"
                ));
            }
            Call::ConnectDatagram(_) => {}
            Call::SendLocal(path) => {
                wrong.push(format!(
                    "sent a datagram to the Unix socket {path}, which the scenario did not name"
                ));
            }
            Call::Datagram(arguments)
                if allowed.datagrams.is_empty() && allowed.resolvers.is_empty() =>
            {
                wrong.push(format!("a socket that is not TCP: {arguments}"));
            }
            Call::Datagram(_) => {}
            Call::SendTo(address)
                if !(is_private(address.ip()) && allowed.datagrams.contains(address)) =>
            {
                wrong.push(format!(
                    "a datagram to {address}, which it was not asked to send to"
                ));
            }
            Call::SendTo(_) => {}
            Call::Bind(address) if address.ip().is_unspecified() => {
                // A datagram's route is probed from a socket bound to port 0
                // on every interface, which is dropped without sending.
                let probe = address.port() == 0 && !allowed.datagrams.is_empty();
                let to_a_relay = allowed
                    .relay_ports
                    .as_ref()
                    .is_some_and(|ports| ports.contains(&address.port()));
                if !(probe || to_a_relay) {
                    wrong.push(format!("bound a socket to every interface, at {address}"));
                }
            }
            Call::Bind(address) if is_private(address.ip()) => {
                if !is_named(address) {
                    wrong.push(format!(
                        "bound a socket to {address}, a private address it was not asked for"
                    ));
                }
            }
            Call::Claim(_) => {}
            Call::Bind(address) => {
                wrong.push(format!("bound a socket to {address}, a public address"));
            }
            Call::Listen(Some(address)) if is_private(address.ip()) => {
                if !is_named(address) {
                    wrong.push(format!(
                        "listened on {address}, a private address it was not asked for"
                    ));
                }
            }
            Call::Listen(Some(address)) => {
                wrong.push(format!(
                    "listened on {address}, which is no private address"
                ));
            }
            Call::Listen(None) => {
                wrong.push(
                    "listened on a socket bound to no address, which is every interface".to_owned(),
                );
            }
            Call::IoUring => {
                wrong.push("an io_uring instance, which strace cannot see into".to_owned());
            }
            Call::Open(path) if RESOLVER_FILES.contains(&path.as_str()) => {
                wrong.push(format!("opened the resolver's {path}"));
            }
            Call::Open(path) if USER_DATABASE_FILES.contains(&path.as_str()) => {
                wrong.push(format!(
                    "opened {path}, which a lookup in the user database reads, beyond the one \
                     lookup of the user as the Tor client starts"
                ));
            }
            Call::Open(_) => {}
            Call::ConnectLocal(path)
                if RESOLVER_SOCKETS
                    .iter()
                    .any(|socket| path.starts_with(socket)) =>
            {
                wrong.push(format!("connected to a resolver service at {path}"));
            }
            Call::ConnectLocal(path) => {
                wrong.push(format!(
                    "connected to the Unix socket {path}, which the scenario did not name"
                ));
            }
            // Some relays use port 53 as their onion router port.
            Call::Connect(address) if address.port() == 53 && !relays.contains(address) => {
                wrong.push(format!("connected to port 53 at {address}"));
            }
            Call::Connect(address) if is_private(address.ip()) => {
                // Connecting a datagram socket sends nothing, and the same
                // holds for probing the route to it. A transport's program
                // is reached only at an address the system gave a socket
                // of this run, and nowhere else on loopback.
                let transport = allowed.transport && given.contains(address);
                if !transport
                    && !allowed.connections.contains(address)
                    && !allowed.datagrams.contains(address)
                {
                    wrong.push(format!(
                        "connected to {address}, a private address it was not asked for"
                    ));
                }
            }
            Call::Connect(address) => {
                if !relays.contains(address) {
                    wrong.push(format!("connected to {address}, which is not a Tor relay"));
                }
            }
        }
    }
    wrong
}

/// Returns `calls` without the single user lookup the Tor client makes at
/// startup: the first open of each file of the user database, and attempts
/// on nscd's socket, which [`traced`] has checked does not exist, so nothing
/// answers there. A second open of a file is another lookup, and is kept.
/// The system library decides how often it tries nscd's socket for one
/// lookup, so the attempts are not counted: a host lookup that finds no
/// nscd goes on to read the resolver's files, which reveals it.
pub(crate) fn without_tors_user_lookup(calls: &[Call]) -> Vec<Call> {
    let mut opened = HashSet::new();
    calls
        .iter()
        .filter(|call| match call {
            Call::Open(path) if USER_DATABASE_FILES.contains(&path.as_str()) => {
                !opened.insert(path.as_str())
            }
            Call::ConnectLocal(path) => !NSCD.contains(&path.as_str()),
            _ => true,
        })
        .cloned()
        .collect()
}

/// Returns `calls` without the scenario's own start, the run of `program`
/// that `strace` makes first. Returns `None` if the record does not begin
/// with it, since such a record cannot be trusted to have been parsed
/// correctly.
pub(crate) fn without_its_start<'a>(calls: &'a [Call], program: &str) -> Option<&'a [Call]> {
    match calls.split_first() {
        Some((Call::Run(first), rest)) if first == program => Some(rest),
        _ => None,
    }
}

/// Returns what a run left behind that it should not have.
///
/// `left` holds every file and folder under the scenario's home, cache and
/// temporary folders, relative to the home and with folders ending in `/`,
/// and the full paths of new entries in the in-memory folder. A kept state
/// may leave its files in the application's folder, and a scenario its own
/// files. Nothing else may remain, including working folders.
pub(crate) fn left_behind(left: &[String], allowed: &Allowed) -> Vec<String> {
    left.iter()
        .filter(|path| {
            // An application's state on a private network is kept under
            // its name followed by `.private-` and a part of the network's.
            let kept = allowed.kept.iter().any(|application| {
                let Some(rest) = path.strip_prefix("cache/") else {
                    return false;
                };
                let Some((folder, file)) = rest.split_once('/') else {
                    return false;
                };
                let its_own = folder == *application
                    || folder
                        .strip_prefix(application)
                        .and_then(|rest| rest.strip_prefix(".private-"))
                        .is_some_and(|part| {
                            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_hexdigit())
                        });
                its_own && (file.is_empty() || KEPT_FILES.contains(&file))
            });
            !(kept || allowed.left.contains(&path.as_str()))
        })
        .map(|path| format!("left {path} behind"))
        .collect()
}

/// Collects every file and folder under `dir`, relative to it, with folders
/// ending in `/`.
fn all_under(dir: &std::path::Path, from: &str, found: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = format!("{from}{}", entry.file_name().to_string_lossy());
        // Links are listed as they are, not followed.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            found.push(format!("{name}/"));
            all_under(&entry.path(), &format!("{name}/"), found);
        } else {
            found.push(name);
        }
    }
}

/// Returns the names in the in-memory folder.
fn in_shared_memory() -> HashSet<String> {
    std::fs::read_dir(SHARED_MEMORY)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// One traced run of a scenario.
pub(crate) struct Run {
    pub(crate) output: Output,
    pub(crate) calls: Vec<Call>,
    /// The scenario's program, as passed to `strace`.
    pub(crate) program: String,
    /// What the run left: paths under its home, relative to it, and the
    /// full paths of new entries in the in-memory folder.
    pub(crate) left: Vec<String>,
}

/// Runs scenario `name` in a copy of this binary under `strace`.
///
/// The copy runs the binary's `scenario` test, with `variable` naming the
/// scenario, `env` set as well, its own home, cache and temporary folders,
/// and proxy settings that point nowhere, which nothing may follow.
pub(crate) fn traced(variable: &str, name: &str, env: &[(&str, &std::ffi::OsStr)]) -> Run {
    let nscd = NSCD
        .iter()
        .find(|socket| std::path::Path::new(socket).exists());
    assert!(
        nscd.is_none(),
        "nscd runs here ({nscd:?}), and a lookup through it would not show"
    );
    let dir = std::env::temp_dir().join(format!(
        "{}-{}-{name}",
        variable.to_ascii_lowercase().replace('_', "-"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cache")).expect("a scratch folder");
    std::fs::create_dir_all(dir.join("tmp")).expect("a scratch folder");
    let log = dir.join("strace.log");
    let program = std::env::current_exe().expect("this test binary");
    let before = in_shared_memory();
    let mut command = Command::new("strace");
    command
        .args(["-f", "-qq", "-e", TRACED, "-o"])
        .arg(&log)
        .arg(&program)
        .args([
            "--exact",
            "scenario",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(variable, name)
        .envs(env.iter().copied())
        .env("HOME", &dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("TMPDIR", dir.join("tmp"))
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env_remove("SSH_AUTH_SOCK");
    // Every spelling a library might read, each pointing nowhere.
    for (setting, scheme) in [("http", "http"), ("https", "http"), ("all", "socks5")] {
        for spelt in [
            format!("{setting}_proxy"),
            format!("{setting}_proxy").to_ascii_uppercase(),
        ] {
            command.env(spelt, format!("{scheme}://{BAIT}"));
        }
    }
    let output = output_within(&mut command, LONGEST_RUN);
    let record = std::fs::read_to_string(&log).expect("strace's record");
    let _ = std::fs::remove_file(&log);
    let mut left = Vec::new();
    all_under(&dir, "", &mut left);
    // The folders the run was given are not traces of it.
    left.retain(|path| path != "cache/" && path != "tmp/");
    let mut new: Vec<String> = in_shared_memory()
        .difference(&before)
        .map(|name| format!("{SHARED_MEMORY}/{name}"))
        .collect();
    new.sort();
    left.extend(new);
    let _ = std::fs::remove_dir_all(&dir);
    Run {
        output,
        calls: calls(&record),
        program: program.to_string_lossy().into_owned(),
        left,
    }
}

/// Asserts that the traced scenario `run` passed, reached a relay in
/// `relays`, leaked nothing beyond what `allowed` permits, and left nothing
/// behind that it should not. A connection to an address not in `relays`
/// is a leak.
pub(crate) fn checked(run: &Run, relays: &HashSet<SocketAddr>, allowed: &Allowed) {
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&run.output.stdout),
        String::from_utf8_lossy(&run.output.stderr)
    );
    assert!(run.output.status.success(), "the scenario failed:\n{said}");
    assert!(
        said.contains("1 passed"),
        "the scenario did not run:\n{said}"
    );
    for destination in allowed.through_tor {
        assert!(
            !relays.contains(destination),
            "{destination}, which the scenario reaches through Tor, is a relay's address: a \
             direct connection to it would pass for one of Tor's own"
        );
    }
    let calls = without_its_start(&run.calls, &run.program).unwrap_or_else(|| {
        panic!(
            "the record does not begin with the start of {}, so it is not read as it is \
             written: {:?}",
            run.program,
            run.calls.first()
        )
    });
    let calls = without_tors_user_lookup(calls);
    let mut wrong = leaks(&calls, relays, allowed);
    wrong.extend(left_behind(&run.left, allowed));
    assert!(wrong.is_empty(), "{}\n{said}", wrong.join("\n"));
    assert!(
        run.calls
            .iter()
            .any(|call| matches!(call, Call::Connect(address) if relays.contains(address))),
        "never reached a Tor relay"
    );
}

//! Finds in the source text what clippy's ban on direct calls cannot see.
//!
//! Clippy checks the code that one build compiles, for one platform and one
//! profile, so a call under a `cfg` that the build leaves out is never
//! linted. This check instead reads every Rust file of the workspace's own
//! crates in full, whatever its `cfg`. No file may name anything that
//! opens, binds, connects, listens, sends or resolves, however the name is
//! spelled: with a leading `::`, in a nested `use`, renamed, or through
//! `extern crate`. The few places that name such a type without reaching
//! anything through it are listed, each with its reason.
//!
//! The same reading refuses anything that would let code bypass the
//! checks: a `cfg` that is true only under a tool, only without one, or
//! only in one profile; `#[path]`, which compiles a file as part of a crate
//! other than the one its folder belongs to; and `include!`, which compiles
//! a file that no check reads as Rust.
//!
//! A socket can also be made from another through a `From` or `TryFrom`
//! conversion, which has no path a ban on calls could name: tokio's types
//! convert from the standard library's, as their banned `from_std` does,
//! and the standard library's convert from a file descriptor. Outside the
//! direct module, these are refused by the names they are written with.
//!
//! What a macro assembles from pieces is not seen: a path whose crate is a
//! macro variable is found only where `net` and the type's name are written
//! together. Nor is a conversion written as `.into()`, which every file
//! uses for plain values; for a socket it either needs the descriptor's
//! type named, which is refused, or produces a socket2 type, which is
//! refused too.

use std::collections::BTreeSet;

use std::collections::BTreeMap;

use crate::source::{
    How, Lexed, Path, Token, attributes, closing, paths, resolutions, test_code, tokens,
};

/// What looks up a name that reaching Tor takes, and the files that may name
/// it: the direct module, which makes the lookup, and the way from a bridge
/// or the service that gives bridges to there. A name the application uses is
/// looked up through Tor, so nothing that has one may name these.
const LOOKING_UP: &[(&str, &[&str])] = &[
    ("ask_application", &["src/direct.rs", "src/lookup.rs"]),
    ("bridge_server", &["src/direct.rs", "src/session.rs"]),
    (
        "find_server",
        &[
            "src/arti/built_in.rs",
            "src/arti/trial.rs",
            "src/direct.rs",
            "src/fetch.rs",
            "src/session.rs",
        ],
    ),
];

/// Returns each use, outside its files, of what [`LOOKING_UP`] lists.
fn lookups(shown: &str, tokens: &[Lexed]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for lexed in tokens {
        for (name, files) in LOOKING_UP {
            if lexed.ident() == Some(name) && !files.contains(&shown) {
                found.push((
                    lexed.line,
                    format!(
                        "names {name}: it looks a name up outside Tor, which only what reaches \
                         Tor may do"
                    ),
                ));
            }
        }
    }
    found
}

/// A module whose names are refused, except those that reach nothing.
struct Watched {
    module: &'static [&'static str],
    /// Plain values, such as addresses.
    safe: &'static [&'static str],
}

/// The standard library's address types, which reach nothing.
const ADDRESSES: &[&str] = &[
    "AddrParseError",
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "Ipv6MulticastScope",
    "Shutdown",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
];

/// Where sockets are made and names looked up: the networking modules of
/// the standard library and tokio, and the crates that make the system
/// calls.
const SOCKETS: &[Watched] = &[
    Watched {
        module: &["std", "net"],
        safe: ADDRESSES,
    },
    Watched {
        module: &["std", "os", "unix", "net"],
        safe: &["SocketAddr", "UCred"],
    },
    Watched {
        module: &["tokio", "net"],
        safe: &[],
    },
    Watched {
        module: &["rustix", "net"],
        safe: &[],
    },
    Watched {
        module: &["socket2"],
        safe: &[],
    },
    Watched {
        module: &["mio"],
        safe: &[],
    },
    Watched {
        module: &["libc"],
        safe: &[],
    },
    Watched {
        module: &["nix"],
        safe: &[],
    },
];

/// The modules that run other programs. A program that connects or resolves
/// would do so outside Tor, and no check can see what it does.
const PROCESSES: &[Watched] = &[
    Watched {
        module: &["std", "process"],
        safe: &[
            "ExitCode",
            "ExitStatus",
            "Termination",
            "abort",
            "exit",
            "id",
        ],
    },
    Watched {
        module: &["tokio", "process"],
        safe: &[],
    },
];

/// The names every networking library gives its types and functions that
/// connect, bind, listen, send or look up.
const SOCKET_NAMES: &[&str] = &[
    "TcpStream",
    "TcpListener",
    "TcpSocket",
    "UdpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "UnixSocket",
    "ToSocketAddrs",
    "lookup_host",
];

/// The names used to take out a socket's file descriptor, or its handle on
/// Windows, from which `From` can make any type of socket.
const DESCRIPTORS: &[&str] = &[
    "OwnedFd",
    "OwnedSocket",
    "try_clone_to_owned",
    "into_raw_fd",
    "into_raw_socket",
];

/// The path roots under which `net` is the crate's own module, which the
/// rules above already cover.
const OWN_ROOTS: &[&str] = &["crate", "self", "super", "underneath"];

/// The files that open sockets by design, which no rule here applies to:
/// the crate's direct module, where clippy's lint is lifted call by call.
const OPEN_SOCKETS: &[&str] = &["src/direct.rs"];

/// A file that names something the rules refuse, without reaching anything
/// the rules exist to stop.
struct Allowed {
    file: &'static str,
    names: &'static [&'static str],
    why: &'static str,
}

/// Every such file, reviewed. A listed name the file no longer writes also
/// fails the check, so the list stays in step with the code.
const ALLOWED: &[Allowed] = &[
    Allowed {
        file: "src/arti/silence.rs",
        names: &["tokio::net::TcpStream"],
        why: "holds the connection to a relay that the direct module made, and asks the system \
              what the relay has acknowledged on it",
    },
    Allowed {
        file: "src/net/tcp/stream.rs",
        names: &["tokio::net::TcpStream", "std::net::TcpStream"],
        why: "the crate's stream holds a direct connection the direct module made, reads and \
              writes it through a shared reference for its halves, and takes or gives one \
              already made in its standard form",
    },
    Allowed {
        file: "src/net/listener.rs",
        names: &["tokio::net::TcpListener", "std::net::TcpListener"],
        why: "the crate's listener holds one the direct module bound, and takes or gives one \
              already bound in its standard form",
    },
    Allowed {
        file: "src/net/socket.rs",
        names: &[
            "tokio::net::TcpSocket",
            "socket2::SockRef",
            "std::net::TcpStream",
        ],
        why: "the crate's socket holds tokio's until the direct module connects or listens \
              with it, sets one option on it that tokio has no call for, and takes a stream \
              already made",
    },
    Allowed {
        file: "src/net/udp.rs",
        names: &["tokio::net::UdpSocket", "std::net::UdpSocket"],
        why: "the crate's datagram socket holds one the direct module bound, and takes or \
              gives one already bound in its standard form",
    },
    Allowed {
        file: "src/net/unix/mod.rs",
        names: &["tokio::net::unix"],
        why: "gives tokio's Unix socket addresses, peer credentials and the identifiers they \
              hold, which are plain values",
    },
    Allowed {
        file: "src/net/unix/pipe.rs",
        names: &["tokio::net::unix"],
        why: "the crate's pipe ends hold tokio's, which the direct module made, opened or took \
              in, and its options for a FIFO hold tokio's until the direct module opens one \
              with them: a pipe is no socket, and reaches only this machine",
    },
    Allowed {
        file: "src/net/unix/stream.rs",
        names: &["tokio::net::UnixStream", "std::os::unix::net::UnixStream"],
        why: "the crate's Unix stream holds one the direct module connected, or one of a pair \
              joined to each other alone, and takes or gives one already made in its standard \
              form",
    },
    Allowed {
        file: "src/net/unix/listener.rs",
        names: &[
            "tokio::net::UnixListener",
            "std::os::unix::net::UnixListener",
        ],
        why: "the crate's Unix listener holds one the direct module bound, and takes or gives \
              one already bound in its standard form",
    },
    Allowed {
        file: "src/net/unix/datagram.rs",
        names: &[
            "tokio::net::UnixDatagram",
            "std::os::unix::net::UnixDatagram",
        ],
        why: "the crate's Unix datagram socket holds one the direct module made, or one of a \
              pair joined to each other alone, and takes or gives one already made in its \
              standard form",
    },
    Allowed {
        file: "src/net/unix/socket.rs",
        names: &["tokio::net::UnixSocket"],
        why: "the crate's Unix socket holds one the direct module made until the direct module \
              binds, connects or listens with it, or makes a datagram socket of it",
    },
    Allowed {
        file: "src/net/windows/named_pipe.rs",
        names: &["tokio::net::windows"],
        why: "the crate's named pipes hold those the direct module opened or made, and give \
              tokio's plain values of a pipe, its mode, its end and what the system says of it",
    },
    Allowed {
        file: "src/net/blocking.rs",
        names: &[
            "std::net::TcpStream",
            "std::net::TcpListener",
            "std::net::UdpSocket",
        ],
        why: "the blocking types hold the standard library's, which the direct module made",
    },
    Allowed {
        file: "tests/mirror_tokio.rs",
        names: &[
            "tokio::net",
            "std::net::TcpListener",
            "std::net::TcpStream",
            "std::net::UdpSocket",
            "std::os::unix::net::UnixDatagram",
            "std::os::unix::net::UnixListener",
            "std::os::unix::net::UnixStream",
        ],
        why: "the same code compiled against tokio's module and the crate's, which takes the \
              standard library's sockets that `into_std` gives back to `from_std`, and runs \
              only a stream on loopback",
    },
    Allowed {
        file: "tests/mirror_std.rs",
        names: &["std::net"],
        why: "the same code compiled against the standard library's module and the crate's \
              blocking one, which runs only a stream on loopback",
    },
    Allowed {
        file: "tests/differential_tokio.rs",
        names: &["tokio::net"],
        why: "the same scenarios run on tokio's module and the crate's, on loopback and in a \
              scratch folder, to compare what each observes",
    },
    Allowed {
        file: "tests/differential_std.rs",
        names: &["std::net"],
        why: "the same scenarios run on the standard library's module and the crate's blocking \
              one, on loopback, to compare what each observes",
    },
    Allowed {
        file: "crates/underneath-system/src/open.rs",
        names: &["libc::O_NOFOLLOW", "libc::O_NONBLOCK"],
        why: "the flags of opening a file, which are plain values; `system.rs` holds the \
              crate to every name it takes from the system",
    },
    Allowed {
        file: "crates/underneath-system/src/calls.rs",
        names: &[
            "libc::statfs",
            "libc::timespec",
            "libc::gethostuuid",
            "libc::if_nametoindex",
            "libc::TCP_INFO",
            "libc::tcp_info",
            "libc::TCP_CONNECTION_INFO",
            "libc::socklen_t",
            "libc::getsockopt",
            "libc::setsockopt",
            "libc::IPPROTO_TCP",
        ],
        why: "asks what file system a folder is on, reads the machine's hardware UUID, and \
              finds an interface's index in the list of interfaces on Apple's systems and \
              the BSDs, where it opens no socket, and asks what the system knows of a \
              connection it is given, and limits how long it waits to send again there; none \
              reaches the network",
    },
    Allowed {
        file: "src/state/identity.rs",
        names: &["std::process::Command", "std::process::Stdio"],
        why: "runs macOS's ioreg or Windows' reg by its full path for the machine's identifier, \
              which reads the system's registry and reaches no network",
    },
];

/// The files `include_str!` and `include_bytes!` may read, by the file that
/// reads them. They are data, never code.
const INCLUDED: &[(&str, &str)] = &[
    // Documentation, whose examples the documentation tests compile.
    ("src/lib.rs", "../skills/underneath/SKILL.md"),
    (
        "src/state/deflate.rs",
        "../../tests/fixtures/flate2-streams.bin",
    ),
    ("src/state/seal.rs", "../../tests/fixtures/sealed-state.bin"),
];

/// Configuration predicates that are true only under a tool, only without
/// one, only in the profile the checks build, or only in the one that
/// ships. Code under them is either compiled where no lint sees it, or
/// linted but never shipped.
const TOOL_CFGS: &[&str] = &[
    "clippy",
    "rustfmt",
    "miri",
    "debug_assertions",
    "overflow_checks",
];

/// Banned names that every program also uses for other things. A call by
/// one of them counts as banned only where the text shows its type or
/// module, as in `Socket::new`.
const EVERYDAY: &[&str] = &[
    "new", "open", "create", "socket", "datagram", "from", "try_from",
];

/// Calls watched in addition to the banned ones, each with its type:
/// socket2's conversions, which take in or borrow a socket. Conversions of
/// the types named as sockets, such as `TcpStream::try_from`, are refused
/// outright by [`conversions`] and are not listed here.
const ALSO_CALLS: &[(&str, &str)] = &[("Socket", "from"), ("SockRef", "from")];

/// The one module whose functions are the crate's own route to the banned
/// calls. A call written as a path into it takes the reviewed route, which
/// clippy checks there.
const DIRECT: [&str; 2] = ["crate", "direct"];

/// A file outside the direct module that makes calls by banned names: how
/// each is spelled, and how many times it is made outside the file's tests.
///
/// A method is spelled `.name`, whatever it is called on, because the text
/// cannot tell the crate's own type from the one it wraps. A path is
/// spelled in full, as the file's `use`s resolve it. A file under `tests`
/// or `examples`, which ships nothing, lists its calls with a count of
/// zero.
struct Calling {
    file: &'static str,
    calls: &'static [(&'static str, usize)],
    why: &'static str,
}

/// Every such file, reviewed call by call. A call that is new, gone, or
/// made a different number of times fails the check until it is reviewed.
const CALLING: &[Calling] = &[
    Calling {
        file: "src/arti/mod.rs",
        calls: &[(".connect", 3), (".recv", 0)],
        why: "the client's own `connect`, a stream through Tor to an address, which the ways \
              to an exit that allows more ports, to the exit kept beside it and to a host's kept \
              exit fall back to; in its tests, a channel's receiver",
    },
    Calling {
        file: "src/arti/built_in.rs",
        calls: &[(".connect", 1)],
        why: "the connection to a bridge that a transport built in carries, handed to the same \
              connector as any other to a relay, which makes it",
    },
    Calling {
        file: "crates/underneath-transports/src/webtunnel.rs",
        calls: &[(".connect", 1)],
        why: "tokio-rustls's `TlsConnector::connect`, which starts TLS over the stream the crate \
              is given and reaches nothing itself",
    },
    Calling {
        file: "crates/underneath-transports/src/meek.rs",
        calls: &[(".connect", 1)],
        why: "the same, for meek",
    },
    Calling {
        file: "crates/underneath-transports/src/dnstt/ways.rs",
        calls: &[(".connect", 1)],
        why: "the same, for a resolver that dnstt asks",
    },
    Calling {
        file: "crates/underneath-transports/src/dnstt/tests.rs",
        calls: &[(".accept", 1), (".poll_recv", 1), (".recv", 3)],
        why: "the tests' own resolver, from `site.rs`, and channels of tokio's in place of \
              datagrams",
    },
    Calling {
        file: "crates/underneath-transports/src/snowflake/broker.rs",
        calls: &[(".connect", 1)],
        why: "the same, for the service that finds a volunteer of snowflake",
    },
    Calling {
        file: "crates/underneath-transports/src/snowflake/sctp/tests.rs",
        calls: &[(".connect", 1)],
        why: "sctp-proto's `Endpoint::connect`, which reaches nothing: the packets it makes are given to the test",
    },
    Calling {
        file: "crates/underneath-transports/src/snowflake/sockets.rs",
        calls: &[(".poll_send_to", 1)],
        why: "the transport's own trait `Peers`, whose sockets `src/direct.rs` makes",
    },
    Calling {
        file: "crates/underneath-transports/src/snowflake/seen.rs",
        calls: &[(".peek", 1)],
        why: "`Peekable::peek`, of an iterator",
    },
    Calling {
        file: "crates/underneath-transports/src/snowflake/tests.rs",
        calls: &[(".accept", 1), (".poll_recv", 1), (".recv", 1)],
        why: "the tests' own web server, from `site.rs`, and channels of tokio's in place of datagrams",
    },
    Calling {
        file: "crates/underneath-transports/src/https.rs",
        calls: &[(".connect", 1), (".accept", 0)],
        why: "the same, for the request to the service that gives bridges; in its tests, the \
              tests' own web server",
    },
    Calling {
        file: "crates/underneath-transports/src/site.rs",
        calls: &[(".accept", 1)],
        why: "tokio-rustls's `TlsAcceptor::accept`, the tests' own web server over a stream in \
              memory",
    },
    Calling {
        file: "crates/underneath-transports/src/webtunnel/tests.rs",
        calls: &[(".accept", 1)],
        why: "the tests' own web server, from `site.rs`",
    },
    Calling {
        file: "crates/underneath-transports/src/meek/tests.rs",
        calls: &[(".accept", 2)],
        why: "the tests' own web server, from `site.rs`",
    },
    Calling {
        file: "src/arti/trial.rs",
        calls: &[(".connect", 1)],
        why: "the connection to a bridge that is tried, handed to the same connector as any \
              other to a relay, which makes it, to note whether it is made",
    },
    Calling {
        file: "src/arti/entries.rs",
        calls: &[(".connect", 2)],
        why: "trials of relays the client has entered by before, while there is no network or a \
              connection to one is silent, handed to the connector the direct module gave, which makes it",
    },
    Calling {
        file: "src/arti/relays.rs",
        calls: &[(".connect", 2), (".bind", 0), (".listen", 0)],
        why: "Arti's request for a connection to a relay, and a reconnect's trial of a relay \
              Arti is connected to, each handed to the connector the direct module gave, which \
              makes it; in its tests, that connector reaches loopback, and the provider that \
              has nothing is asked for a Unix stream, a Unix listener and a datagram socket, \
              and refuses each",
    },
    Calling {
        file: "src/arti/listen.rs",
        calls: &[(".accept", 2), (".recv", 2)],
        why: "Arti's own `accept` of a client's request to an onion address and of a stream \
              it asks for, both over Tor's circuits and on no socket; the queue of what the \
              task that follows an address's reachability takes in, a channel's receiver, \
              as in its tests",
    },
    Calling {
        file: "src/arti/runtime.rs",
        calls: &[(".recv", 0)],
        why: "in its tests, a channel's receiver",
    },
    Calling {
        file: "src/client.rs",
        calls: &[(".connect", 1)],
        why: "the arti module's client, a stream through Tor",
    },
    Calling {
        file: "src/session.rs",
        calls: &[
            (".listen", 2),
            (".poll_recv", 2),
            (".try_recv", 1),
            (".connect", 0),
            (".accept", 0),
            ("crate::net::TcpListener::bind", 0),
            ("crate::net::TcpStream::connect", 0),
            ("crate::net::UdpSocket::bind", 0),
            ("crate::net::lookup_host", 0),
        ],
        why: "the arti module's client, which listens on an onion address, over Tor's circuits \
              and on no socket; the channel an onion address's streams arrive on, polled for \
              the next and emptied when the client ends; in its tests, that channel again, and \
              the session's connector to relays, asked for a private address its gate refuses, \
              the crate's own listener on loopback, which stands in for a bridge, and the \
              application's calls that take a name, which goes to Tor",
    },
    Calling {
        file: "src/stream.rs",
        calls: &[(".peek", 0)],
        why: "the crate's own stream through Tor, peeked at by its tests",
    },
    Calling {
        file: "src/state/mod.rs",
        calls: &[(".recv", 0)],
        why: "in its tests, a channel's receiver between two threads",
    },
    Calling {
        file: "src/net/mod.rs",
        calls: &[(".connect", 1), ("tcp::stream::TcpStream::connect", 0)],
        why: "the crate's Tor client, a stream through Tor to an address; in its tests, the \
              crate's own stream, asked of handles that refuse",
    },
    Calling {
        file: "src/net/tcp/stream.rs",
        calls: &[(".connect", 2), (".peek", 2), (".poll_peek", 2)],
        why: "the crate's own target of a stream through Tor, `TorTarget::connect`, and the \
              crate's own exit of a stream through Tor, `Exit::connect`, which opens a stream \
              on that stream's circuit and refuses any address of this machine's; and the \
              stream peeked at, once on the crate's stream through Tor and once on tokio's TCP \
              stream, which is connected already to a peer the gate admitted: the ban's peeks \
              are a datagram socket's, which hears from anyone",
    },
    Calling {
        file: "src/net/tcp/split.rs",
        calls: &[(".peek", 1), (".poll_peek", 1)],
        why: "a read half's peeks, each the crate's own stream's, which is connected already \
              to a peer the gate admitted or goes through Tor",
    },
    Calling {
        file: "src/net/listener.rs",
        calls: &[(".poll_accept", 3)],
        why: "the crate's own `poll_accept`, which filters what the direct module accepts, \
              and which an accept that does not wait polls once; and the onion address's \
              queue of streams, which ends with the Tor client",
    },
    Calling {
        file: "src/net/blocking.rs",
        calls: &[
            (".connect", 2),
            ("crate::net::TcpListener::bind", 1),
            (".accept", 2),
            (".peek", 2),
            (".try_peek", 1),
            (".peek_from", 1),
            (".recv_from", 1),
        ],
        why: "`TorTarget::connect`, a stream through Tor, and `Exit::connect`, a stream on the \
              circuit of one through Tor; the crate's own listener on an onion \
              address, bound and accepted from over Tor, and its own `accept` behind its \
              iterator; a peek at the crate's stream through Tor, waiting or not, and at a \
              connected TCP stream of the standard library's; and the blocking datagram \
              socket's own `recv_from` and `peek_from`, which filter what the direct module \
              receives",
    },
    Calling {
        file: "src/net/udp.rs",
        calls: &[
            (".recv_from", 2),
            (".poll_recv_from", 1),
            (".try_recv_from", 2),
            (".try_recv_buf_from", 1),
            (".recv_buf_from", 1),
            (".peek_from", 1),
            (".poll_peek_from", 1),
            (".try_peek_from", 1),
            (".send_to", 0),
            (".try_send_to", 0),
            ("UdpSocket::bind", 0),
            ("crate::net::blocking::UdpSocket::bind", 0),
        ],
        why: "every one on `self`: the crate's datagram socket's own receives and peeks, which \
              filter what the direct module receives, called by its methods that give no \
              sender; in its tests, the crate's own sockets bound and sent from",
    },
    Calling {
        file: "src/net/unix/listener.rs",
        calls: &[(".accept", 1), (".poll_accept", 1)],
        why: "tokio's Unix listener, which the direct module bound after the gate admitted \
              it: a Unix socket is of this machine, and has no address of a network to filter \
              by, so the ban's accepts, which are TCP's, are not these",
    },
    Calling {
        file: "src/net/unix/datagram.rs",
        calls: &[(".poll_recv", 1), (".poll_recv_from", 1)],
        why: "tokio's Unix datagram socket, which the direct module made after the gate \
              admitted it: a Unix socket is of this machine, and has no address of a network \
              to filter by, so the ban's receives, which are UDP's, are not these",
    },
    Calling {
        file: "src/net/unix/pipe.rs",
        calls: &[(".open_receiver", 0)],
        why: "in its tests, the crate's own options opening a FIFO through the gate",
    },
    Calling {
        file: "src/net/socket.rs",
        calls: &[("socket2::SockRef::from", 1)],
        why: "borrows the crate's own socket to set its priority, the one option tokio has no \
              call for: it takes no socket in",
    },
    Calling {
        file: "src/net/target.rs",
        calls: &[(".to_socket_addrs", 0)],
        why: "in its tests, the crate's own blocking trait of that name, which asks no \
              resolver",
    },
    Calling {
        file: "src/net/lookup.rs",
        calls: &[(".to_socket_addrs", 0)],
        why: "in its tests, the crate's own blocking trait of that name, which asks no \
              resolver",
    },
    Calling {
        file: "src/net/windows/named_pipe.rs",
        calls: &[(".connect", 1)],
        why: "a pipe's server end waits for a client: tokio's `NamedPipeServer::connect`, which \
              reaches out to nothing",
    },
    Calling {
        file: "tests/boundary.rs",
        calls: &[
            (".accept", 0),
            (".bind", 0),
            (".connect", 0),
            (".incoming", 0),
            (".join_multicast_v4", 0),
            (".listen", 0),
            (".open_receiver", 0),
            (".open_sender", 0),
            (".poll_send_to", 0),
            (".recv", 0),
            (".recv_from", 0),
            (".send_to", 0),
            (".set_broadcast", 0),
            (".set_only_v6", 0),
            (".try_send_to", 0),
        ],
        why: "the methods of the crate's own types, which are what it tests, and of sockets \
              the crate gave back in their standard form, bound to loopback: broadcast turned \
              on for one, and a receive tried on others, to show what taking them in again \
              does",
    },
    Calling {
        file: "checks/standalone/src/bin/tls_client.rs",
        calls: &[("underneath::net::TcpStream::connect", 1), (".connect", 1)],
        why: "a program's own use of the crate: a stream through Tor, and tokio-rustls's \
              `TlsConnector::connect`, which starts TLS over that stream and reaches nothing \
              itself",
    },
    Calling {
        file: "checks/standalone/src/bin/server.rs",
        calls: &[("underneath::net::TcpListener::bind", 1), (".accept", 1)],
        why: "a program's own use of the crate: its listener, bound and accepted from",
    },
    Calling {
        file: "checks/standalone/src/bin/blocking_client.rs",
        calls: &[("underneath::net::blocking::TcpStream::connect", 1)],
        why: "a program's own use of the crate: a blocking stream through Tor",
    },
    Calling {
        file: "checks/standalone/tests/attribute.rs",
        calls: &[(".accept", 0)],
        why: "the crate's own listener, on loopback, in a test of `#[underneath::test]`",
    },
    Calling {
        file: "examples/echo_server.rs",
        calls: &[(".accept", 0)],
        why: "an example's own use of the crate: its listener, bound on loopback through the \
              gate, accepted from",
    },
    Calling {
        file: "examples/blocking_echo_server.rs",
        calls: &[(".incoming", 0)],
        why: "an example's own use of the crate: its blocking listener, bound on loopback \
              through the gate, accepted from by its iterator",
    },
    Calling {
        file: "examples/fetch_https.rs",
        calls: &[(".connect", 0)],
        why: "an example's own use of the crate: tokio-rustls's `TlsConnector::connect`, \
              which starts TLS over a stream through Tor and reaches nothing itself",
    },
    Calling {
        file: "examples/onion_server.rs",
        calls: &[(".accept", 0)],
        why: "an example's own use of the crate: its listener on an onion address, accepted \
              from over Tor",
    },
    Calling {
        file: "tests/proof.rs",
        calls: &[
            (".accept", 0),
            (".bind", 0),
            (".recv_from", 0),
            (".send_to", 0),
            (".set_broadcast", 0),
        ],
        why: "the methods of the crate's own types, in the scenarios the proof traces",
    },
    Calling {
        file: "tests/traits.rs",
        calls: &[
            (".accept", 0),
            (".connect", 0),
            (".peek", 0),
            (".peek_from", 0),
            (".peek_sender", 0),
            (".recv", 0),
            (".recv_buf", 0),
            (".recv_buf_from", 0),
            (".recv_from", 0),
            (".send_to", 0),
        ],
        why: "the methods of the crate's own types, whose futures are built to check that \
              they are `Send`, in a function that is compiled and never called",
    },
    Calling {
        file: "tests/host_runtime.rs",
        calls: &[(".accept", 0), (".recv_from", 0), (".send_to", 0)],
        why: "the methods of the crate's own listeners and datagram sockets, on loopback and \
              in a scratch folder, in each runtime an application may run them in",
    },
    Calling {
        file: "tests/mirror_tokio.rs",
        calls: &[
            (".accept", 0),
            (".bind", 0),
            (".bind_device", 0),
            (".connect", 0),
            (".join_multicast_v4", 0),
            (".join_multicast_v6", 0),
            (".leave_multicast_v4", 0),
            (".leave_multicast_v6", 0),
            (".listen", 0),
            (".open_receiver", 0),
            (".open_sender", 0),
            (".peek", 0),
            (".peek_from", 0),
            (".peek_sender", 0),
            (".poll_accept", 0),
            (".poll_peek", 0),
            (".poll_peek_from", 0),
            (".poll_peek_sender", 0),
            (".poll_recv", 0),
            (".poll_recv_from", 0),
            (".poll_send_to", 0),
            (".recv", 0),
            (".recv_buf", 0),
            (".recv_buf_from", 0),
            (".recv_from", 0),
            (".send_to", 0),
            (".set_broadcast", 0),
            (".try_peek", 0),
            (".try_peek_from", 0),
            (".try_peek_sender", 0),
            (".try_recv", 0),
            (".try_recv_buf", 0),
            (".try_recv_buf_from", 0),
            (".try_recv_from", 0),
            (".try_send_to", 0),
            ("net::TcpListener::bind", 0),
            ("net::TcpListener::from_std", 0),
            ("net::TcpSocket::from_std_stream", 0),
            ("net::TcpSocket::new_v4", 0),
            ("net::TcpSocket::new_v6", 0),
            ("net::TcpStream::connect", 0),
            ("net::TcpStream::from_std", 0),
            ("net::UdpSocket::bind", 0),
            ("net::UdpSocket::from_std", 0),
            ("net::UnixDatagram::bind", 0),
            ("net::UnixDatagram::from_std", 0),
            ("net::UnixDatagram::unbound", 0),
            ("net::UnixListener::bind", 0),
            ("net::UnixListener::bind_addr", 0),
            ("net::UnixListener::from_std", 0),
            ("net::UnixSocket::new_datagram", 0),
            ("net::UnixSocket::new_stream", 0),
            ("net::UnixStream::connect", 0),
            ("net::UnixStream::connect_addr", 0),
            ("net::UnixStream::from_std", 0),
            ("net::lookup_host", 0),
        ],
        why: "every method of tokio's module and of the crate's, written once and compiled for \
              each, in functions that are built and never run, but for one stream on loopback; \
              the multicast groups, the device and broadcast are named, never joined, bound or \
              turned on",
    },
    Calling {
        file: "tests/mirror_std.rs",
        calls: &[
            (".accept", 0),
            (".connect", 0),
            (".incoming", 0),
            (".join_multicast_v4", 0),
            (".join_multicast_v6", 0),
            (".leave_multicast_v4", 0),
            (".leave_multicast_v6", 0),
            (".peek", 0),
            (".peek_from", 0),
            (".recv", 0),
            (".recv_from", 0),
            (".send_to", 0),
            (".set_broadcast", 0),
            (".set_only_v6", 0),
            (".to_socket_addrs", 0),
            ("net::TcpListener::bind", 0),
            ("net::TcpStream::connect", 0),
            ("net::TcpStream::connect_timeout", 0),
            ("net::UdpSocket::bind", 0),
        ],
        why: "every method of the standard library's module and of the crate's blocking one, \
              written once and compiled for each, in functions that are built and never run, \
              but for one stream on loopback; the multicast groups are named, never joined",
    },
    Calling {
        file: "tests/differential_tokio.rs",
        calls: &[
            (".accept", 0),
            (".bind", 0),
            (".connect", 0),
            (".listen", 0),
            (".open_receiver", 0),
            (".open_sender", 0),
            (".peek", 0),
            (".peek_from", 0),
            (".peek_sender", 0),
            (".recv", 0),
            (".recv_buf", 0),
            (".recv_buf_from", 0),
            (".recv_from", 0),
            (".send_to", 0),
            (".set_broadcast", 0),
            (".try_recv", 0),
            (".try_recv_buf", 0),
            (".try_recv_buf_from", 0),
            (".try_send_to", 0),
            ("net::TcpListener::bind", 0),
            ("net::TcpSocket::new_v4", 0),
            ("net::TcpStream::connect", 0),
            ("net::UdpSocket::bind", 0),
            ("net::UnixDatagram::bind", 0),
            ("net::UnixDatagram::unbound", 0),
            ("net::UnixListener::bind", 0),
            ("net::UnixSocket::new_stream", 0),
            ("net::UnixStream::connect", 0),
            ("net::lookup_host", 0),
        ],
        why: "the same scenarios on tokio's sockets and the crate's, bound and connected to \
              loopback or to a scratch folder, and the crate's own refusals of every interface \
              and of a public address, which tokio's side never tries; broadcast is turned on \
              and off on a socket bound to loopback, which sends nothing",
    },
    Calling {
        file: "tests/differential_std.rs",
        calls: &[
            (".accept", 0),
            (".connect", 0),
            (".incoming", 0),
            (".peek", 0),
            (".peek_from", 0),
            (".recv", 0),
            (".recv_from", 0),
            (".send_to", 0),
            (".set_broadcast", 0),
            ("net::TcpListener::bind", 0),
            ("net::TcpStream::connect", 0),
            ("net::TcpStream::connect_timeout", 0),
            ("net::UdpSocket::bind", 0),
        ],
        why: "the same scenarios on the standard library's sockets and the crate's blocking \
              ones, bound and connected to loopback, and the crate's own refusals of every \
              interface and of a public address, which the standard library's side never \
              tries; broadcast is turned on and off on a socket bound to loopback, which sends \
              nothing",
    },
    Calling {
        file: "tests/lab.rs",
        calls: &[(".accept", 0), (".bind", 0), (".peek", 0)],
        why: "the crate's own listener on an onion address, a peek on the crate's own \
              stream through an exit, and the crate's socket for a relay, bound to the \
              address the lab gives the client, in its scenarios",
    },
];

/// The crate's name as its tests use it. A test's path into the crate is a
/// call to its public interface, which is what is tested, and which offers
/// no type that connects other than the crate's own.
const TESTED: &str = "underneath";

/// The entries of [`ALLOWED`] and [`CALLING`] that the files used, by
/// position and name.
#[derive(Debug, Default)]
pub(crate) struct Used {
    names: BTreeSet<(usize, &'static str)>,
    calls: BTreeSet<(usize, &'static str)>,
}

impl Used {
    /// Returns a record with nothing used yet.
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

/// Returns whether `shown`, a workspace-relative path with `/` separators,
/// is in a package's folder named `folder`: `tests/x.rs` at the root
/// package as well as `crates/a/tests/x.rs`, but not a module of that name
/// under a package's `src`, such as `src/tests/x.rs`.
pub(crate) fn in_folder(shown: &str, folder: &str) -> bool {
    let parts: Vec<&str> = shown.split('/').collect();
    parts
        .iter()
        .position(|part| *part == folder)
        .is_some_and(|at| at + 1 < parts.len() && !parts[..at].contains(&"src"))
}

/// Returns the problems in the file `shown`, a workspace-relative path with
/// `/` separators, whose text is `text`.
pub(crate) fn problems(shown: &str, text: &str, used: &mut Used) -> Vec<String> {
    let tokens = tokens(text);
    let mut found: Vec<(usize, String)> = Vec::new();
    let tests = ["tests", "benches", "examples"]
        .iter()
        .any(|folder| in_folder(shown, folder));
    let named = paths(&tokens);
    if !OPEN_SOCKETS.contains(&shown) {
        for path in &named {
            if let Some(name) = refused(path, SOCKETS).or_else(|| foreign_socket(path))
                && !allowed(shown, &name, used)
            {
                found.push((
                    path.line,
                    format!(
                        "names {name}: only {} opens a socket, and only the listed files may \
                         name one",
                        OPEN_SOCKETS[0]
                    ),
                ));
            }
        }
    }
    // xtask is the automation, which runs Cargo and the compilers.
    if !tests && !shown.starts_with("xtask/") {
        for path in &named {
            if let Some(name) = refused(path, PROCESSES)
                && !allowed(shown, &name, used)
            {
                found.push((
                    path.line,
                    format!(
                        "names {name}: a program run from here could connect or resolve outside \
                         Tor, so only the listed files may run one"
                    ),
                ));
            }
        }
    }
    let mut miscounted = Vec::new();
    if !OPEN_SOCKETS.contains(&shown) {
        found.extend(conversions(shown, &tokens, &named));
        let (unlisted, wrong) = calls_problems(shown, tests, &tokens, &named, used);
        found.extend(unlisted);
        miscounted = wrong;
    }
    found.extend(lookups(shown, &tokens));
    found.extend(tool_cfgs(&tokens));
    found.extend(carried_code(shown, tests, &tokens));
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|(line, problem)| format!("{shown}:{line}: {problem}"))
        .chain(miscounted)
        .collect()
}

/// Returns the watched calls, each with its type or module: the banned
/// ones and [`ALSO_CALLS`].
fn watched_calls() -> Vec<(&'static str, &'static str)> {
    let mut watched = crate::arti_boundary::banned_calls();
    watched.extend(ALSO_CALLS);
    watched
}

/// A call found: how it is spelled, its line, and whether it is test code.
struct Call {
    spelt: String,
    line: usize,
    test: bool,
}

/// Returns every call in `tokens` by a banned name, however it is written:
/// a method on anything, a path, a function used as a value, a path
/// imported by `use`, or `<…>::name`. A path into the direct module does
/// not count, nor, in a test file, a path into the crate.
fn calls(tokens: &[Lexed], named: &[Path], tests: bool) -> Vec<Call> {
    let watched = watched_calls();
    let by_name =
        |name: &str| !EVERYDAY.contains(&name) && watched.iter().any(|(_, call)| *call == name);
    let test = test_code(tokens);
    let mut found = Vec::new();
    for (at, lexed) in tokens.iter().enumerate() {
        let Some(name) = lexed.ident() else {
            continue;
        };
        if !by_name(name) || at == 0 {
            continue;
        }
        let called = tokens
            .get(at + 1)
            .is_some_and(|next| next.is('(') || next.token == Token::Sep);
        let spelt = if tokens[at - 1].is('.') && called {
            format!(".{name}")
        } else if tokens[at - 1].token == Token::Sep && at >= 2 && tokens[at - 2].is('>') {
            format!("<…>::{name}")
        } else {
            continue;
        };
        found.push(Call {
            spelt,
            line: lexed.line,
            test: test[at],
        });
    }
    for path in named {
        if path.how == How::Glob {
            continue;
        }
        let hit = resolutions(path, named).into_iter().find(|resolved| {
            let Some((name, above)) = resolved.split_last() else {
                return false;
            };
            let typed = above
                .last()
                .is_some_and(|owner| watched.contains(&(owner.as_str(), name.as_str())));
            let own =
                above == DIRECT || (tests && above.first().is_some_and(|root| root == TESTED));
            (typed || (by_name(name) && !above.is_empty())) && !own
        });
        if let Some(resolved) = hit {
            found.push(Call {
                spelt: resolved.join("::"),
                line: path.line,
                test: test[path.at],
            });
        }
    }
    found
}

/// Returns the problems with the calls of the file `shown`: each call the
/// list does not hold for it, by line, and each the list holds with a
/// different count.
fn calls_problems(
    shown: &str,
    tests: bool,
    tokens: &[Lexed],
    named: &[Path],
    used: &mut Used,
) -> (Vec<(usize, String)>, Vec<String>) {
    let mut unlisted = Vec::new();
    // How many times each listed call is made in shipped code.
    let mut shipped: BTreeMap<(usize, &'static str), usize> = BTreeMap::new();
    for call in calls(tokens, named, tests) {
        let listed = CALLING.iter().enumerate().find_map(|(index, entry)| {
            let (spelt, _) = entry
                .calls
                .iter()
                .find(|(spelt, _)| entry.file == shown && *spelt == call.spelt)?;
            Some((index, *spelt))
        });
        match listed {
            Some(entry) => {
                used.calls.insert(entry);
                *shipped.entry(entry).or_default() += usize::from(!(tests || call.test));
            }
            None => unlisted.push((
                call.line,
                format!(
                    "calls {}: only {} connects, binds, listens, sends to an address, takes a \
                     socket in or looks a name up, and only the listed files call anything by \
                     those names",
                    call.spelt, OPEN_SOCKETS[0]
                ),
            )),
        }
    }
    let mut miscounted = Vec::new();
    for ((index, spelt), made) in shipped {
        let listed = CALLING[index]
            .calls
            .iter()
            .find(|(listed, _)| *listed == spelt)
            .map_or(0, |(_, count)| *count);
        if made != listed {
            miscounted.push(format!(
                "{shown}: calls {spelt} {made} time(s) outside its tests, and the list says \
                 {listed}: read each, then set the number in xtask/src/sockets.rs"
            ));
        }
    }
    (unlisted, miscounted)
}

/// Returns the entries of [`ALLOWED`] and [`CALLING`] that no file used:
/// names and calls the code does not contain, which the lists must not keep.
pub(crate) fn unused(used: &Used) -> Vec<String> {
    let mut stale = Vec::new();
    for (index, entry) in ALLOWED.iter().enumerate() {
        for name in entry.names {
            if !used.names.contains(&(index, name)) {
                stale.push(format!(
                    "{}: listed as naming {name} ({}), which it no longer does",
                    entry.file, entry.why
                ));
            }
        }
    }
    for (index, entry) in CALLING.iter().enumerate() {
        for (spelt, _) in entry.calls {
            if !used.calls.contains(&(index, spelt)) {
                stale.push(format!(
                    "{}: listed as calling {spelt} ({}), which it no longer does",
                    entry.file, entry.why
                ));
            }
        }
    }
    stale
}

/// Returns whether `file` is listed as allowed to name `name`.
fn allowed(file: &str, name: &str, used: &mut Used) -> bool {
    for (index, entry) in ALLOWED.iter().enumerate() {
        if entry.file == file
            && let Some(listed) = entry.names.iter().find(|listed| **listed == name)
        {
            used.names.insert((index, listed));
            return true;
        }
    }
    false
}

/// Returns the name in `path` from a watched module that is not one of its
/// safe names: an item of the module, the module itself, or a route to it
/// under another name.
fn refused(path: &Path, watched: &[Watched]) -> Option<String> {
    let segments: Vec<&str> = path.segments.iter().map(String::as_str).collect();
    for module in watched {
        let own = module.module;
        if segments.len() > own.len() && segments.starts_with(own) {
            let item = segments[own.len()];
            if !module.safe.contains(&item) {
                return Some(format!("{}::{item}", own.join("::")));
            }
        } else if segments.as_slice() == own {
            // The module itself, imported or written out, so what follows
            // it is named elsewhere, out of sight.
            let all = if path.how == How::Glob { "::*" } else { "" };
            return Some(format!("{}{all}", own.join("::")));
        } else if own.starts_with(&segments) {
            // A parent module. The crate under its own name hides nothing,
            // because every path through it still starts with that name.
            let hides = match path.how {
                How::Glob => Some("::*"),
                How::Bound { renamed: true } => Some(" under another name"),
                How::Bound { renamed: false } if segments.len() > 1 => Some(""),
                _ => None,
            };
            if let Some(how) = hides {
                return Some(format!("{}{how}", segments.join("::")));
            }
        }
    }
    None
}

/// Returns a socket type named under some `net` module that is not the
/// crate's own: another crate's re-export, or a macro variable in the
/// crate's place.
fn foreign_socket(path: &Path) -> Option<String> {
    let root = path.segments.first()?;
    if OWN_ROOTS.contains(&root.as_str()) {
        return None;
    }
    let at = path
        .segments
        .windows(2)
        .position(|pair| pair[0] == "net" && SOCKET_NAMES.contains(&pair[1].as_str()))?;
    (at > 0).then(|| path.segments[..at + 2].join("::"))
}

/// Returns where a socket is made from another, or from its file
/// descriptor, by a trait conversion: `TcpStream::try_from(…)` or
/// `UdpSocket::from(…)` on any type named like a socket, a descriptor taken
/// out of one, and, in a file listed as naming a socket type, any
/// `.try_into()`, whose target type is not written at the call.
fn conversions(shown: &str, tokens: &[Lexed], named: &[Path]) -> Vec<(usize, String)> {
    let refusal = |what: &str| {
        format!(
            "{what}: a socket is made of another, or of its descriptor, only in {}, as no ban \
             on a call holds a trait's conversion",
            OPEN_SOCKETS[0]
        )
    };
    let mut found = Vec::new();
    for path in named {
        // Check the path as written and as the file's `use`s resolve it,
        // since a socket type under another name is the same type.
        let mut spellings = resolutions(path, named);
        spellings.push(path.segments.clone());
        let converted = spellings
            .iter()
            .find_map(|segments| match segments.as_slice() {
                [.., kind, convert]
                    if matches!(convert.as_str(), "from" | "try_from")
                        && SOCKET_NAMES.contains(&kind.as_str()) =>
                {
                    Some(format!("{kind}::{convert}"))
                }
                _ => None,
            });
        if let Some(conversion) = converted {
            found.push((path.line, refusal(&conversion)));
        }
    }
    let names_sockets = ALLOWED.iter().any(|entry| {
        entry.file == shown && entry.names.iter().any(|name| refused_root(name, SOCKETS))
    });
    for (at, lexed) in tokens.iter().enumerate() {
        let Some(name) = lexed.ident() else {
            continue;
        };
        let method = at
            .checked_sub(1)
            .and_then(|before| tokens.get(before))
            .is_some_and(|dot| dot.is('.'));
        if DESCRIPTORS.contains(&name) || (names_sockets && method && name == "try_into") {
            found.push((lexed.line, refusal(name)));
        }
    }
    found
}

/// Returns whether `name`, as written in this file's lists, is under a
/// module of `watched`.
fn refused_root(name: &str, watched: &[Watched]) -> bool {
    let segments: Vec<&str> = name.split("::").collect();
    watched
        .iter()
        .any(|module| segments.starts_with(module.module))
}

/// Returns where a `cfg` uses one of [`TOOL_CFGS`].
fn tool_cfgs(tokens: &[Lexed]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (at, lexed) in tokens.iter().enumerate() {
        if !matches!(lexed.ident(), Some("cfg" | "cfg_attr")) {
            continue;
        }
        let mut open = at + 1;
        if tokens.get(open).is_some_and(|bang| bang.is('!')) {
            open += 1;
        }
        if !tokens.get(open).is_some_and(|paren| paren.is('(')) {
            continue;
        }
        let end = closing(tokens, open, '(', ')');
        for (offset, inside) in tokens[open..end].iter().enumerate() {
            // `clippy::` begins a lint name, not a predicate.
            let lint = tokens
                .get(open + offset + 1)
                .is_some_and(|next| next.token == Token::Sep);
            if let Some(name) = inside.ident()
                && TOOL_CFGS.contains(&name)
                && !lint
            {
                found.push((
                    inside.line,
                    format!(
                        "cfg({name}): code may not differ under a tool or between profiles, \
                         where it is linted and not shipped, or shipped and not linted"
                    ),
                ));
            }
        }
    }
    found
}

/// Returns where code is brought in from a file other than the one the
/// module tree names: `#[path]`, `include!`, and `include_str!` or
/// `include_bytes!` of an unlisted file. `#[rustfmt::skip]` is refused as
/// well, because formatting keeps each attribute in the one spelling the
/// checks expect.
fn carried_code(shown: &str, tests: bool, tokens: &[Lexed]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for attribute in attributes(tokens) {
        if attribute.words().iter().any(|word| word == "rustfmt::skip") {
            found.push((
                attribute.line,
                "#[rustfmt::skip]: every file is formatted".to_owned(),
            ));
        }
        for (at, lexed) in attribute.inside.iter().enumerate() {
            if lexed.ident() != Some("path")
                || !attribute
                    .inside
                    .get(at + 1)
                    .is_some_and(|equals| equals.is('='))
            {
                continue;
            }
            let target = match attribute.inside.get(at + 2).map(|value| &value.token) {
                Some(Token::Text(target)) => target.as_str(),
                _ => "",
            };
            if !(tests && in_own_support(shown, target)) {
                found.push((
                    lexed.line,
                    format!(
                        "#[path = \"{target}\"]: a module's file is the one its name gives, but \
                         for a test's modules in its own crate's tests/support"
                    ),
                ));
            }
        }
    }
    for (at, lexed) in tokens.iter().enumerate() {
        let Some(name) = lexed.ident() else {
            continue;
        };
        if !tokens.get(at + 1).is_some_and(|bang| bang.is('!')) {
            continue;
        }
        match name {
            "include" => found.push((
                lexed.line,
                "include!: code is compiled from the files of the module tree alone".to_owned(),
            )),
            "include_str" | "include_bytes" => {
                let read = match tokens.get(at + 3).map(|value| &value.token) {
                    Some(Token::Text(read)) => read.as_str(),
                    _ => "",
                };
                if !INCLUDED.contains(&(shown, read)) {
                    found.push((
                        lexed.line,
                        format!(
                            "{name}!(\"{read}\"): only the listed files are read into the code"
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
    found
}

/// Returns whether `target`, a `#[path]` in the test file `shown`, is a file
/// in that crate's `tests/support` folder.
fn in_own_support(shown: &str, target: &str) -> bool {
    // The folder of the test's crate: empty for the package at the root.
    let krate = if shown.starts_with("tests/") {
        ""
    } else if let Some((krate, _)) = shown.split_once("/tests/") {
        krate
    } else {
        return false;
    };
    let mut parts: Vec<&str> = shown.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            _ => parts.push(part),
        }
    }
    let support = if krate.is_empty() {
        "tests/support/".to_owned()
    } else {
        format!("{krate}/tests/support/")
    };
    parts.join("/").starts_with(&support) && !target.is_empty()
}

#[cfg(test)]
mod tests {
    use super::{ALLOWED, CALLING, LOOKING_UP, OPEN_SOCKETS, Used, problems, unused};

    #[test]
    fn only_a_packages_own_test_folders_count_as_tests() {
        assert!(super::in_folder("tests/boundary.rs", "tests"));
        assert!(super::in_folder(
            "checks/standalone/tests/attribute.rs",
            "tests"
        ));
        assert!(super::in_folder("examples/fetch.rs", "examples"));
        assert!(!super::in_folder("src/tests/helpers.rs", "tests"));
        assert!(!super::in_folder("src/examples/mod.rs", "examples"));
        assert!(!super::in_folder("crates/a/src/benches/b.rs", "benches"));
        assert!(!super::in_folder("tests", "tests"));
    }

    /// Returns the problems of `text` as a crate file that is on no list.
    fn found(text: &str) -> Vec<String> {
        problems("src/working_dir.rs", text, &mut Used::new())
    }

    /// Returns those problems that are about naming a socket.
    fn names(text: &str) -> Vec<String> {
        let mut named = found(text);
        named.retain(|problem| problem.contains("opens a socket"));
        named
    }

    #[test]
    fn a_socket_is_found_under_any_cfg_and_in_any_spelling() {
        for hidden in [
            "#[cfg(not(clippy))]\nfn warm() { let _ = std::net::TcpStream::connect(a); }",
            "#[cfg(not(debug_assertions))]\nfn warm() { let _ = std::net::TcpStream::connect(a); }",
            "#[cfg(target_env = \"musl\")]\nfn warm() { let _ = std::net::TcpStream::connect(a); }",
            "#[cfg(target_os = \"freebsd\")]\nfn warm() { std::net::UdpSocket::bind(a); }",
            "use ::std::net::TcpStream;",
            "use std::{io, net::TcpStream};",
            "use std::{net, io};",
            "use std::net::{self, IpAddr};",
            "use std::net::*;",
            "use std::net::TcpStream as Plain;",
            "use std::net::ToSocketAddrs as _;",
            "use std::net as plain;",
            "use std as plain;",
            "use std::os::unix as plain;",
            "use std::os;",
            "use std::*;",
            "extern crate std as plain;",
            "extern crate socket2;",
            "let s = std :: /* quietly */ net :: TcpListener :: bind(a);",
            "fn f() { ::tokio::net::lookup_host(name); }",
            "use tokio::{net::windows::named_pipe::ClientOptions};",
            "use tokio::net::UnixSocket;",
            "use std::os::unix::net::UnixDatagram;",
            "let s = socket2::Socket::new(domain, kind, None)?;",
            "use mio::net::TcpStream;",
            "rustix::net::connect(&fd, &address)?;",
            "use rustix as system;",
            "libc::getaddrinfo(name, null(), null(), &mut found);",
            "use nix::sys::socket::connect;",
            "macro_rules! m { ($root:ident) => { $root::net::TcpStream::connect(a) } }",
            "let s = other_crate::reexports::net::UdpSocket::bind(a);",
        ] {
            assert_eq!(names(hidden).len(), 1, "{hidden}: {:?}", found(hidden));
        }
    }

    /// A single conversion of a socket type, for a file that may name it.
    fn hidden_once() -> &'static str {
        "fn f() { tokio::net::TcpStream::try_from(taken); }"
    }

    #[test]
    fn a_socket_is_made_of_another_only_in_the_direct_module() {
        let converted = |file: &str, text: &str| {
            let mut found = problems(file, text, &mut Used::new());
            found.retain(|problem| problem.contains("a trait's conversion"));
            found.len()
        };
        let plain = "src/working_dir.rs";
        let sockets = "src/net/tcp/stream.rs";
        for hidden in [
            "let s = tokio::net::TcpStream::try_from(stream)?;",
            "let s = TcpListener::try_from(listener)?;",
            "let s = std::net::UdpSocket::from(descriptor);",
            "let d: std::os::fd::OwnedFd = socket.into();",
            "let d = socket.as_fd().try_clone_to_owned()?;",
            "let d = std::os::windows::io::OwnedSocket::from(socket);",
            "let raw = socket.into_raw_fd();",
        ] {
            assert_eq!(converted(plain, hidden), 1, "{hidden}");
            assert_eq!(converted(sockets, hidden), 1, "{hidden}");
            assert_eq!(converted(OPEN_SOCKETS[0], hidden), 0, "{hidden}");
        }
        // A type renamed by the file's `use` is still found, and counted
        // once, by this rule alone.
        let renamed = "use tokio::net::TcpStream as Held;\nfn f() { Held::try_from(taken); }";
        assert_eq!(converted(sockets, renamed), 1);
        let all = problems(sockets, hidden_once(), &mut Used::new());
        assert_eq!(all.len(), 1, "{all:?}");
        // Where a socket type may be named, a conversion is found even
        // without naming the type at the call.
        let unnamed = "let s: tokio::net::TcpStream = stream.try_into()?;";
        assert_eq!(converted(sockets, unnamed), 1);
        for plain_value in [
            "let n: [u8; 4] = bytes.try_into().ok()?;",
            "let n = usize::try_from(seconds).unwrap_or(0);",
            "let to = Endpoint::from(address);",
            "let text = \"TcpStream::try_from\";",
        ] {
            assert_eq!(converted(plain, plain_value), 0, "{plain_value}");
        }
        assert_eq!(converted(sockets, "let to = Endpoint::from(address);"), 0);
    }

    #[test]
    fn addresses_and_the_crates_own_names_are_not_sockets() {
        for plain in [
            "use std::net::{IpAddr, Ipv4Addr, SocketAddr};",
            "fn f(a: std::net::SocketAddr) -> std::net::Shutdown { x }",
            "use std::os::unix::net::SocketAddr;",
            "use crate::net::TcpStream;",
            "use super::net::{TcpListener, UdpSocket};",
            "let found = rustix::fs::statfs(path);",
            "use tokio::io::{AsyncRead, AsyncWrite};",
            "use std::{io, fmt};",
            "use std;",
            "// use std::net::TcpStream;",
            "let text = \"std::net::TcpStream::connect\";",
            "let code = std::process::id(); std::process::exit(code)",
            "#[cfg(unix)] #[cfg_attr(docsrs, doc(cfg(unix)))] mod unix;",
            "#[cfg_attr(test, expect(clippy::too_many_lines, reason = \"long\"))] fn f() {}",
        ] {
            assert_eq!(found(plain), Vec::<String>::new(), "{plain}");
        }
    }

    #[test]
    fn the_files_that_open_sockets_are_read_for_the_rest_alone() {
        for file in OPEN_SOCKETS {
            let mut used = Used::new();
            assert_eq!(
                problems(file, "use std::net::TcpStream;", &mut used),
                Vec::<String>::new()
            );
            assert_eq!(
                problems(file, "#[cfg(not(clippy))] fn f() {}", &mut used).len(),
                1
            );
        }
    }

    #[test]
    fn a_listed_file_may_name_what_is_listed_and_nothing_else() {
        for (index, entry) in ALLOWED.iter().enumerate() {
            let mut used = Used::new();
            for name in entry.names {
                // A listed module is named through one of its items.
                let text = format!("use {name}::Held;");
                let whole = format!("use {name};");
                let named = problems(entry.file, &text, &mut used).is_empty()
                    || problems(entry.file, &whole, &mut used).is_empty();
                assert!(named, "{}: {name}", entry.file);
                assert!(
                    used.names.contains(&(index, name)),
                    "{}: {name}",
                    entry.file
                );
            }
            assert_eq!(
                problems(entry.file, "use mio::net::TcpStream;", &mut used).len(),
                1,
                "{}",
                entry.file
            );
            assert_ne!(entry.why, "", "{}", entry.file);
        }
    }

    /// Returns the problems of `text` in `file` that are calls by a banned
    /// name.
    fn called(file: &str, text: &str) -> Vec<String> {
        let mut found = problems(file, text, &mut Used::new());
        found.retain(|problem| problem.contains("calls "));
        found
    }

    #[test]
    fn a_call_of_the_ban_is_found_where_the_type_may_be_named() {
        // Each file may name the type. Clippy builds neither the system nor
        // the profile in question, so only the text can show the call.
        for (file, hidden) in [
            (
                "src/net/tcp/stream.rs",
                "#[cfg(target_os = \"freebsd\")]\nfn f() { std::net::TcpStream::connect(a); }",
            ),
            (
                "src/net/socket.rs",
                "#[cfg(not(debug_assertions))]\nfn f(s: tokio::net::TcpSocket) { s.connect(a); }",
            ),
            (
                "src/net/socket.rs",
                "fn f(s: tokio::net::TcpSocket) { s . /* quietly */ listen ::<>(1); }",
            ),
            (
                "src/arti/relays.rs",
                "use tokio::net::TcpStream as Held;\nfn f() { Held::from_std(taken); }",
            ),
            (
                "src/net/tcp/stream.rs",
                "fn f() { <tokio::net::TcpStream>::connect(a); }",
            ),
            (
                "src/net/tcp/stream.rs",
                "fn f() { let make = tokio::net::TcpStream::connect; make(a); }",
            ),
            (
                "src/net/socket.rs",
                "fn f() { socket2::Socket::from(taken); }",
            ),
            (
                "src/net/udp.rs",
                "fn f(s: &tokio::net::UdpSocket) { s.join_multicast_v4(group, all); }",
            ),
            (
                "src/net/socket.rs",
                "fn f() { socket2::Socket::new(domain, kind, None); }",
            ),
            // The direct module's name, given to something else.
            (
                "src/net/tcp/stream.rs",
                "use std::net::TcpStream as direct;\nfn f() { direct::connect(a); }",
            ),
            (
                "src/working_dir.rs",
                "fn f(held: &Held) { held.socket.send_to(b\"x\", everyone); }",
            ),
            (
                "tests/boundary.rs",
                "fn f(given: Given) { given.poll_recv_from(cx, buf); }",
            ),
        ] {
            assert_eq!(
                called(file, hidden).len(),
                1,
                "{hidden}: {:?}",
                called(file, hidden)
            );
        }
    }

    #[test]
    fn a_listed_call_is_held_to_its_number_outside_the_tests() {
        let file = "src/net/tcp/stream.rs";
        let once = "fn f(target: &TorTarget) { target.connect(net, isolation); }\n\
                    fn b(exit: &Exit) { exit.connect(address); }";
        assert_eq!(called(file, once), Vec::<String>::new());
        // Another call of the same name, on anything, must be reviewed
        // before it is accepted.
        let twice = format!("{once}\nfn g(s: tokio::net::TcpSocket) {{ s.connect(a); }}");
        assert_eq!(called(file, &twice).len(), 1, "{:?}", called(file, &twice));
        assert_eq!(called(file, "fn f() {}"), Vec::<String>::new());
        // The file's own tests may call it any number of times.
        let tested = format!(
            "{once}\n#[cfg(test)]\nmod tests {{ fn t(a: &A) {{ a.connect(1); a.connect(2); }} }}"
        );
        assert_eq!(called(file, &tested), Vec::<String>::new());
        // But only a test module counts as tests; a single item under
        // `cfg(test)` is treated as shipped.
        let shipped = format!(
            "{once}\n#[cfg(test)]\nfn t(a: &A) {{ a.connect(1); }}\nfn u(a: &A) {{ a.connect(2); }}"
        );
        assert_eq!(called(file, &shipped).len(), 1);
    }

    #[test]
    fn the_direct_module_and_the_tested_crate_are_called_by_their_paths() {
        for own in [
            "use crate::direct;\nfn f() { direct::connect(net, a); direct::bind(net, a); }",
            "fn f() { crate::direct::send_to(socket, b\"x\", a); }",
            "use crate::direct::{self as made, listen};\nfn f() { made::connect(a); listen(s); }",
            "fn connect(a: A) {}\nfn f() { connect(a); }",
            "struct Held { connect: bool }\nfn f(held: &Held) -> bool { held.connect }",
            "fn f() { let made = Vec::new(); std::fs::File::open(path); a.datagram(); }",
        ] {
            let file = "src/working_dir.rs";
            assert_eq!(called(file, own), Vec::<String>::new(), "{own}");
        }
        let test = "use underneath::net::{TcpStream, lookup_host};\n\
                    fn f() { TcpStream::connect(&net, a); lookup_host(&net, a); }";
        assert_eq!(called("tests/lab.rs", test), Vec::<String>::new());
        // The same path inside the crate is not its public interface, and
        // another crate's path of the same shape is not the crate's.
        assert_eq!(called("src/gate.rs", test).len(), 2);
        let other = "use tokio::net::TcpStream;\nfn f() { TcpStream::connect(a); }";
        assert_eq!(called("tests/lab.rs", other).len(), 1);
    }

    #[test]
    fn every_listed_call_has_its_reason_and_must_still_be_made() {
        let mut used = Used::new();
        for entry in CALLING {
            assert_ne!(entry.why, "", "{}", entry.file);
            assert!(!OPEN_SOCKETS.contains(&entry.file), "{}", entry.file);
            let tests = super::in_folder(entry.file, "tests");
            for (spelt, count) in entry.calls {
                assert!(!(tests && *count > 0), "{}: {spelt}", entry.file);
            }
        }
        let _ = problems(
            "src/client.rs",
            "fn f(tor: &Tor) { tor.connect(isolation, address); }",
            &mut used,
        );
        let stale = unused(&used);
        assert!(!stale.iter().any(|entry| entry.starts_with("src/client.rs")));
        assert!(
            stale
                .iter()
                .any(|entry| entry.contains("session.rs: listed as calling .listen"))
        );
    }

    /// The names an application uses are in files such as `src/net/lookup.rs`,
    /// which may not have one looked up outside Tor.
    #[test]
    fn only_what_reaches_tor_looks_a_name_up_outside_it() {
        for (name, files) in LOOKING_UP {
            for text in [
                format!("async fn f(held: &Held) {{ held.{name}(a).await; }}"),
                format!("use crate::direct::{name} as quietly;"),
            ] {
                let found = |shown| problems(shown, &text, &mut Used::new());
                assert_eq!(found("src/net/lookup.rs").len(), 1, "{text}");
                for file in *files {
                    assert_eq!(found(file), Vec::<String>::new(), "{file}: {text}");
                }
            }
        }
    }

    #[test]
    fn a_program_is_run_only_from_a_listed_file() {
        for run in [
            "let out = std::process::Command::new(\"nslookup\").arg(name).output();",
            "use std::process::{Command, Stdio};",
            "use tokio::process::Command;",
            "use std::process;",
        ] {
            assert!(!found(run).is_empty(), "{run}");
            // Tests may run programs, and xtask runs the compilers.
            for elsewhere in ["tests/proof.rs", "xtask/src/main.rs"] {
                assert_eq!(
                    problems(elsewhere, run, &mut Used::new()),
                    Vec::<String>::new(),
                    "{run}"
                );
            }
        }
    }

    #[test]
    fn a_tools_cfg_is_refused() {
        for under in [
            "#[cfg(clippy)] fn f() {}",
            "#[cfg(not(clippy))] fn f() {}",
            "#[cfg(all(unix, not( /* x */ clippy)))] fn f() {}",
            "#[cfg_attr(not(clippy), allow(dead_code))] fn f() {}",
            "#[cfg_attr(rustfmt, rustfmt::skip)] fn f() {}",
            "if cfg!(miri) { f() }",
            "#![cfg_attr(clippy, allow(clippy::style))]",
            "#[cfg(not(debug_assertions))] fn f() {}",
            "if cfg!(overflow_checks) { f() }",
        ] {
            assert!(!found(under).is_empty(), "{under}");
        }
    }

    #[test]
    fn code_is_not_carried_in_from_other_files() {
        for carried in [
            "#[path = \"../tests/support/local.rs\"]\nmod local;",
            "#[path=\"net.inc\"] mod net;",
            "#[cfg_attr(unix, path = \"unix.rs\")] mod system;",
            "include!(\"net.inc\");",
            "include!(concat!(env!(\"OUT_DIR\"), \"/made.rs\"));",
            "const TEXT: &str = include_str!(\"net.inc\");",
            "const DATA: &[u8] = include_bytes!(concat!(\"a\", \"b\"));",
            "#[rustfmt::skip]\n#[expect(clippy :: style, reason = \"x\")]\nfn f() {}",
        ] {
            assert_eq!(found(carried).len(), 1, "{carried}: {:?}", found(carried));
        }
        // A test may name its own crate's support modules, and no other
        // file.
        let test = |file: &str, text: &str| problems(file, text, &mut Used::new()).len();
        let own = "#[path = \"support/trace.rs\"]\nmod trace;";
        assert_eq!(test("tests/proof.rs", own), 0);
        let above = "#[path = \"../support/mod.rs\"]\nmod support;";
        assert_eq!(test("tests/lab/network.rs", above), 0);
        for astray in [
            "#[path = \"../src/lib.rs\"]\nmod lib;",
            "#[path = \"support/../../src/direct.rs\"]\nmod direct;",
            "#[path = \"../../other/tests/support/local.rs\"]\nmod local;",
        ] {
            assert_eq!(test("tests/any.rs", astray), 1, "{astray}");
        }
        assert_eq!(test("src/lib.rs", above), 1);
    }
}

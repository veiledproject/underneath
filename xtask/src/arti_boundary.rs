//! Checks that Arti stays inside the private `arti` module of the
//! `underneath` crate, and that the lint against direct connections is
//! silenced only in its `direct` module.
//!
//! The lint can also be turned off from outside the Rust files: by a
//! manifest's `[lints]`, by compiler flags from `.cargo/config.toml`, the
//! environment or a build script, by a second `clippy.toml`, or by an
//! attribute that a macro writes. Each of those is refused here. The
//! `clippy.toml` at the root must hold exactly the bans in [`BANS`] and
//! [`BANS_WHERE_PRESENT`], no more and no fewer.
//!
//! The check reads every Rust file of the root package and of each
//! workspace member listed in the manifest, so a new crate is checked like
//! the others. Code the lint cannot see, under a `cfg` that clippy's build
//! leaves out, is read as text by the `sockets` module in the same pass.
//!
//! Suppose Arti is named only in that module, the module is private,
//! exports nothing beyond the crate, and gives the crate none of Arti's
//! items under a name of its own (by `use` or a type alias), and no
//! dependency is taken under another name. Then Rust's visibility rules
//! keep every Arti type's name out of `underneath`'s public API. A type
//! that is not named can still be returned behind `impl Trait` or
//! `dyn Trait`, so every function outside the module that returns one is
//! listed with what it hides. What the text cannot show is an Arti value
//! inside a standard library type that can hold anything, such as the
//! source of an `io::Error`.
//!
//! Inside the module, Arti's stock runtime can connect, listen and bind on
//! its own. The traits and runtimes that do so are named only in the listed
//! files, and their calls are held to the list in the `sockets` module.
//!
//! The output of `cargo doc --no-deps` cannot be used instead, because it
//! shows a foreign type by its bare name, without its crate.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{environment, sockets};

/// The only folder that may use Arti, relative to the workspace: the
/// `underneath` crate's `arti` module.
const ARTI_MODULE: &str = "src/arti";

/// The root of the `underneath` crate, which must declare that module
/// private.
const UNDERNEATH_LIB: &str = "src/lib.rs";

/// The files that may connect without Tor, and so may silence the lint that
/// bans it: the one module that makes every connection the crate makes.
const DIRECT_MODULES: [&str; 1] = ["src/direct.rs"];

/// The tests that run the same code on tokio's or the standard library's
/// sockets and on the crate's, to compare the two. The side they compare
/// with makes the calls the ban names, on loopback and in a scratch folder,
/// so each file may silence the lint on the module that holds that side,
/// with an `expect` of that lint alone written just before `mod`, and
/// nowhere else. The crate's side stays under the ban.
const COMPARISONS: [&str; 4] = [
    "tests/differential_std.rs",
    "tests/differential_tokio.rs",
    "tests/mirror_std.rs",
    "tests/mirror_tokio.rs",
];

/// The calls `clippy.toml` bans that exist wherever the crate is
/// built. Clippy reports a ban whose path names nothing, so a path that is
/// renamed does not go unnoticed. The list is the complete ban: a path
/// missing from either file fails the check, and so does a path in a file
/// but not here.
const BANS: &[&str] = &[
    "std::net::TcpStream::connect",
    "std::net::TcpStream::connect_timeout",
    "std::net::TcpListener::bind",
    "std::net::UdpSocket::bind",
    "std::net::UdpSocket::connect",
    "std::net::UdpSocket::send_to",
    "std::net::ToSocketAddrs::to_socket_addrs",
    "tokio::net::lookup_host",
    "tokio::net::TcpStream::connect",
    "tokio::net::TcpStream::from_std",
    "tokio::net::TcpSocket::new_v4",
    "tokio::net::TcpSocket::new_v6",
    "tokio::net::TcpSocket::bind",
    "tokio::net::TcpSocket::connect",
    "tokio::net::TcpSocket::listen",
    "tokio::net::TcpSocket::from_std_stream",
    "tokio::net::TcpListener::bind",
    "tokio::net::TcpListener::from_std",
    "tokio::net::UdpSocket::bind",
    "tokio::net::UdpSocket::from_std",
    "tokio::net::UdpSocket::connect",
    "tokio::net::UdpSocket::send_to",
    "tokio::net::UdpSocket::try_send_to",
    "tokio::net::UdpSocket::poll_send_to",
    "socket2::Socket::new",
    "socket2::Socket::new_raw",
    "socket2::Socket::bind",
    "socket2::Socket::connect",
    "socket2::Socket::connect_timeout",
    "socket2::Socket::listen",
    "socket2::Socket::send_to",
    "socket2::Socket::send_to_with_flags",
    "socket2::Socket::send_to_vectored",
    "socket2::Socket::send_to_vectored_with_flags",
    "socket2::Socket::sendmsg",
    "mio::net::TcpStream::connect",
    "mio::net::TcpListener::bind",
    "mio::net::UdpSocket::bind",
    "mio::net::UdpSocket::connect",
    "mio::net::UdpSocket::send_to",
    "std::net::TcpListener::accept",
    "std::net::TcpListener::incoming",
    "tokio::net::TcpListener::accept",
    "tokio::net::TcpListener::poll_accept",
    "socket2::Socket::accept",
    "socket2::Socket::accept_raw",
    "mio::net::TcpListener::accept",
    "std::net::UdpSocket::recv_from",
    "std::net::UdpSocket::peek_from",
    "std::net::UdpSocket::recv",
    "std::net::UdpSocket::peek",
    "tokio::net::UdpSocket::recv_from",
    "tokio::net::UdpSocket::poll_recv_from",
    "tokio::net::UdpSocket::try_recv_from",
    "tokio::net::UdpSocket::recv_buf_from",
    "tokio::net::UdpSocket::try_recv_buf_from",
    "tokio::net::UdpSocket::recv",
    "tokio::net::UdpSocket::poll_recv",
    "tokio::net::UdpSocket::try_recv",
    "tokio::net::UdpSocket::recv_buf",
    "tokio::net::UdpSocket::try_recv_buf",
    "tokio::net::UdpSocket::peek_from",
    "tokio::net::UdpSocket::poll_peek_from",
    "tokio::net::UdpSocket::try_peek_from",
    "tokio::net::UdpSocket::peek",
    "tokio::net::UdpSocket::poll_peek",
    "tokio::net::UdpSocket::try_peek",
    "tokio::net::UdpSocket::peek_sender",
    "tokio::net::UdpSocket::poll_peek_sender",
    "tokio::net::UdpSocket::try_peek_sender",
    "socket2::Socket::recv_from",
    "socket2::Socket::recv_from_with_flags",
    "socket2::Socket::recv_from_vectored",
    "socket2::Socket::recv_from_vectored_with_flags",
    "socket2::Socket::peek_from",
    "socket2::Socket::peek_sender",
    "socket2::Socket::recv",
    "socket2::Socket::recv_with_flags",
    "socket2::Socket::recv_vectored",
    "socket2::Socket::recv_vectored_with_flags",
    "socket2::Socket::peek",
    "mio::net::UdpSocket::recv_from",
    "mio::net::UdpSocket::peek_from",
    "mio::net::UdpSocket::recv",
    "mio::net::UdpSocket::peek",
    "std::net::UdpSocket::set_broadcast",
    "std::net::UdpSocket::join_multicast_v4",
    "std::net::UdpSocket::join_multicast_v6",
    "std::net::UdpSocket::leave_multicast_v4",
    "std::net::UdpSocket::leave_multicast_v6",
    "tokio::net::UdpSocket::set_broadcast",
    "tokio::net::UdpSocket::join_multicast_v4",
    "tokio::net::UdpSocket::join_multicast_v6",
    "tokio::net::UdpSocket::leave_multicast_v4",
    "tokio::net::UdpSocket::leave_multicast_v6",
    "mio::net::UdpSocket::set_broadcast",
    "mio::net::UdpSocket::join_multicast_v4",
    "mio::net::UdpSocket::join_multicast_v6",
    "mio::net::UdpSocket::leave_multicast_v4",
    "mio::net::UdpSocket::leave_multicast_v6",
    "socket2::Socket::set_broadcast",
    "socket2::Socket::join_multicast_v4",
    "socket2::Socket::join_multicast_v6",
    "socket2::Socket::leave_multicast_v4",
    "socket2::Socket::leave_multicast_v6",
    "socket2::Socket::join_multicast_v4_n",
    "socket2::Socket::join_ssm_v4",
    "socket2::Socket::leave_multicast_v4_n",
    "socket2::Socket::leave_ssm_v4",
    "socket2::Socket::set_multicast_if_v4",
    "socket2::Socket::set_multicast_if_v6",
    "socket2::Socket::set_only_v6",
    "socket2::Socket::set_header_included_v4",
    "socket2::Socket::set_header_included_v6",
    "mio::net::TcpStream::from_std",
    "mio::net::TcpListener::from_std",
    "mio::net::UdpSocket::from_std",
];

/// The calls both files ban that are missing from some builds, each group
/// with the reason. Only these may be marked `allow-invalid`, which keeps
/// clippy quiet where the path names nothing.
const BANS_WHERE_PRESENT: &[(&str, &[&str])] = &[
    (
        "Unix sockets, which only Unix has",
        &[
            "std::os::unix::net::UnixStream::connect",
            "std::os::unix::net::UnixStream::connect_addr",
            "std::os::unix::net::UnixListener::bind",
            "std::os::unix::net::UnixListener::bind_addr",
            "std::os::unix::net::UnixDatagram::bind",
            "std::os::unix::net::UnixDatagram::bind_addr",
            "std::os::unix::net::UnixDatagram::unbound",
            "std::os::unix::net::UnixDatagram::connect",
            "std::os::unix::net::UnixDatagram::connect_addr",
            "std::os::unix::net::UnixDatagram::send_to",
            "std::os::unix::net::UnixDatagram::send_to_addr",
            "tokio::net::UnixStream::connect",
            "tokio::net::UnixStream::connect_addr",
            "tokio::net::UnixStream::from_std",
            "tokio::net::UnixSocket::new_stream",
            "tokio::net::UnixSocket::new_datagram",
            "tokio::net::UnixSocket::bind",
            "tokio::net::UnixSocket::connect",
            "tokio::net::UnixSocket::listen",
            "tokio::net::UnixSocket::datagram",
            "tokio::net::UnixListener::bind",
            "tokio::net::UnixListener::bind_addr",
            "tokio::net::UnixListener::from_std",
            "tokio::net::UnixDatagram::bind",
            "tokio::net::UnixDatagram::from_std",
            "tokio::net::UnixDatagram::unbound",
            "tokio::net::UnixDatagram::connect",
            "tokio::net::UnixDatagram::send_to",
            "tokio::net::UnixDatagram::try_send_to",
            "tokio::net::UnixDatagram::poll_send_to",
            "mio::net::UnixStream::connect",
            "mio::net::UnixStream::connect_addr",
            "mio::net::UnixListener::bind",
            "mio::net::UnixListener::bind_addr",
            "mio::net::UnixDatagram::bind",
            "mio::net::UnixDatagram::bind_addr",
            "mio::net::UnixDatagram::unbound",
            "mio::net::UnixDatagram::connect",
            "mio::net::UnixDatagram::send_to",
            "mio::net::UnixStream::from_std",
            "mio::net::UnixListener::from_std",
            "mio::net::UnixDatagram::from_std",
        ],
    ),
    (
        "named pipes, which only Windows has, and which reach another machine by its name",
        &[
            "tokio::net::windows::named_pipe::ClientOptions::open",
            "tokio::net::windows::named_pipe::ServerOptions::create",
            "mio::windows::NamedPipe::new",
        ],
    ),
    (
        "FIFOs, Unix's named pipes, which only Unix has",
        &[
            "tokio::net::unix::pipe::OpenOptions::open_receiver",
            "tokio::net::unix::pipe::OpenOptions::open_sender",
        ],
    ),
    (
        "rustix's `net`, a feature no crate here turns on: banned for the day one does",
        &[
            "rustix::net::socket",
            "rustix::net::socket_with",
            "rustix::net::bind",
            "rustix::net::connect",
            "rustix::net::connect_unspec",
            "rustix::net::listen",
            "rustix::net::accept",
            "rustix::net::accept_with",
            "rustix::net::acceptfrom",
            "rustix::net::acceptfrom_with",
            "rustix::net::sendto",
            "rustix::net::sendmsg",
            "rustix::net::sendmsg_addr",
            "rustix::net::sendmmsg",
            "rustix::net::recv",
            "rustix::net::recvfrom",
            "rustix::net::recvmsg",
        ],
    ),
    (
        "the `url` crate, which no crate here depends on: banned for the day one does",
        &["url::Url::socket_addrs"],
    ),
    (
        "options and calls only some systems have, each banned where it is",
        &[
            "tokio::net::TcpSocket::bind_device",
            "tokio::net::UdpSocket::bind_device",
            "socket2::Socket::bind_device",
            "socket2::Socket::bind_device_by_index_v4",
            "socket2::Socket::bind_device_by_index_v6",
            "socket2::Socket::set_mark",
            "socket2::Socket::set_freebind_v4",
            "socket2::Socket::set_freebind_v6",
            "socket2::Socket::set_ip_transparent_v4",
            "socket2::Socket::set_ip_transparent_v6",
            "socket2::Socket::accept4",
            "socket2::Socket::recvmsg",
        ],
    ),
];

/// Returns every banned call as its type or module and its name: the last
/// two segments of each path in [`BANS`] and [`BANS_WHERE_PRESENT`].
pub(crate) fn banned_calls() -> Vec<(&'static str, &'static str)> {
    BANS.iter()
        .chain(
            BANS_WHERE_PRESENT
                .iter()
                .flat_map(|(_, paths)| paths.iter()),
        )
        .filter_map(|path| {
            let (above, name) = path.rsplit_once("::")?;
            let owner = above.rsplit_once("::").map_or(above, |(_, owner)| owner);
            Some((owner, name))
        })
        .collect()
}

/// Crates that open sockets or look up names for their callers, which no
/// workspace crate may depend on directly. Whatever of them is in the build
/// is there for tokio and Arti, and stays behind them.
const NO_DIRECT_DEPENDENCY: &[&str] = &[
    "mio",
    "nix",
    "libc",
    "async-io",
    "async-std",
    "smol",
    "dns-lookup",
    "hickory-proto",
];

/// The manifests that may depend on socket2, and whether only for their
/// tests. The crate uses it to set socket options.
const SOCKET2_IN: &[(&str, bool)] = &[("Cargo.toml", false)];

/// The traits of Arti's runtime that connect, listen and bind, the trait
/// that combines them, and the stock runtimes, which do so on their own to
/// any address. Once one of them is named, a call outside the direct module
/// is one line away.
const RUNTIME_NETWORK: &[&str] = &[
    "NetStreamProvider",
    "NetStreamListener",
    "UdpProvider",
    "UdpSocket",
    "Runtime",
    "ToplevelRuntime",
    "PreferredRuntime",
    "TokioRustlsRuntime",
    "TokioNativeTlsRuntime",
    "AsyncStdRustlsRuntime",
    "AsyncStdNativeTlsRuntime",
    "SmolRustlsRuntime",
    "SmolNativeTlsRuntime",
];

/// The files of the arti module that name one of [`RUNTIME_NETWORK`], each
/// with what it does with it. A listed name the file no longer writes also
/// fails the check.
const RUNTIME_NAMED: &[(&str, &str, &str)] = &[
    (
        "src/arti/mod.rs",
        "PreferredRuntime",
        "the type of the client's runtime, a compound one in which the stock runtime is the \
         coarse clock and the TLS, and where the system has no Unix sockets stands in the \
         place of their provider, which can then be asked for none; the connections to \
         relays are the crate's own provider's, and Unix and datagram sockets are refused \
         by a provider that has nothing",
    ),
    (
        "src/arti/around.rs",
        "Runtime",
        "is generic over the client's runtime, to give the client a configuration; it calls \
         nothing of it",
    ),
    (
        "src/arti/runtime.rs",
        "PreferredRuntime",
        "holds the application's runtime for its tasks, timers and blocking threads, and \
         gives it to the compound runtime; it calls nothing of it that reaches the network",
    ),
    (
        "src/arti/relays.rs",
        "NetStreamProvider",
        "implemented for the crate's own provider, whose connections the direct module \
         makes, and for the provider that has nothing, which refuses every Unix stream and \
         listener; brought in by its tests to ask that one",
    ),
    (
        "src/arti/relays.rs",
        "NetStreamListener",
        "implemented for a listener that cannot exist: Arti is never given one",
    ),
    (
        "src/arti/relays.rs",
        "UdpProvider",
        "implemented for the provider that has nothing, whose `bind` refuses; brought in by \
         its tests to ask it",
    ),
    (
        "src/arti/relays.rs",
        "UdpSocket",
        "implemented for a datagram socket that cannot exist, an enum with no value",
    ),
    (
        "src/arti/mod.rs",
        "Runtime",
        "the bound of `launch_by`, which takes the client whatever its runtime is, \
         and calls nothing of the runtime's itself",
    ),
    (
        "src/arti/listen.rs",
        "Runtime",
        "not the runtime trait: `Problem::Runtime`, the variant of an onion service's \
         status that holds a fatal error, matched to tell an address kept from being \
         published from a broken one",
    ),
];

/// The functions outside the arti module that return a type they do not
/// name (`impl Trait` or `dyn Trait`), by file and name, with what the type
/// is. None may be Arti's.
const OPAQUE: &[(&str, &str, &str)] = &[
    (
        "src/bridge.rs",
        "names",
        "an iterator over the transport's own strings",
    ),
    (
        "src/bridge.rs",
        "arguments",
        "an iterator over the transport's own strings",
    ),
    (
        "crates/underneath-transports/src/lib.rs",
        "stream",
        "the future of a connection that whoever uses the trait makes",
    ),
    (
        "crates/underneath-transports/src/lib.rs",
        "datagrams",
        "the same, of a socket for datagrams",
    ),
    (
        "crates/underneath-transports/src/lib.rs",
        "addresses",
        "the same, of the addresses of a server",
    ),
    (
        "crates/underneath-transports/src/lib.rs",
        "peers",
        "the same, of a socket for datagrams to several machines",
    ),
    (
        "crates/underneath-transports/src/snowflake/broker.rs",
        "servers",
        "an iterator over the names in a bridge's line",
    ),
    (
        "crates/underneath-transports/src/snowflake/seen.rs",
        "mapped",
        "an iterator over addresses",
    ),
    (
        "crates/underneath-transports/src/snowflake/stun.rs",
        "each",
        "an iterator over the parts of a message",
    ),
    (
        "src/error.rs",
        "source",
        "the `std::io::Error` the crate's error holds, which the crate made",
    ),
    (
        "src/net/mod.rs",
        "lookup_host",
        "the iterator of a `Vec` of the standard library's addresses",
    ),
    (
        "src/state/mod.rs",
        "slots_to_try",
        "private: an iterator over numbers",
    ),
    (
        "src/state/mod.rs",
        "slots_around",
        "private: an iterator over numbers",
    ),
    (
        "checks/standalone/src/bin/tls_client.rs",
        "main",
        "a program's `Box<dyn Error>`, which holds the error the crate or rustls returned",
    ),
    (
        "src/gate.rs",
        "at_start",
        "an iterator over the crate's own exposures and endpoints, made of the transports \
         it is given",
    ),
];

/// Names that set compiler flags outside the command line, which must not
/// appear in the files that could carry them.
const FLAG_NEEDLES: &[&str] = &[
    "RUSTFLAGS",
    "rustflags",
    "CLIPPY_ARGS",
    "CLIPPY_CONF_DIR",
    "CLIPPY_DISABLE_DOCS_LINKS",
    "cap-lints",
    "rustc-flags",
    "disallowed_methods",
];

/// The folder of the automation, whose Rust code uses the checks' own words
/// and is held only to the rules on sockets, programs and lints. Every
/// other member, the crates and the programs that check them alike, may
/// not name Arti outside [`ARTI_MODULE`].
const AUTOMATION: &str = "xtask";

/// The manifests of the crates that are published, which take nothing from
/// the workspace and so set their lints themselves.
const OWN_LINTS: &[&str] = &[
    "Cargo.toml",
    "crates/underneath-macros/Cargo.toml",
    "crates/underneath-transports/Cargo.toml",
    crate::system::MANIFEST,
];

/// Runs the check on the workspace at `workspace` and reports what failed.
pub(crate) fn run(workspace: &Path) -> Result<(), String> {
    let arti_module = workspace.join(ARTI_MODULE);
    let direct_modules = DIRECT_MODULES.map(|module| workspace.join(module));
    let members = member_folders(workspace)?;
    let mut files = Vec::new();
    crate::root_package_files(workspace, &members, &mut files)?;
    for member in &members {
        crate::rust_files(&workspace.join(member), false, &mut files)?;
    }
    let automation = workspace.join(AUTOMATION);
    let mut problems = Vec::new();
    problems.extend(outside_the_rust_files(workspace, &members)?);
    let mut listed = sockets::Used::new();
    let mut reviewed = Reviewed::default();
    let mut read = environment::Used::new();
    let mut system_used = crate::system::Used::default();
    let mut read_files: Vec<String> = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file)
            .map_err(|error| format!("could not read {}: {error}", file.display()))?;
        let shown = shown_path(workspace, file);
        let may_silence = may_silence_file(file, &direct_modules);
        let silenced = if may_silence {
            Vec::new()
        } else {
            silencing_attributes(&text)
        };
        let compared = if COMPARISONS.contains(&shown.as_str()) {
            let sides = compared_sides(&text);
            if sides.is_empty() {
                problems.push(format!(
                    "{shown}: listed as a comparison with tokio or the standard library, and \
                     silences the lint on no module"
                ));
            }
            sides
        } else {
            std::collections::BTreeSet::new()
        };
        problems.extend(sockets::problems(&shown, &text, &mut listed));
        problems.extend(crate::system::problems(&shown, &text, &mut system_used));
        read_files.push(shown.clone());
        if environment::SOURCES
            .iter()
            .any(|source| shown.starts_with(source))
        {
            problems.extend(environment::problems(&shown, &text, &mut read));
        }
        // xtask is automation: it uses the checks' own words, and the rules
        // below apply to the crates and the programs that check them, not
        // to it.
        if file.starts_with(&automation) {
            for line in silenced {
                problems.push(format!(
                    "{shown}:{line}: the lint against direct connections may be silenced only \
                     in {}",
                    DIRECT_MODULES.join(", ")
                ));
            }
            continue;
        }
        for (number, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let place = format!("{shown}:{}", number + 1);
            if !may_silence
                && !compared.contains(&(number + 1))
                && (lint_silenced(code) || silenced.contains(&(number + 1)))
            {
                problems.push(format!(
                    "{place}: the lint against direct connections may be silenced only in {}, \
                     and on the module of the side a comparison test compares with",
                    DIRECT_MODULES.join(", ")
                ));
            }
            if direct_modules.contains(file)
                && (code.contains("macro_rules!") || code.contains("macro_export"))
            {
                problems.push(format!(
                    "{place}: no macro may be defined in a direct module: it could carry the \
                     attribute that silences the lint to where it may not be silenced"
                ));
            }
            let in_arti = file.starts_with(&arti_module);
            if in_arti && code.starts_with("pub ") {
                problems.push(format!(
                    "{place}: the arti module may export only to the crate (pub(crate))"
                ));
            }
            if !in_arti && let Some(name) = arti_crate_named(code) {
                problems.push(format!("{place}: names {name} outside {ARTI_MODULE}"));
            }
        }
        let found = if file.starts_with(&arti_module) {
            arti_module_problems(&shown, &text, &mut reviewed)
        } else if sockets::in_folder(&shown, "tests") {
            Vec::new()
        } else {
            opaque_problems(&shown, &text, &mut reviewed)
        };
        problems.extend(
            found
                .into_iter()
                .map(|(line, problem)| format!("{shown}:{line}: {problem}")),
        );
        if !may_silence {
            for line in macro_attributes(&text) {
                problems.push(format!(
                    "{shown}:{line}: an attribute that allows or expects a lint is written with \
                     a macro variable, which could name the lint against direct connections"
                ));
            }
        }
        if *file == workspace.join(UNDERNEATH_LIB)
            && !text.lines().any(|line| line.trim() == "mod arti;")
        {
            problems.push(format!(
                "{shown}: the arti module must be declared private, as `mod arti;`"
            ));
        }
        // The manifest forbids unsafe code for Cargo's builds; the attribute
        // also covers builds by any other tool, and is where a reader looks.
        if *file == workspace.join(UNDERNEATH_LIB)
            && !text
                .lines()
                .any(|line| line.trim() == "#![forbid(unsafe_code)]")
        {
            problems.push(format!(
                "{shown}: the crate must forbid unsafe code itself, with \
                 `#![forbid(unsafe_code)]`"
            ));
        }
    }

    problems.extend(sockets::unused(&listed));
    problems.extend(reviewed.unused());
    problems.extend(environment::unused(&read));
    problems.extend(crate::system::unused(&system_used, &read_files));

    eprintln!("Arti boundary: {} files read", files.len());
    if problems.is_empty() {
        return Ok(());
    }
    for problem in &problems {
        eprintln!("  {problem}");
    }
    Err("Arti or a direct connection is used outside the module it belongs to".to_owned())
}

/// The positions of the entries of [`RUNTIME_NAMED`] and [`OPAQUE`] that
/// the files used.
#[derive(Debug, Default)]
struct Reviewed {
    runtime: std::collections::BTreeSet<usize>,
    opaque: std::collections::BTreeSet<usize>,
}

impl Reviewed {
    /// Returns the entries no file used, which the lists must not keep.
    fn unused(&self) -> Vec<String> {
        let mut stale = Vec::new();
        for (index, (file, name, why)) in RUNTIME_NAMED.iter().enumerate() {
            if !self.runtime.contains(&index) {
                stale.push(format!(
                    "{file}: listed as naming {name} ({why}), which it no longer does"
                ));
            }
        }
        for (index, (file, name, why)) in OPAQUE.iter().enumerate() {
            if !self.opaque.contains(&index) {
                stale.push(format!(
                    "{file}: `{name}` is listed as returning a type it does not name ({why}), \
                     which it no longer does"
                ));
            }
        }
        stale
    }
}

/// Returns, by line, what the arti module file `shown` does that would
/// carry Arti beyond the module or reach the network with Arti's stock
/// runtime:
///
/// - a `use` that re-exports an Arti item to the crate or a parent module,
///   under its own name or another, directly or through a name the file
///   imported, or a path this reader cannot follow (one from `crate` or
///   `super`);
/// - a glob `use` of an Arti crate, which imports unseen names, including
///   its traits that connect;
/// - a type alias of any visibility, except an associated type of an
///   `impl` or a `trait`;
/// - one of [`RUNTIME_NETWORK`] where [`RUNTIME_NAMED`] does not list it.
fn arti_module_problems(shown: &str, text: &str, reviewed: &mut Reviewed) -> Vec<(usize, String)> {
    use crate::source::{How, paths, resolutions, tokens};
    let tokens = tokens(text);
    let named = paths(&tokens);
    let arti = |root: &str| arti_crate_named(root).is_some();
    let mut found = Vec::new();
    for path in &named {
        let root = path.segments.first().map_or("", String::as_str);
        if path.how == How::Glob && arti(root) {
            found.push((
                path.line,
                format!(
                    "brings in everything of {}: each of Arti's items is named where it is used",
                    path.segments.join("::")
                ),
            ));
        }
        if !path.exported {
            continue;
        }
        let written = path.segments.join("::");
        // `self::name` refers to the name as this file binds it.
        let mut own = path.clone();
        if root == "self" && own.segments.len() > 1 {
            own.segments.remove(0);
        }
        let root = own.segments.first().map_or("", String::as_str);
        if root == "crate" || root == "super" {
            found.push((
                path.line,
                format!(
                    "gives {written} beyond its file, a path this check cannot follow: the arti \
                     module gives the crate only what its own files define"
                ),
            ));
        } else if let Some(theirs) = resolutions(&own, &named)
            .into_iter()
            .find(|resolved| resolved.first().is_some_and(|root| arti(root)))
        {
            found.push((
                path.line,
                format!(
                    "gives the crate Arti's {}: the arti module gives only types of its own",
                    theirs.join("::")
                ),
            ));
        }
    }
    found.extend(type_aliases(&tokens).into_iter().map(|line| {
        (
            line,
            "the arti module may not define type aliases, of any visibility".to_owned(),
        )
    }));
    for lexed in &tokens {
        let Some(name) = lexed.ident() else {
            continue;
        };
        if !RUNTIME_NETWORK.contains(&name) {
            continue;
        }
        match RUNTIME_NAMED
            .iter()
            .position(|(file, listed, _)| *file == shown && *listed == name)
        {
            Some(index) => {
                reviewed.runtime.insert(index);
            }
            None => found.push((
                lexed.line,
                format!(
                    "names {name}, with which Arti's runtime connects, listens or binds by \
                     itself: only the listed files name it"
                ),
            )),
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Returns the lines where `tokens` define a type alias: `type` anywhere
/// except directly in the block of an `impl` or a `trait`, where it is an
/// associated type.
fn type_aliases(tokens: &[crate::source::Lexed]) -> Vec<usize> {
    let mut lines = Vec::new();
    // For each open block, whether it belongs to an `impl` or a `trait`.
    let mut blocks: Vec<bool> = Vec::new();
    let mut opening = false;
    for (at, lexed) in tokens.iter().enumerate() {
        if lexed.is('{') {
            blocks.push(opening);
            opening = false;
        } else if lexed.is('}') {
            blocks.pop();
        } else if lexed.is(';') {
            opening = false;
        }
        match lexed.ident() {
            Some("trait") => opening = true,
            // `impl` begins an item after another item ends or after an
            // attribute; anywhere else it is `impl Trait`, a type.
            Some("impl") => {
                let before = at.checked_sub(1).map(|before| &tokens[before]);
                opening = before.is_none_or(|before| {
                    before.is('}')
                        || before.is('{')
                        || before.is(';')
                        || before.is(']')
                        || matches!(before.ident(), Some("unsafe" | "default"))
                });
            }
            Some("type") if blocks.last() != Some(&true) => lines.push(lexed.line),
            _ => {}
        }
    }
    lines
}

/// Returns the line and name of each function in `tokens`, outside test
/// modules, that returns a type it does not name, that is, whose signature
/// has `impl` or `dyn` after the arrow.
fn opaque_returns(tokens: &[crate::source::Lexed]) -> Vec<(usize, String)> {
    let test = crate::source::test_code(tokens);
    let mut found = Vec::new();
    for (at, lexed) in tokens.iter().enumerate() {
        let name = tokens.get(at + 1).and_then(crate::source::Lexed::ident);
        let (Some("fn"), Some(name), false) = (lexed.ident(), name, test[at]) else {
            continue;
        };
        // The signature runs to the body, or to the `;` that ends a
        // declaration, which is not a `;` inside an array type.
        let mut brackets = 0_usize;
        let mut arrow = false;
        for (offset, part) in tokens[at + 2..].iter().enumerate() {
            if part.is('[') {
                brackets += 1;
            } else if part.is(']') {
                brackets = brackets.saturating_sub(1);
            } else if part.is('{') || (part.is(';') && brackets == 0) {
                break;
            }
            let after = tokens.get(at + 3 + offset);
            arrow |= part.is('-') && after.is_some_and(|after| after.is('>'));
            if arrow && matches!(part.ident(), Some("impl" | "dyn")) {
                found.push((lexed.line, name.to_owned()));
                break;
            }
        }
    }
    found
}

/// Returns the functions of the file `shown` that return a type they do
/// not name and that [`OPAQUE`] does not list.
fn opaque_problems(shown: &str, text: &str, reviewed: &mut Reviewed) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (line, name) in opaque_returns(&crate::source::tokens(text)) {
        match OPAQUE
            .iter()
            .position(|(file, listed, _)| *file == shown && *listed == name)
        {
            Some(index) => {
                reviewed.opaque.insert(index);
            }
            None => found.push((
                line,
                format!(
                    "`{name}` returns a type it does not name (`impl` or `dyn`), behind which \
                     one of Arti's could be given out: it is listed with what the type is"
                ),
            )),
        }
    }
    found
}

/// Returns what in a manifest takes a dependency under a name other than
/// its own, or in a form other than the published one: a `package` key,
/// with which `rt = { package = "tor-rtcompat" }` would let code name Arti
/// as `rt` past every check that reads names, and a `[patch]` or
/// `[replace]` table, which puts other code in a crate's place.
fn renamed_dependencies(manifest: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for line in manifest.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if code.starts_with("[patch") || code.starts_with("[replace") {
            problems.push(format!(
                "`{code}`: every crate is built as it was published, and none put in another's \
                 place"
            ));
        }
        for (at, _) in code.match_indices("package=") {
            let key =
                !code[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            if key {
                let package = code[at..].split('"').nth(1).unwrap_or("a crate");
                problems.push(format!(
                    "takes {package} under another name: every dependency is named as it is \
                     published, so that the checks that read names see it"
                ));
            }
        }
    }
    problems
}

/// Returns what the Cargo configuration holds besides the alias that runs
/// xtask. Any other key can change what is built, from where, or with what:
/// a patched or replaced source, a compiler wrapper, or the environment of
/// every build.
fn cargo_configuration(config: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for line in config.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if !(code.is_empty() || code == "[alias]" || code.starts_with("xtask=")) {
            problems.push(format!(
                "`{}`: the cargo configuration holds the alias of xtask and nothing else",
                uncommented(line).trim()
            ));
        }
    }
    problems
}

/// Returns `file` as it is shown and listed: relative to the workspace,
/// with `/` separators on every system.
fn shown_path(workspace: &Path, file: &Path) -> String {
    let parts: Vec<String> = file
        .strip_prefix(workspace)
        .unwrap_or(file)
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

/// Returns the folders of the workspace's member crates, relative to the
/// workspace.
fn member_folders(workspace: &Path) -> Result<Vec<String>, String> {
    let manifest = fs::read_to_string(workspace.join("Cargo.toml"))
        .map_err(|error| format!("could not read Cargo.toml: {error}"))?;
    let mut folders = Vec::new();
    for member in members(&manifest) {
        // A member written as `folder/*` means every crate in that folder.
        if let Some(parent) = member.strip_suffix("/*") {
            let entries = fs::read_dir(workspace.join(parent))
                .map_err(|error| format!("could not read {parent}: {error}"))?;
            for entry in entries.flatten() {
                if entry.path().join("Cargo.toml").is_file() {
                    folders.push(format!("{parent}/{}", entry.file_name().to_string_lossy()));
                }
            }
        } else if member.contains(['*', '?', '[']) {
            return Err(format!(
                "Cargo.toml: the member `{member}` is a pattern this check cannot read"
            ));
        } else {
            folders.push(member);
        }
    }
    if folders.is_empty() {
        return Err("Cargo.toml lists no workspace members".to_owned());
    }
    Ok(folders)
}

/// Returns the `members` of the `[workspace]` table of a root manifest.
fn members(manifest: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut in_workspace = false;
    let mut in_members = false;
    for line in manifest.lines() {
        let code = uncommented(line).trim();
        if code.starts_with('[') && !in_members {
            in_workspace = code.replace(' ', "") == "[workspace]";
            continue;
        }
        let mut rest = code;
        if in_workspace && !in_members {
            let Some(list) = code
                .strip_prefix("members")
                .map(str::trim_start)
                .and_then(|after| after.strip_prefix('='))
            else {
                continue;
            };
            in_members = true;
            rest = list;
        }
        if in_members {
            found.extend(rest.split('"').skip(1).step_by(2).map(str::to_owned));
            in_members = !rest.contains(']');
        }
    }
    found
}

/// Returns a line of TOML without its comment.
fn uncommented(line: &str) -> &str {
    let mut quoted = false;
    for (at, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..at],
            _ => {}
        }
    }
    line
}

/// Returns whether `file` may silence the lint.
fn may_silence_file(file: &Path, direct_modules: &[PathBuf]) -> bool {
    direct_modules.iter().any(|module| module == file)
}

/// Returns the lines, counted from 1, of each attribute in `text` that
/// expects the lint against direct connections, and nothing else that
/// silences it, written just before a module: the side a comparison test
/// compares with. The line of the module itself is included.
fn compared_sides(text: &str) -> std::collections::BTreeSet<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let tokens = crate::source::tokens(text);
    let mut sides = std::collections::BTreeSet::new();
    for attribute in crate::source::attributes(&tokens) {
        let words = attribute.words();
        let expects_the_ban = words.first().is_some_and(|word| word == "expect")
            && words
                .iter()
                .any(|word| word == "clippy::disallowed_methods")
            && !words.iter().any(|word| {
                SILENCING.contains(&word.as_str()) && word != "clippy::disallowed_methods"
            });
        let start = attribute.line;
        let outer = lines
            .get(start.wrapping_sub(1))
            .is_some_and(|line| line.trim_start().starts_with("#["));
        let Some(end) = (start.saturating_sub(1)..lines.len())
            .find(|&index| lines[index].trim_end().ends_with(']'))
        else {
            continue;
        };
        let before_a_module = lines
            .get(end + 1)
            .is_some_and(|next| next.trim_start().starts_with("mod "));
        if expects_the_ban && outer && before_a_module {
            sides.extend(start..=end + 2);
        }
    }
    sides
}

/// Returns the lines, counted from 1, where an attribute that sets a lint
/// level takes a macro variable (`$lint`). Such a macro, called with the
/// lint's name built by means other than plain text, would silence the lint
/// unseen.
fn macro_attributes(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    for (start, _) in text.match_indices('#') {
        let after = &text[start + 1..];
        let after = after.strip_prefix('!').unwrap_or(after);
        let Some(inside) = after.strip_prefix('[') else {
            continue;
        };
        let body = attribute_body(inside);
        let words: Vec<&str> = body
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '$'))
            .filter(|word| !word.is_empty())
            .collect();
        let level = words
            .iter()
            .any(|word| matches!(*word, "allow" | "expect" | "warn" | "forbid"));
        if level && words.iter().any(|word| word.starts_with('$')) {
            lines.push(text[..start].matches('\n').count() + 1);
        }
    }
    lines
}

/// Returns what outside the Rust files could turn the lint off or weaken
/// the ban: the manifests, the Cargo configuration, a second `clippy.toml`,
/// compiler flags set by xtask or a build script, and `clippy.toml` itself.
fn outside_the_rust_files(workspace: &Path, members: &[String]) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let read = |path: &Path| {
        fs::read_to_string(path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))
    };

    let mut manifests = vec![workspace.join("Cargo.toml")];
    manifests.extend(
        members
            .iter()
            .map(|member| workspace.join(member).join("Cargo.toml")),
    );
    for manifest in &manifests {
        let text = read(manifest)?;
        let shown = shown_path(workspace, manifest);
        let system = *manifest == workspace.join(crate::system::MANIFEST);
        let sockets = socket_dependencies(&shown, &text)
            .into_iter()
            // libc's declarations, which only the system crate takes, are
            // held to the reviewed list by name.
            .filter(|problem| !(system && problem.starts_with("depends on libc,")));
        if system {
            problems.extend(
                crate::system::manifest_problems(&text)
                    .into_iter()
                    .map(|problem| format!("{shown}: {problem}")),
            );
        }
        problems.extend(
            manifest_lints(&text)
                .into_iter()
                .chain(sockets)
                .chain(renamed_dependencies(&text))
                .map(|problem| format!("{shown}: {problem}")),
        );
        let is_root = *manifest == workspace.join("Cargo.toml");
        // `underneath` and its companions stand alone with their own lints,
        // which the check above holds to the same rules.
        let own_lints = OWN_LINTS.iter().any(|own| *manifest == workspace.join(own));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        if own_lints && !(lines.contains(&"[lints.rust]") && lines.contains(&"[lints.clippy]")) {
            problems.push(format!(
                "{shown}: the package must have lints of its own (`[lints.rust]` and \
                 `[lints.clippy]`)"
            ));
        }
        if !is_root && !own_lints && !takes_the_workspaces_lints(&text) {
            problems.push(format!(
                "{shown}: the package must take the workspace's lints (`[lints]` with \
                 `workspace = true`, and nothing else)"
            ));
        }
        // Forbidding unsafe code keeps declarations of the system's resolver
        // or socket calls, which need `unsafe`, out of every crate. The root
        // manifest holds the crate's own lints and the workspace's, and
        // both forbid it.
        let forbidding = [
            is_root.then_some("[workspace.lints.rust]"),
            (own_lints && !system).then_some("[lints.rust]"),
        ];
        for table in forbidding.into_iter().flatten() {
            if !forbids_unsafe(&text, table) {
                problems.push(format!(
                    "{shown}: {table} must keep `unsafe_code = \"forbid\"`"
                ));
            }
        }
    }

    for config in [".cargo/config.toml", ".cargo/config"] {
        let path = workspace.join(config);
        if path.is_file() {
            let text = read(&path)?;
            problems.extend(
                cargo_configuration(&text)
                    .into_iter()
                    .map(|problem| format!("{config}: {problem}")),
            );
            for needle in FLAG_NEEDLES {
                if text.contains(needle) {
                    problems.push(format!(
                        "{config}: names `{needle}`, which can turn the lint against direct \
                         connections off or move its configuration"
                    ));
                }
            }
        }
    }

    // Build scripts and xtask are where flags get set. This file names the
    // words it looks for, so it is skipped.
    let mut scripts: Vec<PathBuf> = members
        .iter()
        .map(|member| workspace.join(member).join("build.rs"))
        .collect();
    crate::rust_files(&workspace.join("xtask"), false, &mut scripts)?;
    for script in scripts.iter().filter(|path| path.is_file()) {
        if script.ends_with("xtask/src/arti_boundary.rs") {
            continue;
        }
        let text = read(script)?;
        let shown = script.strip_prefix(workspace).unwrap_or(script).display();
        for needle in FLAG_NEEDLES
            .iter()
            .filter(|needle| **needle != "disallowed_methods")
        {
            if text.contains(needle) {
                problems.push(format!(
                    "{shown}: names `{needle}`, which can change the lints the code is checked with"
                ));
            }
        }
    }

    let mut configs = Vec::new();
    find_named(workspace, &mut configs);
    for found in configs {
        if found != workspace.join("clippy.toml") {
            let shown = found.strip_prefix(workspace).unwrap_or(&found).display();
            problems.push(format!(
                "{shown}: a second clippy configuration would replace the bans of clippy.toml \
                 for the code beside it"
            ));
        }
    }
    let text = read(&workspace.join("clippy.toml"))?;
    problems.extend(
        ban_problems(&text)
            .into_iter()
            .map(|problem| format!("clippy.toml: {problem}")),
    );
    Ok(problems)
}

/// Returns the paths a `clippy.toml` bans as methods, each with whether it
/// is marked `allow-invalid`.
fn banned(config: &str) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    let mut in_methods = false;
    for line in config.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if code.starts_with("disallowed-methods=[") {
            in_methods = true;
        } else if in_methods && code.starts_with(']') {
            in_methods = false;
        }
        if in_methods
            && let Some(path) = code
                .split_once("path=\"")
                .and_then(|(_, rest)| rest.split('"').next())
        {
            found.push((path.to_owned(), code.contains("allow-invalid=true")));
        }
    }
    found
}

/// Returns how the bans of a `clippy.toml` differ from [`BANS`] and
/// [`BANS_WHERE_PRESENT`]: a missing ban, one the lists do not hold, one
/// that would stay silent if its path named nothing, or one needlessly
/// marked so.
fn ban_problems(config: &str) -> Vec<String> {
    let found = banned(config);
    let mut problems = Vec::new();
    let where_present = BANS_WHERE_PRESENT
        .iter()
        .flat_map(|(_, paths)| paths.iter().copied());
    let expected = BANS
        .iter()
        .map(|path| (*path, false))
        .chain(where_present.map(|path| (path, true)));
    for (path, may_be_absent) in expected {
        match found.iter().find(|(banned, _)| banned == path) {
            None => problems.push(format!("the ban on `{path}` is gone")),
            Some((_, allow_invalid)) if *allow_invalid && !may_be_absent => {
                problems.push(format!(
                    "the ban on `{path}` is marked `allow-invalid`, so that nothing would say \
                     if the path came to name nothing"
                ));
            }
            Some((_, allow_invalid)) if !*allow_invalid && may_be_absent => {
                problems.push(format!(
                    "the ban on `{path}` must be marked `allow-invalid`: the path is missing \
                     from some builds"
                ));
            }
            Some(_) => {}
        }
    }
    for (path, _) in &found {
        let known = BANS.contains(&path.as_str())
            || BANS_WHERE_PRESENT
                .iter()
                .any(|(_, paths)| paths.contains(&path.as_str()));
        if !known {
            problems.push(format!(
                "bans `{path}`, which the list in xtask does not hold: clippy.toml \
                 and that list ban the same paths"
            ));
        }
    }
    problems
}

/// Returns the dependencies a manifest declares: the table each is in, and
/// the crate's published name.
fn dependencies(manifest: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    // The table the current lines are under, and whether it is the table
    // of a single dependency.
    let mut table: Option<String> = None;
    let mut single = false;
    for line in manifest.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if let Some(header) = code.strip_prefix('[') {
            let header = header.trim_start_matches('[').trim_end_matches(']');
            let (above, last) = header.rsplit_once('.').unwrap_or(("", header));
            single = !last.ends_with("dependencies") && above.ends_with("dependencies");
            table = if last.ends_with("dependencies") {
                Some(header.to_owned())
            } else if single {
                found.push((above.to_owned(), last.trim_matches(['"', '\'']).to_owned()));
                Some(above.to_owned())
            } else {
                None
            };
            continue;
        }
        let Some(table) = &table else {
            continue;
        };
        // A dependency's key may differ from the crate's name.
        let package = code
            .split_once("package=\"")
            .and_then(|(_, rest)| rest.split('"').next());
        let key = code.split(['=', '.']).next().unwrap_or("");
        let key = key.trim_matches(['"', '\'']);
        // A line that continues a value from above has no key.
        let named = !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if let Some(package) = package {
            found.push((table.clone(), package.to_owned()));
        } else if !single && named {
            found.push((table.clone(), key.to_owned()));
        }
    }
    found
}

/// Returns the socket crates the manifest `shown` depends on but may not:
/// one of [`NO_DIRECT_DEPENDENCY`], socket2 outside [`SOCKET2_IN`], or
/// rustix with its `net` feature.
fn socket_dependencies(shown: &str, manifest: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (table, name) in dependencies(manifest) {
        let name = name.replace('_', "-");
        if NO_DIRECT_DEPENDENCY.contains(&name.as_str()) {
            problems.push(format!(
                "depends on {name}, which opens sockets or looks names up: the crate \
                 reaches the network through its direct module alone"
            ));
        }
        let tests = table.ends_with("dev-dependencies");
        let reviewed = SOCKET2_IN
            .iter()
            .any(|(manifest, tests_only)| *manifest == shown && (tests || !tests_only));
        if name == "socket2" && !reviewed {
            problems.push(format!(
                "depends on socket2 in [{table}], which only the listed manifests may"
            ));
        }
    }
    for line in manifest.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if code.starts_with("rustix") && code.contains("\"net\"") {
            problems.push("turns on rustix's `net`, the system's socket calls".to_owned());
        }
    }
    problems
}

/// Returns whether a manifest's `[lints]` table is `workspace = true` and
/// nothing else.
fn takes_the_workspaces_lints(manifest: &str) -> bool {
    let mut in_lints = false;
    let mut held = Vec::new();
    for line in manifest.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if code.starts_with('[') {
            in_lints = code == "[lints]";
            // A subtable, such as `[lints.clippy]`, sets lints too.
            if code.starts_with("[lints.") {
                return false;
            }
        } else if in_lints && !code.is_empty() {
            held.push(code);
        }
    }
    held == ["workspace=true"]
}

/// Returns whether the table `table` of a manifest forbids `unsafe`.
fn forbids_unsafe(manifest: &str, table: &str) -> bool {
    let mut inside = false;
    for line in manifest.lines() {
        let code: String = uncommented(line).split_whitespace().collect();
        if code.starts_with('[') {
            inside = code == table;
        } else if inside && code == "unsafe_code=\"forbid\"" {
            return true;
        }
    }
    false
}

/// Adds every `clippy.toml` and `.clippy.toml` under `dir` to `out`, as
/// clippy finds them. Build output and hidden folders, such as git's and
/// other checkouts' worktrees, hold no crate of this workspace and are
/// skipped.
fn find_named(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            // Build output sits next to a manifest; a `target` folder
            // anywhere else is read like any other.
            let built = name == "target" && dir.join("Cargo.toml").is_file();
            if !built && !name.to_string_lossy().starts_with('.') {
                find_named(&path, out);
            }
        } else if name == "clippy.toml" || name == ".clippy.toml" {
            out.push(path);
        }
    }
}

/// Returns what a manifest says about lints that weakens the ban: the lint
/// named anywhere, or, among the lints, a group that contains it or all
/// warnings, set to any level, in any TOML form (a key, a dotted key, an
/// inline table or a table of its own, with `-` for `_`).
fn manifest_lints(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut in_lints = false;
    for line in text.lines() {
        let code = uncommented(line).trim();
        let words: Vec<String> = code
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .filter(|word| !word.is_empty())
            .map(|word| word.replace('-', "_"))
            .collect();
        let names_lints = words.iter().any(|word| word == "lints");
        if code.starts_with('[') {
            in_lints = names_lints;
        }
        if words.iter().any(|word| word == "disallowed_methods") {
            problems.push("names the lint against direct connections".to_owned());
        } else if (in_lints || names_lints)
            && let Some(key) = words
                .iter()
                .find(|word| matches!(word.as_str(), "style" | "all" | "warnings"))
        {
            problems.push(format!(
                "sets `{key}`, which holds the lint against direct connections, among the lints"
            ));
        }
    }
    problems
}

/// Arti's crates whose names do not start with `tor_` or `arti_`.
const OTHER_ARTI_CRATES: &[&str] = &["safelog", "fs_mistrust"];

/// Returns the first Arti crate a line names: any `tor_*` or `arti_*` word,
/// or one of [`OTHER_ARTI_CRATES`], however it is used. A local name of
/// that shape is refused too, because renaming it is cheaper than telling
/// the two apart.
fn arti_crate_named(text: &str) -> Option<String> {
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.split(|c: char| !identifier(c))
        .find(|word| {
            let prefixed = ["tor_", "arti_"]
                .iter()
                .any(|prefix| word.len() > prefix.len() && word.starts_with(prefix));
            prefixed || OTHER_ARTI_CRATES.contains(word)
        })
        .map(str::to_owned)
}

/// Returns whether a line names the lint that bans direct connections and
/// local name lookups, which only the direct module may silence.
fn lint_silenced(code: &str) -> bool {
    code.contains("disallowed_methods")
}

/// What turns the lint off when allowed or expected: the lint itself,
/// clippy's groups that contain it, and all warnings.
const SILENCING: &[&str] = &[
    "clippy::disallowed_methods",
    "clippy::style",
    "clippy::all",
    "warnings",
];

/// Returns the lines of `text`, counted from 1, where an attribute starts
/// that allows or expects one of [`SILENCING`], or names the lint at all.
/// This covers `#[...]` and `#![...]`, on one or several lines, alone or
/// inside `cfg_attr`, and reads tokens, so that no comment or space inside
/// the lint's path can hide it.
fn silencing_attributes(text: &str) -> Vec<usize> {
    let tokens = crate::source::tokens(text);
    let mut lines = Vec::new();
    for attribute in crate::source::attributes(&tokens) {
        let words = attribute.words();
        let level = words.iter().any(|word| word == "allow" || word == "expect");
        let silences = words.iter().any(|word| SILENCING.contains(&word.as_str()));
        let names = words
            .iter()
            .any(|word| word.ends_with("disallowed_methods"));
        if (level && silences) || names {
            lines.push(attribute.line);
        }
    }
    lines
}

/// Returns an attribute's contents, from after its opening bracket to its
/// closing bracket, without string literals, since a reason may say
/// anything.
fn attribute_body(inside: &str) -> String {
    let mut body = String::new();
    let mut depth = 1;
    let mut chars = inside.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                // Skip to the closing quote, past any escaped ones.
                while let Some(quoted) = chars.next() {
                    match quoted {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
                continue;
            }
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        body.push(c);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::{
        BANS, BANS_WHERE_PRESENT, arti_crate_named, ban_problems, compared_sides, dependencies,
        forbids_unsafe, lint_silenced, members, silencing_attributes, socket_dependencies,
        takes_the_workspaces_lints,
    };

    #[test]
    fn a_comparison_silences_the_ban_on_a_module_alone() {
        let side = "#[expect(\n    clippy::disallowed_methods,\n    reason = \"x\"\n)]\nmod tokio_side {}\n";
        assert_eq!(
            compared_sides(side).into_iter().collect::<Vec<_>>(),
            [1, 2, 3, 4, 5]
        );
        let one_line = "use a;\n#[expect(clippy::disallowed_methods)]\nmod side {}\n";
        assert_eq!(
            compared_sides(one_line).into_iter().collect::<Vec<_>>(),
            [2, 3]
        );
        // Not on a function, not for the whole file, not by allow, and not
        // together with a group that holds other lints.
        for elsewhere in [
            "#[expect(clippy::disallowed_methods)]\nfn side() {}\n",
            "#![expect(clippy::disallowed_methods)]\nmod side {}\n",
            "#[allow(clippy::disallowed_methods)]\nmod side {}\n",
            "#[expect(clippy::disallowed_methods, clippy::all)]\nmod side {}\n",
        ] {
            assert!(compared_sides(elsewhere).is_empty(), "{elsewhere}");
        }
    }

    /// Returns a `clippy.toml` that bans exactly what the lists hold.
    fn bans() -> Vec<String> {
        let mut lines = vec!["disallowed-methods = [".to_owned()];
        for path in BANS {
            lines.push(format!("    {{ path = \"{path}\", reason = \"x\" }},"));
        }
        for (_, paths) in BANS_WHERE_PRESENT {
            for path in *paths {
                lines.push(format!(
                    "    {{ path = \"{path}\", reason = \"x\", allow-invalid = true }},"
                ));
            }
        }
        lines.push("]".to_owned());
        lines
    }

    #[test]
    fn every_ban_must_stay_as_the_list_has_it() {
        let whole = bans();
        assert_eq!(ban_problems(&whole.join("\n")), Vec::<String>::new());
        // Any one of them deleted, or moved out of the list of methods.
        for gone in 1..whole.len() - 1 {
            let mut fewer = whole.clone();
            let line = fewer.remove(gone);
            assert_eq!(ban_problems(&fewer.join("\n")).len(), 1, "{line}");
            fewer.push(line.clone());
            assert_eq!(ban_problems(&fewer.join("\n")).len(), 1, "{line}");
            let mut commented = whole.clone();
            commented[gone] = format!("# {line}");
            assert_eq!(ban_problems(&commented.join("\n")).len(), 1, "{line}");
        }
        // A ban that would stay silent if its path were misspelled.
        let quiet = whole.join("\n").replacen(
            "\"std::net::TcpStream::connect\", reason = \"x\"",
            "\"std::net::TcpStream::connect\", reason = \"x\", allow-invalid = true",
            1,
        );
        assert_eq!(ban_problems(&quiet).len(), 1);
        // One that a build without its path would fail on.
        let loud = whole.join("\n").replacen(", allow-invalid = true", "", 1);
        assert_eq!(ban_problems(&loud).len(), 1);
        // One only this file has, which the other file and the list lack.
        let mut more = whole.clone();
        more.insert(
            1,
            "    { path = \"std::fs::read\", reason = \"x\" },".to_owned(),
        );
        assert_eq!(ban_problems(&more.join("\n")).len(), 1);
    }

    /// Returns the problems of `text` as an arti module file on no list.
    fn in_arti(text: &str) -> Vec<String> {
        let found = super::arti_module_problems(
            "src/arti/ending.rs",
            text,
            &mut super::Reviewed::default(),
        );
        found.into_iter().map(|(_, problem)| problem).collect()
    }

    #[test]
    fn the_arti_module_gives_the_crate_none_of_artis_items() {
        for given in [
            "pub(crate) use tor_proto::stream::DataStream as Held;",
            "pub(super) use tor_proto::stream::DataStream;",
            "pub(in crate::arti) use tor_cell::relaycell::msg::End;",
            "pub\nuse arti_client::TorClient;",
            "pub(crate) use {safelog::Sensitive as Kept, std::io};",
            // Through a name the file imported first.
            "use tor_proto::stream::DataStream;\npub(crate) use DataStream as Held;",
            "use tor_proto::stream as theirs;\npub(crate) use self::theirs::DataStream;",
            "use fs_mistrust as checks;\npub(crate) use checks::Mistrust as Checked;",
            // From a place this check cannot follow.
            "pub(crate) use super::Held;",
            "pub(crate) use crate::arti::Held;",
            "use tor_rtcompat::*;",
            "use tor_rtcompat::traits::*;",
        ] {
            assert_eq!(in_arti(given).len(), 1, "{given}: {:?}", in_arti(given));
        }
        for own in [
            "use tor_proto::stream::DataStream;\nuse std::io;",
            "pub(crate) use listen::{Listening, Reach, address_of};",
            "pub(crate) use mistrust::check_private;\nmod mistrust;",
            "use super::*;",
            "fn f() -> impl Sized + use<'a> { 1 }",
        ] {
            assert_eq!(in_arti(own), Vec::<String>::new(), "{own}");
        }
    }

    #[test]
    fn the_arti_module_defines_no_type_alias_of_any_visibility() {
        for alias in [
            "type Held = tor_proto::stream::DataStream;",
            "pub(crate) type Held = tor_proto::stream::DataStream;",
            "    pub(super) type Held = tor_proto::stream::DataStream;",
            "pub(in crate::arti)\ntype Held<T> = Vec<T>;",
            "mod inner { pub(super) type Held = u8; }",
            "fn f() -> impl Sized { type Held = u8; 1 }",
            "impl A { fn f() { type Held = u8; } }",
        ] {
            assert_eq!(in_arti(alias).len(), 1, "{alias}: {:?}", in_arti(alias));
        }
        for associated in [
            "impl Iterator for A {\n    type Item = u8;\n}",
            "#[async_trait]\nimpl<T: Fn() -> u8> NetStreamListenerOfOurs for A<T> where T: Send {\n    type Stream = B;\n    type Incoming = C<D>;\n}",
            "pub(crate) trait Holds { type Held; fn f(&self) -> impl Sized; }",
            "unsafe impl Send for A {}\nimpl A { fn kind(&self) -> u8 { self.kind } }",
        ] {
            assert_eq!(in_arti(associated), Vec::<String>::new(), "{associated}");
        }
    }

    #[test]
    fn artis_runtime_is_named_only_where_listed() {
        for named in [
            "use tor_rtcompat::NetStreamProvider as _;",
            "fn f(r: &tor_rtcompat::PreferredRuntime) {}",
            "fn f<R: tor_rtcompat::Runtime>(r: &R) {}",
            "let socket = <R as tor_rtcompat::UdpProvider>::bind(&runtime, &address);",
            "let runtime = tor_rtcompat::tokio::TokioRustlsRuntime::current()?;",
        ] {
            assert_eq!(in_arti(named).len(), 1, "{named}: {:?}", in_arti(named));
        }
        let mut reviewed = super::Reviewed::default();
        for (file, name, why) in super::RUNTIME_NAMED {
            assert_ne!(*why, "");
            let text = format!("use tor_rtcompat::{name};");
            assert_eq!(
                super::arti_module_problems(file, &text, &mut reviewed),
                Vec::new()
            );
        }
        assert!(
            reviewed
                .unused()
                .iter()
                .all(|stale| !stale.contains("naming"))
        );
        // A listed name that is gone must be removed from the list.
        assert_eq!(
            super::Reviewed::default()
                .unused()
                .iter()
                .filter(|stale| stale.contains("naming"))
                .count(),
            super::RUNTIME_NAMED.len()
        );
    }

    #[test]
    fn a_function_that_returns_a_type_it_does_not_name_is_listed() {
        let found = |text: &str| {
            super::opaque_problems("src/gate.rs", text, &mut super::Reviewed::default()).len()
        };
        for hidden in [
            "pub fn stream(&self) -> impl std::fmt::Debug { arti::made() }",
            "pub fn stream(&self) -> Box<dyn std::any::Any> { Box::new(arti::made()) }",
            "pub fn all(&self, a: [u8; 4]) -> std::io::Result<impl Iterator<Item = u8>>\nwhere\n    Self: Sized,\n{ x }",
            "impl Trait for A { fn source(&self) -> Option<&(dyn Error + 'static)> { None } }",
            "trait Gives { fn given(&self) -> impl Sized; }",
        ] {
            assert_eq!(found(hidden), 1, "{hidden}");
        }
        for named in [
            "pub fn stream(&self) -> TcpStream { x }",
            "pub fn each(&self, f: impl Fn(u8) -> u8) -> u8 { f(1) }",
            "pub fn observed(self, f: Box<dyn Fn()>) -> Self { self }",
            "#[cfg(test)]\nmod tests { fn made() -> impl Sized { 1 } }",
            "fn f() { let g = |x: u8| -> u8 { x }; }",
        ] {
            assert_eq!(found(named), 0, "{named}");
        }
        let mut reviewed = super::Reviewed::default();
        for (file, name, why) in super::OPAQUE {
            assert_ne!(*why, "");
            let text = format!("fn {name}() -> impl Sized {{}}");
            assert_eq!(
                super::opaque_problems(file, &text, &mut reviewed),
                Vec::new()
            );
        }
        assert!(
            reviewed
                .unused()
                .iter()
                .all(|stale| stale.contains("naming"))
        );
    }

    #[test]
    fn no_dependency_is_taken_under_another_name_or_in_another_form() {
        use super::{cargo_configuration, renamed_dependencies};
        for renamed in [
            "[dependencies]\nrt = { package = \"tor-rtcompat\", version = \"0.48\" }\n",
            "[dependencies.rt]\npackage  =  \"tor-rtcompat\"\nversion = \"0.48\"\n",
            "[dev-dependencies]\nplain = {version=\"1\",package=\"mio\"}\n",
            "[target.'cfg(unix)'.dependencies]\nsys = { package = \"libc\", version = \"0.2\" }\n",
            "[patch.crates-io]\ntor-rtcompat = { version = \"0.48\" }\n",
            "[replace]\n",
        ] {
            assert_eq!(renamed_dependencies(renamed).len(), 1, "{renamed}");
        }
        for plain in [
            "[package]\nname = \"underneath\"\n[workspace.package]\nversion = \"1\"\n",
            "[dependencies]\ntor-rtcompat = { version = \"=0.48.0\" } # package = \"x\"\n",
            "[package.metadata.docs.rs]\nall-features = true\n",
        ] {
            assert_eq!(renamed_dependencies(plain), Vec::<String>::new(), "{plain}");
        }
        assert_eq!(
            cargo_configuration("[alias]\n# runs the checks\nxtask = \"run --package xtask --\"\n"),
            Vec::<String>::new()
        );
        for more in [
            "[build]\nrustc-wrapper = \"/tmp/w\"\n",
            "[source.crates-io]\nreplace-with = \"mirror\"\n",
            "[env]\nSSLKEYLOGFILE = \"/tmp/keys\"\n",
            "[patch.crates-io]\narti-client = { path = \"../arti\" }\n",
            "paths = [\"../arti\"]\n",
        ] {
            assert!(!cargo_configuration(more).is_empty(), "{more}");
        }
    }

    #[test]
    fn the_members_are_read_from_the_workspace() {
        let manifest = "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\", \"xtask\"]\n\n\
                        [workspace.package]\nmembers = [\"no\"]\n";
        assert_eq!(members(manifest), ["crates/a", "xtask"]);
        let spread = "[workspace]\nmembers = [\n    \"crates/a\", # the first\n    \"crates/*\",\n]\n\
                      [package]\nname = \"no\"\n";
        assert_eq!(members(spread), ["crates/a", "crates/*"]);
    }

    #[test]
    fn a_socket_crate_is_no_dependency_of_the_crates_here() {
        let found = |manifest: &str| socket_dependencies("crates/other/Cargo.toml", manifest);
        for direct in [
            "[dependencies]\nmio = \"1\"\n",
            "[dependencies]\nmio = { version = \"1\", features = [\"net\"] }\n",
            "[dependencies.mio]\nversion = \"1\"\n",
            "[dev-dependencies]\nmio.workspace = true\n",
            "[build-dependencies]\nlibc = \"0.2\"\n",
            "[target.'cfg(unix)'.dependencies]\nnix = \"0.30\"\n",
            "[dependencies]\npolling = { package = \"mio\", version = \"1\" }\n",
            "[dependencies.polling]\npackage = \"mio\"\nversion = \"1\"\n",
            "[workspace.dependencies]\nasync_io = \"2\"\n",
            "[dependencies]\nsocket2 = \"0.6\"\n",
            "[dependencies]\nrustix = { version = \"1\", features = [\"fs\", \"net\"] }\n",
        ] {
            assert_eq!(found(direct).len(), 1, "{direct}: {:?}", found(direct));
        }
        for fine in [
            "[package]\nname = \"mio\"\n",
            "[dependencies]\ntokio = { version = \"1\", features = [\n    \"net\",\n] }\n",
            "[dependencies]\nrustix = { version = \"1\", features = [\"fs\"] }\n",
            "[features]\nlibc = []\n",
        ] {
            assert_eq!(found(fine), Vec::<String>::new(), "{fine}");
        }
        assert_eq!(
            dependencies(
                "[dependencies]\na = \"1\"\n\"b\" = { path = \"x\" }\n[dev-dependencies.c]\nd = 1"
            ),
            [
                ("dependencies".to_owned(), "a".to_owned()),
                ("dependencies".to_owned(), "b".to_owned()),
                ("dev-dependencies".to_owned(), "c".to_owned()),
            ]
        );
    }

    #[test]
    fn unsafe_stays_forbidden_and_the_workspaces_lints_taken() {
        let root = "[workspace.lints.rust]\n# no FFI\nunsafe_code  =  \"forbid\"\nmissing_docs = \"warn\"\n";
        assert!(forbids_unsafe(root, "[workspace.lints.rust]"));
        assert!(!forbids_unsafe(root, "[lints.rust]"));
        for weaker in [
            "[workspace.lints.rust]\nunsafe_code = \"deny\"\n",
            "[workspace.lints.rust]\n# unsafe_code = \"forbid\"\n",
            "[workspace.lints.clippy]\nunsafe_code = \"forbid\"\n",
            "[workspace.lints.rust]\nmissing_docs = \"warn\"\n",
        ] {
            assert!(
                !forbids_unsafe(weaker, "[workspace.lints.rust]"),
                "{weaker}"
            );
        }
        assert!(takes_the_workspaces_lints(
            "[lints]\nworkspace  =  true\n\n[features]\n"
        ));
        for own in [
            "[package]\nname = \"x\"\n",
            "[lints]\nworkspace = false\n",
            "[lints.rust]\nunsafe_code = \"allow\"\n",
            "[lints]\nworkspace = true\n[lints.clippy]\npedantic = \"allow\"\n",
        ] {
            assert!(!takes_the_workspaces_lints(own), "{own}");
        }
    }

    #[test]
    fn a_lint_path_written_around_is_still_read() {
        for attribute in [
            "#[expect(clippy::/**/style, reason = \"tidy\")]",
            "#[allow(clippy::/* x */all)]",
            "#[rustfmt::skip]\n#[expect(clippy :: style, reason = \"x\")]",
            "#[allow(clippy\n    ::\n    style)]",
            "#[allow(// why\n clippy::all)]",
            "#[cfg_attr(test, allow(clippy :: disallowed_methods))]",
            "#[warn(clippy::disallowed_methods)]",
            "#![allow(r#warnings)]",
        ] {
            assert_eq!(silencing_attributes(attribute).len(), 1, "{attribute}");
        }
    }

    #[test]
    fn finds_a_group_that_holds_the_lint_being_silenced() {
        for attribute in [
            "#[allow(clippy::all)]",
            "#![allow(clippy::style)]",
            "#![allow(warnings)]",
            "#[expect(clippy::style, reason = \"tidy\")]",
            "#[cfg_attr(test, allow(unused, warnings))]",
            "    #[allow(clippy::all)] fn f() {}",
            "#[expect(clippy::disallowed_methods)]",
        ] {
            assert_eq!(silencing_attributes(attribute), [1], "{attribute}");
        }
        assert_eq!(
            silencing_attributes(
                "fn f() {}\n#[expect(\n    clippy::all,\n    reason = \"x\"\n)]\nfn g() {}\n#![allow(warnings)]"
            ),
            [2, 7]
        );
    }

    #[test]
    fn other_attributes_silence_nothing() {
        for harmless in [
            "#[allow(clippy::too_many_lines)]",
            "#[warn(clippy::all)]",
            "#![deny(warnings)]",
            "#[expect(clippy::cast_possible_truncation, reason = \"warnings] allow(clippy::all)\")]",
            "#[doc = \"allow(warnings)\"]",
            "// #![allow(warnings)]",
            "let warnings = allow(line.warnings);",
            "#[derive(Debug)] struct Allow { warnings: u8 }",
            "#[expect(clippy::allow_attributes, reason = \"x\")]",
        ] {
            assert_eq!(
                silencing_attributes(harmless),
                Vec::<usize>::new(),
                "{harmless}"
            );
        }
    }

    #[test]
    fn a_manifest_may_not_weaken_the_lint() {
        use super::manifest_lints;
        let fine = "[workspace.lints.clippy]\npedantic = { level = \"warn\", priority = -1 }\n\
                    must_use_candidate = \"allow\"\n";
        assert_eq!(manifest_lints(fine), Vec::<String>::new());
        for bad in [
            "[workspace.lints.clippy]\ndisallowed_methods = \"allow\"\n",
            "[lints.clippy]\nstyle = \"allow\"\n",
            "[workspace.lints.clippy]\nall = { level = \"allow\" }\n",
            "[lints.rust]\nwarnings = \"allow\"\n",
            "[lints.clippy]\ndisallowed_methods = { level = \"warn\" }\n",
            "[lints.clippy]\nstyle.level = \"allow\"\n",
            "[lints]\nclippy = { style = \"allow\" }\n",
            "[lints.clippy]\ndisallowed-methods = \"allow\"\n",
            "[lints.clippy]\n\"disallowed-methods\" = \"allow\"\n",
            "[workspace.lints]\nclippy.all = \"allow\"\n",
            "[workspace]\nlints.clippy.style = \"allow\"\n",
            "[workspace]\nlints = { clippy = { all = { level = \"allow\", priority = 2 } } }\n",
            "[lints.clippy.style]\nlevel = \"allow\"\n",
            "[ lints . clippy ]\n\"style\" = \"allow\"\n",
            "[lints.rust]\nwarnings = { level = \"allow\" } # quiet\n",
        ] {
            assert!(!manifest_lints(bad).is_empty(), "{bad}");
        }
        // The same key outside a lints table is a dependency's name.
        assert_eq!(
            manifest_lints("[dependencies]\nall = \"1\"\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_macro_variable_in_an_attribute_that_allows_is_found() {
        use super::macro_attributes;
        assert_eq!(
            macro_attributes("macro_rules! m { ($l:path) => { #[expect($l)] fn f() {} } }"),
            [1]
        );
        assert_eq!(
            macro_attributes("fn a() {}\n#[allow($lint)]\nfn b() {}"),
            [2]
        );
        let harmless = "#[derive(Debug)]\nstruct A;\n#[expect(dead_code)] fn f() {}";
        assert_eq!(macro_attributes(harmless), Vec::<usize>::new());
        assert_eq!(
            macro_attributes("#[doc = \"$x\"] fn f() {}"),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn finds_the_lint_being_silenced() {
        assert!(lint_silenced("#[allow(clippy::disallowed_methods)]"));
        assert!(lint_silenced("clippy::disallowed_methods,"));
        assert!(!lint_silenced("let allowed_methods = 1;"));
    }

    #[test]
    fn finds_arti_paths_only() {
        assert_eq!(
            arti_crate_named("fn f() -> arti_client::TorClient"),
            Some("arti_client".to_owned())
        );
        assert_eq!(
            arti_crate_named("use tor_rtcompat::PreferredRuntime;"),
            Some("tor_rtcompat".to_owned())
        );
        assert_eq!(
            arti_crate_named("use tor_rtcompat;"),
            Some("tor_rtcompat".to_owned())
        );
        for hidden in [
            "use tor_rtcompat as rt;",
            "use {tor_rtcompat, std::io};",
            "extern crate tor_rtcompat as rt;",
            "use tor_config_path :: X;",
        ] {
            assert!(arti_crate_named(hidden).is_some(), "{hidden}");
        }
        assert_eq!(
            arti_crate_named("let x = safelog::sensitive(1);"),
            Some("safelog".to_owned())
        );
        assert_eq!(
            arti_crate_named("arti_hyper::connect()"),
            Some("arti_hyper".to_owned())
        );
        assert_eq!(arti_crate_named("let editor_count = monitor_x::y;"), None);
        assert_eq!(arti_crate_named("let reached_through_tor = true;"), None);
        assert_eq!(arti_crate_named("use crate::tor::Tor;"), None);
        assert_eq!(arti_crate_named("goes through Tor"), None);
    }
}

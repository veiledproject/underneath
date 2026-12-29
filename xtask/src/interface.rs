//! The interface catalogue: `interface.json`, the public interface of the
//! crate as the bindings to other languages check themselves against.
//!
//! The file lists Underneath's own features and functions, not Rust's
//! plumbing: the methods only Rust needs ([`PLUMBING`]), other crates'
//! items the crate re-exports, and traits other than [`KEPT_TRAITS`] are
//! left out. Each item has its kind, its signature, whether it takes the session's handle, the systems it exists
//! on, and the group it belongs to. A group is either a feature, which
//! every binding offers in its own language's way or leaves out with a
//! reason, or a part of the interface that is Rust's own, which no binding
//! offers. The groups are written here, in [`GROUPS`], and reviewed; the
//! items are read from the rustdoc JSON of the crate, built with every
//! feature that adds to the interface, on each system.
//!
//! `cargo xtask interface` builds the documentation of the system it runs
//! on and fails unless the file is what it would write: the items of this
//! system and the groups. The file names no version: a binding reads it
//! from the crate of the version it builds on. It cannot see the items of
//! other systems, and leaves them as the file has them. `cargo xtask ci`
//! runs it on every system CI tests.
//!
//! `cargo xtask interface --write` writes the file from the items of this
//! system and of the two others: Linux in the crate's container, and
//! Windows in the MinGW container, so it needs Docker. Every item must
//! belong to exactly one group, and every pattern of a group must match an
//! item.
//!
//! The file is in the crate's package, so a binding reads the catalogue of
//! exactly the version it builds on from the crate Cargo downloaded.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::Value;
use crate::mirror::{Item, Reader, Types, signature};

/// The file, at the root of the repository.
const FILE: &str = "interface.json";

/// The version of the file's format, which a binding's check compares.
const FORMAT: u32 = 1;

/// The systems the catalogue covers, which CI tests natively.
const SYSTEMS: &[&str] = &["linux", "macos", "windows"];

/// A group of items: a feature every binding offers or leaves out, or a
/// part of the interface that is Rust's own.
struct Group {
    /// A stable identifier, which a binding's coverage names.
    id: &'static str,
    /// What the group gives, in a sentence.
    summary: &'static str,
    /// Whether the group is Rust's own, which no binding offers.
    rust_only: bool,
    /// The crate feature every item of the group needs, if any: a binding
    /// built without it leaves the group out. Reviewed, not derived.
    feature: Option<&'static str>,
    /// The items, each by its path from the crate root. `path::*` matches
    /// every item below `path`, at any depth, and not `path` itself.
    items: &'static [&'static str],
}

const GROUPS: &[Group] = &[
    Group {
        id: "session",
        summary: "A session: its Tor client started and stopped, and its handle, which every \
                  connection takes.",
        rust_only: false,
        feature: None,
        items: &[
            "Session",
            "Session::new",
            "Session::start",
            "Session::blocking_start",
            "Session::is_started",
            "Session::stop",
            "Session::close",
            "Session::net",
            "Net",
            "Net::start",
            "Net::blocking_start",
            "Config",
            "Config::new",
        ],
    },
    Group {
        id: "metrics",
        summary: "How a session's connections fare: its condition, its paths, the time they take \
                  and what passes, for an application that shows it.",
        rust_only: false,
        feature: None,
        items: &["Session::metrics", "Metrics", "Condition", "Condition::*"],
    },
    Group {
        id: "version",
        summary: "The version of the core a program runs on.",
        rust_only: false,
        feature: None,
        items: &["VERSION"],
    },
    Group {
        id: "state",
        summary: "What a session keeps between runs, where, and for whom: the state folder, the \
                  working folder, the identity it is sealed for, and wiping it.",
        rust_only: false,
        feature: None,
        items: &[
            "Config::keep",
            "Keep",
            "Keep::*",
            "Config::state_folder",
            "Config::working_folder",
            "Config::identity",
            "Config::sandboxed",
            "purge",
            "purge_in",
        ],
    },
    Group {
        id: "lifecycle",
        summary: "Telling a session the host suspends or resumes it, or that the network changed, \
                  renewing its circuits, and connecting to its relays anew.",
        rust_only: false,
        feature: None,
        items: &[
            "Session::suspend",
            "Session::resume",
            "Session::network_changed",
            "Session::renew_circuits",
            "Session::reconnect",
            "Session::blocking_reconnect",
        ],
    },
    Group {
        id: "events",
        summary: "What a session reports as it runs: its progress, what blocks it, exposures, and \
                  its kept state.",
        rust_only: false,
        feature: None,
        items: &[
            "Config::on_event",
            "Event",
            "Event::*",
            "Blockage",
            "Blockage::*",
        ],
    },
    Group {
        id: "errors",
        summary: "Errors in the crate's own terms, with their kinds.",
        rust_only: false,
        feature: None,
        items: &["Error", "Error::*", "ErrorKind", "ErrorKind::*"],
    },
    Group {
        id: "gate",
        summary: "The one gate for anything that steps outside Tor: what it admits, refuses or \
                  reports, and the zones of addresses.",
        rust_only: false,
        feature: None,
        items: &[
            "gate",
            "gate::*",
            "Config::refuse",
            "Config::strict",
            "Net::strict",
            "Net::refusing",
            "Net::observed",
        ],
    },
    Group {
        id: "tcp_streams",
        summary: "TCP streams through Tor, by name or address, onion addresses included, and \
                  directly to private addresses through the gate.",
        rust_only: false,
        feature: None,
        items: &[
            "net",
            "net::TcpStream",
            "net::TcpStream::*",
            "net::tcp",
            "net::tcp::*",
            "net::ToSocketAddrs",
        ],
    },
    Group {
        id: "tcp_listeners",
        summary: "TCP listeners on onion addresses, and on loopback and private addresses through \
                  the gate.",
        rust_only: false,
        feature: None,
        items: &["net::TcpListener", "net::TcpListener::*"],
    },
    Group {
        id: "tcp_sockets",
        summary: "TCP sockets set up before they connect or listen.",
        rust_only: false,
        feature: None,
        items: &["net::TcpSocket", "net::TcpSocket::*"],
    },
    Group {
        id: "udp",
        summary: "UDP sockets, on loopback and private addresses only, since Tor carries no \
                  datagrams.",
        rust_only: false,
        feature: None,
        items: &[
            "net::UdpSocket",
            "net::UdpSocket::*",
            "local::udp_socket_for",
            "local::blocking",
            "local::blocking::udp_socket_for",
        ],
    },
    Group {
        id: "unix_sockets",
        summary: "Unix domain sockets on this machine, through the gate.",
        rust_only: false,
        feature: None,
        items: &[
            "net::UnixStream",
            "net::UnixStream::*",
            "net::UnixListener",
            "net::UnixListener::*",
            "net::UnixDatagram",
            "net::UnixDatagram::*",
            "net::UnixSocket",
            "net::UnixSocket::*",
            "net::unix",
            "net::unix::*",
        ],
    },
    Group {
        id: "pipes",
        summary: "Unix pipes and FIFOs, and Windows named pipes, on this machine, through the \
                  gate.",
        rust_only: false,
        feature: None,
        items: &[
            "net::unix::pipe",
            "net::unix::pipe::*",
            "net::windows",
            "net::windows::*",
        ],
    },
    Group {
        id: "blocking",
        summary: "Blocking forms of the TCP and UDP types.",
        rust_only: false,
        feature: None,
        items: &["net::blocking", "net::blocking::*"],
    },
    Group {
        id: "names",
        summary: "Looking names up through Tor, and addresses back to names, with where each \
                  answer came from; the address book and the hosts file.",
        rust_only: false,
        feature: None,
        items: &[
            "names",
            "names::*",
            "net::lookup_host",
            "Config::resolve",
            "Session::resolve",
            "Session::forget_name",
            "Config::hosts_file",
            "Config::without_hosts_file",
            "Net::without_hosts_file",
        ],
    },
    Group {
        id: "circuits",
        summary: "Which circuits and exits a connection uses: isolation, a circuit per \
                  connection, shared and kept exits, exits by the ports they allow, a connection \
                  through a stream's own exit, and the IP version asked of an exit.",
        rust_only: false,
        feature: None,
        items: &[
            "Net::isolated",
            "Net::fresh",
            "net::TcpStream::connect_beside",
            "net::blocking::TcpStream::connect_beside",
            "Net::sharing_exit",
            "Net::exit_allowing",
            "Net::keeping_exit",
            "Net::with_ip_version",
            "IpVersion",
            "IpVersion::*",
        ],
    },
    Group {
        id: "early_connections",
        summary: "A stream through Tor returned before its connection is confirmed, so the first \
                  data saves a round trip, and the wait for the outcome.",
        rust_only: false,
        feature: None,
        items: &[
            "net::TcpStream::connect_early",
            "net::TcpStream::connected",
            "net::blocking::TcpStream::connect_early",
            "net::blocking::TcpStream::connected",
        ],
    },
    Group {
        id: "onion_services",
        summary: "Onion addresses of the application's own: keys made, read and written in C \
                  Tor's formats, listened on, published or held back, and kept.",
        rust_only: false,
        feature: None,
        items: &[
            "onion",
            "onion::OnionAddr",
            "onion::OnionAddr::*",
            "onion::OnionAddrError",
            "onion::OnionAddrError::*",
            "onion::OnionKey",
            "onion::OnionKey::*",
            "onion::address_of_public_key",
            "onion::KeyError",
            "onion::KeyError::*",
            "onion::KeyFileError",
            "onion::KeyFileError::*",
            "onion::NotPrivate",
            "onion::NotPrivate::*",
            "Config::onion_key",
            "Config::onion_keys",
            "Session::add_onion_key",
            "Session::remove_onion_key",
            "Session::keep_onion_key",
            "Session::wipe_onion_key",
            "Session::set_onion_published",
            "Session::is_onion_listened",
        ],
    },
    Group {
        id: "onion_client_authorization",
        summary: "Client authorization: the keys a client holds for an address, and the clients \
                  an address admits.",
        rust_only: false,
        feature: None,
        items: &[
            "onion::ClientKey",
            "onion::ClientKey::*",
            "onion::ClientPublicKey",
            "onion::ClientPublicKey::*",
            "onion::MAX_CLIENTS",
            "onion::OnionKey::clients",
            "onion::OnionKey::with_client",
            "onion::OnionKey::with_clients",
            "onion::OnionKey::without_clients",
            "onion::OnionKey::with_client_padding",
            "onion::OnionKey::client_padding",
            "Net::with_client_key",
            "Config::client_key",
            "Config::client_keys",
            "Session::add_client_key",
            "Session::remove_client_key",
            "Session::onion_clients",
            "Session::set_onion_clients",
        ],
    },
    Group {
        id: "onion_defences",
        summary: "How an onion address holds up under a flood of clients: introduction points, \
                  rate limits and proof of work.",
        rust_only: false,
        feature: None,
        items: &[
            "onion::Defences",
            "onion::Defences::*",
            "onion::OnionKey::defences",
            "onion::OnionKey::with_defences",
        ],
    },
    Group {
        id: "onion_proof_of_work",
        summary: "Asking the clients of an onion address for proof of work while it is \
                  flooded; the feature links LGPL-licensed dependencies.",
        rust_only: false,
        feature: Some("proof-of-work"),
        items: &["onion::Defences::with_proof_of_work"],
    },
    Group {
        id: "onion_circuits",
        summary: "Telling the clients of an onion address apart by their circuits.",
        rust_only: false,
        feature: None,
        items: &[
            "onion::Circuit",
            "onion::Circuit::*",
            "net::TcpStream::onion_circuit",
            "net::TcpListener::set_circuit_addresses",
            "net::TcpListener::circuit_addresses",
            "net::blocking::TcpStream::onion_circuit",
            "net::blocking::TcpListener::set_circuit_addresses",
            "net::blocking::TcpListener::circuit_addresses",
        ],
    },
    Group {
        id: "bridges",
        summary: "Bridges and pluggable transports, for networks that block Tor.",
        rust_only: false,
        feature: None,
        items: &[
            "bridge",
            "bridge::Bridge",
            "bridge::Bridge::*",
            "bridge::BridgeError",
            "bridge::BridgeError::*",
            "bridge::Stage",
            "bridge::Stage::*",
            "bridge::Transport",
            "bridge::Transport::*",
            "bridge::TransportError",
            "bridge::TransportError::*",
            "Config::reach",
            "Reach",
            "Reach::*",
            "Automatic",
            "Automatic::*",
            "Way",
            "Way::*",
            "Session::set_reach",
            "Session::blocking_set_reach",
            "Session::way",
            "Config::bridge",
            "Config::bridges",
            "Config::bridge_lookup",
            "bridge::Lookup",
            "bridge::Lookup::*",
            "Config::transport",
            "Config::transports",
            "Session::check_bridge",
            "Session::blocking_check_bridge",
        ],
    },
    Group {
        id: "bridge_fetching",
        summary: "Bridges from the Tor Project's service, asked for by the application or by an \
                  automatic session, in one list for the program.",
        rust_only: false,
        feature: Some("fetch-bridges"),
        items: &[
            "bridge::Request",
            "bridge::Request::*",
            "bridge::NotFetched",
            "bridge::NotFetched::*",
            "Automatic::fetch_with",
            "Automatic::without_fetching",
            "Session::fetch_bridges",
            "Session::blocking_fetch_bridges",
        ],
    },
    Group {
        id: "relay_sockets",
        summary: "The sockets of Tor's own connections to its relays, which the application can \
                  set up, such as to keep them on one network interface.",
        rust_only: false,
        feature: None,
        items: &[
            "Config::on_relay_socket",
            "Config::on_relay_udp_socket",
            "bridge::Relay",
            "bridge::Relay::*",
            "bridge::RelayUdpSocket",
            "bridge::RelayUdpSocket::*",
        ],
    },
    Group {
        id: "local_sockets",
        summary: "What only connections outside Tor have: keepalive, an interface's index and \
                  binding to it, and Multipath TCP.",
        rust_only: false,
        feature: None,
        items: &[
            "local",
            "local::Keepalive",
            "local::Keepalive::*",
            "local::set_keepalive_probes",
            "local::bind_to_interface",
            "local::interface_index",
            "local::set_mark",
            "local::set_priority",
            "local::multipath_v4",
            "local::multipath_v6",
        ],
    },
    Group {
        id: "system_sockets",
        summary: "A socket of the system's own, carried to a stream through Tor, for code that \
                  takes only system sockets.",
        rust_only: false,
        feature: None,
        items: &[
            "io::SystemSocket",
            "io::SystemSocket::*",
            "io::system_socket",
        ],
    },
    Group {
        id: "private_network",
        summary: "Sessions on a private Tor network, for testing.",
        rust_only: false,
        feature: Some("private-network"),
        items: &[
            "private_network",
            "private_network::*",
            "Config::private_network",
            "bridge::Request::service",
        ],
    },
    Group {
        id: "rust_io",
        summary: "The async and blocking I/O traits and helpers of Rust's ecosystem, which a \
                  binding replaces with its language's own.",
        rust_only: true,
        feature: None,
        items: &["io", "io::*"],
    },
    Group {
        id: "rust_runtime",
        summary: "Running async Rust: the runtime and its tasks.",
        rust_only: true,
        feature: None,
        items: &["runtime", "runtime::*"],
    },
    Group {
        id: "rust_macros",
        summary: "The attribute macros that run an async `main` or test on the runtime.",
        rust_only: true,
        feature: Some("macros"),
        items: &["main", "test"],
    },
];

/// One item as rustdoc shows it on one system.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    path: String,
    kind: String,
    signature: String,
    takes_net: bool,
}

/// One item of one system as the file holds it: a view's entries for one
/// path, its trait implementations folded in.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Form {
    kind: String,
    signature: String,
    takes_net: bool,
    traits: BTreeSet<String>,
}

/// The items of one system, by path.
type View = BTreeMap<String, Form>;

/// Items whose behaviour changed in a way a binding must follow, though
/// their signature did not, with their revision, raised by one at each
/// such change. Every other item is at revision 1. The revision is part
/// of an item's digest, so a binding that recorded the digest before is
/// told to review it.
const REVISIONS: &[(&str, u32)] = &[
    // 0.2.0: a connection by name asks the exit for the handle's version.
    ("Net::with_ip_version", 2),
    // 0.2.0: limits on what each takes, past which it fails.
    ("Config::resolve", 2),
    ("Session::resolve", 2),
    ("Session::add_client_key", 2),
    ("Session::set_onion_clients", 2),
    ("onion::OnionKey::with_clients", 2),
    ("Net::exit_allowing", 2),
    ("Net::isolated", 2),
    // 0.2.1: an admitted account may open the pipe for writing, and so
    // may also create instances of it.
    ("net::windows::named_pipe::ServerOptions::admit", 2),
    // 0.2.2: shutting it down closes its descriptor.
    ("net::unix::pipe::Sender", 2),
    // 0.2.6: a start that reaches nothing ends with an error by itself.
    ("Net::blocking_start", 2),
    ("Net::start", 2),
    ("Session::blocking_start", 2),
    ("Session::start", 2),
];

/// Folds a view's entries into one form for each path: an `impl` entry
/// becomes a trait of its type.
fn forms(entries: BTreeSet<Entry>) -> Result<View, String> {
    let mut out = View::new();
    let (traits, items): (Vec<Entry>, Vec<Entry>) =
        entries.into_iter().partition(|entry| entry.kind == "impl");
    for entry in items {
        let form = Form {
            kind: entry.kind,
            signature: entry.signature,
            takes_net: entry.takes_net,
            traits: BTreeSet::new(),
        };
        if out.insert(entry.path.clone(), form).is_some() {
            return Err(format!(
                "{} is two items on one system; the catalogue needs one item per path",
                entry.path
            ));
        }
    }
    for entry in traits {
        let Some(form) = out.get_mut(&entry.path) else {
            return Err(format!("{} has traits and is not a type", entry.path));
        };
        form.traits.insert(entry.signature);
    }
    Ok(out)
}

/// `cargo xtask interface [--write | --view [target]]`.
pub(crate) fn run(
    workspace: &Path,
    mode: Option<&str>,
    target: Option<&str>,
) -> Result<(), String> {
    match mode {
        None => check(workspace),
        Some("--write") => write(workspace),
        Some("--view") => {
            let entries = view(workspace, target)?;
            for entry in entries {
                println!(
                    "{}\t{}\t{}\t{}",
                    entry.path, entry.kind, entry.signature, entry.takes_net
                );
            }
            Ok(())
        }
        Some(other) => Err(format!("interface takes --write or --view, not {other}")),
    }
}

/// Fails unless the file is what [`write()`] would make of it, for the items
/// of this system.
fn check(workspace: &Path) -> Result<(), String> {
    let system = system(None)?;
    let committed =
        fs::read_to_string(workspace.join(FILE)).map_err(|error| format!("{FILE}: {error}"))?;
    let mut views = read_views(&committed)?;
    views.insert(system, forms(view(workspace, None)?)?);
    let written = document(&views)?;
    if written == committed {
        eprintln!("==> {FILE} holds the interface on {system}");
        return Ok(());
    }
    let ours: BTreeSet<&str> = written.lines().collect();
    let theirs: BTreeSet<&str> = committed.lines().collect();
    let mut shown: Vec<String> = Vec::new();
    for line in theirs.difference(&ours) {
        shown.push(format!("- {}", line.trim()));
    }
    for line in ours.difference(&theirs) {
        shown.push(format!("+ {}", line.trim()));
    }
    Err(format!(
        "{FILE} does not hold the interface on {system}:\n  {}\n\
         Put each new item in a group in xtask/src/interface.rs, raise the \
         revision of an item whose behaviour changed (REVISIONS), then run \
         `cargo xtask interface --write`, which needs Docker.",
        shown.join("\n  ")
    ))
}

/// Writes the file from the items of every system.
fn write(workspace: &Path) -> Result<(), String> {
    let here = system(None)?;
    let mut views = BTreeMap::new();
    views.insert(here, forms(view(workspace, None)?)?);
    for (system, entries) in crate::linux::interface_views(workspace)? {
        if system == here {
            continue;
        }
        let system = SYSTEMS
            .iter()
            .find(|known| **known == system)
            .ok_or_else(|| format!("a view of an unknown system, {system}"))?;
        views.insert(system, forms(parse_view(&entries)?)?);
    }
    let written = document(&views)?;
    let count = views
        .values()
        .flat_map(BTreeMap::keys)
        .collect::<BTreeSet<_>>()
        .len();
    fs::write(workspace.join(FILE), written).map_err(|error| format!("{FILE}: {error}"))?;
    eprintln!("==> wrote {FILE}, {count} items");
    Ok(())
}

/// Returns the system of `target`, or of this machine.
fn system(target: Option<&str>) -> Result<&'static str, String> {
    let name = match target {
        Some(target) if target.contains("windows") => "windows",
        Some(target) if target.contains("linux") => "linux",
        Some(target) if target.contains("apple-darwin") => "macos",
        Some(target) => return Err(format!("the catalogue does not cover {target}")),
        None if cfg!(windows) => "windows",
        None if cfg!(target_os = "linux") => "linux",
        None if cfg!(target_os = "macos") => "macos",
        None => return Err("the catalogue covers Linux, macOS and Windows only".to_owned()),
    };
    Ok(name)
}

/// Builds the crate's rustdoc JSON, with every feature that adds items, for `target` or
/// this machine, and returns its items.
fn view(workspace: &Path, target: Option<&str>) -> Result<BTreeSet<Entry>, String> {
    // In a container the checkout is read-only, and Cargo's folder is given.
    let folder = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace.join("target"), PathBuf::from)
        .join("interface");
    let mut rustdoc = crate::cargo();
    rustdoc.args([
        "rustdoc",
        "--package",
        "underneath",
        "--lib",
        // Every feature that adds to the interface: `static-sqlite` adds
        // nothing, and would compile SQLite.
        "--features",
        "private-network,proof-of-work",
        "--locked",
    ]);
    if let Some(target) = target {
        rustdoc.args(["--target", target]);
    }
    rustdoc
        .args(["--", "-Z", "unstable-options", "--output-format", "json"])
        .env("RUSTC_BOOTSTRAP", "1")
        .env("CARGO_TARGET_DIR", &folder)
        .env_remove("RUSTDOCFLAGS");
    run_quietly(&mut rustdoc)?;
    let mut path = folder;
    if let Some(target) = target {
        path.push(target);
    }
    path.extend(["doc", "underneath.json"]);
    let text = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let doc = crate::json::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let reader = Reader { doc: &doc };
    let mut out = BTreeSet::new();
    let mut seen = BTreeSet::new();
    walk(&reader, &doc["root"], "", &mut seen, &mut out);
    Ok(out)
}

/// Runs `command` with its output on standard error, so that standard
/// output holds the view alone.
fn run_quietly(command: &mut Command) -> Result<(), String> {
    let output = command
        .output()
        .map_err(|error| format!("could not run cargo: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "cargo rustdoc failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    ))
}

/// Adds the public items of the module `module` to `out`, under `prefix`.
fn walk(
    reader: &Reader<'_>,
    module: &Value,
    prefix: &str,
    seen: &mut BTreeSet<String>,
    out: &mut BTreeSet<Entry>,
) {
    if !seen.insert(module.to_string()) {
        return;
    }
    for (name, item) in reader.children(module) {
        let mut item = item;
        let path = format!("{prefix}{name}");
        if let Some(reexport) = item["inner"].get("use") {
            let target = &reexport["id"];
            let Some(found) = reader.item(target) else {
                // The path the `use` names, which is public, before the
                // path rustdoc defines the item at, which is often a
                // private module of the other crate that can move in any
                // release of it.
                let from = reexport["source"]
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| reader.path_of(target))
                    .unwrap_or_default();
                // Another crate's item, such as the I/O traits `io`
                // re-exports, is that crate's interface, not a feature of
                // this one: only the companion crates' are listed.
                if reexport["is_glob"] != true && from.starts_with("underneath") {
                    add(out, &path, "re-export", &from, false);
                }
                continue;
            };
            if reexport["is_glob"] == true {
                if found["inner"].get("module").is_some() {
                    walk(reader, target, prefix, seen, out);
                }
                continue;
            }
            item = found;
        } else if item["visibility"] != "public" {
            continue;
        }
        let inner = &item["inner"];
        let kind = inner
            .as_object()
            .and_then(|inner| inner.keys().next())
            .map_or("", String::as_str);
        match kind {
            "module" => {
                add(out, &path, "module", "", false);
                walk(reader, &item["id"], &format!("{path}::"), seen, out);
            }
            "struct" | "enum" | "union" => {
                let Item::Type {
                    shape,
                    methods,
                    traits,
                } = reader.type_entry(item, kind, &name)
                else {
                    continue;
                };
                add(out, &path, kind, &shape, false);
                // How a value is parsed, written, made by default or given
                // as an address shows in these traits, which a binding
                // offers in its own terms. Every other trait says how Rust
                // copies, compares, shares or does I/O with a value, which
                // a binding does its own way.
                for written in traits.iter().filter(|written| is_kept_trait(written)) {
                    add(out, &path, "impl", written, false);
                }
                let types = Types { own: Some(&name) };
                for id in inner[kind]["impls"].as_array().into_iter().flatten() {
                    let Some(implementation) = reader.item(id) else {
                        continue;
                    };
                    let implementation = &implementation["inner"]["impl"];
                    if !implementation["trait"].is_null() {
                        continue;
                    }
                    for id in implementation["items"].as_array().into_iter().flatten() {
                        let Some(constant) = reader.item(id) else {
                            continue;
                        };
                        if constant["visibility"] == "public"
                            && let Some(value) = constant["inner"].get("assoc_const")
                        {
                            let name = constant["name"].as_str().unwrap_or("?");
                            let written = types.render(&value["type"]);
                            add(out, &format!("{path}::{name}"), "const", &written, false);
                        }
                    }
                }
                for (method, signature) in methods {
                    if is_rust_plumbing(&method) {
                        continue;
                    }
                    add(
                        out,
                        &format!("{path}::{method}"),
                        "fn",
                        &signature.written,
                        signature.takes_net,
                    );
                }
                for id in inner["enum"]["variants"].as_array().into_iter().flatten() {
                    if let Some(variant) = reader.item(id) {
                        let name = variant["name"].as_str().unwrap_or("?");
                        let written = variant_fields(reader, &types, variant);
                        add(out, &format!("{path}::{name}"), "variant", &written, false);
                    }
                }
            }
            "function" => {
                let signature = signature(item, None);
                add(out, &path, "fn", &signature.written, signature.takes_net);
            }
            "trait" => {
                add(out, &path, "trait", "", false);
                for id in inner["trait"]["items"].as_array().into_iter().flatten() {
                    let Some(method) = reader.item(id) else {
                        continue;
                    };
                    if method["inner"].get("function").is_some() {
                        let signature = signature(method, None);
                        let name = method["name"].as_str().unwrap_or("?");
                        add(
                            out,
                            &format!("{path}::{name}"),
                            "fn",
                            &signature.written,
                            signature.takes_net,
                        );
                    }
                }
            }
            "type_alias" => {
                let written = Types { own: None }.render(&inner["type_alias"]["type"]);
                add(out, &path, "type", &written, false);
            }
            "constant" => add(out, &path, "const", "", false),
            "static" => add(out, &path, "static", "", false),
            "proc_macro" => add(out, &path, "macro", "", false),
            "macro" => add(out, &path, "macro", "", false),
            other => add(out, &path, other, "", false),
        }
    }
}

/// The traits whose implementations the catalogue lists: parsing, text,
/// a default value, and what can be given as an address.
const KEPT_TRAITS: &[&str] = &["FromStr", "Display", "Default", "ToSocketAddrs"];

/// Returns whether `written`, an implementation as the mirror writes it,
/// is of one of [`KEPT_TRAITS`].
fn is_kept_trait(written: &str) -> bool {
    let named = written
        .strip_prefix("impl ")
        .and_then(|rest| rest.split([' ', '<']).next())
        .unwrap_or("");
    KEPT_TRAITS.contains(&named)
}

/// The methods that are Rust's own plumbing, left out of the catalogue
/// on every type: polling, vectored and buffer-filling forms, conversions
/// to and from the standard library's and the system's handles, and the
/// hooks for a caller's own I/O. A binding has its own event loop and
/// buffers, and gives each feature through the methods that remain.
const PLUMBING: &[&str] = &[
    "async_io",
    "from_owned_fd",
    "from_owned_fd_unchecked",
    "from_std",
    "from_std_stream",
    "into_blocking_fd",
    "into_nonblocking_fd",
    "into_std",
    "recv_buf",
    "recv_buf_from",
    "try_io",
    "try_read_buf",
    "try_read_vectored",
    "try_recv_buf",
    "try_recv_buf_from",
    "try_write_vectored",
];

/// Returns whether the method `name` is Rust's own plumbing: one of
/// [`PLUMBING`], or a `poll_` method.
fn is_rust_plumbing(name: &str) -> bool {
    name.starts_with("poll_") || PLUMBING.contains(&name)
}

/// Writes the fields of an enum's variant: `(A, B)` for a tuple variant,
/// `{a: A, b: B}` for a struct variant, and nothing for a unit variant.
fn variant_fields(reader: &Reader<'_>, types: &Types<'_>, variant: &Value) -> String {
    let kind = &variant["inner"]["variant"]["kind"];
    let field = |id: &Value| reader.item(id);
    if let Some(fields) = kind.get("tuple") {
        let fields: Vec<String> = fields
            .as_array()
            .into_iter()
            .flatten()
            .map(|id| {
                field(id).map_or_else(
                    || "_".to_owned(),
                    |field| types.render(&field["inner"]["struct_field"]),
                )
            })
            .collect();
        return format!("({})", fields.join(", "));
    }
    if let Some(fields) = kind.get("struct") {
        let fields: Vec<String> = fields["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(field)
            .map(|field| {
                format!(
                    "{}: {}",
                    field["name"].as_str().unwrap_or("?"),
                    types.render(&field["inner"]["struct_field"])
                )
            })
            .collect();
        let hidden = if fields_stripped(kind) { ", .." } else { "" };
        return format!("{{{}{hidden}}}", fields.join(", "));
    }
    String::new()
}

/// Returns whether rustdoc left out private fields of a struct variant.
fn fields_stripped(kind: &Value) -> bool {
    kind["struct"]["has_stripped_fields"] == true
}

fn add(out: &mut BTreeSet<Entry>, path: &str, kind: &str, signature: &str, takes_net: bool) {
    out.insert(Entry {
        path: path.to_owned(),
        kind: kind.to_owned(),
        signature: signature.to_owned(),
        takes_net,
    });
}

/// Reads the lines `--view` prints.
fn parse_view(text: &str) -> Result<BTreeSet<Entry>, String> {
    let mut out = BTreeSet::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [path, kind, signature, takes_net] = fields[..] else {
            return Err(format!("a view's line is not four fields: {line}"));
        };
        add(&mut out, path, kind, signature, takes_net == "true");
    }
    Ok(out)
}

/// Reads the items of each system back from the file.
fn read_views(text: &str) -> Result<BTreeMap<&'static str, View>, String> {
    let doc = crate::json::parse(text.as_bytes()).map_err(|error| format!("{FILE}: {error}"))?;
    let mut out: BTreeMap<&'static str, View> = BTreeMap::new();
    for item in doc["items"].as_array().into_iter().flatten() {
        let path = item["path"].as_str().unwrap_or_default();
        let traits: BTreeSet<String> = item["traits"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|written| written.as_str().map(str::to_owned))
            .collect();
        for system in item["systems"].as_array().into_iter().flatten() {
            let Some(system) = SYSTEMS
                .iter()
                .copied()
                .find(|known| system.as_str() == Some(*known))
            else {
                continue;
            };
            let signature = match &item["signature"] {
                Value::String(one) => one.clone(),
                by_system => by_system[system].as_str().unwrap_or_default().to_owned(),
            };
            out.entry(system).or_default().insert(
                path.to_owned(),
                Form {
                    kind: item["kind"].as_str().unwrap_or_default().to_owned(),
                    signature,
                    takes_net: item["takes_net"] == true,
                    traits: traits.clone(),
                },
            );
        }
    }
    Ok(out)
}

/// Returns whether `pattern` matches `path`.
fn matches(pattern: &str, path: &str) -> bool {
    match pattern.strip_suffix("::*") {
        Some(parent) => path
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with("::")),
        None => pattern == path,
    }
}

/// Returns how closely `pattern` matches `path`: exactly, above any
/// wildcard; a wildcard by the length of its parent; or not at all.
fn closeness(pattern: &str, path: &str) -> Option<usize> {
    if !matches(pattern, path) {
        return None;
    }
    Some(if pattern.ends_with("::*") {
        pattern.len()
    } else {
        usize::MAX
    })
}

/// Returns the group of `groups_given` for each of `paths`, or the problems: a path in no group,
/// a path whose closest patterns are in two groups, and a pattern that
/// matches nothing. A path belongs to the group of the pattern that
/// matches it most closely, so a group can take one method of a type that
/// another group holds.
fn grouped_by<'a>(
    groups_given: &[Group],
    paths: &BTreeSet<&'a str>,
) -> Result<BTreeMap<&'a str, &'static str>, String> {
    let mut out = BTreeMap::new();
    let mut problems = Vec::new();
    for path in paths {
        let mut best: Option<usize> = None;
        let mut groups: Vec<&str> = Vec::new();
        for group in groups_given {
            let Some(close) = group
                .items
                .iter()
                .filter_map(|pattern| closeness(pattern, path))
                .max()
            else {
                continue;
            };
            match best {
                Some(best) if close < best => {}
                Some(best) if close == best => groups.push(group.id),
                _ => {
                    best = Some(close);
                    groups = vec![group.id];
                }
            }
        }
        match groups[..] {
            [group] => {
                out.insert(*path, group);
            }
            [] => problems.push(format!("{path} is in no group")),
            _ => problems.push(format!(
                "{path} is in more than one group: {}",
                groups.join(", ")
            )),
        }
    }
    for group in groups_given {
        for pattern in group.items {
            if !paths.iter().any(|path| matches(pattern, path)) {
                problems.push(format!("{}: {pattern} matches no item", group.id));
            }
        }
    }
    let mut ids = BTreeSet::new();
    for group in groups_given {
        if !ids.insert(group.id) {
            problems.push(format!("two groups are named {}", group.id));
        }
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(format!(
            "the groups in xtask/src/interface.rs do not cover the interface:\n  {}",
            problems.join("\n  ")
        ))
    }
}

/// Writes the file: the format, the crate, the systems, the groups, and
/// the items, one to a line.
///
/// An item's kind, its handle and its traits must be the same on every
/// system it exists on; its signature may differ, and is then written for
/// each system.
fn document(views: &BTreeMap<&str, View>) -> Result<String, String> {
    document_with(GROUPS, views)
}

/// Writes the file with `groups_given`, as [`document`] does.
fn document_with(groups_given: &[Group], views: &BTreeMap<&str, View>) -> Result<String, String> {
    document_revised(groups_given, views, REVISIONS)
}

/// Does what [`document_with`] does, with `revisions` in place of
/// [`REVISIONS`].
fn document_revised(
    groups_given: &[Group],
    views: &BTreeMap<&str, View>,
    revisions: &[(&str, u32)],
) -> Result<String, String> {
    let mut by_path: BTreeMap<&str, BTreeMap<&str, &Form>> = BTreeMap::new();
    for (system, view) in views {
        for (path, form) in view {
            by_path.entry(path).or_default().insert(system, form);
        }
    }
    let paths: BTreeSet<&str> = by_path.keys().copied().collect();
    let groups = grouped_by(groups_given, &paths)?;
    for (path, _) in revisions {
        if !paths.contains(path) {
            return Err(format!("REVISIONS names {path}, which is not an item"));
        }
    }
    let text = |value: &str| Value::String(value.to_owned()).to_string();
    let list =
        |values: &mut dyn Iterator<Item = &str>| values.map(text).collect::<Vec<_>>().join(", ");
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"format\": {FORMAT},\n"));
    out.push_str("  \"crate\": \"underneath\",\n");
    out.push_str(&format!(
        "  \"systems\": [{}],\n",
        list(&mut SYSTEMS.iter().copied())
    ));
    out.push_str("  \"groups\": [\n");
    let shown: Vec<String> = groups_given
        .iter()
        .map(|group| {
            format!(
                "    {{\"id\": {}, \"rust_only\": {}, \"feature\": {}, \"summary\": {}}}",
                text(group.id),
                group.rust_only,
                group.feature.map_or_else(|| "null".to_owned(), text),
                text(group.summary)
            )
        })
        .collect();
    out.push_str(&shown.join(",\n"));
    out.push_str("\n  ],\n");
    out.push_str("  \"items\": [\n");
    let mut shown = Vec::new();
    for (path, forms) in &by_path {
        let mut all = forms.values();
        let Some(first) = all.next() else {
            continue;
        };
        if all.any(|form| {
            form.kind != first.kind
                || form.takes_net != first.takes_net
                || form.traits != first.traits
        }) {
            return Err(format!(
                "{path} differs between systems in its kind, handle or traits, \
                 which the format cannot hold"
            ));
        }
        let signature = if forms.values().all(|form| form.signature == first.signature) {
            text(&first.signature)
        } else {
            let each: Vec<String> = forms
                .iter()
                .map(|(system, form)| format!("{}: {}", text(system), text(&form.signature)))
                .collect();
            format!("{{{}}}", each.join(", "))
        };
        let group = groups.get(path).copied().unwrap_or("");
        let revision = revisions
            .iter()
            .find(|(named, _)| named == path)
            .map_or(1, |(_, revision)| *revision);
        let systems = list(&mut forms.keys().copied());
        let traits = list(&mut first.traits.iter().map(String::as_str));
        let digest = digest(&[
            &first.kind,
            group,
            &signature,
            &first.takes_net.to_string(),
            &traits,
            &systems,
            &revision.to_string(),
        ]);
        shown.push(format!(
            "    {{\"path\": {}, \"group\": {}, \"kind\": {}, \"signature\": {signature}, \"takes_net\": {}, \"traits\": [{traits}], \"systems\": [{systems}], \"revision\": {revision}, \"digest\": {}}}",
            text(path),
            text(group),
            text(&first.kind),
            first.takes_net,
            text(&digest)
        ));
    }
    out.push_str(&shown.join(",\n"));
    out.push_str("\n  ]\n}\n");
    Ok(out)
}

/// Returns the digest of an item's fields, as written in the file: 64-bit
/// FNV-1a over each field and a separator, in hexadecimal. It tells a
/// change apart, not an attack: the file is the crate's own.
fn digest(fields: &[&str]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for field in fields {
        for byte in field.bytes().chain([0]) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use std::collections::BTreeMap;

    use super::{
        Entry, Group, digest, document_revised, forms, grouped_by, is_kept_trait, is_rust_plumbing,
        matches, parse_view, read_views,
    };

    #[test]
    fn a_pattern_with_a_star_matches_what_is_below_its_path_alone() {
        assert!(matches("net::TcpStream", "net::TcpStream"));
        assert!(!matches("net::TcpStream", "net::TcpStream::connect"));
        assert!(matches("net::TcpStream::*", "net::TcpStream::connect"));
        assert!(matches("net::*", "net::tcp::OwnedReadHalf::peek"));
        assert!(!matches("net::TcpStream::*", "net::TcpStream"));
        assert!(!matches("net::TcpStream::*", "net::TcpStreamExt::x"));
    }

    #[test]
    fn the_closest_pattern_decides_the_group() {
        let group = |id, items| Group {
            id,
            summary: "",
            rust_only: false,
            feature: None,
            items,
        };
        let groups = [
            group("streams", &["net::TcpStream", "net::TcpStream::*"]),
            group("circuits", &["net::TcpStream::onion_circuit"]),
            group("halves", &["net::tcp::*"]),
        ];
        let paths = BTreeSet::from([
            "net::TcpStream",
            "net::TcpStream::connect",
            "net::TcpStream::onion_circuit",
            "net::tcp::ReadHalf",
            "net::tcp::ReadHalf::peek",
        ]);
        let found = grouped_by(&groups, &paths).unwrap();
        assert_eq!(found["net::TcpStream"], "streams");
        assert_eq!(found["net::TcpStream::connect"], "streams");
        assert_eq!(found["net::TcpStream::onion_circuit"], "circuits");
        assert_eq!(found["net::tcp::ReadHalf::peek"], "halves");

        let tied = [
            group("one", &["net::TcpStream::*"]),
            group("two", &["net::TcpStream::*"]),
        ];
        let problems = grouped_by(&tied, &BTreeSet::from(["net::TcpStream::connect"])).unwrap_err();
        assert!(problems.contains("net::TcpStream::connect is in more than one group: one, two"));
        let unmatched = [group("streams", &["net::TcpStream", "net::UdpSocket"])];
        let problems = grouped_by(&unmatched, &BTreeSet::from(["net::TcpStream"])).unwrap_err();
        assert!(problems.contains("streams: net::UdpSocket matches no item"));
    }

    #[test]
    fn only_the_traits_a_binding_offers_are_kept() {
        assert!(is_kept_trait(
            "impl FromStr for Bridge { type Err = BridgeError }"
        ));
        assert!(is_kept_trait("impl Display for OnionAddr"));
        assert!(is_kept_trait("impl ToSocketAddrs for OnionAddr"));
        assert!(!is_kept_trait("impl Send for Session"));
        assert!(!is_kept_trait("impl Clone for Bridge"));
        assert!(!is_kept_trait("impl From<SocketAddr> for Endpoint"));
        assert!(!is_kept_trait("impl DisplayLike for Thing"));
    }

    #[test]
    fn rust_plumbing_is_told_apart_from_features() {
        assert!(is_rust_plumbing("poll_read_ready"));
        assert!(is_rust_plumbing("into_std"));
        assert!(!is_rust_plumbing("connect"));
        assert!(!is_rust_plumbing("try_read"));
    }

    fn entry(path: &str, kind: &str, signature: &str) -> Entry {
        Entry {
            path: path.to_owned(),
            kind: kind.to_owned(),
            signature: signature.to_owned(),
            takes_net: false,
        }
    }

    #[test]
    fn a_type_holds_its_traits_and_each_path_is_one_item() {
        let view = forms(BTreeSet::from([
            entry("bridge::Bridge", "struct", "struct {}"),
            entry("bridge::Bridge", "impl", "impl FromStr for Bridge"),
            entry("bridge::Bridge", "impl", "impl Display for Bridge"),
        ]))
        .unwrap();
        assert_eq!(view.len(), 1);
        assert_eq!(view["bridge::Bridge"].traits.len(), 2);
        assert!(forms(BTreeSet::from([entry("x", "impl", "impl Display for X")])).is_err());
        assert!(
            forms(BTreeSet::from([
                entry("x", "fn", "fn()"),
                entry("x", "const", "u8")
            ]))
            .is_err()
        );
    }

    #[test]
    fn the_file_reads_back_as_it_was_written_with_a_signature_for_each_system() {
        let unix = forms(BTreeSet::from([
            entry("Session", "struct", "struct {}"),
            entry("Session::close", "fn", "fn(&self) -> Result<()>"),
            entry(
                "io::SystemSocket::into_inner",
                "fn",
                "fn(self) -> UnixStream",
            ),
        ]))
        .unwrap();
        let mut windows = unix.clone();
        windows
            .get_mut("io::SystemSocket::into_inner")
            .unwrap()
            .signature = "fn(self) -> TcpStream".to_owned();
        let views = BTreeMap::from([
            ("linux", unix.clone()),
            ("macos", unix),
            ("windows", windows),
        ]);
        let groups = [Group {
            id: "all",
            summary: "",
            rust_only: false,
            feature: None,
            items: &["Session", "Session::*", "io::*"],
        }];
        let written = document_revised(&groups, &views, &[]).unwrap();
        assert!(written.contains(
            "\"signature\": {\"linux\": \"fn(self) -> UnixStream\", \"macos\": \"fn(self) -> UnixStream\", \"windows\": \"fn(self) -> TcpStream\"}"
        ));
        assert_eq!(read_views(&written).unwrap(), views);
        assert_eq!(
            document_revised(&groups, &read_views(&written).unwrap(), &[]).unwrap(),
            written
        );
    }

    #[test]
    fn a_digest_changes_with_any_field() {
        let one = digest(&["fn", "session", "\"fn()\"", "false", "", "\"linux\"", "1"]);
        assert_eq!(one.len(), 16);
        assert_eq!(
            one,
            digest(&["fn", "session", "\"fn()\"", "false", "", "\"linux\"", "1"])
        );
        assert_ne!(
            one,
            digest(&["fn", "session", "\"fn()\"", "false", "", "\"linux\"", "2"])
        );
        assert_ne!(
            one,
            digest(&["fn", "sessio", "n\"fn()\"", "false", "", "\"linux\"", "1"])
        );
    }

    #[test]
    fn a_view_is_read_back_as_it_was_printed() {
        let view = parse_view("a::b\tfn\tfn() -> ()\ttrue\nc\tmodule\t\tfalse\n").unwrap();
        assert_eq!(view.len(), 2);
        assert!(
            view.iter()
                .any(|entry| entry.path == "a::b" && entry.takes_net)
        );
        assert!(parse_view("only\ttwo").is_err());
    }
}

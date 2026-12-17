//! The interface catalogue: `interface.json`, the public interface of the
//! crate as the bindings to other languages check themselves against.
//!
//! The file lists every public item of the crate, with its kind, its
//! signature, whether it takes the session's handle, the systems it exists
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
        id: "version",
        summary: "The version of the core a program runs on.",
        rust_only: false,
        items: &["VERSION"],
    },
    Group {
        id: "state",
        summary: "What a session keeps between runs, where, and for whom: the state folder, the \
                  working folder, the identity it is sealed for, and wiping it.",
        rust_only: false,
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
                  and renewing its circuits.",
        rust_only: false,
        items: &[
            "Session::suspend",
            "Session::resume",
            "Session::network_changed",
            "Session::renew_circuits",
        ],
    },
    Group {
        id: "events",
        summary: "What a session reports as it runs: its progress, what blocks it, exposures, and \
                  its kept state.",
        rust_only: false,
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
        items: &["Error", "Error::*", "ErrorKind", "ErrorKind::*"],
    },
    Group {
        id: "gate",
        summary: "The one gate for anything that steps outside Tor: what it admits, refuses or \
                  reports, and the zones of addresses.",
        rust_only: false,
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
        items: &["net::TcpListener", "net::TcpListener::*"],
    },
    Group {
        id: "tcp_sockets",
        summary: "TCP sockets set up before they connect or listen.",
        rust_only: false,
        items: &["net::TcpSocket", "net::TcpSocket::*"],
    },
    Group {
        id: "udp",
        summary: "UDP sockets, on loopback and private addresses only, since Tor carries no \
                  datagrams.",
        rust_only: false,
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
        items: &["net::blocking", "net::blocking::*"],
    },
    Group {
        id: "names",
        summary: "Looking names up through Tor, and addresses back to names, with where each \
                  answer came from; the address book and the hosts file.",
        rust_only: false,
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
        summary: "Which circuits and exits a connection uses: isolation, shared and kept exits, \
                  exits by the ports they allow, and the IP version asked of an exit.",
        rust_only: false,
        items: &[
            "Net::isolated",
            "Net::sharing_exit",
            "Net::exit_allowing",
            "Net::keeping_exit",
            "Net::with_ip_version",
            "IpVersion",
            "IpVersion::*",
        ],
    },
    Group {
        id: "onion_services",
        summary: "Onion addresses of the application's own: keys made, read and written in C \
                  Tor's formats, listened on, published or held back, and kept.",
        rust_only: false,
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
        items: &[
            "onion::Defences",
            "onion::Defences::*",
            "onion::OnionKey::defences",
            "onion::OnionKey::with_defences",
        ],
    },
    Group {
        id: "onion_circuits",
        summary: "Telling the clients of an onion address apart by their circuits.",
        rust_only: false,
        items: &[
            "onion::Circuit",
            "onion::Circuit::*",
            "net::TcpStream::onion_circuit",
            "net::TcpListener::set_circuit_addresses",
            "net::TcpListener::circuit_addresses",
        ],
    },
    Group {
        id: "bridges",
        summary: "Bridges and pluggable transports, for networks that block Tor.",
        rust_only: false,
        items: &[
            "bridge",
            "bridge::Bridge",
            "bridge::Bridge::*",
            "bridge::BridgeError",
            "bridge::BridgeError::*",
            "bridge::Transport",
            "bridge::Transport::*",
            "bridge::TransportError",
            "bridge::TransportError::*",
            "Config::bridge",
            "Config::bridges",
            "Config::transport",
            "Config::transports",
        ],
    },
    Group {
        id: "relay_sockets",
        summary: "The sockets of Tor's own connections to its relays, which the application can \
                  set up, such as to keep them on one network interface.",
        rust_only: false,
        items: &[
            "Config::on_relay_socket",
            "bridge::Relay",
            "bridge::Relay::*",
        ],
    },
    Group {
        id: "local_sockets",
        summary: "What only connections outside Tor have: keepalive, binding to an interface, \
                  and Multipath TCP.",
        rust_only: false,
        items: &[
            "local",
            "local::Keepalive",
            "local::Keepalive::*",
            "local::set_keepalive_probes",
            "local::bind_to_interface",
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
        items: &[
            "private_network",
            "private_network::*",
            "Config::private_network",
        ],
    },
    Group {
        id: "rust_io",
        summary: "The async and blocking I/O traits and helpers of Rust's ecosystem, which a \
                  binding replaces with its language's own.",
        rust_only: true,
        items: &["io", "io::*"],
    },
    Group {
        id: "rust_runtime",
        summary: "Running async Rust: the runtime, its tasks, and the attribute macros.",
        rust_only: true,
        items: &["runtime", "runtime::*", "main", "test"],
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
    let mut items = read_items(&committed)?;
    for entries in items.values_mut() {
        entries.remove(system);
    }
    items.retain(|_, systems| !systems.is_empty());
    for entry in view(workspace, None)? {
        items.entry(entry).or_default().insert(system);
    }
    let written = document(&items)?;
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
         Put each new item in a group in xtask/src/interface.rs, then run \
         `cargo xtask interface --write`, which needs Docker.",
        shown.join("\n  ")
    ))
}

/// Writes the file from the items of every system.
fn write(workspace: &Path) -> Result<(), String> {
    let here = system(None)?;
    let mut items: BTreeMap<Entry, BTreeSet<&str>> = BTreeMap::new();
    for entry in view(workspace, None)? {
        items.entry(entry).or_default().insert(here);
    }
    for (system, entries) in crate::linux::interface_views(workspace)? {
        if system == here {
            continue;
        }
        let system = SYSTEMS
            .iter()
            .find(|known| **known == system)
            .ok_or_else(|| format!("a view of an unknown system, {system}"))?;
        for entry in parse_view(&entries)? {
            items.entry(entry).or_default().insert(system);
        }
    }
    let written = document(&items)?;
    fs::write(workspace.join(FILE), written).map_err(|error| format!("{FILE}: {error}"))?;
    eprintln!("==> wrote {FILE}, {} items", items.len());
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
                let from = reader
                    .path_of(target)
                    .or_else(|| reexport["source"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                if reexport["is_glob"] != true {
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
                let Item::Type { shape, methods, .. } = reader.type_entry(item, kind, &name) else {
                    continue;
                };
                add(out, &path, kind, &shape, false);
                for (method, signature) in methods {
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
                        add(out, &format!("{path}::{name}"), "variant", "", false);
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

/// Reads the items of the committed file, with the systems of each.
fn read_items(text: &str) -> Result<BTreeMap<Entry, BTreeSet<&'static str>>, String> {
    let doc = crate::json::parse(text.as_bytes()).map_err(|error| format!("{FILE}: {error}"))?;
    let mut out = BTreeMap::new();
    for item in doc["items"].as_array().into_iter().flatten() {
        let entry = Entry {
            path: item["path"].as_str().unwrap_or_default().to_owned(),
            kind: item["kind"].as_str().unwrap_or_default().to_owned(),
            signature: item["signature"].as_str().unwrap_or_default().to_owned(),
            takes_net: item["takes_net"] == true,
        };
        let systems: BTreeSet<&'static str> = item["systems"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|system| {
                SYSTEMS
                    .iter()
                    .copied()
                    .find(|known| system.as_str() == Some(*known))
            })
            .collect();
        out.insert(entry, systems);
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

/// Returns the group of each path, or the problems: a path in no group,
/// a path whose closest patterns are in two groups, and a pattern that
/// matches nothing. A path belongs to the group of the pattern that
/// matches it most closely, so a group can take one method of a type that
/// another group holds.
fn grouped<'a>(paths: &BTreeSet<&'a str>) -> Result<BTreeMap<&'a str, &'static str>, String> {
    let mut out = BTreeMap::new();
    let mut problems = Vec::new();
    for path in paths {
        let mut best: Option<usize> = None;
        let mut groups: Vec<&str> = Vec::new();
        for group in GROUPS {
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
    for group in GROUPS {
        for pattern in group.items {
            if !paths.iter().any(|path| matches(pattern, path)) {
                problems.push(format!("{}: {pattern} matches no item", group.id));
            }
        }
    }
    let mut ids = BTreeSet::new();
    for group in GROUPS {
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
fn document(items: &BTreeMap<Entry, BTreeSet<&str>>) -> Result<String, String> {
    let paths: BTreeSet<&str> = items.keys().map(|entry| entry.path.as_str()).collect();
    let groups = grouped(&paths)?;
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
    let shown: Vec<String> = GROUPS
        .iter()
        .map(|group| {
            format!(
                "    {{\"id\": {}, \"rust_only\": {}, \"summary\": {}}}",
                text(group.id),
                group.rust_only,
                text(group.summary)
            )
        })
        .collect();
    out.push_str(&shown.join(",\n"));
    out.push_str("\n  ],\n");
    out.push_str("  \"items\": [\n");
    let shown: Vec<String> = items
        .iter()
        .map(|(entry, systems)| {
            format!(
                "    {{\"path\": {}, \"group\": {}, \"kind\": {}, \"signature\": {}, \"takes_net\": {}, \"systems\": [{}]}}",
                text(&entry.path),
                text(groups.get(entry.path.as_str()).copied().unwrap_or("")),
                text(&entry.kind),
                text(&entry.signature),
                entry.takes_net,
                list(&mut systems.iter().copied())
            )
        })
        .collect();
    out.push_str(&shown.join(",\n"));
    out.push_str("\n  ]\n}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{grouped, matches, parse_view};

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
        let paths = BTreeSet::from([
            "net::TcpStream::connect",
            "net::TcpStream::onion_circuit",
            "net::tcp::ReadHalf",
        ]);
        let Err(problems) = grouped(&paths) else {
            panic!("the groups' other patterns match nothing here");
        };
        assert!(!problems.contains("net::TcpStream::onion_circuit is in more than one group"));
        assert!(!problems.contains("net::TcpStream::connect is in"));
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

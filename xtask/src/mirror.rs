//! Compares `underneath::net` with `tokio::net`, item by item, from the
//! rustdoc JSON of both crates.
//!
//! `cargo xtask mirror` builds the documentation of the crate and of the
//! tokio that `Cargo.lock` names, with the features the workspace's build
//! resolves, as JSON, with `RUSTC_BOOTSTRAP=1` and into `target/mirror`.
//! It then compares the two modules: which items exist at which paths and
//! of which kind, the public methods of each type with their signatures,
//! and the trait implementations of each type, its auto traits among
//! them, but for `Freeze`, which no stable code can name. Whether an item
//! is deprecated is compared too. A signature is compared with its
//! lifetimes left out, each type by the last segment of its path, generic
//! parameters by their bounds, and `Self` as the name of the type.
//! A `&Net` that a method of the crate's takes first, or right after
//! `&self`, is set aside and reported as a difference of its own, so each
//! place that takes the handle is reviewed.
//!
//! Every difference must be on the reviewed list below, with its reason,
//! and every difference on the list must still occur. The comparison is of
//! the items of the system it runs on: Unix items on Unix, named pipes on
//! Windows. The list holds what was reviewed on Unix. The differences of
//! the named pipes on Windows have not been reviewed, so `cargo xtask ci`
//! skips this step there, and says so, until they are.
//!
//! `net::blocking` is not compared here: it mirrors `std::net`, not
//! anything of tokio's, and is listed once as a module tokio lacks
//! ([`NOT_WALKED`]). The standard library's documentation is not available
//! as JSON, so `net::blocking` is held to `std::net` by the tests
//! `mirror_std` and `differential_std` alone.
//!
//! The list was reviewed against one tokio release and one Rust release,
//! which [`REVIEWED_TOKIO`] and [`REVIEWED_RUST`] record. `cargo xtask ci`
//! fails, without building any documentation, when the lock file or
//! `rust-toolchain.toml` names another (see [`reviewed_versions`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::json::Value;

/// The tokio release, major and minor, that the list was reviewed against.
pub(crate) const REVIEWED_TOKIO: &str = "1.55";

/// The Rust release, major and minor, that the list was reviewed against:
/// the release of the standard library that `net::blocking` mirrors, and of the
/// rustdoc whose JSON this module reads.
pub(crate) const REVIEWED_RUST: &str = "1.100";

/// Where a reviewed difference occurs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Systems {
    All,
    Unix,
}

impl Systems {
    fn here(self) -> bool {
        match self {
            Self::All => true,
            Self::Unix => cfg!(unix),
        }
    }
}

/// A difference between the two modules that was reviewed and is allowed,
/// in the form the comparison writes it, with the reason it is allowed.
struct Reviewed {
    difference: &'static str,
    systems: Systems,
    reason: &'static str,
}

/// Why a constructor takes the handle.
const HANDLE: &str = "it reaches the network or the machine, so it takes the session's handle";

/// Why a socket cannot be made from a standard library one by conversion.
const FROM_STD: &str = "a conversion cannot take the session's handle, which the gate needs to \
                        check the socket; from_std(net, ...) takes its place";

/// Why a listener on an onion address can report its clients' circuits.
const CIRCUITS: &str = "a client of an onion address is anonymous and has no address; code that \
                        keys on the peer address may ask for its circuit's in its place";

/// Why a stream can be returned before its connection is confirmed.
const EARLY: &str = "a connection through Tor takes a round trip through its circuit to confirm, \
                     which a client that speaks first need not wait for; no system socket gives \
                     a stream before it is connected";

/// Why a stream or listener gives out no descriptor.
const NO_FD: &str = "a stream or listener through Tor has no descriptor of its own, so neither \
                     type can give one out";

/// Why a socket cannot be made from a raw descriptor.
const NO_RAW_FD: &str = "a socket made from a raw descriptor would skip the gate; from_std(net, \
                         ...) takes its place";

/// The modules under `net` that mirror something other than `tokio::net`,
/// listed as modules and not walked into.
const NOT_WALKED: &[&str] = &["blocking"];

const REVIEWED: &[Reviewed] = &[
    // The module that mirrors `std::net`.
    Reviewed {
        difference: "blocking: only in underneath, module",
        systems: Systems::All,
        reason: "the blocking form of the module, which mirrors std::net and is held to it \
                 by the tests mirror_std and differential_std",
    },
    // The forced gaps.
    Reviewed {
        difference: "TcpListener: impl AsFd for TcpListener only in tokio",
        systems: Systems::Unix,
        reason: NO_FD,
    },
    Reviewed {
        difference: "TcpListener: impl AsRawFd for TcpListener only in tokio",
        systems: Systems::Unix,
        reason: NO_FD,
    },
    Reviewed {
        difference: "TcpStream: impl AsFd for TcpStream only in tokio",
        systems: Systems::Unix,
        reason: NO_FD,
    },
    Reviewed {
        difference: "TcpStream: impl AsRawFd for TcpStream only in tokio",
        systems: Systems::Unix,
        reason: NO_FD,
    },
    Reviewed {
        difference: "TcpSocket: impl FromRawFd for TcpSocket only in tokio",
        systems: Systems::Unix,
        reason: NO_RAW_FD,
    },
    Reviewed {
        difference: "UnixSocket: impl FromRawFd for UnixSocket only in tokio",
        systems: Systems::Unix,
        reason: NO_RAW_FD,
    },
    Reviewed {
        difference: "TcpListener: impl TryFrom<TcpListener> for TcpListener { type Error = Error } only in tokio",
        systems: Systems::All,
        reason: FROM_STD,
    },
    Reviewed {
        difference: "TcpStream: impl TryFrom<TcpStream> for TcpStream { type Error = Error } only in tokio",
        systems: Systems::All,
        reason: FROM_STD,
    },
    Reviewed {
        difference: "UdpSocket: impl TryFrom<UdpSocket> for UdpSocket { type Error = Error } only in tokio",
        systems: Systems::All,
        reason: FROM_STD,
    },
    Reviewed {
        difference: "UnixListener: impl TryFrom<UnixListener> for UnixListener { type Error = Error } only in tokio",
        systems: Systems::Unix,
        reason: FROM_STD,
    },
    Reviewed {
        difference: "UnixStream: impl TryFrom<UnixStream> for UnixStream { type Error = Error } only in tokio",
        systems: Systems::Unix,
        reason: FROM_STD,
    },
    // The additions.
    Reviewed {
        difference: "TcpListener::onion_addr: only in underneath, fn(&self) -> Result<OnionAddr>",
        systems: Systems::All,
        reason: "a listener on an onion address says which address it is, which no local \
                 address can",
    },
    Reviewed {
        difference: "TcpListener::reachable: only in underneath, async fn(&self) -> Result<()>",
        systems: Systems::All,
        reason: "a listener on an onion address waits until clients can reach it",
    },
    Reviewed {
        difference: "TcpListener::set_circuit_addresses: only in underneath, fn(&self, bool) -> ()",
        systems: Systems::All,
        reason: CIRCUITS,
    },
    Reviewed {
        difference: "TcpListener::circuit_addresses: only in underneath, fn(&self) -> bool",
        systems: Systems::All,
        reason: CIRCUITS,
    },
    Reviewed {
        difference: "TcpStream::onion_circuit: only in underneath, fn(&self) -> Option<Circuit>",
        systems: Systems::All,
        reason: "a stream accepted on an onion address has its client's circuit in place of \
                 a peer address, which no system socket has",
    },
    Reviewed {
        difference: "TcpStream::connect_beside: only in underneath, async fn(&self, SocketAddr) \
                     -> Result<TcpStream>",
        systems: Systems::All,
        reason: "a stream through Tor leaves through an exit relay, and a protocol such as \
                 FTP needs a second connection from the same address; no system socket has \
                 an exit to share",
    },
    Reviewed {
        difference: "TcpStream::connect_early: only in underneath, async fn(impl ToSocketAddrs) \
                     -> Result<TcpStream>",
        systems: Systems::All,
        reason: EARLY,
    },
    Reviewed {
        difference: "TcpStream::connected: only in underneath, async fn(&self) -> Result<()>",
        systems: Systems::All,
        reason: EARLY,
    },
    // A type tokio documents as hidden.
    Reviewed {
        difference: "UnixDatagram: not compared, missing from tokio's documentation",
        systems: Systems::Unix,
        reason: "tokio defines it in a hidden module, which rustdoc leaves out; the tests \
                 mirror_tokio and differential_tokio cover it",
    },
    // The places that take the handle.
    Reviewed {
        difference: "lookup_host: takes &Net first",
        systems: Systems::All,
        reason: "a lookup goes through Tor, or to the names the session knows",
    },
    Reviewed {
        difference: "TcpListener::bind: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "TcpListener::from_std: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "TcpSocket::from_std_stream: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "TcpSocket::new_v4: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "TcpSocket::new_v6: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "TcpStream::connect: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "TcpStream::from_std: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UdpSocket::bind: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UdpSocket::from_std: takes &Net first",
        systems: Systems::All,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixListener::bind: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixListener::bind_addr: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixListener::from_std: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixSocket::new_datagram: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixSocket::new_stream: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixStream::connect: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixStream::connect_addr: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "UnixStream::from_std: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "unix::pipe::OpenOptions::open_receiver: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
    Reviewed {
        difference: "unix::pipe::OpenOptions::open_sender: takes &Net first",
        systems: Systems::Unix,
        reason: HANDLE,
    },
];

/// Runs `cargo xtask mirror`: builds both crates' documentation, compares
/// the modules, and fails on any difference not on the reviewed list or
/// any reviewed difference that no longer occurs.
pub(crate) fn run(workspace: &Path) -> Result<(), String> {
    let lock = fs::read_to_string(workspace.join("Cargo.lock"))
        .map_err(|error| format!("Cargo.lock: {error}"))?;
    let tokio = locked_version(&lock, "tokio")?;
    let ours = documentation(workspace, "underneath", "underneath")?;
    let theirs = documentation(workspace, &format!("tokio@{tokio}"), "tokio")?;
    let ours = Module::read(&ours, "net", "underneath")?;
    let theirs = Module::read(&theirs, "net", "tokio")?;
    let found = differences(&ours, &theirs);
    let expected: BTreeSet<&str> = REVIEWED
        .iter()
        .filter(|reviewed| reviewed.systems.here())
        .map(|reviewed| reviewed.difference)
        .collect();
    let mut problems = Vec::new();
    for difference in &found {
        if !expected.contains(difference.as_str()) {
            problems.push(format!("not reviewed: {difference}"));
        }
    }
    for difference in &expected {
        if !found.contains(*difference) {
            problems.push(format!("reviewed, and no longer found: {difference}"));
        }
    }
    eprintln!(
        "==> underneath::net against tokio::net {tokio}: {} differences, {} items compared",
        found.len(),
        theirs.items.len()
    );
    if problems.is_empty() {
        for reviewed in REVIEWED.iter().filter(|reviewed| reviewed.systems.here()) {
            eprintln!(
                "    {}\n      reviewed: {}",
                reviewed.difference, reviewed.reason
            );
        }
        return reviewed_versions(workspace);
    }
    Err(format!(
        "underneath::net differs from tokio::net {tokio}:\n  {}\n\
         Make the crate match where the mirror rule asks it to. Otherwise review the \
         difference, and add it to the list in xtask/src/mirror.rs with its reason; remove a \
         difference from the list once it no longer occurs.",
        problems.join("\n  ")
    ))
}

/// Fails when the lock file's tokio or `rust-toolchain.toml`'s Rust is of a
/// release other than the one the mirror was reviewed against. Builds
/// nothing.
pub(crate) fn reviewed_versions(workspace: &Path) -> Result<(), String> {
    let lock = fs::read_to_string(workspace.join("Cargo.lock"))
        .map_err(|error| format!("Cargo.lock: {error}"))?;
    let toolchain = fs::read_to_string(workspace.join("rust-toolchain.toml"))
        .map_err(|error| format!("rust-toolchain.toml: {error}"))?;
    let tokio = minor(&locked_version(&lock, "tokio")?).to_owned();
    let rust = toolchain
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("channel = \"")?
                .strip_suffix('"')
                .map(|channel| minor(channel).to_owned())
        })
        .ok_or_else(|| "rust-toolchain.toml names no channel".to_owned())?;
    let mut problems = Vec::new();
    if tokio != REVIEWED_TOKIO {
        problems.push(format!(
            "Cargo.lock has tokio {tokio}, and the mirror was reviewed against tokio \
             {REVIEWED_TOKIO}"
        ));
    }
    if rust != REVIEWED_RUST {
        problems.push(format!(
            "rust-toolchain.toml has Rust {rust}, and the mirror was reviewed against Rust \
             {REVIEWED_RUST}"
        ));
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{}.\nRun `cargo xtask mirror` and review the differences it finds; extend the tests \
         mirror_tokio, mirror_std, differential_tokio and differential_std to cover anything \
         new in tokio::net or std::net; then set REVIEWED_TOKIO and REVIEWED_RUST in \
         xtask/src/mirror.rs.",
        problems.join(";\n")
    ))
}

/// Returns the major and minor part of a version.
fn minor(version: &str) -> &str {
    match version.match_indices('.').nth(1) {
        Some((end, _)) => &version[..end],
        None => version,
    }
}

/// Returns the version of `name` in the lock file `lock`, which must hold
/// exactly one.
fn locked_version(lock: &str, name: &str) -> Result<String, String> {
    let mut found = Vec::new();
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == format!("name = \"{name}\"")
            && let Some(version) = lines
                .next()
                .and_then(|next| next.strip_prefix("version = \""))
                .and_then(|rest| rest.strip_suffix('"'))
        {
            found.push(version.to_owned());
        }
    }
    match found.as_slice() {
        [version] => Ok(version.clone()),
        [] => Err(format!("Cargo.lock has no {name}")),
        _ => Err(format!("Cargo.lock has more than one {name}: {found:?}")),
    }
}

/// Builds the rustdoc JSON of `package`'s library and returns it parsed.
fn documentation(workspace: &Path, package: &str, file: &str) -> Result<Value, String> {
    let target = workspace.join("target").join("mirror");
    crate::run(
        crate::cargo()
            .args(["rustdoc", "--package", package, "--lib", "--locked", "--"])
            .args(["-Z", "unstable-options", "--output-format", "json"])
            .env("RUSTC_BOOTSTRAP", "1")
            .env("CARGO_TARGET_DIR", &target)
            .env_remove("RUSTDOCFLAGS"),
    )?;
    let path = target.join("doc").join(format!("{file}.json"));
    let text = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    crate::json::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
}

/// What one module path holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Module,
    /// A struct, enum or union: its kind and fields, its methods by name,
    /// and its trait implementations.
    Type {
        shape: String,
        methods: BTreeMap<String, Signature>,
        traits: BTreeSet<String>,
    },
    Function(Signature),
    Trait(BTreeMap<String, Signature>),
    /// Another kind of item, as written.
    Other(String),
    /// A re-export of another crate's item, by its full path.
    Reexport(String),
    /// A re-export of an item the documentation leaves out.
    Missing,
}

/// A function's signature, written out, and whether it takes the handle
/// first.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Signature {
    pub(crate) written: String,
    pub(crate) takes_net: bool,
}

/// The items of a module and its submodules, by their path relative to it,
/// and the full path each was defined at, where it is known.
struct Module {
    items: BTreeMap<String, Item>,
    defined: BTreeMap<String, String>,
}

impl Module {
    /// Reads the module at `path` under the root of `doc`, the JSON of the
    /// crate `name`.
    fn read(doc: &Value, path: &str, name: &str) -> Result<Self, String> {
        let reader = Reader { doc };
        let mut current = doc["root"].clone();
        for segment in path.split("::") {
            current = reader
                .children(&current)
                .into_iter()
                .find_map(|(child, item)| {
                    (child == segment && item["inner"].get("module").is_some())
                        .then(|| item["id"].clone())
                })
                .ok_or_else(|| format!("{name} has no module {path}"))?;
        }
        let mut module = Self {
            items: BTreeMap::new(),
            defined: BTreeMap::new(),
        };
        let mut seen = BTreeSet::new();
        reader.walk(&current, "", &mut seen, &mut module);
        Ok(module)
    }
}

/// Reads items out of one crate's JSON.
pub(crate) struct Reader<'a> {
    pub(crate) doc: &'a Value,
}

impl Reader<'_> {
    pub(crate) fn item(&self, id: &Value) -> Option<&Value> {
        let key = match id {
            Value::Number(number) => number.to_string(),
            Value::String(text) => text.clone(),
            _ => return None,
        };
        self.doc["index"].get(&key)
    }

    pub(crate) fn path_of(&self, id: &Value) -> Option<String> {
        let key = match id {
            Value::Number(number) => number.to_string(),
            Value::String(text) => text.clone(),
            _ => return None,
        };
        let summary = self.doc["paths"].get(&key)?;
        let segments: Vec<&str> = summary["path"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        Some(segments.join("::"))
    }

    /// Returns the named items directly in the module `id`, re-exports
    /// resolved where the documentation has their target.
    pub(crate) fn children(&self, id: &Value) -> Vec<(String, &Value)> {
        let Some(module) = self.item(id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for child in module["inner"]["module"]["items"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(item) = self.item(child) else {
                continue;
            };
            if let Some(name) = item["name"].as_str() {
                out.push((name.to_owned(), item));
            } else if let Some(name) = item["inner"]["use"]["name"].as_str() {
                out.push((name.to_owned(), item));
            }
        }
        out
    }

    fn walk(
        &self,
        module: &Value,
        prefix: &str,
        seen: &mut BTreeSet<String>,
        module_items: &mut Module,
    ) {
        if !seen.insert(module.to_string()) {
            return;
        }
        for (name, item) in self.children(module) {
            let mut item = item;
            if let Some(reexport) = item["inner"].get("use") {
                let target = &reexport["id"];
                let Some(found) = self.item(target) else {
                    let shown = self.path_of(target).map_or(Item::Missing, Item::Reexport);
                    module_items.items.insert(format!("{prefix}{name}"), shown);
                    continue;
                };
                if reexport["is_glob"] == true {
                    if found["inner"].get("module").is_some() {
                        self.walk(target, prefix, seen, module_items);
                    }
                    continue;
                }
                item = found;
            } else if item["visibility"] != "public" {
                continue;
            }
            let path = format!("{prefix}{name}");
            let inner = &item["inner"];
            let kind = inner
                .as_object()
                .and_then(|inner| inner.keys().next())
                .map_or("", String::as_str);
            let entry = match kind {
                "module" => {
                    if !NOT_WALKED.contains(&path.as_str()) {
                        self.walk(&item["id"], &format!("{path}::"), seen, module_items);
                    }
                    Item::Module
                }
                "struct" | "enum" | "union" => self.type_entry(item, kind, &name),
                "function" => Item::Function(signature(item, None)),
                "trait" => Item::Trait(
                    inner["trait"]["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|id| self.item(id))
                        .filter(|method| method["inner"].get("function").is_some())
                        .map(|method| {
                            let name = method["name"].as_str().unwrap_or("?").to_owned();
                            (name, signature(method, None))
                        })
                        .collect(),
                ),
                "type_alias" => Item::Other(format!(
                    "type = {}",
                    Types { own: None }.render(&inner["type_alias"]["type"])
                )),
                other => Item::Other(other.to_owned()),
            };
            if let Some(defined) = self.path_of(&item["id"]) {
                module_items.defined.insert(path.clone(), defined);
            }
            module_items.items.insert(path, entry);
        }
    }

    pub(crate) fn type_entry(&self, item: &Value, kind: &str, name: &str) -> Item {
        let inner = &item["inner"][kind];
        let types = Types { own: Some(name) };
        let shape = match kind {
            "struct" => match &inner["kind"] {
                Value::String(unit) => format!("struct, {unit}"),
                Value::Object(shape) if shape.contains_key("tuple") => {
                    let fields: Vec<String> = shape["tuple"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|field| {
                            self.item(field).map_or_else(
                                || "_".to_owned(),
                                |field| types.render(&field["inner"]["struct_field"]),
                            )
                        })
                        .collect();
                    format!("struct ({})", fields.join(", "))
                }
                Value::Object(shape) => {
                    let fields: Vec<String> = shape["plain"]["fields"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|field| self.item(field))
                        .map(|field| {
                            format!(
                                "{}: {}",
                                field["name"].as_str().unwrap_or("?"),
                                types.render(&field["inner"]["struct_field"])
                            )
                        })
                        .collect();
                    format!("struct {{{}}}", fields.join(", "))
                }
                _ => "struct".to_owned(),
            },
            other => other.to_owned(),
        };
        let mut methods = BTreeMap::new();
        let mut traits = BTreeSet::new();
        for id in inner["impls"].as_array().into_iter().flatten() {
            let Some(implementation) = self.item(id) else {
                continue;
            };
            let implementation = &implementation["inner"]["impl"];
            if !implementation["blanket_impl"].is_null() || !is_for(&implementation["for"], item) {
                continue;
            }
            if implementation["trait"].is_null() {
                for id in implementation["items"].as_array().into_iter().flatten() {
                    let Some(method) = self.item(id) else {
                        continue;
                    };
                    if method["visibility"] == "public" && method["inner"].get("function").is_some()
                    {
                        let name = method["name"].as_str().unwrap_or("?").to_owned();
                        methods.insert(name, signature(method, Some(name_of(item))));
                    }
                }
                continue;
            }
            // Freeze is the compiler's own, and no stable code can name it.
            if implementation["trait"]["path"] == "Freeze" {
                continue;
            }
            let mut written = format!(
                "impl {}{} for {}",
                if implementation["is_negative"] == true {
                    "!"
                } else {
                    ""
                },
                types.path(&implementation["trait"]),
                types.render(&implementation["for"])
            );
            let associated: Vec<String> = implementation["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| self.item(id))
                .filter_map(|assoc| {
                    let value = assoc["inner"].get("assoc_type")?;
                    Some(format!(
                        "type {} = {}",
                        assoc["name"].as_str().unwrap_or("?"),
                        types.render(&value["type"])
                    ))
                })
                .collect();
            if !associated.is_empty() {
                written.push_str(&format!(" {{ {} }}", associated.join("; ")));
            }
            traits.insert(written);
        }
        Item::Type {
            shape,
            methods,
            traits,
        }
    }
}

/// Writes out the signature of the function `item`, a method of the
/// type `own` if one is given.
pub(crate) fn signature(item: &Value, own: Option<&str>) -> Signature {
    let function = &item["inner"]["function"];
    let types = Types { own };
    let bounds = types.generic_bounds(&function["generics"]);
    let mut inputs: Vec<String> = Vec::new();
    for input in function["sig"]["inputs"].as_array().into_iter().flatten() {
        let name = input[0].as_str().unwrap_or("");
        let mut written = types.render(&input[1]);
        if let Some(bound) = bounds.get(&written) {
            written.clone_from(bound);
        }
        if name == "self" {
            written = match (Types { own: None }).render(&input[1]).as_str() {
                "Self" => "self".to_owned(),
                "&Self" => "&self".to_owned(),
                "&mut Self" => "&mut self".to_owned(),
                other => format!("self: {other}"),
            };
        }
        inputs.push(written);
    }
    let first = usize::from(inputs.first().is_some_and(|input| input.ends_with("self")));
    let takes_net = inputs.get(first).is_some_and(|input| input == "&Net");
    if takes_net {
        inputs.remove(first);
    }
    let mut output = if function["sig"]["output"].is_null() {
        "()".to_owned()
    } else {
        types.render(&function["sig"]["output"])
    };
    if let Some(bound) = bounds.get(&output) {
        output.clone_from(bound);
    }
    let header = &function["header"];
    let mut written = String::new();
    if !item["deprecation"].is_null() {
        written.push_str("#[deprecated] ");
    }
    for (flag, word) in [
        ("is_const", "const "),
        ("is_async", "async "),
        ("is_unsafe", "unsafe "),
    ] {
        if header[flag] == true {
            written.push_str(word);
        }
    }
    written.push_str(&format!("fn({}) -> {output}", inputs.join(", ")));
    Signature { written, takes_net }
}

/// Returns whether `ty`, the type an implementation is for, is `item` or a
/// reference to it. rustdoc also lists, with a type, the implementations
/// that name it only as an argument of the trait.
fn is_for(ty: &Value, item: &Value) -> bool {
    match ty.get("borrowed_ref") {
        Some(reference) => is_for(&reference["type"], item),
        None => ty["resolved_path"]["id"] == item["id"],
    }
}

/// Returns the name of an item, or `?`.
fn name_of(item: &Value) -> &str {
    item["name"].as_str().unwrap_or("?")
}

/// Writes types out in the form the comparison uses.
pub(crate) struct Types<'a> {
    /// The type whose items are written, which `Self` stands for.
    pub(crate) own: Option<&'a str>,
}

impl Types<'_> {
    pub(crate) fn render(&self, ty: &Value) -> String {
        let Some((kind, value)) = ty.as_object().and_then(|object| object.iter().next()) else {
            return "()".to_owned();
        };
        match kind.as_str() {
            "resolved_path" => self.path(value),
            "generic" => {
                let name = value.as_str().unwrap_or("?");
                match (name, self.own) {
                    ("Self", Some(own)) => own.to_owned(),
                    _ => name.to_owned(),
                }
            }
            "primitive" => value.as_str().unwrap_or("?").to_owned(),
            "borrowed_ref" => format!(
                "&{}{}",
                if value["is_mutable"] == true {
                    "mut "
                } else {
                    ""
                },
                self.render(&value["type"])
            ),
            "raw_pointer" => format!(
                "*{}{}",
                if value["is_mutable"] == true {
                    "mut "
                } else {
                    "const "
                },
                self.render(&value["type"])
            ),
            "tuple" => {
                let parts: Vec<String> = value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|part| self.render(part))
                    .collect();
                format!("({})", parts.join(", "))
            }
            "slice" => format!("[{}]", self.render(value)),
            "array" => format!(
                "[{}; {}]",
                self.render(&value["type"]),
                value["len"].as_str().unwrap_or("?")
            ),
            "impl_trait" => format!("impl {}", self.bounds(value)),
            "dyn_trait" => {
                let traits: Vec<String> = value["traits"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|bound| self.path(&bound["trait"]))
                    .collect();
                format!("dyn {}", traits.join(" + "))
            }
            // With no trait, the path is an associated type of the type
            // itself, as in `Self::Iter`.
            "qualified_path" if value["trait"].is_null() => format!(
                "{}::{}",
                self.render(&value["self_type"]),
                value["name"].as_str().unwrap_or("?")
            ),
            "qualified_path" => format!(
                "<{} as {}>::{}",
                self.render(&value["self_type"]),
                self.path(&value["trait"]),
                value["name"].as_str().unwrap_or("?")
            ),
            "function_pointer" => "fn pointer".to_owned(),
            other => other.to_owned(),
        }
    }

    /// Writes a path by its last segment, with its generic arguments.
    fn path(&self, path: &Value) -> String {
        let full = path["path"].as_str().unwrap_or("?");
        let last = full.rsplit("::").next().unwrap_or(full);
        let last = match (last, self.own) {
            ("Self", Some(own)) => own,
            _ => last,
        };
        format!("{last}{}", self.arguments(&path["args"]))
    }

    fn arguments(&self, args: &Value) -> String {
        if let Some(angled) = args.get("angle_bracketed") {
            let mut parts: Vec<String> = angled["args"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|arg| arg.get("type").map(|ty| self.render(ty)))
                .collect();
            for constraint in angled["constraints"].as_array().into_iter().flatten() {
                let name = constraint["name"].as_str().unwrap_or("?");
                if let Some(ty) = constraint["binding"]["equality"].get("type") {
                    parts.push(format!("{name} = {}", self.render(ty)));
                } else if let Some(bounds) = constraint["binding"].get("constraint") {
                    parts.push(format!("{name}: {}", self.bounds(bounds)));
                }
            }
            if parts.is_empty() {
                String::new()
            } else {
                format!("<{}>", parts.join(", "))
            }
        } else if let Some(parenthesized) = args.get("parenthesized") {
            let inputs: Vec<String> = parenthesized["inputs"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|input| self.render(input))
                .collect();
            let output = if parenthesized["output"].is_null() {
                String::new()
            } else {
                format!(" -> {}", self.render(&parenthesized["output"]))
            };
            format!("({}){output}", inputs.join(", "))
        } else {
            String::new()
        }
    }

    /// Writes trait bounds, sorted, without lifetimes.
    fn bounds(&self, bounds: &Value) -> String {
        let mut written: Vec<String> = bounds
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|bound| {
                let bound = bound.get("trait_bound")?;
                let modifier = if bound["modifier"] == "maybe" {
                    "?"
                } else {
                    ""
                };
                Some(format!("{modifier}{}", self.path(&bound["trait"])))
            })
            .collect();
        written.sort();
        written.join(" + ")
    }

    /// Returns each named type parameter of `generics` with its bounds,
    /// written as `impl ...`, so that `T: Trait` and `impl Trait` compare
    /// equal.
    fn generic_bounds(&self, generics: &Value) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for param in generics["params"].as_array().into_iter().flatten() {
            if let Some(ty) = param["kind"].get("type") {
                let name = param["name"].as_str().unwrap_or("?").to_owned();
                out.insert(name, format!("impl {}", self.bounds(&ty["bounds"])));
            }
        }
        for predicate in generics["where_predicates"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(bound) = predicate.get("bound_predicate") {
                let name = self.render(&bound["type"]);
                let more = self.bounds(&bound["bounds"]);
                let entry = out.entry(name).or_insert_with(|| "impl ".to_owned());
                if entry.len() > "impl ".len() {
                    entry.push_str(" + ");
                }
                entry.push_str(&more);
            }
        }
        out
    }
}

/// Returns every difference between `ours`, the crate's module, and
/// `theirs`, tokio's, in the form the reviewed list holds.
fn differences(ours: &Module, theirs: &Module) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let theirs_defined = &theirs.defined;
    for (path, item) in &ours.items {
        if !theirs.items.contains_key(path) {
            out.insert(format!("{path}: only in underneath, {}", kind(item)));
        }
    }
    for (path, theirs) in &theirs.items {
        let Some(ours) = ours.items.get(path) else {
            out.insert(format!("{path}: only in tokio, {}", kind(theirs)));
            continue;
        };
        // The crate gives tokio's own item at the same path.
        if let (Item::Reexport(full), Some(defined)) = (ours, theirs_defined.get(path))
            && full == defined
        {
            continue;
        }
        if *theirs == Item::Missing || *ours == Item::Missing {
            out.insert(format!(
                "{path}: not compared, missing from {} documentation",
                if *theirs == Item::Missing {
                    "tokio's"
                } else {
                    "the crate's"
                }
            ));
            continue;
        }
        match (ours, theirs) {
            (
                Item::Type {
                    shape: our_shape,
                    methods: our_methods,
                    traits: our_traits,
                },
                Item::Type {
                    shape,
                    methods,
                    traits,
                },
            ) => {
                if our_shape != shape {
                    out.insert(format!("{path}: underneath {our_shape} | tokio {shape}"));
                }
                compare_functions(path, our_methods, methods, &mut out);
                for written in our_traits.difference(traits) {
                    out.insert(format!("{path}: {written} only in underneath"));
                }
                for written in traits.difference(our_traits) {
                    out.insert(format!("{path}: {written} only in tokio"));
                }
            }
            (Item::Trait(our_methods), Item::Trait(methods)) => {
                compare_functions(path, our_methods, methods, &mut out);
            }
            (Item::Function(our_signature), Item::Function(signature)) => {
                compare_signature(path, our_signature, signature, &mut out);
            }
            (ours, theirs) if ours == theirs => {}
            (ours, theirs) => {
                out.insert(format!(
                    "{path}: underneath {} | tokio {}",
                    kind(ours),
                    kind(theirs)
                ));
            }
        }
    }
    out
}

fn compare_functions(
    path: &str,
    ours: &BTreeMap<String, Signature>,
    theirs: &BTreeMap<String, Signature>,
    out: &mut BTreeSet<String>,
) {
    for (name, signature) in ours {
        match theirs.get(name) {
            None => {
                out.insert(format!(
                    "{path}::{name}: only in underneath, {}",
                    signature.written
                ));
            }
            Some(theirs) => compare_signature(&format!("{path}::{name}"), signature, theirs, out),
        }
    }
    for (name, signature) in theirs {
        if !ours.contains_key(name) {
            out.insert(format!(
                "{path}::{name}: only in tokio, {}",
                signature.written
            ));
        }
    }
}

fn compare_signature(path: &str, ours: &Signature, theirs: &Signature, out: &mut BTreeSet<String>) {
    if ours.takes_net {
        out.insert(format!("{path}: takes &Net first"));
    }
    if ours.written != theirs.written {
        out.insert(format!(
            "{path}: underneath {} | tokio {}",
            ours.written, theirs.written
        ));
    }
}

/// Writes what kind of item `item` is, for a difference of kind.
fn kind(item: &Item) -> String {
    match item {
        Item::Module => "module".to_owned(),
        Item::Type { shape, .. } => shape.clone(),
        Item::Function(signature) => signature.written.clone(),
        Item::Trait(_) => "trait".to_owned(),
        Item::Other(written) => written.clone(),
        Item::Reexport(path) => format!("re-export of {path}"),
        Item::Missing => "missing from the documentation".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_is_compared_by_its_major_and_minor_parts() {
        assert_eq!(minor("1.54.1"), "1.54");
        assert_eq!(minor("1.100.0"), "1.100");
        assert_eq!(minor("1.100"), "1.100");
        let lock = "[[package]]\nname = \"tokio\"\nversion = \"1.54.1\"\n\n\
                    [[package]]\nname = \"tokio-util\"\nversion = \"0.7.0\"\n";
        assert_eq!(locked_version(lock, "tokio").as_deref(), Ok("1.54.1"));
        assert!(locked_version(lock, "mio").is_err());
    }

    #[test]
    fn the_handle_is_set_aside_first_or_after_self() {
        let net = r#"{"borrowed_ref": {"is_mutable": false, "type":
            {"resolved_path": {"path": "Net", "args": null}}}}"#;
        let path = r#"{"impl_trait": [{"trait_bound": {"modifier": "none", "trait":
            {"path": "AsRef", "args": {"angle_bracketed": {"args":
                [{"type": {"resolved_path": {"path": "std::path::Path", "args": null}}}],
                "constraints": []}}}}}]}"#;
        let this = r#"{"borrowed_ref": {"is_mutable": false, "type": {"generic": "Self"}}}"#;
        let output = r#"{"resolved_path": {"path": "io::Result", "args": {"angle_bracketed":
            {"args": [{"type": {"generic": "Self"}}], "constraints": []}}}}"#;
        let method = |inputs: &str| {
            let text = format!(
                r#"{{"name": "open", "deprecation": null, "inner": {{"function": {{
                    "sig": {{"inputs": {inputs}, "output": {output}}},
                    "generics": {{"params": [], "where_predicates": []}},
                    "header": {{"is_async": false, "is_const": false, "is_unsafe": false}}}}}}}}"#
            );
            crate::json::parse(text.as_bytes()).unwrap()
        };
        let ours = signature(
            &method(&format!(
                r#"[["self", {this}], ["net", {net}], ["path", {path}]]"#
            )),
            Some("Pipe"),
        );
        let theirs = signature(
            &method(&format!(r#"[["self", {this}], ["path", {path}]]"#)),
            Some("Pipe"),
        );
        assert!(ours.takes_net);
        assert!(!theirs.takes_net);
        assert_eq!(ours.written, theirs.written);
        assert_eq!(
            theirs.written,
            "fn(&self, impl AsRef<Path>) -> Result<Pipe>"
        );
    }

    #[test]
    fn every_difference_is_written_once_and_the_same_item_is_none() {
        let signature = |written: &str, takes_net| Signature {
            written: written.to_owned(),
            takes_net,
        };
        let ours = Module {
            defined: BTreeMap::new(),
            items: BTreeMap::from([
                (
                    "Socket".to_owned(),
                    Item::Type {
                        shape: "struct, unit".to_owned(),
                        methods: BTreeMap::from([
                            ("bind".to_owned(), signature("fn() -> Socket", true)),
                            ("extra".to_owned(), signature("fn(&self)", false)),
                        ]),
                        traits: BTreeSet::from(["impl Debug for Socket".to_owned()]),
                    },
                ),
                (
                    "unix::SocketAddr".to_owned(),
                    Item::Reexport("tokio::net::unix::socketaddr::SocketAddr".to_owned()),
                ),
            ]),
        };
        let theirs = Module {
            defined: BTreeMap::from([(
                "unix::SocketAddr".to_owned(),
                "tokio::net::unix::socketaddr::SocketAddr".to_owned(),
            )]),
            items: BTreeMap::from([
                (
                    "Socket".to_owned(),
                    Item::Type {
                        shape: "struct, unit".to_owned(),
                        methods: BTreeMap::from([(
                            "bind".to_owned(),
                            signature("fn() -> Socket", false),
                        )]),
                        traits: BTreeSet::from([
                            "impl Debug for Socket".to_owned(),
                            "impl AsFd for Socket".to_owned(),
                        ]),
                    },
                ),
                (
                    "unix::SocketAddr".to_owned(),
                    Item::Type {
                        shape: "struct".to_owned(),
                        methods: BTreeMap::new(),
                        traits: BTreeSet::new(),
                    },
                ),
                ("Hidden".to_owned(), Item::Missing),
            ]),
        };
        let found: Vec<String> = differences(&ours, &theirs).into_iter().collect();
        assert_eq!(
            found,
            [
                "Hidden: only in tokio, missing from the documentation",
                "Socket: impl AsFd for Socket only in tokio",
                "Socket::bind: takes &Net first",
                "Socket::extra: only in underneath, fn(&self)",
            ]
        );
    }
}

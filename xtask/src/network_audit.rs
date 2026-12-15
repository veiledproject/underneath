//! Checks which dependencies contain network or name-resolution calls.
//!
//! The scan reads the Rust source of every crate Underneath is built from,
//! for every target platform and with all of the crate's optional features
//! on, and records how many times each call in [`CALLS`], [`PROGRAMS`] and
//! [`METRICS`] is made in each file of each crate. The result must equal
//! the reviewed list in `xtask/network-surface.txt`. A crate that gains or
//! loses a call site, or appears for the first time, fails the audit until
//! someone who has read the code updates the list.
//!
//! The calls are those that connect, resolve, listen or send, including on
//! Unix sockets; reads of the environment's and the system's proxy
//! settings, which Underneath never honours; reads of the file TLS
//! libraries log session keys to; and, listed separately, calls that run
//! another program, and the macros that record a value for the `metrics`
//! crate, which an application's recorder would receive.
//!
//! The scan matches text. It skips comment lines and the `tests`, `benches`
//! and `examples` folders, and it cannot see into C code or macro
//! expansions. A system call is found only by the spellings in [`CALLS`],
//! not when it is made under another alias or by its number.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::Value;

/// Calls that open a connection or resolve a name.
const CALLS: &[&str] = &[
    "to_socket_addrs",
    "socket_addrs",
    "lookup_host",
    "getaddrinfo",
    "gethostbyname",
    "res_query",
    "res_nquery",
    "res_search",
    "getnameinfo",
    "UdpSocket::connect",
    "TcpStream::connect",
    "TcpSocket::connect",
    "UdpSocket::bind",
    "connect_timeout",
    "libc::connect",
    // The system call as the crates that make it spell it: inside their
    // own macro, or through their alias for libc.
    "syscall!(connect(",
    "c::connect(",
    "send_to",
    ".connect(",
    // Unix sockets, which reach whatever process listens on them.
    "UnixStream::connect",
    "UnixSocket::connect",
    "connect_addr",
    "UnixListener::bind",
    "UnixDatagram::bind",
    // Listeners, and sends that are not on a connected socket.
    "TcpListener::bind",
    ".listen(",
    "sendto",
    "sendmsg",
    "sendmmsg",
    "lookup_ip",
    "rustix::net",
    "nix::sys::socket",
    // Proxy settings, from the environment and the system.
    "_proxy\"",
    "_PROXY\"",
    "SCDynamicStoreCopyProxies",
    "CFNetworkCopySystemProxySettings",
    "WinHttpGetIEProxyConfigForCurrentUser",
    "WinHttpGetDefaultProxyConfiguration",
    "WinHttpGetProxyForUrl",
    // Other resolver entry points, which the whole-name match of the names
    // above does not catch.
    "gethostbyname2",
    "gethostbyname_r",
    "gethostbyname2_r",
    "gethostbyaddr",
    "getaddrinfo_a",
    "res_init",
    "res_send",
    "res_nsend",
    // The resolver and the calls that connect or send to an address on
    // Windows, and on macOS.
    "GetAddrInfoW",
    "GetAddrInfoExW",
    "GetAddrInfoExA",
    "DnsQuery_A",
    "DnsQuery_W",
    "DnsQuery_UTF8",
    "DnsQueryEx",
    "WSAConnect",
    "WSAConnectByNameW",
    "WSASendTo",
    "ConnectEx",
    "connectx",
    // The file TLS libraries write session keys to, wherever one reads it.
    "SSLKEYLOGFILE",
];

/// Calls that run another program, which could connect or resolve where no
/// check can see it. They are listed separately, as `crate programs`.
const PROGRAMS: &[&str] = &[
    "Command::new",
    // The standard library's, under the name tokio gives it.
    "StdCommand::new",
    "posix_spawn",
    "posix_spawnp",
    "execve",
    "execvp",
    "CreateProcessW",
    "CreateProcessA",
];

/// The suffix after the crate's name in its entry for [`PROGRAMS`].
const PROGRAMS_ENTRY: &str = " programs";

/// The macros that register a value with the `metrics` crate's recorder.
/// The application installs that recorder, for the whole process, and
/// would receive whatever the Tor client counts: how much it is used, under
/// the client's own name. They are listed separately, as `crate metrics`.
const METRICS: &[&str] = &["counter!(", "gauge!(", "histogram!("];

/// The suffix after the crate's name in its entry for [`METRICS`].
const METRICS_ENTRY: &str = " metrics";

/// The crate whose dependencies are scanned.
const ROOTS: &[&str] = &["underneath"];

const LIST: &str = "xtask/network-surface.txt";

/// Where each call was found in one crate, for the report.
type Findings = BTreeMap<&'static str, Vec<String>>;

/// The call sites the list records for one crate: for each call, how many
/// times it is made in each file, so a new site in a crate already listed
/// changes the record.
type Sites = BTreeMap<&'static str, BTreeMap<String, usize>>;

/// Runs the check on the workspace at `workspace` and reports what failed.
pub(crate) fn run(workspace: &Path, print: bool) -> Result<(), String> {
    let packages = dependencies(workspace, true)?;
    let mut scanned: BTreeMap<String, Findings> = BTreeMap::new();
    for package in &packages {
        for (call, places) in scan_crate(&package.folder)? {
            let entry = if PROGRAMS.contains(&call) {
                format!("{}{PROGRAMS_ENTRY}", package.name)
            } else if METRICS.contains(&call) {
                format!("{}{METRICS_ENTRY}", package.name)
            } else {
                package.name.clone()
            };
            let merged = scanned.entry(entry).or_default();
            merged.entry(call).or_default().extend(places);
        }
    }

    if print {
        for (name, findings) in &scanned {
            println!("{name}: {} | ", join_sites(&sites(findings)));
        }
        return Ok(());
    }

    let reviewed = read_list(&workspace.join(LIST))?;
    let mut problems = Vec::new();
    for (name, findings) in &scanned {
        let found = sites(findings);
        match reviewed.get(name.as_str()) {
            None => problems.push(format!(
                "not reviewed: {name} calls {}{}",
                join_sites(&found),
                examples(findings)
            )),
            Some(listed) if *listed != found => problems.push(format!(
                "changed: {name} now calls {}, the list says {}{}",
                join_sites(&found),
                join_sites(listed),
                examples(findings)
            )),
            Some(_) => {}
        }
    }
    for name in reviewed.keys() {
        if !scanned.contains_key(name) {
            problems.push(format!(
                "stale: {name} is listed but no longer makes any of these calls"
            ));
        }
    }

    eprintln!(
        "network audit: {} crates scanned, {} with calls the list reviews",
        packages.len(),
        scanned.len()
    );
    if problems.is_empty() {
        return Ok(());
    }
    for problem in &problems {
        eprintln!("  {problem}");
    }
    Err(format!(
        "the network audit found {} difference(s) from {LIST}. Read the code \
         in question, then update the list",
        problems.len()
    ))
}

/// A crate the build is made from.
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) folder: PathBuf,
    /// Its licence, as its manifest states it.
    pub(crate) license: String,
}

/// Returns every non-workspace crate in the build graph of [`ROOTS`], on
/// every platform: with all of the crate's optional features on if
/// `all_features` is set, and with only its default features otherwise.
///
/// Normal and build dependencies count. Dev-dependencies are not shipped.
pub(crate) fn dependencies(workspace: &Path, all_features: bool) -> Result<Vec<Package>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .args(all_features.then_some("--all-features"))
        .current_dir(workspace)
        .output()
        .map_err(|error| format!("could not run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let metadata: Value = crate::json::parse(&output.stdout)
        .map_err(|error| format!("cargo metadata printed invalid JSON: {error}"))?;

    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut packages: BTreeMap<&str, (&str, &str, &str)> = BTreeMap::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        if let (Some(id), Some(name), Some(manifest)) = (
            package["id"].as_str(),
            package["name"].as_str(),
            package["manifest_path"].as_str(),
        ) {
            let license = package["license"].as_str().unwrap_or("");
            packages.insert(id, (name, manifest, license));
        }
    }
    let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in metadata["resolve"]["nodes"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let Some(id) = node["id"].as_str() else {
            continue;
        };
        let deps = node["deps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|dep| {
                dep["dep_kinds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|kind| kind["kind"].is_null() || kind["kind"] == "build")
            })
            .filter_map(|dep| dep["pkg"].as_str())
            .collect();
        graph.insert(id, deps);
    }

    let mut todo: Vec<&str> = packages
        .iter()
        .filter(|(id, (name, ..))| members.contains(*id) && ROOTS.contains(name))
        .map(|(id, _)| *id)
        .collect();
    if todo.len() != ROOTS.len() {
        return Err(format!("cargo metadata does not list all of {ROOTS:?}"));
    }
    let mut seen = BTreeSet::new();
    while let Some(id) = todo.pop() {
        if seen.insert(id) {
            todo.extend(graph.get(id).into_iter().flatten());
        }
    }

    let mut found = Vec::new();
    for id in seen {
        if members.contains(id) {
            continue;
        }
        let (name, manifest, license) = packages
            .get(id)
            .ok_or_else(|| format!("cargo metadata has no package {id}"))?;
        if let Some(folder) = Path::new(manifest).parent() {
            found.push(Package {
                name: (*name).to_owned(),
                folder: folder.to_path_buf(),
                license: (*license).to_owned(),
            });
        }
    }
    Ok(found)
}

fn scan_crate(dir: &Path) -> Result<Findings, String> {
    let mut findings = Findings::new();
    let mut files = Vec::new();
    crate::rust_files(dir, true, &mut files)?;
    for file in files {
        // A file that cannot be read is not taken to make no calls.
        let text = fs::read_to_string(&file)
            .map_err(|error| format!("could not read {}: {error}", file.display()))?;
        // Joined with `/` on every system, as the reviewed list writes it.
        let shown = file
            .strip_prefix(dir)
            .unwrap_or(&file)
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let mut in_comment = false;
        // A system call written through the crate's macro may start on the
        // line after the macro's name, so the two lines are read as one.
        let mut opened = false;
        for (number, line) in text.lines().enumerate() {
            let joined;
            let mut code = line.trim_start();
            if opened {
                joined = format!("syscall!({code}");
                code = &joined;
            }
            opened = code.trim_end().ends_with("syscall!(");
            // A line starting with `*` is skipped only inside a block
            // comment; outside one it is code, such as `*slot = connect()`.
            let was_in_comment = in_comment;
            if let Some(opened) = code.rfind("/*") {
                in_comment = !code[opened..].contains("*/");
            } else if code.contains("*/") {
                in_comment = false;
            }
            if code.starts_with("//") || (was_in_comment && code.starts_with('*')) {
                continue;
            }
            for call in CALLS.iter().chain(PROGRAMS).chain(METRICS) {
                // Each call counts, two on one line as two.
                for _ in 0..count_calls(code, call) {
                    findings
                        .entry(*call)
                        .or_default()
                        .push(format!("{shown}:{}", number + 1));
                }
            }
        }
    }
    Ok(findings)
}

/// Returns how many times `line` contains `call` as a whole name, not as
/// part of a longer one.
fn count_calls(line: &str, call: &str) -> usize {
    let identifier = |c: char| c.is_alphanumeric() || c == '_';
    let mut count = 0;
    let mut rest = line;
    while let Some(at) = rest.find(call) {
        let before = rest[..at].chars().next_back();
        let after = rest[at + call.len()..].chars().next();
        let starts_clean = call.starts_with(['.', '_']) || !before.is_some_and(identifier);
        let ends_clean = !call.ends_with(identifier) || !after.is_some_and(identifier);
        if starts_clean && ends_clean {
            count += 1;
        }
        rest = &rest[at + call.len()..];
    }
    count
}

/// Reads the reviewed list: `crate: call=file*count ... | reason`, one per
/// entry. A line that starts with a blank continues the entry above it.
fn read_list(path: &Path) -> Result<BTreeMap<String, Sites>, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let mut entries: Vec<(usize, String)> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        match entries.last_mut() {
            Some((_, last)) if line.starts_with(char::is_whitespace) => {
                last.push(' ');
                last.push_str(line.trim());
            }
            _ => entries.push((number, line.trim().to_owned())),
        }
    }
    let mut list = BTreeMap::new();
    for (number, line) in &entries {
        let number = *number;
        let line = line.as_str();
        let bad = || {
            format!(
                "{}:{}: expected `crate: calls | reason`",
                path.display(),
                number + 1
            )
        };
        let (entry, reason) = line.split_once('|').ok_or_else(bad)?;
        let (name, calls) = entry.split_once(':').ok_or_else(bad)?;
        if reason.trim().is_empty() {
            return Err(format!(
                "{}:{}: a reason is required",
                path.display(),
                number + 1
            ));
        }
        let mut set = Sites::new();
        for site in calls.split_whitespace() {
            let malformed = || {
                format!(
                    "{}:{}: `{site}` is not `call=file*count`",
                    path.display(),
                    number + 1
                )
            };
            let (call, place) = site.split_once('=').ok_or_else(malformed)?;
            let (file, count) = place.rsplit_once('*').ok_or_else(malformed)?;
            let count: usize = count.parse().map_err(|_| malformed())?;
            let mut calls = CALLS.iter().chain(PROGRAMS).chain(METRICS);
            let known = calls.find(|known| **known == call).ok_or_else(|| {
                format!("{}:{}: unknown call `{call}`", path.display(), number + 1)
            })?;
            set.entry(*known)
                .or_default()
                .insert(file.to_owned(), count);
        }
        let name = name.trim().to_owned();
        if list.contains_key(&name) {
            return Err(format!(
                "{}:{}: {name} is listed twice",
                path.display(),
                number + 1
            ));
        }
        list.insert(name, set);
    }
    Ok(list)
}

/// Returns the sites of `findings`: for each call, the files it is in and
/// how many times in each.
fn sites(findings: &Findings) -> Sites {
    let mut found = Sites::new();
    for (call, places) in findings {
        for place in places {
            let file = place
                .rsplit_once(':')
                .map_or(place.as_str(), |(file, _)| file);
            *found
                .entry(*call)
                .or_default()
                .entry(file.to_owned())
                .or_default() += 1;
        }
    }
    found
}

/// Formats `sites` as the list does: `call=file*count` for each file of each
/// call.
fn join_sites(sites: &Sites) -> String {
    let mut words = Vec::new();
    for (call, files) in sites {
        for (file, count) in files {
            words.push(format!("{call}={file}*{count}"));
        }
    }
    words.join(" ")
}

fn examples(findings: &Findings) -> String {
    let places: Vec<&str> = findings
        .values()
        .flat_map(|places| places.iter().take(2))
        .map(String::as_str)
        .take(4)
        .collect();
    format!(" (for example {})", places.join(", "))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{Findings, count_calls, join_sites, scan_crate, sites};

    #[test]
    fn every_call_on_a_line_counts() {
        assert_eq!(count_calls("a.connect(x); b.connect(y)", ".connect("), 2);
        assert_eq!(count_calls("reconnect(x); b.connect(y)", ".connect("), 1);
        assert_eq!(count_calls("nothing here", ".connect("), 0);
    }

    #[test]
    fn a_crate_is_scanned_with_paths_written_with_slashes() {
        let dir = std::env::temp_dir().join(format!("xtask-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src").join("net")).unwrap();
        fs::write(
            dir.join("src").join("net").join("tcp.rs"),
            "fn f() { a.connect(x); b.connect(y); }\n",
        )
        .unwrap();
        let found = scan_crate(&dir).unwrap();
        assert_eq!(found[".connect("], ["src/net/tcp.rs:1", "src/net/tcp.rs:1"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_what_the_added_families_do() {
        for (code, call) in [
            ("let s = UnixStream::connect(path)?;", "UnixStream::connect"),
            ("UnixListener::bind(path)", "UnixListener::bind"),
            ("mio::net::UnixDatagram::bind(path)", "UnixDatagram::bind"),
            ("std::net::TcpListener::bind(a)", "TcpListener::bind"),
            ("libc::sendmsg(fd, &msg, 0)", "sendmsg"),
            ("libc::sendmmsg(fd, v, n, 0)", "sendmmsg"),
            ("sendto(fd, buf, 0, addr)", "sendto"),
            ("std::env::var(\"http_proxy\")", "_proxy\""),
            ("getenv(\"HTTPS_PROXY\")", "_PROXY\""),
            ("var_os(\"NO_PROXY\")", "_PROXY\""),
            (
                "SCDynamicStoreCopyProxies(null)",
                "SCDynamicStoreCopyProxies",
            ),
            ("resolver.lookup_ip(name)", "lookup_ip"),
            (
                "syscall!(connect(socket.as_raw_fd(), raw_addr, len))",
                "syscall!(connect(",
            ),
            (
                "ret(c::connect(borrowed_fd(sockfd), addr_ptr, len))",
                "c::connect(",
            ),
        ] {
            assert!(0 < count_calls(code, call), "{code}");
        }
        assert_eq!(0, count_calls("let proxy = 1;", "_proxy\""));
        assert_eq!(0, count_calls("misc::connect(a)", "c::connect("));
        assert_eq!(0, count_calls("syscall!(connectx(a))", "syscall!(connect("));
    }

    #[test]
    fn finds_the_resolvers_other_entries_and_programs_run() {
        use super::{CALLS, PROGRAMS};
        for (code, call) in [
            ("libc::gethostbyname2(name, AF_INET6)", "gethostbyname2"),
            (
                "gethostbyname_r(name, &mut host, buf, len, &mut found, &mut error)",
                "gethostbyname_r",
            ),
            (
                "pub fn gethostbyaddr(addr: *const c_char) -> *mut hostent;",
                "gethostbyaddr",
            ),
            ("unsafe { res_init() };", "res_init"),
            (
                "GetAddrInfoW(name.as_ptr(), null(), &hints, &mut found)",
                "GetAddrInfoW",
            ),
            (
                "GetAddrInfoExW(name, null(), NS_DNS, null(), &hints, &mut found)",
                "GetAddrInfoExW",
            ),
            (
                "DnsQuery_W(name, DNS_TYPE_A, 0, null_mut(), &mut found, null_mut())",
                "DnsQuery_W",
            ),
            (
                "DnsQueryEx(&request, &mut result, null_mut())",
                "DnsQueryEx",
            ),
            (
                "WSAConnect(socket, addr, len, null(), null_mut(), null(), null())",
                "WSAConnect",
            ),
            (
                "libc::connectx(fd, &endpoints, 0, 0, null(), 0, null_mut(), null_mut())",
                "connectx",
            ),
            ("let var = var_os(\"SSLKEYLOGFILE\");", "SSLKEYLOGFILE"),
            (
                "let child = Command::new(binary_path).spawn()?;",
                "Command::new",
            ),
            ("std::process::Command::new(\"nslookup\")", "Command::new"),
            ("Self::from(StdCommand::new(program))", "StdCommand::new"),
            (
                "libc::posix_spawnp(&mut pid, file, null(), null(), argv, envp)",
                "posix_spawnp",
            ),
            ("libc::execve(path, argv, envp)", "execve"),
            (
                "CreateProcessW(null(), line, null(), null(), 0, 0, null(), null(), &si, &mut pi)",
                "CreateProcessW",
            ),
        ] {
            assert!(CALLS.contains(&call) || PROGRAMS.contains(&call), "{call}");
            assert!(0 < count_calls(code, call), "{code}");
        }
        // Only whole names match, not longer names that end with one.
        assert_eq!(
            0,
            count_calls("gethostbyname2(name, family)", "gethostbyname")
        );
        assert_eq!(
            0,
            count_calls("CompileCommand::new(&cmd, src, dst, dir)", "Command::new")
        );
        assert_eq!(
            0,
            count_calls("WSAConnectByNameW(socket, node, service)", "WSAConnect")
        );
        assert_eq!(
            0,
            count_calls("posix_spawn_file_actions_init(&mut actions)", "posix_spawn")
        );
        // Running a program is listed separately from calls that connect.
        assert!(PROGRAMS.iter().all(|program| !CALLS.contains(program)));
    }

    #[test]
    fn finds_what_is_recorded_for_the_metrics_crate() {
        use super::{CALLS, METRICS, PROGRAMS};
        for (code, call) in [
            ("circuit_opened: metrics::counter!(", "counter!("),
            ("let open = gauge!(\"open_channels\");", "gauge!("),
            ("metrics::histogram!(NAME).record(took);", "histogram!("),
        ] {
            assert!(METRICS.contains(&call), "{call}");
            assert!(0 < count_calls(code, call), "{code}");
        }
        // Describing a value records nothing.
        assert_eq!(
            0,
            count_calls("describe_counter!(NAME, \"…\")", "counter!(")
        );
        // Listed apart from the network calls and the programs run.
        assert!(
            METRICS
                .iter()
                .all(|metric| !CALLS.contains(metric) && !PROGRAMS.contains(metric))
        );
    }

    #[test]
    fn a_new_site_of_a_known_call_changes_what_is_recorded() {
        let mut found = Findings::new();
        found.insert(
            ".connect(",
            vec!["src/a.rs:3".to_owned(), "src/a.rs:9".to_owned()],
        );
        let before = join_sites(&sites(&found));
        assert_eq!(before, ".connect(=src/a.rs*2");
        found
            .entry(".connect(")
            .or_default()
            .push("src/b.rs:1".to_owned());
        assert_eq!(
            join_sites(&sites(&found)),
            ".connect(=src/a.rs*2 .connect(=src/b.rs*1"
        );
        found
            .entry(".connect(")
            .or_default()
            .push("src/a.rs:20".to_owned());
        assert_ne!(join_sites(&sites(&found)), before);
    }

    #[test]
    fn matches_whole_names_only() {
        assert!(0 < count_calls("let a = host.to_socket_addrs()?;", "to_socket_addrs"));
        assert!(0 < count_calls("url.socket_addrs(|| None)", "socket_addrs"));
        assert_eq!(0, count_calls("host.to_socket_addrs()", "socket_addrs"));
        assert!(0 < count_calls("TcpStream::connect(addr)", "TcpStream::connect"));
        assert_eq!(
            0,
            count_calls("TcpStream::connect_timeout(a, t)", "TcpStream::connect")
        );
        assert!(0 < count_calls("TcpStream::connect_timeout(a, t)", "connect_timeout"));
        for hidden in [
            "sock.connect(addr).await",
            "socket.connect(&sa.into())",
            "TcpSocket::new_v4()?.connect(sa)",
        ] {
            assert!(0 < count_calls(hidden, ".connect("), "{hidden}");
        }
        assert_eq!(0, count_calls("pool.reconnect(addr)", ".connect("));
        assert_eq!(
            0,
            count_calls("let reconnect_timeout = 5;", "connect_timeout")
        );
    }
}

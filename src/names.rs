//! Name lookups that never ask this machine's resolver, and say where
//! their answers came from.
//!
//! A name is answered, in this order, by its own form, `localhost`, the
//! application's address book ([`Config::resolve`](crate::Config::resolve)),
//! the hosts file, read as a file, or a Tor exit relay. The address book and
//! the hosts file count as the application's own addresses, so a private
//! address among them is reached directly, as the gate admits, and a public
//! one through Tor, by address. A name found in neither goes to a Tor exit
//! relay, unless it is local by its form, such as a single label or a name
//! under `.local`; no exit relay is told such a name. Every connection,
//! listener and datagram socket created by name takes the same steps, so the
//! same rules apply everywhere.
//!
//! [`Lookup::source`] tells an application how each address may be reached:
//! only its own addresses may be reached directly, never one an exit relay
//! returned.
//!
//! A lookup by address, [`lookup_addr`], takes the same steps backwards: a
//! loopback address is `localhost`, then the address book and the hosts
//! file name it, then a Tor exit relay, for a public address alone.

pub use crate::net::lookup::{
    Lookup, NameLookup, Source, lookup, lookup_addr, lookup_addr_known, lookup_known,
};
pub use crate::net::zone::{is_localhost, is_onion_address};

/// The blocking forms of the lookups of [`names`](crate::names), for
/// applications without an async runtime.
pub mod blocking {
    use std::net::IpAddr;

    use crate::Net;
    use crate::names::{Lookup, NameLookup};

    /// Looks up `name`, blocking the current thread, and reports where its
    /// addresses came from, as [`names::lookup`](crate::names::lookup)
    /// does.
    ///
    /// # Errors
    ///
    /// Fails as [`names::lookup`](crate::names::lookup) does, and if the
    /// name must be looked up through Tor from inside an async runtime.
    pub fn lookup(net: &Net, name: &str) -> std::io::Result<Lookup> {
        if let Some(known) = crate::names::lookup_known(net, name)? {
            return Ok(known);
        }
        net.block_on(crate::names::lookup(net, name))?
    }

    /// Looks up the names of `address`, blocking the current thread, and
    /// reports where they came from, as
    /// [`names::lookup_addr`](crate::names::lookup_addr) does.
    ///
    /// # Errors
    ///
    /// Fails as [`names::lookup_addr`](crate::names::lookup_addr) does, and
    /// if the address must be looked up through Tor from inside an async
    /// runtime.
    pub fn lookup_addr(net: &Net, address: IpAddr) -> std::io::Result<NameLookup> {
        if let Some(known) = crate::names::lookup_addr_known(net, address)? {
            return Ok(known);
        }
        net.block_on(crate::names::lookup_addr(net, address))?
    }
}

use std::collections::HashMap;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Returns the system's hosts file, if it has one: `/etc/hosts` on Unix,
/// and on Windows the file under the system folder that the environment's
/// `SystemRoot` names, if it names a folder on a local drive.
///
/// There is one for the process, so every session shares what was read of
/// it.
pub(crate) fn system_hosts_file() -> Option<HostsFile> {
    static SYSTEM: OnceLock<Option<HostsFile>> = OnceLock::new();
    SYSTEM
        .get_or_init(|| {
            if cfg!(unix) {
                Some(HostsFile::at(PathBuf::from("/etc/hosts")))
            } else if cfg!(windows) {
                Some(HostsFile::at(windows_hosts_file(
                    std::env::var_os("SystemRoot").as_deref(),
                )))
            } else {
                None
            }
        })
        .clone()
}

/// Returns Windows' hosts file under `system_root`, or under `C:\Windows`
/// if no system folder is named or the one named is not a folder on a
/// local drive written from its drive letter.
///
/// The environment must not be able to redirect the read to another
/// machine, as `\\server\share` would, to a device, or to a folder that
/// depends on where the process runs.
fn windows_hosts_file(system_root: Option<&std::ffi::OsStr>) -> PathBuf {
    let root = system_root
        .and_then(std::ffi::OsStr::to_str)
        .filter(|root| on_a_drive(root) && !root.split(['\\', '/']).any(|part| part == ".."))
        .unwrap_or(r"C:\Windows");
    PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Returns whether `path` is written as Windows writes an absolute path on
/// a drive of this machine, `X:\…`, and not as a path on another machine
/// (`\\server\share`), a device (`\\.\…`), a path relative to the current
/// folder, or one relative to the current folder of a drive (`X:…`).
fn on_a_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
        && !path[2..].contains(':')
}

/// Returns whether Windows would open `path` on this machine by an absolute
/// path: on a drive, written plainly or after `\\?\`.
fn windows_local(path: &str) -> bool {
    on_a_drive(path) || path.strip_prefix(r"\\?\").is_some_and(on_a_drive)
}

/// Returns whether `path` names a file of this machine in full: an absolute
/// path, and on Windows one on a drive. A relative path names a different
/// file depending on where the process runs, and on Windows a path on
/// another machine is fetched over the network, outside Tor.
pub(crate) fn names_a_local_file(path: &Path) -> bool {
    // No system takes a longer path, nor one with a NUL byte.
    let written = path.as_os_str().as_encoded_bytes();
    if written.len() > 4096 || written.contains(&0) {
        return false;
    }
    if cfg!(windows) {
        path.to_str().is_some_and(windows_local)
    } else {
        path.is_absolute()
    }
}

/// The top-level names and suffixes that name nothing on the Internet, or
/// nothing an exit relay may be told.
///
/// A lookup of a name under one of these, or of a single-label name, never
/// goes to Tor, which would tell the exit relay a name of this machine or
/// its network. Suffixes are matched as whole labels.
///
/// A router's own name under a suffix that a registry delegates, such as
/// `fritz.box`, is not listed: nothing distinguishes such a name from one
/// on the Internet, and no list of them could be complete. An application
/// that knows one gives it an address in its address book.
const LOCAL_SUFFIXES: &[&str] = &[
    // Multicast DNS, on the local link (RFC 6762).
    "local",
    // The home network's own names (RFC 8375).
    "home.arpa",
    // Reverse lookups, which name an address: for a private address, the
    // network it is on. None of them is a host an exit relay connects to.
    "in-addr.arpa",
    "ip6.arpa",
    // Names answered by a machine's network about that network, which an
    // exit relay would answer about its own: the network's resolver
    // (RFC 9462), services registered at their own request (RFC 9665), and
    // whether the network translates IPv4 (RFC 7050, RFC 8880). The rest
    // of `.arpa` belongs to the Internet, as the reverse zones' servers do,
    // and goes to Tor.
    "resolver.arpa",
    "service.arpa",
    "ipv4only.arpa",
    // Reserved for testing, for invalid names and for examples (RFC 6761),
    // and for names outside the DNS (RFC 9476).
    "test",
    "invalid",
    "example",
    "alt",
    // Set aside for private networks' own names (ICANN, 2024).
    "internal",
    // Never to be delegated, because so many private networks use them
    // (ICANN, 2018).
    "home",
    "corp",
    "mail",
    // Names private networks use by common practice, which no registry
    // delegates, and whose lookups on the Internet leak them.
    "lan",
    "localdomain",
    "intranet",
    "private",
    // Names of networks other than the Internet, which no exit relay can
    // look up: I2P's, and `.exit`, with which a stream could once name its
    // own exit relay in Tor, and which must never be asked for again.
    "i2p",
    "exit",
];

/// Returns whether `name` is local by its form: a single label, or a name
/// under one of [`LOCAL_SUFFIXES`], in any letter case, with or without a
/// final dot.
///
/// Such a name is answered by the address book or the hosts file, or not
/// at all. An onion address is not local: Tor reaches it by name.
pub(crate) fn is_local_name(name: &str) -> bool {
    let name = key(name);
    !name.contains('.')
        || LOCAL_SUFFIXES.iter().any(|suffix| {
            name == *suffix
                || name
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
}

/// The most names the address book holds, so a caller that adds names in
/// a loop fails rather than filling memory.
pub(crate) const MOST_NAMES: usize = 4096;

/// The most addresses the address book holds for one name.
pub(crate) const MOST_ADDRESSES: usize = 64;

/// The names the application gives addresses for.
#[derive(Clone, Debug, Default)]
pub(crate) struct Names {
    /// Keyed by name, in lower case without a final dot.
    book: HashMap<String, Vec<IpAddr>>,
    /// The hosts file to read, if any.
    hosts_file: Option<HostsFile>,
    /// Something the configuration gave the book that it cannot hold, if
    /// any. Until the application corrects it, no name is answered and the
    /// client is not started.
    fault: Option<&'static str>,
}

/// Returns a name as it is stored and matched: in lower case, without its
/// final dot.
fn key(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// What the application's names give for one name, before any file is
/// read.
pub(crate) enum Given {
    /// The address book's addresses for it.
    Book(Vec<IpAddr>),
    /// The hosts file to read for it.
    File(HostsFile),
    /// Nothing: neither gives the name.
    Nothing,
}

impl Names {
    /// Gives `addresses` for `name`, replacing any given before.
    ///
    /// # Errors
    ///
    /// Returns why the book does not accept `name`, which no connection or
    /// lookup would ever find in it: anything that is not a host name, such
    /// as a name with a port, a space or a non-ASCII letter; an address;
    /// `localhost` or a name under it, which is always loopback; and an
    /// onion address, which Tor reaches by name.
    pub(crate) fn add(&mut self, name: &str, addresses: Vec<IpAddr>) -> Result<(), &'static str> {
        // Judged by length before anything else reads it: no host name is
        // longer, with its final dot.
        if name.len() > 254 {
            return Err("the address book is given what is no host name");
        }
        if addresses.len() > MOST_ADDRESSES {
            return Err("the address book is given more than 64 addresses for one name");
        }
        if name.parse::<IpAddr>().is_ok() {
            return Err(
                "the address book is given an address for a name, which is never looked up",
            );
        }
        let Ok(name) = crate::net::host_name(name) else {
            return Err("the address book is given what is no host name");
        };
        if crate::net::names_onion(name) {
            return Err(
                "the address book is given an onion address, which is reached by its name alone",
            );
        }
        if is_localhost(name) {
            return Err("the address book is given `localhost`, which is always loopback");
        }
        let key = key(name);
        if self.book.len() >= MOST_NAMES && !self.book.contains_key(&key) {
            return Err("the address book holds 4096 names, the most it holds");
        }
        self.book.insert(key, addresses);
        Ok(())
    }

    /// Forgets what was given for `name`, and returns whether anything was.
    pub(crate) fn forget(&mut self, name: &str) -> bool {
        self.book.remove(&key(name)).is_some()
    }

    /// Sets `file` as the hosts file, read each time a name is looked for,
    /// or none.
    pub(crate) fn read_hosts_file(&mut self, file: Option<HostsFile>) {
        self.hosts_file = file;
    }

    /// Records `why` the configuration cannot be used as given, keeping the
    /// first reason.
    pub(crate) fn fail(&mut self, why: &'static str) {
        self.fault.get_or_insert(why);
    }

    /// Fails if no name is to be answered and the client is not to be
    /// started: the configuration gave something that cannot be used, such
    /// as a name the address book cannot hold or a hosts file that is not a
    /// file of this machine named in full.
    pub(crate) fn fault(&self) -> std::io::Result<()> {
        match self.mistake() {
            Some(why) => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, why)),
            None => Ok(()),
        }
    }

    /// Returns why the configuration's names cannot be used, if they
    /// cannot, as [`Names::fault`] reports it.
    pub(crate) fn mistake(&self) -> Option<&'static str> {
        self.fault.or_else(|| {
            self.hosts_file
                .as_ref()
                .and_then(|file| file.usable().err())
        })
    }

    /// Returns the names the address book gives `address`, in the order of
    /// the names, and
    /// the hosts file to read for more, unless `hosts_file` is false, as
    /// [`Names::given`] does for a name.
    ///
    /// # Errors
    ///
    /// Fails as [`Names::given`] does.
    pub(crate) fn names_of(
        &self,
        address: IpAddr,
        hosts_file: bool,
    ) -> std::io::Result<(Vec<String>, Option<HostsFile>)> {
        self.fault()?;
        // The address book has no order of its own, so its names come in
        // the order of the names.
        let mut names: Vec<String> = self
            .book
            .iter()
            .filter(|(_, addresses)| addresses.contains(&address))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        Ok((names, self.hosts_file.clone().filter(|_| hosts_file)))
    }

    /// Returns what is given for `name` without reading any file: the
    /// address book's addresses or, unless `hosts_file` is false, the hosts
    /// file to read for it, in that order.
    ///
    /// This is all that happens under the session's lock; the file is read
    /// after the lock is released.
    ///
    /// # Errors
    ///
    /// Fails if the configuration gave something that cannot be used
    /// ([`Names::fault`]), so a mistake in it never sends a name it meant
    /// to answer to an exit relay.
    pub(crate) fn given(&self, name: &str, hosts_file: bool) -> std::io::Result<Given> {
        self.fault()?;
        if let Some(addresses) = self.book.get(&key(name)) {
            return Ok(Given::Book(addresses.clone()));
        }
        Ok(match self.hosts_file.as_ref().filter(|_| hosts_file) {
            Some(file) => Given::File(file.clone()),
            None => Given::Nothing,
        })
    }
}

/// The largest hosts file read. Lists that block hundreds of thousands of
/// hosts run to tens of megabytes, and nothing a user keeps is larger.
const LARGEST: u64 = 64 * 1024 * 1024;

/// A hosts file, by its path, and what was last read of it.
///
/// The file is read again only when its size, its dates or the file itself
/// have changed, so a lookup costs one look at the file's metadata. Clones
/// share what was read.
#[derive(Clone, Debug)]
pub(crate) struct HostsFile {
    path: PathBuf,
    read: Arc<Mutex<Option<Reading>>>,
}

/// What was read of a hosts file, and the state of the file when it was
/// read.
#[derive(Debug)]
struct Reading {
    stamp: Stamp,
    table: Arc<Table>,
}

/// What distinguishes one state of a file from the next: its size, when it
/// was last modified, and on Unix which file it is and when its metadata
/// last changed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    length: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    file: (u64, u64, i64, i64),
}

impl Stamp {
    /// Returns the stamp of the file `metadata` describes, or `None` if the
    /// system does not say when it was modified, in which case nothing read
    /// from it can be kept.
    fn of(metadata: &std::fs::Metadata) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        Some(Self {
            length: metadata.len(),
            modified: metadata.modified().ok()?,
            #[cfg(unix)]
            file: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        })
    }
}

/// Returns the error for a hosts file that exists and cannot be read,
/// without its path in the message.
fn unreadable(kind: std::io::ErrorKind, why: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(kind, format!("the hosts file could not be read: {why}"))
}

impl HostsFile {
    /// Returns the hosts file at `path`, with nothing read yet.
    pub(crate) fn at(path: PathBuf) -> Self {
        Self {
            path,
            read: Arc::default(),
        }
    }

    /// Fails unless the path can be read at all: only one that names a file
    /// of this machine in full can.
    fn usable(&self) -> Result<(), &'static str> {
        if names_a_local_file(&self.path) {
            Ok(())
        } else {
            Err(
                "the hosts file is named by a path that is not a full path on this machine: \
                 it is not read from the current folder, nor from another machine",
            )
        }
    }

    /// Returns the addresses the file lists for `name`, in the order it
    /// lists them, or `None` if it does not list the name or does not
    /// exist.
    ///
    /// This reads the file if it has changed, and may take as long as the
    /// file system does, so no lock of the session is held for it.
    ///
    /// # Errors
    ///
    /// Fails if the file exists and cannot be read: a name it may list is
    /// one the user keeps for themselves, and is not sent to an exit relay
    /// because the file could not be opened. Also fails if it lists `name`
    /// with no address that can be read: being listed makes the name the
    /// user's own, so it goes to no exit relay either.
    pub(crate) fn listed(&self, name: &str) -> std::io::Result<Option<Vec<IpAddr>>> {
        match self.table()? {
            Some(table) => table.listed(&key(name)),
            None => Ok(None),
        }
    }

    /// Returns the names the file lists for `address`, in the file's order,
    /// each once, or none if it does not list the address or does not exist.
    ///
    /// # Errors
    ///
    /// Fails if the file exists and cannot be read, as
    /// [`HostsFile::listed`] does.
    pub(crate) fn names_of(&self, address: IpAddr) -> std::io::Result<Vec<String>> {
        match self.table()? {
            Some(table) => Ok(table.names_of(address)),
            None => Ok(Vec::new()),
        }
    }

    /// Returns what the file holds, read again if it has changed since it
    /// was last read, or `None` if it does not exist.
    fn table(&self) -> std::io::Result<Option<Arc<Table>>> {
        self.usable()
            .map_err(|why| std::io::Error::new(std::io::ErrorKind::InvalidInput, why))?;
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                *crate::locked(&self.read) = None;
                return Ok(None);
            }
            Err(error) => return Err(unreadable(error.kind(), error)),
        };
        // Checked before opening: anything that is not a regular file is
        // never opened, since opening it could block or do what opening a
        // device does.
        check(&metadata, LARGEST)?;
        let now = Stamp::of(&metadata);
        if let Some(read) = &*crate::locked(&self.read)
            && now.as_ref() == Some(&read.stamp)
        {
            return Ok(Some(Arc::clone(&read.table)));
        }
        let Some((stamp, table)) = self.read(LARGEST)? else {
            return Ok(None);
        };
        let table = Arc::new(table);
        *crate::locked(&self.read) = stamp.map(|stamp| Reading {
            stamp,
            table: Arc::clone(&table),
        });
        Ok(Some(table))
    }

    /// Reads the file, up to `largest` bytes, and returns the state of the
    /// file that was read, or `None` if it does not exist.
    fn read(&self, largest: u64) -> std::io::Result<Option<(Option<Stamp>, Table)>> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        if let Some(flag) = underneath_system::open::NO_WAITING {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(flag);
        }
        let file = match options.open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unreadable(error.kind(), error)),
        };
        // Of the file that was opened, whatever the path names by now.
        let metadata = file
            .metadata()
            .map_err(|error| unreadable(error.kind(), error))?;
        check(&metadata, largest)?;
        let mut bytes = Vec::new();
        // One byte more than the limit, to detect a file that grew past it
        // since its size was read.
        file.take(largest.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| unreadable(error.kind(), error))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > largest {
            return Err(too_large());
        }
        let table = Table::of(&String::from_utf8_lossy(&bytes)).ok_or_else(|| {
            unreadable(
                std::io::ErrorKind::FileTooLarge,
                "it lists more than a million names",
            )
        })?;
        Ok(Some((Stamp::of(&metadata), table)))
    }
}

/// Fails for anything that is not a regular file, such as a folder, a FIFO
/// or a device, and for a file of more than `largest` bytes.
fn check(metadata: &std::fs::Metadata, largest: u64) -> std::io::Result<()> {
    if !metadata.is_file() {
        return Err(unreadable(
            std::io::ErrorKind::InvalidInput,
            "it is not a regular file",
        ));
    }
    if metadata.len() > largest {
        return Err(too_large());
    }
    Ok(())
}

fn too_large() -> std::io::Error {
    unreadable(std::io::ErrorKind::FileTooLarge, "it is larger than 64 MiB")
}

/// What a hosts file lists, stored compactly for files of a million lines:
/// the names in one string, in lower case and without a final dot, and for
/// each name on each line, its position in that string and the address its
/// line gives, sorted by name and then by line.
#[derive(Debug, Default)]
struct Table {
    names: String,
    entries: Vec<Entry>,
    addresses: Vec<IpAddr>,
}

/// A name on a line: its position in the table's string, and the index of
/// its line's address among the table's, or [`NO_ADDRESS`].
#[derive(Clone, Copy, Debug)]
struct Entry {
    start: u32,
    length: u32,
    address: u32,
}

/// The most names a hosts file lists, counted on every line.
const MOST_ENTRIES: usize = 1 << 20;

/// The address index of a line whose first word cannot be read as an
/// address, such as one with a zone (`fe80::1%eth0`). Its names are still
/// listed.
const NO_ADDRESS: u32 = u32::MAX;

impl Table {
    /// Returns what `text`, in hosts file format, lists: an address and its
    /// names on each line, separated by whitespace, with `#` starting a
    /// comment, after any byte-order mark an editor left. Returns `None` if
    /// it lists more than [`MOST_ENTRIES`] names, or more than the table
    /// can count: the file then fails as one that cannot be read, never
    /// read in part, so no name it lists goes to Tor.
    fn of(text: &str) -> Option<Self> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut table = Self::default();
        let mut known: HashMap<IpAddr, u32> = HashMap::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let mut words = line.split_ascii_whitespace();
            let Some(first) = words.next() else {
                continue;
            };
            let address = match first.parse::<IpAddr>() {
                Ok(address) => {
                    if let Some(at) = known.get(&address) {
                        *at
                    } else {
                        let at = u32::try_from(table.addresses.len()).ok()?;
                        table.addresses.push(address);
                        known.insert(address, at);
                        at
                    }
                }
                Err(_) => NO_ADDRESS,
            };
            for name in words {
                if table.entries.len() >= MOST_ENTRIES {
                    return None;
                }
                let name = key(name);
                table.entries.push(Entry {
                    start: u32::try_from(table.names.len()).ok()?,
                    length: u32::try_from(name.len()).ok()?,
                    address,
                });
                table.names.push_str(&name);
            }
        }
        // A stable sort, so the lines of one name stay in the file's order.
        let names = std::mem::take(&mut table.names);
        table
            .entries
            .sort_by(|one, other| named(&names, *one).cmp(named(&names, *other)));
        table.names = names;
        Some(table)
    }

    /// Returns the addresses listed for `name`, which is in lower case and
    /// without a final dot, in the file's order, each once; or `None` if no
    /// line lists it.
    ///
    /// # Errors
    ///
    /// Fails if it is listed only on lines whose address cannot be read.
    fn listed(&self, name: &str) -> std::io::Result<Option<Vec<IpAddr>>> {
        let first = self
            .entries
            .partition_point(|entry| named(&self.names, *entry) < name);
        let mut found = false;
        let mut addresses = Vec::new();
        // Each address once, without searching the list for every line.
        let mut seen = std::collections::HashSet::new();
        for entry in self.entries.iter().skip(first) {
            if named(&self.names, *entry) != name {
                break;
            }
            found = true;
            let address = usize::try_from(entry.address)
                .ok()
                .and_then(|at| self.addresses.get(at));
            if let Some(address) = address
                && seen.insert(*address)
            {
                addresses.push(*address);
            }
        }
        if found && addresses.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the hosts file lists the name with no address that can be read",
            ));
        }
        Ok(found.then_some(addresses))
    }
}

impl Table {
    /// Returns the names listed on the lines of `address`, in the file's
    /// order, each once where it first appears: by the hosts file's
    /// convention, the first name on a line is the address's canonical one.
    fn names_of(&self, address: IpAddr) -> Vec<String> {
        let Some(at) = self
            .addresses
            .iter()
            .position(|listed| *listed == address)
            .and_then(|at| u32::try_from(at).ok())
        else {
            return Vec::new();
        };
        // The entries are sorted by name; their positions in the table's
        // string are in the file's order.
        let mut entries: Vec<Entry> = self
            .entries
            .iter()
            .filter(|entry| entry.address == at)
            .copied()
            .collect();
        entries.sort_by_key(|entry| entry.start);
        let mut seen = std::collections::HashSet::new();
        entries
            .into_iter()
            .map(|entry| named(&self.names, entry))
            .filter(|name| seen.insert(*name))
            .map(str::to_owned)
            .collect()
    }
}

/// Returns the name of `entry` in `names`, the table's string.
fn named(names: &str, entry: Entry) -> &str {
    let start = usize::try_from(entry.start).unwrap_or(usize::MAX);
    let end = start.saturating_add(usize::try_from(entry.length).unwrap_or(usize::MAX));
    names.get(start..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Returns the addresses the system's hosts file lists for `name`.
    fn hosts_file(name: &str) -> std::io::Result<Vec<IpAddr>> {
        match system_hosts_file() {
            Some(file) => Ok(file.listed(name)?.unwrap_or_default()),
            None => Ok(Vec::new()),
        }
    }

    /// A test's own folder, removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(what: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("underneath-{what}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Returns what `names` gives `name`, with the file read.
    fn given(names: &Names, name: &str, hosts_file: bool) -> std::io::Result<Option<Vec<IpAddr>>> {
        match names.given(name, hosts_file)? {
            Given::Book(addresses) => Ok(Some(addresses)),
            Given::File(file) => file.listed(name),
            Given::Nothing => Ok(None),
        }
    }

    #[test]
    fn names_local_by_their_form_are_known() {
        for local in [
            "printer",
            "NAS.",
            "printer.local",
            "router.home.arpa",
            "7.1.168.192.in-addr.arpa",
            "b.a.9.8.ip6.arpa",
            "resolver.arpa",
            "_dns.resolver.arpa",
            "default.service.arpa",
            "ipv4only.arpa",
            "app.test",
            "x.invalid",
            "www.example",
            "files.internal",
            "box.lan",
            "box.home",
            "mail.corp",
            "smtp.mail",
            "host.localdomain",
            "wiki.intranet",
            "db.private",
            "name.alt",
            "stats.i2p",
            "example.com.relay.exit",
            // In any letter case, and with the final dot of a full name.
            "Printer.LOCAL",
            "box.Lan.",
            "ROUTER.HOME.ARPA.",
            // `onion` alone is a single label, not an onion address.
            "onion",
        ] {
            assert!(is_local_name(local), "{local}");
        }
        for public in [
            "example.com",
            "www.example.org",
            "lan.example.com",
            "local.example.com",
            "corporate.com",
            "testing.org",
            "notlocal",
            "xlan.org",
            // A suffix is a whole label, not the end of one.
            "example.xlan.com",
            "example.notlan",
            // The Internet's own names under `.arpa`.
            "a.in-addr-servers.arpa",
            "a.ns.arpa",
            // A router's name under a suffix a registry delegates.
            "fritz.box",
        ]
        .into_iter()
        .filter(|name| name.contains('.'))
        {
            assert!(!is_local_name(public), "{public}");
        }
        assert!(!is_local_name(
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
        ));
    }

    #[test]
    fn windows_keeps_its_hosts_file_under_its_system_folder() {
        let under = |root: &str| {
            Path::new(root)
                .join("System32")
                .join("drivers")
                .join("etc")
                .join("hosts")
        };
        let named = |root: &str| windows_hosts_file(Some(std::ffi::OsStr::new(root)));
        assert_eq!(named(r"D:\WinNT"), under(r"D:\WinNT"));
        assert_eq!(windows_hosts_file(None), under(r"C:\Windows"));
        // The environment's folder is used only if it is a folder on a
        // local drive: never a share on another machine, which would be
        // fetched over the network, a device, or a folder that depends on
        // where the process runs.
        for refused in [
            "",
            r"\\server\share",
            r"\\server\share\Windows",
            "//server/share",
            r"\\?\UNC\server\share",
            r"\\?\C:\Windows",
            r"\\.\C:\Windows",
            r"\\.\pipe\name",
            r"\??\C:\Windows",
            "Windows",
            r"Windows\System32",
            r".\Windows",
            r"..\Windows",
            r"\Windows",
            "/Windows",
            "C:",
            "C:Windows",
            r"C:\Windows\..\..\elsewhere",
            "C:/Windows/../elsewhere",
            r"C:\Windows:stream",
            r"1:\Windows",
            r"CC:\Windows",
        ] {
            assert_eq!(named(refused), under(r"C:\Windows"), "{refused}");
        }
        assert_eq!(named("c:/windows"), under("c:/windows"));
    }

    #[test]
    fn a_hosts_file_on_windows_is_one_of_a_local_drive() {
        for local in [r"C:\hosts", "d:/etc/hosts", r"\\?\C:\Users\me\hosts"] {
            assert!(windows_local(local), "{local}");
        }
        for elsewhere in [
            r"\\server\share\hosts",
            "//server/share/hosts",
            r"\\?\UNC\server\share\hosts",
            r"\\.\pipe\hosts",
            r"\\?\GLOBALROOT\Device\x",
            "hosts",
            r".\hosts",
            r"\hosts",
            "C:hosts",
            "",
        ] {
            assert!(!windows_local(elsewhere), "{elsewhere}");
        }
    }

    #[test]
    fn given_names_are_found_in_any_case() {
        let mut names = Names::default();
        names.add("Example.COM", vec![ip("10.0.0.1")]).unwrap();
        names.add("example.com.", vec![ip("10.0.0.3")]).unwrap();
        assert_eq!(
            given(&names, "EXAMPLE.com", true).unwrap(),
            Some(vec![ip("10.0.0.3")])
        );
        assert_eq!(given(&names, "other", true).unwrap(), None);
        names.forget("example.com");
        assert_eq!(given(&names, "example.com", true).unwrap(), None);
    }

    #[test]
    fn the_book_takes_no_name_it_could_never_answer() {
        let mut names = Names::default();
        for never in [
            // With a port, a scheme, a path, a space, or empty.
            "nas.example.com:445",
            "http://nas.example.com",
            "nas.example.com/share",
            "nas example com",
            " nas.example.com",
            "",
            ".",
            // With an empty label.
            "nas..example.com",
            ".nas.example.com",
            "nas.example.com..",
            // With a non-ASCII letter, or a character that only looks like
            // a dot.
            "näs.example.com",
            "nas。example。com",
            "nas．example．com",
            "nas｡example｡com",
            // An address, in any form.
            "10.0.0.1",
            "::1",
            "10.1",
            "0x7f.0.0.1",
            // Names answered before the book is consulted.
            "localhost",
            "app.localhost.",
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
            "www.example.onion.",
        ] {
            assert!(names.add(never, vec![ip("10.0.0.1")]).is_err(), "{never:?}");
        }
        assert!(names.book.is_empty());
        // A single-label name and a name under a local suffix are what the
        // book is for.
        names.add("printer", vec![ip("10.0.0.1")]).unwrap();
        names.add("onion", vec![ip("10.0.0.1")]).unwrap();
        names.add("nas.home.arpa", vec![ip("10.0.0.1")]).unwrap();
        // A mistake in the configuration means no name is answered at all.
        assert!(given(&names, "printer", true).is_ok());
        names.fail("a mistake");
        let failed = given(&names, "printer", true).unwrap_err();
        assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(failed.to_string(), "a mistake");
        assert!(names.fault().is_err());
    }

    #[test]
    fn the_hosts_file_is_read_as_the_system_reads_it() {
        let text = "# a comment\n\
                    127.0.0.1\tlocalhost dev.test # the dev site\n\
                    ::1 localhost\n\
                    fe80::1%lo0 localhost\n\
                    10.0.0.5   Printer.LAN printer\r\n\
                    not-an-address other\n\
                    10.0.0.6 dev.test.\n\
                    10.0.0.6 dev.test\n\
                    0.0.0.0 ads.example.com\n";
        let table = Table::of(text).unwrap();
        let listed = |name: &str| table.listed(name).unwrap();
        assert_eq!(listed("localhost"), Some(vec![ip("127.0.0.1"), ip("::1")]));
        assert_eq!(
            listed("dev.test"),
            Some(vec![ip("127.0.0.1"), ip("10.0.0.6")])
        );
        assert_eq!(listed("printer.lan"), Some(vec![ip("10.0.0.5")]));
        assert_eq!(listed("printer"), Some(vec![ip("10.0.0.5")]));
        assert_eq!(listed("ads.example.com"), Some(vec![ip("0.0.0.0")]));
        for unlisted in ["comment", "a", "dev", "test", "printer.la", "rinter", ""] {
            assert_eq!(listed(unlisted), None, "{unlisted}");
        }
    }

    /// A name on a line whose address the reader cannot use is still the
    /// user's own: it has no address, and must not be asked of an exit
    /// relay.
    #[test]
    fn a_name_listed_with_no_address_that_can_be_read_is_listed_all_the_same() {
        let text = "fe80::1%eth0 router.example.net both.example.net\n\
                    10.0.0.300 typo.example.net\n\
                    010.0.0.1 zeros.example.net\n\
                    not-an-address other.example.net\n\
                    10.0.0.7 both.example.net\n";
        let table = Table::of(text).unwrap();
        for unusable in [
            "router.example.net",
            "typo.example.net",
            "zeros.example.net",
            "other.example.net",
        ] {
            let failed = table.listed(unusable).unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::InvalidData, "{unusable}");
        }
        // A line that can be read answers for the name.
        assert_eq!(
            table.listed("both.example.net").unwrap(),
            Some(vec![ip("10.0.0.7")])
        );
        assert_eq!(table.listed("unlisted.example.net").unwrap(), None);
    }

    #[test]
    fn a_byte_order_mark_hides_no_first_line() {
        let table =
            Table::of("\u{feff}10.0.0.5 git.example.com\n10.0.0.6 two.example.com\n").unwrap();
        assert_eq!(
            table.listed("git.example.com").unwrap(),
            Some(vec![ip("10.0.0.5")])
        );
        assert_eq!(
            table.listed("two.example.com").unwrap(),
            Some(vec![ip("10.0.0.6")])
        );
        // It is a mark only at the start. Elsewhere it is part of a word
        // that is not an address, and that line's names are listed without
        // one.
        let table = Table::of("10.0.0.5 a.example.com\n\u{feff}10.0.0.6 b.example.com\n").unwrap();
        assert!(table.listed("b.example.com").is_err());
    }

    #[test]
    fn a_hosts_file_takes_any_bytes() {
        let sample = "127.0.0.1 localhost dev.test # c\n::1 localhost\nfe80::1%lo0 x\n";
        crate::mangle::never_panics(sample.as_bytes(), &mut |bytes| {
            if let Some(table) = Table::of(&String::from_utf8_lossy(bytes)) {
                let _ = table.listed("localhost");
                let _ = table.listed("x");
            }
        });
    }

    #[test]
    fn the_book_comes_before_the_hosts_file_and_no_file_gives_nothing() {
        let dir = Scratch::new("names");
        let hosts = dir.0.join("hosts");
        std::fs::write(&hosts, "10.0.0.9 printer.lan\n").unwrap();
        let mut names = Names::default();
        assert_eq!(given(&names, "printer.lan", true).unwrap(), None);
        names.read_hosts_file(Some(HostsFile::at(hosts.clone())));
        assert_eq!(
            given(&names, "printer.lan", true).unwrap(),
            Some(vec![ip("10.0.0.9")])
        );
        assert!(matches!(
            names.given("printer.lan", true).unwrap(),
            Given::File(_)
        ));
        // A handle that skips the hosts file finds nothing there.
        assert_eq!(given(&names, "printer.lan", false).unwrap(), None);
        names.add("printer.lan", vec![ip("10.0.0.10")]).unwrap();
        assert!(matches!(
            names.given("printer.lan", true).unwrap(),
            Given::Book(_)
        ));
        assert_eq!(
            given(&names, "printer.lan", true).unwrap(),
            Some(vec![ip("10.0.0.10")])
        );
        names.read_hosts_file(Some(HostsFile::at(dir.0.join("missing"))));
        assert_eq!(given(&names, "other.lan", true).unwrap(), None);
    }

    #[test]
    fn a_hosts_file_is_read_again_only_when_it_has_changed() {
        let dir = Scratch::new("reread");
        let hosts = dir.0.join("hosts");
        std::fs::write(&hosts, "10.0.0.1 one.example.com\n").unwrap();
        let file = HostsFile::at(hosts.clone());
        let listed = |name: &str| file.listed(name).unwrap();
        assert_eq!(listed("one.example.com"), Some(vec![ip("10.0.0.1")]));
        let first = Arc::clone(&crate::locked(&file.read).as_ref().unwrap().table);
        // Unchanged, the same reading answers, and clones share it.
        assert_eq!(
            file.clone()
                .listed("ONE.example.com.")
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        assert!(Arc::ptr_eq(
            &first,
            &crate::locked(&file.read).as_ref().unwrap().table
        ));
        // Changed, here in size, it is read again.
        std::fs::write(&hosts, "10.0.0.22 one.example.com two.example.com\n").unwrap();
        assert_eq!(listed("one.example.com"), Some(vec![ip("10.0.0.22")]));
        assert_eq!(listed("two.example.com"), Some(vec![ip("10.0.0.22")]));
        // Deleted, it lists nothing, and nothing read from it is kept.
        std::fs::remove_file(&hosts).unwrap();
        assert_eq!(listed("one.example.com"), None);
        assert!(crate::locked(&file.read).is_none());
    }

    #[test]
    fn the_systems_hosts_file_is_read_for_one_name() {
        // Whatever the machine's file holds, it lists no reserved name.
        assert_eq!(
            hosts_file("unlisted.invalid").unwrap(),
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn a_hosts_file_that_cannot_be_read_gives_no_name_to_tor() {
        // A folder exists, and cannot be read as a file.
        let dir = Scratch::new("unread");
        let mut names = Names::default();
        names.add("known.lan", vec![ip("10.0.0.1")]).unwrap();
        names.read_hosts_file(Some(HostsFile::at(dir.0.clone())));
        let failed = given(&names, "intranet.corp", true).unwrap_err();
        assert_ne!(failed.kind(), std::io::ErrorKind::NotFound);
        assert!(!failed.to_string().contains(&*dir.0.to_string_lossy()));
        // The address book needs no file.
        assert_eq!(
            given(&names, "known.lan", true).unwrap(),
            Some(vec![ip("10.0.0.1")])
        );
        // Nor does a handle that skips the hosts file.
        assert_eq!(given(&names, "intranet.corp", false).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_hosts_file_that_is_no_regular_file_is_never_opened() {
        // A device, by its own name and through a link.
        let dir = Scratch::new("device");
        let link = dir.0.join("hosts");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        for path in [PathBuf::from("/dev/null"), link] {
            let failed = HostsFile::at(path).listed("name.example.com").unwrap_err();
            assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
            assert!(
                failed.to_string().contains("not a regular file"),
                "{failed}"
            );
        }
    }

    /// A FIFO in place of a hosts file would keep whoever opens it waiting
    /// for a writer. It is detected before it is opened, and one put there
    /// after that check is opened without blocking.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_fifo_for_a_hosts_file_fails_at_once() {
        let dir = Scratch::new("fifo");
        let fifo = dir.0.join("hosts");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            fifo.as_path(),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let file = HostsFile::at(fifo);
        let failed = file.listed("name.example.com").unwrap_err();
        assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
        // Opened anyway, as if it had replaced a file between the check and
        // the open: at once, and then found not to be a file.
        let failed = file.read(LARGEST).unwrap_err();
        assert!(
            failed.to_string().contains("not a regular file"),
            "{failed}"
        );
    }

    #[test]
    fn a_hosts_file_larger_than_the_largest_is_not_read() {
        let dir = Scratch::new("large");
        let hosts = dir.0.join("hosts");
        std::fs::write(&hosts, "10.0.0.1 one.example.com\n").unwrap();
        let file = HostsFile::at(hosts);
        let size = std::fs::metadata(&file.path).unwrap().len();
        assert!(file.read(size).unwrap().is_some());
        let failed = file.read(size - 1).unwrap_err();
        assert_eq!(failed.kind(), std::io::ErrorKind::FileTooLarge);
        assert!(check(&std::fs::metadata(&file.path).unwrap(), size - 1).is_err());
    }

    #[test]
    fn a_hosts_file_is_named_by_a_full_path() {
        let relative = HostsFile::at(PathBuf::from("hosts"));
        let failed = relative.listed("name.example.com").unwrap_err();
        assert_eq!(failed.kind(), std::io::ErrorKind::InvalidInput);
        let mut names = Names::default();
        assert!(names.fault().is_ok());
        names.read_hosts_file(Some(relative));
        assert!(names.fault().is_err());
        // While the fault stands, no name is answered and none goes to Tor.
        assert!(names.given("name.example.com", true).is_err());
    }
}

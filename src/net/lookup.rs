//! Name lookups that report where their addresses came from.
//!
//! An application needs the source to decide how each address may be
//! reached: only its own addresses may be reached directly, never one that
//! an exit relay returned.
//!
//! No lookup asks a resolver on this machine. A name is answered, in this
//! order, by its own form, `localhost`, the application's address book, the
//! hosts file (read as a file), or a Tor exit relay. Every lookup in the
//! crate, and every connection, listener and datagram socket created by
//! name, goes through [`known`] first, so the same rules apply everywhere:
//! the gate's rules for the application's own answers, and that a name
//! that is local by its form is never sent to an exit relay.

use std::net::IpAddr;

use crate::{IpVersion, Net};

/// Where the answer of a lookup came from: the addresses of a lookup by
/// name ([`Lookup`]), or the names of a lookup by address
/// ([`NameLookup`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Source {
    /// The name was itself an address. A lookup by address never gives it.
    Address,
    /// `localhost` or a name under it, which means loopback and is never
    /// looked up; or, for a lookup by address, a loopback address, whose
    /// name is `localhost`.
    Localhost,
    /// The application's address book, filled by
    /// [`Config::resolve`](crate::Config::resolve) or
    /// [`Session::resolve`](crate::Session::resolve).
    AddressBook,
    /// The session's hosts file, read as a file.
    HostsFile,
    /// A Tor exit relay looked the name up, and any private addresses in
    /// its answer were dropped; or, for a lookup by address, it looked up
    /// the address's names (its PTR records), and anything in its answer
    /// that is not a host name was dropped.
    Tor,
}

impl Source {
    /// Returns whether the answer is the application's own rather than one
    /// from the network.
    ///
    /// Only the application's own addresses may be reached directly.
    pub fn is_known(self) -> bool {
        self != Self::Tor
    }
}

/// The result of a lookup: a name's addresses and where they came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    addresses: Vec<IpAddr>,
    source: Source,
}

impl Lookup {
    /// Returns the addresses, in the order their source gave them, limited
    /// to the handle's IP version.
    ///
    /// The list may be empty: a source that lists the name answers for it
    /// even when none of its addresses are of that version.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Returns where the addresses came from.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Consumes the lookup and returns its addresses.
    pub fn into_addresses(self) -> Vec<IpAddr> {
        self.addresses
    }
}

/// Looks up `name` without asking anyone.
///
/// The name is tried as an address, as `localhost`, in the application's
/// address book, and in the hosts file unless the handle skips it
/// ([`Net::without_hosts_file`]). Nothing is sent anywhere and the Tor
/// client is not started. Returns `None` if only Tor could answer.
///
/// The gate's rules apply to the answers. A loopback or local-network
/// address that the handle refuses to reach is dropped. If every address is
/// refused, the lookup fails rather than falling back to Tor, which would
/// tell an exit relay one of the application's own names. Admitted
/// addresses are reported to the observer when they are connected to, not
/// here. A name that is local by its form (a single label, or a name under
/// `.local`, `.home.arpa`, `.lan`, `.internal` and similar) fails if
/// neither the address book nor the hosts file has it, so no exit relay
/// ever sees it. A name that is itself an address is returned as it is,
/// whatever the handle refuses: an address reaches nothing until it is
/// connected to, which the gate then decides.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` for anything that is not a host
/// name, for an IPv4 address in a form the standard library does not parse
/// (such as `127.1`), and for an onion address, which is reached by name and
/// never looked up.
///
/// If the hosts file exists but cannot be read, the read error is returned.
/// If it lists the name without a readable address, the error is
/// `io::ErrorKind::InvalidData`. Either way the name is not sent to an exit
/// relay, because the file might list it.
///
/// If the gate refuses every address, the error has the crate's
/// [`ErrorKind::Refused`](crate::ErrorKind::Refused). A local name that
/// nothing answers fails with
/// [`ErrorKind::LocalName`](crate::ErrorKind::LocalName), which is
/// `io::ErrorKind::NotFound`.
pub fn lookup_known(net: &Net, name: &str) -> std::io::Result<Option<Lookup>> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok(Some(as_address(address)));
    }
    let name = check_name(name)?;
    Ok(known(net, name)?.map(|lookup| of_handle(net, lookup)))
}

/// Returns the lookup for a name that is itself an address: the address as
/// it is written, whatever the handle's IP version, as `lookup_host` gives
/// it.
fn as_address(address: IpAddr) -> Lookup {
    Lookup {
        addresses: vec![address],
        source: Source::Address,
    }
}

/// The names the session knows, met while addresses are listed for a
/// lookup, and whether any address of the handle's IP version was kept for
/// each.
#[derive(Default)]
pub(crate) struct Kept(Vec<(String, bool)>);

impl Kept {
    /// Returns whether `address`, known for `name`, is of `net`'s IP
    /// version, and notes it.
    pub(crate) fn note(&mut self, net: &Net, name: &str, address: std::net::SocketAddr) -> bool {
        let kept = net.version.admits(address.ip());
        match self.0.iter_mut().find(|(held, _)| held == name) {
            Some((_, any)) => *any |= kept,
            None => self.0.push((name.to_owned(), kept)),
        }
        kept
    }

    /// Fails as a name with no addresses does if a name has none of the
    /// handle's IP version left.
    pub(crate) fn check(self) -> std::io::Result<()> {
        match self.0.into_iter().find(|(_, any)| !any) {
            Some((name, _)) => Err(crate::Error::at(
                crate::ErrorKind::NameNotFound,
                crate::gate::Endpoint::Name(name),
            )
            .into()),
            None => Ok(()),
        }
    }
}

/// Limits `lookup` to the handle's IP version.
fn of_handle(net: &Net, lookup: Lookup) -> Lookup {
    Lookup {
        addresses: of_version(lookup.addresses, net.version),
        source: lookup.source,
    }
}

/// What the session knows of a name before any file is read: `localhost`,
/// an address book entry, a hosts file to read, or nothing.
///
/// The session's lock on its names is held only while this is worked out,
/// never while a file is read.
enum Own {
    Found(Vec<IpAddr>, Source),
    File(crate::names::HostsFile),
    Nothing,
}

fn own(net: &Net, name: &str) -> std::io::Result<Own> {
    if let Some(loopback) = super::localhost(name) {
        return Ok(Own::Found(loopback, Source::Localhost));
    }
    let given = net.shared.names().given(name, net.hosts_file)?;
    Ok(match given {
        crate::names::Given::Book(addresses) => Own::Found(addresses, Source::AddressBook),
        crate::names::Given::File(file) => Own::File(file),
        crate::names::Given::Nothing => Own::Nothing,
    })
}

/// Answers `name` from `localhost`, the address book or the handle's hosts
/// file, keeping only the addresses the gate does not refuse.
///
/// Every lookup and every connection by name takes this step before Tor.
/// `name` is a host name as [`host_name`](super::host_name) returns it, and
/// not an onion name. Returns `None` if only Tor could answer. Addresses of
/// every IP version are returned; the caller keeps the ones it wants.
///
/// If the hosts file has changed, it is read on the calling thread. The
/// blocking calls use this function, and the async ones
/// [`known_off_thread`].
pub(crate) fn known(net: &Net, name: &str) -> std::io::Result<Option<Lookup>> {
    let found = match own(net, name)? {
        Own::Found(addresses, source) => Some((addresses, source)),
        Own::File(file) => file
            .listed(name)?
            .map(|addresses| (addresses, Source::HostsFile)),
        Own::Nothing => None,
    };
    judged(net, name, found)
}

/// Works as [`known`], for the async calls.
///
/// The hosts file is checked and read on the blocking thread pool of the
/// crate's own runtime, so a slow file system holds up only this task.
pub(crate) async fn known_off_thread(net: &Net, name: &str) -> std::io::Result<Option<Lookup>> {
    let found = match own(net, name)? {
        Own::Found(addresses, source) => Some((addresses, source)),
        Own::File(file) => {
            let listed = match crate::runtime::own() {
                Ok(runtime) => {
                    let wanted = name.to_owned();
                    runtime
                        .spawn_blocking(move || file.listed(&wanted))
                        .await
                        // The read panicked. The file was not read, so the
                        // name must not go to an exit relay either.
                        .map_err(|_| {
                            std::io::Error::other("the hosts file could not be read: cut short")
                        })??
                }
                // The crate's runtime could not be started, so the file is
                // read on this thread.
                Err(_) => file.listed(name)?,
            };
            listed.map(|addresses| (addresses, Source::HostsFile))
        }
        Own::Nothing => None,
    };
    judged(net, name, found)
}

/// Turns what the session's own names `found` for `name` into the answer of
/// [`known`].
///
/// Keeps the addresses the gate does not refuse, fails with the gate's
/// refusal if it refuses them all, and fails for a local name that nothing
/// answered.
fn judged(
    net: &Net,
    name: &str,
    found: Option<(Vec<IpAddr>, Source)>,
) -> std::io::Result<Option<Lookup>> {
    let Some((addresses, source)) = found else {
        if crate::names::is_local_name(name) {
            return Err(crate::Error::at(
                crate::ErrorKind::LocalName,
                crate::gate::Endpoint::Name(name.to_owned()),
            )
            .into());
        }
        return Ok(None);
    };
    let mut refused = None;
    let admitted: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(
            |address| match crate::gate::Exposure::of(super::zone::zone(*address)) {
                Some(exposure) if net.refuses(exposure) => {
                    refused.get_or_insert(exposure);
                    false
                }
                _ => true,
            },
        )
        .collect();
    match refused {
        Some(exposure) if admitted.is_empty() => Err(crate::gate::refusal(
            exposure,
            &crate::gate::Endpoint::Name(name.to_owned()),
        )),
        _ => Ok(Some(Lookup {
            addresses: admitted,
            source,
        })),
    }
}

/// Looks up `name`, never on this machine.
///
/// The name is first tried as [`lookup_known`] does. If that finds nothing,
/// a Tor exit relay looks it up, on the handle's circuit for the name and
/// for the handle's IP version. Private addresses in the exit relay's
/// answer are dropped, so a lookup never leads to a direct connection. The
/// result says where its addresses came from.
///
/// # Errors
///
/// Fails as [`lookup_known`] does, and with the errors of the lookup through
/// Tor, among them the crate's
/// [`ErrorKind::NameNotFound`](crate::ErrorKind::NameNotFound) if the name
/// does not exist and
/// [`ErrorKind::LookupFailed`](crate::ErrorKind::LookupFailed) if the exit
/// relay could not look it up.
///
/// # Examples
///
/// The source decides how a host is reached. An address of the
/// application's own may be private, and is then reached directly; an exit
/// relay's answer is never connected to directly, so the stream goes
/// through Tor by name and the exit relay looks the name up again.
///
/// ```no_run
/// use underneath::names::lookup;
/// use underneath::net::TcpStream;
/// use underneath::{Config, Session};
///
/// # async fn connect() -> std::io::Result<()> {
/// let session = Session::new(Config::new("myapp"))?;
/// let net = session.net();
/// let found = lookup(&net, "nas.example.com").await?;
/// let stream = match found.addresses().first() {
///     Some(&address) if found.source().is_known() => {
///         TcpStream::connect(&net, (address, 445)).await?
///     }
///     _ => TcpStream::connect(&net, ("nas.example.com", 445)).await?,
/// };
/// # drop(stream);
/// # Ok(())
/// # }
/// ```
pub async fn lookup(net: &Net, name: &str) -> std::io::Result<Lookup> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok(as_address(address));
    }
    let name = check_name(name)?;
    if let Some(known) = known_off_thread(net, name).await? {
        return Ok(of_handle(net, known));
    }
    Ok(Lookup {
        addresses: through_tor(net, name).await?,
        source: Source::Tor,
    })
}

/// Looks up `name`, which [`known`] did not answer, through a Tor exit
/// relay on the handle's circuit for it and for the handle's IP version.
///
/// Only public addresses are returned, so a lookup never leads to a direct
/// connection.
pub(crate) async fn through_tor(net: &Net, name: &str) -> std::io::Result<Vec<IpAddr>> {
    // Checked before starting the client for nothing: no one can give an
    // onion name an address.
    if super::names_onion(name) {
        return Err(no_address_of_onion());
    }
    let client = net.client().await?;
    let isolation = net.isolation.as_deref().map_or_else(
        || crate::client::host_isolation(&name.to_ascii_lowercase()),
        crate::client::key_isolation,
    );
    let addresses = client
        .resolve(&isolation, name, net.version)
        .await
        .map_err(std::io::Error::from)?;
    Ok(addresses
        .into_iter()
        .filter(|address| super::is_public_destination(*address) && net.version.admits(*address))
        .collect())
}

/// Looks up `name` through Tor as [`through_tor`] does, and returns its
/// addresses at `port`.
///
/// A name whose every answer was dropped fails as a name with no addresses
/// does, rather than giving none.
pub(crate) async fn through_tor_at(
    net: &Net,
    name: &str,
    port: u16,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    let addresses = through_tor(net, name).await?;
    if addresses.is_empty() {
        return Err(crate::Error::at(
            crate::ErrorKind::NameNotFound,
            crate::gate::Endpoint::Name(name.to_owned()),
        )
        .into());
    }
    Ok(addresses
        .into_iter()
        .map(|address| std::net::SocketAddr::new(address, port))
        .collect())
}

/// The result of a lookup by address: the address's names and where they
/// came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameLookup {
    names: Vec<String>,
    source: Source,
}

impl NameLookup {
    /// Returns the names, in lower case and without a final dot, each once.
    /// It is never empty, and holds only host names: a name the source gave
    /// that is not one, such as `*`, is left out.
    ///
    /// The hosts file's names come in the file's order, so the first is the
    /// first name on the address's first line, its canonical name by the
    /// file's convention. The address book has no order, so its names come
    /// in the order of the names. Tor's come in the order the exit relay
    /// gave them.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Returns where the names came from: [`Source::Localhost`] for a
    /// loopback address, the address book, the hosts file, or Tor.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Consumes the lookup and returns its names.
    pub fn into_names(self) -> Vec<String> {
        self.names
    }
}

/// Looks up the names of `address` without asking anyone.
///
/// A loopback address is `localhost`. Otherwise the names come from the
/// application's address book, then from the hosts file unless the handle
/// skips it ([`Net::without_hosts_file`]): every name either gives the
/// address. Nothing is sent anywhere and the Tor client is not started.
/// Returns `None` if only Tor could answer.
///
/// # Errors
///
/// Fails if the configuration's names cannot be used, or the hosts file
/// exists and cannot be read, as [`lookup_known`] does. An address that is
/// not public, such as one of this machine's network, fails with
/// [`ErrorKind::NameNotFound`](crate::ErrorKind::NameNotFound) when none
/// of these names it: it is never sent to an exit relay, which would learn
/// an address of the application's own network. So does an address the
/// Tor client would refuse to look up, such as one in the shared address
/// space `100.64.0.0/10` (RFC 6598). An IPv4-mapped IPv6 address is looked
/// up as its IPv4 address.
pub fn lookup_addr_known(net: &Net, address: IpAddr) -> std::io::Result<Option<NameLookup>> {
    let address = address.to_canonical();
    let (names, file) = own_names(net, address)?;
    let found = match (names, file) {
        (Some(found), _) => Some(found),
        (None, Some(file)) => from_file(file.names_of(address)?),
        (None, None) => None,
    };
    unanswered_if_private(address, found)
}

/// Looks up the names of `address`, never on this machine.
///
/// The address is first tried as [`lookup_addr_known`] does. If that finds
/// nothing, a Tor exit relay looks its names up (its PTR records), under
/// the same isolation key as a connection to the address on this handle,
/// so the lookup shares circuits only with what that key's connections
/// may share them with. Only names that are host names are kept. The
/// result says where its names came from.
///
/// # Errors
///
/// Fails as [`lookup_addr_known`] does, and with the errors of the lookup
/// through Tor, among them the crate's
/// [`ErrorKind::NameNotFound`](crate::ErrorKind::NameNotFound) if the
/// address has no name and
/// [`ErrorKind::LookupFailed`](crate::ErrorKind::LookupFailed) if the exit
/// relay could not look it up.
pub async fn lookup_addr(net: &Net, address: IpAddr) -> std::io::Result<NameLookup> {
    let address = address.to_canonical();
    let (names, file) = own_names(net, address)?;
    let found = match (names, file) {
        (Some(found), _) => Some(found),
        (None, Some(file)) => {
            let listed = match crate::runtime::own() {
                Ok(runtime) => runtime
                    .spawn_blocking(move || file.names_of(address))
                    .await
                    .map_err(|_| {
                        std::io::Error::other("the hosts file could not be read: cut short")
                    })??,
                Err(_) => file.names_of(address)?,
            };
            from_file(listed)
        }
        (None, None) => None,
    };
    if let Some(found) = unanswered_if_private(address, found)? {
        return Ok(found);
    }
    let client = net.client().await?;
    let isolation = net.isolation.as_deref().map_or_else(
        || crate::client::host_isolation(&address.to_string()),
        crate::client::key_isolation,
    );
    let answered = client
        .resolve_ptr(&isolation, address)
        .await
        .map_err(std::io::Error::from)?;
    let mut names: Vec<String> = Vec::new();
    for name in answered {
        if let Ok(name) = super::host_name(&name) {
            let name = name.to_ascii_lowercase();
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    if names.is_empty() {
        return Err(no_name(address));
    }
    Ok(NameLookup {
        names,
        source: Source::Tor,
    })
}

/// Returns the names of `address` that need no file: `localhost` for a
/// loopback address, or the address book's; and otherwise the hosts file
/// to read, if the handle reads one.
fn own_names(
    net: &Net,
    address: IpAddr,
) -> std::io::Result<(Option<NameLookup>, Option<crate::names::HostsFile>)> {
    if address.is_loopback() {
        return Ok((
            Some(NameLookup {
                names: vec!["localhost".to_owned()],
                source: Source::Localhost,
            }),
            None,
        ));
    }
    let (names, file) = net.shared.names().names_of(address, net.hosts_file)?;
    let names = host_names(names);
    if names.is_empty() {
        return Ok((None, file));
    }
    Ok((
        Some(NameLookup {
            names,
            source: Source::AddressBook,
        }),
        None,
    ))
}

/// Keeps those of `names` that are host names, such as the hosts file's
/// names, in which a line may list anything.
fn host_names(mut names: Vec<String>) -> Vec<String> {
    names.retain(|name| super::host_name(name).is_ok());
    names
}

/// Returns the host names among the hosts file's `names` as a lookup, or
/// `None` if there are none.
fn from_file(names: Vec<String>) -> Option<NameLookup> {
    let names = host_names(names);
    (!names.is_empty()).then_some(NameLookup {
        names,
        source: Source::HostsFile,
    })
}

/// Passes on what the application's names `found`, and fails for an
/// address that is not public if they found nothing, since only a public
/// address may be looked up through Tor. An address the Tor client would
/// refuse to look up fails here too, without starting the client.
fn unanswered_if_private(
    address: IpAddr,
    found: Option<NameLookup>,
) -> std::io::Result<Option<NameLookup>> {
    if found.is_none()
        && (!super::is_public_destination(address) || crate::arti::refuses_reverse_lookup(address))
    {
        return Err(no_name(address));
    }
    Ok(found)
}

/// Returns the error for an address with no name.
fn no_name(address: IpAddr) -> std::io::Error {
    crate::Error::at(
        crate::ErrorKind::NameNotFound,
        crate::gate::Endpoint::Name(address.to_string()),
    )
    .into()
}

/// Returns `name` as a host name for a lookup, without a trailing dot.
///
/// Fails for anything no lookup takes: a string that is not a host name, an
/// address in a form that is not parsed, and an onion address.
fn check_name(name: &str) -> std::io::Result<&str> {
    let name = super::host_name(name)?;
    if super::names_onion(name) {
        return Err(no_address_of_onion());
    }
    Ok(name)
}

/// Returns the error for a lookup of an onion name.
fn no_address_of_onion() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "an onion address has no IP address: it is reached by its name, and never looked up",
    )
}

/// Keeps the addresses of IP version `version`.
fn of_version(addresses: Vec<IpAddr>, version: IpVersion) -> Vec<IpAddr> {
    addresses
        .into_iter()
        .filter(|address| version.admits(*address))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::blocking::ToSocketAddrs as _;

    fn session(config: crate::Config) -> crate::Session {
        crate::Session::new(config.keep(crate::Keep::Nothing)).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn what_is_known_is_answered_without_asking_anyone_and_says_where_it_came_from() {
        let dir = std::env::temp_dir().join(format!("underneath-lookup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(
            &hosts,
            "10.0.0.9 printer.lan\n::1 both.lan\n10.0.0.2 both.lan\n",
        )
        .unwrap();
        let session = session(
            crate::Config::new("test")
                .resolve("pinned.example", [ip("192.0.2.1")])
                .hosts_file(&hosts),
        );
        let net = session.net();
        let known = |name: &str| lookup_known(&net, name).unwrap();
        assert_eq!(
            known("10.1.2.3").map(|found| found.source()),
            Some(Source::Address)
        );
        assert_eq!(
            known("app.localhost").map(|found| found.source()),
            Some(Source::Localhost)
        );
        let pinned = known("Pinned.Example").unwrap();
        assert_eq!(pinned.source(), Source::AddressBook);
        assert_eq!(pinned.addresses(), [ip("192.0.2.1")]);
        let printer = known("printer.lan").unwrap();
        assert_eq!(printer.source(), Source::HostsFile);
        assert!(printer.source().is_known());
        assert_eq!(
            super::super::Zone::of_ip(printer.addresses()[0]),
            super::super::Zone::LocalNetwork
        );
        // Only Tor could answer, and the client was not started.
        assert_eq!(known("example.com"), None);
        assert!(!session.is_started());
        // A handle that skips the hosts file, as for an application that
        // looks names up its own way. The address book still answers.
        let without = net.without_hosts_file();
        assert_eq!(
            lookup_known(&without, "printer.lan").unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(lookup_known(&without, "pinned.example").unwrap().is_some());
        // Only addresses of the handle's IP version.
        let v6 = net.with_ip_version(IpVersion::V6);
        assert_eq!(
            lookup_known(&v6, "both.lan").unwrap().unwrap().addresses(),
            [ip("::1")]
        );
        assert_eq!(
            lookup_known(&v6, "printer.lan")
                .unwrap()
                .unwrap()
                .addresses(),
            Vec::<IpAddr>::new()
        );
        // An address written as such is given as it is, by every lookup.
        assert_eq!(
            lookup_known(&v6, "127.0.0.1").unwrap().unwrap().addresses(),
            [ip("127.0.0.1")]
        );
        // So do the conversions to socket addresses, and a name left with
        // no address fails as a name with none does.
        let addrs = |what: &str| what.to_socket_addrs(&v6).unwrap().collect::<Vec<_>>();
        assert_eq!(addrs("both.lan:80"), ["[::1]:80".parse().unwrap()]);
        assert_eq!(addrs("127.0.0.1:80"), ["127.0.0.1:80".parse().unwrap()]);
        let error = "printer.lan:80".to_socket_addrs(&v6).unwrap_err();
        assert_eq!(
            crate::Error::of(&error).map(crate::Error::kind),
            Some(crate::ErrorKind::NameNotFound)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_gates_rules_hold_for_what_a_name_is_given() {
        let session = session(
            crate::Config::new("test")
                .without_hosts_file()
                .refuse(crate::gate::Exposure::LocalNetwork)
                .resolve("nas.example.com", [ip("192.168.1.5")])
                .resolve("both.example.com", [ip("192.168.1.6"), ip("192.0.2.6")]),
        );
        let net = session.net();
        // Every address is refused: the lookup fails, and no exit relay
        // sees the name.
        let refused = lookup_known(&net, "nas.example.com").unwrap_err();
        assert_eq!(
            crate::Error::of(&refused).map(crate::Error::kind),
            Some(crate::ErrorKind::Refused(
                crate::gate::Exposure::LocalNetwork
            ))
        );
        assert!(net.targets("nas.example.com:80").is_err());
        // Some are refused: the rest are kept.
        assert_eq!(
            lookup_known(&net, "both.example.com")
                .unwrap()
                .unwrap()
                .addresses(),
            [ip("192.0.2.6")]
        );
        // Loopback, refused by a strict handle.
        let strict = net.strict();
        assert!(lookup_known(&strict, "localhost").is_err());
        assert!(lookup_known(&net, "localhost").unwrap().is_some());
        // A local name that nothing answers fails at once.
        let local = lookup_known(&net, "printer").unwrap_err();
        assert_eq!(
            crate::Error::of(&local).map(crate::Error::kind),
            Some(crate::ErrorKind::LocalName)
        );
        assert!(!session.is_started());
    }

    #[test]
    fn no_onion_address_nor_what_is_no_name_is_looked_up() {
        let session = session(crate::Config::new("test"));
        let net = session.net();
        for bad in [
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
            "DUCKDUCKGOGG42XJOC72X3SJASOWOARFBGCMVFIMAFTT6TWAGSWZCZAD.ONION.",
            "www.example.onion.",
            "a b",
            "",
            "a/b",
            // An address in a form that is not parsed is not a name.
            "127.1",
            "0x7f.0.0.1",
            "2130706433",
            "192.168.1.300",
            "127.0.0.1.",
            // Nothing is decoded, and a full stop from another script is not
            // a dot.
            "printer%2elan",
            "printer。lan",
            "example..com",
        ] {
            assert_eq!(
                lookup_known(&net, bad).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn a_lookup_that_only_tor_could_answer_goes_to_tor_alone() {
        let session = session(crate::Config::new("test"));
        session.stop();
        // A stopped session cannot reach Tor: the lookup fails and asks no
        // one else.
        let error = lookup(&session.net(), "example.com").await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
        assert_eq!(
            crate::Error::of(&error).map(crate::Error::kind),
            Some(crate::ErrorKind::Stopped)
        );
        // Known names need no Tor.
        assert_eq!(
            lookup(&session.net(), "localhost").await.unwrap().source(),
            Source::Localhost
        );
    }

    #[test]
    fn a_name_written_in_full_is_looked_up_as_the_name_it_is() {
        let session = session(
            crate::Config::new("test")
                .without_hosts_file()
                .resolve("pinned.example.", [ip("192.0.2.1")]),
        );
        let net = session.net();
        assert_eq!(
            lookup_known(&net, "localhost.").unwrap().unwrap().source(),
            Source::Localhost
        );
        assert_eq!(
            lookup_known(&net, "PINNED.example.")
                .unwrap()
                .unwrap()
                .source(),
            Source::AddressBook
        );
        assert_eq!(
            lookup_known(&net, "pinned.example")
                .unwrap()
                .unwrap()
                .addresses(),
            [ip("192.0.2.1")]
        );
        for local in ["printer.", "foo.local.", "onion", "onion."] {
            let failed = lookup_known(&net, local).unwrap_err();
            assert_eq!(
                crate::Error::of(&failed).map(crate::Error::kind),
                Some(crate::ErrorKind::LocalName),
                "{local}"
            );
        }
        assert_eq!(lookup_known(&net, "example.com.").unwrap(), None);
        assert!(!session.is_started());
    }

    #[test]
    fn only_tor_answers_are_not_the_applications_own() {
        for source in [
            Source::Address,
            Source::Localhost,
            Source::AddressBook,
            Source::HostsFile,
        ] {
            assert!(source.is_known(), "{source:?}");
        }
        assert!(!Source::Tor.is_known());
    }
}

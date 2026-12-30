# Changelog

All notable changes to Underneath are recorded in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, as Cargo reads versions, a release that changes the interface
in a way that breaks code raises the minor version (0.1 to 0.2), and a
patch release (0.1.0 to 0.1.1) breaks nothing. Underneath,
`underneath-macros`, `underneath-system` and `underneath-transports` are
released together, at one version. Raising the
oldest supported Rust is not counted as breaking. Moving to a new release
of the Tor client is a patch release unless it changes Underneath's own
interface, so that `cargo update` brings it to every application. An
application that also depends on one of the client's crates directly
follows Underneath's pin, as the guide's Building section says.

## [Unreleased]

## [0.2.10] - 2026-12-30

### Added

- The dnstt transport is built in, behind the feature `dnstt`, which is on by
  default. It carries Tor in questions to a DNS resolver, for a network that
  lets nothing else out, and takes the lines that begin with `dnstt`. The
  resolver is asked over HTTPS (`doh`), over TLS (`dot`) or over UDP (`udp`), and
  a line can name up to eight, which stand in for each other while the
  connection goes on. It works in strict and sandboxed sessions, and no program
  is needed. The guide's Bridges section describes the line, and what each way
  shows to the network.
- The snowflake transport is built in, behind the feature `snowflake`, which is
  on by default. It carries Tor through the machines of volunteers, which come
  and go while the connection goes on, and takes the lines that Tor gives out,
  which begin with `snowflake`: a broker behind a website, an AMP cache or a
  queue at Amazon, and spare volunteers with `max`. It works in strict and
  sandboxed sessions, and no program is needed. A program given with
  `Config::transport` for `snowflake` is still used in its place.
- `Config::on_relay_udp_socket` sets up the UDP sockets by which a dnstt or
  snowflake bridge is reached, as `Config::on_relay_socket` does Tor's TCP
  connections. It is given a `bridge::RelayUdpSocket`. An application that keeps
  Tor's connections to one network interface needs both.

### Changed

- meek keeps several requests under way at once on its connection, up to 32 while
  there is something to carry, where it made one at a time. On a connection with
  a round trip of 40 ms it downloads more than ten times as fast and uploads
  about five times as fast, and answers come back sooner. A bridge's own limits
  still hold.
- webtunnel and meek take in more at a time, and use less processor time for
  each byte.
- The pauses of an obfs4 bridge with `iat-mode` 1 or 2 are no longer made longer
  by timers that wake up late, so uploads are about a quarter faster.

## [0.2.9] - 2026-12-29

### Fixed

- Where no exit relay allows both ports 80 and 443, as on a private network, a
  lookup through Tor that needed a new circuit failed with `ErrorKind::NoPath`.
  So did connections to onion services once the session had lost every
  connection to a relay, as after `Session::reconnect`, until a connection
  through an exit relay worked. Neither depends on those ports.
- After an outage of ten seconds or more in the first minute of a session, or
  soon after another, circuits kept failing for up to a minute. The client went
  round the relays it had, but could find only one other where it uses two.
  Relays it goes round no longer count towards the limit of three new ones in a
  minute, up to six in all.
- On Windows, open streams ended in an outage of more than about twenty seconds,
  when the system gave the connection to the relay up. The system is asked to
  keep it for two minutes.
- On Windows, a connection to a relay could be given up after a short outage a
  moment before the system would have sent on it again.
- On Linux on 32-bit ARM, a ramfs was not taken for memory, so the working
  folder could be put on disk instead.

## [0.2.8] - 2026-12-29

### Added

- `Session::metrics` says how a session's connections fare, for an application
  that shows it: a `Metrics` with a `Condition`, the paths ready and built, how
  long paths and connections take, those to onion services apart from the
  others, how far away the first relay is, and the bytes moved. Nothing is sent
  to measure, and no figure names a server or a relay. The guide's new section
  "Metrics" describes each.

### Changed

- A connection to a host the session has not reached lately mostly begins at
  once. It takes a circuit built before it was needed. Two to ten are kept
  ready for web ports, by how many are used, and some for other ports used
  lately. Before, it often waited for one to be built, a second or more.
- A connection no longer waits for one slow or failing path. When a circuit is
  late, a second is built beside it. When an exit relay fails, or does not
  answer within two to five seconds, the connection or lookup is tried on
  another circuit, through another exit relay where there is one, up to four
  times in all. No further one is asked for once ten seconds have passed. The
  destination may see more than one connection for one call. An answer that is
  the server's own, such as a refused connection, still ends the call at once.
- A client whose relays all fail at once goes to few others. A stream that
  needs a circuit then waits while three others look for a relay that works,
  and at most three new relays are on trial or have answered within the last
  minute, not counting those the client starts by. Before, each circuit under
  way could go to a relay of its own, and every such relay learns where the
  client is. Bridges, which the application chose, are not limited.
- Streams go on soon after a network that was gone is back. While the system
  reports none, they wait, for up to a minute, and the relays the client has
  used before are tried in turn, a quarter of a second apart. Before, the Tor
  client could leave its relays alone for half a minute or more after it was
  back. This does not hold with bridges.
- The Tor client prefers six relays to enter by, in order, not three. It still
  uses the first that works, and goes on at full speed when the first three
  fail.
- A relay that stops answering without a word is left in about ten seconds.
  Streams on it hung until the application gave up, and new ones were still
  put on it. Now, once nothing it was sent is acknowledged for five seconds,
  new streams wait while it and up to three relays used before are tried. If
  only another answers, the connection ends, with the streams on it. If the
  relay itself does, the connection ends unless it goes on within seconds. New
  streams then go on by a relay that answers. If none does, the network is gone,
  and the connection is kept for up to a minute, on Windows mostly for some
  twenty seconds, so open streams outlast a short
  outage. This also holds for bridges, except behind a transport's own
  program. It needs Linux, macOS, iOS or Windows.
- After an outage of ten seconds or more, new streams go on within seconds of
  the network's return. The relay can take as long as the outage
  lasted to send again on an open connection, so new streams enter by another
  relay for a minute, while the open ones have up to a minute to go on where
  they are. With bridges, new streams wait for the connection instead.
- Streams go on within seconds of the machine's move to another network, such
  as from Wi-Fi to a mobile one. A connection whose address the machine no
  longer has is looked into after one second, not five, and replaced once a
  relay answers.
- `Event::Offline` is reported within about twenty seconds of the network
  going silent, and `Event::Online` within about a second of the first
  connection that works again. They took up to forty and ten seconds, and a
  silent network was not noticed until the system gave a connection up.
- Small data to a relay is sent at once, not held back until what came before
  it is acknowledged, and on Linux 6.15 and later the system waits at most six
  seconds before it sends again. Both are set after the application's
  `Config::on_relay_socket` has run.

### Fixed

- A session that ends no longer leaves its working folder behind when the Tor
  client writes there as it goes. In rare cases the folder stayed, for its user
  alone to read, until the application's next run removed it.

## [0.2.7] - 2026-12-28

### Changed

- A session remembers, in memory alone, the addresses the system's resolver
  last gave for a bridge's server and for the service that gives bridges. If
  a later lookup fails, or has no answer within two seconds, they are used, so
  a bridge found by its server's name can be reached again while the system's
  resolver does not work. Nothing is remembered with `Lookup::by`.

## [0.2.6] - 2026-12-28

### Added

- The obfs4 pluggable transport is built in, behind the feature `obfs4`,
  which is on by default. A bridge line that names obfs4 works without a
  program, in strict and sandboxed sessions too, and its connection is set
  up by `Config::on_relay_socket`. `Session::new` fails if the line lacks
  a parameter obfs4 needs, has one that cannot be read, or has more than
  510 bytes of them. A program given for obfs4 with `Config::transport` is
  used in place of the one built in.
- The webtunnel pluggable transport is built in, in the same way, behind
  the feature `webtunnel`, which is on by default. The lines Tor gives out
  name the bridge's web server and have a placeholder for its address. The
  server's name is then looked up outside Tor, as part of reaching Tor, and
  strict mode allows it.
- The meek pluggable transport is built in too, behind the feature `meek`,
  which is on by default. It serves the bridge lines that begin with
  `meek_lite`.
- `Config::reach`, with `Reach`: how the session reaches the Tor network.
  `Reach::direct`, the default, uses the relays alone, and `Reach::bridges`
  the bridges given alone, as `Config::bridge` does. `Reach::automatic`
  tries each way in turn, the bridges it is told to prefer first, and begins
  the next run with the one that worked. With `without_relays` it connects to
  no relay without a bridge, and with `never_direct` it does not ask for
  bridges openly either. The guide lists what each tries, in order.
  `Config::bridge` adds to the bridges an automatic session prefers. The
  state such a session keeps does not open in an earlier release, which
  discards it and starts from nothing.
- An automatic session asks the Tor Project for bridges that suit the user's
  country when nothing else works, tries them, and keeps them for its next
  runs. `Automatic::fetch_with` changes what it asks, as a `bridge::Request`
  says, and `without_fetching` has it ask nobody. The session's ways are then
  `Way::Kept` and `Way::Fetched`. This is behind the feature `fetch-bridges`,
  which is on by default.
- `Session::fetch_bridges`, and `Session::blocking_fetch_bridges`: bridges
  that the Tor Project gives, for an application to show or use itself. The
  program has one list of them, which every session returns for an hour,
  unless it can use none of them, so that it is no tool for collecting
  bridges. A program gets 10 answers, and one more every five minutes, for
  these calls and its automatic sessions together. `ErrorKind::NoBridges`
  says why there are none. `Config::on_relay_socket` sets up the connection
  to the service.
- `bridge::Request::service`, behind the features `private-network` and
  `fetch-bridges`: another service to ask, for a test network.
- `Session::set_reach`, and `Session::blocking_set_reach`: changes how a
  session reaches Tor while it runs. Its handles and its onion addresses
  stay. An automatic session goes by itself to another way, or to another
  bridge the Tor Project gave, when nothing has been carried for three
  minutes. `ErrorKind::WayChanged` is for what waited on the way that was
  left.
- `Session::way`, `Event::Trying`, `Event::NotReached` and the field `way`
  of `Event::Ready`: which way is tried, was left and is in use.
- `Session::check_bridge`, and the blocking form: tries one bridge apart
  from the session's Tor client, and returns how long it took to reach.
  A bridge that does not work fails with `ErrorKind::Bridge`, which holds
  the `bridge::Stage` it failed at.
- `Config::bridge_lookup`, with `bridge::Lookup`: who looks up the names that
  reaching Tor takes, those of a webtunnel or meek bridge's server and of the
  Tor Project's service that gives bridges. It is the system's resolver by
  default, a resolver of the application's with `Lookup::by`, or nobody with
  `Lookup::refused`. A bridge that needs a lookup that is refused fails when
  the session is created or the bridge is checked, with an error that says
  so. `Blockage::ServerNotFound` is for a start in which such a lookup found
  nothing.
- `Bridge::with_addr`: the same bridge at another address. With the address
  of its web server, a webtunnel or meek bridge is reached without a lookup.

### Changed

- Every start of a session ends. One that gets nowhere for 30 seconds, or
  has not reached the Tor network after five minutes, fails with
  `ErrorKind::TorUnreachable`, whose message says what is wrong. Before, it
  went on until the application stopped waiting for it. The next call tries
  again. Starts that the application cuts short, as with a timeout, add up:
  the next goes on with the way of the one before.
- While a session goes by bridges, it refuses any connection of its Tor
  client to an address that is neither one of theirs nor that of a
  transport's program, as it is about to be made.
- An application that turns the default features off names `obfs4`,
  `webtunnel`, `meek` and `fetch-bridges` to have them. The transports are in
  a new companion crate, `underneath-transports`.
- The default features build in the certificate authorities of Mozilla's root
  program, from the crate `webpki-roots`, under the licence
  CDLA-Permissive-2.0. An application that checks the licences of its
  dependencies has to allow it.

### Fixed

- A hosts file that lists too many names fails with an error that says so.
- A bridge given at another address, or by another transport, than in an
  earlier run that kept its state is reached. Before, the Tor client went on
  remembering it as it was, and did not connect to it.
- `Event::Offline` is reported for an outage that begins after the session
  has been connected: when the session's connections to relays are begun in
  vain. Before, it was reported only while the session had never been
  connected, or had no usable directory.

## [0.2.5] - 2026-12-26

### Added

- `TcpStream::connect_early`, and the blocking form: a stream through Tor
  that can be written before the exit relay has confirmed its connection,
  so the first data saves about one round trip. `TcpStream::connected`
  waits for the outcome, and fails as `connect` would have.

### Fixed

- A connection to an onion service that has no answer after twenty seconds
  is tried again on circuits of its own beside the first attempt, up to
  three attempts in all, and the first to connect is used. One lost answer,
  most likely just after `Session::reconnect`, could hold the connection,
  and every later one on the same handle, for more than eight minutes.

## [0.2.4] - 2026-12-26

### Changed

- The deprecation warnings of `set_linger`, `tos` and `set_tos` name the
  version that deprecated each method, 0.1.0.

## [0.2.3] - 2026-12-25

### Added

- `Session::reconnect` and `Session::blocking_reconnect`: the Tor client
  connects to its relays anew, so its traffic follows a change of the
  machine's network while the old connections still work. Open streams on
  the connections it replaces end. A relay that cannot be reached again
  keeps its connection, and the call says so.

## [0.2.2] - 2026-12-22

### Added

- A skill for coding agents, `skills/underneath/SKILL.md`, in the format
  of agentskills.io and in the crate's package: how to write and port code
  that stays inside Tor, what behaves differently from tokio and std, and
  where to read more. The guide gives the line that makes an agent read it.
- What tokio 1.55 added to `tokio::net`: `TcpListener::take_error`, and
  `UnixSocket::set_permissions` on Linux and Android, with
  `unix::Permissions` and `unix::mode_t`.

### Changed

- tokio 1.55 is the oldest release Underneath builds with, and
  `underneath-system` takes `windows-sys` 0.101 on Windows.
- The pins of `safelog` (0.10.2) and `fs-mistrust` (0.16.2) moved.
- Shutting down a `unix::pipe::Sender` closes the pipe, so its reader sees
  the end at once, as with tokio 1.55. After that a write fails with
  `BrokenPipe`, and `as_fd` and `as_raw_fd` panic.

### Fixed

- The first socket made inside async code returns an error, where it
  panicked, if the system refuses the threads of Underneath's runtime.
- The documentation of `TcpListener::reachable` said that a later call
  waits again after `NotPublished`. It returns the same error at once, so
  a loop around it, as in the `onion_server` example, never ended: to try
  again, listen on the address anew.

## [0.2.1] - 2026-12-18

### Fixed

- An account that `ServerOptions::admit` names can open the pipe for
  writing. It was given write access without the right to append, which
  every client that opens a pipe with `GENERIC_WRITE` asks for, so only
  the pipe's owner and the system could write to it. On a pipe that right
  is also the right to create instances of it, so an admitted account
  can now create instances too, and a client may connect to one in place
  of the server: admit only accounts trusted as the server is.

## [0.2.0] - 2026-12-18

### Added

- `Net::fresh`, a handle whose every connection and lookup through Tor
  takes a circuit of its own.
- `Net::with_client_key`: a handle whose connections to one onion
  service use a client key that the client holds only while they are
  made, and `ErrorKind::OnionKeyInUse` for another key of the service in
  use meanwhile.
- `local::interface_index`, the index of a network interface from its
  name, on Linux, Apple's systems, the BSDs and Windows, where the name
  is the interface's alias, such as `Ethernet`. It opens no socket.
- `TcpStream::connect_beside`, and the blocking form: another connection
  on the path a stream through an exit relay was opened on, so it leaves
  through the same exit; it fails with `ExitRefused` where that exit
  refuses the port, and chooses nothing anew.
- `named_pipe::Account`, `ServerOptions::admit` and
  `NamedPipeServer::client_account` on Windows: a pipe that admits only
  the accounts it names, by their SIDs, with its owner and the system, and
  refuses a network logon; who connected; and `connect` disconnecting a
  client of any other account.
- `OnionKey::with_client_padding`: an address that admits named clients
  lists at least that many in its descriptor, so the descriptor does not
  show how many it admits.

### Changed

- An address that admits named clients pads the entries of its
  descriptor to the next multiple of 16, as C Tor does, unless
  `OnionKey::with_client_padding` sets another count.
- A connection by name through a handle of `Net::with_ip_version` goes
  to an exit relay that reaches that version, and asks it for that
  version alone, as lookups through such a handle already did.
- `Event::Ready` says whether the client started from the kept state,
  `from_kept_state`, and how long the start took, `took`. Code that
  matches `Event::Ready` writes `Event::Ready { .. }`.
- Every input of the interface has a limit Underneath checks itself,
  before anything else reads it, and every table that calls add to has a
  total limit, past which the call fails with `InvalidInput`: 4096 names
  and 64 addresses a name in the address book; 1024 client keys and 1024
  onion keys a session; 256 bridges and 16 transports, each program with
  at most 64 arguments of 4096 bytes; 160 clients an address, of at most
  1280 read from one call; 64 ports for `Net::exit_allowing`; 1024
  addresses in a slice to connect to; host names of 254 bytes, key texts
  of 512 and paths of 4096. A hosts file that lists more than 2^20 names
  fails as one that cannot be read. An isolation key longer than 255
  bytes is held as its SHA-256 digest. `Session::add_onion_key` returns
  a `Result`.
- liblzma is built from its bundled source into every application, so a
  binary built on Underneath no longer links the build machine's own
  liblzma, and runs on machines without it.
- `runtime::Builder` never panics on what it is given: a thread name with
  a NUL byte or longer than 1024 bytes, and 0 or more than 4096 worker
  threads, make `build` fail with `InvalidInput`, and the number of
  workers is never read from `TOKIO_WORKER_THREADS`.
- `Session::forget_name` returns whether addresses were given for the
  name, as `HashMap::remove` says whether it removed anything. This
  breaks code that relies on it returning `()`, such as a function
  pointer to it; a call written as a statement compiles as before.
- The system calls that need unsafe code are in a companion crate of
  Underneath's own, `underneath-system`, released with it at the same
  version, in place of `rustix` and `machine-uid`. Underneath itself still
  forbids unsafe code. Every call checks its inputs before it and its
  outputs after it, and the machine's identifier is the same as before,
  so a kept state is found as it was. Files are also opened without
  following a link on Android and the BSDs, and a hosts file without
  waiting on Android; asking macOS for the machine's identifier waits at
  most a second.

## [0.1.2] - 2026-12-17

### Added

- `interface.json`, in the package: Underneath's own features and
  functions, item by item, each in a feature group and with a digest
  that changes when the item does. Bindings to other languages check
  themselves against it, so that a new, removed or changed function
  fails their checks until they act on it. `docs/INTERFACE.md` describes
  the format and the check.
- `OnionKey::without_clients`, which drops the clients a key admits, so
  that `with_clients` after it gives exactly the clients named.
- `Session::is_onion_listened`, which says whether an onion address still
  runs with a listener on it.
- The example `fetch_https`, which fetches a page over HTTPS with
  tokio-rustls on a stream through Tor.

### Changed

- `Session::close` called while another call to it is sealing the state
  waits until that call has finished, instead of failing at once with
  `ResourceBusy`. A process can call it at exit to finish a close already
  under way. While a start of the client is still ending, it fails with
  `ResourceBusy` as before, and that start seals the state.

## [0.1.1] - 2026-12-17

### Added

- `Config::state_folder`, to keep the state and its onion keys in a folder
  the application names, where the system has no cache folder the crate
  knows or none it may write to, and `purge_in`, to wipe what is kept
  there.
- `TcpListener::set_circuit_addresses`, which makes a listener on an
  onion address report each client's circuit as the peer address, an
  address in `100::/64`, for rate limiters and logs that need one; off by
  default. `TcpStream::onion_circuit` and `onion::Circuit` give the
  circuit as a value of its own. The blocking types have them too.
- `names::lookup_addr`, `names::lookup_addr_known` and
  `names::blocking::lookup_addr`, which look up an address's names: from
  the application's own names first, then through a Tor exit relay. An
  address the Tor client would refuse, such as one of this machine's
  network, is never sent to an exit relay, and an IPv4-mapped address is
  looked up as its IPv4 address. `NameLookup` gives the names, the hosts
  file's in its order, and where they came from.
- `Config::identity`, which gives the identity the kept state and onion
  keys are sealed for in place of the detected one, on every system; with
  it, the same identity and application open them on any machine.
- The detected identity gathers every source the system offers and
  leaves out those that do not answer: the hardware's UUID on macOS and
  Windows' `MachineGuid` through the system's own interfaces, so a
  sandbox finds them too; `/etc/hostid` and the hardware's UUID on the
  BSDs; and the hardware's UUID on Linux where it may be read. A state is
  no longer left unkept because a source could not be read.
- `Config::working_folder`, for a host that gives the application a
  folder for its working files, and `Config::sandboxed`, for a host that
  forbids starting programs; on iOS, tvOS, watchOS and visionOS every
  session is sandboxed.
- `Session::suspend`, `Session::resume` and `Session::network_changed`,
  for an application that the system suspends or whose network changes.
- `io::system_socket`, which turns a stream through Tor into a socket of
  the system's own, `io::SystemSocket`, for code that needs a descriptor.
  Closing the socket ends the stream.
- `OnionKey::to_expanded` and `ClientKey::to_bytes`, which give a key's
  secret back, as `OnionKey::from_expanded` and `ClientKey::from_bytes`
  take it, for an application that keeps keys in a store of its own.
- Every platform the bindings ship for is tested: Linux, macOS and
  Windows on x86_64 and arm64, Linux with musl, and armv7, ppc64le and
  the big-endian s390x under emulation.

### Changed

- The application's name is folded to lower case in `Config::new`,
  `purge` and `purge_in`, so names that differ only in case are one
  application on every system, as a file system that ignores case would
  make them.

### Fixed

- A kept state that could not be read after it was opened was discarded
  later as if it were broken; it is now left as it is, and the run keeps
  no state.
- The wait for the state's folder could last well past its ten seconds,
  as each retry waited anew.
- A purge could report success while leaving a copy of the state aside on
  Windows, or a file it could not overwrite.
- A permission error on the kept onion keys was reported as invalid data;
  it keeps its kind.

## [0.1.0] - 2026-12-16

The first release.

### Added

- `net`, with the items of `tokio::net`, and `net::blocking`, with those
  of `std::net`: TCP streams and listeners, sockets, UDP sockets, Unix
  sockets and pipes, and Windows named pipes. Every connection to the
  Internet goes through Tor, and names are never looked up on the
  machine.
- `Session` and `Config`: the Tor client built in, started when a
  connection first needs it, with its state kept sealed between runs
  (`Keep`), and `purge` to remove it.
- The exposure gate (`gate`): every direct connection to this machine or
  its network, Unix socket, named pipe, pluggable transport and Multipath
  TCP socket is reported through `Event`, and can be refused on its own
  or with all the others in strict mode.
- Onion services (`onion`): listening on onion addresses, keys kept
  between runs or read from and written to C Tor's files, client
  authorization with clients replaced while an address runs, addresses
  kept from being published, and defences against floods of clients.
- Bridges and pluggable transports (`bridge`), such as obfs4.
- Tor's own options on a handle: isolation keys, an exit kept for a
  host, an exit chosen for later ports, and new circuits on demand.
- Names the application keeps (`names`): an address book and the hosts
  file.
- What only direct connections have (`local`): keepalive, binding to an
  interface, the packet mark of Tor's own connections, Multipath TCP and
  datagram sockets bound for a destination.
- `runtime`, `#[underneath::main]` and `#[underneath::test]`, so a
  program never has to name tokio.
- Features: `macros` (default), `static-sqlite`, `proof-of-work` and
  `private-network`.

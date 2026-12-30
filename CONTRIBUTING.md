# Contributing to Underneath

Underneath is a networking library for Rust in which every connection is
anonymous by default. Whatever would step outside Tor's protection passes
one gate, which the application controls.

This file explains how to build and test it, how the repository is laid
out, and which rules every change must follow. The README and
[the guide](docs/GUIDE.md) describe what it does.

## Building

The crate is developed with the Rust toolchain named in
`rust-toolchain.toml`, which `rustup` installs automatically. It must also
build with the `rust-version` in `Cargo.toml`, the oldest Rust Arti builds
with; `cargo xtask ci` checks that too.

It is supported on the platforms the guide's Building section lists, each
tested by CI: Linux (glibc and musl) on x86_64 and arm64, Linux on armv7,
ppc64le and s390x under emulation, and macOS and Windows on arm64 and
x86_64. A change must pass on all of them.

It links the system's SQLite, so install its development files first,
such as `libsqlite3-dev` on Debian or Ubuntu, or build with
`--features static-sqlite` to compile it in.

```sh
cargo build
cargo test
```

## Checks

```sh
cargo xtask ci
```

A change is ready when this passes. It runs, in order:

1. `cargo fmt --check`, and `arti-boundary`, below;
2. clippy on every target, with every warning denied, for the test
   profile and for the release profile;
3. the tests of the workspace;
4. a build of the workspace with the oldest supported Rust, and of the
   crate with its optional features;
5. the documentation, and the documentation, its examples and the
   library's tests without the default features;
6. clippy with the optional features, and the library's tests and
   `tests/host_runtime.rs` with them;
7. clippy for Windows, if its target is installed;
8. `standalone`, below;
9. a check that the programs in `checks/standalone` and the examples
   name no tokio, and that the programs do not depend on it;
10. a check that the mirror below was reviewed against the tokio in
    `Cargo.lock` and the Rust in `rust-toolchain.toml`;
11. `cargo deny check`;
12. `network-audit`, below;
13. `interface`, below;
14. last, `mirror`, below, which is skipped on Windows.

On Windows, the steps that link the tests compile SQLite in with
`static-sqlite`. It needs
[`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) and the oldest
supported Rust, the `rust-version` in `Cargo.toml`
(`rustup toolchain install <rust-version> --profile minimal`)
installed, and it fetches the advisory database.

| Command | What it does | Needs |
|---------|--------------|-------|
| `cargo xtask quick [name]` | Checks a change while it is being written: `arti-boundary`, formatting, clippy and the unit tests of every crate, and prints what fails and how many tests passed. With a name, it runs only the unit tests whose paths contain it, such as `arti::silence`, and fails if none does. | |
| `cargo xtask ci` | The steps above, which include `arti-boundary`, `standalone`, `network-audit` and `mirror`. `cargo xtask ci platform` runs only what can differ from one system to another: clippy, the documentation, the tests, with and without the optional features, and the interface catalogue; `cargo xtask ci shared` runs the rest, whose result is the same on every system. It does not run `mingw`, `linux`, `musl`, `emulated`, `proof` or `lab`, which need Docker, nor `package`, `release-check` or `release-notes`, which belong to a release. | `cargo-deny`, the oldest supported Rust |
| `cargo xtask arti-boundary` | Checks every Rust file in the workspace, under any `cfg`: Arti is used only in the crate's private `arti` module, which exposes none of Arti's items through a re-export or a type alias, and names Arti's runtime traits and types only in the listed files; every function outside it that returns `impl` or `dyn` is listed; sockets are opened only in the `direct` module, and named elsewhere only as the reviewed list in `xtask/src/sockets.rs` allows; no socket is created from another socket or from its file descriptor by a trait conversion outside that module; every call to a banned name outside it is on the reviewed list, by file, spelling and count; programs are run only from the reviewed files; the environment is read, by the crate and its companion crates, only as the reviewed list in `xtask/src/environment.rs` allows, and never for a proxy, resolver or key-log variable; the lint against direct connections is silenced nowhere else, but on the module that holds tokio's or the standard library's side of a comparison test, and weakened by no manifest, cargo configuration, flag or macro; there is no other clippy configuration, and `clippy.toml` contains exactly the bans listed in `xtask/src/arti_boundary.rs`; `#![forbid(unsafe_code)]` is in the crate root; `underneath-system`, the one crate that may use unsafe code, names the system's declarations only as the reviewed list in `xtask/src/system.rs` allows, by file and full path, holds exactly the reviewed number of `unsafe` blocks and nothing else unsafe, writes no declaration of its own, inline assembly or unchecked operation, and keeps unsafe code denied with the lints that ask each block for a `SAFETY` comment and one operation; no code is under a `cfg` of clippy, rustfmt, miri, `debug_assertions` or `overflow_checks`; there is no `#[path]` except a test's path to its own support folder, and no `include!`; no socket crate is a direct dependency, none is renamed, and nothing is patched or replaced. | |
| `cargo xtask standalone` | Checks that the crate stands on its own: no document or comment presents it as a version of another library; its manifest takes nothing from the workspace, by path or from a repository, except its companion crates `underneath-macros`, `underneath-system` and `underneath-transports`, which it must take by their paths and at exactly its own version, and requires exactly the release of each Arti crate that the lock file holds; each companion crate's manifest takes nothing from the workspace at all; the parts of arti-client that the crate copies or relies on are unchanged in the arti-client being built, by a digest of each (a change to the crate's own copy is for review, not for this check); its build without optional features contains no copyleft crate except the one listed, `option-ext`; and the four container images, of `container/`, `xtask/mingw/`, `xtask/musl/` and `xtask/emulated/`, name the Rust release the repository is built with, pinned by a digest in the right form (the image itself is not fetched to compare). | |
| `cargo xtask mirror` | Builds the rustdoc JSON of the crate and of the tokio in `Cargo.lock`, with the features the workspace's build resolves, into `target/mirror`, and compares `underneath::net` with `tokio::net` item by item: paths, kinds, the methods of each type with their signatures, and trait implementations. Signatures are compared as written, by the last segment of each path, without lifetimes, and a generic parameter counts the same as `impl Trait` in its place; the first two layers of tests catch what that leaves out. It fails on any difference not on the reviewed list in `xtask/src/mirror.rs`, each with its reason, and on a listed difference that no longer occurs. It compares the items of Unix, and is skipped on Windows, whose named pipes it does not cover; `UnixDatagram`, which tokio's documentation hides, is not compared. The standard library's documentation is not available as JSON, so `blocking` is held to `std::net` by the tests alone. It needs no network beyond what cargo resolves. | |
| `cargo xtask interface` | Builds the rustdoc JSON of the crate, with the features that add to its interface, into `target/interface`, and fails unless `interface.json` lists every public item of this system once, with its kind, signature, traits, revision and digest, whether it takes the session's handle, the systems it exists on, and its group: Underneath's own features and functions, with the traits that parse, write, default or address a value, and without Rust's plumbing (`poll_` methods, vectored and buffer-filling forms, conversions to std's types and system handles) or other crates' items it re-exports. The groups are written and reviewed in `xtask/src/interface.rs`: each is a feature that every language binding offers or leaves out, or a part of the interface that is Rust's own, with the crate feature its items need, if any. Every item belongs to the group of the pattern that matches it most closely, and every pattern must match an item. With `--write`, it writes the file from this system and from Linux and Windows in containers. It runs on every system CI tests. | `--write` needs Docker |
| `cargo xtask network-audit` | Counts the network calls in every dependency's Rust source, for every platform and with every feature enabled, their reads of proxy settings and of the TLS key log file, and, listed separately, the programs they run and the values they record for the `metrics` crate, against the reviewed list in `xtask/network-surface.txt`, by file and count. It is an inventory of known spellings, in the versions of the lock file: it cannot see into C code or macro expansions, and a call in a spelling it does not know is not counted. A source file it cannot read fails it. | |
| `cargo xtask mingw` | Lints and builds the workspace for Windows with MinGW-w64 in a container, and runs the tests under Wine where Docker runs on x86_64 itself. Where Docker emulates x86_64, as under Rosetta, the tests are built but not run, because Rosetta cannot run the threads Wine starts; elsewhere they are built only. Wine is not Windows: the Windows job on GitHub is the real check. | Docker |
| `cargo xtask proof [name]` | Traces the crate's network activity through the live Tor network, in its container, and fails on anything that leaves outside Tor, on anything it cannot parse, and on anything a run leaves behind. With a name, it runs only the scenarios whose names contain it, and fails if none does. | Docker, the network |
| `cargo xtask musl` | Runs every offline test of the workspace, with every feature and SQLite compiled in, on Linux with musl in an Alpine container with no network, on the machine's own architecture. | Docker |
| `cargo xtask emulated [target]` | Builds the tests of the crate, of `underneath-transports` and of `underneath-system`, with SQLite compiled in, for Linux on armv7, ppc64le and s390x with Debian's cross compilers, and runs them under QEMU inside a container with no network, so the machine needs no emulator of its own; with a target, only that one. It skips the tests listed in `xtask/src/linux.rs`, each by its full path and for a gap of QEMU's user mode, and a unit test of xtask fails when one of them no longer names a test. s390x is big-endian. Emulation is several times slower; GitHub runs it on every push to `main`, and once a week. | Docker |
| `cargo xtask linux` | Runs every offline test of the workspace, with every feature but `static-sqlite`, on Linux in the crate's container, which has no network access, so what is Linux's own (abstract Unix names, Multipath TCP, binding to a device) runs on any machine. | Docker |
| `cargo xtask package [--keep <folder>]` | Packages the four crates in one call, as `cargo publish` does, unpacks them in a temporary folder, and runs the unpacked crate's unit tests, documentation examples and documentation build against the unpacked companions, then a small program that depends on it. A file the package leaves out, or a dependency Cargo rewrites as it packages, fails here rather than on crates.io. With `--keep`, it puts the `.crate` files and their `SHA256SUMS` in the folder. | |
| `cargo xtask package-match <folder>` | Packages the crates again and fails unless each is byte for byte the `.crate` file in the folder that its `SHA256SUMS` lists: the same commit, lock file and toolchain give the same bytes. The release runs it before publishing. | |
| `cargo xtask release-check <tag>` | Fails unless the tag can be released: `v` and the crate's version, `underneath-macros`, `underneath-system` and `underneath-transports` at the same version and each required at exactly it, no manifest keeping its crate from being published, and a changelog entry for the version with its date. | |
| `cargo xtask release-notes <version>` | Prints the changelog's entry for the version, for the release's notes. | |
| `cargo xtask lab [suite or name]...` | Runs the crate on a private Tor network of C Tor in its container, which has no network access, and traces each scenario as the proof does: a stream through an exit, a name looked up by the exit, the exit options keeping the exits they promise and a stream through an exit shut down, ended, peeked at and split, a kept state started from, discarded once shown broken and left alone when unread, a bridge alone, obfs4 with the transport built in and no program started, obfs4 with obfs4proxy as the only program started, webtunnel with the transport built in, by its web server's address with no lookup, by its name, the only one the system is asked for, and by where it was found before, once the system looks no name up, meek with the transport built in, bridges fetched on demand, once every other way has failed and through meek, dnstt with the transport built in, through a resolver over HTTPS, over TLS and over UDP and after one that does not answer, snowflake with the transport built in, by a volunteer, a bridge through snowflake's own client and a volunteer, bridges tried with and without a program that fail at the stage where each is wrong, onion services with their defences and proof of work and listened on again once their listener is gone, an address whose clients are replaced while a client holds a stream open, one kept from being published and published again, a session that reconnects to its relays, one whose relays fail, one whose network is gone for a while, one whose relay goes silent and one whose network does, with how few relays each goes to and how soon its streams go on, isolated streams over long links that lose packets and through exits that fail them, data sent early on a stream, clients told apart by their circuits, names looked up by a resolver of the application's, and sessions that fall back from a bridge to the relays, rule the relays out, and change their way while they run, when told to and by themselves. With nothing named it runs the suite `core`; "The lab's suites" below lists them. With a name, it runs only the scenarios whose names contain it, and fails if none does. | Docker |

While you work, `cargo xtask quick` and the one scenario your change
concerns are enough: `cargo xtask lab silent_relay`. Before you open a pull
request that changes how the crate connects, listens or resolves, or its
dependencies, run `cargo xtask proof` and `cargo xtask lab` once.

With `UNDERNEATH_PROOF_TRACE` or `UNDERNEATH_LAB_TRACE` set, a scenario
of the proof or the lab prints the Tor client's log, from the debug
level up, and a failing scenario shows it:
`UNDERNEATH_LAB_TRACE=1 cargo xtask lab exits`.

**The lab's suites.** A push and a release wait for `core` alone, so it
stays short:

| Suite | Holds | Runs |
|-------|-------|------|
| `core` | That nothing leaks and that each feature works | On every push and pull request, once, on Linux |
| `recovery` | How soon streams go on after a relay or the network fails | Weekly and by hand on GitHub; run it after a change to how the crate builds circuits, chooses relays or watches connections |
| `measure` | Figures to compare one version with another by | By hand only |

Put a new scenario in `core` only if it shows a promise of the crate that
no faster test can show. One that goes by the clock belongs in `recovery`
or `measure`, which are modules of `tests/lab.rs`. The lab is not run on
each platform: what differs between systems is tested by
`cargo xtask ci platform`.

**Containers.** `proof`, `lab`, `linux`, `mingw`, `musl` and `emulated`
mount the checkout read-only at `/src`, so nothing a container runs,
including a build script or a test running as root, can change it.
Downloaded crates and build output are kept in separate Docker volumes
for each check (`underneath-proof-registry`, `underneath-lab-target` and
so on), not under the checkout's `target/`, so the proof, whose container
has network access, shares nothing with the lab, which has none. All four
images are Rust's official image for the release `rust-toolchain.toml`
names, pinned by digest: the plain one, and the Alpine one for musl.

**What a trace fails on.** A scenario in the proof or the lab fails on:

- any connection that is not to a Tor relay or to a private address the
  scenario named, any datagram except to a private address it named, any
  socket other than TCP connected anywhere else, any raw, packet or ICMP
  socket, any resolver or `io_uring`, and any call it cannot parse, such
  as a socket of an unknown family or an address it could not read;
- a bind to a public address, to a private address the scenario did not
  name, or to every interface, except for the route probe, the relay
  ports, and the check that this machine still has an address, which binds a
  TCP socket to it at any port and closes it;
- a listen on anything but a bound private address;
- a second opening of a file of the user database (the first opening of
  each is allowed);
- any program started other than the scenario's own and those it names
  (a transport);
- with a transport, a connection to a loopback address for which the
  system created no socket in that run;
- a connection to a Unix socket it did not name, to a resolver's files or
  socket, or to port 53 anywhere but at a relay;
- a connection to where the proxy settings it runs with would lead;
- anything left under its home, cache and temporary folders, or new in
  `/dev/shm`, other than the kept state and onion keys of an application
  it keeps state for, and the files it names.

The lab's scenarios that look a server's name up, of a webtunnel or meek
bridge, of a dnstt bridge's resolver, of a snowflake bridge's line or of the
service that gives bridges, may ask one resolver, the lab's own, and read the
files that name it. The scenario of snowflake may also send datagrams to any
port of the lab's machines, where its volunteer is. Each fails if that resolver was asked
for any name but those the scenario needs.

A scenario that names a public address fails if that address belongs to a
relay, because a direct connection there would look like one of Tor's.

**GitHub.** `.github/workflows/pipeline.yml` holds every check that
needs no network beyond downloads, as jobs that run side by side, with
nothing done twice: `cargo xtask ci platform` on Linux, macOS and Windows,
each on x86_64 and arm64 and on the newest image GitHub offers, named
rather than taken as `-latest`; `cargo xtask ci shared` once, on Linux;
`cargo xtask musl` on both Linux architectures; `cargo xtask mingw`; the
lab; `cargo xtask emulated` for each of its targets; and
`cargo xtask package --keep`, which packages the four crates as
`cargo publish` does, rehearses them, and keeps the `.crate` files and
their SHA-256 as the run's artifact `crates`. What runs depends on the
event:

| Event | Runs |
|-------|------|
| A pull request, or a push to a branch | `ci platform` on `linux-x64-gnu`, `darwin-arm64` and `win32-x64-msvc`, `ci shared`, and the lab's suite `core` |
| A push to `main` | Every job, with the lab's suite `core` |
| Once a week, and on demand from the Actions tab | Every job, with the lab's suites `core` and `recovery` |
| A release | Nothing again, if `main` has a tested run of the tagged commit; otherwise what a push to `main` runs |

The dependencies' builds are cached by the lock
file and the toolchain, and only runs on `main` save, so a branch or pull
request reads the cache and never evicts it; a release reads none. The
container checks keep their downloads and builds in the folder that
`UNDERNEATH_CONTAINER_CACHE` names, in place of Docker volumes, so that
CI can cache them too; a cache made with another toolchain or image is
not restored. CI builds with line tables only for debug information and
without incremental compilation, which keeps builds and caches small, and
runs every step in bash, Windows included. Before a container check,
`.github/actions/docker-mirror` has the runner's Docker pull Docker Hub's
images through Google's mirror, `mirror.gcr.io`, first; every image is
pinned by digest, so it is the same image either way. `proof.yml` runs
the live proof nightly, on demand and for each release, since the live
Tor network sometimes fails on its own.
Each action is pinned by commit rather than by tag, and the token is not
left in the checkout, where a dependency's build script could read it.
Dependabot (`.github/dependabot.yml`) proposes new actions, images and
crates weekly, a week after each is released.

`deny.toml` configures `cargo deny`: advisories (including unsound
crates), licences, crates from crates.io only, crates banned because they
reach the network or run programs on their own, and dependency features
that would bring such calls in, or record values for the application's
`metrics` recorder.

## Releasing

Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
as `CHANGELOG.md` sets out: before 1.0, a change that breaks code raises
the minor version, and a patch release breaks nothing. Moving to a new
release of the Tor client is a patch release unless it changes
Underneath's own interface. Changes to the client's network
compatibility and security fixes then reach every application through
`cargo update`, with no change to its manifest.

A release is made by pushing a version tag, and `.github/workflows/release.yml`
does the rest. `underneath`, `underneath-macros`, `underneath-system` and
`underneath-transports` are released together, at one version. Only the maintainers release: the repository lets only them
create, move or delete a tag.

1. On `main`, set the version in the four manifests, and in the crate's
   requirements of its three companions (`=X.Y.Z`). If the minor version
   rises, set it in the requirement of `checks/standalone/Cargo.toml` too. Run
   `cargo metadata --format-version 1 > /dev/null`, which brings `Cargo.lock`
   in line: `cargo xtask` does not start before that. In `CHANGELOG.md`, give
   the version's entry its date: `## [X.Y.Z] - YYYY-MM-DD`.
2. Run `cargo xtask release-check vX.Y.Z` and `cargo xtask package`,
   commit, and push the commit to `main`, or merge it through a pull
   request. The release refuses a tag that is not on `main`.
3. Once `ci.yml` has passed on that commit on `main`, tag it and push the
   tag, so the release promotes that run's crates:
   `git tag vX.Y.Z && git push origin vX.Y.Z`. If only `darwin-arm64` did
   not pass, and because GitHub never found a machine for it, rerun it. If
   there is still none, run `cargo xtask ci` on that commit on macOS on
   arm64, and tag it once that passes.

The workflow then checks the tag again, and that it is on `main`; finds
`main`'s `ci.yml` run of the tagged commit, whose crates were packaged
and tested there, or runs the pipeline itself if there is none or its
crates have expired. Every job of that run must have passed, except a
`darwin-arm64` that never started, for which the release's summary asks
the maintainer who approves it for the run by hand. The workflow then
runs the live proof; packages the crates again and refuses to publish
unless each is byte for byte the one tested
(`cargo xtask package-match`); publishes the four crates to crates.io,
the companions first; makes a GitHub release with the changelog's entry
as its notes and the run the crates were tested in; and starts the
deployment of the site, underneath.dev, which reads the new release from
crates.io. For that it takes a token that lasts an hour from the
organization's GitHub App, which may only start the site's workflows;
the `site` environment, also for `v*` tags alone, holds the app's
private key. Without the key, the release skips the site and says so.
It publishes from the repository's `release` environment, which only `v*`
tags may use, and only once a maintainer has approved the run there.
crates.io trusts the workflow in that environment through trusted
publishing, and issues it a token for each release that lasts thirty
minutes, and accepts no other token for the crates. A new crate
needs one release with a token of its own before crates.io can trust the
workflow for it.

A version on crates.io can never be replaced. If a check fails before
publishing, fix it on `main`, delete the tag, and tag again. If publishing
stopped after a companion but before `underneath`, release all four at the
next patch version, since the companion's version is taken. If a published
version is broken, yank it with `cargo yank` and release a new patch
version. After a release, start the next entry in `CHANGELOG.md` under
`## [Unreleased]`.

## Repository layout

| Path | What it is |
|------|------------|
| `Cargo.toml` | The crate's manifest, at the root of the repository, and the workspace of its other members below. |
| `crates/underneath-macros` | `#[main]` and `#[test]`, which `underneath` re-exports behind its default `macros` feature: a companion crate, written with `proc_macro` alone, released with `underneath` at the same version. It, `underneath-system` and `underneath-transports` are the crates `underneath` finds by their paths, so they are built and checked together; once published, an application gets each from crates.io at that exact version. |
| `crates/underneath-system` | The system calls that need unsafe code, which `underneath` forbids in its own crate: whether a folder's file system keeps its files in memory, the flags that keep opening a file from following a link or waiting, the machine's identifier, the index of a network interface, whether the other end of a TCP connection has yet to acknowledge something and when the system sends again, a limit on how long it waits to, and on Windows which accounts may open a named pipe and which has connected. A companion crate, released with `underneath` at the same version. Every call is in `src/calls.rs`, behind a trait that the tests replace with a stand-in answering arbitrary statuses, sizes and contents; everything that reads an answer is safe code, which checks it as untrusted input. Its crate documentation lists its promises, each with the tests that check it, including `tests/promises.rs` against the real system, which CI runs on every system; `cargo xtask arti-boundary` holds it to the reviewed calls. |
| `crates/underneath-transports` | The pluggable transports built in, each behind a feature of the same name: obfs4, written from its specification and checked against vectors recorded from lyrebird, the Tor Project's own; webtunnel and meek, written after their own clients and servers, with rustls for their TLS; dnstt, written after its own client and server, with its KCP, smux, Noise handshake and HTTP/2 its own; snowflake, written after its own client, broker and server, on the same KCP and smux, with the DTLS of dimpl, and SCTP and the rest of WebRTC its own, its SCTP checked against that of sctp-proto; and, behind the feature `fetch-bridges`, the request to the service that gives bridges. A companion crate, released with `underneath` at the same version. It is given what makes a connection to the bridge, its resolver or its volunteers and opens none itself; `src/arti/built_in.rs` hands it that and answers the Tor client's request for the bridge. It treats everything a bridge sends as untrusted: slicing, arithmetic that may overflow and `as` conversions are denied by lints, and its tests feed it random and changed answers and frames, cut at random places. Its crate documentation lists its promises. |
| `checks/standalone` | Programs that use the crate as an application would, built and never run, except the tests, which reach nothing beyond this machine: a TLS client with tokio-rustls, a server that serves each connection on a task of its own, a blocking client and two `#[underneath::test]`s. `cargo xtask ci` fails if any of them names tokio or depends on it. |
| `examples/` | Short programs a newcomer can run with `cargo run --example <name>`: a fetch and an echo server with `net` and with `net::blocking`, a fetch over HTTPS with tokio-rustls, and an onion echo server with its client. `cargo xtask ci` builds and lints them and never runs them, since five of them reach the Tor network, and fails if any of them names tokio. |
| `src/runtime.rs` | The runtime async code runs on: `Runtime`, `Builder`, `Handle`, `spawn`, `JoinHandle` and `JoinError`, on tokio's runtime. Also the crate's own runtime, which every async socket is registered with and the Tor client runs on, whatever runtime the application uses. |
| `src/direct.rs` | The only module that opens a socket outside Tor, after the gate, and where every connection on a TCP listener and every datagram on a UDP socket is accepted and checked by its source address: anything from a public address is dropped there. A Unix socket has no network address to check, so `src/net/unix/` accepts and receives on Unix sockets itself. The only place where the ban on direct calls is lifted. |
| `src/arti/` | The only module that may use Arti: the client, the runtime its tasks and timers run on, the relay connections (Arti is given no listener, datagram socket or Unix socket), and Arti's checks of files and of whether a program is safe to run. `trial.rs` tries one bridge apart from the client, for `Session::check_bridge`. |
| `src/session.rs` | The session: its start and its end, the way it goes by, its events, and what its Tor client may connect to. |
| `src/metrics.rs` | `Metrics` and `Condition`, and the counts they are read from. |
| `src/reach.rs`, `src/pathfinder.rs` | `Reach`, the order in which each mode tries its ways, and when a way is left for the next. |
| `src/fetch.rs`, `src/lookup.rs` | The request to the service that gives bridges, with the program's one list of them; and who looks up the names that reaching Tor takes, with what a session remembers of the system's answers. |
| `src/gate.rs` | The gate: the exposures, the zones of addresses, and what a session or a handle admits. |
| `src/working_dir.rs` | The folder the Tor client works in, and the clean-up of those that ended runs left. |
| `src/names.rs` | The address book and the hosts file, read as a file with a size limit and cached until the file's size or dates change; and the names that are local by their form. |
| `src/state/deflate.rs` | Raw DEFLATE (RFC 1951), which compresses the kept state: a decoder that reads every block type and stops at a limit on its output, and an encoder with hash chains and dynamic Huffman blocks. |
| `src/combinators.rs` | Waiting for a stream's next item, and for two futures at once. Of the `futures` crates, the crate uses only the traits that Arti's interfaces name. |
| `clippy.toml` | The ban on the calls that create, bind, connect, listen on, send from or accept a socket, open or create a named pipe or open a FIFO, or look up a name; on the calls that take in traffic from any source: `accept`, `poll_accept` and `incoming` on the TCP listeners of std, tokio and mio, the `recv*` and `peek*` methods of their UDP sockets, socket2's `accept*`, `recv*` and `peek*` on any socket, and rustix's `accept*`, `recv`, `recvfrom` and `recvmsg`; and on the options that widen what a socket reaches or accepts: broadcast, multicast, the outgoing interface or packet mark, IPv4 on an IPv6 socket, a non-local address, and custom headers. Not banned: accepting and receiving through std's and tokio's Unix socket types, which `src/net/unix/` does, sending on a connected socket, and socket pairs. |
| `tests/boundary.rs` | The boundary, tested offline through the public interface. |
| `tests/bounds.rs` | The limits on what an application gives, tested through the public interface. |
| `tests/traits.rs` | The auto traits of the public interface, checked when the tests are built. |
| `tests/host_runtime.rs` | The async types in the tokio runtimes an application may run, with and without their drivers, and in the crate's own: sockets on loopback, a start of the Tor client on a private network that is not there, and the session dropped inside the runtime, with no panic on any thread. |
| `tests/mirror_tokio.rs`, `mirror_std.rs` | The same code, written once, compiled against `tokio::net` and `underneath::net`, and against `std::net` and `underneath::net::blocking`: every item of the model, with arguments and results at their exact types, and the traits each type implements. A renamed item, a changed type, a dropped trait or a moved item fails to compile. |
| `tests/differential_tokio.rs`, `differential_std.rs` | The same scenarios, run through tokio or the standard library and through the crate, on loopback and in a scratch folder, with what each observes compared: bytes, error kinds and fixed messages, peeks, shutdowns, readiness, timeouts, datagrams, addresses, Unix sockets and pipes. Each difference the gate makes is asserted on its own. |
| `tests/fixtures/` | Data that the unit tests read: DEFLATE streams that another encoder wrote, and a state sealed with them. |
| `tests/proof.rs` | The guarantee, tested at run time through the live Tor network under `strace`. |
| `tests/support/trace.rs` | Shared by the proof and the lab: running a scenario under `strace`, parsing its record into the calls that matter, checking them, and checking what the run left behind. |
| `tests/lab.rs`, `tests/lab/network.rs` | The lab: its scenarios, and the private Tor network they run on. |
| `assets/underneath.svg` | The logo the README shows, from its address on GitHub, since crates.io shows no image by a relative path. It is not in the crate's package. |
| `container/Dockerfile` | The image the proof and the lab run in: Rust's official image, by digest, with `strace`, C Tor, obfs4proxy, the Tor Project's webtunnel server, meek's own server, dnstt's own server and every part of snowflake, which a stage of its own builds from source, nginx in front of it, and the tools the lab's network is built from. |
| `docs/GUIDE.md` | The guide: usage, the guarantees, configuration, Tor's own features, the forensic footprint, the limitations and building. |
| `docs/STATE.md` | What is kept of Arti's files between runs. |
| `docs/INTERFACE.md` | The format of `interface.json`, and how a binding checks itself against it. |
| `skills/underneath/SKILL.md` | What a coding agent needs to know to write code with the crate, for the users of the crate, in the format of [agentskills.io](https://agentskills.io/specification). Keep it short, and in step with the interface and the guide: its code is compiled as documentation tests of the crate, and a test of `xtask` checks its form and that its links lead to files and headings that exist. |
| `xtask` | The checks above. No Makefile and no shell scripts. `arti_boundary.rs` holds the boundary checks and the list of bans; `sockets.rs` scans every source file, under any `cfg`, for sockets, banned calls and programs run; `environment.rs` holds the list of environment variables the crate reads; `standalone.rs` and `arti_copies.rs` keep the crate independent and its copies of arti-client current; `mirror.rs` compares `net` with `tokio::net` and holds the reviewed differences and the tokio and Rust releases they were reviewed against; `network_audit.rs` scans the dependencies; `json.rs` reads the JSON that `cargo metadata` and rustdoc write; `linux.rs` runs the containers; `interface.rs` writes and checks `interface.json`, and holds its groups; `system.rs` holds the reviewed calls of `underneath-system`; `skill.rs` checks the skill's form and links; `release.rs` holds `package`, `package-match`, `release-check` and `release-notes`; `source.rs` reads Rust source into tokens for the checks that scan it. |
| `xtask/mingw/Dockerfile` | The image for `cargo xtask mingw`: MinGW-w64, and Wine on x86_64. |
| `deny.toml` | The `cargo deny` configuration. |
| `interface.json` | The catalogue of the public interface, which `cargo xtask interface` writes and checks, and which the crate's package carries, for bindings to other languages to check themselves against. |
| `xtask/network-surface.txt` | The reviewed network calls of every dependency. Change it only after reading the code. |
| `.github/` | The workflows, Dependabot's configuration, the issue forms for bugs and feature requests, which send vulnerabilities to a private report, and the pull request checklist. |

## Rules every change follows

1. **Only private traffic leaves outside Tor.** No name the application
   uses is looked up on this machine. Nothing reaches a public address
   except through Tor. What it takes to reach Tor is apart from this: the
   Tor client's connections to its relays and bridges, and the lookup of a
   webtunnel or meek bridge's own server, a dnstt bridge's resolver or a
   server in a snowflake bridge's line, which `src/direct.rs` makes for a name
   from the bridge's line and for no other. The datagrams of a dnstt or snowflake
   bridge go through `src/direct.rs` too, and never to an address that is not on
   the Internet. A request for bridges is
   part of it too, with the lookup of the service's name.
   Only private addresses the application gives, and Unix sockets, named
   pipes and FIFOs on this machine, are reached directly, through the gate,
   from `src/direct.rs`, and anything arriving from a public address
   outside Tor is dropped there unread. A Unix socket has no network
   address to check, so `src/net/unix/` accepts and receives on it.
   Only the direct module lifts the ban `clippy.toml` puts on direct
   calls, including accepting on a TCP listener, receiving on a UDP
   socket, and the options that widen a socket. The comparison tests
   lift it on the module that holds tokio's or the standard library's
   side, on loopback and in a scratch folder only; the crate's side stays
   under it. `cargo xtask arti-boundary` holds every call to a banned
   name outside that module, under any `cfg`, to a reviewed list, and
   does the same for the programs the crate runs and the environment
   variables it reads: no proxy, resolver or key-log variable is ever
   read.
2. **Every exposure goes through the gate**, in `src/gate.rs`, before it
   happens. The one socket on loopback that is not an exposure is a
   system socket's own pair, which joins two ends of the process: on
   Windows, a listener for one connection, checked to be its own.
3. **Keep Arti private.** Let no Arti type, error, configuration or log
   line appear in the public interface.
4. **Use Arti as published.** Don't change a line of Arti's code, and
   don't patch, replace or rename an Arti crate. The manifest requires
   exactly the release of each Arti crate that is built and checked, which
   `cargo xtask standalone` enforces.
5. **Don't edit Arti's files**, except as `docs/STATE.md` describes: to prune
   a copy of the directory database, and to remove from the guard set, before
   a client starts, the bridges given at another address or by another
   transport than before.
6. **Start fresh after every state failure.** Don't repair a state or
   retry with it. A state has failed only once a start from nothing has
   succeeded; until then, leave it as it is and seal nothing over it.
7. **Leak nothing about the machine or the user** that a program can
   hold back.

## Code style

- **`net` mirrors `tokio::net`, and `net::blocking` mirrors `std::net`.**
  Whatever tokio or std provides there, Underneath provides at the same
  path, with the same name, generic parameters, arguments, return types,
  traits and meaning, so that code written for them behaves the same.
  Three layers check it: `tests/mirror_tokio.rs` and `tests/mirror_std.rs`
  compile the same code against both; `tests/differential_tokio.rs` and
  `tests/differential_std.rs` run the same scenarios through both and
  compare what each observes; and `cargo xtask mirror` compares `net`
  with tokio's documentation, item by item. A new minor release of tokio
  or Rust (a patch release is not compared) fails `cargo xtask ci` until
  the mirror is reviewed against it:
  run `cargo xtask mirror`, review what differs, extend the tests for
  anything new, and update the releases recorded in `xtask/src/mirror.rs`.
  - **Every public item has a group.** A new public item fails
    `cargo xtask interface` until a group in `xtask/src/interface.rs`
    holds it; a new feature is a new group. Then run
    `cargo xtask interface --write`, and commit `interface.json` with the
    change. The language bindings check themselves against it item by
    item, so choose groups for what a user of any language gets. When an
    item's behaviour changes in a way a binding must follow and its
    signature does not, raise its revision in `REVISIONS`, so each
    binding is told to review it. `docs/INTERFACE.md` describes the file.
  - **Constructors take the handle.** Every constructor that reaches the
    network or the machine takes the session handle, `&Net`, first. One
    that reaches nothing, such as `UnixStream::pair`, keeps tokio's or
    std's signature.
  - **Unsupported, never made up.** Where Tor cannot do something, the
    call fails with `io::ErrorKind::Unsupported`, saying what it was.
    That, refusals by the gate and the differences listed under
    Compatibility in the guide are the only ways behaviour differs. Each
    is documented where it occurs. A value is never made up.
  - **Never remove** an item tokio or std has, change what it means, or
    change the form of what it returns. Deprecated items are kept,
    deprecated in the same way.
  - **Additions widen, or are listed.** An existing input may be made to
    accept more, as `bind` and `connect` accept onion addresses. A new
    method may be added to a mirrored type only where a capability Tor
    gives that same type needs it, under a name tokio and std do not use.
    Each addition is considered carefully and listed in the type's
    documentation under "Additions".
  - **Everything else belongs in Underneath's own modules.**
- A stream through Tor sends data as it is written: the crate's stream
  flushes each write, and a flush that cannot finish immediately is
  continued by a task on the crate's own runtime, even after the stream is
  dropped, for up to thirty seconds once the last handle is gone. The
  stream is then ended, leaving the rest unsent, at most one cell.
- Re-export only things that reach nothing: traits and plain values.
- Prefer your own code to a thin dependency. A new dependency needs a
  reason, stated in the change that adds it. The macros are written with
  `proc_macro` alone, without `syn` or `quote`.
- `underneath::runtime` and the macros add only what a networking program
  needs to run its async code. A program that wants timers, channels or
  files takes them from tokio, and they work in the crate's runtime.
- Write only what a user of the crate needs.
- Every public item has a doc comment that says what it does.
- Errors are typed. No `unwrap` or `expect` outside tests, except where
  failure is impossible and a comment explains why.
- Comments explain why. No `unsafe` in the crate, which forbids it. A system
  call that needs it goes in `underneath-system`, one operation to a block,
  with its inputs checked before the call, and is added to the reviewed
  list in `xtask/src/system.rs`. What the call gives back is untrusted
  input: its lengths, counts, sizes, text and fields are checked, with
  checked arithmetic, before any other code sees them.
- Tests pass with no network access.
- Documentation describes what exists.
- A change that a user of the last release would notice adds a line to
  [CHANGELOG.md](CHANGELOG.md) under Unreleased: what changed, and for a
  break, how to move over.

## Writing documentation and comments

Write plain, direct technical English, in the style of the Rust standard
library's documentation: short sentences, the active voice, and no
marketing words or filler. Describe what the code does, not how it came
to be. The first line of a doc comment is a one-sentence summary in the
third person ("Returns the …", "Opens a …"), followed by a blank line and
any detail. Comments explain why the code does what it does, not what it
does.

## Commit messages

The first line names the area the commit changes, then a colon and a
sentence in the imperative, lowercase after the colon, with no full stop
and within about 72 characters:

```text
onion: read client keys from a ClientOnionAuthDir
state: discard a kept state that fails to open
```

After a blank line, the body says why, where the first line does not.
A change to the whole crate, such as a release, names no area:
"Release 0.1.0".

The areas:

- `net`, `runtime`, `gate`, `onion`, `names`, `local`, `bridge` and
  `io`: the public modules, `net::blocking` under `net`;
- `session`: `Session`, `Config`, `Event` and the crate's errors;
- `state`: what is kept between runs, and the working folder;
- `client`: how the crate drives its Tor client;
- `macros`: `underneath-macros`;
- `system`: `underneath-system`;
- `transports`: `underneath-transports`;
- `docs`, `examples`, `tests`, `xtask`, `ci` and `deps`.

Pull requests are merged by squashing or rebasing. A squashed pull
request with more than one commit takes its title as the commit's first
line, so give the title the same form.

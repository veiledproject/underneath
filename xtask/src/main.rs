//! Project automation for Underneath, run as `cargo xtask <task>`.

#![forbid(unsafe_code)]

mod arti_boundary;
mod arti_copies;
mod environment;
mod interface;
mod json;
mod linux;
mod mirror;
mod network_audit;
mod release;
mod skill;
mod sockets;
mod source;
mod standalone;
mod system;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const USAGE: &str = "\
Usage: cargo xtask <task>

Tasks:
  quick [name]    Check a change while it is being written: the boundaries of
                  arti-boundary, formatting, clippy and the unit tests, printing
                  what fails and how many tests passed; with a name, only the
                  unit tests whose paths hold it
  ci [part]       Run every check a change must pass: formatting, clippy for the
                  profile that is tested and the one that ships, the tests, with
                  and without the optional features, a build with the oldest
                  Rust the crate supports, with and without them, clippy for
                  Windows where its target is installed, the documentation, with
                  and without the default features, the checks below, that the
                  programs in checks/standalone and the crate's examples name no
                  tokio and the programs do not depend on it, cargo-deny, that the
                  mirror below was reviewed against the tokio and the Rust that are
                  built, the mirror itself, and the interface catalogue. With
                  `platform`, only what can differ from one system to another:
                  clippy, the documentation, the tests, with and without the
                  optional features, and the interface catalogue. With
                  `shared`, the rest, whose result is the same on every system,
                  which CI runs on one
  network-audit   Check dependencies' network calls, their reads of proxy settings and
                  of the TLS key log's file, the programs they run, and the values
                  they record for the metrics crate, with every feature on, against
                  the reviewed list (--print shows what the scan finds)
  arti-boundary   Check, in every Rust file of the workspace, whatever its cfg: that
                  Arti is used only in the crate's arti module, which is private, gives
                  the crate none of Arti's items by a re-export or a type alias, and
                  names Arti's own runtime only in the reviewed files; that no function
                  outside it returns a type it does not name, but for those listed;
                  that sockets of the standard library, tokio, socket2, mio, rustix,
                  libc and nix are opened only in its direct module, named elsewhere
                  only in the reviewed files, and that a call by any name of the ban
                  is made only where reviewed, as many times; that a program is run
                  only from the reviewed files; that the environment is read only as
                  the reviewed list has it, and no proxy, resolver or key-log variable
                  ever; that no code is under cfg(clippy) or a profile's cfg, or
                  brought in by #[path] or include!; and that the lint that bans
                  direct calls is silenced nowhere else, but on the side a comparison
                  test compares the crate with, weakened by no manifest, cargo
                  configuration, flag or macro, with unsafe code forbidden, no socket
                  crate a direct dependency, none taken under another name or
                  patched, and clippy.toml banning every path of the list, and
                  no other
  standalone      Check that the crate stands on its own: no phrase presents it
                  as a version of another library; its manifest takes nothing from
                  the workspace, by a path or from a repository, but its
                  companion crates at its own version, whose manifests take nothing
                  from the workspace at all, and asks for exactly the release of
                  each of Arti's crates that is built; its copies of
                  arti-client's private parts are those of that arti-client; its
                  build without optional features holds no copyleft crate but the
                  one listed; and the containers' images are of the Rust the
                  repository is built with
  mirror          Build the rustdoc JSON of the crate and of tokio, compare
                  underneath::net with tokio::net item by item, and fail on any
                  difference not on the reviewed list, or a reviewed one that no longer
                  occurs; blocking is held to std::net by the tests alone (needs no
                  network beyond what cargo resolves)
  interface [--write]
                  Fail unless interface.json lists the public interface on this
                  system, each item in the group xtask/src/interface.rs gives it,
                  as the bindings check themselves against; with --write, write
                  it from this system, Linux and Windows, in containers (needs
                  Docker)
  mingw           Build and lint the workspace for Windows with MinGW-w64 in a
                  container, and, where Docker is of x86_64 itself, run the crate's
                  tests under Wine; elsewhere they are built only (needs Docker;
                  Wine is not Windows)
  package [--keep <folder>]
                  Package the four crates as cargo publish does, unpack them, and
                  build, test and document the unpacked crate against the unpacked
                  companions, with a program that uses it; with --keep, put the
                  .crate files and their SHA256SUMS in the folder (needs no network
                  beyond what cargo resolves)
  package-match <folder>
                  Package the crates again and fail unless each is byte for byte the
                  .crate file in the folder that SHA256SUMS lists
  release-check <tag>
                  Fail unless the tag can be released: v and the crate's version, its
                  companions at that version and required at exactly it, no
                  manifest kept from publishing, and a dated changelog entry
  release-notes <version>
                  Print the changelog's entry for the version
  linux           Run every offline test of the workspace, with every feature
                  but static-sqlite, on Linux in the crate's container, so what
                  is Linux's own runs on any machine (needs Docker; no network once its image is built)
  musl            Run every offline test of the workspace, with every feature and
                  SQLite built in, on Linux with musl in Alpine, on the machine's own
                  architecture (needs Docker; no network once its image is built)
  emulated [target]
                  Build the tests of the crate, underneath-transports and
                  underneath-system for
                  Linux on armv7, ppc64le and s390x with Debian's cross compilers,
                  and run them under QEMU in a container, so the machine needs no
                  emulator; with a target, only that one (needs Docker; no network
                  once its image is built)
  proof [name]    Trace the crate's network through the live Tor network, and fail on
                  any leak outside Tor (needs Docker and the network); with a name,
                  only the scenarios whose names hold it
  lab [suite|name]...
                  Run the crate on a private Tor network of its own, in its container,
                  each scenario traced for leaks (needs Docker; no network once its
                  image is built). The suites: core, which runs when none is named and
                  on every push; recovery, how soon streams go on after a failure; and
                  measure, figures to compare versions by. With a name, only the
                  scenarios whose names hold it
";

enum Step {
    Cargo(&'static [&'static str]),
    NetworkAudit,
    ArtiBoundary,
    Standalone,
    NoTokio,
    Windows,
    OldestRust,
    MirrorReviewed,
    Mirror,
    Interface,
}

/// Which part of `cargo xtask ci` a step belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// A check whose result can differ from one system to another, through
    /// code compiled for one system only: CI runs it on every system.
    Platform,
    /// A check whose result is the same on every system, such as the
    /// formatting, the oldest Rust or the dependencies' licences: CI runs it
    /// on one.
    Shared,
}

/// The checks that `cargo xtask ci` runs, in order, each with its scope.
const CI_STEPS: &[(Scope, Step)] = &[
    (Scope::Shared, Step::Cargo(&["fmt", "--all", "--check"])),
    (Scope::Shared, Step::ArtiBoundary),
    (
        Scope::Platform,
        Step::Cargo(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "--deny",
            "warnings",
        ]),
    ),
    // The release profile, which applications ship. Clippy sees only what
    // one build compiles, and the ban on direct calls must hold here too.
    (
        Scope::Shared,
        Step::Cargo(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--release",
            "--locked",
            "--",
            "--deny",
            "warnings",
        ]),
    ),
    (
        Scope::Platform,
        Step::Cargo(&["test", "--workspace", "--locked"]),
    ),
    (Scope::Shared, Step::OldestRust),
    (
        Scope::Platform,
        Step::Cargo(&["doc", "--workspace", "--no-deps", "--locked"]),
    ),
    // Without the default features, which take the attribute macros away:
    // the documentation and its examples hold without them.
    (
        Scope::Shared,
        Step::Cargo(&[
            "doc",
            "--package",
            "underneath",
            "--no-deps",
            "--no-default-features",
            "--locked",
        ]),
    ),
    (
        Scope::Shared,
        Step::Cargo(&[
            "test",
            "--package",
            "underneath",
            "--doc",
            "--no-default-features",
            "--locked",
        ]),
    ),
    // Without the transports built in, which leaves out other code.
    (
        Scope::Shared,
        Step::Cargo(&[
            "test",
            "--package",
            "underneath",
            "--lib",
            "--no-default-features",
            "--locked",
        ]),
    ),
    // The optional features: the lab's private network, and proof of work
    // for onion addresses.
    (
        Scope::Platform,
        Step::Cargo(&[
            "clippy",
            "--package",
            "underneath",
            "--all-targets",
            "--features",
            "private-network,proof-of-work",
            "--locked",
            "--",
            "--deny",
            "warnings",
        ]),
    ),
    // The library's tests, and the start of the Tor client in every host
    // runtime, which needs a private network to reach nothing.
    (
        Scope::Platform,
        Step::Cargo(&[
            "test",
            "--package",
            "underneath",
            "--lib",
            "--test",
            "host_runtime",
            "--features",
            "private-network,proof-of-work",
            "--locked",
        ]),
    ),
    (Scope::Shared, Step::Windows),
    (Scope::Shared, Step::Standalone),
    (Scope::Shared, Step::NoTokio),
    (Scope::Shared, Step::MirrorReviewed),
    (Scope::Shared, Step::Cargo(&["deny", "check"])),
    (Scope::Shared, Step::NetworkAudit),
    // The catalogue of the interface, whose items differ between systems.
    (Scope::Platform, Step::Interface),
    // Last, since it builds tokio's documentation.
    (Scope::Shared, Step::Mirror),
];

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("quick") => quick(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("ci") => ci(std::env::args().nth(2).as_deref()),
        Some("network-audit") => network_audit::run(
            &workspace(),
            std::env::args().nth(2).as_deref() == Some("--print"),
        ),
        Some("arti-boundary") => arti_boundary::run(&workspace()),
        Some("standalone") => standalone::run(&workspace()),
        Some("mirror") => mirror::run(&workspace()),
        Some("interface") => interface::run(
            &workspace(),
            std::env::args().nth(2).as_deref(),
            std::env::args().nth(3).as_deref(),
        ),
        Some("mingw") => linux::mingw(&workspace()),
        Some("lab") => linux::lab(&workspace(), &std::env::args().skip(2).collect::<Vec<_>>()),
        Some("linux") => linux::linux_tests(&workspace()),
        Some("musl") => linux::musl(&workspace()),
        Some("emulated") => linux::emulated(&workspace(), std::env::args().nth(2).as_deref()),
        Some("package") => match (std::env::args().nth(2).as_deref(), std::env::args().nth(3)) {
            (None, _) => release::package(&workspace(), None),
            (Some("--keep"), Some(folder)) => {
                release::package(&workspace(), Some(Path::new(&folder)))
            }
            _ => Err("package takes nothing, or --keep and a folder".to_owned()),
        },
        Some("package-match") => match std::env::args().nth(2) {
            Some(folder) => release::package_match(&workspace(), Path::new(&folder)),
            None => Err("package-match needs the folder of the tested crates".to_owned()),
        },
        Some("release-check") => match std::env::args().nth(2) {
            Some(tag) => release::check(&workspace(), &tag),
            None => Err("release-check needs a tag, such as v0.1.0".to_owned()),
        },
        Some("release-notes") => match std::env::args().nth(2) {
            Some(version) => release::notes(&workspace(), &version),
            None => Err("release-notes needs a version, such as 0.1.0".to_owned()),
        },
        Some("proof") => linux::proof(&workspace(), std::env::args().nth(2).as_deref()),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Returns the workspace root.
///
/// `cargo run` sets `CARGO_MANIFEST_DIR` for the running program, so the path
/// stays correct even if the repository has moved since xtask was built.
fn workspace() -> PathBuf {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    match manifest_dir.parent() {
        Some(root) => root.to_path_buf(),
        None => manifest_dir,
    }
}

/// Returns a command for the Cargo that runs xtask, in the workspace root.
fn cargo() -> Command {
    let mut cargo = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo.current_dir(workspace());
    cargo
}

/// Prints `command`, runs it with its output shown, and fails if it fails.
fn run(command: &mut Command) -> Result<(), String> {
    let (name, line) = shown(command);
    eprintln!("==> {line}");
    let status = command
        .status()
        .map_err(|error| format!("could not run {name}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{line} failed"))
    }
}

/// Returns the name of `command`'s program and its full command line.
fn shown(command: &Command) -> (String, String) {
    // Cargo is run by its full path but shown by name only.
    let program = Path::new(command.get_program());
    let name = program.file_stem().unwrap_or(program.as_os_str());
    let name = name.to_string_lossy().into_owned();
    let mut line = name.clone();
    for arg in command.get_args() {
        line.push(' ');
        line.push_str(&arg.to_string_lossy());
    }
    (name, line)
}

/// Adds the Rust files under `dir`, a crate's folder, to `out`.
///
/// Skips the build output, which is the `target` folder directly in `dir`,
/// where Cargo looks for no source; a `target` folder deeper down may be a
/// module or a test like any other, and is read. Also skips `.git` and,
/// with `top`, the folders directly in `dir` that hold tests, benchmarks
/// and examples.
///
/// A folder or entry that cannot be read fails it, with its path: a file
/// left out would go unchecked.
fn rust_files(dir: &Path, top: bool, out: &mut Vec<PathBuf>) -> Result<(), String> {
    files_under(dir, true, top, out)
}

/// Adds the Rust files of the package at the workspace's root to `out`.
///
/// The root package's folder is the whole repository, so the folders that
/// hold the other members, given relative to the workspace, are left out:
/// each member's files are read once, as that member's.
fn root_package_files(
    workspace: &Path,
    members: &[String],
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let held_elsewhere = |name: &str| {
        members
            .iter()
            .any(|member| member.split('/').next() == Some(name))
    };
    for entry in read_entries(workspace)? {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != ".git" && name != "target" && !held_elsewhere(&name) {
                files_under(&path, false, false, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Returns the entries of the folder `dir`, failing with its path on any
/// that cannot be read.
fn read_entries(dir: &Path) -> Result<Vec<std::fs::DirEntry>, String> {
    std::fs::read_dir(dir)
        .and_then(Iterator::collect)
        .map_err(|error| format!("could not read the folder {}: {error}", dir.display()))
}

fn files_under(dir: &Path, root: bool, top: bool, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in read_entries(dir)? {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            let skipped = name == ".git"
                || (root && name == "target")
                || (root && top && (name == "tests" || name == "benches" || name == "examples"));
            if !skipped {
                files_under(&path, false, top, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The Windows target that clippy checks in `cargo xtask ci`.
const WINDOWS_TARGET: &str = "x86_64-pc-windows-msvc";

/// Runs clippy for Windows, so that code compiled only there is held to the
/// same lints, including the ban on calls that connect without Tor.
///
/// This needs the target's standard library (installed once with `rustup
/// target add`, which needs the network) and a C compiler for the target,
/// which dependencies' build scripts call. If the target is not installed,
/// the step says so and is skipped, because clippy cannot check code the
/// compiler has no library for.
fn windows_lints() -> Result<(), String> {
    let installed = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map_or_else(String::new, |output| {
            String::from_utf8_lossy(&output.stdout).into_owned()
        });
    if !installed.lines().any(|line| line.trim() == WINDOWS_TARGET) {
        eprintln!(
            "==> clippy for Windows: skipped, the target is not installed \
             (rustup target add {WINDOWS_TARGET})"
        );
        return Ok(());
    }
    run(cargo().args([
        "clippy",
        "--workspace",
        "--all-targets",
        "--locked",
        "--target",
        WINDOWS_TARGET,
        "--",
        "--deny",
        "warnings",
    ]))
}

/// Returns the arguments a step that links the crate's tests adds on
/// Windows, which has no system SQLite for Arti's directory cache: the
/// feature that compiles SQLite in, as `cargo xtask mingw` does for its
/// tests. Elsewhere the system's SQLite is linked, as in a build without
/// features.
fn sqlite_where_none_is_installed() -> &'static [&'static str] {
    if cfg!(windows) {
        &["--features", "underneath/static-sqlite"]
    } else {
        &[]
    }
}

/// Returns the oldest Rust the crate builds with, the workspace's
/// `rust-version`.
///
/// It follows the oldest Rust that Arti builds with, not the toolchain the
/// project is built and linted with, so that an application on an older
/// Rust can use the crate as soon as it can use Arti.
fn oldest_rust(workspace: &Path) -> Result<String, String> {
    let manifest = std::fs::read_to_string(workspace.join("Cargo.toml"))
        .map_err(|error| format!("could not read Cargo.toml: {error}"))?;
    manifest
        .lines()
        .find_map(|line| {
            line.strip_prefix("rust-version = \"")?
                .strip_suffix('"')
                .map(str::to_owned)
        })
        .ok_or_else(|| "Cargo.toml names no rust-version".to_owned())
}

/// Builds everything with the oldest Rust the crate supports, so that
/// nothing newer slips in. Clippy on the pinned toolchain catches newer
/// library calls but not newer language features. A separate target folder
/// keeps the two compilers' builds apart.
fn oldest_rust_builds(workspace: &Path) -> Result<(), String> {
    let version = oldest_rust(workspace)?;
    let installed = Command::new("rustup")
        .args(["run", &version, "rustc", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !installed {
        return Err(format!(
            "Rust {version}, the oldest the crate supports, is not installed \
             (rustup toolchain install {version} --profile minimal)"
        ));
    }
    let target = workspace.join("target").join("oldest-rust");
    run(Command::new("rustup")
        .args(["run", &version, "cargo"])
        .args(["build", "--workspace", "--all-targets", "--locked"])
        .args(sqlite_where_none_is_installed())
        .current_dir(workspace)
        .env("CARGO_TARGET_DIR", &target))?;
    // The optional features too, whose code the default build leaves out.
    run(Command::new("rustup")
        .args(["run", &version, "cargo"])
        .args([
            "build",
            "--package",
            "underneath",
            "--all-targets",
            "--locked",
        ])
        .args(["--features", "private-network,proof-of-work"])
        .args(sqlite_where_none_is_installed())
        .current_dir(workspace)
        .env("CARGO_TARGET_DIR", &target))
}

/// `cargo xtask quick`: what to run while writing a change. It prints nothing
/// of a step that passes but the counts of its tests.
fn quick(names: &[String]) -> Result<(), String> {
    const FEATURES: &str = "underneath/private-network,underneath/proof-of-work";
    let name = one_name(names)?;
    let mut tests = vec!["test", "--quiet", "--workspace", "--lib", "--bins"];
    tests.extend(["--locked", "--features", FEATURES]);
    tests.extend(sqlite_where_none_is_installed());
    tests.extend(name);
    let clippy = [
        "clippy",
        "--quiet",
        "--workspace",
        "--all-targets",
        "--locked",
        "--features",
        FEATURES,
        "--",
        "--deny",
        "warnings",
    ];
    // Quick to run, and slow to learn from `ci`.
    arti_boundary::run(&workspace())?;
    for step in [&["fmt", "--check"][..], &clippy, &tests] {
        let output = cargo()
            .args(step)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("cargo {}: {error}", step[0]))?;
        let said = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            println!("{said}{}", String::from_utf8_lossy(&output.stderr));
            return Err(format!("cargo {} failed", step[0]));
        }
        let passed = said.lines().filter_map(passed).sum::<usize>();
        if step[0] == "test" && passed == 0 {
            return Err("no unit test has that name".to_owned());
        }
        if step[0] == "test" {
            println!("{passed} unit tests passed");
        }
    }
    Ok(())
}

/// Returns the one name among `names`, if there is any: Cargo takes no second,
/// and would read one that begins with a hyphen as an option.
fn one_name(names: &[String]) -> Result<Option<&str>, String> {
    match names {
        [] => Ok(None),
        [name] if !name.starts_with('-') => Ok(Some(name)),
        _ => Err("quick takes one name, a part of the tests' paths".to_owned()),
    }
}

/// Returns how many tests passed, by the line in which a test binary says so.
fn passed(line: &str) -> Option<usize> {
    let counts = line.strip_prefix("test result: ok. ")?;
    counts.split(' ').next()?.parse().ok()
}

/// `cargo xtask ci [platform|shared]`: the steps of `scope`, or all of
/// them.
fn ci(scope: Option<&str>) -> Result<(), String> {
    let only = match scope {
        None => None,
        Some("platform") => Some(Scope::Platform),
        Some("shared") => Some(Scope::Shared),
        Some(other) => {
            return Err(format!(
                "no part of ci is named {other}: platform or shared"
            ));
        }
    };
    let workspace = workspace();
    for (scope, step) in CI_STEPS {
        if only.is_some_and(|only| only != *scope) {
            continue;
        }
        match step {
            Step::Cargo(args) => {
                // The tests are the steps that link.
                let linked = if args.first() == Some(&"test") {
                    sqlite_where_none_is_installed()
                } else {
                    &[]
                };
                run(cargo()
                    .args(*args)
                    .args(linked)
                    .env("RUSTDOCFLAGS", "--deny warnings"))?;
            }
            Step::Windows => windows_lints()?,
            Step::OldestRust => oldest_rust_builds(&workspace)?,
            Step::NetworkAudit => {
                eprintln!("==> network audit");
                network_audit::run(&workspace, false)?;
            }
            Step::ArtiBoundary => {
                eprintln!("==> Arti boundary");
                arti_boundary::run(&workspace)?;
            }
            Step::Standalone => {
                eprintln!("==> the crate stands on its own");
                standalone::run(&workspace)?;
            }
            Step::MirrorReviewed => {
                eprintln!("==> the mirror was reviewed against the tokio and Rust that are built");
                mirror::reviewed_versions(&workspace)?;
            }
            // The reviewed differences are Unix's. Windows has named pipes and
            // socket traits of its own, not yet reviewed against tokio's.
            Step::Mirror if cfg!(windows) => {
                eprintln!("==> the mirror of tokio::net: not reviewed for Windows, skipped");
            }
            Step::Mirror => {
                eprintln!("==> the mirror of tokio::net");
                mirror::run(&workspace)?;
            }
            Step::Interface => {
                eprintln!("==> the interface catalogue");
                interface::run(&workspace, None, None)?;
            }
            Step::NoTokio => {
                eprintln!("==> a program on the crate needs no tokio");
                standalone::programs_need_no_tokio(&workspace)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{one_name, rust_files};

    #[test]
    fn quick_takes_one_name_and_no_option() {
        let names = |given: &[&str]| {
            given
                .iter()
                .map(|&name| name.to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(one_name(&[]), Ok(None));
        assert_eq!(
            one_name(&names(&["arti::silence"])),
            Ok(Some("arti::silence"))
        );
        assert!(one_name(&names(&["arti::silence", "arti::entries"])).is_err());
        assert!(one_name(&names(&["--release"])).is_err());
    }

    #[test]
    fn only_the_build_output_is_passed_over_not_a_module_named_as_it_is() {
        let dir = std::env::temp_dir().join(format!("xtask-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for file in [
            "src/lib.rs",
            "src/target/mod.rs",
            "src/net/target/unix.rs",
            "tests/target/main.rs",
            "target/debug/build/made.rs",
            "tests/proof.rs",
        ] {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        let read = |top: bool| {
            let mut found = Vec::new();
            rust_files(&dir, top, &mut found).unwrap();
            let mut found: Vec<String> = found
                .iter()
                .map(|path| {
                    let inside = path.strip_prefix(&dir).unwrap();
                    inside.to_string_lossy().replace('\\', "/")
                })
                .collect();
            found.sort();
            found
        };
        assert_eq!(
            read(false),
            [
                "src/lib.rs",
                "src/net/target/unix.rs",
                "src/target/mod.rs",
                "tests/proof.rs",
                "tests/target/main.rs",
            ]
        );
        // An application is not built from a dependency's own tests.
        assert_eq!(
            read(true),
            ["src/lib.rs", "src/net/target/unix.rs", "src/target/mod.rs"]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

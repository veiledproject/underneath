//! `cargo xtask proof`, `lab`, `linux`, `mingw`, `musl` and `emulated`,
//! which run Underneath in containers, each with the checkout mounted
//! read-only and its own volumes. The crate's image has `strace` for the
//! proof and what the lab needs to build a private Tor network; the Windows
//! build's image has MinGW-w64, and Wine where it can run; the musl image is
//! Alpine; the emulated image has the cross compilers and QEMU.

use std::path::{Path, PathBuf};
use std::process::Command;

/// An image the checks run in: its tag and the folder of its `Dockerfile`.
struct Image {
    tag: &'static str,
    folder: &'static str,
    /// The platform it is built for, if not Docker's native one.
    platform: Option<&'static str>,
}

/// Underneath's image, from `container/Dockerfile`.
const UNDERNEATH: Image = Image {
    tag: "underneath-checks",
    folder: "container",
    platform: None,
};

/// The Windows build's image, from `xtask/mingw/Dockerfile`, for Docker's
/// native architecture. MinGW-w64 builds for Windows from any architecture,
/// and the image has Wine only on `x86_64`, the only architecture on which
/// Wine runs these Windows programs here.
const MINGW: Image = Image {
    tag: "underneath-mingw",
    folder: "xtask/mingw",
    platform: None,
};

/// The same image for `x86_64`, with Wine, for Docker on another
/// architecture that emulates `x86_64`, as Docker Desktop does on Apple
/// silicon with Rosetta.
const MINGW_X86_64: Image = Image {
    tag: "underneath-mingw-x86_64",
    folder: "xtask/mingw",
    platform: Some("linux/amd64"),
};

/// The musl image, from `xtask/musl/Dockerfile`: Alpine, for Docker's
/// native architecture.
const MUSL: Image = Image {
    tag: "underneath-musl",
    folder: "xtask/musl",
    platform: None,
};

/// The image of the emulated targets, from `xtask/emulated/Dockerfile`,
/// for Docker's native architecture: QEMU runs inside it.
const EMULATED: Image = Image {
    tag: "underneath-emulated",
    folder: "xtask/emulated",
    platform: None,
};

/// The targets `cargo xtask emulated` builds and runs under QEMU.
pub(crate) const EMULATED_TARGETS: &[&str] = &[
    "armv7-unknown-linux-gnueabihf",
    "powerpc64le-unknown-linux-gnu",
    "s390x-unknown-linux-gnu",
];

/// A test that QEMU's user mode cannot run, and why: a gap of the emulator,
/// shown by a program outside the crate that behaves the same on every
/// emulated target and correctly on a real machine. Such a test is skipped
/// under emulation alone; it runs on every native runner.
struct EmulationGap {
    /// The test's full path in its test binary, which the skip matches
    /// exactly.
    test: &'static str,
    /// The source file of the test, relative to the workspace.
    file: &'static str,
    reason: &'static str,
}

/// The tests `cargo xtask emulated` skips. Found 2026-12-16 with QEMU 7.2
/// (Debian 12) on armv7, ppc64le and s390x.
const EMULATION_GAPS: &[EmulationGap] = &[
    EmulationGap {
        test: "direct::tests::a_blocking_receive_keeps_its_timeout_over_everything_it_drops",
        file: "src/direct.rs",
        reason: "QEMU's user mode reads back no SO_RCVTIMEO: read_timeout() is None right \
                 after set_read_timeout()",
    },
    EmulationGap {
        test: "direct::tests::a_relay_connection_leaves_by_the_interface_named_as_it_is_made",
        file: "src/direct.rs",
        reason: "QEMU's user mode does not implement SO_BINDTOIFINDEX, which fails with \
                 ENOPROTOOPT",
    },
    EmulationGap {
        test: "the_same_as_std::timeouts",
        file: "tests/differential_std.rs",
        reason: "QEMU's user mode reads back no SO_RCVTIMEO, so the standard library's \
                 sockets report no read timeout where the crate's, which keep their own, \
                 report the one set; natively the two agree",
    },
    EmulationGap {
        test: "a_socket_bound_to_an_interface_leaves_by_it_or_fails",
        file: "tests/boundary.rs",
        reason: "QEMU's user mode does not implement SO_BINDTOIFINDEX, which \
                 local::bind_to_interface sets on Linux; it fails with ENOPROTOOPT",
    },
];

/// Where a container builds: its own volume, because the source is mounted
/// read-only.
const TARGET: &str = "/target";

/// Where Cargo keeps the crates it downloads.
const REGISTRY: &str = "/usr/local/cargo/registry";

/// The variable that names a folder for the containers' downloads and
/// builds, in place of Docker volumes.
const CONTAINER_CACHE: &str = "UNDERNEATH_CONTAINER_CACHE";

/// The Windows target that MinGW builds for.
const MINGW_TARGET: &str = "x86_64-pc-windows-gnu";

/// `cargo xtask proof [name]`: the run-time proof of the crate's guarantee.
///
/// Runs the proof's ignored tests in the crate's container, which has
/// `strace` and, for this check, the network. Tracing another process needs
/// the `SYS_PTRACE` capability. With `only`, runs only the scenarios whose
/// names contain it, as `cargo test` filters.
pub(crate) fn proof(workspace: &Path, only: Option<&str>) -> Result<(), String> {
    names_a_scenario(workspace, "tests/proof.rs", only)?;
    prepare_image(workspace, &UNDERNEATH, "proof")?;
    let mut test = vec![
        "run".to_owned(),
        "--cap-add".to_owned(),
        "SYS_PTRACE".to_owned(),
    ];
    test.extend(inside_image(workspace, &UNDERNEATH, "proof"));
    test.extend(
        [
            UNDERNEATH.tag,
            "cargo",
            "test",
            "--package",
            "underneath",
            "--test",
            "proof",
            "--locked",
            "--offline",
            "--",
            "--ignored",
            // One Tor client at a time, with output in order.
            "--test-threads=1",
            // Shows the times the proof measures.
            "--nocapture",
        ]
        .map(str::to_owned),
    );
    test.extend(only.map(str::to_owned));
    docker(&test)
}

/// Fails if `only` matches no test of `file`, as `cargo test` filters by a
/// part of a name: a mistyped name would otherwise run nothing and pass.
fn names_a_scenario(workspace: &Path, file: &str, only: Option<&str>) -> Result<(), String> {
    let Some(only) = only else {
        return Ok(());
    };
    let text = std::fs::read_to_string(workspace.join(file))
        .map_err(|error| format!("{file}: {error}"))?;
    if traced_tests(&text).iter().any(|name| name.contains(only)) {
        Ok(())
    } else {
        Err(format!(
            "no traced scenario in {file} has a name that contains \"{only}\""
        ))
    }
}

/// Returns the names of the tests in `text` that trace a scenario, with the
/// module each is in, as the test binary names them: the functions marked
/// `#[test]` and `#[ignore]`, since only the ignored ones are run, other than
/// `scenario`, which runs inside the traced copy and traces nothing itself.
fn traced_tests(text: &str) -> Vec<String> {
    let mut tests = Vec::new();
    let (mut is_test, mut is_ignored) = (false, false);
    // The module the line is in, and how far its first line is indented.
    let mut module: Option<(&str, usize)> = None;
    for full in text.lines() {
        let line = full.trim_start();
        let indent = full.len() - line.len();
        if line.starts_with("#[test]") {
            is_test = true;
        } else if line.starts_with("#[ignore") {
            is_ignored = true;
        } else if let Some(rest) = line.strip_prefix("fn ") {
            let name = rest.split('(').next().unwrap_or("");
            if is_test && is_ignored && name != "scenario" {
                tests.push(match module {
                    Some((module, _)) => format!("{module}::{name}"),
                    None => name.to_owned(),
                });
            }
            (is_test, is_ignored) = (false, false);
        } else if !line.starts_with("#[") && !line.starts_with("//") && !line.is_empty() {
            (is_test, is_ignored) = (false, false);
            let begins = line.strip_prefix("mod ");
            if let Some(name) = begins.and_then(|rest| rest.strip_suffix(" {")) {
                module = Some((name, indent));
            } else if line == "}" && module.is_some_and(|(_, begun)| begun == indent) {
                module = None;
            }
        }
    }
    tests
}

/// `cargo xtask mingw`: the Windows build for the `x86_64-pc-windows-gnu`
/// target with MinGW-w64, in a container with no network.
///
/// Runs clippy over the whole workspace, so that code compiled only for
/// Windows is held to the same lints, including the ban on calls that
/// connect without Tor, once without the optional features and once with
/// those the lab's tests need, which builds them too; then builds the
/// crate's tests. Where Docker runs on
/// `x86_64` itself, the tests run under Wine; elsewhere, emulated `x86_64`
/// included, they are only built, and the output says so. Wine is not
/// Windows, and MinGW is not the MSVC toolchain Windows builds with, but
/// this catches what fails to build or lint, and what fails even under
/// Wine, before a Windows machine does.
pub(crate) fn mingw(workspace: &Path) -> Result<(), String> {
    let image = mingw_image(workspace);
    let check = image.tag.trim_start_matches("underneath-");
    prepare_image(workspace, image, check)?;
    // Rosetta's emulation of x86_64 kills a program that loads a segment
    // selector Wine sets for a thread it starts. The crate's own runtime
    // starts threads in every test process, so under emulation the tests
    // fail at random, in tests that have nothing wrong with them. There they
    // are built and not run, and only Docker on x86_64 itself runs them.
    let emulated = image.platform.is_some();
    if emulated {
        eprintln!(
            "==> emulated: the tests are built, not run under Wine, as Rosetta cannot run \
             the threads Wine starts; they run where Docker is of x86_64 itself"
        );
    }
    let script = format!(
        "set -e\n\
         target={MINGW_TARGET}\n\
         cargo clippy --workspace --all-targets --locked --offline --target $target -- --deny warnings\n\
         cargo clippy --workspace --all-targets --features underneath/private-network,underneath/proof-of-work --locked --offline --target $target -- --deny warnings\n\
         if [ {emulated} = false ] && command -v wine >/dev/null; then\n\
             export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine\n\
             export UNDERNEATH_UNDER_WINE=1\n\
             cargo test --package underneath --features static-sqlite --locked --offline --target $target --no-fail-fast\n\
         else\n\
             if [ {emulated} = false ]; then echo \"==> under Wine: not run, as Wine runs Windows programs of x86_64 only on x86_64, and this is $(uname -m); built only\" >&2; fi\n\
             cargo test --package underneath --features static-sqlite --locked --offline --target $target --no-run\n\
         fi\n"
    );
    let mut run = vec!["run".to_owned(), "--network".to_owned(), "none".to_owned()];
    run.extend(inside_image(workspace, image, check));
    run.extend([image.tag, "sh", "-c", &script].map(str::to_owned));
    docker(&run)
}

/// Returns the image the Windows build runs in: the native one where
/// Docker is `x86_64` or cannot run anything else, and the `x86_64` image
/// where Docker emulates it well enough for Rust's compiler to run, which
/// QEMU emulation does not.
fn mingw_image(workspace: &Path) -> &'static Image {
    let architecture = Command::new("docker")
        .args(["info", "--format", "{{.Architecture}}"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .unwrap_or_default();
    if architecture == "x86_64" {
        return &MINGW;
    }
    let base = std::fs::read_to_string(workspace.join(MINGW.folder).join("Dockerfile"))
        .ok()
        .and_then(|file| {
            file.lines()
                .find_map(|line| line.strip_prefix("FROM ").map(str::to_owned))
        });
    let emulated = base.is_some_and(|base| {
        Command::new("docker")
            .args([
                "run",
                "--rm",
                "--platform",
                "linux/amd64",
                &base,
                "rustc",
                "-vV",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    if emulated {
        eprintln!(
            "==> Docker is of {architecture}, and emulates x86_64: the Windows build runs \
             there, and its tests are built, not run under Wine"
        );
        &MINGW_X86_64
    } else {
        eprintln!(
            "==> Docker is of {architecture}, and Rust's compiler does not run where it \
             emulates x86_64: the Windows build is not run under Wine"
        );
        &MINGW
    }
}

/// `cargo xtask lab [name]`: Underneath on a private Tor network in its
/// container, with every scenario's system calls traced. With `name`, runs
/// only the scenarios whose names contain it.
///
/// The container has no network. The lab's nodes get their addresses on
/// its loopback interface, which needs the `NET_ADMIN` capability, and the
/// trace needs `SYS_PTRACE`. The lab builds the crate with proof of work,
/// which its onion services require.
///
/// Each of `asked` is a suite or a part of a scenario's name; with none, the
/// suite [`CORE`] runs.
pub(crate) fn lab(workspace: &Path, asked: &[String]) -> Result<(), String> {
    let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
    let asked = if asked.is_empty() { vec![CORE] } else { asked };
    for only in &asked {
        if !is_suite(only) {
            names_a_scenario(workspace, "tests/lab.rs", Some(only))?;
        }
    }
    prepare_image(workspace, &UNDERNEATH, "lab")?;
    let mut test = vec![
        "run".to_owned(),
        "--network".to_owned(),
        "none".to_owned(),
        "--cap-add".to_owned(),
        "NET_ADMIN".to_owned(),
        "--cap-add".to_owned(),
        "SYS_PTRACE".to_owned(),
        "--env".to_owned(),
        "UNDERNEATH_LAB_CONTAINER=1".to_owned(),
    ];
    test.extend(inside_image(workspace, &UNDERNEATH, "lab"));
    test.extend(
        [
            UNDERNEATH.tag,
            "cargo",
            "test",
            "--package",
            "underneath",
            "--features",
            "private-network,proof-of-work",
            "--test",
            "lab",
            "--locked",
            "--offline",
            "--",
            "--ignored",
            // One scenario at a time, with output in order, and the
            // figures that scenarios report.
            "--test-threads=1",
            "--nocapture",
        ]
        .map(str::to_owned),
    );
    for only in asked {
        let mut test = test.clone();
        test.extend(chosen(only));
        docker(&test)?;
    }
    Ok(())
}

/// The lab's suite that every push runs: that nothing leaks and that each
/// feature works.
const CORE: &str = "core";

/// Its other suites, each a module of `tests/lab.rs`, which run only when they
/// are asked for.
const OPTIONAL: [&str; 2] = ["recovery", "measure"];

fn is_suite(name: &str) -> bool {
    name == CORE || OPTIONAL.contains(&name)
}

/// Returns the arguments that have the test binary run `only`, a suite or a
/// part of a name.
fn chosen(only: &str) -> Vec<String> {
    if only == CORE {
        let skipped = OPTIONAL.iter();
        skipped
            .flat_map(|suite| ["--skip".to_owned(), format!("{suite}::")])
            .collect()
    } else if is_suite(only) {
        vec![format!("{only}::")]
    } else {
        vec![only.to_owned()]
    }
}

/// `cargo xtask linux`: every offline test of the workspace, with every
/// feature, on Linux in the crate's container, which has no network.
///
/// A development machine of another system never runs what is Linux's
/// own: abstract Unix names, Multipath TCP, `bind_device`, the in-memory
/// working folder. The proof and the lab are left out, as `cargo test`
/// leaves them out anywhere.
pub(crate) fn linux_tests(workspace: &Path) -> Result<(), String> {
    prepare_image(workspace, &UNDERNEATH, "linux")?;
    let mut test = vec!["run".to_owned(), "--network".to_owned(), "none".to_owned()];
    test.extend(inside_image(workspace, &UNDERNEATH, "linux"));
    test.extend(
        [
            UNDERNEATH.tag,
            "cargo",
            "test",
            "--workspace",
            "--features",
            "underneath/private-network,underneath/proof-of-work",
            "--locked",
            "--offline",
        ]
        .map(str::to_owned),
    );
    docker(&test)
}

/// `cargo xtask musl`: every offline test of the workspace, with every
/// feature and SQLite built in, on Linux with musl in Alpine, in a
/// container with no network.
pub(crate) fn musl(workspace: &Path) -> Result<(), String> {
    prepare_image(workspace, &MUSL, "musl")?;
    let mut test = vec!["run".to_owned(), "--network".to_owned(), "none".to_owned()];
    test.extend(inside_image(workspace, &MUSL, "musl"));
    test.extend(
        [
            MUSL.tag,
            "cargo",
            "test",
            "--workspace",
            "--features",
            "underneath/static-sqlite,underneath/private-network,underneath/proof-of-work",
            "--locked",
            "--offline",
        ]
        .map(str::to_owned),
    );
    docker(&test)
}

/// `cargo xtask emulated [target]`: the crate's offline tests, built for
/// each target of [`EMULATED_TARGETS`] (or `only`, which must be one of
/// them) and run under QEMU's user mode, in a container with no network.
///
/// Only the tests of the crate and of its transports run, with SQLite built
/// in: most other members are tools of the repository, built for the
/// machine that runs them.
/// Under emulation a test runs several times slower, so a test that waits
/// by the clock may need a wider margin there, never a narrower check. The
/// tests in [`EMULATION_GAPS`] are skipped, each for a gap of QEMU's. Every
/// target runs, and the failures of all of them are reported together.
pub(crate) fn emulated(workspace: &Path, only: Option<&str>) -> Result<(), String> {
    let targets: Vec<&str> = match only {
        Some(target) if EMULATED_TARGETS.contains(&target) => vec![target],
        Some(other) => {
            return Err(format!(
                "no emulated target {other}: the targets are {}",
                EMULATED_TARGETS.join(", ")
            ));
        }
        None => EMULATED_TARGETS.to_vec(),
    };
    prepare_image(workspace, &EMULATED, "emulated")?;
    for gap in EMULATION_GAPS {
        eprintln!(
            "==> skipped under emulation: {} in {}: {}",
            gap.test, gap.file, gap.reason
        );
    }
    let mut failed = Vec::new();
    for target in targets {
        eprintln!("==> {target}, under QEMU");
        let mut test = vec!["run".to_owned(), "--network".to_owned(), "none".to_owned()];
        test.extend(inside_image(workspace, &EMULATED, "emulated"));
        test.extend(
            [
                EMULATED.tag,
                "cargo",
                "test",
                "--package",
                "underneath",
                "--package",
                "underneath-transports",
                "--package",
                "underneath-system",
                "--features",
                "underneath/static-sqlite",
                "--locked",
                "--offline",
                "--target",
                target,
                "--",
                // Each skip names one test by its full path, not every test
                // whose name contains it.
                "--exact",
            ]
            .map(str::to_owned),
        );
        for gap in EMULATION_GAPS {
            test.extend(["--skip".to_owned(), gap.test.to_owned()]);
        }
        if let Err(error) = docker(&test) {
            eprintln!("==> {target}: {error}");
            failed.push(target);
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the tests failed under QEMU on {}",
            failed.join(", ")
        ))
    }
}

/// Builds `image` and downloads the dependencies into the registry volume
/// of the check `check`.
fn prepare_image(workspace: &Path, image: &Image, check: &str) -> Result<(), String> {
    let folder = workspace.join(image.folder);
    let mut build = vec!["build".to_owned()];
    build.extend(platform(image));
    build.extend(["--tag", image.tag, &folder.display().to_string()].map(str::to_owned));
    docker(&build)?;
    let mut fetch = vec!["run".to_owned()];
    fetch.extend(inside_image(workspace, image, check));
    fetch.extend([image.tag, "cargo", "fetch", "--locked"].map(str::to_owned));
    docker(&fetch)
}

/// Returns the arguments shared by every run in `image`'s container for the
/// check `check`.
///
/// The source is mounted read-only, because nothing a container runs,
/// including build scripts and tests running as root, has reason to change
/// the checkout or its `.git` (Cargo runs with `--locked` and writes no
/// lock file). Two volumes belong to the check, one for downloaded crates
/// and one for build output. They belong to the check rather than the
/// image, so that the proof, whose container has the network, shares
/// neither sources nor builds with the lab, whose container has none. With
/// `--init`, the command is not the container's first process, which would
/// ignore the signal a stopped `docker run` forwards and leave the
/// container running. The variables that make a scenario print the Tor
/// client's log are passed in when they are set, and otherwise not.
///
/// With `UNDERNEATH_CONTAINER_CACHE` set to a full path, the two are folders
/// under it in place of volumes, `<check>/registry` and `<check>/target`, so
/// that CI can keep them between runs as it keeps any folder.
fn inside_image(workspace: &Path, image: &Image, check: &str) -> Vec<String> {
    let cache = std::env::var_os(CONTAINER_CACHE).map(PathBuf::from);
    inside_image_with(workspace, image, check, cache.as_deref())
}

/// Returns what [`inside_image`] returns, with `cache` in place of the
/// value of `UNDERNEATH_CONTAINER_CACHE`. A cache that is not a full path
/// is not used, and the check keeps its volumes.
fn inside_image_with(
    workspace: &Path,
    image: &Image,
    check: &str,
    cache: Option<&Path>,
) -> Vec<String> {
    let (registry, target) = match cache {
        Some(cache) if cache.is_absolute() => {
            let folder = cache.join(check);
            (
                folder.join("registry").display().to_string(),
                folder.join("target").display().to_string(),
            )
        }
        _ => (
            format!("underneath-{check}-registry"),
            format!("underneath-{check}-target"),
        ),
    };
    let mut arguments = platform(image);
    arguments.extend([
        "--rm".to_owned(),
        "--init".to_owned(),
        "--volume".to_owned(),
        format!("{}:/src:ro", workspace.display()),
        "--volume".to_owned(),
        format!("{registry}:{REGISTRY}"),
        "--volume".to_owned(),
        format!("{target}:{TARGET}"),
        "--workdir".to_owned(),
        "/src".to_owned(),
        "--env".to_owned(),
        format!("CARGO_TARGET_DIR={TARGET}"),
        "--env".to_owned(),
        "UNDERNEATH_PROOF_TRACE".to_owned(),
        "--env".to_owned(),
        "UNDERNEATH_LAB_TRACE".to_owned(),
    ]);
    for name in SMALL_BUILD {
        arguments.push("--env".to_owned());
        arguments.push(small_build(name, std::env::var_os(name).is_some()));
    }
    arguments
}

/// Cargo's settings for how much debug information a build keeps and
/// whether it is incremental. Both take most of a build volume, and a
/// container has no use for either.
const SMALL_BUILD: [&str; 3] = [
    "CARGO_INCREMENTAL",
    "CARGO_PROFILE_DEV_DEBUG",
    "CARGO_PROFILE_TEST_DEBUG",
];

/// Returns what `--env` takes for the setting `name`: its name alone, which
/// passes on the caller's value, when it `is_set`, and otherwise zero.
fn small_build(name: &str, is_set: bool) -> String {
    if is_set {
        name.to_owned()
    } else {
        format!("{name}=0")
    }
}

/// Returns `--platform` and the platform of `image`, if it has one.
fn platform(image: &Image) -> Vec<String> {
    image
        .platform
        .map(|platform| vec!["--platform".to_owned(), platform.to_owned()])
        .unwrap_or_default()
}

/// Returns whether `text`, the source of `file`, has the test at `path`:
/// each module of the path within the file as a `mod`, in order, and after
/// them the test's name as a whole word, written as a function or as the
/// argument of a macro that makes one. A file under `src/` is the module
/// its path names, so the path starts with that module; a file under
/// `tests/` is a test binary of its own, and the path starts inside it.
#[cfg(test)]
fn names_a_test(file: &str, text: &str, path: &str) -> bool {
    let mut segments: Vec<&str> = path.split("::").collect();
    if let Some(module) = file.strip_prefix("src/") {
        let module = module.trim_end_matches(".rs").trim_end_matches("/mod");
        if module != "lib" {
            let prefix: Vec<&str> = module.split('/').collect();
            if !segments.starts_with(&prefix) {
                return false;
            }
            segments.drain(..prefix.len());
        }
    }
    let Some((name, modules)) = segments.split_last() else {
        return false;
    };
    let word = |c: char| c.is_alphanumeric() || c == '_';
    // Finds `wanted` as a whole word in `text` at or after `from`, and
    // returns where it ends.
    let find = |wanted: &str, from: usize| -> Option<usize> {
        let mut at = from;
        while let Some(found) = text[at..].find(wanted) {
            let start = at + found;
            let end = start + wanted.len();
            let clean_start = !text[..start].chars().next_back().is_some_and(word);
            let clean_end = !text[end..].chars().next().is_some_and(word);
            if clean_start && clean_end {
                return Some(end);
            }
            at = end;
        }
        None
    };
    let mut from = 0;
    for module in modules {
        match find(&format!("mod {module}"), from) {
            Some(end) => from = end,
            None => return false,
        }
    }
    find(name, from).is_some()
}

/// Returns the views of the interface on Linux, in the crate's container,
/// and on Windows, in the MinGW container, as `cargo xtask interface
/// --view` prints them, each with its system. Both containers have no
/// network.
pub(crate) fn interface_views(workspace: &Path) -> Result<Vec<(String, String)>, String> {
    let mut views = Vec::new();
    let mingw = mingw_image(workspace);
    for (image, check, system, target) in [
        (&UNDERNEATH, "linux", "linux", None),
        (
            mingw,
            mingw.tag.trim_start_matches("underneath-"),
            "windows",
            Some(MINGW_TARGET),
        ),
    ] {
        prepare_image(workspace, image, check)?;
        let mut run = vec!["run".to_owned(), "--network".to_owned(), "none".to_owned()];
        run.extend(inside_image(workspace, image, check));
        run.extend(
            [
                image.tag,
                "cargo",
                "run",
                "--quiet",
                "--locked",
                "--offline",
                "--package",
                "xtask",
                "--",
                "interface",
                "--view",
            ]
            .map(str::to_owned),
        );
        run.extend(target.map(str::to_owned));
        eprintln!("==> the interface on {system}, in {}", image.tag);
        let output = Command::new("docker")
            .args(&run)
            .stderr(std::process::Stdio::inherit())
            .output()
            .map_err(|error| format!("could not run docker: {error}"))?;
        if !output.status.success() {
            return Err(format!("the view of the interface on {system} failed"));
        }
        let text = String::from_utf8(output.stdout)
            .map_err(|_| format!("the view of the interface on {system} is not UTF-8"))?;
        views.push((system.to_owned(), text));
    }
    Ok(views)
}

fn docker(args: &[String]) -> Result<(), String> {
    crate::run(Command::new("docker").args(args))
}

#[cfg(test)]
mod tests {
    use super::{
        CORE, EMULATION_GAPS, OPTIONAL, SMALL_BUILD, UNDERNEATH, chosen, inside_image_with,
        names_a_test, small_build, traced_tests,
    };
    use std::path::Path;

    #[test]
    fn the_optional_suites_are_modules_of_the_lab_and_core_leaves_them_out() {
        let lab = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/lab.rs");
        let text = std::fs::read_to_string(lab).expect("the lab");
        let core = chosen(CORE);
        for suite in OPTIONAL {
            let within = format!("{suite}::");
            let tests = traced_tests(&text);
            assert!(tests.iter().any(|test| test.starts_with(&within)));
            assert_eq!(chosen(suite), [format!("{suite}::")]);
            assert!(core.chunks(2).any(|pair| pair == ["--skip", &within]));
        }
        assert_eq!(core.len(), 2 * OPTIONAL.len());
        assert_eq!(chosen("exits"), ["exits"]);
    }

    #[test]
    fn only_the_tests_that_trace_a_scenario_are_named() {
        let text = "
            #[test]
            #[ignore = \"run by each scenario, under strace\"]
            fn scenario() {}

            fn on_network(description: &Path) -> Config {}

            /// A comment.
            #[test]
            #[ignore = \"needs the lab's container\"]
            fn a_bridge_is_the_only_relay_connected_to() {}

            #[cfg(feature = \"proof-of-work\")]
            #[test]
            #[ignore = \"needs the lab's container\"]
            fn proof_of_work_is_reached() {}

            #[test]
            fn an_answer_is_read() {}

            mod recovery {
                #[test]
                #[ignore = \"needs the lab's container\"]
                fn a_silent_relay_is_left() {
                }
            }

            #[test]
            #[ignore = \"needs the lab's container\"]
            fn one_after_the_module() {}
        ";
        assert_eq!(
            traced_tests(text),
            [
                "a_bridge_is_the_only_relay_connected_to",
                "proof_of_work_is_reached",
                "recovery::a_silent_relay_is_left",
                "one_after_the_module",
            ]
        );
    }

    /// Returns the `--volume` arguments of a container's arguments.
    fn volumes(arguments: &[String]) -> Vec<String> {
        arguments
            .windows(2)
            .filter(|pair| pair[0] == "--volume")
            .map(|pair| pair[1].clone())
            .collect()
    }

    /// Returns the volumes of `first` that `second` has too.
    fn shared(first: &[String], second: &[String]) -> Vec<String> {
        let second = volumes(second);
        volumes(first)
            .into_iter()
            .filter(|volume| second.contains(volume))
            .collect()
    }

    #[test]
    fn a_container_reads_the_source_and_keeps_its_crates_and_build_to_its_check() {
        let checkout = Path::new("/checkout");
        // With no cache, or one that is not a full path, each check has
        // volumes of its own.
        for cache in [None, Some(Path::new("relative/cache"))] {
            let proof = inside_image_with(checkout, &UNDERNEATH, "proof", cache);
            let lab = inside_image_with(checkout, &UNDERNEATH, "lab", cache);
            assert_eq!(
                volumes(&proof),
                [
                    "/checkout:/src:ro",
                    "underneath-proof-registry:/usr/local/cargo/registry",
                    "underneath-proof-target:/target",
                ]
            );
            // Only the source is shared with the lab, which has no network.
            assert_eq!(shared(&proof, &lab), ["/checkout:/src:ro"]);
            assert!(proof.contains(&"CARGO_TARGET_DIR=/target".to_owned()));
            assert!(proof.contains(&"UNDERNEATH_PROOF_TRACE".to_owned()));
            assert!(proof.contains(&"--rm".to_owned()) && proof.contains(&"--init".to_owned()));
        }
        // With a cache that is a full path, each check has folders of its
        // own under it.
        let cache = std::env::temp_dir().join("container-cache");
        let proof = inside_image_with(checkout, &UNDERNEATH, "proof", Some(&cache));
        let lab = inside_image_with(checkout, &UNDERNEATH, "lab", Some(&cache));
        let folder = |check: &str, part: &str| cache.join(check).join(part).display().to_string();
        assert_eq!(
            volumes(&proof),
            [
                "/checkout:/src:ro".to_owned(),
                format!("{}:/usr/local/cargo/registry", folder("proof", "registry")),
                format!("{}:/target", folder("proof", "target")),
            ]
        );
        assert_eq!(shared(&proof, &lab), ["/checkout:/src:ro"]);
        assert!(proof.contains(&"CARGO_TARGET_DIR=/target".to_owned()));
    }

    #[test]
    fn a_container_builds_small_unless_the_caller_says_otherwise() {
        assert_eq!(
            small_build("CARGO_INCREMENTAL", false),
            "CARGO_INCREMENTAL=0"
        );
        assert_eq!(small_build("CARGO_INCREMENTAL", true), "CARGO_INCREMENTAL");
        let lab = inside_image_with(Path::new("/checkout"), &UNDERNEATH, "lab", None);
        for name in SMALL_BUILD {
            let expected = small_build(name, std::env::var_os(name).is_some());
            assert!(lab.contains(&expected), "{name}");
        }
    }

    /// Each test skipped under emulation is still a test of the file it
    /// names, at the path the skip gives, so that a skip left behind by a
    /// renamed or moved test fails here rather than skipping nothing.
    #[test]
    fn every_test_skipped_under_emulation_is_still_there() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask is a folder of the workspace");
        for gap in EMULATION_GAPS {
            let text = std::fs::read_to_string(workspace.join(gap.file))
                .unwrap_or_else(|error| panic!("{}: {error}", gap.file));
            assert!(
                names_a_test(gap.file, &text, gap.test),
                "{} names no test of {}",
                gap.test,
                gap.file
            );
        }
    }

    #[test]
    fn a_skip_is_checked_against_its_modules_and_its_name() {
        let text = "mod tests {\n    #[test]\n    fn a_timeout() {}\n}\n";
        assert!(names_a_test(
            "src/direct.rs",
            text,
            "direct::tests::a_timeout"
        ));
        assert!(!names_a_test(
            "src/direct.rs",
            text,
            "direct::tests::a_time"
        ));
        assert!(!names_a_test(
            "src/direct.rs",
            text,
            "direct::other::a_timeout"
        ));
        assert!(!names_a_test("src/direct.rs", text, "tests::a_timeout"));
        assert!(names_a_test("tests/boundary.rs", text, "tests::a_timeout"));
        assert!(!names_a_test("tests/boundary.rs", text, "a_timeout_extra"));
    }
}

//! Checks that the `underneath` crate stands on its own as a product:
//!
//! - its manifest takes nothing from the surrounding workspace, and finds
//!   no crate by path or in a repository, except its companion crates, of
//!   macros and of system calls, each at its own exact version;
//! - each companion crate's manifest takes nothing from the workspace and
//!   finds no crate by path or in a repository at all;
//! - its copies of arti-client's private parts match the arti-client it is
//!   built with (see `arti_copies.rs`), and its manifest asks for exactly
//!   that release of each of Arti's crates, so an application built on it
//!   gets the Arti the copies were checked against;
//! - its build without optional features contains no crate under a licence
//!   that asks more of an application than attribution;
//! - the images its checks run in use the Rust the repository is built
//!   with.

use std::fs;
use std::path::{Path, PathBuf};

/// The folders of the workspace's other members, which hold no file of the
/// crate's own: the crate is the package at the workspace's root.
const OTHER_MEMBERS: &[&str] = &["crates", "checks", "xtask"];

/// The companion crate of the crate's `#[main]` and `#[test]` attributes,
/// relative to the workspace, and its name.
const MACROS: &str = "crates/underneath-macros";
const MACROS_NAME: &str = "underneath-macros";

/// The companion crates, by their folder and name: the macros, the system
/// calls that need unsafe code, and the pluggable transports built in.
const COMPANIONS: &[(&str, &str)] = &[
    (MACROS, MACROS_NAME),
    (crate::system::CRATE, "underneath-system"),
    ("crates/underneath-transports", "underneath-transports"),
];

/// The programs that use the crate as an application would, relative to
/// the workspace, which must need no tokio of their own.
const PROGRAMS: &str = "checks/standalone";

/// The crate's examples, relative to the workspace, which are written as an
/// application would write them and must not name tokio either.
const EXAMPLES: &str = "examples";

/// Phrases that present the crate as a version of another library. It is
/// its own stack that speaks the standard interface, not a stand-in for
/// the libraries that define it.
const CASTS: &[&str] = &[
    "replacement for",
    "drop-in",
    "fork of tokio",
    "port of tokio",
    "tokio with tor",
];

pub(crate) fn run(workspace: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    root_package_files(workspace, &mut files)?;
    for (folder, _) in COMPANIONS {
        every_file(&workspace.join(folder), &mut files)?;
    }
    let mut problems = Vec::new();
    for path in &files {
        let shown = path.strip_prefix(workspace).unwrap_or(path).display();
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            if let Some(cast) = CASTS.iter().find(|cast| lower.contains(*cast)) {
                problems.push(format!("{shown}:{}: says \"{cast}\"", number + 1));
            }
        }
    }
    let manifest = fs::read_to_string(workspace.join("Cargo.toml"))
        .map_err(|error| format!("Cargo.toml: {error}"))?;
    let manifest = package_part(&manifest);
    let lock = fs::read_to_string(workspace.join("Cargo.lock"))
        .map_err(|error| format!("Cargo.lock: {error}"))?;
    let mut companions = Vec::new();
    for (folder, name) in COMPANIONS {
        let text = fs::read_to_string(workspace.join(folder).join("Cargo.toml"))
            .map_err(|error| format!("{folder}/Cargo.toml: {error}"))?;
        problems.extend(
            manifest_problems(&text, &[])
                .into_iter()
                .map(|problem| format!("{folder}/Cargo.toml: {problem}")),
        );
        problems.extend(
            companion_problems(&manifest, &text, name, folder)
                .into_iter()
                .map(|problem| format!("Cargo.toml: {problem}")),
        );
        if let Some(version) = package_version(&text) {
            companions.push(Companion {
                name,
                path: folder,
                version,
            });
        }
    }
    problems.extend(
        manifest_problems(&manifest, &companions)
            .into_iter()
            .chain(pin_problems(&manifest, &lock))
            .map(|problem| format!("Cargo.toml: {problem}")),
    );
    let default_build = crate::network_audit::dependencies(workspace, false)?;
    problems.extend(license_problems(
        default_build
            .iter()
            .map(|package| (package.name.as_str(), package.license.as_str())),
    ));
    let toolchain = fs::read_to_string(workspace.join("rust-toolchain.toml"))
        .map_err(|error| format!("rust-toolchain.toml: {error}"))?;
    for image in IMAGES {
        let file = fs::read_to_string(workspace.join(image))
            .map_err(|error| format!("{image}: {error}"))?;
        problems.extend(
            image_problems(&file, &toolchain)
                .into_iter()
                .map(|problem| format!("{image}: {problem}")),
        );
    }
    if problems.is_empty() {
        return crate::arti_copies::run(workspace);
    }
    Err(format!(
        "underneath does not stand on its own:\n  {}",
        problems.join("\n  ")
    ))
}

/// A dependency the crate may find by its path: a companion crate,
/// released with it at the same version.
///
/// Both are built and checked together from this repository, and a path
/// keeps them in step here. Cargo publishes such a dependency by its
/// version alone, so an application's build takes the companion from
/// crates.io, at exactly that release. Any other path would build code
/// that is not published, or not the published release.
struct Companion {
    name: &'static str,
    path: &'static str,
    version: String,
}

impl Companion {
    /// Returns whether `spaceless`, a manifest line without its comment and
    /// spacing, is the companion's dependency, inline, at exactly its
    /// version.
    fn is(&self, spaceless: &str) -> bool {
        let Some(table) = spaceless
            .strip_prefix(self.name)
            .and_then(|rest| rest.strip_prefix("={"))
            .and_then(|rest| rest.strip_suffix('}'))
        else {
            return false;
        };
        let mut version = false;
        let mut path = false;
        for entry in table.split(',') {
            match entry.split_once('=') {
                Some(("version", value)) => {
                    version = value == format!("\"={}\"", self.version);
                }
                Some(("path", value)) => path = value == format!("\"{}\"", self.path),
                Some(("optional", "true")) => {}
                _ => return false,
            }
        }
        version && path
    }
}

/// Returns the version in the `[package]` table of a manifest.
fn package_version(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let code: String = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if code.starts_with('[') {
            in_package = code == "[package]";
        } else if in_package && let Some(value) = code.strip_prefix("version=") {
            return value.split('"').nth(1).map(str::to_owned);
        }
    }
    None
}

/// Returns how the crate and the companion `name` in `folder`, whose
/// manifest is `theirs`, disagree: the crate's version is the companion's,
/// and the crate asks for the companion by its path and at exactly that
/// version, so the companion checked here is the one an application's
/// build takes from the registry.
fn companion_problems(
    manifest: &str,
    theirs: &str,
    name: &'static str,
    folder: &'static str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let (ours, version) = (package_version(manifest), package_version(theirs));
    if ours.is_none() || ours != version {
        problems.push(format!(
            "is at version {}, and {name} at {}: the two are released together, at one version",
            ours.as_deref().unwrap_or("none"),
            version.as_deref().unwrap_or("none"),
        ));
    }
    let companion = version.map(|version| Companion {
        name,
        path: folder,
        version,
    });
    if !requirements(manifest)
        .iter()
        .any(|(required, _)| required == name)
    {
        problems.push(format!("does not depend on {name}"));
    } else if !manifest.lines().any(|line| {
        let code = line.split('#').next().unwrap_or("");
        let spaceless: String = code.split_whitespace().collect();
        companion
            .as_ref()
            .is_some_and(|companion| companion.is(&spaceless))
    }) {
        problems.push(format!(
            "does not depend on {name} inline, by its path and at exactly its version"
        ));
    }
    problems
}

/// Returns what in a manifest ties its crate to the workspace or to a
/// source other than the registry: a key taken from the workspace, or a
/// dependency found by path or in a repository, except the `companions`.
fn manifest_problems(text: &str, companions: &[Companion]) -> Vec<String> {
    let mut problems = Vec::new();
    for line in text.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.contains("workspace") {
            problems.push(format!("takes from the workspace: {code}"));
        }
        // Keys are matched without spacing and as whole words, so that
        // `path` matches but `xpath` or `git-fetch` does not, and with the
        // quotes TOML allows around a key taken off, so that `"path" =`
        // matches too.
        let spaceless: String = code.split_whitespace().collect();
        let spaceless = ["path", "git"].iter().fold(spaceless, |line, key| {
            line.replace(&format!("\"{key}\"="), &format!("{key}="))
                .replace(&format!("'{key}'="), &format!("{key}="))
        });
        if companions.iter().any(|companion| companion.is(&spaceless)) {
            continue;
        }
        let keyed = |key: &str| {
            spaceless.match_indices(key).any(|(at, _)| {
                !spaceless[..at]
                    .ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
        };
        if keyed("path=") {
            problems.push(format!("finds a crate by its path: {code}"));
        }
        if keyed("git=") {
            problems.push(format!(
                "finds a crate in a repository, not the registry: {code}"
            ));
        }
    }
    problems
}

/// Checks that the programs in [`PROGRAMS`] and the examples in
/// [`EXAMPLES`], which use the crate as an application would, need no tokio
/// of their own: none of their Rust files names `tokio`, by a path, a
/// `use`, or `extern crate`, and the programs' manifest does not depend on
/// it. The examples share the crate's manifest, which does. Crates built on
/// tokio, such as tokio-rustls, are the programs' to use: what is checked
/// is that a program never has to write tokio's name.
pub(crate) fn programs_need_no_tokio(workspace: &Path) -> Result<(), String> {
    let root = workspace.join(PROGRAMS);
    let mut problems = Vec::new();
    let mut files = Vec::new();
    for folder in [PROGRAMS, EXAMPLES] {
        let before = files.len();
        crate::rust_files(&workspace.join(folder), false, &mut files)?;
        if files.len() == before {
            problems.push(format!("{folder} holds no Rust file"));
        }
    }
    for file in &files {
        let shown = file.strip_prefix(workspace).unwrap_or(file).display();
        let text = fs::read_to_string(file).map_err(|error| format!("{shown}: {error}"))?;
        for line in tokio_named(&text) {
            problems.push(format!(
                "{shown}:{line}: names tokio, which a program on the crate never needs to"
            ));
        }
    }
    let manifest = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|error| format!("{PROGRAMS}/Cargo.toml: {error}"))?;
    if requirements(&manifest)
        .iter()
        .any(|(name, _)| name == "tokio")
    {
        problems.push(format!(
            "{PROGRAMS}/Cargo.toml: depends on tokio, which a program on the crate never needs to"
        ));
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!(
        "a program on the crate needs tokio of its own:\n  {}",
        problems.join("\n  ")
    ))
}

/// Returns the lines where Rust code `text` names tokio, outside comments
/// and literals.
fn tokio_named(text: &str) -> Vec<usize> {
    crate::source::tokens(text)
        .iter()
        .filter(|lexed| lexed.ident() == Some("tokio"))
        .map(|lexed| lexed.line)
        .collect()
}

/// The images the checks run in, each built on the official Rust image.
const IMAGES: &[&str] = &[
    "container/Dockerfile",
    "xtask/mingw/Dockerfile",
    "xtask/musl/Dockerfile",
    "xtask/emulated/Dockerfile",
];

/// The variants of the official Rust image an image may be built on, besides
/// the plain one: each holds the same Rust release on another system.
const IMAGE_VARIANTS: &[&str] = &["alpine"];

/// Returns the dependencies a manifest lists, each with its name and the
/// version it asks for, if its line or table gives one.
fn requirements(manifest: &str) -> Vec<(String, Option<String>)> {
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    let mut in_dependencies = false;
    // Whether the current lines are the table of the last dependency found.
    let mut single = false;
    for line in manifest.lines() {
        let code: String = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if let Some(header) = code.strip_prefix('[') {
            let header = header.trim_matches(['[', ']']);
            let (above, last) = header.rsplit_once('.').unwrap_or(("", header));
            in_dependencies = last.ends_with("dependencies");
            single = !in_dependencies && above.ends_with("dependencies");
            if single {
                found.push((last.trim_matches(['"', '\'']).to_owned(), None));
            }
            continue;
        }
        let Some((key, value)) = code.split_once('=') else {
            continue;
        };
        let quoted = |text: &str| text.split('"').nth(1).map(str::to_owned);
        if single && key == "version" {
            if let Some(last) = found.last_mut() {
                last.1 = quoted(value);
            }
        } else if in_dependencies {
            let version = if value.starts_with('"') {
                quoted(value)
            } else {
                value
                    .split_once("version=")
                    .and_then(|(_, version)| quoted(version))
            };
            let name = key.split('.').next().unwrap_or(key);
            found.push((name.trim_matches(['"', '\'']).to_owned(), version));
        }
    }
    found
}

/// Returns whether the package `name` is one of Arti's crates, which the Tor
/// Project releases together and whose private parts the crate copies or
/// relies on.
fn of_arti(name: &str) -> bool {
    name.starts_with("tor-")
        || name.starts_with("arti-")
        || matches!(name, "safelog" | "fs-mistrust")
}

/// Returns each requirement on Arti's crates that is not exactly the release
/// in the lock file: a range, which would let an application's build take a
/// later release than the one the crate's copies were checked against, or
/// an exact version other than the one built and checked here.
fn pin_problems(manifest: &str, lock: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, requirement) in requirements(manifest) {
        if !of_arti(&name) {
            continue;
        }
        let Some(requirement) = requirement else {
            problems.push(format!(
                "asks for {name} with no version: Arti's crates are asked for at exactly the \
                 release in Cargo.lock"
            ));
            continue;
        };
        let locked = format!("name = \"{name}\"\nversion = \"");
        let built: Vec<&str> = lock
            .split(locked.as_str())
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        match requirement.strip_prefix('=') {
            Some(exact) if built == [exact.trim()] => {}
            Some(exact) => problems.push(format!(
                "asks for {name} at exactly {exact}, and Cargo.lock holds {}: the two are \
                 moved together",
                if built.is_empty() {
                    "none".to_owned()
                } else {
                    built.join(" and ")
                }
            )),
            None => problems.push(format!(
                "asks for {name} at \"{requirement}\", a range: an application's build could \
                 take a later release than the one the crate's copies of Arti's private parts \
                 were read against. Ask for exactly the release in Cargo.lock (\"={}\")",
                built.first().copied().unwrap_or("…")
            )),
        }
    }
    problems
}

/// Markers of a licence that asks more of an application than attribution:
/// that it be distributed so the library can be changed and relinked, or
/// that its source be provided.
const COPYLEFT: &[&str] = &[
    "GPL", "MPL", "EPL", "CDDL", "EUPL", "OSL", "SSPL", "CC-BY-SA", "CECILL",
];

/// The crates in the build without optional features whose licence is in
/// [`COPYLEFT`], each reviewed and accepted for the reason given.
const COPYLEFT_IN_EVERY_BUILD: &[(&str, &str, &str)] = &[(
    "option-ext",
    "MPL-2.0",
    "copyleft for its own files alone, which as a published crate are open: it asks nothing \
     of the application",
)];

/// Returns the crates in `packages`, each given with its licence, that the
/// build without optional features may not contain: any whose licence
/// expression allows only [`COPYLEFT`] terms, except those listed. The LGPL
/// crates of Tor's proof of work come only with the `proof-of-work`
/// feature, and this check reports it if that changes.
fn license_problems<'a>(packages: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, license) in packages {
        let copyleft = |terms: &str| COPYLEFT.iter().any(|mark| terms.contains(mark));
        // When the expression is only a choice, one permissive option is
        // enough.
        let chosen_freely = !license.contains(" AND ")
            && license
                .split(" OR ")
                .any(|choice| !copyleft(choice) && !choice.trim().is_empty());
        let listed = COPYLEFT_IN_EVERY_BUILD
            .iter()
            .any(|(listed, terms, _)| *listed == name && *terms == license);
        if license.is_empty() {
            problems.push(format!(
                "{name} names no licence, and is in the build without optional features"
            ));
        } else if copyleft(license) && !chosen_freely && !listed {
            problems.push(format!(
                "{name} ({license}) is in the build without optional features: a copyleft \
                 crate comes only with a feature that says so, as `proof-of-work` does"
            ));
        }
    }
    problems
}

/// Returns how an image's `Dockerfile` disagrees with the toolchain file.
/// Its last `FROM` line, which the image is built on, must name exactly that
/// release of the Rust image, or of one of its [`IMAGE_VARIANTS`]. That line
/// and any before it, for a tool that is built apart, name their images by
/// digest. A tag for another release, or
/// a moving tag such as `1.100`, makes rustup look for the pinned toolchain
/// inside a container with no network.
fn image_problems(dockerfile: &str, toolchain: &str) -> Vec<String> {
    let channel = toolchain
        .lines()
        .find_map(|line| line.trim().strip_prefix("channel"))
        .and_then(|rest| rest.split('"').nth(1))
        .unwrap_or("");
    // Without the name a stage is given, as in `FROM image AS name`.
    let images: Vec<&str> = dockerfile
        .lines()
        .filter_map(|line| line.strip_prefix("FROM ")?.split_whitespace().next())
        .collect();
    let from = images.last().copied().unwrap_or("");
    let tag = from.split_once('@').map_or(from, |(tag, _)| tag);
    let mut problems = Vec::new();
    let release = format!("rust:{channel}");
    let named = tag == release
        || tag
            .strip_prefix(&release)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|variant| IMAGE_VARIANTS.contains(&variant));
    if channel.is_empty() || !named {
        problems.push(format!(
            "builds on `{tag}`, and rust-toolchain.toml asks for Rust {channel}: the image is \
             `rust:{channel}`"
        ));
    }
    for image in images {
        let hex = image.split_once("@sha256:").map_or("", |(_, hex)| hex);
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            problems.push(format!(
                "builds on `{image}`, by a tag that can be moved: name the image by its digest \
                 too, `image:tag@sha256:…`"
            ));
        }
    }
    problems
}

/// Returns the root manifest without its `[workspace]` tables, which hold
/// what the other members take from the workspace: what `cargo publish`
/// leaves of it.
fn package_part(manifest: &str) -> String {
    let mut part = String::new();
    let mut in_workspace = false;
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            let table = code.trim_start_matches('[').trim_start();
            in_workspace = table.starts_with("workspace]") || table.starts_with("workspace.");
        }
        if !in_workspace {
            part.push_str(line);
            part.push('\n');
        }
    }
    part
}

/// Adds every file of the package at the workspace's root to `out`: every
/// file under the root except build output, hidden folders and the folders
/// of the other members.
fn root_package_files(workspace: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in entries(workspace)? {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') && !OTHER_MEMBERS.contains(&name.as_str())
            {
                every_file(&path, out)?;
            }
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// Returns the entries of `dir`, failing on any that cannot be read, so
/// that no file escapes the check unseen.
fn entries(dir: &Path) -> Result<Vec<fs::DirEntry>, String> {
    fs::read_dir(dir)
        .and_then(Iterator::collect)
        .map_err(|error| format!("{}: {error}", dir.display()))
}

/// Adds every file under `dir` to `out`, except build output and hidden
/// folders.
fn every_file(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in entries(dir)? {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            // Build output sits next to a manifest; a `target` folder
            // anywhere else is read like any other.
            let built = name == "target" && dir.join("Cargo.toml").is_file();
            if !built && !name.to_string_lossy().starts_with('.') {
                every_file(&path, out)?;
            }
        } else {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_crate_is_not_cast_as_another() {
        let cast = |line: &str| {
            let lower = line.to_ascii_lowercase();
            CASTS.iter().any(|cast| lower.contains(cast))
        };
        assert!(cast("underneath is a replacement for `tokio::net`"));
        assert!(cast("A drop-in for std"));
        assert!(!cast("It speaks Rust's standard networking interface."));
    }

    #[test]
    fn artis_crates_are_asked_for_at_exactly_the_release_built() {
        let lock = "[[package]]\nname = \"arti-client\"\nversion = \"0.48.0\"\n\n\
                    [[package]]\nname = \"tor-rtcompat\"\nversion = \"0.48.0\"\n\n\
                    [[package]]\nname = \"safelog\"\nversion = \"0.10.1\"\n\n\
                    [[package]]\nname = \"fs-mistrust\"\nversion = \"0.16.1\"\n\n\
                    [[package]]\nname = \"tokio\"\nversion = \"1.54.1\"\n";
        let exact = "[dependencies]\n\
                     arti-client = { version = \"=0.48.0\", default-features = false, features = [\n    \"tokio\",\n] }\n\
                     tor-rtcompat = { version = \"=0.48.0\" } # the runtime\n\
                     safelog = \"=0.10.1\"\n\
                     tokio = { version = \"1\", features = [\"net\"] }\n\
                     [dependencies.fs-mistrust]\nversion = \"=0.16.1\"\ndefault-features = false\n\
                     [features]\nstatic-sqlite = [\"arti-client/static-sqlite\"]\n";
        assert_eq!(pin_problems(exact, lock), Vec::<String>::new());
        for loose in [
            "[dependencies]\narti-client = { version = \"0.48\" }\n",
            "[dependencies]\narti-client = \"0.48.0\"\n",
            "[dependencies]\ntor-rtcompat = { version = \"^0.48.0\", features = [\"tokio\"] }\n",
            "[dependencies]\ntor-rtcompat = { version = \">=0.48.0, <0.49\" }\n",
            "[dependencies]\nsafelog = \"0.10\"\n",
            "[dependencies]\nfs-mistrust = { version = \"~0.16.1\" }\n",
            "[dependencies.arti-client]\nversion = \"0.48\"\n",
            "[dependencies.arti-client]\ndefault-features = false\n",
            "[target.'cfg(unix)'.dependencies]\ntor-rtcompat = \"*\"\n",
            "[dev-dependencies]\narti-client = { features = [\"tokio\"] }\n",
            // Exact, but not the version that is built and was checked.
            "[dependencies]\narti-client = { version = \"=0.48.1\" }\n",
            "[dependencies]\ntor-hsservice = { version = \"=0.48.0\" }\n",
        ] {
            assert_eq!(pin_problems(loose, lock).len(), 1, "{loose}");
        }
    }

    #[test]
    fn no_copyleft_crate_is_in_the_build_without_optional_features() {
        let found = |packages: &[(&str, &str)]| license_problems(packages.iter().copied()).len();
        assert_eq!(
            found(&[
                ("tokio", "MIT"),
                (
                    "aws-lc-sys",
                    "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause"
                ),
                ("unicode-ident", "(MIT OR Apache-2.0) AND Unicode-3.0"),
                ("option-ext", "MPL-2.0"),
                ("either", "MIT OR Apache-2.0"),
                ("r-efi", "MIT OR Apache-2.0 OR LGPL-2.1-or-later"),
            ]),
            0
        );
        for copyleft in [
            ("equix", "LGPL-3.0-only"),
            ("hashx", "LGPL-3.0-only"),
            ("dynasmrt", "MPL-2.0"),
            ("other", "GPL-2.0-or-later"),
            ("other", "AGPL-3.0-only OR GPL-3.0-only"),
            ("other", "MIT AND LGPL-2.1-only"),
            ("other", "(MIT OR Apache-2.0) AND MPL-2.0"),
            ("option-ext", "LGPL-3.0-only"),
            ("unnamed", ""),
        ] {
            assert_eq!(found(&[copyleft]), 1, "{copyleft:?}");
        }
    }

    #[test]
    fn an_image_is_built_on_the_rust_the_repository_asks_for() {
        let toolchain = "[toolchain]\nchannel = \"1.100.0\"\ncomponents = [\"clippy\"]\n";
        let digest = "a".repeat(64);
        let pinned = format!("# The image.\nFROM rust:1.100.0@sha256:{digest}\nRUN true\n");
        assert_eq!(image_problems(&pinned, toolchain), Vec::<String>::new());
        let alpine = format!("FROM rust:1.100.0-alpine@sha256:{digest}\n");
        assert_eq!(image_problems(&alpine, toolchain), Vec::<String>::new());
        let staged = format!("FROM golang:1@sha256:{digest} AS tool\nRUN true\n{pinned}");
        assert_eq!(image_problems(&staged, toolchain), Vec::<String>::new());
        for moving in [
            format!("FROM golang:1 AS tool\n{pinned}"),
            format!("{pinned}FROM golang:1@sha256:{digest}\n"),
            "FROM rust:1.100\n".to_owned(),
            "FROM rust:1.100.0\n".to_owned(),
            "FROM rust:latest\n".to_owned(),
            format!("FROM rust:1.100.1@sha256:{digest}\n"),
            format!("FROM rust@sha256:{digest}\n"),
            "FROM rust:1.100.0@sha256:abc\n".to_owned(),
            format!("FROM debian:trixie@sha256:{digest}\n"),
            format!("FROM rust:1.100.0-slim-alpine@sha256:{digest}\n"),
            format!("FROM rust:1.100.1-alpine@sha256:{digest}\n"),
            "FROM rust:1.100.0-alpine\n".to_owned(),
        ] {
            assert!(!image_problems(&moving, toolchain).is_empty(), "{moving}");
        }
    }

    #[test]
    fn a_program_that_names_tokio_is_found_wherever_it_does() {
        assert_eq!(
            tokio_named(
                "use underneath::io;\n\
                 // tokio::spawn is tokio's\n\
                 use tokio_rustls::TlsConnector;\n\
                 let s = \"tokio::time\";\n"
            ),
            Vec::<usize>::new()
        );
        assert_eq!(
            tokio_named(
                "use tokio::time;\nextern crate tokio;\nfn f() { ::tokio::spawn(g()); }\n\
                 use tokio as t;\n"
            ),
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn the_companion_crate_alone_is_found_by_its_path() {
        let companion = Companion {
            name: "underneath-macros",
            path: "../underneath-macros",
            version: "0.1.0".to_owned(),
        };
        let manifest = |line: &str| format!("[dependencies]\n{line}\n");
        for allowed in [
            "underneath-macros = { version = \"=0.1.0\", path = \"../underneath-macros\" }",
            "underneath-macros = { version = \"=0.1.0\", path = \"../underneath-macros\", \
             optional = true } # the attributes",
            "underneath-macros={path=\"../underneath-macros\",version=\"=0.1.0\"}",
        ] {
            assert_eq!(
                manifest_problems(&manifest(allowed), std::slice::from_ref(&companion)),
                Vec::<String>::new(),
                "{allowed}"
            );
        }
        for refused in [
            "underneath-macros = { version = \"0.1.0\", path = \"../underneath-macros\" }",
            "underneath-macros = { version = \"=0.1.1\", path = \"../underneath-macros\" }",
            "underneath-macros = { path = \"../underneath-macros\" }",
            "underneath-macros = { version = \"=0.1.0\", path = \"../elsewhere\" }",
            "underneath-macros = { version = \"=0.1.0\", path = \"../underneath-macros\", \
             git = \"https://example.org/x\" }",
            "other = { version = \"=0.1.0\", path = \"../underneath-macros\" }",
        ] {
            assert!(
                !manifest_problems(&manifest(refused), std::slice::from_ref(&companion)).is_empty(),
                "{refused}"
            );
        }
        let allowed = manifest(
            "underneath-macros = { version = \"=0.1.0\", path = \"../underneath-macros\" }",
        );
        assert_eq!(manifest_problems(&allowed, &[]).len(), 1);
    }

    #[test]
    fn the_crate_and_its_companion_are_at_one_version() {
        let crate_with = |version: &str, dependency: &str| {
            format!(
                "[package]\nname = \"underneath\"\nversion = \"{version}\"\n\
                 [dependencies]\nunderneath-macros = {dependency}\n"
            )
        };
        let exact = |version: &str| {
            crate_with(
                version,
                &format!("{{ version = \"={version}\", path = \"{MACROS}\" }}"),
            )
        };
        let macros = "[package]\nname = \"underneath-macros\"\nversion = \"0.1.0\"\n";
        let problems = |manifest: &str| companion_problems(manifest, macros, MACROS_NAME, MACROS);
        assert_eq!(problems(&exact("0.1.0")), Vec::<String>::new());
        assert_eq!(problems(&exact("0.2.0")).len(), 2);
        assert_eq!(problems("[package]\nversion = \"0.1.0\"\n").len(), 1);
        // A range from the registry alone, or a path without the exact
        // version, is not the companion checked here.
        for loose in [
            "\"0.1\"",
            "{ version = \"0.1.0\" }",
            "{ version = \"0.1.0\", path = \"crates/underneath-macros\" }",
        ] {
            assert_eq!(problems(&crate_with("0.1.0", loose)).len(), 1, "{loose}");
        }
    }

    #[test]
    fn the_manifest_takes_nothing_from_around_it() {
        for tied in [
            "version.workspace = true",
            "[lints]\nworkspace = true",
            "x = { path = \"../x\" }",
            "x = { path  =  \"../x\" }",
            "x = {path\t= \"../x\"}",
            "[dependencies.x]\npath   = \"../x\"",
            "x = { git = \"https://example.org/x\" }",
            "x = { version = \"1\", git  = \"https://example.org/x\" }",
            "x = { \"path\" = \"../x\" }",
            "x = { 'git' = \"https://example.org/x\" }",
            "x.path = \"../x\"",
        ] {
            assert_eq!(manifest_problems(tied, &[]).len(), 1, "{tied}");
        }
        assert_eq!(
            manifest_problems(
                "ring = \"0.17\"\n# not the workspace's\nxpath = \"1\"\nlegit = \"1\"\n\
                 readme = \"README.md\" # its path = here",
                &[]
            ),
            Vec::<String>::new()
        );
    }
}

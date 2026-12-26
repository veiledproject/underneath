//! `cargo xtask release-check`, `release-notes` and `package`: what a
//! release must be before it is published, its notes, and the crates as
//! crates.io receives them.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

/// The companion crates, by their name and folder, released with the crate
/// at the same version. Each is published before the crate.
const COMPANIONS: &[(&str, &str)] = &[
    ("underneath-system", crate::system::CRATE),
    ("underneath-transports", "crates/underneath-transports"),
    ("underneath-macros", "crates/underneath-macros"),
];

/// `cargo xtask release-check <tag>`: fails unless `tag` can be released.
///
/// The tag must be `v` and the crate's version; each companion crate must
/// have the same version, and the crate must require exactly it; no
/// manifest may forbid publishing; and the changelog must have a dated
/// entry for the version.
pub(crate) fn check(workspace: &Path, tag: &str) -> Result<(), String> {
    let manifest = read(workspace, "Cargo.toml")?;
    let mut companions = Vec::new();
    for (name, folder) in COMPANIONS {
        companions.push((*name, read(workspace, &format!("{folder}/Cargo.toml"))?));
    }
    let changelog = read(workspace, "CHANGELOG.md")?;
    let problems = problems(tag, &manifest, &companions, &changelog);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{tag} cannot be released:\n  {}",
            problems.join("\n  ")
        ))
    }
}

/// `cargo xtask release-notes <version>`: prints the changelog's entry for
/// `version`, without its heading.
pub(crate) fn notes(workspace: &Path, version: &str) -> Result<(), String> {
    let changelog = read(workspace, "CHANGELOG.md")?;
    let notes = entry(&changelog, version)
        .ok_or_else(|| format!("CHANGELOG.md has no entry for {version}"))?;
    println!("{notes}");
    Ok(())
}

/// `cargo xtask package`: packages the crate and its companions as
/// crates.io receives them, unpacks them outside the workspace's sources,
/// and builds, tests and documents the unpacked crate against the unpacked
/// companions, with a program that uses it as an application would.
///
/// A file the package leaves out, or a dependency Cargo rewrites as it
/// packages, fails here rather than on crates.io. The lock file's
/// versions are used throughout.
pub(crate) fn package(workspace: &Path, keep: Option<&Path>) -> Result<(), String> {
    // Unpacked outside the repository, where Cargo would take the crates
    // for members of its workspace; built into the repository's target
    // folder, which keeps the build between runs.
    let out = std::env::temp_dir().join("underneath-package-rehearsal");
    let _ = fs::remove_dir_all(&out);
    fs::create_dir_all(&out).map_err(|error| format!("{}: {error}", out.display()))?;
    let packaged = workspace.join("target").join("package-rehearsal");
    let target = packaged.join("target");
    let lock = workspace.join("Cargo.lock");

    pack(&packaged)?;
    let version = version_of(&read(workspace, "Cargo.toml")?)
        .ok_or("Cargo.toml has no version in [package]")?;
    let unpacked = out.join("unpacked");
    fs::create_dir_all(&unpacked).map_err(|error| format!("{}: {error}", unpacked.display()))?;
    for name in COMPANIONS
        .iter()
        .map(|(name, _)| *name)
        .chain(["underneath"])
    {
        let archive = packaged
            .join("package")
            .join(format!("{name}-{version}.crate"));
        crate::run(
            // `-m` dates the files at extraction, so Cargo never takes a
            // build of an earlier rehearsal, unpacked to the same folder,
            // for one of these files.
            Command::new("tar")
                .arg("-xmzf")
                .arg(&archive)
                .arg("-C")
                .arg(&unpacked),
        )?;
    }
    let crate_dir = unpacked.join(format!("underneath-{version}"));
    let companion_dirs: Vec<(&str, String)> = COMPANIONS
        .iter()
        .map(|(name, _)| {
            let dir = unpacked.join(format!("{name}-{version}"));
            (*name, toml_string(&dir.to_string_lossy()))
        })
        .collect();
    let patches: Vec<String> = companion_dirs
        .iter()
        .map(|(name, dir)| format!("patch.crates-io.{name}.path={dir}"))
        .collect();

    // The unpacked crate on its own: its unit tests, documentation and
    // documentation examples.
    copy(&lock, &crate_dir.join("Cargo.lock"))?;
    let in_crate = |args: &[&str]| {
        let mut cargo = crate::cargo();
        cargo.current_dir(&crate_dir).args(args);
        for patch in &patches {
            cargo.arg("--config").arg(patch);
        }
        cargo.env("CARGO_TARGET_DIR", &target);
        cargo
    };
    crate::run(&mut in_crate(&["test", "--lib"]))?;
    crate::run(&mut in_crate(&["test", "--doc"]))?;
    crate::run(in_crate(&["doc", "--no-deps"]).env("RUSTDOCFLAGS", "-D warnings"))?;

    // A program that depends on it, as an application's would.
    let app = out.join("app");
    fs::create_dir_all(app.join("src")).map_err(|error| format!("{}: {error}", app.display()))?;
    write(
        &app.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"rehearsal\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             publish = false\n\n[dependencies]\nunderneath = {{ path = {} }}\n\n\
             [patch.crates-io]\n{}",
            toml_string(&crate_dir.to_string_lossy()),
            companion_dirs
                .iter()
                .fold(String::new(), |mut lines, (name, dir)| {
                    let _ = writeln!(lines, "{name} = {{ path = {dir} }}");
                    lines
                }),
        ),
    )?;
    write(
        &app.join("src").join("main.rs"),
        "use underneath::{Config, Keep, Session};\n\n\
         #[underneath::main]\n\
         async fn main() -> underneath::io::Result<()> {\n    \
         // A session that is made and dropped: nothing starts or is reached.\n    \
         let session = Session::new(Config::new(\"rehearsal\").keep(Keep::Nothing))?;\n    \
         assert!(!session.is_started());\n    \
         Ok(())\n\
         }\n",
    )?;
    copy(&lock, &app.join("Cargo.lock"))?;
    crate::run(
        crate::cargo()
            .current_dir(&app)
            .args(["run", "--quiet"])
            .env("CARGO_TARGET_DIR", &target),
    )?;
    let _ = fs::remove_dir_all(&out);
    if let Some(keep) = keep {
        keep_crates(&packaged.join("package"), &version, keep)?;
    }
    eprintln!("package: the crates build, test and document as crates.io receives them");
    Ok(())
}

/// The crates, in the order they are published.
fn crate_names() -> impl Iterator<Item = &'static str> {
    COMPANIONS
        .iter()
        .map(|(name, _)| *name)
        .chain(["underneath"])
}

/// Packages the crate and its companions into `target`'s `package`
/// folder, in one call, as `cargo publish` packages them: the crate with
/// its lock file, against its companions as they are packaged here.
///
/// The same commit packaged with the same toolchain gives the same bytes,
/// which is what lets a release publish exactly the crates its pipeline
/// tested.
fn pack(target: &Path) -> Result<(), String> {
    let mut cargo = crate::cargo();
    cargo.args(["package", "--locked", "--no-verify", "--allow-dirty"]);
    for name in crate_names() {
        cargo.args(["--package", name]);
    }
    crate::run(cargo.arg("--target-dir").arg(target))
}

/// The name of each crate's file at `version`.
fn crate_files(version: &str) -> Vec<String> {
    crate_names()
        .map(|name| format!("{name}-{version}.crate"))
        .collect()
}

/// Copies the crates packaged in `packaged` into `keep`, with
/// `SHA256SUMS`, the SHA-256 of each, as `sha256sum` writes it.
fn keep_crates(packaged: &Path, version: &str, keep: &Path) -> Result<(), String> {
    fs::create_dir_all(keep).map_err(|error| format!("{}: {error}", keep.display()))?;
    let mut sums = String::new();
    for file in crate_files(version) {
        copy(&packaged.join(&file), &keep.join(&file))?;
        sums.push_str(&format!("{}  {file}\n", sha256(&keep.join(&file))?));
    }
    write(&keep.join(SUMS), &sums)
}

/// The file that lists the kept crates' SHA-256.
const SUMS: &str = "SHA256SUMS";

/// `cargo xtask package-match <folder>`: packages the crates again, as
/// `cargo publish` will, and fails unless each is byte for byte the one
/// in `folder` that the pipeline tested, and `folder`'s files match its
/// `SHA256SUMS`.
pub(crate) fn package_match(workspace: &Path, folder: &Path) -> Result<(), String> {
    let version = version_of(&read(workspace, "Cargo.toml")?)
        .ok_or("Cargo.toml has no version in [package]")?;
    let listed = fs::read_to_string(folder.join(SUMS))
        .map_err(|error| format!("{}: {error}", folder.join(SUMS).display()))?;
    let target = std::env::temp_dir().join("underneath-package-match");
    let _ = fs::remove_dir_all(&target);
    pack(&target)?;
    let mut problems = Vec::new();
    for file in crate_files(&version) {
        let tested = listed
            .lines()
            .find_map(|line| line.strip_suffix(&format!("  {file}")))
            .map(str::to_owned);
        let kept = sha256(&folder.join(&file)).ok();
        let now = sha256(&target.join("package").join(&file))?;
        match (tested, kept) {
            (Some(tested), Some(kept)) if tested == kept && kept == now => {}
            (Some(tested), Some(kept)) if tested != kept => {
                problems.push(format!("{file} is not the file SHA256SUMS lists"));
            }
            (Some(_), Some(_)) => {
                problems.push(format!("{file} packaged now differs from the one tested"));
            }
            _ => problems.push(format!("{file} was not tested")),
        }
    }
    let _ = fs::remove_dir_all(&target);
    if problems.is_empty() {
        eprintln!("package-match: the crates are byte for byte the ones tested");
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Returns the SHA-256 of the file at `path`, in hexadecimal, from the
/// system's own tool.
fn sha256(path: &Path) -> Result<String, String> {
    let tools: [(&str, &[&str]); 2] = [("sha256sum", &[]), ("shasum", &["-a", "256"])];
    for (tool, args) in tools {
        if let Ok(output) = Command::new(tool).args(args).arg(path).output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(sum) = text.split_whitespace().next() {
                return Ok(sum.to_owned());
            }
        }
    }
    Err(format!("{}: no SHA-256 tool answered", path.display()))
}

/// Returns what keeps `tag` from being released, given the crate's
/// manifest, each companion's by its name, and the changelog.
fn problems(
    tag: &str,
    manifest: &str,
    companions: &[(&str, String)],
    changelog: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(version) = version_of(manifest) else {
        return vec!["Cargo.toml has no version in [package]".to_owned()];
    };
    if tag != format!("v{version}") {
        problems.push(format!("the tag is not v{version}, the crate's version"));
    }
    let required = format!("version = \"={version}\"");
    for (name, text) in companions {
        match version_of(text) {
            Some(companion) if companion == version => {}
            Some(companion) => problems.push(format!(
                "{name} is at {companion}, not the crate's {version}"
            )),
            None => problems.push(format!("{name}'s Cargo.toml has no version in [package]")),
        }
        let requires_it = manifest.lines().any(|line| {
            line.trim_start()
                .strip_prefix(name)
                .is_some_and(|rest| rest.trim_start().starts_with('='))
                && line.contains(&required)
        });
        if !requires_it {
            problems.push(format!(
                "Cargo.toml does not require {name} at exactly ={version}"
            ));
        }
        if forbids_publishing(text) {
            problems.push(format!("{name}'s Cargo.toml still has publish = false"));
        }
    }
    if forbids_publishing(manifest) {
        problems.push("Cargo.toml still has publish = false".to_owned());
    }
    if !has_dated_entry(changelog, &version) {
        problems.push(format!(
            "CHANGELOG.md has no entry \"## [{version}] - YYYY-MM-DD\""
        ));
    }
    problems
}

/// Returns the version in the `[package]` table of `manifest`.
fn version_of(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package
            && let Some(value) = line.strip_prefix("version")
            && let Some(value) = value.trim_start().strip_prefix('=')
        {
            return Some(value.trim().trim_matches('"').to_owned());
        }
    }
    None
}

/// Returns whether the `[package]` table of `manifest` says
/// `publish = false`.
fn forbids_publishing(manifest: &str) -> bool {
    let mut in_package = false;
    manifest.lines().any(|line| {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            false
        } else {
            // A comment after the value does not change it.
            let value = line.split('#').next().unwrap_or_default();
            in_package && value.replace([' ', '\t'], "") == "publish=false"
        }
    })
}

/// Returns whether `changelog` has the heading `## [version] - date`, with
/// a date of the calendar written as `YYYY-MM-DD`.
fn has_dated_entry(changelog: &str, version: &str) -> bool {
    let start = format!("## [{version}] - ");
    changelog.lines().any(|line| {
        line.strip_prefix(&start)
            .is_some_and(|date| is_date(date.trim_end()))
    })
}

/// Returns whether `text` is a date of the calendar written as
/// `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 10
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    if !shaped {
        return false;
    }
    let number = |range: std::ops::Range<usize>| text[range].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// Returns the body of the changelog's entry for `version`: what follows
/// its heading, up to the next entry or the link list.
fn entry(changelog: &str, version: &str) -> Option<String> {
    let heading = format!("## [{version}]");
    let mut lines = changelog.lines();
    lines.find(|line| line.starts_with(&heading))?;
    let body: Vec<&str> = lines
        .take_while(|line| !line.starts_with("## [") && !line.starts_with("[Unreleased]:"))
        .collect();
    Some(body.join("\n").trim().to_owned())
}

/// Returns `text` as a TOML basic string.
fn toml_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn read(workspace: &Path, file: &str) -> Result<String, String> {
    fs::read_to_string(workspace.join(file)).map_err(|error| format!("{file}: {error}"))
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    fs::copy(from, to)
        .map(|_| ())
        .map_err(|error| format!("{}: {error}", from.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "[package]\nname = \"underneath\"\nversion = \"0.1.0\"\n\n\
        [dependencies]\nunderneath-macros = { version = \"=0.1.0\", path = \"crates/underneath-macros\", optional = true }\n\
        underneath-system = { version = \"=0.1.0\", path = \"crates/underneath-system\" }\n";
    const MACROS_MANIFEST: &str = "[package]\nname = \"underneath-macros\"\nversion = \"0.1.0\"\n";
    const SYSTEM_MANIFEST: &str = "[package]\nname = \"underneath-system\"\nversion = \"0.1.0\"\n";

    /// The companions, with `macros` as the macros' manifest.
    fn companions(macros: &str) -> Vec<(&'static str, String)> {
        vec![
            ("underneath-system", SYSTEM_MANIFEST.to_owned()),
            ("underneath-macros", macros.to_owned()),
        ]
    }
    const CHANGELOG: &str = "# Changelog\n\n## [0.1.0] - 2026-12-20\n\nThe first release.\n\n\
        ### Added\n\n- Everything.\n";

    #[test]
    fn a_release_that_is_ready_has_nothing_against_it() {
        assert_eq!(
            problems("v0.1.0", MANIFEST, &companions(MACROS_MANIFEST), CHANGELOG),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_thing_a_release_needs_is_checked() {
        let all = |tag: &str, manifest: &str, macros: &str, changelog: &str| {
            problems(tag, manifest, &companions(macros), changelog).len()
        };
        // Another tag than the version.
        assert_eq!(all("v0.1.1", MANIFEST, MACROS_MANIFEST, CHANGELOG), 1);
        assert_eq!(all("0.1.0", MANIFEST, MACROS_MANIFEST, CHANGELOG), 1);
        // The companion at another version.
        let behind = MACROS_MANIFEST.replace("0.1.0", "0.0.9");
        assert_eq!(all("v0.1.0", MANIFEST, &behind, CHANGELOG), 1);
        // A companion required by a range, not exactly, or not at all.
        let loose = MANIFEST.replacen("\"=0.1.0\"", "\"0.1.0\"", 1);
        assert_eq!(all("v0.1.0", &loose, MACROS_MANIFEST, CHANGELOG), 1);
        let without = MANIFEST.replace("underneath-system", "other");
        assert_eq!(all("v0.1.0", &without, MACROS_MANIFEST, CHANGELOG), 1);
        // Publishing still forbidden, in either manifest.
        let held = MANIFEST.replace(
            "version = \"0.1.0\"\n\n",
            "version = \"0.1.0\"\npublish = false\n\n",
        );
        assert_eq!(all("v0.1.0", &held, MACROS_MANIFEST, CHANGELOG), 1);
        let held = format!("{MACROS_MANIFEST}publish = false\n");
        assert_eq!(all("v0.1.0", MANIFEST, &held, CHANGELOG), 1);
        let held = format!("{MACROS_MANIFEST}publish = false # until it is ready\n");
        assert_eq!(all("v0.1.0", MANIFEST, &held, CHANGELOG), 1);
        // No dated entry: none at all, one not yet dated, a date in another
        // form, a day the calendar does not have.
        for changelog in [
            "# Changelog\n",
            "## [0.1.0] - Unreleased\n",
            "## [0.1.0] - 20.12.2026\n",
            "## [0.1.0] - 2026-99-99\n",
            "## [0.1.0] - 2026-13-01\n",
            "## [0.1.0] - 2026-02-29\n",
            "## [0.1.0] - 2026-04-31\n",
            "## [0.1.0] - 2026-01-00\n",
            "## [0.1.0]\n",
        ] {
            assert_eq!(
                all("v0.1.0", MANIFEST, MACROS_MANIFEST, changelog),
                1,
                "{changelog}"
            );
        }
    }

    #[test]
    fn a_leap_day_is_a_date() {
        assert!(is_date("2028-02-29"));
        assert!(is_date("2000-02-29"));
        assert!(!is_date("2100-02-29"));
        assert!(is_date("2026-12-31"));
    }

    #[test]
    fn publish_false_outside_package_is_not_the_packages() {
        assert!(!forbids_publishing(
            "[package]\nname = \"x\"\n\n[workspace.package]\npublish = false\n"
        ));
        assert!(forbids_publishing(
            "[package]\nname = \"x\"\npublish=false\n"
        ));
    }

    #[test]
    fn the_notes_are_the_entry_without_its_heading() {
        let changelog = "# Changelog\n\nIntro.\n\n## [0.2.0] - 2027-01-02\n\nSecond.\n\n\
            ## [0.1.0] - 2026-12-20\n\nFirst.\n\n### Added\n\n- One.\n";
        assert_eq!(entry(changelog, "0.2.0").as_deref(), Some("Second."));
        assert_eq!(
            entry(changelog, "0.1.0").as_deref(),
            Some("First.\n\n### Added\n\n- One.")
        );
        assert_eq!(entry(changelog, "0.3.0"), None);
    }
}

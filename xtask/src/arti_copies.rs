//! Checks what `underneath` copies from arti-client's private code: the
//! subprotocols Arti supports, its release date and how it is read, how it
//! judges what a consensus requires, when it checks, and how it ends the
//! process when the build lacks a required protocol.
//!
//! The crate's copies are correct only for the arti-client they were made
//! from. This check fails when a different arti-client is built, so that an
//! Arti upgrade cannot leave them out of date unnoticed.
//!
//! Each part of arti-client's source the crate relies on is identified by a
//! digest of its text, ignoring whitespace. A changed part fails the check,
//! which names the crate's files to review against it before its digest is
//! updated.
//!
//! The crate stops Arti from ending the process at the one place where it
//! would. Every call in arti-client's source that ends the process is
//! counted against the reviewed ones, and any other fails the check.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::Value;

/// The file that holds the crate's copy of the release date.
const RELEASED_IN: &str = "src/arti/protocols.rs";

/// A part of arti-client's source the crate relies on: its file, the text
/// it starts and ends with, the crate's files that copy or rely on it, and
/// the digest of the version they were checked against.
struct Part {
    file: &'static str,
    from: &'static str,
    to: &'static str,
    relied_on_in: &'static str,
    digest: u64,
}

const PARTS: &[Part] = &[
    Part {
        file: "src/lib.rs",
        from: "pub(crate) fn supported_protocols()",
        to: "\n}\n",
        relied_on_in: "src/arti/protocols.rs (`supported`)",
        digest: 0xfe2b_ffe0_128f_00d2,
    },
    Part {
        file: "src/protostatus.rs",
        from: "pub(crate) fn evaluate_protocol_status(",
        to: "\n}\n",
        relied_on_in: "src/arti/protocols.rs (`required_and_lacking`)",
        digest: 0xeab4_d5b9_0a0d_f44c,
    },
    Part {
        file: "src/client.rs",
        from: "crate::protostatus::enforce_protocol_recommendations(",
        to: ")?;",
        relied_on_in: "src/arti/runtime.rs (a timer before the process is ended)",
        digest: 0x1812_943b_3590_a4dd,
    },
    Part {
        file: "src/protostatus.rs",
        from: "pub(crate) fn enforce_protocol_recommendations<",
        to: "\n}\n",
        relied_on_in: "src/arti/mod.rs (`changes_of`: listen, then read what \
                       is there) and its `start_failure` (a kept directory that requires what \
                       the build lacks fails the start)",
        digest: 0x9587_40cd_9027_93b9,
    },
    Part {
        file: "src/protostatus.rs",
        from: "async fn watch_protocol_statuses<",
        to: "\n}\n",
        relied_on_in: "src/arti/protocols.rs (`required_and_lacking`: a \
                       consensus older than the release is not obeyed) and \
                       src/arti/runtime.rs (the one event after which the \
                       process would be ended)",
        digest: 0x2fce_c589_6ce4_8f30,
    },
    Part {
        file: "src/lib.rs",
        from: "pub(crate) fn software_release_date()",
        to: "\n}\n",
        relied_on_in: "src/arti/protocols.rs (`released`: the start of the \
                       day, in UTC)",
        digest: 0x443d_7a52_b167_ea58,
    },
    Part {
        file: "src/address.rs",
        from: "pub(crate) fn is_globally_reachable_unicast(addr: IpAddr) -> bool {",
        to: "\n}\n",
        relied_on_in: "src/arti/mod.rs (`refuses_reverse_lookup`: the addresses \
                       the client refuses to look up by address, refused before \
                       it is started)",
        digest: 0x2aeb_877e_d88c_bcec,
    },
];

/// The calls that end the process, written by their path.
const ENDS_THE_PROCESS: &[&str] = &["process::exit", "process::abort"];

/// The import that brings `std::process` or one of its items into a file,
/// after which a call that ends the process need not be written by its
/// path.
const BRINGS_IN: &str = "use std::process";

/// Where arti-client's source may end the process, and how many times: the
/// one call that the crate's timer keeps from being reached, reviewed in
/// `src/arti/runtime.rs`.
const READ_ENDS: &[(&str, usize)] = &[("src/client.rs", 1)];

pub(crate) fn run(workspace: &Path) -> Result<(), String> {
    let arti = arti_client_folder(workspace)?;
    let mut problems = Vec::new();
    let released = fs::read_to_string(arti.join("src/release_date.rs"))
        .map_err(|error| format!("arti-client's src/release_date.rs: {error}"))?;
    let theirs = quoted_after(&released, "ARTI_CLIENT_RELEASE_DATE");
    let copy = fs::read_to_string(workspace.join(RELEASED_IN))
        .map_err(|error| format!("{RELEASED_IN}: {error}"))?;
    let ours = quoted_after(&copy, "RELEASED");
    if theirs.is_none() || theirs != ours {
        problems.push(format!(
            "arti-client was released on {}, and {RELEASED_IN} says {}",
            theirs.unwrap_or("an unknown day"),
            ours.unwrap_or("no day")
        ));
    }
    for part in PARTS {
        let text = fs::read_to_string(arti.join(part.file))
            .map_err(|error| format!("arti-client's {}: {error}", part.file))?;
        match excerpt(&text, part.from, part.to) {
            None => problems.push(format!(
                "arti-client's {} no longer has `{}`: read {} against it",
                part.file, part.from, part.relied_on_in
            )),
            Some(found) => {
                let digest = digest(found);
                if digest != part.digest {
                    problems.push(format!(
                        "arti-client's `{}` in {} changed: read {} against it, then set its \
                         digest in xtask/src/arti_copies.rs to {digest:#018x}",
                        part.from, part.file, part.relied_on_in
                    ));
                }
            }
        }
    }
    let mut sources = Vec::new();
    rust_files(&arti.join("src"), &mut sources)
        .map_err(|error| format!("arti-client's src: {error}"))?;
    for file in sources {
        let text =
            fs::read_to_string(&file).map_err(|error| format!("{}: {error}", file.display()))?;
        let shown = file
            .strip_prefix(&arti)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let found = process_ends(&text);
        let read = READ_ENDS
            .iter()
            .find(|(read, _)| *read == shown)
            .map_or(0, |(_, times)| *times);
        if found != read {
            problems.push(format!(
                "arti-client's {shown} ends the process in {found} places, and {read} were read: \
                 read each against src/arti/runtime.rs, which must keep it \
                 from being reached, before the count in xtask/src/arti_copies.rs is moved on"
            ));
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!(
        "underneath's copies of arti-client's private parts are out of date:\n  {}",
        problems.join("\n  ")
    ))
}

/// Returns the folder of the arti-client the workspace builds, from its lock
/// file.
fn arti_client_folder(workspace: &Path) -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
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
    let mut found = metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|package| package["name"] == "arti-client")
        .filter_map(|package| package["manifest_path"].as_str())
        .filter_map(|manifest| Path::new(manifest).parent())
        .map(Path::to_path_buf);
    let folder = found
        .next()
        .ok_or_else(|| "arti-client is not in the build".to_owned())?;
    // With two of them, one would go unchecked.
    if found.next().is_some() {
        return Err("more than one arti-client is in the build".to_owned());
    }
    Ok(folder)
}

/// Adds every Rust file under `dir` to `files`.
fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(&path, files)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

/// Counts how many times `text`, outside comments, names a call that ends
/// the process or imports something such a call could be written with.
fn process_ends(text: &str) -> usize {
    text.lines()
        .map(|line| line.split("//").next().unwrap_or(line))
        .map(|code| {
            let by_path: usize = ENDS_THE_PROCESS
                .iter()
                .map(|call| code.matches(call).count())
                .sum();
            by_path.max(usize::from(code.contains(BRINGS_IN)))
        })
        .sum()
}

/// Returns the first quoted string after `name` in `text`.
fn quoted_after<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let after = &text[text.find(name)? + name.len()..];
    let start = after.find('"')? + 1;
    let end = start + after[start..].find('"')?;
    Some(&after[start..end])
}

/// Returns the part of `text` from `from` to the first `to` after it,
/// both included.
fn excerpt<'a>(text: &'a str, from: &str, to: &str) -> Option<&'a str> {
    let start = text.find(from)?;
    let end = start + from.len() + text[start + from.len()..].find(to)? + to.len();
    Some(&text[start..end])
}

/// Computes FNV-1a over the text's words, so that only a change in the text,
/// not in its layout, counts.
fn digest(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for word in text.split_whitespace() {
        for byte in word.bytes().chain(*b" ") {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_is_known_by_its_words_not_its_layout() {
        let one = "fn f() {\n    a(b);\n}\n";
        let other = "fn  f()  {\n\ta(b);\n}\n";
        assert_eq!(digest(one), digest(other));
        assert_ne!(digest(one), digest("fn f() {\n    a(c);\n}\n"));
        assert_eq!(
            excerpt("x fn f() {\n a\n}\n y", "fn f()", "\n}\n"),
            Some("fn f() {\n a\n}\n")
        );
        assert_eq!(excerpt("nothing", "fn f()", "\n}\n"), None);
        assert_eq!(
            quoted_after("const RELEASED: &str = \"2026-11-04\";", "RELEASED"),
            Some("2026-11-04")
        );
    }

    #[test]
    fn a_call_that_ends_the_process_is_counted_wherever_it_is_written() {
        assert_eq!(process_ends("fn f() {\n    a();\n}\n"), 0);
        assert_eq!(process_ends("    std::process::exit(1);\n"), 1);
        assert_eq!(process_ends("process::abort(); process::exit(2);"), 2);
        assert_eq!(
            process_ends("use std::process::exit;\nfn f() { exit(1) }"),
            1
        );
        assert_eq!(process_ends("use std::process;\n"), 1);
        // A comment that names one does not count.
        assert_eq!(process_ends("// calls std::process::exit\nfn f() {}"), 0);
        assert_eq!(process_ends("a(); // then process::exit\n"), 0);
    }
}

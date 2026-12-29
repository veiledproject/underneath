//! Holds `underneath-system`, the one crate of the workspace that may use
//! unsafe code, to what was reviewed:
//!
//! - it names the system's declarations, of `libc` and `windows-sys`, only
//!   by the full paths listed in [`REVIEWED`], each by the file that names
//!   it, never under another name or by a glob; no other file of the
//!   workspace names `windows_sys` at all (the socket checks hold `libc`);
//! - each file holds exactly the number of `unsafe` blocks listed in
//!   [`UNSAFE_BLOCKS`], and no `unsafe fn`, `unsafe impl`, `unsafe trait`
//!   or `unsafe extern`;
//! - none of its files writes a word of [`NEVER`]: no declarations of its
//!   own, no inline assembly, no linking attributes, no reinterpreting of
//!   memory and no unchecked operations, nor `static mut`;
//! - its crate root denies unsafe code, so each block needs an `expect` of
//!   its own, and its manifest keeps that lint at `deny`, with the lints
//!   that ask for a `SAFETY` comment and one operation per block;
//! - its manifest depends on `libc` and `windows-sys` alone.

use crate::source::{self, How, Lexed};

/// The crate, relative to the workspace.
pub(crate) const CRATE: &str = "crates/underneath-system";

/// Its manifest, relative to the workspace.
pub(crate) const MANIFEST: &str = "crates/underneath-system/Cargo.toml";

const SOURCES: &str = "crates/underneath-system/src/";
const ROOT: &str = "crates/underneath-system/src/lib.rs";

const OPEN: &str = "crates/underneath-system/src/open.rs";
const FILE_SYSTEM: &str = "crates/underneath-system/src/file_system.rs";
const MACHINE: &str = "crates/underneath-system/src/machine.rs";
const CALLS: &str = "crates/underneath-system/src/calls.rs";
const STAND_IN: &str = "crates/underneath-system/src/stand_in.rs";
const INTERFACE: &str = "crates/underneath-system/src/interface.rs";
const PIPE: &str = "crates/underneath-system/src/pipe.rs";
const TCP: &str = "crates/underneath-system/src/tcp.rs";

/// Every item of the system's declarations the crate names, by the file
/// that names it. None opens a socket, looks a name up or starts a
/// program. Every call is in `calls.rs`; the flags are plain values.
const REVIEWED: &[(&str, &[&str])] = &[
    (OPEN, &["libc::O_NOFOLLOW", "libc::O_NONBLOCK"]),
    (
        CALLS,
        &[
            "libc::statfs",
            "libc::timespec",
            "libc::gethostuuid",
            "libc::if_nametoindex",
            "libc::TCP_INFO",
            "libc::tcp_info",
            "libc::TCP_CONNECTION_INFO",
            "libc::socklen_t",
            "libc::getsockopt",
            "libc::setsockopt",
            "libc::IPPROTO_TCP",
            "windows_sys::Win32::Networking::WinSock::IPPROTO_TCP",
            "windows_sys::Win32::Networking::WinSock::SIO_TCP_INFO",
            "windows_sys::Win32::Networking::WinSock::TCP_MAXRT",
            "windows_sys::Win32::Networking::WinSock::TCP_INFO_v0",
            "windows_sys::Win32::Networking::WinSock::WSAIoctl",
            "windows_sys::Win32::Networking::WinSock::setsockopt",
            "windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid",
            "windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex",
            "windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH",
            "windows_sys::Win32::Foundation::CloseHandle",
            "windows_sys::Win32::Foundation::HANDLE",
            "windows_sys::Win32::Foundation::LocalFree",
            "windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW",
            "windows_sys::Win32::Security::Authorization::SDDL_REVISION_1",
            "windows_sys::Win32::Security::DACL_SECURITY_INFORMATION",
            "windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION",
            "windows_sys::Win32::Security::SetKernelObjectSecurity",
            "windows_sys::Win32::Security::GetTokenInformation",
            "windows_sys::Win32::Security::TOKEN_QUERY",
            "windows_sys::Win32::Security::TokenUser",
            "windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId",
            "windows_sys::Win32::System::Threading::GetCurrentProcess",
            "windows_sys::Win32::System::Threading::OpenProcess",
            "windows_sys::Win32::System::Threading::OpenProcessToken",
            "windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION",
            "windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE",
            "windows_sys::Win32::System::Registry::RRF_RT_REG_SZ",
            "windows_sys::Win32::System::Registry::RRF_SUBKEY_WOW6464KEY",
            "windows_sys::Win32::System::Registry::RegGetValueW",
        ],
    ),
];

/// The `unsafe` blocks of each file, all in `calls.rs`: `statfs` and the
/// read of what it filled, `gethostuuid` on macOS, `RegGetValueW` on
/// Windows, `if_nametoindex` on macOS and the BSDs, and
/// `ConvertInterfaceAliasToLuid` and `ConvertInterfaceLuidToIndex` on
/// Windows; and on Windows, for a pipe, building its security descriptor
/// from checked text, setting it and freeing it, the client's process id,
/// opening and closing that process, this process's own pseudo-handle,
/// and opening, reading and closing a process's token; and for a TCP
/// connection, `getsockopt` or `WSAIoctl` and the read of what each filled,
/// and on Linux and on Windows `setsockopt`.
/// Every other file holds none.
const UNSAFE_BLOCKS: &[(&str, usize)] = &[
    (CALLS, 22),
    (INTERFACE, 0),
    (PIPE, 0),
    (TCP, 0),
    (OPEN, 0),
    (FILE_SYSTEM, 0),
    (MACHINE, 0),
    (STAND_IN, 0),
    (ROOT, 0),
];

/// Words the crate never writes, as identifiers.
const NEVER: &[&str] = &[
    "extern",
    "asm",
    "global_asm",
    "naked_asm",
    "transmute",
    "transmute_copy",
    "no_mangle",
    "export_name",
    "link",
    "link_name",
    "link_section",
    "used",
    "union",
    "from_raw",
    "from_raw_parts",
    "from_raw_parts_mut",
    "set_len",
    "read_volatile",
    "write_volatile",
    "addr_of_mut",
    "static_mut_refs",
];

/// The lines its manifest's `[lints.rust]` and `[lints.clippy]` must keep.
const LINTS: &[&str] = &[
    "unsafe_code=\"deny\"",
    "unsafe_op_in_unsafe_fn=\"deny\"",
    "undocumented_unsafe_blocks=\"deny\"",
    "multiple_unsafe_ops_per_block=\"deny\"",
    "missing_safety_doc=\"deny\"",
];

/// The crates its manifest may depend on.
const DEPENDENCIES: &[&str] = &["libc", "windows-sys"];

/// The entries of [`REVIEWED`] the files named.
#[derive(Default)]
pub(crate) struct Used(std::collections::BTreeSet<(&'static str, &'static str)>);

/// Returns what in the file `shown`, with the text `text`, breaks the rules
/// above.
pub(crate) fn problems(shown: &str, text: &str, used: &mut Used) -> Vec<String> {
    let tokens = source::tokens(text);
    let ours = shown.starts_with(SOURCES);
    let mut found = Vec::new();
    for path in source::paths(&tokens) {
        let Some(root) = path.segments.first() else {
            continue;
        };
        let foreign = matches!(root.as_str(), "libc" | "windows_sys");
        if !foreign || (!ours && root == "libc") {
            continue;
        }
        let name = path.segments.join("::");
        if !ours {
            found.push((
                path.line,
                format!("names {name}: only {CRATE} makes calls into the system"),
            ));
            continue;
        }
        if matches!(path.how, How::Glob | How::Bound { renamed: true }) {
            found.push((
                path.line,
                format!("imports {name} by a glob or under another name"),
            ));
            continue;
        }
        let reviewed = REVIEWED
            .iter()
            .find(|(file, _)| *file == shown)
            .and_then(|(file, names)| names.iter().find(|n| **n == name).map(|n| (*file, *n)));
        match reviewed {
            Some(entry) => {
                used.0.insert(entry);
            }
            // A parent of a reviewed path, as a `use` tree gives it, is not
            // an item.
            None if REVIEWED.iter().any(|(file, names)| {
                *file == shown && names.iter().any(|n| n.starts_with(&format!("{name}::")))
            }) => {}
            None => found.push((
                path.line,
                format!("names {name}, which is not reviewed for this file"),
            )),
        }
    }
    if ours {
        found.extend(unsafe_problems(shown, &tokens));
        for (at, lexed) in tokens.iter().enumerate() {
            let Some(word) = lexed.ident() else {
                continue;
            };
            if NEVER.contains(&word) || word.ends_with("_unchecked") {
                found.push((lexed.line, format!("writes `{word}`")));
            }
            if word == "static" && tokens.get(at + 1).and_then(Lexed::ident) == Some("mut") {
                found.push((lexed.line, "writes `static mut`".to_owned()));
            }
        }
        if shown == ROOT
            && !text
                .lines()
                .any(|line| line.trim() == "#![deny(unsafe_code)]")
        {
            found.push((
                0,
                "the crate must deny unsafe code, with `#![deny(unsafe_code)]`".to_owned(),
            ));
        }
    }
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|(line, problem)| format!("{shown}:{line}: {problem}"))
        .collect()
}

/// Returns the `unsafe` that is not a block, and a count of blocks that
/// differs from the reviewed one.
fn unsafe_problems(shown: &str, tokens: &[Lexed]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut blocks = 0;
    for (at, lexed) in tokens.iter().enumerate() {
        if lexed.ident() != Some("unsafe") {
            continue;
        }
        if tokens.get(at + 1).is_some_and(|next| next.is('{')) {
            blocks += 1;
        } else {
            found.push((
                lexed.line,
                "writes `unsafe` other than for a block".to_owned(),
            ));
        }
    }
    let reviewed = UNSAFE_BLOCKS
        .iter()
        .find(|(file, _)| *file == shown)
        .map(|(_, count)| *count);
    match reviewed {
        Some(count) if count == blocks => {}
        Some(count) => found.push((
            0,
            format!("holds {blocks} unsafe blocks, where {count} are reviewed"),
        )),
        None => found.push((0, "is not a reviewed file of the crate".to_owned())),
    }
    found
}

/// Returns the reviewed names no file named, and the reviewed files that
/// were not read.
pub(crate) fn unused(used: &Used, read: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, names) in REVIEWED {
        for name in *names {
            if !used.0.contains(&(*file, *name)) {
                problems.push(format!(
                    "{file}: no longer names {name}; remove it from the review"
                ));
            }
        }
    }
    for (file, _) in UNSAFE_BLOCKS {
        if !read.iter().any(|shown| shown == file) {
            problems.push(format!("{file}: reviewed, and not found"));
        }
    }
    problems
}

/// Returns what in the crate's manifest breaks the rules above.
pub(crate) fn manifest_problems(manifest: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let lines: Vec<String> = manifest
        .lines()
        .map(|line| {
            line.split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect()
        })
        .collect();
    for lint in LINTS {
        if !lines.iter().any(|line| line == lint) {
            problems.push(format!("must keep `{lint}`"));
        }
    }
    let mut table = String::new();
    for line in &lines {
        if line.starts_with('[') {
            table.clone_from(line);
        } else if table.ends_with("dependencies]")
            && let Some((name, _)) = line.split_once('=')
            && !DEPENDENCIES.contains(&name)
        {
            problems.push(format!(
                "depends on {name}: only {DEPENDENCIES:?} are reviewed"
            ));
        } else if table.starts_with("[dependencies.") || table.contains("dependencies.") {
            problems.push(format!("has a dependency table of its own, {table}"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(shown: &str, text: &str) -> Vec<String> {
        problems(shown, text, &mut Used::default())
    }

    #[test]
    fn only_reviewed_system_items_are_named_where_reviewed() {
        assert!(
            found(CALLS, "fn f() { let _ = libc::statfs; }")
                .iter()
                .all(|p| p.contains("unsafe blocks"))
        );
        for refused in [
            "fn f() { libc::socket(0, 0, 0); }",
            "use libc::*;",
            "use libc::statfs as s;",
            "use windows_sys::Win32::Networking::WinSock::socket;",
        ] {
            assert!(
                found(OPEN, refused)
                    .iter()
                    .any(|p| !p.contains("unsafe blocks")),
                "{refused}"
            );
        }
        assert_ne!(
            found(
                "src/lib.rs",
                "use windows_sys::Win32::Foundation::ERROR_SUCCESS;"
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn unsafe_is_a_counted_block_and_nothing_else() {
        let reviewed = UNSAFE_BLOCKS
            .iter()
            .find(|(file, _)| *file == CALLS)
            .map_or(0, |(_, count)| *count);
        let text = format!("fn f() {{ {} }}", "unsafe { a() }; ".repeat(reviewed));
        assert!(found(CALLS, &text).is_empty(), "{:?}", found(CALLS, &text));
        assert_ne!(
            found(MACHINE, "fn f() { unsafe { a() } }"),
            Vec::<String>::new()
        );
        for refused in [
            "fn f() { unsafe { a() } }",
            "unsafe fn f() {}",
            "unsafe impl Send for A {}",
            "fn f() { unsafe { a() }; unsafe { b() }; unsafe { c() } }",
        ] {
            assert!(!found(CALLS, refused).is_empty(), "{refused}");
        }
        assert_ne!(
            found("crates/underneath-system/src/other.rs", "fn f() {}"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn what_reaches_past_the_calls_is_never_written() {
        for refused in [
            "extern \"C\" { fn statfs(); }",
            "static mut X: u8 = 0;",
            "fn f() { core::mem::transmute::<u8, i8>(0); }",
            "fn f() { v.get_unchecked(0); }",
            "#[unsafe(no_mangle)] fn f() {}",
            "fn f() { std::slice::from_raw_parts(p, 1); }",
        ] {
            assert!(!found(OPEN, refused).is_empty(), "{refused}");
        }
    }

    #[test]
    fn the_manifest_keeps_its_lints_and_dependencies() {
        let good = "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\n[lints.rust]\n\
            unsafe_code = \"deny\"\nunsafe_op_in_unsafe_fn = \"deny\"\n[lints.clippy]\n\
            undocumented_unsafe_blocks = \"deny\"\nmultiple_unsafe_ops_per_block = \"deny\"\n\
            missing_safety_doc = \"deny\"\n";
        assert_eq!(manifest_problems(good), Vec::<String>::new());
        assert_ne!(
            manifest_problems(&good.replace("unsafe_code = \"deny\"", "unsafe_code = \"allow\"")),
            Vec::<String>::new()
        );
        assert_ne!(
            manifest_problems(&good.replace("libc = ", "nix = ")),
            Vec::<String>::new()
        );
        assert_ne!(
            manifest_problems(&format!("{good}[dependencies.libc]\nversion = \"0.2\"\n")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_token_word_is_not_its_text() {
        // A word in a string or a comment is not code.
        let text = "// extern \"C\"\nfn f() { let _ = \"transmute\"; }";
        assert_eq!(found(OPEN, text), Vec::<String>::new());
    }
}

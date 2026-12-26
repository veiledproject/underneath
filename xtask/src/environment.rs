//! Checks what the crate reads from its environment against a reviewed
//! list: every variable, by the file that reads it and its name, and every
//! other `std::env` call, including the temporary and current folders.
//!
//! Whoever starts the application sets its environment, and every variable
//! the crate reads is a way for them to steer it. So the crate reads few,
//! each for a reason, and never one that names a proxy, resolver options or
//! a file to write TLS keys to, which other libraries follow.
//!
//! The check reads the code that ships: the source of the crate and of its
//! three companion crates, without their test modules, under any `cfg`. A
//! variable's name must be written where it is read, either as the
//! argument or among the string literals of the statement that passes the
//! reading function on, so the list can hold it.

use std::collections::BTreeSet;

use crate::source::{How, Lexed, Path, Token, paths, resolutions, test_code, tokens};

/// The folders whose files are checked: the source of the four crates that
/// are published.
pub(crate) const SOURCES: [&str; 4] = [
    "src/",
    "crates/underneath-macros/src/",
    "crates/underneath-system/src/",
    "crates/underneath-transports/src/",
];

/// The module in which every item reads the environment, except its
/// constants, which describe the build target.
const MODULE: [&str; 2] = ["std", "env"];

/// One read of the environment: the file it is in, how it is spelled, and
/// why it cannot steer the crate past what it promises.
struct Reading {
    file: &'static str,
    spelt: &'static str,
    why: &'static str,
}

/// Every reviewed read. A listed read that the code no longer makes also
/// fails the check.
const READS: &[Reading] = &[
    Reading {
        file: "src/lib.rs",
        spelt: "env!(\"CARGO_PKG_VERSION\")",
        why: "the crate's own version, read by the compiler as the crate is built, not from \
              the environment the application runs in",
    },
    Reading {
        file: "src/names.rs",
        spelt: "var_os(\"SystemRoot\")",
        why: "where Windows is installed, for its hosts file, which is read as a file; whoever \
              sets it can only name another file of names, as the application itself can",
    },
    Reading {
        file: "src/state/mod.rs",
        spelt: "var_os(as location_from asks: \"macos\", \"HOME\", \"Library/Caches\", \
                \"XDG_CACHE_HOME\", \"HOME\", \".cache\", \"LOCALAPPDATA\")",
        why: "where the kept state's folder is: the user's folder (`HOME`), the user's cache \
              folder where it is set (`XDG_CACHE_HOME`), or Windows' folder of the user's \
              data on this machine (`LOCALAPPDATA`), each taken only as an absolute path; \
              the other texts are the system asked about and the folders under the user's. \
              The folder is made and checked to be the user's alone, and the state in it \
              is sealed",
    },
    Reading {
        file: "src/state/identity.rs",
        spelt: "var_os(\"SystemRoot\")",
        why: "where Windows says it is installed, only compared with the one folder Windows' \
              `reg` is run from: another value runs no program, and the state is then kept \
              for no machine's identifier",
    },
    Reading {
        file: "src/state/identity.rs",
        spelt: "var_os(one of \"USER\", \"USERNAME\", \"LOGNAME\")",
        why: "the user's name, one part of whom the kept state is sealed for: another name \
              only fails to open a state, which then starts afresh",
    },
    Reading {
        file: "src/working_dir.rs",
        spelt: "var_os(one of \"USER\", \"USERNAME\", \"LOGNAME\")",
        why: "the user's name, hashed into the name of the folder the working folders are \
              made in, so that it says nothing of the user",
    },
    Reading {
        file: "src/working_dir.rs",
        spelt: "var_os(\"XDG_RUNTIME_DIR\")",
        why: "the user's runtime folder on Linux, one candidate for the working folder, taken \
              only where it is absolute, a folder, and in memory with room",
    },
    Reading {
        file: "src/working_dir.rs",
        spelt: "temp_dir()",
        why: "the system's temporary folder, the last place for the working folder, which is \
              made private, locked, and removed",
    },
];

/// Variables the crate never reads: the system resolver's options and
/// aliases, and the file TLS libraries write session keys to, under the
/// names those libraries use. Proxy settings, which are every name ending in
/// `_proxy` in either case, are never read either.
const NEVER: &[&str] = &["RES_OPTIONS", "LOCALDOMAIN", "HOSTALIASES", "SSLKEYLOGFILE"];

/// The positions of the entries of [`READS`] that the files used.
pub(crate) type Used = BTreeSet<usize>;

/// Returns the problems in the file shown as `shown`, whose text is `text`:
/// each read of the environment the list does not hold, and each name of a
/// variable that must never be read.
pub(crate) fn problems(shown: &str, text: &str, used: &mut Used) -> Vec<String> {
    let tokens = tokens(text);
    let named = paths(&tokens);
    let test = test_code(&tokens);
    let mut found: Vec<(usize, String)> = Vec::new();
    for (line, read) in reads(&tokens, &named, &test) {
        let read = match read {
            Ok(read) => read,
            Err(problem) => {
                found.push((line, problem));
                continue;
            }
        };
        match READS
            .iter()
            .position(|listed| listed.file == shown && listed.spelt == read)
        {
            Some(index) => {
                used.insert(index);
            }
            None => found.push((
                line,
                format!(
                    "reads {read} of the environment, which the list in \
                     xtask/src/environment.rs does not hold for this file"
                ),
            )),
        }
    }
    for (at, lexed) in tokens.iter().enumerate() {
        if let Token::Text(name) = &lexed.token
            && !test[at]
            && never_read(name)
        {
            found.push((
                lexed.line,
                format!(
                    "names the variable {name}: no proxy setting, resolver option or key log \
                     of the environment is ever read"
                ),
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

/// Returns the entries of [`READS`] that no file used.
pub(crate) fn unused(used: &Used) -> Vec<String> {
    READS
        .iter()
        .enumerate()
        .filter(|(index, _)| !used.contains(index))
        .map(|(_, listed)| {
            format!(
                "{}: listed as reading {} ({}), which it no longer does",
                listed.file, listed.spelt, listed.why
            )
        })
        .collect()
}

/// Returns whether `name` is a variable that must never be read.
fn never_read(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    NEVER.contains(&name) || (lower.ends_with("_proxy") && lower.len() > "_proxy".len())
}

/// Returns every read of the environment in the shipped part of `tokens`,
/// by line: how it is spelled, or why it cannot be listed.
fn reads(tokens: &[Lexed], named: &[Path], test: &[bool]) -> Vec<(usize, Result<String, String>)> {
    let mut found = Vec::new();
    for (at, lexed) in tokens.iter().enumerate() {
        let compiled = matches!(lexed.ident(), Some("env" | "option_env"))
            && tokens.get(at + 1).is_some_and(|bang| bang.is('!'));
        if compiled && !test[at] {
            let name = match tokens.get(at + 3).map(|name| &name.token) {
                Some(Token::Text(name)) => name.as_str(),
                _ => "…",
            };
            let read = format!("{}!(\"{name}\")", lexed.ident().unwrap_or_default());
            found.push((lexed.line, Ok(read)));
        }
    }
    for path in named {
        if test[path.at.min(test.len().saturating_sub(1))] {
            continue;
        }
        let Some(item) = resolutions(path, named)
            .into_iter()
            .find(|resolved| resolved.starts_with(&MODULE.map(str::to_owned)))
            .map(|resolved| resolved.get(MODULE.len()).cloned())
        else {
            continue;
        };
        let read = match (item.as_deref(), path.how) {
            // The module itself, named to read through it: each read is
            // found where it is written.
            (None, How::Bound { .. }) | (Some("consts"), _) => continue,
            (None, _) => Err(
                "brings in everything of std::env: each reading is written out where it is \
                 made"
                    .to_owned(),
            ),
            (Some(item), How::Bound { .. } | How::Glob) => Err(format!(
                "brings in std::env::{item}: a reading is written out where it is made, so \
                 that what it reads is seen"
            )),
            (Some(item @ ("var" | "var_os")), How::Inline) => variable(tokens, path, item),
            (Some(item), How::Inline) => Ok(format!("{item}()")),
        };
        found.push((path.line, read));
    }
    found
}

/// Returns how the read of a variable at `path` is spelled: with the name it
/// is given, or, where the function is passed on or given a name not
/// written there, with the string literals of its statement, one of which
/// it reads.
fn variable(tokens: &[Lexed], path: &Path, item: &str) -> Result<String, String> {
    let argument = (
        tokens.get(path.end),
        tokens.get(path.end + 1).map(|name| &name.token),
        tokens.get(path.end + 2),
    );
    if let (Some(open), Some(Token::Text(name)), Some(close)) = argument
        && open.is('(')
        && close.is(')')
    {
        return Ok(format!("{item}(\"{name}\")"));
    }
    let start = tokens[..path.at]
        .iter()
        .rposition(|before| before.is(';') || before.is('{') || before.is('}'))
        .map_or(0, |end| end + 1);
    let names: Vec<String> = tokens[start..path.at]
        .iter()
        .filter_map(|before| match &before.token {
            Token::Text(name) => Some(format!("\"{name}\"")),
            _ => None,
        })
        .collect();
    if names.is_empty()
        && let Some((function, names)) = asked_by(tokens, path.at)
        && !names.is_empty()
    {
        return Ok(format!("{item}(as {function} asks: {})", names.join(", ")));
    }
    if names.is_empty() {
        return Err(format!(
            "reads a variable of the environment with std::env::{item}, and the text does not \
             show which: its name is written where it is read"
        ));
    }
    Ok(format!("{item}(one of {})", names.join(", ")))
}

/// Where the read at `at` is inside the arguments of a call to a function
/// this file defines, as in a closure passed to it, returns that function's
/// name and every string literal in its body, among them the names it asks
/// the closure for. Another literal there changes the spelling, so it must
/// be reviewed before it is accepted.
fn asked_by(tokens: &[Lexed], at: usize) -> Option<(String, Vec<String>)> {
    // Find the parenthesis that is still open at the read.
    let mut depth = 0_usize;
    let open = tokens[..at].iter().rposition(|before| {
        if before.is(')') {
            depth += 1;
        } else if before.is('(') {
            if depth == 0 {
                return true;
            }
            depth -= 1;
        }
        false
    })?;
    let function = tokens.get(open.checked_sub(1)?)?.ident()?;
    let defined = tokens
        .windows(2)
        .position(|pair| pair[0].ident() == Some("fn") && pair[1].ident() == Some(function))?;
    let body = defined + tokens[defined..].iter().position(|lexed| lexed.is('{'))?;
    let end = crate::source::closing(tokens, body, '{', '}');
    let names = tokens[body..end.min(tokens.len())]
        .iter()
        .filter_map(|inside| match &inside.token {
            Token::Text(name) => Some(format!("\"{name}\"")),
            _ => None,
        })
        .collect();
    Some((function.to_owned(), names))
}

#[cfg(test)]
mod tests {
    use super::{READS, Used, problems, unused};

    /// Returns the problems of `text` as a crate file that reads nothing.
    fn found(text: &str) -> Vec<String> {
        problems("src/gate.rs", text, &mut Used::new())
    }

    #[test]
    fn a_reading_of_the_environment_is_found_however_it_is_written() {
        for read in [
            "let proxy = std::env::var(\"TOR_SOCKS\");",
            "let proxy = std::env::var_os(\"HOME\");",
            "let proxy = std :: env :: /* quietly */ var_os(name);",
            "use std::env;\nfn f() { env::var(\"X\"); }",
            "use std::env as around;\nfn f() { around::var_os(\"X\"); }",
            "use std::env::var_os;",
            "use std::env::{self, var as read};",
            "use std::env::*;",
            "let all: Vec<_> = std::env::vars().collect();",
            "let all = std::env::vars_os();",
            "let found = [\"A\", \"B\"].iter().find_map(std::env::var_os);",
            "let found = names.iter().find_map(|name| std::env::var_os(name));",
            "let folder = std::env::temp_dir();",
            "let folder = std::env::home_dir();",
            "let folder = std::env::current_dir()?;",
            "let program = std::env::current_exe()?;",
            "let first = std::env::args().next();",
            "#[cfg(target_os = \"freebsd\")]\nfn f() { std::env::set_var(\"A\", \"b\"); }",
            "const BUILT: &str = env!(\"HOME\");",
            "const BUILT: Option<&str> = option_env!(\"CI\");",
        ] {
            assert_eq!(found(read).len(), 1, "{read}: {:?}", found(read));
        }
        for plain in [
            "let suffix = std::env::consts::EXE_SUFFIX;",
            "use std::env::consts::OS;",
            "struct Config { env: bool }\nfn f(config: &Config) -> bool { config.env }",
            "let text = \"std::env::var(\\\"HOME\\\")\"; // std::env::var(\"HOME\")",
            "#[cfg(test)]\nmod tests {\n    fn dir() { std::env::temp_dir(); std::env::var(\"X\"); }\n}",
        ] {
            assert_eq!(found(plain), Vec::<String>::new(), "{plain}");
        }
    }

    #[test]
    fn a_reading_handed_to_a_function_is_spelt_with_what_that_function_asks() {
        let handed = "fn location() -> Option<PathBuf> {\n    location_from(|variable| std::env::var_os(variable))\n}\n\
                      fn location_from(environment: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {\n    \
                      environment(\"HOME\").map(|home| PathBuf::from(home).join(\".cache\"))\n}";
        let read = found(handed);
        assert_eq!(read.len(), 1, "{read:?}");
        assert!(
            read[0].contains("var_os(as location_from asks: \"HOME\", \".cache\")"),
            "{read:?}"
        );
        // Passed to a function in another file, or to one that names
        // nothing, the read could be of anything.
        for unseen in [
            "fn location() { elsewhere(|variable| std::env::var_os(variable)); }",
            "fn location() { asks(|variable| std::env::var_os(variable)); }\nfn asks(f: F) { f(name()); }",
        ] {
            let read = found(unseen);
            assert!(read[0].contains("does not show which"), "{read:?}");
        }
    }

    #[test]
    fn no_proxy_resolver_or_key_log_variable_is_named() {
        for named in [
            "let proxy = std::env::var_os(\"ALL_PROXY\");",
            "let proxy = read(\"all_proxy\");",
            "const NAMES: &[&str] = &[\"HTTP_PROXY\"];",
            "const NAMES: &[&str] = &[\"https_proxy\"];",
            "let none = lookup(\"NO_PROXY\");",
            "let other = lookup(\"FTP_PROXY\");",
            "let options = lookup(\"RES_OPTIONS\");",
            "let domain = lookup(\"LOCALDOMAIN\");",
            "let aliases = lookup(\"HOSTALIASES\");",
            "let keys = lookup(\"SSLKEYLOGFILE\");",
        ] {
            let found = found(named);
            assert!(
                found.iter().any(|problem| problem.contains("is ever read")),
                "{named}: {found:?}"
            );
        }
        assert_eq!(
            found(
                "let said = \"through no proxy\"; let kind = \"_proxy\"; \\
                 const LOCAL: &[&str] = &[\"lan\", \"localdomain\"];"
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_listed_reading_is_let_through_in_its_file_alone_and_must_still_be_made() {
        let mut used = Used::new();
        for listed in READS {
            assert_ne!(listed.why, "");
            let text = if let Some(names) = listed
                .spelt
                .strip_prefix("var_os(one of ")
                .and_then(|rest| rest.strip_suffix(')'))
            {
                format!("let user = [{names}].iter().find_map(std::env::var_os);")
            } else if let Some((function, names)) = listed
                .spelt
                .strip_prefix("var_os(as ")
                .and_then(|rest| rest.strip_suffix(')'))
                .and_then(|rest| rest.split_once(" asks: "))
            {
                format!(
                    "fn f() {{ {function}(|name| std::env::var_os(name)); }}\n\
                     fn {function}(read: F) {{ let asked = [{names}]; }}"
                )
            } else if listed.spelt.contains('!') {
                format!("const READ: &str = {};", listed.spelt)
            } else {
                format!("let read = std::env::{};", listed.spelt)
            };
            assert_eq!(
                problems(listed.file, &text, &mut used),
                Vec::<String>::new(),
                "{}",
                listed.spelt
            );
            assert_eq!(found(&text).len(), 1, "{}", listed.spelt);
        }
        assert_eq!(unused(&used), Vec::<String>::new());
        assert_eq!(unused(&Used::new()).len(), READS.len());
        // An extra name in a statement that reads one of several is a
        // different read.
        let more = "let user = [\"USER\", \"USERNAME\", \"LOGNAME\", \"SUDO_USER\"]\n    .iter()\n    .find_map(std::env::var_os);";
        assert_eq!(problems("src/working_dir.rs", more, &mut used).len(), 1);
    }
}

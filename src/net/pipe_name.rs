//! Checks that a Windows named pipe name refers to a pipe on this machine.
//!
//! A pipe name is a path, and a path can reach another machine: a name such
//! as `\\server\pipe\name` goes to that machine over SMB, outside Tor, and so
//! does `\\localhost\pipe\name`, because SMB carries it too. Windows also
//! rewrites a name before opening it: it turns `/` into `\` and removes `.`,
//! `..` and trailing dots and spaces, so `\\.\pipe\..\UNC\server\share` is a
//! share on another machine. Only one spelling is accepted, `\\.\pipe\`
//! followed by a name that Windows leaves unchanged; anything else is refused
//! before the system sees it. The check is compiled on every system so that
//! it is tested everywhere, but only Windows opens pipes.

use std::ffi::OsStr;

/// The prefix of a local pipe name, `\\.\`, which comes before `pipe`.
const DEVICE: &str = r"\\.\";

/// Returns `name` if it names a pipe on this machine in a form that Windows
/// opens unchanged.
///
/// # Errors
///
/// Returns `io::ErrorKind::Unsupported` if `name` names a pipe on another
/// machine, and `io::ErrorKind::InvalidInput` if it is not otherwise written
/// as `\\.\pipe\` followed by a name.
#[cfg_attr(
    all(not(windows), not(test)),
    expect(
        dead_code,
        reason = "only Windows has named pipes; read and tested everywhere"
    )
)]
pub(crate) fn local(name: &OsStr) -> std::io::Result<String> {
    // Windows takes a pipe's name of at most 256 characters, so any longer
    // is refused before it is read, or written into an error.
    if name.len() > 1024 {
        return Err(malformed("a pipe's name longer than Windows takes"));
    }
    let Some(name) = name.to_str() else {
        return Err(malformed("a pipe's name that is not Unicode"));
    };
    if let Some(host) = remote_host(name) {
        return Err(super::unsupported(&format!(
            "a named pipe of {host}, which is reached over the network outside Tor: {name},"
        )));
    }
    let Some(rest) = name.strip_prefix(DEVICE) else {
        return Err(malformed(&format!(
            "{name}, which is not written as a local pipe's name, \\\\.\\pipe\\ and a name"
        )));
    };
    let Some((pipe, pipe_name)) = rest.split_once('\\') else {
        return Err(malformed(&format!("{name}, which names no pipe")));
    };
    if !pipe.eq_ignore_ascii_case("pipe") {
        return Err(malformed(&format!(
            "{name}, a device of this machine that is not its pipes"
        )));
    }
    if name.contains('/') || name.chars().any(char::is_control) {
        return Err(malformed(&format!(
            "{name}, which Windows would rewrite before it is opened"
        )));
    }
    if pipe_name.split('\\').any(rewritten) {
        return Err(malformed(&format!(
            "{name}, whose parts Windows would take out or shorten before it is opened"
        )));
    }
    Ok(name.to_owned())
}

/// Returns the remote machine a name reaches, if any.
///
/// Such a name starts with two separators (`\` or `/`) followed by a host
/// other than `.`, which stands for this machine's devices. A host of `?`
/// starts a name that Windows does not rewrite; it is refused as malformed
/// rather than as remote.
fn remote_host(name: &str) -> Option<&str> {
    let mut chars = name.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if !is_separator(first) || !is_separator(second) {
        return None;
    }
    let rest = &name[2..];
    let host = rest.split(is_separator).next().unwrap_or_default();
    (host != "." && host != "?").then_some(if host.is_empty() {
        "another machine"
    } else {
        host
    })
}

fn is_separator(c: char) -> bool {
    c == '\\' || c == '/'
}

/// Returns whether Windows would change this component of a name when
/// reading it.
///
/// That is the case for an empty component, one made only of dots and
/// spaces (such as `.` and `..`), and one ending in a dot or a space, which
/// Windows strips.
fn rewritten(part: &str) -> bool {
    part.is_empty()
        || part.chars().all(|c| c == '.' || c == ' ')
        || part.ends_with('.')
        || part.ends_with(' ')
}

fn malformed(what: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("{what}: only a pipe of this machine is opened"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(name: &str) -> Result<String, std::io::ErrorKind> {
        local(OsStr::new(name)).map_err(|error| error.kind())
    }

    #[test]
    fn a_pipe_of_this_machine_is_taken_as_it_is_written() {
        for name in [
            r"\\.\pipe\tokio-named-pipe",
            r"\\.\PIPE\Name",
            r"\\.\Pipe\docker_engine",
            r"\\.\pipe\LOCAL\name",
            r"\\.\pipe\a.b-c_d e",
            r"\\.\pipe\mojo.1234.5678",
        ] {
            assert_eq!(kind(name), Ok(name.to_owned()), "{name}");
        }
    }

    #[test]
    fn a_pipe_of_another_machine_is_never_reached() {
        for name in [
            r"\\server\pipe\name",
            r"\\localhost\pipe\name",
            r"\\127.0.0.1\pipe\name",
            r"\\[::1]\pipe\name",
            r"//server/pipe/name",
            r"\/server\pipe\name",
            r"/\server\pipe\name",
            r"\\server.example\pipe\name",
            r"\\\pipe\name",
        ] {
            assert_eq!(kind(name), Err(std::io::ErrorKind::Unsupported), "{name}");
        }
    }

    #[test]
    fn any_other_spelling_is_refused_before_windows_rewrites_it() {
        for name in [
            "",
            "pipe",
            r"\pipe\name",
            r"\\.\pipe",
            r"\\.\pipe\",
            r"\\.\pipe\\name",
            r"\\.\pipe\name\",
            r"\\.\pipe\..\UNC\server\share",
            r"\\.\pipe\.\name",
            r"\\.\pipe\name\..",
            r"\\.\pipe\name.",
            r"\\.\pipe\name ",
            r"\\.\pipe\. .",
            r"\\.\pipe/name",
            r"\\./pipe\name",
            r"\\.\pipe\na/me",
            "\\\\.\\pipe\\na\u{0}me",
            r"\\.\UNC\server\pipe\name",
            r"\\?\pipe\name",
            r"\\?\UNC\server\pipe\name",
            r"\??\UNC\server\pipe\name",
            r"\??\pipe\name",
            r"\\.\GLOBALROOT\Device\NamedPipe\name",
            r"\\.\GLOBALROOT\Device\Mup\server\pipe\name",
            r"\\.\C:\name",
            r"\\.\mailslot\name",
            r"C:\pipe\name",
        ] {
            assert_eq!(
                kind(name),
                Err(std::io::ErrorKind::InvalidInput),
                "{name:?}"
            );
        }
    }
}

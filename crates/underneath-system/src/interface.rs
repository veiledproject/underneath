//! The index of a network interface, from its name.

use crate::calls::{ALIAS_UNITS, Calls, System};

/// The longest interface name on Unix, in bytes, without its NUL: one less
/// than `IFNAMSIZ`.
const LONGEST_NAME: usize = 15;

/// The longest the file of an index under `/sys` is read: ten digits and
/// a line feed, and more.
#[cfg(target_os = "linux")]
const LONGEST_INDEX_FILE: u64 = 32;

/// Returns the index of the network interface `name`, as the system
/// numbers its interfaces, or `None` if there is no such interface, if
/// `name` fails the checks below, or on a system where this crate does
/// not ask.
///
/// No socket is opened: on Linux the index is read from
/// `/sys/class/net/<name>/ifindex`, on macOS and the BSDs from the list of
/// interfaces through `if_nametoindex`, and on Windows from the interface's
/// alias (the name it shows, such as `Ethernet`) through
/// `ConvertInterfaceAliasToLuid` and `ConvertInterfaceLuidToIndex`.
///
/// On Unix `name` must be 1 to 15 bytes, with no NUL or `/`, and not `.`
/// or `..`; on Windows 1 to 256 UTF-16 units, with no NUL. Any other name
/// is refused before the system is asked. An index of zero is no
/// interface.
pub fn index(name: &str) -> Option<u32> {
    index_with(&System, name)
}

/// Does what [`index`] says, with the calls of `calls`.
pub(crate) fn index_with(calls: &impl Calls, name: &str) -> Option<u32> {
    if cfg!(windows) {
        from_alias(calls, name)
    } else if cfg!(target_os = "linux") {
        from_sys(checked_name(name)?)
    } else {
        from_name(calls, name)
    }
}

/// Returns the index `calls` gives for the Windows interface alias `name`.
pub(crate) fn from_alias(calls: &impl Calls, name: &str) -> Option<u32> {
    let alias = checked_alias(name)?;
    let answer = calls.alias_to_index(&alias);
    if answer.to_luid != 0 || answer.to_index != 0 {
        return None;
    }
    nonzero(answer.index)
}

/// Returns the index `calls` gives for the Unix interface name `name`.
pub(crate) fn from_name(calls: &impl Calls, name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(checked_name(name)?).ok()?;
    nonzero(calls.name_to_index(&name))
}

/// Returns `name` if it passes the checks of a Unix interface name.
fn checked_name(name: &str) -> Option<&str> {
    if !(1..=LONGEST_NAME).contains(&name.len()) {
        return None;
    }
    let safe = !name.bytes().any(|byte| byte == 0 || byte == b'/') && name != "." && name != "..";
    safe.then_some(name)
}

/// Returns `alias` as NUL-terminated UTF-16, if it passes the checks of a
/// Windows interface alias.
fn checked_alias(alias: &str) -> Option<Vec<u16>> {
    // No unit takes more than three bytes.
    if alias.len() > 3 * ALIAS_UNITS {
        return None;
    }
    let units: Vec<u16> = alias.encode_utf16().collect();
    if units.is_empty() || units.len() > ALIAS_UNITS || units.contains(&0) {
        return None;
    }
    Some(units.into_iter().chain(std::iter::once(0)).collect())
}

/// Returns `index`, unless it is zero, which is no interface.
fn nonzero(index: u32) -> Option<u32> {
    (index != 0).then_some(index)
}

/// Reads the index of the interface `name`, checked, from `/sys`.
#[cfg(target_os = "linux")]
fn from_sys(name: &str) -> Option<u32> {
    use std::io::Read as _;
    let path = std::path::Path::new("/sys/class/net")
        .join(name)
        .join("ifindex");
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(LONGEST_INDEX_FILE)
        .read_to_string(&mut text)
        .ok()?;
    parsed_index(&text)
}

#[cfg(not(target_os = "linux"))]
fn from_sys(_name: &str) -> Option<u32> {
    None
}

/// Returns the index written in `text`, a file of `/sys`: decimal digits
/// and a line feed, nothing else, and not zero.
#[cfg(any(target_os = "linux", test))]
fn parsed_index(text: &str) -> Option<u32> {
    let digits = text.strip_suffix('\n').unwrap_or(text);
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().and_then(nonzero)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_name_within_the_limits_is_passed_on() {
        for refused in ["", ".", "..", "a/b", "a\0b", "sixteen-bytes-xx"] {
            assert_eq!(checked_name(refused), None, "{refused:?}");
        }
        for taken in ["eth0", "en0", "wlp3s0", "fifteen-bytes-x", "vlan.10"] {
            assert_eq!(checked_name(taken), Some(taken));
        }
        assert_eq!(checked_alias(""), None);
        assert_eq!(checked_alias("a\0"), None);
        assert_eq!(checked_alias(&"é".repeat(ALIAS_UNITS + 1)), None);
        assert_eq!(
            checked_alias("Ethernet").map(|units| units.len()),
            Some("Ethernet".len() + 1)
        );
        assert_eq!(
            checked_alias(&"é".repeat(ALIAS_UNITS)).and_then(|units| units.last().copied()),
            Some(0)
        );
    }

    #[test]
    fn an_index_file_is_read_only_in_its_form() {
        assert_eq!(parsed_index("2\n"), Some(2));
        assert_eq!(parsed_index("4294967295\n"), Some(u32::MAX));
        for refused in [
            "",
            "\n",
            "0\n",
            "-1\n",
            "+2\n",
            " 2\n",
            "2 \n",
            "2\n\n",
            "4294967296\n",
            "99999999999\n",
            "0x2\n",
            "２\n",
        ] {
            assert_eq!(parsed_index(refused), None, "{refused:?}");
        }
    }
}

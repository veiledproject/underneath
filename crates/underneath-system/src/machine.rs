//! The identifier the system gives the machine.

use crate::calls::{Calls, System};

/// Returns the identifier the system gives the machine, or `None` if it
/// gives none in the expected form, or on a system other than macOS and
/// Windows.
///
/// On macOS it is the hardware UUID, which `gethostuuid` gives, written in
/// upper case with hyphens, as `ioreg` prints `IOPlatformUUID`. On Windows
/// it is `MachineGuid` under `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography`,
/// from the 64-bit view of the registry, as stored but for spaces around it,
/// which must be a GUID of 36 characters without braces. On macOS the call
/// waits at most a second.
pub fn identifier() -> Option<String> {
    identifier_with(&System)
}

/// Does what [`identifier`] says, with the calls of `calls`.
pub(crate) fn identifier_with(calls: &impl Calls) -> Option<String> {
    if cfg!(target_os = "macos") {
        from_host_uuid(calls)
    } else if cfg!(windows) {
        from_machine_guid(calls)
    } else {
        None
    }
}

/// Returns the hardware UUID `calls` gives, as macOS's `ioreg` writes it.
pub(crate) fn from_host_uuid(calls: &impl Calls) -> Option<String> {
    let answer = calls.host_uuid();
    if answer.status != 0 {
        return None;
    }
    uuid_text(answer.uuid)
}

/// Returns the `MachineGuid` `calls` gives, if it is one.
pub(crate) fn from_machine_guid(calls: &impl Calls) -> Option<String> {
    let answer = calls.machine_guid();
    // ERROR_SUCCESS.
    if answer.status != 0 {
        return None;
    }
    guid_text(&answer.data, answer.size)
}

/// Returns a UUID's 16 bytes as upper-case text with hyphens, unless they
/// are all zero or all ones, which no machine has.
fn uuid_text(uuid: [u8; 16]) -> Option<String> {
    use std::fmt::Write as _;
    if uuid.iter().all(|byte| *byte == 0) || uuid.iter().all(|byte| *byte == 0xff) {
        return None;
    }
    let mut text = String::with_capacity(36);
    for (at, byte) in uuid.iter().enumerate() {
        if matches!(at, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(text, "{byte:02X}").ok()?;
    }
    Some(text)
}

/// Returns the GUID that the registry wrote into `data`, `size` bytes of
/// it, if it is one: the size within the buffer and whole UTF-16 units,
/// ending in its one NUL, valid UTF-16, and in the form
/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` of hexadecimal digits, with any
/// spacing around it taken off.
fn guid_text(data: &[u16], size: u32) -> Option<String> {
    let size = usize::try_from(size).ok()?;
    if size % 2 != 0 {
        return None;
    }
    let units = data.get(..size / 2)?;
    let (last, text) = units.split_last()?;
    if *last != 0 || text.contains(&0) {
        return None;
    }
    let text = String::from_utf16(text).ok()?;
    let text = text.trim();
    is_guid(text).then(|| text.to_owned())
}

/// Returns whether `text` is a GUID of 36 characters without braces.
fn is_guid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests {
    use super::*;

    #[test]
    fn a_uuid_is_written_as_ioreg_prints_it() {
        let uuid = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77,
        ];
        assert_eq!(
            uuid_text(uuid).as_deref(),
            Some("01234567-89AB-CDEF-0011-223344556677")
        );
        assert_eq!(uuid_text([0; 16]), None);
        assert_eq!(uuid_text([0xff; 16]), None);
    }

    #[test]
    fn a_guid_from_the_registry_is_taken_only_whole_and_well_formed() {
        const GUID: &str = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
        let stored = |text: &str| {
            let mut data = [0_u16; 64];
            let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
            data[..units.len()].copy_from_slice(&units);
            let size = u32::try_from(units.len() * 2).unwrap();
            (data, size)
        };
        let (data, size) = stored(GUID);
        assert_eq!(guid_text(&data, size).as_deref(), Some(GUID));
        let (data, size) = stored(&format!(" {GUID}\t"));
        assert_eq!(guid_text(&data, size).as_deref(), Some(GUID));

        // Sizes that do not fit what was written.
        assert_eq!(guid_text(&data, size - 1), None);
        assert_eq!(guid_text(&data, size - 2), None);
        assert_eq!(guid_text(&data, 0), None);
        assert_eq!(guid_text(&data, 130), None);
        assert_eq!(guid_text(&data, u32::MAX), None);
        // Values that are not a GUID.
        for text in [
            "",
            "{1b4e28ba-2fa1-11d2-883f-0016d3cca427}",
            "1b4e28ba-2fa1-11d2-883f-0016d3cca42",
            "1b4e28ba-2fa1-11d2-883f-0016d3cca4277",
            "1b4e28ba_2fa1-11d2-883f-0016d3cca427",
            "1b4e28ba-2fa1-11d2-883f-0016d3cca42g",
            "1b4e28ba-2fa1-11d2-883f-0016d3cca42\u{e9}",
            "1b4e28ba2fa111d2883f0016d3cca427",
        ] {
            let (data, size) = stored(text);
            assert_eq!(guid_text(&data, size), None, "{text:?}");
        }
        // A NUL inside the value, and a lone surrogate.
        let (mut data, size) = stored(GUID);
        data[3] = 0;
        assert_eq!(guid_text(&data, size), None);
        let (mut data, size) = stored(GUID);
        data[3] = 0xd800;
        assert_eq!(guid_text(&data, size), None);
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn the_system_gives_one_identifier_in_its_form() {
        let first = identifier().expect("the system gives an identifier");
        assert_eq!(first.len(), 36, "{first}");
        assert_eq!(identifier(), Some(first));
    }
}

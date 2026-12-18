//! Who may open a named pipe on Windows, and who has.
//!
//! Accounts are named by their security identifiers (SIDs), such as
//! `S-1-5-21-…-1001`, never by their names: finding a domain account by its
//! name can ask a domain controller over the network.

use crate::calls::{Calls, System, TokenUser};

/// The most accounts a pipe can admit besides its owner and the system.
pub const MOST_ACCOUNTS: usize = 64;

/// The longest SID in its text form, in characters:
/// `SECURITY_MAX_SID_STRING_CHARACTERS`.
const LONGEST_SID: usize = 187;

/// The most subauthorities a SID has: `SID_MAX_SUB_AUTHORITIES`.
const MOST_SUBAUTHORITIES: usize = 15;

/// The largest identifier authority, which is six bytes.
const LARGEST_AUTHORITY: u64 = (1 << 48) - 1;

/// What an admitted account may do: `FILE_GENERIC_READ | FILE_GENERIC_WRITE`,
/// what a client asks for when it opens the pipe with `GENERIC_READ` and
/// `GENERIC_WRITE`, as nearly every client does. On a pipe,
/// `FILE_APPEND_DATA` in `FILE_GENERIC_WRITE` is also the right to create
/// instances of it, and a client opening for writing cannot be admitted
/// without it.
const CLIENT_RIGHTS: &str = "0x12019f";

/// Returns `text` if it is a SID in its canonical text form: `S-1-`, an
/// identifier authority, and one to fifteen subauthorities, each a decimal
/// number without leading zeros within its range, at most 187 characters
/// in all.
pub fn checked_sid(text: &str) -> Option<&str> {
    if text.is_empty() || text.len() > LONGEST_SID {
        return None;
    }
    let mut parts = text.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return None;
    }
    let authority = number(parts.next()?)?;
    if authority > LARGEST_AUTHORITY {
        return None;
    }
    let mut subauthorities = 0_usize;
    for part in parts {
        u32::try_from(number(part)?).ok()?;
        subauthorities = subauthorities.checked_add(1)?;
    }
    (1..=MOST_SUBAUTHORITIES)
        .contains(&subauthorities)
        .then_some(text)
}

/// Returns the decimal number `text`, which has one to fifteen digits and
/// no leading zero but for `0` itself.
fn number(text: &str) -> Option<u64> {
    let digits = (1..=15).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

/// Replaces the access list of the pipe whose handle is `pipe` with one
/// that admits only `accounts`, the system, and the pipe's owner, and
/// refuses anyone logged on over the network, protected from what its
/// container would add. Returns whether it was set.
///
/// `accounts` must be one to [`MOST_ACCOUNTS`] SIDs, each as
/// [`checked_sid`] takes it; otherwise nothing is asked of the system.
pub fn admit_only(pipe: usize, accounts: &[&str]) -> bool {
    admit_only_with(&System, pipe, accounts)
}

/// Does what [`admit_only`] says, with the calls of `calls`.
pub(crate) fn admit_only_with(calls: &impl Calls, pipe: usize, accounts: &[&str]) -> bool {
    let Some(sddl) = access_list(accounts) else {
        return false;
    };
    let units: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let answer = calls.secure_pipe(pipe, &units);
    answer.built && answer.set
}

/// Returns the access list of [`admit_only`] in Windows' SDDL, if
/// `accounts` pass its checks.
fn access_list(accounts: &[&str]) -> Option<String> {
    if accounts.is_empty() || accounts.len() > MOST_ACCOUNTS {
        return None;
    }
    // Protected (P): nothing is inherited. A network logon (NU) is denied
    // first; the system (SY) and the owner (OW) have every right.
    let mut sddl = String::from("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;OW)");
    for account in accounts {
        let account = checked_sid(account)?;
        sddl.push_str("(A;;");
        sddl.push_str(CLIENT_RIGHTS);
        sddl.push_str(";;;");
        sddl.push_str(account);
        sddl.push(')');
    }
    Some(sddl)
}

/// Returns the SID of the user of the process that is the client of the
/// pipe whose handle is `pipe`, or `None` if it cannot be read, as when
/// the client's process runs with more rights than this one.
pub fn client_account(pipe: usize) -> Option<String> {
    sid_of(&System.pipe_client_user(pipe))
}

/// Returns the SID of the user this process runs as, or `None` if it
/// cannot be read.
pub fn own_account() -> Option<String> {
    sid_of(&System.own_user())
}

/// Returns the SID in what `GetTokenInformation` wrote for `TokenUser`, if
/// all of it lies within the bytes it wrote: a `TOKEN_USER` whose first
/// field points into the buffer, at a SID of revision 1 whose
/// subauthorities fit.
pub(crate) fn sid_of(answer: &TokenUser) -> Option<String> {
    if !answer.found {
        return None;
    }
    let bytes: Vec<u8> = answer
        .buffer
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    let written = usize::try_from(answer.written).ok()?;
    let bytes = bytes.get(..written)?;
    // The first field of TOKEN_USER: a pointer to the SID, which the
    // system places in the same buffer.
    let pointer_size = size_of::<usize>();
    let pointer = bytes.get(..pointer_size)?;
    let mut word = [0_u8; 8];
    word.get_mut(..pointer_size)?.copy_from_slice(pointer);
    let pointer = usize::try_from(u64::from_ne_bytes(word)).ok()?;
    let offset = pointer.checked_sub(answer.base)?;
    sid_text(bytes.get(offset..)?)
}

/// Returns the text form of the SID at the start of `bytes`, if it is
/// whole: revision 1, a count of subauthorities within the limit, and
/// every subauthority within `bytes`.
fn sid_text(bytes: &[u8]) -> Option<String> {
    use std::fmt::Write as _;
    let (&revision, rest) = bytes.split_first()?;
    let (&count, rest) = rest.split_first()?;
    let count = usize::from(count);
    if revision != 1 || !(1..=MOST_SUBAUTHORITIES).contains(&count) {
        return None;
    }
    let authority = rest.get(..6)?;
    let mut wide = [0_u8; 8];
    wide.get_mut(2..)?.copy_from_slice(authority);
    let authority = u64::from_be_bytes(wide);
    let subauthorities = rest.get(6..6_usize.checked_add(count.checked_mul(4)?)?)?;
    let mut text = format!("S-1-{authority}");
    for chunk in subauthorities.as_chunks::<4>().0 {
        let value = u32::from_le_bytes(*chunk);
        write!(text, "-{value}").ok()?;
    }
    checked_sid(&text).map(str::to_owned)
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests {
    use super::*;
    use crate::calls::TOKEN_WORDS;

    /// The size of the buffer a token's user is read into.
    const TOKEN_BYTES: usize = TOKEN_WORDS * 8;

    #[test]
    fn only_a_canonical_sid_is_taken() {
        for taken in [
            "S-1-5-18",
            "S-1-5-21-3623811015-3361044348-30300820-1013",
            "S-1-0-0",
        ] {
            assert_eq!(checked_sid(taken), Some(taken));
        }
        let longest = format!("S-1-281474976710655{}", "-4294967295".repeat(15));
        assert_eq!(checked_sid(&longest), Some(longest.as_str()));
        for refused in [
            "",
            "S-1",
            "S-1-5",
            "S-2-5-18",
            "s-1-5-18",
            "S-1-5-018",
            "S-1-5-4294967296",
            "S-1-281474976710656-1",
            "S-1-5-18-",
            "S-1-5--18",
            "S-1-5-+18",
            "S-1-5-18 ",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-0x5-18",
        ] {
            assert_eq!(checked_sid(refused), None, "{refused}");
        }
        let too_many = format!("S-1-5{}", "-1".repeat(16));
        assert_eq!(checked_sid(&too_many), None);
        assert_eq!(checked_sid(&"S-1-5-1".repeat(100)), None);
    }

    #[test]
    fn the_access_list_names_only_checked_accounts() {
        let list = access_list(&["S-1-5-21-1-2-3-1001"]).unwrap();
        assert_eq!(
            list,
            "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x12019f;;;S-1-5-21-1-2-3-1001)"
        );
        assert_eq!(access_list(&[]), None);
        assert_eq!(access_list(&["S-1-5-18", "WD"]), None);
        let many = vec!["S-1-5-18"; MOST_ACCOUNTS + 1];
        assert_eq!(access_list(&many), None);
        assert!(access_list(&many[..MOST_ACCOUNTS]).is_some());
    }

    #[test]
    fn an_admitted_account_has_what_a_client_opening_for_writing_asks() {
        // What GENERIC_READ and GENERIC_WRITE map to for a file or pipe:
        // FILE_GENERIC_READ and FILE_GENERIC_WRITE, from winnt.h.
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
        let granted = CLIENT_RIGHTS
            .strip_prefix("0x")
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .unwrap();
        assert_eq!(granted, FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    }

    /// Writes `TOKEN_USER` for `sid` at `offset` into a buffer whose
    /// address was `base`, as Windows writes it.
    fn token_user(base: usize, offset: usize, sid: &[u8]) -> TokenUser {
        let mut bytes = vec![0_u8; TOKEN_BYTES];
        bytes[..8].copy_from_slice(&(base as u64 + offset as u64).to_ne_bytes());
        bytes[offset..offset + sid.len()].copy_from_slice(sid);
        let mut buffer = [0_u64; TOKEN_WORDS];
        for (word, chunk) in buffer.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_ne_bytes(*chunk);
        }
        TokenUser {
            found: true,
            buffer,
            written: u32::try_from(offset + sid.len()).unwrap(),
            base,
        }
    }

    /// The bytes of the SID S-1-5-21-1-2-3-1001.
    fn sid_bytes() -> Vec<u8> {
        let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for value in [21_u32, 1, 2, 3, 1001] {
            sid.extend(value.to_le_bytes());
        }
        sid
    }

    #[test]
    fn a_tokens_user_is_read_only_from_within_what_was_written() {
        let base = 0x7ff0_1000;
        let answer = token_user(base, 16, &sid_bytes());
        assert_eq!(sid_of(&answer).as_deref(), Some("S-1-5-21-1-2-3-1001"));
        // Not found, cut short, pointing before or past the buffer, another
        // revision, too many subauthorities.
        assert_eq!(
            sid_of(&TokenUser {
                found: false,
                ..answer
            }),
            None
        );
        assert_eq!(
            sid_of(&TokenUser {
                written: 30,
                ..answer
            }),
            None
        );
        assert_eq!(
            sid_of(&TokenUser {
                base: base + 32,
                ..answer
            }),
            None
        );
        assert_eq!(sid_of(&TokenUser { base: 0, ..answer }), None);
        assert_eq!(
            sid_of(&TokenUser {
                written: u32::MAX,
                ..answer
            }),
            None
        );
        let mut other = sid_bytes();
        other[0] = 2;
        assert_eq!(sid_of(&token_user(base, 16, &other)), None);
        let mut many = sid_bytes();
        many[1] = 16;
        assert_eq!(sid_of(&token_user(base, 16, &many)), None);
        many[1] = 6;
        assert_eq!(sid_of(&token_user(base, 16, &many)), None);
    }
}

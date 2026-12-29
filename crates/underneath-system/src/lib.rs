//! The system calls of [Underneath](https://docs.rs/underneath), which
//! forbids unsafe code in its own crate.
//!
//! This crate is a part of Underneath, released with it at the same
//! version. It is not meant to be used on its own, and its interface may
//! change in any release.
//!
//! # What it holds
//!
//! - [`open`]: the flags that keep opening a file from following a link or
//!   waiting for a writer;
//! - [`file_system::in_memory`]: whether a folder's file system keeps its
//!   files in memory, and how much room it has;
//! - [`machine::identifier`]: the identifier the system gives the machine;
//! - [`interface::index`]: the index of a network interface, from its
//!   name, opening no socket;
//! - [`tcp::connection`]: whether something sent on a TCP connection still
//!   waits for its other end, how far away it is, and when the system sends
//!   again; [`tcp::limit_resending`], which limits how long it waits to; and
//!   [`tcp::keep_resending`], which says how long it goes on;
//! - [`pipe`]: on Windows, which accounts may open a named pipe, and which
//!   account has.
//!
//! # How unsafe code is kept safe
//!
//! Each call into the system is treated as a boundary that trusts nothing
//! on either side of it:
//!
//! - **Inputs are checked before a call.** A path must be absolute, within
//!   a length limit, and free of NUL bytes and parent components; anything
//!   else is refused without a call. So is a malformed interface name or
//!   account identifier. A pipe's handle is one the caller holds open, and so
//!   is a socket, which is borrowed for the call. A time to wait is held to
//!   between one second and two minutes. Every other argument is a constant
//!   of this crate.
//! - **Memory is the crate's own.** A call writes only into a buffer of a
//!   fixed size that the crate holds on the stack, and is told that size.
//!   No pointer comes from the caller, and none is kept. The one memory of
//!   the system's is the description of a pipe's permissions, which Windows
//!   allocates and the crate frees.
//! - **Outputs are untrusted input.** What a call gives back, its status
//!   included, is checked as text from a stranger would be before any
//!   other code sees it: every length held to the buffer, every count and
//!   size to its sane range with checked arithmetic, every text to its
//!   expected form and encoding, every structure field by field. What
//!   fails any check is given back as `None` or an error, never in part.
//! - **One unsafe operation per block**, each allowed by an `expect` that
//!   says what it is for, with a `SAFETY` comment. No `extern` block, no
//!   global state, and nothing but these calls.
//!
//! The checks are pure functions, tested with malformed input on every
//! system.
//!
//! # Promises
//!
//! Each is checked by the tests named, which CI runs on every system
//! Underneath supports.
//!
//! - **Unsafe code only in the calls**, one operation to a block, each
//!   with its reason: the crate denies unsafe code elsewhere, and
//!   Underneath's boundary check holds it to the reviewed calls and blocks.
//! - **Nothing unchecked reaches the system.** A path that is not
//!   absolute, is longer than 4095 bytes, or holds a NUL byte or `..` is
//!   refused before any call (`only_a_checked_path_reaches_the_system`,
//!   and `tests/promises.rs`).
//! - **Nothing unchecked comes back.** Whatever status, size and contents
//!   a call answers with, only a value in its expected form is returned:
//!   a memory file system only from fields within reason, a hardware UUID
//!   only as 36 characters of upper-case hexadecimal and hyphens, a GUID
//!   only whole and in its form (`stand_in.rs`, 200,000 arbitrary answers
//!   each).
//! - **No answer makes it panic**, however malformed (`stand_in.rs`).
//! - **A failed call gives nothing**, whatever it wrote
//!   (`a_system_that_fails_every_call_gives_nothing`).
//! - **A pipe admits only the accounts named**, by a protected access list
//!   built from checked SIDs alone, so no name or text can add to it
//!   (`only_a_canonical_sid_is_taken`); a client's account is read only
//!   from within the bytes the system wrote
//!   (`a_tokens_user_is_read_only_from_within_what_was_written`, and
//!   `stand_in.rs`).
//! - **What a connection awaits comes only from a whole answer**
//!   (`a_connection_is_told_only_from_a_whole_answer`), and only a time
//!   within bounds is set (`a_connection_is_set_only_within_bounds`).
//! - **The machine's identifier is the system's**, the same text as
//!   `ioreg` prints on macOS and `reg` on Windows, so a value kept under it
//!   is found again (`tests/promises.rs`).
//! - **No wait of the crate's own**: asking macOS for the hardware UUID, the
//!   one call that takes a time to wait, is given a second.
//! - **No state and no threads**: every call is made on the caller's
//!   thread and leaves nothing behind.

#![deny(unsafe_code)]

mod calls;
pub mod file_system;
pub mod interface;
pub mod machine;
pub mod open;
pub mod pipe;
#[cfg(test)]
mod stand_in;
pub mod tcp;

/// Returns `text`, which must be ASCII with no NUL, as NUL-terminated
/// UTF-16 of exactly `N` units. Used for constants alone, where any fault
/// fails the build.
#[cfg(any(windows, test))]
#[expect(
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "evaluated only at compile time, where any fault fails the build"
)]
const fn wide<const N: usize>(text: &str) -> [u16; N] {
    let bytes = text.as_bytes();
    assert!(bytes.len() + 1 == N);
    let mut out = [0_u16; N];
    let mut at = 0;
    while at < bytes.len() {
        assert!(bytes[at].is_ascii() && bytes[at] != 0);
        out[at] = bytes[at] as u16;
        at += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_name_is_written_as_utf_16_with_its_nul() {
        const NAME: [u16; 4] = super::wide("abc");
        assert_eq!(NAME, [0x61, 0x62, 0x63, 0]);
    }
}

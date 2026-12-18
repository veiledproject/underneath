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
//! - [`machine::identifier`]: the identifier the system gives the machine.
//!
//! # How unsafe code is kept safe
//!
//! Each call into the system is treated as a boundary that trusts nothing
//! on either side of it:
//!
//! - **Inputs are checked before a call.** A path must be absolute, within
//!   a length limit, and free of NUL bytes and parent components; anything
//!   else is refused without a call. Every other argument is a constant of
//!   this crate.
//! - **Memory is the crate's own.** A call writes only into a buffer of a
//!   fixed size that the crate holds on the stack, and is told that size.
//!   No pointer comes from the caller, and none is kept.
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

#![deny(unsafe_code)]

pub mod file_system;
pub mod machine;
pub mod open;

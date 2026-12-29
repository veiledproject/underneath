# underneath-system

An internal part of [Underneath](https://crates.io/crates/underneath), the
networking library for Rust in which every connection is anonymous by
default. It is not meant to be used on its own: depend on `underneath`
instead.

This crate holds the few system calls Underneath makes that need unsafe
code, so that Underneath itself can forbid it: whether a folder's file
system keeps its files in memory, the flags that keep opening a file from
following a link or waiting, the identifier the system gives the
machine, the index of a network interface, whether something sent on a TCP
connection still waits for its other end, how far away that is and
when the system sends again, a limit on how long the system waits to do
that, and on Windows for how long it goes on, which accounts may open a named
pipe and which account has connected to one.

Every call treats both sides as untrusted. Its inputs are checked before the
call, its answer is written only into fixed buffers of the crate's own, and its
outputs are checked against the buffer, a sane range and an expected form before
anything is returned. Each unsafe operation stands alone, with the reason it is
sound.

It is released with Underneath, at the same version, and its interface
may change in any release.

## Licence

MIT or Apache-2.0, at your option.

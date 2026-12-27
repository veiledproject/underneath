# underneath-transports

An internal part of [Underneath](https://crates.io/crates/underneath), the
networking library for Rust in which every connection is anonymous by
default. It is not meant to be used on its own: depend on `underneath`
instead.

This crate holds the pluggable transports built into Underneath, which
carry a connection to a Tor bridge in a form a censor does not recognize.
Each is a feature of the same name:

- `obfs4` makes the connection look like random bytes, and answers only a
  client that knows the bridge's key.
- `webtunnel` makes the connection look like one to a website, which
  carries Tor for a client that knows the bridge's path.

A transport is given a stream that is already connected to the bridge,
and returns the stream that carries Tor. The crate opens no socket, looks
up no name, starts no program and reads no file, and treats everything a
bridge sends as untrusted. Its crate documentation lists its promises.

It is released with Underneath, at the same version, and its interface
may change in any release.

## Licence

MIT or Apache-2.0, at your option.

# underneath-transports

An internal part of [Underneath](https://crates.io/crates/underneath), the
networking library for Rust in which every connection is anonymous by
default. It is not meant to be used on its own: depend on `underneath`
instead.

This crate holds the pluggable transports built into Underneath, which
carry a connection to a Tor bridge in a form a censor does not recognize.
Each is behind a feature of the same name:

- `obfs4` makes the connection look like random bytes, and answers only a
  client that knows the bridge's key.
- `webtunnel` makes the connection look like one to a website, which
  carries Tor for a client that knows the bridge's path.
- `meek` carries Tor in requests to a large website, which passes them on to
  the bridge.
- `dnstt` carries Tor in questions to a DNS resolver, over HTTPS, TLS or UDP,
  which passes them on to the bridge's server.
- `snowflake` carries Tor through the machines of volunteers, which are reached
  as in a call between browsers and pass it on to the bridge's server.

The feature `fetch-bridges` adds the request to the service that gives
bridges, over a stream it is given.

A transport is given what makes its connections to the bridge, or to the
website, resolver or volunteers in front of it, and returns the stream that
carries Tor. The crate opens no socket, looks up no name, starts no program and
reads no file, and treats everything a bridge sends as untrusted. Its crate documentation lists its promises.

It is released with Underneath, at the same version, and its interface
may change in any release.

## Licence

MIT or Apache-2.0, at your option.

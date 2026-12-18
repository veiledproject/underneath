# underneath-macros

An internal part of [Underneath](https://crates.io/crates/underneath), the
networking library for Rust in which every connection is anonymous by
default. It is not meant to be used on its own: depend on `underneath`
instead.

This crate provides the `#[main]` and `#[test]` attributes, which run an
`async fn` on Underneath's runtime. Use them through Underneath, as
`#[underneath::main]` and `#[underneath::test]`, with its `macros`
feature, which is on by default.

```rust,ignore
#[underneath::main]
async fn main() -> std::io::Result<()> {
    Ok(())
}
```

It is released with Underneath, at the same version, and its interface
may change in any release.

## Licence

MIT or Apache-2.0, at your option.

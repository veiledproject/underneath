# underneath-macros

This crate provides the `#[main]` and `#[test]` attributes of Underneath,
the anonymous networking library for Rust. Each runs an `async fn` on
Underneath's runtime. Use them through Underneath, as
`#[underneath::main]` and `#[underneath::test]`, with its `macros`
feature, which is on by default.

```rust,ignore
#[underneath::main]
async fn main() -> std::io::Result<()> {
    Ok(())
}
```

## Licence

MIT or Apache-2.0, at your option.

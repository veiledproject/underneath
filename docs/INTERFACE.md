# The interface catalogue

`interface.json`, at the root of the crate's package, lists the features
and functions of Underneath's public interface. A library that brings
Underneath to another language checks itself against it, so that it
never falls behind the crate without knowing: when the crate adds,
removes or changes a function, the binding's own check fails until its
maintainers decide what to do about it. A binding is not meant to mirror
the crate item by item. It offers each feature in its language's own
way, leaves out what its language or platform has no use for, and says
so.

The file names no version. Read it from the crate of exactly the version
the binding builds on: `cargo metadata` gives the folder of the package
Cargo downloaded.

## The format

The file is JSON with five members:

- `format`: the version of this format, 1. A check refuses a format it
  does not know.
- `crate`: `"underneath"`.
- `systems`: the systems the catalogue covers: `linux`, `macos` and
  `windows`.
- `groups`: the features, in order.
- `items`: the items, one for each path, sorted by path.

A **group** has:

- `id`: a stable name, which a binding's coverage refers to. A released
  id is never renamed; a feature that goes away takes its group with it.
- `rust_only`: whether the group is Rust's own, such as the runtime and
  the attribute macros, which no other language needs.
- `feature`: the crate feature every item of the group needs, such as
  `proof-of-work`, or `null`. A binding built without that feature
  leaves the group out. An item that needs a further feature says so in its
  documentation.
- `summary`: what the group gives, in a sentence.

An **item** has:

- `path`: its path from the crate root, such as `Session::close`. Each
  path appears once.
- `group`: the id of its group.
- `kind`: `module`, `struct`, `enum`, `variant`, `fn`, `trait`, `type`,
  `const`, `static`, `macro` or `re-export`.
- `signature`: its signature, normalised: each path is cut to its last
  segment, parameter names, lifetimes and generic parameters are left
  out, the session handle a function takes is left out and shown by
  `takes_net`, and a deprecated item starts with `#[deprecated]`. A
  variant's signature is its fields. Where the signature differs between
  systems, `signature` is an object with one string for each system.
- `takes_net`: whether it takes the session's handle, `&Net`.
- `traits`: for a type, the traits that parse it, write it as text, give
  its default or let it be given as an address: `FromStr`, `Display`,
  `Default` and `ToSocketAddrs`, each written as the header of its
  implementation, such as `impl Display for OnionAddr`.
- `systems`: the systems it exists on.
- `revision`: a number the crate raises when the item's behaviour
  changes in a way a binding must follow, though its signature does not.
  It starts at 1.
- `digest`: 16 hexadecimal digits that change whenever any of `kind`,
  `group`, `signature`, `takes_net`, `traits`, `systems` or `revision`
  changes.

The catalogue leaves out what only Rust needs: the `poll_` methods, the
vectored and buffer-filling forms of reads and writes, `try_io` and
`async_io`, the conversions to and from the standard library's types and
the system's handles, the items of other crates that the crate
re-exports, and every trait but the four above.

## Checking a binding

A binding keeps a coverage file in its own repository, and a check in
its CI that compares it with the catalogue of the version it builds on.

The coverage file has an entry for each group that is not `rust_only`:

- `offered`: the binding gives the feature;
- `omitted`, with the reason, such as a crate feature the binding is not
  built with, or a platform it does not run on;
- `planned`, with where the plan is.

For each group that is offered or planned, it has an entry for each of
its items, by path, with the `digest` the maintainers last reviewed and
one of:

- `offered`, with the binding's own name for it;
- `omitted`, with the reason;
- `planned`.

The check fails when:

- the `format` is not one it knows;
- a group has no entry, or an entry names a group that no longer exists;
- an item of an offered or planned group has no entry: the crate added
  it;
- an entry names an item that no longer exists: the crate removed it;
- an entry's digest is not the item's: the crate changed it.

Items of an omitted group need no entries; a check may list the ones it
has not seen before. `planned` entries are reported without failing.

To clear a failure, a maintainer looks at what changed, adapts the
binding or records why not, and writes the item's current digest in its
entry. A tool may write the digests, but only for entries a person has
decided.

The catalogue says what exists, not how it behaves. A change of
behaviour that a binding must follow raises the item's `revision`, and
with it the digest; the crate's changelog says what changed.

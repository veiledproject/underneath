# `cargo xtask musl`: the workspace's offline tests on Linux with musl, as
# Alpine has it, on the machine's own architecture. Rust's own Alpine image
# of the release rust-toolchain.toml names, by its digest: a tag can be
# moved, and one of another release has rustup look for the toolchain
# inside a container that has no network. `cargo xtask standalone` holds
# the two together.
FROM rust:1.100.1-alpine@sha256:b8769b1979dc43609b76fbdedeef1cf9eab05958d18dea18cf8a73e6f50a4ba8
# What AWS-LC and SQLite need to build from source, which the musl build
# does: Alpine has no SQLite for the crate to link otherwise.
RUN apk add --no-cache musl-dev make cmake perl linux-headers
# The repository's rust-toolchain.toml asks for these; without them rustup
# tries to download at the first cargo call, which fails with no network.
RUN rustup component add clippy rustfmt

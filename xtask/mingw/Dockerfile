# Rust's own image of the release rust-toolchain.toml names, by its digest:
# a tag can be moved, and one of another release has rustup look for the
# toolchain inside a container that has no network. `cargo xtask standalone`
# holds the two together.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
# `cargo xtask mingw`: the workspace built and linted for Windows with
# MinGW-w64, the x86_64-pc-windows-gnu target, on the machine's own
# architecture, and its tests run under Wine where the machine is of
# x86_64: Wine runs Windows programs of its own machine's architecture
# only. Wine is not Windows, nor MinGW the MSVC toolchain Windows builds
# with: the real Windows build is checked on Windows itself.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 \
 && if [ "$(dpkg --print-architecture)" = amd64 ]; then \
      apt-get install -y --no-install-recommends wine wine64; \
    fi \
 && rm -rf /var/lib/apt/lists/*
# The repository's rust-toolchain.toml asks for these; without them rustup
# tries to download at the first cargo call, which fails with no network.
RUN rustup component add clippy rustfmt \
 && rustup target add x86_64-pc-windows-gnu
# Wine's prefix, made once here rather than at every test binary's start.
ENV WINEDEBUG=-all WINEPREFIX=/opt/wine XDG_RUNTIME_DIR=/tmp
RUN if command -v wineboot >/dev/null; then wineboot --init && wineserver --wait; fi

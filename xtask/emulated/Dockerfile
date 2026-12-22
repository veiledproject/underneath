# `cargo xtask emulated`: the crate's offline tests built for Linux on
# armv7, ppc64le and s390x with Debian's cross compilers, and run under
# QEMU's user mode inside this container, so the machine running Docker
# needs no emulator of its own. s390x is the one big-endian target, where
# a byte-order mistake shows. Rust's own image of the release
# rust-toolchain.toml names, by its digest, as `cargo xtask standalone`
# checks.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gcc-arm-linux-gnueabihf libc6-dev-armhf-cross \
      gcc-powerpc64le-linux-gnu libc6-dev-ppc64el-cross \
      gcc-s390x-linux-gnu libc6-dev-s390x-cross \
      qemu-user \
 && rm -rf /var/lib/apt/lists/*
# The repository's rust-toolchain.toml asks for these, and the targets are
# the ones built here; without them rustup tries to download at the first
# cargo call, which fails with no network.
RUN rustup component add clippy rustfmt \
 && rustup target add armv7-unknown-linux-gnueabihf powerpc64le-unknown-linux-gnu s390x-unknown-linux-gnu
# How each target is compiled, linked and run: its cross compiler, and QEMU
# with the target's libraries as the root it reads them from.
ENV CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc \
    CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc \
    CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_RUNNER="qemu-arm -L /usr/arm-linux-gnueabihf" \
    CC_powerpc64le_unknown_linux_gnu=powerpc64le-linux-gnu-gcc \
    CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_GNU_LINKER=powerpc64le-linux-gnu-gcc \
    CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_GNU_RUNNER="qemu-ppc64le -L /usr/powerpc64le-linux-gnu" \
    CC_s390x_unknown_linux_gnu=s390x-linux-gnu-gcc \
    CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc \
    CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER="qemu-s390x -L /usr/s390x-linux-gnu"

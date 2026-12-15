# The official Rust image for the release that rust-toolchain.toml names,
# pinned by digest because a tag can be moved. An image of another release
# would make rustup try to download the toolchain inside a container that
# has no network. `cargo xtask standalone` checks that the two agree.
FROM rust:1.100.1@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
# What the checks need besides Rust:
#
# - strace, which records the system calls of the proof and the lab;
# - the distribution's tor and tor-gencert, which build the lab's private
#   Tor network: its directory authorities, relays and bridge;
# - obfs4proxy, the obfs4 transport on both ends of the lab's bridge;
# - iproute2, which gives the lab's nodes their addresses on the loopback
#   interface, since the container has no other network;
# - socat, the server the lab's exits connect to;
# - dnsmasq, the resolver of the lab's exits, which knows one name.
#
# The proof fetches the live network's list of relays with a download tool
# the base image already has.
#
# The distribution's packages are whatever is current when the image is
# built. The versions of the three whose output or behaviour the checks
# depend on are printed, so a change in one shows up in the build log.
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace tor obfs4proxy iproute2 socat dnsmasq-base \
 && rm -rf /var/lib/apt/lists/* \
 && { dpkg-query --show strace tor obfs4proxy || true; }
# rust-toolchain.toml asks for these components. Without them, rustup tries
# to download them on the first cargo call, which fails with no network.
RUN rustup component add clippy rustfmt

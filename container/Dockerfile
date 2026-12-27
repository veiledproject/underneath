# The servers of webtunnel and meek bridges, both ends of dnstt, and every part
# of snowflake: its client, broker, volunteer and server. No
# distribution's release packages them: they are their projects' own, built from the source
# of their releases. Go checks the source against the public database of
# checksums.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS servers
RUN CGO_ENABLED=0 go install -trimpath \
    gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/main/server@v0.0.7 \
 && CGO_ENABLED=0 go install -trimpath \
    git.torproject.org/pluggable-transports/meek.git/meek-server@v0.38.0 \
 && CGO_ENABLED=0 go install -trimpath \
    www.bamsoftware.com/git/dnstt.git/dnstt-client@v1.20260501.0 \
    www.bamsoftware.com/git/dnstt.git/dnstt-server@v1.20260501.0 \
 && mkdir /snowflake && for part in client broker proxy server; do \
      CGO_ENABLED=0 GOBIN=/snowflake go install -trimpath \
        "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/$part@v2.15.5" \
      && mv "/snowflake/$part" "/snowflake/snowflake-$part" || exit 1; done

# The official Rust image for the release that rust-toolchain.toml names,
# pinned by digest because a tag can be moved. An image of another release
# would make rustup try to download the toolchain inside a container that
# has no network. `cargo xtask standalone` checks that the two agree.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
# What the checks need besides Rust:
#
# - strace, which records the system calls of the proof and the lab;
# - the distribution's tor and tor-gencert, which build the lab's private
#   Tor network: its directory authorities, relays and bridge;
# - obfs4proxy, the obfs4 transport on both ends of the lab's bridge;
# - iproute2, which gives the lab's nodes their addresses on the loopback
#   interface, since the container has no other network;
# - nginx, the web server in front of the lab's webtunnel and meek bridges;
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
 && apt-get install -y --no-install-recommends strace tor obfs4proxy iproute2 socat dnsmasq-base nginx-light \
 && rm -rf /var/lib/apt/lists/* \
 && { dpkg-query --show strace tor obfs4proxy || true; }
# rust-toolchain.toml asks for these components. Without them, rustup tries
# to download them on the first cargo call, which fails with no network.
RUN rustup component add clippy rustfmt
COPY --from=servers /go/bin/server /usr/local/bin/webtunnel-server
COPY --from=servers /go/bin/meek-server /go/bin/dnstt-client /go/bin/dnstt-server /usr/local/bin/
COPY --from=servers /snowflake/ /usr/local/bin/

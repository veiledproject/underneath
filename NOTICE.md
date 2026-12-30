# Notices

## obfs4

The obfs4 protocol was designed by Yawning Angel. Underneath's
implementation is its own, written from the specification in the
[Tor Project](https://www.torproject.org)'s lyrebird and checked against
values recorded from lyrebird.

## webtunnel

The webtunnel protocol was designed by the
[Tor Project](https://www.torproject.org). Underneath's implementation is
its own, written after the Tor Project's client and server, which define
the protocol, and tested against that server. They are licensed under the
MIT licence. Their copyright notice is:

    Copyright 2022 The Tor Project

## meek

The meek protocol was designed by David Fifield, who has put its client and
server in the public domain under CC0 1.0. Underneath's implementation is its
own, written after them and tested against that server.

## dnstt

The dnstt protocol was designed by David Fifield, who has put its client and
server in the public domain under CC0 1.0. Underneath's implementation is its
own, written after them and tested against that server.

## snowflake

Snowflake was designed by the Tor Project and others, whose client, broker and
server define the protocol. Underneath's implementation is its own, written after
them and tested against the broker, the volunteers' program and the server. Its
[licence](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/blob/main/LICENSE)
is a BSD licence of three clauses.

## Certificate authorities

The certificate authorities that webtunnel, meek, dnstt, snowflake and the
fetching of bridges trust are those of Mozilla's root program,
from the crate `webpki-roots`, under the licence CDLA-Permissive-2.0. An
application given out with that data includes the licence's text, which is
in that crate.

## Arti

Underneath's Tor client is Arti, the
[Tor Project](https://www.torproject.org)'s Tor client, which is licensed
under `MIT OR Apache-2.0`. Its copyright notice is:

    Copyright 2019-2025, The Tor Project, Inc.

Tor is a trademark of The Tor Project; all rights reserved. This project
is not endorsed or sponsored by, or affiliated with, the Tor Project.

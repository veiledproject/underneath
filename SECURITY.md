# Security

[The guide](docs/GUIDE.md) describes what Underneath guarantees, under
[Guarantees](docs/GUIDE.md#guarantees), and what it does not, under
[Limitations](docs/GUIDE.md#limitations).

## What counts as a vulnerability

Above all, anything that breaks the crate's guarantee:

- a connection or datagram to a public address made outside Tor, other
  than the Tor client's own connections to its relays and bridges, those to a
  dnstt bridge's resolver and to a snowflake bridge's broker, STUN servers and
  volunteers included, and a request for bridges to the Tor Project's service;
- a name looked up on this machine, or by any query that does not go
  through Tor, other than the name of a webtunnel or meek bridge's own
  server, that of a dnstt bridge's resolver, those in a snowflake bridge's line
  and that of the service that gives bridges, which are looked up to reach Tor
  unless the session refuses it;
- a direct connection to a private address that came from a name's
  answer, not from the application;
- a socket bound to, or listening on, an address the application did not
  give, or one that reaches every machine on a network;
- an exposure that the configuration or strict mode refuses being made
  anyway (a system socket's own pair, which joins two ends of the
  process, on Windows by a connection on loopback, is no exposure);
- any way to make the crate do one of these.

Also:

- anything a peer, a relay or a file can send that makes the crate panic,
  hang without end, or write outside its own folders;
- anything that makes the state kept between runs, or the working folder,
  reveal more than `docs/STATE.md` says it does;
- Arti's types, errors or log lines reaching the application.

The limitations the guide describes are known, and are not
vulnerabilities.

## Reporting

Report a vulnerability privately, through GitHub's private vulnerability
reporting: on the repository's **Security** tab, choose **Report a
vulnerability**
([direct link](https://github.com/veiledproject/underneath/security/advisories/new)).
Only you and the maintainers see the report. Don't report a vulnerability
in a public issue, pull request or discussion, where it would be known
before it is fixed.

If you cannot use a GitHub account, open a public issue that asks for
another private channel and says nothing about the problem itself.

The maintainers acknowledge the report, work out the fix with you in a
private draft advisory, and publish the advisory with the release that
fixes it, crediting you unless you ask them not to. Where it applies, the
advisory gets a CVE identifier and is filed with the RustSec advisory
database, so `cargo audit` and `cargo deny` warn the crate's users.

A report is most useful with the version, the platform, a short program
that shows the problem, and what was observed: for a leak, a trace of the
system calls or a packet capture. A trace or a capture can identify you
and others: remove the names, addresses, keys and credentials that the
problem does not need.

## Supported versions

Only the latest release receives fixes.

## Dependencies

Underneath's Tor client is Arti, the Tor Project's Tor client, and
Underneath depends on the crates Arti brings in, and on a few of its own,
such as the ciphers of obfs4, the TLS of webtunnel, meek, dnstt and snowflake,
and the DTLS and SCTP of snowflake. A
vulnerability in one of them is a vulnerability in Underneath.

- `cargo deny` checks every dependency against the RustSec advisory
  database each time the checks run, and fails on a new advisory.
- Underneath follows each new Arti release, because Arti fixes problems
  only in its newest release.
- An advisory is ignored only with a written reason in `deny.toml`. Each
  ignored advisory is in a crate that Arti brings in.
- `cargo xtask network-audit` compares the network calls in every
  dependency's Rust source with a reviewed list, so that a new call that
  connects, listens, sends or looks a name up, in a spelling the audit
  knows, is noticed. It reads the versions in the repository's lock file,
  and cannot see into C code or macro expansions.

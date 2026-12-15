<!-- What this changes and why. Link the issue it fixes, if there is one. -->

The rules every change follows are in
[CONTRIBUTING.md](https://github.com/veiledproject/underneath/blob/main/CONTRIBUTING.md#rules-every-change-follows).

- [ ] `cargo xtask ci` passes.
- [ ] Nothing new leaves the machine outside Tor or looks a name up on
      it, and anything that steps outside Tor's protection is an
      `Exposure` that goes through the gate.
- [ ] No type, error, configuration or log line of the Tor client
      reaches the public interface.
- [ ] `net` and `net::blocking` keep the shape of `tokio::net` and
      `std::net`. A new difference is listed in `xtask/src/mirror.rs` and
      in the guide's Compatibility section.
- [ ] If the change touches how connections are made or what is kept on
      disk, `cargo xtask lab` passes.
- [ ] The documentation and the examples match the change, and a change
      that a user of the last release would notice has a line in
      `CHANGELOG.md` under Unreleased.

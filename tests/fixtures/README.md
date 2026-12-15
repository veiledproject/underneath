# Test fixtures

Data written by other libraries, which the unit tests read with
`include_bytes!` to check that the crate reads what any correct
implementation writes. The package ships these files, so the unit tests
build from it.

| File | Read by | What it holds |
|------|---------|---------------|
| `flate2-streams.bin` | `streams_from_another_encoder_are_read` in `src/state/deflate.rs` | DEFLATE streams that `flate2` wrote at levels 0, 1, 6 and 9, from the inputs that `fixture_input` in the same file returns. Each record is the input's number, the level, the stream's length (four bytes, big-endian) and the stream. |
| `sealed-state.bin` | `a_state_sealed_and_compressed_by_other_libraries_opens` in `src/state/seal.rs` | The files of `files()` in the same file, compressed by `flate2` at its fastest level and sealed with `ring`'s ChaCha20-Poly1305 and HKDF, for the identity and time slot the test names. |

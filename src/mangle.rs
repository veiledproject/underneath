//! Test helpers for readers of untrusted bytes. A well-formed sample is cut
//! short at up to 2048 lengths, every length for a short sample and lengths
//! spread evenly over a long one, and changed in a few thousand ways, and
//! each result is handed to the reader, which may reject it but must not
//! panic. The changes are the same on every run.

/// The number of changed copies of a sample a reader is given.
const CHANGES: usize = 2000;

/// The maximum number of lengths a sample is cut short at.
const CUTS: usize = 2048;

/// Bytes that readers tend to trip on: string and line terminators, field
/// separators, and the first bytes of multi-byte characters.
const TRIPPING: &[u8] = b"\0\xff\x80\x7f\n\r \t\"[]%:;=,/\\\xc3\xe2";

/// A small deterministic pseudo-random number generator (xorshift), the
/// same on every run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Returns a number below `limit`, which must not be 0.
    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % limit as u64).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[3]
    }
}

/// Reports which input a reader panicked on while the panic unwinds.
struct Given<'a>(&'a [u8]);

impl Drop for Given<'_> {
    #[expect(clippy::print_stderr, reason = "a test's account of what failed it")]
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the reader panicked on: \"{}\"", self.0.escape_ascii());
        }
    }
}

/// Hands `read` prefixes of `sample`, every one of a sample of up to 2048
/// bytes and as many spread evenly over a longer one, and many changed
/// copies of it: bits flipped, bytes overwritten with arbitrary bytes or
/// with ones that readers trip on, bytes inserted and removed, and pieces
/// duplicated.
pub(crate) fn never_panics(sample: &[u8], read: &mut dyn FnMut(&[u8])) {
    mangled(sample, CUTS, CHANGES, read);
}

/// Like [`never_panics`], with a twentieth of the inputs, for readers that
/// are slow by design, such as one that derives a key from a passphrase.
pub(crate) fn never_panics_slowly(sample: &[u8], read: &mut dyn FnMut(&[u8])) {
    mangled(sample, CUTS / 20, CHANGES / 20, read);
}

fn mangled(sample: &[u8], cuts: usize, changes: usize, read: &mut dyn FnMut(&[u8])) {
    let mut give = |input: &[u8]| {
        let given = Given(input);
        read(given.0);
    };
    let step = sample.len().div_ceil(cuts).max(1);
    for length in (0..sample.len()).step_by(step) {
        give(&sample[..length]);
    }
    give(sample);
    if sample.is_empty() {
        return;
    }
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15 ^ sample.len() as u64);
    for _ in 0..changes {
        let mut changed = sample.to_vec();
        for _ in 0..=numbers.below(3) {
            if changed.is_empty() {
                break;
            }
            let at = numbers.below(changed.len());
            match numbers.below(7) {
                0 => changed[at] ^= 1 << numbers.below(8),
                1 => changed[at] = numbers.byte(),
                2 => changed[at] = TRIPPING[numbers.below(TRIPPING.len())],
                3 => changed.insert(at, numbers.byte()),
                4 => changed.insert(at, TRIPPING[numbers.below(TRIPPING.len())]),
                5 => {
                    changed.remove(at);
                }
                _ => {
                    let end = (at + 1 + numbers.below(16)).min(changed.len());
                    let piece = changed[at..end].to_vec();
                    changed.splice(at..at, piece);
                }
            }
        }
        give(&changed);
    }
}

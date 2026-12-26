//! The lengths and pauses obfs4 gives a connection, so that they do not
//! show what it carries.
//!
//! Each bridge has a distribution of its own, drawn from a seed that it
//! sends its clients. The draw is that of lyrebird, down to the random
//! numbers of Go's `math/rand`, so that a client's traffic has the shape
//! that the bridge's other clients give it.

use std::hash::Hasher as _;
use std::io::Result;

use siphasher::sip::SipHasher24;

use super::random;

/// The length of a seed.
pub(super) const SEED: usize = 24;

/// The most values a distribution has.
const MOST_VALUES: u32 = 100;

/// A stream of blocks from a seed: `SipHash-2-4` of every block so far.
///
/// obfs4's specification describes the hash of the last block alone. This
/// is what lyrebird does.
pub(super) struct Blocks {
    hasher: SipHasher24,
    last: [u8; 8],
}

impl Blocks {
    pub(super) fn new(seed: &[u8; SEED]) -> Self {
        let mut key = [0; 16];
        let mut last = [0; 8];
        let (first, second) = seed.split_at(16);
        key.copy_from_slice(first);
        last.copy_from_slice(second);
        Self {
            hasher: SipHasher24::new_with_key(&key),
            last,
        }
    }

    pub(super) fn next(&mut self) -> [u8; 8] {
        self.hasher.write(&self.last);
        self.last = self.hasher.finish().to_le_bytes();
        self.last
    }

    /// Returns a number of 31 bits, and the 32 bits after it.
    fn number(&mut self) -> (u32, u32) {
        let [a, b, c, d, rest @ ..] = self.next();
        (
            u32::from_be_bytes([a & 0x7f, b, c, d]),
            u32::from_be_bytes(rest),
        )
    }

    /// Returns a number below `limit`, which is not zero and at most 2³¹,
    /// as `Intn` does.
    fn below(&mut self, limit: u32) -> u32 {
        const NUMBERS: u32 = 1 << 31;
        // The numbers past the last multiple of the limit are drawn again:
        // less than half of them.
        let past = NUMBERS.checked_rem(limit).unwrap_or_default();
        loop {
            let (number, _) = self.number();
            if number < NUMBERS.saturating_sub(past) {
                return number.checked_rem(limit).unwrap_or_default();
            }
        }
    }

    /// Returns a number from 0 up to but not including 1, as `Float64`
    /// does.
    fn fraction(&mut self) -> f64 {
        loop {
            let (high, low) = self.number();
            let number = f64::from(high) * 4_294_967_296.0 + f64::from(low);
            let fraction = number / 9_223_372_036_854_775_808.0;
            if fraction < 1.0 {
                return fraction;
            }
        }
    }
}

/// Values with a weight each, from a seed.
pub(super) struct Distribution {
    values: Vec<(u16, f64)>,
    total: f64,
}

impl Distribution {
    /// Draws the distribution of values from 0 up to and including `most`.
    pub(super) fn new(seed: &[u8; SEED], most: u16) -> Self {
        let mut blocks = Blocks::new(seed);
        // As `Perm` shuffles: each value goes where one before it is, or to
        // the end, and that one goes to the end.
        let mut values: Vec<u16> = Vec::with_capacity(usize::from(most).saturating_add(1));
        for value in 0..=most {
            let place = blocks.below(u32::from(value).saturating_add(1));
            values.push(value);
            let last = values.len().saturating_sub(1);
            values.swap(usize::try_from(place).unwrap_or(last), last);
        }
        let count = blocks
            .below(u32::from(most).saturating_add(1).min(MOST_VALUES))
            .saturating_add(1);
        values.truncate(usize::try_from(count).unwrap_or(1));
        let values: Vec<(u16, f64)> = values
            .into_iter()
            .map(|value| (value, blocks.fraction()))
            .collect();
        let total = values.iter().map(|(_, weight)| weight).sum();
        Self { values, total }
    }

    /// Draws the distribution of a random seed.
    pub(super) fn random(most: u16) -> Result<Self> {
        let mut seed = [0; SEED];
        random::fill(&mut seed)?;
        Ok(Self::new(&seed, most))
    }

    /// Picks a value at random, by the weights.
    pub(super) fn pick(&self) -> Result<u16> {
        let mut left = random::fraction()? * self.total;
        let mut picked = 0;
        for (value, weight) in &self.values {
            picked = *value;
            left -= weight;
            if left < 0.0 {
                break;
            }
        }
        Ok(picked)
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests {
    use super::super::vectors;
    use super::*;

    #[test]
    fn a_seed_gives_the_distribution_it_gives_lyrebird() {
        for (seed, most, expected) in vectors::DISTRIBUTIONS {
            let made = Distribution::new(&vectors::array(seed), *most);
            let made: Vec<(u16, u64)> = made
                .values
                .iter()
                .map(|(value, weight)| (*value, weight.to_bits()))
                .collect();
            assert_eq!(made, *expected);
        }
    }

    #[test]
    fn a_value_is_picked_as_often_as_its_weight_says() {
        let distribution = Distribution {
            values: vec![(7, 1.0), (8, 0.0), (9, 3.0)],
            total: 4.0,
        };
        let mut picked = [0_u32; 10];
        for _ in 0..4000 {
            picked[usize::from(distribution.pick().unwrap())] += 1;
        }
        assert_eq!(picked[8], 0);
        // Eight standard deviations from a quarter.
        assert!((781..1219).contains(&picked[7]), "{picked:?}");
        assert_eq!(picked[7] + picked[9], 4000);
    }
}

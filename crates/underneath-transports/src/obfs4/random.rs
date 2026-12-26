//! Random bytes and numbers, from the system's source.

use std::io::{Error, Result};

/// Fills `bytes` with random bytes.
pub(super) fn fill(bytes: &mut [u8]) -> Result<()> {
    aws_lc_rs::rand::fill(bytes).map_err(|_| Error::other("the system gave no random bytes"))
}

/// Returns a random number from 0 up to and including `most`, each as
/// likely.
pub(super) fn up_to(most: u16) -> Result<u16> {
    // The smallest mask that covers it: a number above it is drawn again,
    // which happens less than half of the time.
    let mask = u16::MAX
        .checked_shr(most.leading_zeros())
        .unwrap_or_default();
    loop {
        let mut bytes = [0; 2];
        fill(&mut bytes)?;
        let number = u16::from_le_bytes(bytes) & mask;
        if number <= most {
            return Ok(number);
        }
    }
}

/// Returns a random number from 0 up to but not including 1.
pub(super) fn fraction() -> Result<f64> {
    let mut bytes = [0; 4];
    fill(&mut bytes)?;
    Ok(f64::from(u32::from_le_bytes(bytes)) / 4_294_967_296.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_within_its_limit_and_reaches_it() {
        for most in [0, 1, 2, 3, 99, 100, 1448, u16::MAX] {
            for _ in 0..200 {
                assert!(up_to(most).unwrap() <= most);
            }
        }
        let drawn: std::collections::HashSet<u16> = (0..1000).map(|_| up_to(4).unwrap()).collect();
        assert_eq!(drawn.len(), 5);
        for _ in 0..200 {
            assert!((0.0..1.0).contains(&fraction().unwrap()));
        }
    }
}

//! The checksum of SCTP: CRC-32C, eight bytes at a time.

/// The polynomial, its bits in reverse.
const POLYNOMIAL: u32 = 0x82f6_3b78;

/// For each place in eight bytes, what each value there does to the sum.
static TABLES: [[u32; 256]; 8] = tables();

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "it runs as the crate is built, and stops the build if it fails"
)]
const fn tables() -> [[u32; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    let mut value = 0;
    while value < 256 {
        let mut sum = value as u32;
        let mut bit = 0;
        while bit < 8 {
            sum = (sum >> 1) ^ if sum & 1 == 1 { POLYNOMIAL } else { 0 };
            bit += 1;
        }
        tables[0][value] = sum;
        value += 1;
    }
    let mut place = 1;
    while place < 8 {
        let mut value = 0;
        while value < 256 {
            let sum = tables[place - 1][value];
            tables[place][value] = (sum >> 8) ^ tables[0][(sum & 0xff) as usize];
            value += 1;
        }
        place += 1;
    }
    tables
}

/// Returns the sum of `parts`, one after the other.
pub(super) fn crc32c(parts: &[&[u8]]) -> u32 {
    !parts.iter().fold(u32::MAX, |sum, part| added(sum, part))
}

fn added(mut sum: u32, part: &[u8]) -> u32 {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = &TABLES;
    let of = |table: &[u32; 256], value: u8| table.get(usize::from(value)).copied().unwrap_or(0);
    let (words, rest) = part.as_chunks::<8>();
    for [a, b, c, d, e, f, g, h] in words {
        let [s0, s1, s2, s3] = sum.to_le_bytes();
        sum = of(t7, a ^ s0)
            ^ of(t6, b ^ s1)
            ^ of(t5, c ^ s2)
            ^ of(t4, d ^ s3)
            ^ of(t3, *e)
            ^ of(t2, *f)
            ^ of(t1, *g)
            ^ of(t0, *h);
    }
    for byte in rest {
        let [low, ..] = sum.to_le_bytes();
        sum = (sum >> 8) ^ of(t0, low ^ byte);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value that every description of the sum gives, and those of
    /// RFC 3720, appendix B.4.
    #[test]
    fn sums_are_those_that_are_published() {
        assert_eq!(crc32c(&[b"123456789"]), 0xe306_9283);
        assert_eq!(crc32c(&[&[0; 32]]), 0x8a91_36aa);
        assert_eq!(crc32c(&[&[0xff; 32]]), 0x62a8_ab43);
        let counting: Vec<u8> = (0..32).collect();
        assert_eq!(crc32c(&[&counting]), 0x46dd_794e);
        let (first, rest) = counting.split_at(13);
        assert_eq!(crc32c(&[first, &[], rest]), 0x46dd_794e);
    }
}

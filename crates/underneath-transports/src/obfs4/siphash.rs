//! SipHash-2-4 of whole words, which is all that obfs4 takes the hash of.

/// The hash of the words added so far.
pub(super) struct SipHash {
    state: [u64; 4],
    words: u64,
}

impl SipHash {
    pub(super) fn new(key: [u64; 2]) -> Self {
        let [low, high] = key;
        Self {
            state: [
                low ^ 0x736f_6d65_7073_6575,
                high ^ 0x646f_7261_6e64_6f6d,
                low ^ 0x6c79_6765_6e65_7261,
                high ^ 0x7465_6462_7974_6573,
            ],
            words: 0,
        }
    }

    pub(super) fn add(&mut self, word: u64) {
        self.state = compressed(self.state, word);
        self.words = self.words.wrapping_add(1);
    }

    pub(super) fn hash(&self) -> u64 {
        // The last word has the number of bytes, modulo 256, at its top.
        let [a, b, c, d] = compressed(self.state, self.words << 59);
        let [a, b, c, d] = (0..4).fold([a, b, c ^ 0xff, d], |state, _| round(state));
        a ^ b ^ c ^ d
    }
}

fn compressed([a, b, c, d]: [u64; 4], word: u64) -> [u64; 4] {
    let [a, b, c, d] = round(round([a, b, c, d ^ word]));
    [a ^ word, b, c, d]
}

fn round([mut a, mut b, mut c, mut d]: [u64; 4]) -> [u64; 4] {
    a = a.wrapping_add(b);
    c = c.wrapping_add(d);
    b = b.rotate_left(13) ^ a;
    d = d.rotate_left(16) ^ c;
    a = a.rotate_left(32).wrapping_add(d);
    c = c.wrapping_add(b);
    d = d.rotate_left(21) ^ a;
    b = b.rotate_left(17) ^ c;
    [a, b, c.rotate_left(32), d]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Those that its authors give for messages of 0, 8, 16 bytes and so on,
    /// which count up from zero, as the key does.
    #[test]
    fn hashes_are_those_of_the_reference() {
        let words = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
        let mut hash = SipHash::new(words);
        assert_eq!(hash.hash(), 0x726f_db47_dd0e_0e31);
        hash.add(words[0]);
        assert_eq!(hash.hash(), 0x93f5_f579_9a93_2462);
        hash.add(words[1]);
        assert_eq!(hash.hash(), 0x3f2a_cc7f_57c2_9bdb);
    }
}

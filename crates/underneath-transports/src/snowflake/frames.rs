//! Packets in a stream of bytes, as snowflake puts them.
//!
//! Before each packet is its length, in one to three bytes: a bit for whether
//! it is data or padding, a bit for whether another byte follows, and the
//! length, the high bits first.

use std::io::{Error, ErrorKind, Result};

/// The longest packet that is taken in: the server sends none longer.
const MOST: usize = 2048;

/// Adds `packet`, which has less than 8192 bytes, to `out`.
pub(super) fn add(packet: &[u8], out: &mut Vec<u8>) {
    let length = u16::try_from(packet.len()).unwrap_or(0);
    let [_, low] = (length & 0x7f).to_be_bytes();
    let [_, high] = (length >> 7).to_be_bytes();
    if length < 0x40 {
        out.push(0x80 | low);
    } else {
        out.extend([0xc0 | (high & 0x3f), low]);
    }
    out.extend(packet);
}

/// Takes packets out of the bytes of one stream.
#[derive(Default)]
pub(super) struct Reader {
    /// A packet that has not come whole.
    part: Vec<u8>,
    /// How much padding is still to come.
    padding: usize,
}

impl Reader {
    /// Takes in `bytes`, and gives `take` each packet that has come whole.
    ///
    /// # Errors
    ///
    /// Fails if a length is none of the protocol, or longer than any packet.
    pub(super) fn input(&mut self, bytes: &[u8], mut take: impl FnMut(&[u8])) -> Result<()> {
        let joined;
        let mut bytes = if self.part.is_empty() {
            bytes
        } else {
            self.part.extend(bytes);
            joined = std::mem::take(&mut self.part);
            &joined
        };
        loop {
            let skipped = self.padding.min(bytes.len());
            self.padding = self.padding.saturating_sub(skipped);
            bytes = bytes.get(skipped..).unwrap_or_default();
            let Some((data, length, after)) = prefix(bytes)? else {
                break;
            };
            if !data {
                self.padding = length;
                bytes = after;
                continue;
            }
            if length > MOST {
                return Err(malformed());
            }
            let Some((packet, after)) = after.split_at_checked(length) else {
                break;
            };
            take(packet);
            bytes = after;
        }
        self.part = bytes.to_vec();
        Ok(())
    }
}

/// Reads a length: whether it is that of data, the length, and what follows.
fn prefix(bytes: &[u8]) -> Result<Option<(bool, usize, &[u8])>> {
    let Some((first, mut rest)) = bytes.split_first() else {
        return Ok(None);
    };
    let mut length = usize::from(first & 0x3f);
    let mut more = first & 0x40 != 0;
    for _ in 0..2 {
        if !more {
            break;
        }
        let Some((byte, after)) = rest.split_first() else {
            return Ok(None);
        };
        length = length << 7 | usize::from(byte & 0x7f);
        more = byte & 0x80 != 0;
        rest = after;
    }
    if more {
        return Err(malformed());
    }
    Ok(Some((first & 0x80 != 0, length, rest)))
}

fn malformed() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "what came through the volunteer is not of snowflake's protocol",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_taken_out_however_the_stream_is_cut() {
        let packets: Vec<Vec<u8>> = [0, 1, 63, 64, 127, 128, 1400, 2048]
            .iter()
            .map(|length| (0..*length).map(|at: u32| at.to_le_bytes()[0]).collect())
            .collect();
        let mut bytes = Vec::new();
        for packet in &packets {
            add(packet, &mut bytes);
            // Padding, with a length of one byte, of two and of three.
            bytes.extend([0x02, 9, 9]);
            bytes.extend([0x40, 0x01, 9]);
            bytes.extend([0x40, 0x80, 0x01, 9]);
        }
        for size in [1, 2, 3, 7, 100, bytes.len()] {
            let mut reader = Reader::default();
            let mut taken = Vec::new();
            for part in bytes.chunks(size) {
                reader
                    .input(part, |packet| taken.push(packet.to_vec()))
                    .unwrap();
            }
            assert_eq!(taken, packets);
        }
    }

    #[test]
    fn a_length_that_is_none_fails() {
        for wrong in [
            &[0xc0, 0x80, 0x80][..],
            &[0x40, 0xff, 0xff],
            &[0xc0 | 0x10, 0x01],
        ] {
            assert!(Reader::default().input(wrong, |_| ()).is_err(), "{wrong:?}");
        }
        // The longest padding is not kept.
        let mut reader = Reader::default();
        reader.input(&[0x7f, 0xff, 0x7f], |_| ()).unwrap();
        for _ in 0..1023 {
            reader.input(&[0; 1024], |_| ()).unwrap();
            assert_eq!(reader.part, []);
        }
        reader.input(&[0; 1023], |_| ()).unwrap();
        let mut one = 0;
        reader
            .input(&[0x81, 5], |packet| one = packet.len())
            .unwrap();
        assert_eq!(one, 1);
    }
}

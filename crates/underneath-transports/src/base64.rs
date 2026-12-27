//! Base64, in which bridge lines give keys and hashes.

/// Reads `N` bytes in Base64 without padding, as RFC 4648, section 4, has
/// it. Returns `None` for a text of another length or with another
/// character.
pub(crate) fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    if text.len() != N.checked_mul(4)?.div_ceil(3) {
        return None;
    }
    let mut left = bytes.iter_mut();
    for group in text.as_bytes().chunks(4) {
        let mut number = 0_u32;
        for index in 0..4 {
            let digit = match group.get(index) {
                Some(byte @ b'A'..=b'Z') => byte.checked_sub(b'A')?,
                Some(byte @ b'a'..=b'z') => byte.checked_sub(b'a')?.checked_add(26)?,
                Some(byte @ b'0'..=b'9') => byte.checked_sub(b'0')?.checked_add(52)?,
                Some(b'+') => 62,
                Some(b'/') => 63,
                Some(_) => return None,
                None => 0,
            };
            number = number << 6 | u32::from(digit);
        }
        let [_, decoded @ ..] = number.to_be_bytes();
        for (byte, place) in decoded.into_iter().zip(left.by_ref()) {
            *place = byte;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors of RFC 4648, section 10, without their padding.
    #[test]
    fn the_standards_vectors_are_read() {
        assert_eq!(decode(""), Some([]));
        assert_eq!(decode("Zg"), Some(*b"f"));
        assert_eq!(decode("Zm8"), Some(*b"fo"));
        assert_eq!(decode("Zm9v"), Some(*b"foo"));
        assert_eq!(decode("Zm9vYg"), Some(*b"foob"));
        assert_eq!(decode("Zm9vYmE"), Some(*b"fooba"));
        assert_eq!(decode("Zm9vYmFy"), Some(*b"foobar"));
        assert_eq!(decode("+/+/"), Some([0xfb, 0xff, 0xbf]));
    }

    #[test]
    fn another_length_or_character_is_refused() {
        for text in ["Zm9", "Zm9vZ", "Zm9=", "Zm9-", "Zm9 ", "Zmé"] {
            assert_eq!(decode::<3>(text), None, "{text}");
        }
    }
}

//! Base64, in which bridge lines give keys and hashes, and meek the
//! identifier of a session.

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

/// Reads bytes of any number in Base64 with padding.
#[cfg(feature = "snowflake")]
pub(crate) fn decode_all(text: &str) -> Option<Vec<u8>> {
    let digits = text.trim_end_matches('=');
    if text.len() % 4 != 0 || text.len().checked_sub(digits.len())? > 2 {
        return None;
    }
    let mut bytes = Vec::with_capacity(digits.len());
    let (whole, _) = digits.as_bytes().as_chunks::<4>();
    let end = whole.len().checked_mul(4)?;
    for group in whole {
        bytes.extend(decode::<3>(std::str::from_utf8(group).ok()?)?);
    }
    let last = digits.get(end..)?;
    match last.len() {
        0 => {}
        2 => bytes.extend(decode::<1>(last)?),
        3 => bytes.extend(decode::<2>(last)?),
        _ => return None,
    }
    Some(bytes)
}

/// Writes `bytes` in Base64, with padding.
#[cfg(any(feature = "meek", feature = "snowflake"))]
pub(crate) fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let byte = |index| u32::from(group.get(index).copied().unwrap_or(0));
        let number = byte(0) << 16 | byte(1) << 8 | byte(2);
        for (index, shift) in [18_u32, 12, 6, 0].into_iter().enumerate() {
            let digit = usize::try_from(number >> shift & 63)
                .ok()
                .and_then(|place| DIGITS.get(place))
                .filter(|_| index <= group.len());
            text.push(digit.map_or('=', |digit| char::from(*digit)));
        }
    }
    text
}

#[cfg(all(test, feature = "obfs4", feature = "webtunnel", feature = "meek"))]
mod tests {
    use super::*;

    #[test]
    fn the_standards_vectors_are_written() {
        for (bytes, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(bytes.as_bytes()), text);
            #[cfg(feature = "snowflake")]
            assert_eq!(decode_all(text).unwrap(), bytes.as_bytes());
        }
        assert_eq!(encode(&[0xfb, 0xff, 0xbf]), "+/+/");
    }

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

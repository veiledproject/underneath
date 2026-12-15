//! Random bytes from the system's source, and names made from them.

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

/// Fills `bytes` from the system's random source.
///
/// Returns `false` if the system provides none. The contents of `bytes`
/// are then not random and must not be used as if they were.
pub(crate) fn fill(bytes: &mut [u8]) -> bool {
    SystemRandom::new().fill(bytes).is_ok()
}

/// Returns sixteen random lower-case hexadecimal digits, for the name of
/// a file or folder that nobody else should be able to guess.
///
/// # Errors
///
/// Fails if the system provides no random bytes. No name is made from
/// anything else, because a name that can be guessed could be taken first.
pub(crate) fn name() -> std::io::Result<String> {
    let mut bytes = [0; 8];
    if fill(&mut bytes) {
        Ok(hex(&bytes))
    } else {
        Err(std::io::Error::other("the system gives no random bytes"))
    }
}

/// Returns whether `name` has the form that [`name`] returns.
pub(crate) fn is_name(name: &str) -> bool {
    name.len() == 16
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `bytes` in lower-case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_sixteen_hexadecimal_digits_and_no_two_are_alike() {
        let one = name().unwrap();
        let two = name().unwrap();
        assert!(is_name(&one) && is_name(&two), "{one} {two}");
        assert_ne!(one, two);
        for other in [
            "",
            "0123456789abcde",
            "0123456789ABCDEF",
            "0123456789abcdeg",
        ] {
            assert!(!is_name(other), "{other}");
        }
    }
}

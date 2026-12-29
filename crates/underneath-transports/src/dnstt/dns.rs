//! Packets as names in questions, and as text in answers.

use std::io::{Error, Result};

/// The longest name DNS has, with the length before each label and the empty
/// one at its end.
const LONGEST_NAME: usize = 255;

/// The longest label.
const LONGEST_LABEL: usize = 63;

/// The least room for a packet under a domain, as dnstt's client asks for.
const LEAST: usize = 80;

/// How many random bytes make a question unlike any other, so that no
/// resolver answers it from what it remembers: with a packet, and without.
const PADDING: usize = 3;
const PADDING_ALONE: usize = 8;

/// What a length has to be below to be one of a packet: from here on it is one
/// of random bytes.
const RANDOM: u8 = 224;

const TEXT: u16 = 16;

/// The domain whose name server is the tunnel's.
pub(super) struct Domain {
    /// Its labels as they are in a message, each after its length.
    labels: Vec<u8>,
    /// The longest packet that fits in a name under it.
    pub(super) longest: usize,
}

impl Domain {
    /// Reads `text`. Returns `None` if it is no name, or leaves too little
    /// room under it.
    pub(super) fn read(text: &str) -> Option<Self> {
        let mut labels = Vec::new();
        for label in text.strip_suffix('.').unwrap_or(text).split('.') {
            let known = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
            if label.is_empty() || label.len() > LONGEST_LABEL || !label.bytes().all(known) {
                return None;
            }
            labels.push(u8::try_from(label.len()).ok()?);
            labels.extend(label.bytes());
        }
        // Every 63 letters take one more byte, and 8 of them hold 5 bytes.
        let left = LONGEST_NAME.checked_sub(1)?.checked_sub(labels.len())?;
        let holds = left.checked_mul(63)?.checked_div(64)?.checked_mul(5)? / 8;
        // The client's identifier, the random bytes, and both lengths.
        let longest = holds.checked_sub(8_usize.checked_add(PADDING)?.checked_add(2)?)?;
        (longest >= LEAST).then_some(Self { labels, longest })
    }

    /// Returns a question that carries `packet`, or nothing if it is empty,
    /// for the client known as `client`.
    pub(super) fn question(&self, client: [u8; 8], packet: &[u8]) -> Result<Vec<u8>> {
        let mut random = [0; PADDING_ALONE.strict_add(2)];
        aws_lc_rs::rand::fill(&mut random).map_err(Error::other)?;
        let [id @ .., _, _, _, _, _, _, _, _] = random;
        let padding = if packet.is_empty() {
            PADDING_ALONE
        } else {
            PADDING
        };
        let mut carried = client.to_vec();
        carried.push(RANDOM.saturating_add(u8::try_from(padding).unwrap_or(0)));
        carried.extend(random.iter().skip(id.len()).take(padding));
        if !packet.is_empty() {
            let length = u8::try_from(packet.len())
                .ok()
                .filter(|_| packet.len() <= self.longest);
            carried.push(length.ok_or_else(|| Error::other("a packet too long for a question"))?);
            carried.extend(packet);
        }
        let mut question = id.to_vec();
        // Recursion is asked for; one question, and one more record, which
        // says how long an answer may be: 4096 bytes.
        question.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        for label in in_base32(&carried).chunks(LONGEST_LABEL) {
            question.push(u8::try_from(label.len()).unwrap_or(0));
            question.extend(label);
        }
        question.extend(&self.labels);
        question.extend([0, 0, 16, 0, 1]);
        question.extend([0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
        Ok(question)
    }
}

/// Writes `bytes` in Base32 in lower case, without padding, as RFC 4648 has it.
fn in_base32(bytes: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut text = Vec::new();
    for group in bytes.chunks(5) {
        let mut number = 0_u64;
        for index in 0..5 {
            number = number << 8 | u64::from(group.get(index).copied().unwrap_or(0));
        }
        let digits = group.len().saturating_mul(8).div_ceil(5);
        for shift in [35_u32, 30, 25, 20, 15, 10, 5, 0].into_iter().take(digits) {
            let digit = usize::try_from(number >> shift & 31).unwrap_or(0);
            text.extend(DIGITS.get(digit));
        }
    }
    text
}

/// Returns the packets in `answer`, which may be none, or `None` if it is not
/// one from the tunnel's server, such as a resolver's that did not reach it.
///
/// Whose answer it is says nothing that counts: the packets are of a
/// conversation, and what is in them is encrypted.
pub(super) fn packets(answer: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (header, _) = answer.split_first_chunk::<12>()?;
    let [_, _, kind, code, questions @ .., _, _, _, _] = *header;
    if kind & 0x80 == 0 || code & 15 != 0 || questions != [0, 1, 0, 1] {
        return None;
    }
    let question = after_name(answer.get(12..)?)?;
    let record = after_name(question.get(4..)?)?;
    // The type, the class, the time it may be kept, and the length.
    let (head, record) = record.split_first_chunk::<10>()?;
    let [kind @ .., _, _, _, _, _, _, high, low] = *head;
    if u16::from_be_bytes(kind) != TEXT {
        return None;
    }
    let mut strings = record.get(..u16::from_be_bytes([high, low]).into())?;
    let mut text = Vec::with_capacity(strings.len());
    while let Some((&length, rest)) = strings.split_first() {
        let (string, rest) = rest.split_at_checked(length.into())?;
        text.extend(string);
        strings = rest;
    }
    let mut packets = Vec::new();
    let mut rest = text.as_slice();
    // The last may have been cut short on the way.
    while let Some((length, after)) = rest.split_first_chunk::<2>()
        && let Some((packet, after)) = after.split_at_checked(u16::from_be_bytes(*length).into())
    {
        packets.push(packet.to_vec());
        rest = after;
    }
    Some(packets)
}

/// Returns what follows the name at the start of `bytes`.
fn after_name(mut bytes: &[u8]) -> Option<&[u8]> {
    loop {
        let (&length, rest) = bytes.split_first()?;
        match length {
            0 => return Some(rest),
            // The rest of the name is elsewhere.
            0xc0.. => return rest.get(1..),
            1..=63 => bytes = rest.get(length.into()..)?,
            _ => return None,
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail on a fault"
)]
pub(super) mod tests {
    use super::*;

    /// Reads a question as the tunnel's server does: the client and the
    /// packet, which may be empty.
    pub(in crate::dnstt) fn carried(question: &[u8], domain: &str) -> ([u8; 8], Vec<u8>) {
        assert_eq!(question[2..12], [1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        let (mut at, mut labels) = (12, Vec::new());
        while question[at] != 0 {
            let end = at + 1 + usize::from(question[at]);
            labels.push(std::str::from_utf8(&question[at + 1..end]).unwrap());
            at = end;
        }
        assert!(at + 1 - 12 <= 255);
        assert_eq!(
            question[at..],
            [0, 0, 16, 0, 1, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]
        );
        let name = labels.join(".");
        let text = name.strip_suffix(domain).unwrap().replace('.', "");
        let (mut bits, mut held, mut bytes) = (0_u32, 0, Vec::new());
        for letter in text.bytes() {
            let digit = match letter {
                b'a'..=b'z' => letter - b'a',
                _ => letter - b'2' + 26,
            };
            bits = bits << 5 | u32::from(digit);
            held += 5;
            if held >= 8 {
                held -= 8;
                bytes.push(u8::try_from(bits >> held & 255).unwrap());
            }
        }
        let (client, rest) = bytes.split_first_chunk().unwrap();
        let rest = &rest[1 + usize::from(rest[0] - 224)..];
        let packet = rest.split_first().map_or(&[][..], |(length, packet)| {
            assert_eq!(usize::from(*length), packet.len());
            packet
        });
        (*client, packet.to_vec())
    }

    /// Returns the answer of the tunnel's server to `question` with `packets`.
    pub(in crate::dnstt) fn answer(question: &[u8], packets: &[Vec<u8>]) -> Vec<u8> {
        let mut text = Vec::new();
        for packet in packets {
            text.extend(u16::try_from(packet.len()).unwrap().to_be_bytes());
            text.extend(packet);
        }
        let mut strings = Vec::new();
        for string in text.chunks(255) {
            strings.push(u8::try_from(string.len()).unwrap());
            strings.extend(string);
        }
        if strings.is_empty() {
            strings.push(0);
        }
        // The question without the record after it.
        let mut answer = question[..question.len() - 11].to_vec();
        answer[2..12].copy_from_slice(&[0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        answer.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
        answer.extend(u16::try_from(strings.len()).unwrap().to_be_bytes());
        answer.extend(strings);
        answer
    }

    #[test]
    fn a_packet_goes_through_a_question_and_an_answer() {
        let domain = Domain::read("t.example.net").unwrap();
        // What dnstt's client counts for this domain.
        assert_eq!(domain.longest, 134);
        let client = [1, 2, 3, 4, 5, 6, 7, 8];
        for length in [0, 1, 4, 80, 134] {
            let packet: Vec<u8> = (0..=255).cycle().take(length).collect();
            let question = domain.question(client, &packet).unwrap();
            assert_eq!(
                carried(&question, "t.example.net"),
                (client, packet.clone())
            );
            assert_ne!(question, domain.question(client, &packet).unwrap());
            let sent = [packet, vec![7; 600], Vec::new()];
            assert_eq!(packets(&answer(&question, &sent)).unwrap(), sent);
            assert_eq!(packets(&answer(&question, &[])), Some(Vec::new()));
        }
        assert!(domain.question(client, &[0; 135]).is_err());
    }

    #[test]
    fn base32_is_that_of_the_standard() {
        for (bytes, text) in [
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(in_base32(bytes.as_bytes()), text.as_bytes());
        }
    }

    #[test]
    fn a_domain_is_a_name_that_leaves_room() {
        let long = ["a"; 60].join(".");
        let label = "a".repeat(64);
        for bad in ["", ".", "a..b", "a b.net", "a/b", "é.net", &long, &label] {
            assert!(Domain::read(bad).is_none(), "{bad}");
        }
        for good in ["t.example.net", "T.Example.NET.", "a_b.example"] {
            assert!(Domain::read(good).is_some(), "{good}");
        }
    }

    #[test]
    fn what_is_no_answer_of_the_server_gives_nothing() {
        let domain = Domain::read("t.example.net").unwrap();
        let question = domain.question([0; 8], b"packet").unwrap();
        assert_eq!(packets(&question), None);
        let right = answer(&question, &[vec![1; 300], vec![2; 5]]);
        for length in 0..right.len() {
            assert_eq!(packets(&right[..length]), None);
        }
        // An error, two answers, and an answer of another type.
        for (place, value) in [(3, 2), (7, 2), (7, 0), (5, 0), (question.len() - 11 + 3, 1)] {
            let mut wrong = right.clone();
            wrong[place] = value;
            assert_eq!(packets(&wrong), None, "{place}");
        }
        // Changed anywhere, it is read or refused.
        for place in 0..right.len() {
            for value in [0, 1, 63, 64, 0xc0, 255] {
                let mut wrong = right.clone();
                wrong[place] = value;
                for packet in packets(&wrong).unwrap_or_default() {
                    assert!(packet.len() <= right.len());
                }
            }
        }
    }
}

//! STUN (RFC 8489), as much of it as a client of ICE and of a STUN server
//! takes.
//!
//! A message has a header of 20 bytes, big-endian: the type, the length of
//! what follows, a constant and the number of the transaction. Attributes
//! follow, each a type, a length and a value filled up to four bytes.

use std::io::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aws_lc_rs::hmac;

pub(super) const REQUEST: u16 = 0x0001;
pub(super) const SUCCESS: u16 = 0x0101;

pub(super) const CHANGE_REQUEST: u16 = 0x0003;
pub(super) const USERNAME: u16 = 0x0006;
const INTEGRITY: u16 = 0x0008;
const MAPPED: u16 = 0x0001;
const XOR_MAPPED: u16 = 0x0020;
pub(super) const PRIORITY: u16 = 0x0024;
pub(super) const USE_CANDIDATE: u16 = 0x0025;
const FINGERPRINT: u16 = 0x8028;
pub(super) const CONTROLLING: u16 = 0x802a;
const OTHER_ADDRESS: u16 = 0x802c;

const COOKIE: u32 = 0x2112_a442;
const HEADER: usize = 20;
/// The longest message that is read.
const MOST: usize = 1500;

/// The number of a transaction.
pub(super) type Number = [u8; 12];

/// Returns a number no other transaction has.
pub(super) fn number() -> Result<Number> {
    let mut number = [0; 12];
    aws_lc_rs::rand::fill(&mut number).map_err(Error::other)?;
    Ok(number)
}

/// A message to be sent.
pub(super) struct Writer {
    kind: u16,
    number: Number,
    attributes: Vec<u8>,
}

impl Writer {
    pub(super) fn new(kind: u16, number: Number) -> Self {
        Self {
            kind,
            number,
            attributes: Vec::new(),
        }
    }

    /// Adds an attribute, whose value has to be short.
    pub(super) fn with(mut self, kind: u16, value: &[u8]) -> Self {
        let length = u16::try_from(value.len()).unwrap_or(0);
        self.attributes.extend(kind.to_be_bytes());
        self.attributes.extend(length.to_be_bytes());
        self.attributes.extend(value);
        while !self.attributes.len().is_multiple_of(4) {
            self.attributes.push(0);
        }
        self
    }

    /// Adds the address a request came from.
    pub(super) fn with_mapped(self, address: SocketAddr) -> Self {
        let value = masked(address, &self.number);
        self.with(XOR_MAPPED, &value)
    }

    /// Returns the message, authenticated with `key` and with its checksum.
    pub(super) fn sealed(self, key: &hmac::Key) -> Vec<u8> {
        let signed = hmac::sign(key, &self.written(24));
        let whole = self.with(INTEGRITY, signed.as_ref());
        let checksum = crc32(&whole.written(8)) ^ 0x5354_554e;
        whole.with(FINGERPRINT, &checksum.to_be_bytes()).written(0)
    }

    /// Returns the message without either, as a STUN server is asked.
    pub(super) fn plain(&self) -> Vec<u8> {
        self.written(0)
    }

    /// Returns the message with a length that counts `more` bytes to come.
    fn written(&self, more: usize) -> Vec<u8> {
        let length = self.attributes.len().saturating_add(more);
        let mut message = Vec::with_capacity(HEADER.saturating_add(length));
        message.extend(self.kind.to_be_bytes());
        message.extend(u16::try_from(length).unwrap_or(0).to_be_bytes());
        message.extend(COOKIE.to_be_bytes());
        message.extend(self.number);
        message.extend(&self.attributes);
        message
    }
}

/// Returns the key for messages authenticated with `password`.
pub(super) fn key(password: &str) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes())
}

/// A message that came.
pub(super) struct Message<'a> {
    pub(super) kind: u16,
    pub(super) number: Number,
    whole: &'a [u8],
    attributes: &'a [u8],
}

impl<'a> Message<'a> {
    /// Returns whether `packet` can be a message of STUN, by its first bytes.
    pub(super) fn is_one(packet: &[u8]) -> bool {
        packet.first().is_some_and(|first| *first < 4)
            && packet.get(4..8) == Some(&COOKIE.to_be_bytes()[..])
    }

    /// Reads a message. Returns `None` for what is not one.
    pub(super) fn read(whole: &'a [u8]) -> Option<Self> {
        if whole.len() > MOST || !Self::is_one(whole) {
            return None;
        }
        let (header, attributes) = whole.split_first_chunk::<HEADER>()?;
        let [k0, k1, l0, l1, _, _, _, _, number @ ..] = *header;
        let length = usize::from(u16::from_be_bytes([l0, l1]));
        if attributes.len() != length || !length.is_multiple_of(4) {
            return None;
        }
        let message = Self {
            kind: u16::from_be_bytes([k0, k1]),
            number,
            whole,
            attributes,
        };
        // All of it has to be whole.
        let read: usize = message
            .each()
            .map(|(_, value, _)| value.len().next_multiple_of(4).saturating_add(4))
            .fold(0, usize::saturating_add);
        (read == length).then_some(message)
    }

    /// Each attribute: its type, its value, and where it begins.
    fn each(&self) -> impl Iterator<Item = (u16, &'a [u8], usize)> {
        let mut rest = self.attributes;
        let all = self.whole.len();
        std::iter::from_fn(move || {
            let place = all.checked_sub(rest.len())?;
            let ([k0, k1, l0, l1], after) = rest.split_first_chunk()?;
            let length = usize::from(u16::from_be_bytes([*l0, *l1]));
            let value = after.get(..length)?;
            rest = after.get(length.next_multiple_of(4)..)?;
            Some((u16::from_be_bytes([*k0, *k1]), value, place))
        })
    }

    /// Returns the value of an attribute. One that follows the authentication
    /// is left out, since it is not covered.
    pub(super) fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.each()
            .take_while(|(each, ..)| *each != INTEGRITY)
            .find_map(|(each, value, _)| (each == kind).then_some(value))
    }

    /// Returns whether the message was made by someone who knows `key`.
    pub(super) fn is_from(&self, key: &hmac::Key) -> bool {
        let Some((_, tag, place)) = self.each().find(|(kind, ..)| *kind == INTEGRITY) else {
            return false;
        };
        let Some(before) = self.whole.get(..place) else {
            return false;
        };
        // The length it was computed with ends after the tag.
        let length = place.saturating_add(24).saturating_sub(HEADER);
        let Ok(length) = u16::try_from(length) else {
            return false;
        };
        let mut signed = before.to_vec();
        for (byte, new) in signed.iter_mut().skip(2).zip(length.to_be_bytes()) {
            *byte = new;
        }
        hmac::verify(key, &signed, tag).is_ok()
    }

    /// Returns the address the other side sees this one at.
    pub(super) fn mapped(&self) -> Option<SocketAddr> {
        match self.get(XOR_MAPPED) {
            Some(value) => {
                let mut plain = value.to_vec();
                mask(&mut plain, &self.number);
                address(&plain)
            }
            None => address(self.get(MAPPED)?),
        }
    }

    /// Returns the other address the server answers at, if it has one.
    pub(super) fn other_address(&self) -> Option<SocketAddr> {
        address(self.get(OTHER_ADDRESS)?)
    }
}

/// Reads an address as an attribute has it.
fn address(value: &[u8]) -> Option<SocketAddr> {
    let ([0, family, p0, p1], host) = value.split_first_chunk()? else {
        return None;
    };
    let host = match family {
        1 => IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(host).ok()?)),
        2 => IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(host).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(host, u16::from_be_bytes([*p0, *p1])))
}

fn masked(address: SocketAddr, number: &Number) -> Vec<u8> {
    let mut value = vec![0, if address.is_ipv4() { 1 } else { 2 }];
    value.extend(address.port().to_be_bytes());
    match address.ip() {
        IpAddr::V4(host) => value.extend(host.octets()),
        IpAddr::V6(host) => value.extend(host.octets()),
    }
    mask(&mut value, number);
    value
}

/// Masks the port and the host of an address, or takes the mask off, so that
/// no address translation on the way takes them for its own.
fn mask(value: &mut [u8], number: &Number) {
    let cookie = COOKIE.to_be_bytes();
    let host = cookie.iter().chain(number);
    let port = cookie.iter().take(2);
    for (byte, mask) in value.iter_mut().skip(2).zip(port.chain(host)) {
        *byte ^= mask;
    }
}

/// The checksum of ISO 3309.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
        }
    }
    !crc
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail on a fault"
)]
mod tests {
    use super::*;

    /// The request of RFC 5769, section 2.1.
    const SAMPLE: &str = "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf";
    /// The response of section 2.2.
    const ANSWER: &str = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96";
    const PASSWORD: &str = "VOkJxbRl1RmTxUk/WvJxBt";

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_samples_of_the_standard_are_read() {
        let sample = bytes(SAMPLE);
        let read = Message::read(&sample).unwrap();
        assert_eq!(read.kind, REQUEST);
        assert_eq!(read.get(USERNAME).unwrap(), b"evtj:h6vY");
        assert!(read.is_from(&key(PASSWORD)) && !read.is_from(&key("another")));
        let answer = bytes(ANSWER);
        let read = Message::read(&answer).unwrap();
        assert_eq!(read.kind, SUCCESS);
        assert_eq!(read.mapped().unwrap(), "192.0.2.1:32853".parse().unwrap());
        assert!(read.is_from(&key(PASSWORD)));
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let end = sample.len() - 8;
        let mut before = sample[..end].to_vec();
        before.truncate(end);
        assert_eq!(crc32(&before) ^ 0x5354_554e, 0xe57a_3bcf);
    }

    #[test]
    fn what_is_written_is_read() {
        for at in ["203.0.113.9:4000", "[2001:db8::7]:65535"] {
            let at = at.parse().unwrap();
            let sent = Writer::new(SUCCESS, [7; 12])
                .with(USERNAME, b"abc")
                .with_mapped(at)
                .sealed(&key("secret"));
            let read = Message::read(&sent).unwrap();
            assert_eq!((read.kind, read.number), (SUCCESS, [7; 12]));
            assert_eq!(read.mapped(), Some(at));
            assert!(read.is_from(&key("secret")));
            for place in 0..sent.len() {
                let mut changed = sent.clone();
                changed[place] ^= 1;
                let genuine = Message::read(&changed).is_some_and(|m| m.is_from(&key("secret")));
                // The checksum at the end is not covered.
                assert!(!genuine || place >= sent.len() - 8, "{place}");
                assert!(Message::read(&sent[..place]).is_none());
            }
        }
    }
}

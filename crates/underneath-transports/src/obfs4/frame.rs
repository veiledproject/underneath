//! The frames that carry data in either direction: a masked length, and a
//! sealed packet of a type, a payload and padding.

use std::io::{Error, ErrorKind, Result};

use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit as _;
use salsa20::XSalsa20;
use salsa20::cipher::{KeyIvInit as _, StreamCipher as _};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::random;
use super::shape::{Blocks, SEED};

/// The longest frame, its length included: what fits a TCP segment of an
/// Ethernet packet.
pub(super) const LONGEST: u16 = 1448;

/// The length of a frame's own length.
const LENGTH: usize = 2;

const TAG: usize = 16;

/// The shortest and the longest sealed packet, as its length is sent: a tag
/// with nothing in it, and the longest frame without its own length.
const SHORTEST_SEALED: u16 = 16;
const LONGEST_SEALED: u16 = LONGEST - 2;

/// The length of what stands before a packet's payload: its type and the
/// length of the payload.
const HEAD: usize = 3;

/// The length of a frame without payload or padding.
pub(super) const EMPTY: u16 = 21;

/// The most bytes of payload and padding in one frame.
pub(super) const MOST: u16 = LONGEST - EMPTY;

/// The longest packet, before it is sealed.
const LONGEST_PACKET: usize = 1430;

/// The type of a packet whose payload is data.
pub(super) const DATA: u8 = 0;

/// The type of a packet whose payload is the seed of a distribution.
pub(super) const SHAPE: u8 = 1;

/// The length of the keys of one direction.
pub(super) const MATERIAL: usize = 32 + 16 + SEED;

/// The keys of one direction, and where in it they are.
struct Keys {
    key: Zeroizing<[u8; 32]>,
    /// The first 16 bytes of every nonce; the rest is the count.
    nonce: [u8; 16],
    count: u64,
    masks: Blocks,
}

impl Keys {
    fn new(material: &[u8; MATERIAL]) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        let mut nonce = [0; 16];
        let mut seed = [0; SEED];
        let (first, rest) = material.split_at(32);
        let (second, third) = rest.split_at(16);
        key.copy_from_slice(first);
        nonce.copy_from_slice(second);
        seed.copy_from_slice(third);
        Self {
            key,
            nonce,
            count: 1,
            masks: Blocks::new(&seed),
        }
    }

    /// Returns what masks the length of the next frame.
    fn mask(&mut self) -> u16 {
        let [first, second, ..] = self.masks.next();
        u16::from_be_bytes([first, second])
    }

    /// Returns the cipher of the next packet and the key of its tag.
    fn cipher(&mut self) -> Result<(XSalsa20, Poly1305)> {
        let mut nonce = [0; 24];
        let (first, second) = nonce.split_at_mut(16);
        first.copy_from_slice(&self.nonce);
        second.copy_from_slice(&self.count.to_be_bytes());
        // A nonce is never used twice: a connection ends first.
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| Error::other("the connection has carried all it can"))?;
        let mut cipher = XSalsa20::new((&*self.key).into(), &nonce.into());
        // The first 32 bytes of the cipher's stream are the tag's key.
        let mut key = Zeroizing::new([0; 32]);
        cipher.apply_keystream(key.as_mut_slice());
        Ok((cipher, Poly1305::new((&*key).into())))
    }
}

/// Seals frames.
pub(super) struct Sealer(Keys);

impl Sealer {
    pub(super) fn new(material: &[u8; MATERIAL]) -> Self {
        Self(Keys::new(material))
    }

    /// Seals a packet of type `kind` with `payload` and as many bytes of
    /// padding as `padding`, and puts the frame at the end of `frames`.
    pub(super) fn seal(
        &mut self,
        kind: u8,
        payload: &[u8],
        padding: u16,
        frames: &mut BytesMut,
    ) -> Result<()> {
        let length = u16::try_from(payload.len())
            .ok()
            .filter(|length| length.saturating_add(padding) <= MOST)
            .ok_or_else(|| Error::other("a packet too long for a frame"))?;
        let mut packet = [0; LONGEST_PACKET];
        let whole = HEAD
            .saturating_add(payload.len())
            .saturating_add(padding.into());
        let (mut head, _) = packet.split_at_mut(whole);
        head.put_u8(kind);
        head.put_u16(length);
        head.put_slice(payload);
        let (packet, _) = packet.split_at_mut(whole);
        let (mut cipher, tag) = self.0.cipher()?;
        cipher.apply_keystream(packet);
        let sealed = EMPTY
            .saturating_sub(2)
            .saturating_add(length)
            .saturating_add(padding);
        frames.put_u16(sealed ^ self.0.mask());
        frames.put_slice(&tag.compute_unpadded(packet));
        frames.put_slice(packet);
        Ok(())
    }
}

/// Opens frames.
pub(super) struct Opener {
    keys: Keys,
    /// The length of the frame that is next, once it has been read, and
    /// whether it is one that a frame can have.
    next: Option<(u16, bool)>,
}

/// A packet that was opened.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Packet {
    pub(super) kind: u8,
    pub(super) payload: Bytes,
}

impl Opener {
    pub(super) fn new(material: &[u8; MATERIAL]) -> Self {
        Self {
            keys: Keys::new(material),
            next: None,
        }
    }

    /// Returns whether a frame has begun and has not been opened.
    pub(super) fn is_within(&self) -> bool {
        self.next.is_some()
    }

    /// Takes the first frame from `received` and opens it, if all of it is
    /// there.
    pub(super) fn open(&mut self, received: &mut BytesMut) -> Result<Option<Packet>> {
        let (length, valid) = if let Some(next) = self.next {
            next
        } else {
            if received.len() < LENGTH {
                return Ok(None);
            }
            let length = received.get_u16() ^ self.keys.mask();
            let next = if (SHORTEST_SEALED..=LONGEST_SEALED).contains(&length) {
                (length, true)
            } else {
                // Failing here would tell whoever changed the length
                // what it was. A frame of a random length is waited for
                // instead, and then fails like any other.
                let random = random::up_to(LONGEST_SEALED - SHORTEST_SEALED)?;
                (SHORTEST_SEALED.saturating_add(random), false)
            };
            self.next = Some(next);
            next
        };
        if received.len() < usize::from(length) {
            return Ok(None);
        }
        self.next = None;
        let mut sealed = received.split_to(length.into());
        let tag = sealed.split_to(TAG);
        let (mut cipher, expected) = self.keys.cipher()?;
        let genuine = expected.compute_unpadded(&sealed).ct_eq(&*tag);
        if !(bool::from(genuine) && valid) {
            return Err(not_obfs4());
        }
        cipher.apply_keystream(&mut sealed);
        if sealed.len() < HEAD {
            return Err(not_obfs4());
        }
        let kind = sealed.get_u8();
        let length = sealed.get_u16();
        if usize::from(length) > sealed.len() {
            return Err(not_obfs4());
        }
        sealed.truncate(length.into());
        Ok(Some(Packet {
            kind,
            payload: sealed.freeze(),
        }))
    }
}

/// The error for what no bridge that speaks obfs4 sends.
pub(super) fn not_obfs4() -> Error {
    Error::new(ErrorKind::InvalidData, "the bridge sent what is not obfs4")
}

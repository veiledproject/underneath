//! The handshake: the `ntor` key exchange over X25519, hidden in random
//! bytes that only someone who knows the bridge's parameters can recognize.

use std::io::Result;

use aws_lc_rs::{agreement, hkdf, hmac};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::frame::{self, not_obfs4};
use super::keys::{self, Keys};
use super::random;

/// The longest request or answer, padding included.
pub(super) const LONGEST: usize = 8192;

/// The length of the mark before a message's end, and of the code that ends
/// it.
const CODE: usize = 16;

/// What an answer begins with: the bridge's key and its proof that it knows
/// the identity key's secret.
const HEAD: usize = 64;

/// The least padding of a request, as the specification has it.
const LEAST_PADDING: u16 = 85;

/// The most padding of a request.
const MOST_PADDING: u16 = 8128;

const PROTOCOL: &[u8] = b"ntor-curve25519-sha256-1";

/// The bridge's keys, from its line.
pub(super) struct Identity {
    pub(super) node: [u8; 20],
    pub(super) key: [u8; 32],
}

impl Identity {
    /// Returns the key of the codes that only someone who knows the bridge
    /// can make.
    pub(super) fn code(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &[&self.key[..], &self.node].concat())
    }
}

/// The keys of the frames in each direction, from both sides' shares.
pub(super) struct Material {
    pub(super) to_bridge: Zeroizing<[u8; frame::MATERIAL]>,
    pub(super) from_bridge: Zeroizing<[u8; frame::MATERIAL]>,
}

/// A client's side of the handshake, once its request has been made.
pub(super) struct Asked {
    identity: Identity,
    keys: Keys,
    code: hmac::Key,
    hour: String,
    /// How much of the answer has been searched for the mark.
    searched: usize,
}

impl Asked {
    /// Makes a request to the bridge of `identity` with new `keys`, and
    /// returns the bytes to send.
    pub(super) fn new(identity: Identity, keys: Keys) -> Result<(Self, Vec<u8>)> {
        let more = random::up_to(MOST_PADDING.saturating_sub(LEAST_PADDING))?;
        let mut padding = vec![0; LEAST_PADDING.saturating_add(more).into()];
        random::fill(&mut padding)?;
        Ok(Self::with(identity, keys, hour(), &padding))
    }

    fn with(identity: Identity, keys: Keys, hour: String, padding: &[u8]) -> (Self, Vec<u8>) {
        let code = identity.code();
        let mut request = [&keys.representative[..], padding].concat();
        end(&mut request, &keys.representative, &code, &hour);
        let asked = Self {
            identity,
            keys,
            code,
            hour,
            searched: 0,
        };
        (asked, request)
    }

    /// Reads the bridge's answer at the start of `received`. Returns its
    /// length and the keys of the frames, or `None` if the answer has not
    /// ended yet.
    pub(super) fn answered(&mut self, received: &[u8]) -> Result<Option<(usize, Material)>> {
        let Some((head, padded)) = received.split_first_chunk::<HEAD>() else {
            return Ok(None);
        };
        let (representative, proof) = head.split_at(32);
        let mark = hmac::sign(&self.code, representative);
        let mark = mark.as_ref().get(..CODE).unwrap_or_default();
        // The mark ends the padding, wherever that is. What was searched
        // before is not searched again, but for a mark cut in two.
        let from = self.searched.saturating_sub(CODE);
        let rest = padded.get(from..).unwrap_or_default();
        self.searched = padded.len();
        let Some(found) = rest.windows(CODE).position(|window| window == mark) else {
            return if received.len() >= LONGEST {
                Err(not_obfs4())
            } else {
                Ok(None)
            };
        };
        let marked = HEAD
            .saturating_add(from)
            .saturating_add(found)
            .saturating_add(CODE);
        let ended = marked.saturating_add(CODE);
        let Some((message, code)) = received
            .get(..ended)
            .and_then(|answer| answer.split_at_checked(marked))
        else {
            if received.len() >= LONGEST {
                return Err(not_obfs4());
            }
            // Its code is still to come: the mark is found again then.
            self.searched = from;
            return Ok(None);
        };
        if ended > LONGEST || !coded(&self.code, message, &self.hour, code) {
            return Err(not_obfs4());
        }
        let mut theirs = [0; 32];
        theirs.copy_from_slice(representative);
        let theirs = keys::public_from(&theirs);
        let secret = &self.keys.secret;
        let shared = [agree(secret, &theirs)?, agree(secret, &self.identity.key)?];
        let (material, expected) = derive(&shared, &self.identity, &self.keys.public, &theirs)?;
        if !bool::from(expected.ct_eq(proof)) {
            return Err(not_obfs4());
        }
        Ok(Some((ended, material)))
    }
}

/// Ends `message`, which begins with `representative`, with its mark and
/// the code of all of it in this `hour`.
pub(super) fn end(message: &mut Vec<u8>, representative: &[u8], key: &hmac::Key, hour: &str) {
    message.extend(hmac::sign(key, representative).as_ref().iter().take(CODE));
    let mut context = hmac::Context::with_key(key);
    context.update(message);
    context.update(hour.as_bytes());
    message.extend(context.sign().as_ref().iter().take(CODE));
}

/// Returns whether `code` is the one of `message` in this `hour`.
pub(super) fn coded(key: &hmac::Key, message: &[u8], hour: &str, code: &[u8]) -> bool {
    let mut context = hmac::Context::with_key(key);
    context.update(message);
    context.update(hour.as_bytes());
    let expected = context.sign();
    expected
        .as_ref()
        .get(..CODE)
        .is_some_and(|expected| expected.ct_eq(code).into())
}

/// Returns the number of hours since 1970, in decimal, by this machine's
/// clock.
pub(super) fn hour() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 3600)
        .to_string()
}

/// Returns the secret that `secret` and the public key `public` share. It
/// fails for a public key that leads to the same secret whatever the other
/// is.
pub(super) fn agree(secret: &[u8; 32], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let secret = agreement::PrivateKey::from_private_key(&agreement::X25519, secret)
        .map_err(|_| not_obfs4())?;
    let public = agreement::UnparsedPublicKey::new(&agreement::X25519, public);
    agreement::agree(&secret, public, not_obfs4(), |shared| {
        let mut kept = Zeroizing::new([0; 32]);
        if shared.len() != kept.len() {
            return Err(not_obfs4());
        }
        kept.copy_from_slice(shared);
        Ok(kept)
    })
}

/// Returns the keys of the frames, and the proof that the bridge derived
/// the same: from the secret shared with the bridge's key for this
/// connection and the one shared with its identity key, then the public
/// keys of the client and of the bridge.
pub(super) fn derive(
    shared: &[Zeroizing<[u8; 32]>; 2],
    identity: &Identity,
    client: &[u8; 32],
    bridge: &[u8; 32],
) -> Result<(Material, [u8; 32])> {
    let tagged = |end: &str| [PROTOCOL, end.as_bytes()].concat();
    let hash = |end: &str, parts: &[&[u8]]| {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &tagged(end));
        let mut context = hmac::Context::with_key(&key);
        for part in parts {
            context.update(part);
        }
        let mut hash = Zeroizing::new([0; 32]);
        for (byte, made) in hash.iter_mut().zip(context.sign().as_ref()) {
            *byte = *made;
        }
        hash
    };
    let context = [
        &identity.key[..],
        &identity.key,
        client,
        bridge,
        PROTOCOL,
        &identity.node,
    ]
    .concat();
    let [first, second] = shared;
    let secrets: [&[u8]; 3] = [first.as_slice(), second.as_slice(), &context];
    let seed = hash(":key_extract", &secrets);
    let verify = hash(":key_verify", &secrets);
    let proof = hash(":mac", &[verify.as_slice(), &context, b"Server"]);
    let mut material = Material {
        to_bridge: Zeroizing::new([0; frame::MATERIAL]),
        from_bridge: Zeroizing::new([0; frame::MATERIAL]),
    };
    let mut both = Zeroizing::new([0; BOTH]);
    let info = tagged(":key_expand");
    hkdf::Salt::new(hkdf::HKDF_SHA256, &tagged(":key_extract"))
        .extract(seed.as_slice())
        .expand(&[&info], Both)
        .and_then(|keys| keys.fill(both.as_mut_slice()))
        .map_err(|_| std::io::Error::other("the keys could not be derived"))?;
    // The specification has the two the other way round. This is the order
    // lyrebird and obfs4proxy use.
    let (to, from) = both.split_at(frame::MATERIAL);
    material.from_bridge.copy_from_slice(from);
    material.to_bridge.copy_from_slice(to);
    Ok((material, *proof))
}

/// The length of the keys of both directions.
const BOTH: usize = 2 * frame::MATERIAL;

struct Both;

impl hkdf::KeyType for Both {
    fn len(&self) -> usize {
        BOTH
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "tests build their inputs by index, and fail on a fault"
)]
mod tests {
    use super::super::vectors;
    use super::*;

    fn asked() -> (Asked, Vec<u8>) {
        let identity = Identity {
            node: vectors::array(vectors::NODE),
            key: vectors::array(vectors::IDENTITY),
        };
        let representative: [u8; 32] = vectors::array(vectors::REPRESENTATIVE);
        let keys = Keys {
            secret: Zeroizing::new(vectors::array(vectors::SECRET)),
            public: keys::public_from(&representative),
            representative,
        };
        let request = vectors::bytes(vectors::REQUEST);
        Asked::with(identity, keys, vectors::HOUR.to_owned(), &request[32..117])
    }

    #[test]
    fn the_request_and_the_keys_are_those_of_lyrebird() {
        let (mut asked, request) = asked();
        assert_eq!(request, vectors::bytes(vectors::REQUEST));
        let mut answer = vectors::bytes(vectors::ANSWER);
        let whole = answer.len();
        answer.extend([1, 2, 3]);
        let (length, material) = asked.answered(&answer).unwrap().unwrap();
        assert_eq!(length, whole);
        let made = [&material.to_bridge[..], &material.from_bridge[..]].concat();
        assert_eq!(made, vectors::bytes(vectors::MATERIAL));
    }

    #[test]
    fn an_answer_is_read_however_it_is_cut() {
        let answer = vectors::bytes(vectors::ANSWER);
        let (mut asked, _) = asked();
        for length in 0..answer.len() {
            assert!(
                asked.answered(&answer[..length]).unwrap().is_none(),
                "{length}"
            );
        }
        assert!(asked.answered(&answer).unwrap().is_some());
    }

    /// A changed bit anywhere is never accepted. In the padding or after
    /// it, the code fails; in the key, the mark is never found.
    #[test]
    fn a_changed_answer_is_refused() {
        let answer = vectors::bytes(vectors::ANSWER);
        for place in 0..answer.len() {
            let mut changed = answer.clone();
            changed[place] ^= 0x10;
            let read = asked().0.answered(&changed);
            assert!(!matches!(read, Ok(Some(_))), "{place}");
        }
    }

    #[test]
    fn an_answer_without_a_mark_is_refused_at_its_limit() {
        let mut asked = asked().0;
        assert!(asked.answered(&[7; LONGEST - 1]).unwrap().is_none());
        assert!(asked.answered(&[7; LONGEST]).is_err());
    }

    #[test]
    fn a_key_that_shares_the_same_secret_with_all_is_refused() {
        assert!(agree(&[9; 32], &[0; 32]).is_err());
        let mut one = [0; 32];
        one[0] = 1;
        assert!(agree(&[9; 32], &one).is_err());
    }

    #[test]
    fn a_request_is_within_its_limits() {
        for _ in 0..50 {
            let identity = Identity {
                node: [1; 20],
                key: [2; 32],
            };
            let (_, request) = Asked::new(identity, Keys::generate().unwrap()).unwrap();
            assert!((149..=LONGEST).contains(&request.len()));
        }
    }
}

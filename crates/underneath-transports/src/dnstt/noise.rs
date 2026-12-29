//! `Noise_NK_25519_ChaChaPoly_BLAKE2s`, the side that begins.
//!
//! It follows the Noise Protocol Framework, revision 34, for this one pattern:
//! the client knows the server's key, and the server learns nothing of who
//! the client is.

use std::io::{Error, ErrorKind, Result};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use blake2::{Blake2s256, Digest as _};
use zeroize::Zeroizing;

/// The name of the protocol. It is longer than a hash, so its hash stands for
/// it.
const NAME: &[u8] = b"Noise_NK_25519_ChaChaPoly_BLAKE2s";

/// How much longer an encrypted message is.
const TAG: usize = 16;

type Secret = Zeroizing<[u8; 32]>;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// HMAC with BLAKE2s, whose blocks have 64 bytes.
fn authenticated(key: &[u8; 32], parts: &[&[u8]]) -> Secret {
    let mut inner = Zeroizing::new([0x36; 64]);
    let mut outer = Zeroizing::new([0x5c; 64]);
    for ((inner, outer), key) in inner.iter_mut().zip(outer.iter_mut()).zip(key) {
        *inner ^= key;
        *outer ^= key;
    }
    let mut hashed = Blake2s256::new();
    hashed.update(*inner);
    for part in parts {
        hashed.update(part);
    }
    let inside = Zeroizing::new(<[u8; 32]>::from(hashed.finalize()));
    Zeroizing::new(hash(&[&*outer, &*inside]))
}

/// Derives two keys of `chaining` and `input`, the protocol's HKDF.
fn derived(chaining: &Secret, input: &[u8]) -> (Secret, Secret) {
    let extracted = authenticated(chaining, &[input]);
    let first = authenticated(&extracted, &[&[1]]);
    let second = authenticated(&extracted, &[&*first, &[2]]);
    (first, second)
}

/// One direction, with the number of the next message.
pub(super) struct Cipher {
    key: LessSafeKey,
    next: u64,
}

impl Cipher {
    fn new(key: &Secret) -> Result<Self> {
        let key = UnboundKey::new(&CHACHA20_POLY1305, &**key).map_err(Error::other)?;
        Ok(Self {
            key: LessSafeKey::new(key),
            next: 0,
        })
    }

    fn nonce(&mut self) -> Result<Nonce> {
        let mut nonce = [0; 12];
        let (_, number) = nonce.split_at_mut(4);
        number.copy_from_slice(&self.next.to_le_bytes());
        // The protocol keeps the last number for itself.
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| Error::other("the tunnel has carried all it can"))?;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    /// Returns `data` encrypted, bound to `with`.
    pub(super) fn seal(&mut self, with: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce()?;
        let mut sealed = data.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(with), &mut sealed)
            .map_err(Error::other)?;
        Ok(sealed)
    }

    /// Decrypts `sealed`, which has to be the next message.
    pub(super) fn open(&mut self, with: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce()?;
        let mut opened = sealed.to_vec();
        let length = self
            .key
            .open_in_place(nonce, Aad::from(with), &mut opened)
            .map_err(|_| {
                Error::new(
                    ErrorKind::InvalidData,
                    "a message of the tunnel's server was changed on the way, or is not from it",
                )
            })?
            .len();
        opened.truncate(length);
        Ok(opened)
    }
}

/// A handshake whose first message was sent.
pub(super) struct Handshake {
    ours: PrivateKey,
    hash: [u8; 32],
    chaining: Secret,
}

impl Handshake {
    /// Begins one with the server whose key is `server`. Returns it with the
    /// message to send.
    pub(super) fn begin(server: &[u8; 32]) -> Result<(Self, Vec<u8>)> {
        let ours = PrivateKey::generate(&X25519).map_err(Error::other)?;
        Self::begin_with(ours, b"dnstt 2020-04-13", server, &[])
    }

    fn begin_with(
        ours: PrivateKey,
        prologue: &[u8],
        server: &[u8; 32],
        data: &[u8],
    ) -> Result<(Self, Vec<u8>)> {
        let public = ours.compute_public_key().map_err(Error::other)?;
        let chaining = Zeroizing::new(hash(&[NAME]));
        let so_far = hash(&[&*chaining, prologue]);
        let so_far = hash(&[&so_far, server]);
        let so_far = hash(&[&so_far, public.as_ref()]);
        let (chaining, key) = mixed(&chaining, &ours, server)?;
        let sealed = Cipher::new(&key)?.seal(&so_far, data)?;
        let handshake = Self {
            ours,
            hash: hash(&[&so_far, &sealed]),
            chaining,
        };
        Ok((handshake, [public.as_ref(), &sealed].concat()))
    }

    /// Reads the server's `answer`, and returns the ciphers to send and to
    /// receive with.
    ///
    /// # Errors
    ///
    /// Fails if the answer is not one of the server with the key.
    pub(super) fn end(self, answer: &[u8]) -> Result<(Cipher, Cipher)> {
        let (ciphers, _, data) = self.end_with(answer)?;
        if data.is_empty() {
            Ok(ciphers)
        } else {
            Err(another())
        }
    }

    #[expect(clippy::type_complexity, reason = "the parts are taken apart at once")]
    fn end_with(self, answer: &[u8]) -> Result<((Cipher, Cipher), [u8; 32], Vec<u8>)> {
        let (theirs, sealed) = answer.split_first_chunk::<32>().ok_or_else(another)?;
        if sealed.len() < TAG {
            return Err(another());
        }
        let so_far = hash(&[&self.hash, theirs]);
        let (chaining, key) = mixed(&self.chaining, &self.ours, theirs)?;
        let data = Cipher::new(&key)?
            .open(&so_far, sealed)
            .map_err(|_| another())?;
        let (send, receive) = derived(&chaining, &[]);
        Ok((
            (Cipher::new(&send)?, Cipher::new(&receive)?),
            hash(&[&so_far, sealed]),
            data,
        ))
    }
}

/// Derives the next keys from what `ours` and `theirs` agree on.
fn mixed(chaining: &Secret, ours: &PrivateKey, theirs: &[u8; 32]) -> Result<(Secret, Secret)> {
    agree(
        ours,
        UnparsedPublicKey::new(&X25519, theirs),
        another(),
        |agreed| Ok(derived(chaining, agreed)),
    )
}

fn another() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "the tunnel's server is not the one with the pubkey of the bridge's line",
    )
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The server's side of a handshake, for the tests of the tunnel. Returns
    /// the ciphers to send and to receive with, and the answer.
    pub(in crate::dnstt) fn answer(
        key: &PrivateKey,
        first: &[u8],
    ) -> Option<((Cipher, Cipher), Vec<u8>)> {
        let public = key.compute_public_key().unwrap();
        let (theirs, sealed) = first.split_first_chunk::<32>()?;
        let chaining = Zeroizing::new(hash(&[NAME]));
        let so_far = hash(&[&*chaining, b"dnstt 2020-04-13"]);
        let so_far = hash(&[&so_far, public.as_ref()]);
        let so_far = hash(&[&so_far, theirs]);
        let (chaining, secret) = mixed(&chaining, key, theirs).ok()?;
        Cipher::new(&secret).unwrap().open(&so_far, sealed).ok()?;
        let so_far = hash(&[&so_far, sealed]);
        let ours = PrivateKey::generate(&X25519).unwrap();
        let public = ours.compute_public_key().unwrap();
        let so_far = hash(&[&so_far, public.as_ref()]);
        let (chaining, secret) = mixed(&chaining, &ours, theirs).ok()?;
        let sealed = Cipher::new(&secret).unwrap().seal(&so_far, &[]).unwrap();
        let (receive, send) = derived(&chaining, &[]);
        Some((
            (Cipher::new(&send).unwrap(), Cipher::new(&receive).unwrap()),
            [public.as_ref(), &sealed].concat(),
        ))
    }

    fn bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap())
            .collect()
    }

    /// A vector: the prologue, the keys, the hash of the handshake if it is
    /// given, and each message, plain and encrypted, from either side in turn.
    struct Vector {
        prologue: &'static str,
        ours: &'static str,
        server: &'static str,
        hash: Option<&'static str>,
        messages: &'static [(&'static str, &'static str)],
    }

    /// The published vectors for this protocol: one of cacophony's, and one
    /// of snow's.
    const VECTORS: [Vector; 2] = [
        Vector {
            prologue: "4a6f686e2047616c74",
            ours: "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a",
            server: "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62",
            hash: Some("d7244d974066aae2376f7ba5534f60a6e4e82cd7c9751e226cae3928e6b49f14"),
            messages: &[
                (
                    "4c756477696720766f6e204d69736573",
                    "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c794454ae7612d1\
                     724af42adb130160a9a94e67b5b169b4e00c189f6467cd17eb7cad",
                ),
                (
                    "4d757272617920526f746862617264",
                    "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843986a5c9293\
                     37e337ac8b4a074af12ab9f76318a5f18c8b599a443af07383ce",
                ),
                (
                    "462e20412e20486179656b",
                    "550027c7a5d450017bcb5e12b8253b1c53fd2213aeda84891d5f95",
                ),
                (
                    "4361726c204d656e676572",
                    "dfbce0c38210ccee35e830aca9dd8b8b3997b933e75bfc8864b759",
                ),
                (
                    "4a65616e2d426170746973746520536179",
                    "4c487a88330c7c65e44d430addf3d92d2a15b081a2892b96693e00b68aec0adac2",
                ),
                (
                    "457567656e2042f6686d20766f6e2042617765726b",
                    "471cb9f8252d8ae7b25c93f4b4aebdbf25e5baa23f14bc743559e3ef7fd065e69cfaef55ee",
                ),
            ],
        },
        Vector {
            prologue: "5468657265206973206e6f20726967687420616e642077726f6e672e20546865726527\
                       73206f6e6c792066756e20616e6420626f72696e672e",
            ours: "431bdd0670c8abc40055175ec073c6f12a51e603140dd7df1fad8577b22f9810",
            server: "f4a122c068c5892f37d7cbd6297ab6056f6e5fdf9b127352773b36d1de03ba29",
            hash: None,
            messages: &[
                (
                    "5f7b88ef8212931387fecd2baecbc62c5dccc7393d48db361c05fc27154a4e4f",
                    "9cf0dc505da507f1816091968e880a5f2ec0ace67c35e514650bab61b3a0395b892accecb9\
                     548428376a96ee3879260cd4ba4b1052066de08b4958b2926a5af21eea232d1ff9368f0706\
                     4ef21029baf6",
                ),
                (
                    "a97772d8270843d5ed0713bf16dd7f95da7c204c88662163c355b99e15255cb9",
                    "2718fa6e34cc1fc3f8ae561fe68fc42475a8aeaa58f780113f1ca4a6d79703181ea637892b\
                     0f01d43eab757eda26cd5ac1fbcd2cf41809b8f4cae3e821e78f627888e457e75bae2cb9d6\
                     cc47aacb575e",
                ),
                (
                    "480533a221b0582260b4f24fe490d5c433b6fe703e925c55dc7d222f87fe3f1d",
                    "672f812f831657548888d57637ae0d8d9e8ae169763eb8ab08a81ba5868a4e0f95827e04e2\
                     00d08e55c31909ef3171f8",
                ),
                (
                    "ef06fccf22ea1bcf74ed18e24dea0651f9d8fb1defb182ddc685a6d5ac5f92c6",
                    "2c2c797327d4b95ce86c9d63ebb4a76d7cdae26a29b01fa301393900850b69de52e06bfe0b\
                     6452bd6dbeedb9ef606206",
                ),
            ],
        },
    ];

    #[test]
    fn the_published_vectors_are_met() {
        for vector in VECTORS {
            let ours = PrivateKey::from_private_key(&X25519, &bytes(vector.ours)).unwrap();
            let server = bytes(vector.server).try_into().unwrap();
            let [(first, sent), (second, answer), rest @ ..] = vector.messages else {
                panic!("a vector without a handshake");
            };
            let (handshake, message) =
                Handshake::begin_with(ours, &bytes(vector.prologue), &server, &bytes(first))
                    .unwrap();
            assert_eq!(message, bytes(sent));
            let ((mut send, mut receive), hash, data) = handshake.end_with(&bytes(answer)).unwrap();
            assert_eq!(data, bytes(second));
            if let Some(expected) = vector.hash {
                assert_eq!(hash.to_vec(), bytes(expected));
            }
            for (place, (plain, sealed)) in rest.iter().enumerate() {
                if place % 2 == 0 {
                    assert_eq!(send.seal(&[], &bytes(plain)).unwrap(), bytes(sealed));
                } else {
                    assert_eq!(receive.open(&[], &bytes(sealed)).unwrap(), bytes(plain));
                }
            }
        }
    }

    #[test]
    fn only_the_server_with_the_key_can_answer() {
        let [key, other] = [(); 2].map(|()| PrivateKey::generate(&X25519).unwrap());
        let public: [u8; 32] = key
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let (_, first) = Handshake::begin(&public).unwrap();
        assert!(answer(&other, &first).is_none());
        let begun = || Handshake::begin(&public).unwrap();
        let (handshake, first) = begun();
        let (_, right) = answer(&key, &first).unwrap();
        assert!(handshake.end(&right).is_ok());
        // Changed in any place, cut short, longer, or of another handshake.
        for place in 0..right.len() {
            let (handshake, first) = begun();
            let (_, mut wrong) = answer(&key, &first).unwrap();
            *wrong.get_mut(place).unwrap() ^= 1;
            let failed = handshake.end(&wrong).err().unwrap();
            assert_eq!(failed.kind(), ErrorKind::InvalidData);
            let (handshake, first) = begun();
            let (_, whole) = answer(&key, &first).unwrap();
            assert!(handshake.end(whole.get(..place).unwrap()).is_err());
        }
        assert!(begun().0.end(&right).is_err());
        assert!(begun().0.end(&[0; 48]).is_err());
        // A key whose agreement is always zero.
        assert!(Handshake::begin(&[0; 32]).is_err());
    }
}

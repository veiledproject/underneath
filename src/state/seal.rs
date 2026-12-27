//! The contents of the state file: the kept files, packed, compressed and
//! sealed with a key for the time slot the file was written in. Nothing in
//! the file is in the clear: no name, version, length or date.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

/// What the key is derived for, so no other use of the same inputs yields
/// the same key.
const SALT: &[u8] = b"underneath tor state, format 1";

/// The start of the sealed contents, which only the right key reveals.
const MAGIC: &[u8] = b"underneath-state-1\0";

/// The contents are padded to a multiple of this, so the file's size
/// reveals little about what it holds.
const PADDING: usize = 64 * 1024;

/// The maximum size of the packed files, sealed or opened, so a file this
/// crate did not write cannot exhaust memory. It is four times the space
/// the working folder asks for when it is in memory, for all of Arti's
/// files, of which the kept files are a part.
const MAX_UNPACKED: u64 = 128 * 1024 * 1024;

/// The maximum number of files the state may hold, sealed or opened.
pub(crate) const MAX_FILES: usize = 64;

/// One file kept in the state: its kind, its name within that kind, and its
/// bytes, which may be a key's.
#[cfg_attr(test, derive(Clone, PartialEq, Eq))]
pub(crate) struct Kept {
    pub(crate) kind: Kind,
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
}

impl std::fmt::Debug for Kept {
    /// Shows the file's length and none of its bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kept")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("length", &self.data.len())
            .finish()
    }
}

/// The kind of a kept file, which decides where it is restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Arti's directory database.
    Directory,
    /// A consensus document Arti keeps beside the database.
    Document,
    /// Arti's guard set.
    Guards,
    /// Arti's vanguard sets.
    Vanguards,
    /// The expanded secret key of an onion address, under the name the
    /// application keeps it by.
    OnionKey,
    /// The way to the Tor network that worked last.
    Way,
    /// The bridges the Tor Project gave, and when.
    Given,
}

impl Kind {
    fn byte(self) -> u8 {
        match self {
            Self::Directory => 1,
            Self::Document => 2,
            Self::Guards => 3,
            Self::Vanguards => 4,
            Self::OnionKey => 5,
            Self::Way => 6,
            Self::Given => 7,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Directory,
            2 => Self::Document,
            3 => Self::Guards,
            4 => Self::Vanguards,
            5 => Self::OnionKey,
            6 => Self::Way,
            7 => Self::Given,
            _ => return None,
        })
    }
}

/// The inputs to the key, apart from the time: who and where, which stay
/// the same from run to run. HKDF hashes them, whatever their length, into
/// the key.
///
/// They may hold a secret the application gives, so they are cleared from
/// memory when dropped.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Identity(Vec<u8>);

impl Identity {
    /// Returns the identity made of `parts`, such as the user's name and
    /// the machine's identifier.
    ///
    /// The buffer is allocated at its full size first, so it never grows
    /// and leaves a copy of a part behind in memory it no longer owns.
    pub(crate) fn new(parts: &[&[u8]]) -> Self {
        let length = parts.iter().map(|part| 8 + part.len()).sum();
        let mut bytes = Vec::with_capacity(length);
        for part in parts {
            bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
            bytes.extend_from_slice(part);
        }
        Self(bytes)
    }

    /// Returns the key for the time slot `slot`.
    fn key(&self, slot: u64) -> Option<LessSafeKey> {
        let slot = slot.to_be_bytes();
        let info = [&slot[..]];
        let secret = Salt::new(HKDF_SHA256, SALT).extract(&self.0);
        let okm = secret.expand(&info, &CHACHA20_POLY1305).ok()?;
        Some(LessSafeKey::new(UnboundKey::from(okm)))
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Packs, compresses and seals `files` with the key for `slot`.
///
/// Returns `None` if they are more files, or come to more bytes, than
/// [`open`] accepts, or cannot be sealed: what would not open again is never
/// written.
///
/// What is packed may contain keys. Each buffer used here is allocated at
/// its full size before anything is put in it, so none grows and leaves
/// its contents behind in a reallocated buffer, and each is cleared once
/// done with, as is the compressor's working memory.
pub(crate) fn seal(files: &[Kept], identity: &Identity, slot: u64) -> Option<Vec<u8>> {
    if files.len() > MAX_FILES {
        return None;
    }
    let mut length = 1_usize;
    for file in files {
        length = length
            .checked_add(1 + 2 + 8)?
            .checked_add(file.name.len())?
            .checked_add(file.data.len())?;
    }
    if u64::try_from(length).ok()? > MAX_UNPACKED {
        return None;
    }
    let mut packed = Vec::with_capacity(length);
    for file in files {
        packed.push(file.kind.byte());
        packed.extend_from_slice(&u16::try_from(file.name.len()).ok()?.to_be_bytes());
        packed.extend_from_slice(file.name.as_bytes());
        packed.extend_from_slice(&(file.data.len() as u64).to_be_bytes());
        packed.extend_from_slice(&file.data);
    }
    // The end of the files.
    packed.push(0);
    // Deflate makes incompressible data slightly longer, never by as much
    // as an eighth.
    let room = length + length / 8 + 1024;
    let mut compressed = Vec::with_capacity(room);
    super::deflate::deflate(&packed, &mut compressed);
    crate::onion::clear(&mut packed);

    let tag = CHACHA20_POLY1305.tag_len();
    let filled = MAGIC.len() + 8 + compressed.len();
    let total = (filled + tag + NONCE_LEN).div_ceil(PADDING) * PADDING - tag - NONCE_LEN;
    // Room for the tag as well, which sealing adds.
    let mut plain = Vec::with_capacity(total + tag);
    plain.extend_from_slice(MAGIC);
    plain.extend_from_slice(&(compressed.len() as u64).to_be_bytes());
    plain.extend_from_slice(&compressed);
    crate::onion::clear(&mut compressed);
    plain.resize(total, 0);

    let mut nonce = [0; NONCE_LEN];
    let sealing = SystemRandom::new()
        .fill(&mut nonce)
        .ok()
        .and_then(|()| identity.key(slot))
        .and_then(|key| {
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut plain,
            )
            .ok()
        });
    if sealing.is_none() {
        crate::onion::clear(&mut plain);
        return None;
    }
    let mut sealed = Vec::with_capacity(NONCE_LEN + plain.len());
    sealed.extend_from_slice(&nonce);
    sealed.append(&mut plain);
    Some(sealed)
}

/// Opens `sealed` with the key of the first of `slots` that fits, and
/// unpacks the files.
///
/// Returns `None` if no key opens it, or what it holds is not what this
/// crate writes.
pub(crate) fn open(
    sealed: &[u8],
    identity: &Identity,
    slots: impl IntoIterator<Item = u64>,
) -> Option<Vec<Kept>> {
    if sealed.len() < NONCE_LEN {
        return None;
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
    let mut plain = slots.into_iter().find_map(|slot| {
        let mut body = body.to_vec();
        let key = identity.key(slot)?;
        let length = key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut body)
            .ok()?
            .len();
        body.truncate(length);
        Some(body)
    })?;
    let files = unsealed(&plain);
    // The sealed contents may contain keys. Only the unpacked files are
    // left of them, which their holder clears.
    crate::onion::clear(&mut plain);
    files
}

/// Returns the files in `plain`, the opened sealed contents.
fn unsealed(plain: &[u8]) -> Option<Vec<Kept>> {
    let rest = plain.strip_prefix(MAGIC)?;
    let (length, rest) = rest.split_at_checked(8)?;
    let length = usize::try_from(u64::from_be_bytes(length.try_into().ok()?)).ok()?;
    let compressed = rest.get(..length)?;
    // Unpacked twice: first to learn the files' length, so the buffer they
    // are then unpacked into is allocated at that size and never grows and
    // leaves a key behind.
    let limit = usize::try_from(MAX_UNPACKED).ok()?;
    let mut packed = vec![0; super::deflate::inflated_length(compressed, limit).ok()?];
    let whole = super::deflate::inflate_into(compressed, &mut packed).is_ok();
    let files = if whole { unpack(&packed) } else { None };
    crate::onion::clear(&mut packed);
    files
}

/// Returns the files in `packed`, which must end where its end mark says.
/// If it does not, nothing unpacked from it is left behind uncleared.
fn unpack(packed: &[u8]) -> Option<Vec<Kept>> {
    let mut files = Vec::new();
    if unpack_into(packed, &mut files).is_some() {
        return Some(files);
    }
    for file in &mut files {
        crate::onion::clear(&mut file.data);
    }
    None
}

/// Unpacks the files in `packed` into `files`.
fn unpack_into(mut packed: &[u8], files: &mut Vec<Kept>) -> Option<()> {
    loop {
        let (&kind, rest) = packed.split_first()?;
        if kind == 0 {
            return rest.is_empty().then_some(());
        }
        let kind = Kind::from_byte(kind)?;
        let (name_length, rest) = rest.split_at_checked(2)?;
        let name_length = usize::from(u16::from_be_bytes(name_length.try_into().ok()?));
        let (name, rest) = rest.split_at_checked(name_length)?;
        let name = std::str::from_utf8(name).ok()?.to_owned();
        let (length, rest) = rest.split_at_checked(8)?;
        let length = usize::try_from(u64::from_be_bytes(length.try_into().ok()?)).ok()?;
        let (data, rest) = rest.split_at_checked(length)?;
        if files.len() == MAX_FILES {
            return None;
        }
        files.push(Kept {
            kind,
            name,
            data: data.to_vec(),
        });
        packed = rest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> Vec<Kept> {
        vec![
            Kept {
                kind: Kind::Directory,
                name: String::new(),
                data: vec![7; 300_000],
            },
            Kept {
                kind: Kind::Document,
                name: "con_microdesc_sha3-256-ab".into(),
                data: b"network-status-version 3".to_vec(),
            },
            Kept {
                kind: Kind::Guards,
                name: String::new(),
                data: b"{}".to_vec(),
            },
        ]
    }

    #[test]
    fn what_is_sealed_opens_with_its_slot_and_none_other() {
        let identity = Identity::new(&[b"user", b"machine"]);
        let sealed = seal(&files(), &identity, 100).unwrap();
        assert_eq!(sealed.len() % PADDING, 0);
        assert!(!sealed.windows(MAGIC.len()).any(|window| window == MAGIC));
        assert_eq!(open(&sealed, &identity, 100..101).unwrap(), files());
        assert_eq!(open(&sealed, &identity, (96..=100).rev()).unwrap(), files());
        assert_eq!(open(&sealed, &identity, 101..106), None);
        let other = Identity::new(&[b"user", b"other machine"]);
        assert_eq!(open(&sealed, &other, 100..101), None);
        // The same files sealed twice look nothing alike.
        let again = seal(&files(), &identity, 100).unwrap();
        assert_ne!(sealed[..64], again[..64]);
    }

    #[test]
    fn a_file_changed_anywhere_does_not_open() {
        let identity = Identity::new(&[b"user"]);
        let mut sealed = seal(&files(), &identity, 1).unwrap();
        let middle = sealed.len() / 2;
        sealed[middle] ^= 1;
        assert_eq!(open(&sealed, &identity, 1..2), None);
        assert_eq!(open(&sealed[..10], &identity, 1..2), None);
        assert_eq!(open(&[], &identity, 1..2), None);
    }

    #[test]
    fn a_kept_file_shows_none_of_its_bytes() {
        let key = Kept {
            kind: Kind::OnionKey,
            name: "web".into(),
            data: vec![0xab; 64],
        };
        let shown = format!("{key:?}");
        assert_eq!(shown, "Kept { kind: OnionKey, name: \"web\", length: 64 }");
    }

    #[test]
    fn more_files_than_are_opened_again_are_not_sealed() {
        let identity = Identity::new(&[b"user"]);
        let key = |at: usize| Kept {
            kind: Kind::OnionKey,
            name: format!("key-{at}"),
            data: vec![1; 64],
        };
        let most: Vec<Kept> = (0..MAX_FILES).map(key).collect();
        let sealed = seal(&most, &identity, 1).unwrap();
        assert_eq!(open(&sealed, &identity, 1..2).unwrap().len(), MAX_FILES);
        let one_more: Vec<Kept> = (0..=MAX_FILES).map(key).collect();
        assert!(seal(&one_more, &identity, 1).is_none());
    }

    #[test]
    fn more_than_is_opened_again_is_not_sealed() {
        let identity = Identity::new(&[b"user"]);
        // Each record has eleven bytes of its own, and the end mark one.
        // The memory is allocated but never written; the refusal reads none
        // of it.
        let over = vec![Kept {
            kind: Kind::Directory,
            name: String::new(),
            data: vec![0; usize::try_from(MAX_UNPACKED).unwrap() - 11],
        }];
        assert!(seal(&over, &identity, 1).is_none());
    }

    #[test]
    fn packed_files_must_be_what_this_crate_writes() {
        assert_eq!(unpack(&[0]), Some(Vec::new()));
        assert_eq!(unpack(&[0, 0]), None);
        assert_eq!(unpack(&[9, 0, 0]), None);
        assert_eq!(unpack(&[1, 0]), None);
    }

    #[test]
    fn nothing_kept_panics_as_it_is_opened() {
        let identity = Identity::new(&[b"user", b"machine"]);
        let small = vec![
            Kept {
                kind: Kind::Document,
                name: "con_microdesc_sha3-256-ab".into(),
                data: b"network-status-version 3".to_vec(),
            },
            Kept {
                kind: Kind::Guards,
                name: String::new(),
                data: b"{}".to_vec(),
            },
        ];
        let sealed = seal(&small, &identity, 100).unwrap();
        assert_eq!(open(&sealed, &identity, 100..101).unwrap(), small);
        crate::mangle::never_panics_slowly(&sealed, &mut |sealed| {
            let _ = open(sealed, &identity, 100..101);
        });
        // What the seal would hold if opened: the packed files.
        let mut packed = Vec::new();
        for file in &small {
            packed.push(match file.kind {
                Kind::Document => 2,
                _ => 3,
            });
            packed.extend_from_slice(&u16::try_from(file.name.len()).unwrap().to_be_bytes());
            packed.extend_from_slice(file.name.as_bytes());
            packed.extend_from_slice(&(file.data.len() as u64).to_be_bytes());
            packed.extend_from_slice(&file.data);
        }
        packed.push(0);
        crate::mangle::never_panics(&packed, &mut |packed| {
            let _ = unpack(packed);
        });
    }

    #[test]
    fn a_state_sealed_and_compressed_by_other_libraries_opens() {
        // Sealed from `files()` for this identity and slot with `ring`'s
        // ChaCha20-Poly1305 and HKDF, and the files compressed by `flate2`
        // at its fastest level. A state sealed by any correct implementation
        // of the format opens.
        let sealed = include_bytes!("../../tests/fixtures/sealed-state.bin");
        let identity = Identity::new(&[b"user", b"machine"]);
        assert_eq!(open(sealed, &identity, 100..101).unwrap(), files());
    }
}

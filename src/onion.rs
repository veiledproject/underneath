//! Onion services: their addresses, checked offline, the keys and defences
//! of the addresses an application listens on ([`OnionKey`], [`Defences`]),
//! and the keys of their clients.
//!
//! Client keys are for services that require client authorization, whose
//! descriptor, which says how to reach them, is encrypted for the clients
//! they name. A key can come from where Tor keeps one (a file in a
//! `ClientOnionAuthDir`, or a whole such folder) or from the application's
//! memory, as text or as its parts.

use std::path::{Path, PathBuf};

use crate::arti::is_onion_address;
pub use crate::private::NotPrivate;
use crate::private::{Expect, Unfit};

/// The suffix of the files in a folder that are keys, as C Tor reads its
/// `ClientOnionAuthDir`.
const KEY_ENDING: &str = ".auth_private";

/// The maximum read from a file holding one client's key, private or
/// public: each is a single line of at most about 130 bytes.
const LONGEST_KEY_FILE: usize = 4096;

/// The maximum number of files and folders a folder of keys may hold: far
/// more than any onion service has clients, and few enough to list and
/// sort.
const MOST_KEY_FILES: usize = 16 * 1024;

/// The longest text a key is parsed from, in bytes: far more than the
/// longest form, an address and a key with their labels and whitespace.
const LONGEST_KEY_TEXT: usize = 512;

/// The most clients read from one call that gives an address's clients,
/// repeats included, so an endless supply of the same client cannot keep
/// the call running.
pub(crate) const MOST_GIVEN_CLIENTS: usize = 8 * MAX_CLIENTS;

/// The most clients one onion address can admit.
///
/// The address's descriptor holds a copy of what it tells its clients for
/// each client it admits, and the Tor network accepts a descriptor of at
/// most 50,000 bytes. With the most introduction points an address can
/// have, 160 clients fit.
pub const MAX_CLIENTS: usize = 160;

/// The private key of a client of one onion service.
///
/// Tor uses it to read that service's descriptor, and for no other
/// service. It is held in memory only and never shown, not even by
/// [`Debug`]. Its contents are overwritten when it is dropped, as far as a
/// program can see to it: a copy the compiler left behind where the key was
/// moved from is out of reach.
#[derive(Clone)]
pub struct ClientKey {
    /// The service's address: its 56 characters in lower case, with
    /// `.onion`.
    address: String,
    pub(crate) secret: [u8; 32],
}

/// What is wrong with a key's text or bytes, described without revealing
/// any of it.
///
/// [`ClientKey::from_bytes`], [`ClientKey::parse`] and
/// [`ClientKey::generate`] return it for a client's private key,
/// [`ClientPublicKey::parse`] for a client's public key, and
/// [`OnionKey::from_seed`], [`OnionKey::from_expanded`] and
/// [`OnionKey::generate`] for the key of an onion address, and
/// [`address_of_public_key`] and [`OnionAddr::from_public_key`] for its
/// public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyError {
    /// It is not text.
    NotText,
    /// It does not have the number of parts its form has.
    PartCount,
    /// The address is not a valid onion address.
    Address,
    /// Its second part is not `descriptor`.
    NotDescriptor,
    /// Its third part is not `x25519`.
    NotX25519,
    /// The key is not 32 bytes in base32.
    KeyBytes,
    /// It is not an onion address's key in the form C Tor writes one.
    NotAddressKey,
    /// The system provides no random bytes to generate a key from.
    NoRandom,
    /// The bytes are not the public key of an onion address: not a point on
    /// the curve, or the point that anyone can sign for.
    NotPublicKey,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotText => "it is not text",
            Self::PartCount => "it does not have the parts of its form",
            Self::Address => "the address is not a valid onion address",
            Self::NotDescriptor => "its second part is not descriptor",
            Self::NotX25519 => "its third part is not x25519",
            Self::KeyBytes => "the key is not 32 bytes in base32",
            Self::NotAddressKey => "it is not the key of an onion address, as C Tor writes one",
            Self::NoRandom => "the system provides no random bytes",
            Self::NotPublicKey => "it is not the public key of an onion address",
        })
    }
}

impl std::error::Error for KeyError {}

impl From<KeyError> for std::io::Error {
    /// Converts the error into an I/O error, which keeps it as its source:
    /// `io::ErrorKind::Other` where the system gave no random bytes, and
    /// `io::ErrorKind::InvalidData` for anything that is not a key.
    fn from(error: KeyError) -> Self {
        let kind = match error {
            KeyError::NoRandom => std::io::ErrorKind::Other,
            _ => std::io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// The error returned when a key cannot be read from a file or folder. It
/// names the file or folder, and reveals nothing it holds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyFileError {
    /// The file or folder at `path` does not belong to the user alone.
    #[non_exhaustive]
    NotPrivate {
        /// The file or folder.
        path: PathBuf,
        /// Why it is not private.
        why: NotPrivate,
    },
    /// The file or folder at `path` could not be read.
    #[non_exhaustive]
    Unreadable {
        /// The file or folder.
        path: PathBuf,
        /// Why, as the system's error kind: for example
        /// `io::ErrorKind::NotFound` for a file or folder that does not
        /// exist, on every system and from every reader, or
        /// `io::ErrorKind::InvalidData` for a file longer than any key file
        /// or a folder with more entries than any folder of keys.
        kind: std::io::ErrorKind,
    },
    /// The file at `path` holds no key.
    #[non_exhaustive]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: KeyError,
    },
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPrivate { path, why } => {
                write!(
                    f,
                    "the onion service keys in {} are refused: {why}",
                    path.display()
                )
            }
            Self::Unreadable { path, .. } => {
                write!(
                    f,
                    "the onion service keys in {} could not be read",
                    path.display()
                )
            }
            Self::Malformed { path, why } => {
                write!(
                    f,
                    "the onion key in {} cannot be used: {why}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for KeyFileError {}

impl From<KeyFileError> for std::io::Error {
    /// Converts the error into an I/O error, which keeps it as its source:
    /// `io::ErrorKind::PermissionDenied` for a file or folder that is not
    /// private, the system's kind for one that could not be read, and
    /// `io::ErrorKind::InvalidData` for one that holds no key.
    fn from(error: KeyFileError) -> Self {
        let kind = match &error {
            KeyFileError::NotPrivate { .. } => std::io::ErrorKind::PermissionDenied,
            KeyFileError::Unreadable { kind, .. } => *kind,
            KeyFileError::Malformed { .. } => std::io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// The public half of a client's key, which an onion address admits.
///
/// Only the clients an address admits can read its descriptor, which says
/// how to reach it, and so find it. A client whose key is removed may
/// still reach the address from what it read before, as
/// [`Session::set_onion_clients`](crate::Session::set_onion_clients)
/// explains: an application that must turn a client away checks who is at
/// the other end of each connection itself. The public key is not a
/// secret. Its text is what its `Display` writes and
/// its `FromStr` reads.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientPublicKey {
    pub(crate) public: [u8; 32],
}

impl std::fmt::Debug for ClientPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientPublicKey({})", base32_encode(&self.public))
    }
}

impl std::fmt::Display for ClientPublicKey {
    /// Writes the key as C Tor's `authorized_clients/*.auth` files hold it:
    /// `descriptor:x25519:<key in base32>`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "descriptor:x25519:{}", base32_encode(&self.public))
    }
}

impl ClientPublicKey {
    /// The suffix of the files in C Tor's `authorized_clients` folder.
    const ENDING: &str = ".auth";

    /// Creates the client's public key from its 32 bytes.
    pub fn from_bytes(public: [u8; 32]) -> Self {
        Self { public }
    }

    /// Returns the key's 32 bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// Reads a public key as C Tor's `authorized_clients/*.auth` files hold
    /// it: `descriptor:x25519:<key in base32>`, with whitespace and a line
    /// ending around it.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with anything that is not such a key.
    pub fn parse(text: impl AsRef<[u8]>) -> Result<Self, KeyError> {
        let text = text.as_ref();
        if text.len() > LONGEST_KEY_TEXT {
            return Err(KeyError::PartCount);
        }
        let text = std::str::from_utf8(text)
            .map_err(|_| KeyError::NotText)?
            .trim();
        let mut parts = text.split(':');
        let (Some(kind), Some(algorithm), Some(key), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(KeyError::PartCount);
        };
        if kind != "descriptor" {
            return Err(KeyError::NotDescriptor);
        }
        if algorithm != "x25519" {
            return Err(KeyError::NotX25519);
        }
        let public = base32_decode(key.as_bytes())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or(KeyError::KeyBytes)?;
        Ok(Self { public })
    }

    /// Writes the key as C Tor's `authorized_clients` folder holds one, in
    /// a file whose name ends in `.auth`: its text and a line ending, to a
    /// new file at `path`. This is for an application that keeps the
    /// clients an address admits, which [`ClientPublicKey::read_dir`] reads
    /// back.
    ///
    /// The key is not a secret, but the file says who may reach the
    /// address, so only the user may read it. On Windows no permissions are
    /// set: the file inherits those of the folder it is created in.
    ///
    /// # Errors
    ///
    /// Fails if the file already exists or cannot be written.
    pub fn write_file(&self, path: impl AsRef<Path>) -> std::io::Result<()> {
        write_private(path.as_ref(), format!("{self}\n").as_bytes())
    }

    /// Reads the public key in the file at `path`, which must be a file no
    /// longer than a few such keys would be.
    ///
    /// # Errors
    ///
    /// Returns a [`KeyFileError`] naming the file:
    /// [`KeyFileError::Unreadable`] for anything that is not a file, or is
    /// longer than that, and with `io::ErrorKind::NotFound` for a file that
    /// does not exist.
    pub fn read_file(path: impl AsRef<Path>) -> Result<Self, KeyFileError> {
        let path = path.as_ref();
        exists(path)?;
        let text = crate::private::read_file(path, LONGEST_KEY_FILE)
            .map_err(|error| unreadable(path, error.kind()))?;
        Self::parse(&text).map_err(|why| KeyFileError::Malformed {
            path: path.to_owned(),
            why,
        })
    }

    /// Reads the public keys in the folder at `path`, as C Tor reads its
    /// `authorized_clients`: one from each file whose name ends in `.auth`,
    /// in order of their names.
    ///
    /// # Errors
    ///
    /// Returns the first [`KeyFileError`], which names the file or folder.
    /// This includes [`KeyFileError::Unreadable`] for a folder that holds
    /// more entries than any folder of keys does, and with
    /// `io::ErrorKind::NotFound` for a folder that does not exist.
    pub fn read_dir(path: impl AsRef<Path>) -> Result<Vec<Self>, KeyFileError> {
        let path = path.as_ref();
        exists(path)?;
        let files = files_ending(path, Self::ENDING, MOST_KEY_FILES)?;
        files.iter().map(Self::read_file).collect()
    }
}

impl std::str::FromStr for ClientPublicKey {
    type Err = KeyError;

    /// Reads the key's text, as [`ClientPublicKey::parse`] does.
    fn from_str(text: &str) -> Result<Self, KeyError> {
        Self::parse(text)
    }
}

impl std::fmt::Debug for ClientKey {
    /// Shows the type name and nothing it holds.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientKey").finish_non_exhaustive()
    }
}

impl Drop for ClientKey {
    fn drop(&mut self) {
        clear(&mut self.secret);
    }
}

/// Overwrites `secret` with zeros, so dropped data is not left behind in
/// memory that is reused, using writes the compiler does not optimize away
/// as unread.
pub(crate) fn clear(secret: &mut [u8]) {
    zeroize::Zeroize::zeroize(secret);
}

/// Returns the error for the file or folder at `path`, which could not be
/// read for a reason of `kind`.
fn unreadable(path: &Path, kind: std::io::ErrorKind) -> KeyFileError {
    KeyFileError::Unreadable {
        path: path.to_owned(),
        kind,
    }
}

/// Fails with `io::ErrorKind::NotFound` if nothing is at `path`, before
/// anything else is checked, so a missing file or folder fails the same
/// way on every system and from every reader.
fn exists(path: &Path) -> Result<(), KeyFileError> {
    match std::fs::metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(unreadable(path, std::io::ErrorKind::NotFound))
        }
        // Anything else is for the checks and the read that follow.
        _ => Ok(()),
    }
}

/// Checks that `path` exists, is what `expect` says, and belongs to the
/// user alone (not checked on Windows).
fn check_key_path(path: &Path, expect: Expect) -> Result<(), KeyFileError> {
    exists(path)?;
    crate::private::check_private(path, expect).map_err(|why| match why {
        // Removed since it was found.
        Unfit::Missing => unreadable(path, std::io::ErrorKind::NotFound),
        Unfit::NotPrivate(why) => KeyFileError::NotPrivate {
            path: path.to_owned(),
            why,
        },
    })
}

/// Returns whether the name of `file` ends in `ending`, which is how C Tor
/// tells which files in a folder are keys.
fn ends_with(file: &Path, ending: &str) -> bool {
    file.file_name()
        .is_some_and(|name| name.as_encoded_bytes().ends_with(ending.as_bytes()))
}

/// Returns the files in the folder at `path` whose names end in `ending`,
/// in order of their names. The folder may hold no more than `most`
/// entries of any kind.
fn files_ending(path: &Path, ending: &str, most: usize) -> Result<Vec<PathBuf>, KeyFileError> {
    let mut files = Vec::new();
    let entries = std::fs::read_dir(path).map_err(|error| unreadable(path, error.kind()))?;
    for (count, entry) in entries.enumerate() {
        if count == most {
            return Err(unreadable(path, std::io::ErrorKind::InvalidData));
        }
        let file = entry
            .map_err(|error| unreadable(path, error.kind()))?
            .path();
        if ends_with(&file, ending) {
            files.push(file);
        }
    }
    files.sort();
    Ok(files)
}

impl ClientKey {
    /// The form of a key's text, with placeholders for its parts.
    pub const FORM: &str = "<address>:descriptor:x25519:<key>";

    /// Creates the key for the onion service at `address`, with or without
    /// `.onion`, from the 32 bytes held in the application's memory,
    /// without making any text of it.
    ///
    /// `secret` is cleared once the key is made, and left as it is on an
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::Address`] if the address is not a valid onion
    /// address.
    pub fn from_bytes(address: &str, secret: &mut [u8; 32]) -> Result<Self, KeyError> {
        let address = onion_host(address).ok_or(KeyError::Address)?;
        let key = Self {
            address,
            secret: *secret,
        };
        clear(secret);
        Ok(key)
    }

    /// Returns the address of the onion service the key is for, in lower
    /// case, with `.onion`. The address is not a secret; the key is never
    /// shown.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Returns the key's secret, its x25519 private key, as
    /// [`ClientKey::from_bytes`] takes it, so that an application can keep
    /// it in a store of its own.
    ///
    /// The returned array is a copy the key no longer looks after: clear it
    /// once it is stored, for example with the `zeroize` crate.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.secret
    }

    /// Returns the address of the onion service the key is for, without
    /// `.onion`, as the Tor client files keys.
    pub(crate) fn service(&self) -> &str {
        service_of(&self.address)
    }

    /// Generates a new client key for the onion address `address`, with or
    /// without `.onion`, from the system's random source. This is for an
    /// application that issues keys to its own clients: the address must
    /// admit the key's [`ClientKey::public_key`].
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::Address`] if the address is not a valid onion
    /// address, and [`KeyError::NoRandom`] if the system provides no random
    /// bytes.
    pub fn generate(address: &str) -> Result<Self, KeyError> {
        let address = onion_host(address).ok_or(KeyError::Address)?;
        let mut secret = [0; 32];
        if !crate::random::fill(&mut secret) {
            return Err(KeyError::NoRandom);
        }
        let key = Self { address, secret };
        clear(&mut secret);
        Ok(key)
    }

    /// Returns the public half of the key, which the key's address admits.
    pub fn public_key(&self) -> ClientPublicKey {
        ClientPublicKey {
            public: crate::arti::client_public_of(&self.secret),
        }
    }

    /// Writes the key as C Tor keeps one in a `ClientOnionAuthDir`, to a new
    /// file at `path` that only the user may read. This is for an
    /// application that hands keys to its clients.
    ///
    /// This reveals the secret key: whoever reads the file can reach the
    /// service as this client. [`ClientKey::read_dir`] and C Tor read only
    /// the files of a folder whose names end in `.auth_private`, so name
    /// the file that way.
    ///
    /// A key on disk is only as safe as the disk. On Windows no permissions
    /// are set: the file inherits those of the folder it is created in.
    ///
    /// # Errors
    ///
    /// Fails if the file already exists or cannot be written.
    pub fn write_file(&self, path: impl AsRef<Path>) -> std::io::Result<()> {
        let mut key = base32_encode(&self.secret).into_bytes();
        let mut text = format!("{}:descriptor:x25519:", self.service()).into_bytes();
        // Room for all of it, so no copy is left behind by a reallocation.
        text.reserve_exact(key.len() + 1);
        text.extend_from_slice(&key);
        text.push(b'\n');
        clear(&mut key);
        let written = write_private(path.as_ref(), &text);
        clear(&mut text);
        written
    }

    /// Reads the key in the file at `path`, as C Tor reads each file in its
    /// `ClientOnionAuthDir`, after checking that the file belongs to the
    /// user alone (not checked on Windows).
    ///
    /// Only a file is read, and only one no longer than a few such keys
    /// would be. The data read from the file is overwritten in memory once
    /// the key has been made from it.
    ///
    /// # Errors
    ///
    /// Returns a [`KeyFileError`] that names the file and reveals nothing
    /// it holds: [`KeyFileError::Unreadable`] with
    /// `io::ErrorKind::NotFound` for a file that does not exist.
    pub fn read_file(path: impl AsRef<Path>) -> Result<Self, KeyFileError> {
        let path = path.as_ref();
        check_key_path(path, Expect::File)?;
        let mut text = crate::private::read_file(path, LONGEST_KEY_FILE)
            .map_err(|error| unreadable(path, error.kind()))?;
        let key = Self::parse(&text).map_err(|why| KeyFileError::Malformed {
            path: path.to_owned(),
            why,
        });
        clear(&mut text);
        key
    }

    /// Reads the keys in the folder at `path`, as C Tor reads its
    /// `ClientOnionAuthDir`: one from each file whose name ends in
    /// `.auth_private`, in order of their names.
    ///
    /// The folder and each file are checked to belong to the user alone
    /// (not checked on Windows). Other files are ignored. A folder with no
    /// keys yields none.
    ///
    /// # Errors
    ///
    /// Returns the first [`KeyFileError`], which names the file or folder.
    /// This includes [`KeyFileError::Unreadable`] for a folder that holds
    /// more entries than any folder of keys does, and with
    /// `io::ErrorKind::NotFound` for a folder that does not exist.
    pub fn read_dir(path: impl AsRef<Path>) -> Result<Vec<Self>, KeyFileError> {
        let path = path.as_ref();
        check_key_path(path, Expect::Folder)?;
        let files = files_ending(path, KEY_ENDING, MOST_KEY_FILES)?;
        files.iter().map(Self::read_file).collect()
    }

    /// Reads a key as C Tor's `ClientOnionAuthDir` holds one in each file:
    /// [`ClientKey::FORM`], with the service's address without `.onion` and
    /// the x25519 private key in base32, and whitespace and a line ending
    /// around it.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with anything that is not such a key for a
    /// valid onion address.
    pub fn parse(text: impl AsRef<[u8]>) -> Result<Self, KeyError> {
        let text = text.as_ref();
        if text.len() > LONGEST_KEY_TEXT {
            return Err(KeyError::PartCount);
        }
        let text = std::str::from_utf8(text)
            .map_err(|_| KeyError::NotText)?
            .trim();
        let mut parts = text.split(':');
        let (Some(service), Some(kind), Some(algorithm), Some(key), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(KeyError::PartCount);
        };
        // C Tor's form has the address without `.onion`.
        if service.contains('.') {
            return Err(KeyError::Address);
        }
        let address = onion_host(service).ok_or(KeyError::Address)?;
        if kind != "descriptor" {
            return Err(KeyError::NotDescriptor);
        }
        if algorithm != "x25519" {
            return Err(KeyError::NotX25519);
        }
        let mut decoded = base32_decode(key.as_bytes()).ok_or(KeyError::KeyBytes)?;
        let secret = <[u8; 32]>::try_from(decoded.as_slice());
        clear(&mut decoded);
        let secret = secret.map_err(|_| KeyError::KeyBytes)?;
        Ok(Self { address, secret })
    }
}

/// Returns `host`, an onion address with or without `.onion`, in the form
/// the crate holds it: lower case, with `.onion`. Returns `None` for
/// anything else, a name under an onion address included.
fn onion_host(host: &str) -> Option<String> {
    if host.len() > 56 + ".onion".len() {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let service = host.strip_suffix(".onion").unwrap_or(&host);
    (service.len() == 56 && is_onion_address(&format!("{service}.onion")))
        .then(|| format!("{service}.onion"))
}

/// Returns `address`, an onion address with or without `.onion`, in lower
/// case, for looking it up, or an empty text, which no address matches, if
/// it is longer than any onion address. Its length is judged before it is
/// copied.
pub(crate) fn address_key(address: &str) -> String {
    const LONGEST: usize = 56 + ".onion".len();
    if address.len() > LONGEST {
        return String::new();
    }
    address.to_ascii_lowercase()
}

/// Returns the service a host name under `.onion` names, as the Tor client
/// files its keys: the label before `.onion`, in lower case. `None` for
/// any other name.
pub(crate) fn service_of_host(host: &str) -> Option<String> {
    if host.len() > 254 {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let rest = host.strip_suffix(".onion")?;
    let service = rest.rsplit('.').next().unwrap_or(rest);
    (service.len() == 56 && is_onion_address(&format!("{service}.onion")))
        .then(|| service.to_owned())
}

/// Returns the address `host`, held with `.onion`, without it.
fn service_of(host: &str) -> &str {
    host.strip_suffix(".onion").unwrap_or(host)
}

/// Encodes `bytes` in RFC 4648 base32, upper case and without padding, as
/// client authorization keys are handed out; C Tor reads either case.
fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    for group in bytes.chunks(5) {
        let mut bits = [0_u8; 8];
        bits[3..3 + group.len()].copy_from_slice(group);
        let value = u64::from_be_bytes(bits);
        for at in 0..(group.len() * 8).div_ceil(5) {
            let index = (value >> (35 - 5 * at)) & 0x1f;
            out.push(char::from(ALPHABET[usize::try_from(index).unwrap_or(0)]));
        }
    }
    out
}

/// Decodes RFC 4648 base32 without padding, in either case, as C Tor reads
/// keys. Returns `None` for anything else, or for leftover bits that are not
/// zero.
fn base32_decode(text: &[u8]) -> Option<Vec<u8>> {
    let value = |byte: u8| -> Option<u64> {
        Some(u64::from(match byte.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return None,
        }))
    };
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    for group in text.chunks(8) {
        let bytes = match group.len() {
            8 => 5,
            7 => 4,
            5 => 3,
            4 => 2,
            2 => 1,
            _ => return None,
        };
        let mut bits = 0_u64;
        for byte in group {
            bits = bits << 5 | value(*byte)?;
        }
        let spare = group.len() * 5 - bytes * 8;
        if bits & ((1 << spare) - 1) != 0 {
            return None;
        }
        bits >>= spare;
        out.extend_from_slice(&bits.to_be_bytes()[8 - bytes..]);
    }
    Some(out)
}

/// The client circuit a stream accepted on an onion address came on.
///
/// A client reaches an onion address over a circuit of its own, and every
/// stream it opens on that circuit has the same `Circuit`; streams on
/// other circuits have others. The value is random, made by this session
/// when the client arrives: it says nothing about who or where the client
/// is, nothing links two circuits, and no later run makes the same one
/// again. One client can open as many circuits as it likes, so it
/// identifies a circuit, not a person, and limiting by it slows a client
/// down but cannot bound one.
///
/// [`TcpStream::onion_circuit`](crate::net::TcpStream::onion_circuit)
/// returns it, and
/// [`TcpListener::set_circuit_addresses`](crate::net::TcpListener::set_circuit_addresses)
/// makes a listener report it as the peer address, for code that keys on
/// one, such as a rate limiter or an access log.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Circuit([u8; 8]);

impl Circuit {
    pub(crate) fn new(id: [u8; 8]) -> Self {
        Self(id)
    }

    /// Returns the circuit as an address, for code that needs one.
    ///
    /// The address is IPv6, in `100::/64`, the block RFC 6666 reserves for
    /// traffic to be discarded, with the circuit in its last 64 bits, and
    /// port 0. Nothing routes that block, and the crate's own
    /// [`Zone`](crate::gate::Zone) puts it in [`Zone::Tor`](crate::gate::Zone::Tor). It is not
    /// loopback, and not in the range of unique local addresses, as C Tor's
    /// `fc00:dead:beef:4dad::/64` is. Some checks do count it as private,
    /// such as Python's `ipaddress`, so code that trusts private addresses
    /// may trust a client by it: don't grant trust by a peer address on a
    /// listener that reports circuits.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn shown(circuit: underneath::onion::Circuit) {
    /// let addr = circuit.addr();
    /// assert!(addr.is_ipv6());
    /// assert_eq!(addr.port(), 0);
    /// # }
    /// ```
    #[must_use]
    pub fn addr(&self) -> std::net::SocketAddr {
        let mut octets = [0; 16];
        octets[0] = 0x01;
        octets[8..].copy_from_slice(&self.0);
        std::net::SocketAddr::from((std::net::Ipv6Addr::from(octets), 0))
    }
}

impl std::fmt::Debug for Circuit {
    /// Shows the circuit as its address.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Circuit({})", self.addr().ip())
    }
}

/// An onion address and a port, written `xyz….onion:80`: where a listener
/// listens and where a connection goes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OnionAddr {
    /// The address's 56 characters in lower case, with `.onion`.
    host: String,
    port: u16,
}

/// Returns the onion address, in lower case with `.onion`, of the service
/// whose ed25519 public key is `public`.
///
/// This serves an application that derives a service's public key itself,
/// without its secret key. For a key the application holds, the address is
/// [`OnionKey::address`].
///
/// # Errors
///
/// Returns [`KeyError::NotPublicKey`] if `public` is not a point on the
/// curve, or is the curve's neutral point, whose signatures anyone can
/// make.
pub fn address_of_public_key(public: &[u8; 32]) -> Result<String, KeyError> {
    if *public == NEUTRAL {
        return Err(KeyError::NotPublicKey);
    }
    let service = crate::arti::address_of_public(public).ok_or(KeyError::NotPublicKey)?;
    Ok(format!("{service}.onion"))
}

/// The ed25519 public key of the scalar zero: the curve's neutral point.
const NEUTRAL: [u8; 32] = {
    let mut point = [0; 32];
    point[0] = 1;
    point
};

impl OnionAddr {
    /// Returns the onion address of the service whose ed25519 public key is
    /// `public`, at `port`, as [`address_of_public_key`] makes it.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::NotPublicKey`] for bytes that are not such a
    /// key.
    pub fn from_public_key(public: &[u8; 32], port: u16) -> Result<Self, KeyError> {
        let host = address_of_public_key(public)?;
        Ok(Self { host, port })
    }

    /// Returns the onion address `host`, with or without `.onion`, at
    /// `port`.
    ///
    /// # Errors
    ///
    /// Returns [`OnionAddrError::Host`] if `host` is not a valid onion
    /// address.
    pub fn new(host: &str, port: u16) -> Result<Self, OnionAddrError> {
        let host = onion_host(host.trim_end_matches('.')).ok_or(OnionAddrError::Host)?;
        Ok(Self { host, port })
    }

    /// Returns the host: the address in lower case, with `.onion`.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl std::fmt::Display for OnionAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl std::str::FromStr for OnionAddr {
    type Err = OnionAddrError;

    /// Parses `xyz….onion:80`.
    fn from_str(text: &str) -> Result<Self, OnionAddrError> {
        // An onion address with its final dot, a colon and a port.
        if text.len() > 56 + ".onion.".len() + 6 {
            return Err(OnionAddrError::Host);
        }
        let (host, port) = text.rsplit_once(':').ok_or(OnionAddrError::Port)?;
        let port = port.parse().map_err(|_| OnionAddrError::Port)?;
        Self::new(host, port)
    }
}

/// The error returned when an [`OnionAddr`] cannot be made or parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OnionAddrError {
    /// The host is not a valid onion address.
    Host,
    /// The port is missing or is not a number from 0 to 65535.
    Port,
}

impl std::fmt::Display for OnionAddrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Host => "the host is not a valid onion address",
            Self::Port => "the port is missing or not a valid port number",
        })
    }
}

impl std::error::Error for OnionAddrError {}

impl From<OnionAddrError> for std::io::Error {
    /// Converts the error into an I/O error of kind
    /// `io::ErrorKind::InvalidInput`, which keeps it as its source.
    fn from(error: OnionAddrError) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, error)
    }
}

/// The header of C Tor's file holding an onion address's secret key.
const SECRET_HEADER: &[u8; 32] = b"== ed25519v1-secret: type0 ==\0\0\0";

/// The header of C Tor's file holding an onion address's public key.
const PUBLIC_HEADER: &[u8; 32] = b"== ed25519v1-public: type0 ==\0\0\0";

/// The names C Tor gives the files of an onion address's keys in a folder.
const SECRET_FILE: &str = "hs_ed25519_secret_key";
const PUBLIC_FILE: &str = "hs_ed25519_public_key";
const HOSTNAME_FILE: &str = "hostname";
const CLIENTS_FOLDER: &str = "authorized_clients";

/// How an onion address holds up under a flood of clients, using the
/// defences of Tor's onion services.
///
/// None of these defences are the crate's own, and anything not set keeps
/// the Tor client's default.
///
/// ```
/// use underneath::onion::Defences;
///
/// let defences = Defences::new()
///     .with_introduction_rate(25, 200)
///     .with_introduction_points(5);
/// assert_eq!(defences.introduction_points(), Some(5));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[doc(alias = "Defenses")]
pub struct Defences {
    proof_of_work: bool,
    introduction_rate: Option<(u32, u32)>,
    introduction_points: Option<u8>,
}

impl Defences {
    /// Returns the Tor client's defaults: no proof of work, the rate the
    /// network's consensus sets at the introduction points, and three
    /// introduction points.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks clients for a proof of work when the address is under load, as
    /// Tor's onion services do (Tor proposal 327).
    ///
    /// A client that wants to connect solves a puzzle first, so a flood
    /// costs whoever sends it, and the clients that do the most work are let
    /// in first. Older clients that cannot produce a proof wait behind those
    /// that can. Only available with the `proof-of-work` feature.
    #[cfg(feature = "proof-of-work")]
    #[cfg_attr(docsrs, doc(cfg(feature = "proof-of-work")))]
    #[must_use]
    pub fn with_proof_of_work(mut self) -> Self {
        self.proof_of_work = true;
        self
    }

    /// Asks the address's introduction points to pass on at most
    /// `per_second` clients a second, in bursts of at most `burst`, and to
    /// drop the rest before they reach this machine. Tor accepts up to
    /// `i32::MAX` for each; larger values are clamped to that.
    #[must_use]
    pub fn with_introduction_rate(mut self, per_second: u32, burst: u32) -> Self {
        self.introduction_rate = Some((per_second.min(MOST), burst.min(MOST)));
        self
    }

    /// Keeps `count` introduction points for the address, where clients
    /// first ask for it. More points spread a flood but cost more circuits.
    /// Tor keeps three to twenty; a value outside that range is clamped to
    /// the nearest bound.
    #[must_use]
    pub fn with_introduction_points(mut self, count: u8) -> Self {
        self.introduction_points = Some(count.clamp(FEWEST_POINTS, MOST_POINTS));
        self
    }

    /// Returns whether clients are asked for a proof of work under load,
    /// which is never the case without the `proof-of-work` feature.
    pub fn proof_of_work(&self) -> bool {
        self.proof_of_work
    }

    /// Returns the clients per second and the burst the introduction points
    /// pass on, if set.
    pub fn introduction_rate(&self) -> Option<(u32, u32)> {
        self.introduction_rate
    }

    /// Returns how many introduction points are kept, if set.
    pub fn introduction_points(&self) -> Option<u8> {
        self.introduction_points
    }
}

/// The largest rate and burst Tor sends to an introduction point.
const MOST: u32 = i32::MAX.unsigned_abs();

/// The fewest and the most introduction points Tor keeps for an onion
/// service.
const FEWEST_POINTS: u8 = 3;
const MOST_POINTS: u8 = 20;

/// The key that owns an onion address: whoever holds it can listen there.
///
/// It is held in memory only and never shown, not even by [`Debug`]. Its
/// contents are overwritten when it is dropped, as far as a program can
/// see to it: a copy the compiler left behind where the key was moved from
/// is out of reach.
///
/// A key created with [`OnionKey::generate`] owns an address for as long as
/// it is kept: if only the session holds it, it lasts as long as the
/// session. A key read from a C Tor `HiddenServiceDir`, or written out to
/// one, lasts as long as the files do.
#[derive(Clone)]
pub struct OnionKey {
    /// The expanded ed25519 secret key, in the form C Tor keeps it.
    pub(crate) secret: [u8; 64],
    /// The address it owns: its 56 characters in lower case, with
    /// `.onion`.
    address: String,
    /// The clients the address admits; any client if none is named.
    clients: Vec<ClientPublicKey>,
    /// Whether more clients were given than are read.
    too_many_clients: bool,
    /// How the address holds up under a flood of clients.
    defences: Defences,
    /// How many clients the address's descriptor lists at least, set by
    /// [`OnionKey::with_client_padding`].
    client_padding: Option<usize>,
    /// Whether the address's descriptor is published while it is listened
    /// on. Set by the session for the address it was given, and never
    /// stored.
    published: bool,
}

impl std::fmt::Debug for OnionKey {
    /// Shows the address, which is not a secret, but not the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionKey")
            .field("address", &self.address())
            .finish_non_exhaustive()
    }
}

impl Drop for OnionKey {
    fn drop(&mut self) {
        clear(&mut self.secret);
    }
}

impl OnionKey {
    /// Generates a new key, for a new onion address, from the system's
    /// random source.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::NoRandom`] if the system provides no random
    /// bytes.
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = [0; 32];
        if !crate::random::fill(&mut seed) {
            return Err(KeyError::NoRandom);
        }
        let key = Self::from_seed(&mut seed);
        clear(&mut seed);
        key
    }

    /// Creates the key whose ed25519 seed is `seed`, the form most libraries
    /// hold one in.
    ///
    /// `seed` is cleared once the key is made, and left as it is on an
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::NotAddressKey`] if the Tor client does not accept
    /// what the seed expands to as a key, which no seed is known to do.
    pub fn from_seed(seed: &mut [u8; 32]) -> Result<Self, KeyError> {
        let mut secret = crate::arti::expand(seed);
        let key = Self::from_expanded(&mut secret);
        clear(&mut secret);
        if key.is_ok() {
            clear(seed);
        }
        key
    }

    /// Returns the key's expanded ed25519 secret key, in the form C Tor
    /// keeps it, as [`OnionKey::from_expanded`] takes it, so that an
    /// application can keep the key in a store of its own. A key made from
    /// a seed returns what the seed expanded to, with its scalar reduced
    /// as the Tor client holds it, which can differ in its bytes from C
    /// Tor's own expansion of the seed while giving the same address and
    /// signatures; the seed itself is not kept.
    ///
    /// The returned array is a copy the key no longer looks after: clear it
    /// once it is stored, for example with the `zeroize` crate. The clients
    /// and defences of the key are not part of it.
    #[must_use]
    pub fn to_expanded(&self) -> [u8; 64] {
        self.secret
    }

    /// Creates the key whose expanded ed25519 secret key is `secret`, in the
    /// form C Tor keeps it: the scalar, followed by the 32 bytes its
    /// signatures are made with.
    ///
    /// `secret` is cleared once the key is made, and left as it is on an
    /// error.
    ///
    /// The Tor client accepts any 64 bytes as such a key. This function
    /// refuses bytes that plainly are not one: a scalar of zero, or any
    /// other scalar whose public key is the one every such scalar gives,
    /// which anyone can sign for; and a second half of zeros, with which
    /// every signature would reveal the scalar. Nothing else is required of
    /// the bytes, so a key that another program made in C Tor's form is
    /// accepted as that program made it.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::NotAddressKey`] for bytes that are not such a
    /// key.
    pub fn from_expanded(secret: &mut [u8; 64]) -> Result<Self, KeyError> {
        let public = crate::arti::public_of(secret).ok_or(KeyError::NotAddressKey)?;
        if public == NEUTRAL || secret[32..] == [0; 32] {
            return Err(KeyError::NotAddressKey);
        }
        let service = crate::arti::address_of(secret).ok_or(KeyError::NotAddressKey)?;
        let key = Self {
            secret: *secret,
            address: format!("{service}.onion"),
            clients: Vec::new(),
            too_many_clients: false,
            defences: Defences::default(),
            client_padding: None,
            published: true,
        };
        clear(secret);
        Ok(key)
    }

    /// Reads the key in C Tor's `hs_ed25519_secret_key` file at `path`,
    /// after checking that the file belongs to the user alone (not checked
    /// on Windows). Only a file is read, and only one of that file's
    /// length.
    ///
    /// # Errors
    ///
    /// Returns a [`KeyFileError`] that names the file and reveals nothing
    /// it holds: [`KeyFileError::Unreadable`] with
    /// `io::ErrorKind::NotFound` for a file that does not exist.
    pub fn read_file(path: impl AsRef<Path>) -> Result<Self, KeyFileError> {
        let path = path.as_ref();
        check_key_path(path, Expect::File)?;
        let length = SECRET_HEADER.len() + 64;
        let read = crate::private::read_file(path, length);
        let mut bytes = match read {
            Ok(bytes) => bytes,
            // Longer than C Tor's file, so not its key.
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                return Err(KeyFileError::Malformed {
                    path: path.to_owned(),
                    why: KeyError::NotAddressKey,
                });
            }
            Err(error) => return Err(unreadable(path, error.kind())),
        };
        let key = bytes
            .strip_prefix(SECRET_HEADER)
            .and_then(|rest| <[u8; 64]>::try_from(rest).ok())
            .ok_or(KeyError::NotAddressKey)
            .and_then(|mut secret| {
                let key = Self::from_expanded(&mut secret);
                clear(&mut secret);
                key
            })
            .map_err(|why| KeyFileError::Malformed {
                path: path.to_owned(),
                why,
            });
        clear(&mut bytes);
        key
    }

    /// Reads the key in the C Tor `HiddenServiceDir` at `path`, from its
    /// `hs_ed25519_secret_key`, with the clients its `authorized_clients`
    /// folder admits, if it has one, after checking that the folders and
    /// the files belong to the user alone (not checked on Windows).
    ///
    /// # Errors
    ///
    /// Returns a [`KeyFileError`] that names the file or folder:
    /// [`KeyFileError::Unreadable`] with `io::ErrorKind::NotFound` for a
    /// folder or key file that does not exist. An `authorized_clients`
    /// entry that exists but cannot be read as a private folder of private
    /// files is an error too, never a key that admits any client.
    pub fn read_service_dir(path: impl AsRef<Path>) -> Result<Self, KeyFileError> {
        let path = path.as_ref();
        check_key_path(path, Expect::Folder)?;
        let key = Self::read_file(path.join(SECRET_FILE))?;
        let clients = path.join(CLIENTS_FOLDER);
        // Only a folder that is not there admits any client. One that
        // cannot be looked at fails, rather than open the address to all.
        match std::fs::symlink_metadata(&clients) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(key),
            Err(error) => return Err(unreadable(&clients, error.kind())),
            Ok(_) => {}
        }
        check_key_path(&clients, Expect::Folder)?;
        let files = files_ending(&clients, ClientPublicKey::ENDING, MOST_KEY_FILES)?;
        let mut admitted = Vec::with_capacity(files.len());
        for file in &files {
            check_key_path(file, Expect::File)?;
            admitted.push(ClientPublicKey::read_file(file)?);
        }
        Ok(key.with_clients(admitted))
    }

    /// Returns the same key, with its address also admitting `client`.
    /// Once any client is named, only the named clients can find the
    /// address: they alone can read its descriptor. A client with what it
    /// read before may still reach it, as
    /// [`ClientPublicKey`] says.
    ///
    /// A key the session already listens with keeps the clients it was
    /// listened with: given again with
    /// [`Session::add_onion_key`](crate::Session::add_onion_key), its
    /// clients and defences take effect only once every listener on its
    /// address has been dropped and a new one is bound.
    /// [`Session::set_onion_clients`](crate::Session::set_onion_clients)
    /// replaces the clients while it listens.
    ///
    /// Binding a listener fails if more than [`MAX_CLIENTS`] are named.
    #[must_use]
    pub fn with_client(mut self, client: ClientPublicKey) -> Self {
        // One more than may be admitted is kept, so binding fails, and no
        // more: a caller that adds clients in a loop does not fill memory.
        if self.clients.len() <= MAX_CLIENTS && !self.clients.contains(&client) {
            self.clients.push(client);
        }
        self
    }

    /// Returns the same key, with its address also admitting each of
    /// `clients`, as [`OnionKey::with_client`] does.
    ///
    /// At most 1280 are read from `clients`, repeats included; given more,
    /// binding a listener fails as for too many clients.
    #[must_use]
    pub fn with_clients(mut self, clients: impl IntoIterator<Item = ClientPublicKey>) -> Self {
        let mut clients = clients.into_iter();
        for client in clients.by_ref().take(MOST_GIVEN_CLIENTS) {
            self = self.with_client(client);
        }
        if clients.next().is_some() {
            self.too_many_clients = true;
        }
        self
    }

    /// Returns whether more clients were given than the address can admit.
    pub(crate) fn has_too_many_clients(&self) -> bool {
        self.too_many_clients || self.clients.len() > MAX_CLIENTS
    }

    /// Returns the same key, with its address admitting any client: the
    /// clients named before are dropped. Followed by
    /// [`OnionKey::with_clients`], it replaces them, so the address admits
    /// exactly the clients given there.
    #[must_use]
    pub fn without_clients(mut self) -> Self {
        self.clients.clear();
        self
    }

    /// Returns the clients the address admits; if none are named, any
    /// client is admitted.
    pub fn clients(&self) -> &[ClientPublicKey] {
        &self.clients
    }

    /// Returns the same key, with its address's descriptor listing at least
    /// `count` clients while it admits named ones, so that the descriptor
    /// does not show how many it admits.
    ///
    /// A descriptor lists one entry for each client the address admits,
    /// which anyone who fetches it can count, though not read. The entries
    /// past the real clients are made for public keys whose secret keys are
    /// made at random and never kept, and look the same as a real client's.
    /// Without this, the entries are padded to the next multiple of 16, as
    /// C Tor pads them. `count` is clamped to [`MAX_CLIENTS`], the most a
    /// descriptor can hold; an address that admits any client lists none.
    /// It takes effect as [`OnionKey::with_client`] says clients do, and
    /// stays while [`Session::set_onion_clients`](crate::Session::set_onion_clients)
    /// replaces the clients.
    #[must_use]
    pub fn with_client_padding(mut self, count: usize) -> Self {
        self.client_padding = Some(count.min(MAX_CLIENTS));
        self
    }

    /// Returns how many clients the address's descriptor lists at least,
    /// if set by [`OnionKey::with_client_padding`].
    pub fn client_padding(&self) -> Option<usize> {
        self.client_padding
    }

    /// Replaces the clients the address admits with `clients`.
    pub(crate) fn set_clients(&mut self, clients: Vec<ClientPublicKey>) {
        self.clients = clients;
    }

    /// Returns whether the address's descriptor is published while it is
    /// listened on.
    pub(crate) fn published(&self) -> bool {
        self.published
    }

    /// Sets whether the address's descriptor is published while it is
    /// listened on.
    pub(crate) fn set_published(&mut self, published: bool) {
        self.published = published;
    }

    /// Returns the same key, with its address defended against a flood of
    /// clients by `defences` instead of the Tor client's defaults.
    ///
    /// The defences describe how the address is run and are not part of the
    /// key: neither [`OnionKey::write_service_dir`] nor a kept key stores
    /// them, much as C Tor keeps them in its configuration and not with the
    /// key, so they must be given on each run. They take effect as
    /// [`OnionKey::with_client`] says clients do.
    #[must_use]
    pub fn with_defences(mut self, defences: Defences) -> Self {
        self.defences = defences;
        self
    }

    /// Returns how the address is defended against a flood of clients.
    pub fn defences(&self) -> Defences {
        self.defences
    }

    /// Writes the key as C Tor keeps it, into a new folder at `path` that
    /// only the user may enter: `hs_ed25519_secret_key`,
    /// `hs_ed25519_public_key` and `hostname`, plus the clients it admits,
    /// if any, in `authorized_clients`.
    ///
    /// A key on disk outlasts the session, and is only as safe as the disk.
    /// On Windows no permissions are set: the folder and its files inherit
    /// those of the folder it is created in.
    ///
    /// # Errors
    ///
    /// Fails if the folder already exists or the files cannot be written.
    /// Whatever was written is then removed, along with the folder.
    pub fn write_service_dir(&self, path: impl AsRef<Path>) -> std::io::Result<()> {
        let path = path.as_ref();
        let folder = crate::private::folder_builder();
        folder.create(path)?;
        let written = self.write_into(path, &folder);
        if written.is_err() {
            // The folder belongs to this call, so no part of a key is left
            // in it, and the next attempt finds the name free.
            let _ = std::fs::remove_dir_all(path);
        }
        written
    }

    /// Writes the key's files into the new folder at `path`.
    fn write_into(&self, path: &Path, folder: &std::fs::DirBuilder) -> std::io::Result<()> {
        let public = crate::arti::public_of(&self.secret)
            .ok_or_else(|| std::io::Error::other("not the key of an onion address"))?;
        // Allocated at the file's full length from the start, so no part of
        // the key is left behind by a reallocation.
        let mut secret = [0; 96];
        secret[..32].copy_from_slice(SECRET_HEADER);
        secret[32..].copy_from_slice(&self.secret);
        let written = write_private(&path.join(SECRET_FILE), &secret);
        clear(&mut secret);
        written?;
        let mut public_file = PUBLIC_HEADER.to_vec();
        public_file.extend_from_slice(&public);
        write_private(&path.join(PUBLIC_FILE), &public_file)?;
        write_private(
            &path.join(HOSTNAME_FILE),
            format!("{}\n", self.address()).as_bytes(),
        )?;
        if self.clients.is_empty() {
            return Ok(());
        }
        let clients = path.join(CLIENTS_FOLDER);
        folder.create(&clients)?;
        for (number, client) in self.clients.iter().enumerate() {
            write_private(
                &clients.join(format!("client{number}.auth")),
                format!("{client}\n").as_bytes(),
            )?;
        }
        Ok(())
    }

    /// Returns the onion address the key owns, in lower case, with
    /// `.onion`. The address is not a secret.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Returns the onion address the key owns, at `port`: where to listen,
    /// and what to give those who will connect.
    pub fn onion_addr(&self, port: u16) -> OnionAddr {
        OnionAddr {
            host: self.address.clone(),
            port,
        }
    }

    /// Returns the onion address the key owns, without `.onion`, as the
    /// session files keys.
    pub(crate) fn service(&self) -> &str {
        service_of(&self.address)
    }
}

/// Writes `data` to a new file at `path` that only the user may read, and
/// has the system write it to disk, because a written key must last.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut how = std::fs::OpenOptions::new();
    how.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    let mut file = how.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_under_onion_names_its_service() {
        let service = crate::arti::address_of(&crate::arti::expand(&[3; 32])).unwrap();
        for host in [
            format!("{service}.onion"),
            format!("{}.ONION.", service.to_ascii_uppercase()),
            format!("www.{service}.onion"),
        ] {
            assert_eq!(
                service_of_host(&host).as_deref(),
                Some(service.as_str()),
                "{host}"
            );
        }
        for host in ["example.com", "onion", ".onion", "short.onion", &service] {
            assert_eq!(service_of_host(host), None, "{host}");
        }
    }

    #[test]
    fn a_circuit_is_a_discard_only_address_outside_the_machine_and_its_network() {
        let circuit = Circuit::new([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);
        let addr = circuit.addr();
        assert_eq!(addr.to_string(), "[100::1234:5678:9abc:def0]:0");
        let std::net::IpAddr::V6(ip) = addr.ip() else {
            panic!("an IPv6 address");
        };
        // In the discard-only block: not loopback, unique local or link-local.
        assert_eq!(ip.segments()[..4], [0x100, 0, 0, 0]);
        assert!(!ip.is_loopback());
        assert!(!ip.is_unspecified());
        assert!(!ip.is_unique_local());
        assert!(!ip.is_unicast_link_local());
        assert!(!ip.is_multicast());
        assert!(ip.to_ipv4_mapped().is_none());
        // To the gate it is neither this machine nor its network.
        assert_eq!(
            crate::net::zone::zone(addr.ip()),
            crate::net::zone::Zone::Tor
        );
        assert_eq!(format!("{circuit:?}"), "Circuit(100::1234:5678:9abc:def0)");
        // Another circuit is another address; the same one is the same.
        assert_ne!(Circuit::new([0; 8]).addr(), addr);
        assert_eq!(Circuit::new(circuit.0), circuit);
    }

    const SERVICE: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
    const KEY: &str = "ZPRRMIV6DV6SJFL7SFBSVLJ5VUNPGCDFEVZ7M23LTLVTCCXJQBKA";

    #[test]
    fn a_public_key_gives_the_address_of_its_secret_key() {
        let mut secrets: Vec<[u8; 64]> =
            (1..=4_u8).map(|i| crate::arti::expand(&[i; 32])).collect();
        // C Tor's form takes any 64 bytes, not only an expanded seed.
        secrets.push(std::array::from_fn(|i| u8::try_from(i * 7 % 251).unwrap()));
        for mut secret in secrets {
            let public = crate::arti::public_of(&secret).unwrap();
            let key = OnionKey::from_expanded(&mut secret).unwrap();
            assert_eq!(address_of_public_key(&public).unwrap(), key.address());
            assert_eq!(
                OnionAddr::from_public_key(&public, 80).unwrap(),
                key.onion_addr(80)
            );
        }
    }

    #[test]
    fn a_public_key_is_the_first_part_of_its_address() {
        let decoded = base32_decode(SERVICE.to_uppercase().as_bytes()).unwrap();
        let public = <[u8; 32]>::try_from(&decoded[..32]).unwrap();
        assert_eq!(
            address_of_public_key(&public).unwrap(),
            format!("{SERVICE}.onion")
        );
    }

    #[test]
    fn bytes_that_are_no_public_key_have_no_address() {
        // y = 2 has no x on the curve; y = 3 has one.
        let mut point = [0; 32];
        point[0] = 2;
        assert_eq!(address_of_public_key(&point), Err(KeyError::NotPublicKey));
        assert_eq!(
            OnionAddr::from_public_key(&point, 80),
            Err(KeyError::NotPublicKey)
        );
        point[0] = 3;
        assert!(address_of_public_key(&point).is_ok());
        assert_eq!(address_of_public_key(&NEUTRAL), Err(KeyError::NotPublicKey));
    }

    #[test]
    fn onion_addresses_are_checked_offline() {
        use crate::names::is_onion_address;
        let service = format!("{SERVICE}.onion");
        assert!(is_onion_address(&service));
        assert!(is_onion_address(&format!("{service}.")));
        assert!(!is_onion_address(&format!("{service}..")));
        assert!(is_onion_address(&service.to_ascii_uppercase()));
        assert!(is_onion_address(&format!("www.{service}")));
        assert!(!is_onion_address("example.onion"));
        assert!(!is_onion_address(&service.replace("wzczad", "wzczab")));
    }

    #[test]
    fn a_key_is_read_as_c_tor_writes_it() {
        let key = ClientKey::parse(
            format!(
                " {}:descriptor:x25519:{}\n",
                SERVICE.to_uppercase(),
                KEY.to_lowercase()
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(key.service(), SERVICE);
        assert_eq!(key.address(), format!("{SERVICE}.onion"));
        assert_eq!(
            key.secret,
            <[u8; 32]>::try_from(base32_decode(KEY.as_bytes()).unwrap()).unwrap()
        );
        assert_eq!(format!("{key:?}"), "ClientKey { .. }");
    }

    #[test]
    fn a_malformed_key_says_what_is_wrong() {
        let wrong = |text: &str, why: KeyError| {
            assert_eq!(
                ClientKey::parse(text.as_bytes()).unwrap_err(),
                why,
                "{text}"
            );
        };
        wrong("", KeyError::PartCount);
        wrong(&format!("{SERVICE}:descriptor:x25519"), KeyError::PartCount);
        wrong(
            &format!("{SERVICE}:descriptor:x25519:{KEY}:more"),
            KeyError::PartCount,
        );
        wrong(
            &format!("{SERVICE}.onion:descriptor:x25519:{KEY}"),
            KeyError::Address,
        );
        wrong(
            &format!(
                "{}:descriptor:x25519:{KEY}",
                SERVICE.replace("wzczad", "wzczab")
            ),
            KeyError::Address,
        );
        wrong(
            &format!("{SERVICE}:intro:x25519:{KEY}"),
            KeyError::NotDescriptor,
        );
        wrong(
            &format!("{SERVICE}:descriptor:ed25519:{KEY}"),
            KeyError::NotX25519,
        );
        wrong(
            &format!("{SERVICE}:descriptor:x25519:{}", &KEY[..50]),
            KeyError::KeyBytes,
        );
        wrong(
            &format!("{SERVICE}:descriptor:x25519:{}1", &KEY[..51]),
            KeyError::KeyBytes,
        );
        assert_eq!(
            ClientKey::parse(b"\xff\xfe").unwrap_err(),
            KeyError::NotText
        );
    }

    #[test]
    fn a_key_is_made_from_its_parts_and_they_are_cleared() {
        let mut secret = <[u8; 32]>::try_from(base32_decode(KEY.as_bytes()).unwrap()).unwrap();
        let expected = secret;
        let key = ClientKey::from_bytes(&format!("{}.onion", SERVICE.to_uppercase()), &mut secret)
            .unwrap();
        assert_eq!(key.address(), format!("{SERVICE}.onion"));
        assert_eq!(key.secret, expected);
        assert_eq!(secret, [0; 32]);
        let mut other = [1; 32];
        assert_eq!(
            ClientKey::from_bytes("example.onion", &mut other).unwrap_err(),
            KeyError::Address
        );
        assert_eq!(other, [1; 32]);
    }

    #[test]
    fn a_key_gives_back_the_secret_it_was_made_from() {
        let mut secret = <[u8; 32]>::try_from(base32_decode(KEY.as_bytes()).unwrap()).unwrap();
        let expected = secret;
        let client = ClientKey::from_bytes(SERVICE, &mut secret).unwrap();
        let mut exported = client.to_bytes();
        assert_eq!(exported, expected);
        let again = ClientKey::from_bytes(SERVICE, &mut exported).unwrap();
        assert_eq!(again.public_key(), client.public_key());

        let onion = OnionKey::generate().unwrap();
        let mut expanded = onion.to_expanded();
        let restored = OnionKey::from_expanded(&mut expanded).unwrap();
        assert_eq!(restored.address(), onion.address());
        assert_eq!(restored.to_expanded(), onion.to_expanded());
        // A key made from a seed gives what the seed expanded to.
        let mut seed = [7; 32];
        let seeded = OnionKey::from_seed(&mut seed).unwrap();
        let mut seeded_expanded = seeded.to_expanded();
        assert_eq!(
            OnionKey::from_expanded(&mut seeded_expanded)
                .unwrap()
                .address(),
            seeded.address()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_of_keys_is_read_as_c_tor_reads_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("underneath-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let private = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        private(&dir, 0o700);
        let line = format!("{SERVICE}:descriptor:x25519:{KEY}\n");
        for (name, text) in [
            ("b.auth_private", line.as_str()),
            // To C Tor, a name that is only the suffix is a key file too.
            (".auth_private", line.as_str()),
            ("notes.txt", "x"),
            ("auth_private", "x"),
        ] {
            std::fs::write(dir.join(name), text).unwrap();
            private(&dir.join(name), 0o600);
        }
        let keys = ClientKey::read_dir(&dir).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(
            keys.iter()
                .all(|key| key.address() == format!("{SERVICE}.onion"))
        );
        assert_eq!(
            ClientKey::read_file(dir.join(".auth_private"))
                .unwrap()
                .address(),
            format!("{SERVICE}.onion")
        );

        // A file others may read is refused, and named.
        private(&dir.join("b.auth_private"), 0o644);
        assert!(matches!(
            ClientKey::read_dir(&dir).unwrap_err(),
            KeyFileError::NotPrivate { path, .. } if path.ends_with("b.auth_private")
        ));
        private(&dir.join("b.auth_private"), 0o600);
        // A file that holds no key says what is wrong, and reveals none of
        // its contents.
        std::fs::write(dir.join("b.auth_private"), "secret-ish nonsense").unwrap();
        let error = ClientKey::read_dir(&dir).unwrap_err();
        assert_eq!(
            error,
            KeyFileError::Malformed {
                path: dir.join("b.auth_private"),
                why: KeyError::PartCount
            }
        );
        assert!(!error.to_string().contains("nonsense"), "{error}");
        // A folder others may enter is refused.
        private(&dir, 0o755);
        assert!(matches!(
            ClientKey::read_dir(&dir).unwrap_err(),
            KeyFileError::NotPrivate { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_onion_key_owns_one_address_and_c_tors_files_keep_it() {
        let key = OnionKey::generate().unwrap();
        let address = key.address();
        assert!(is_onion_address(address), "{address}");
        assert_eq!(key.onion_addr(80).to_string(), format!("{address}:80"));
        assert!(!format!("{key:?}").contains("secret"));
        let mut seed = [9; 32];
        let one = OnionKey::from_seed(&mut seed).unwrap();
        assert_eq!(seed, [0; 32]);
        let mut seed = [9; 32];
        assert_eq!(
            OnionKey::from_seed(&mut seed).unwrap().address(),
            one.address()
        );

        let dir = std::env::temp_dir().join(format!("underneath-onion-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        key.write_service_dir(&dir).unwrap();
        assert_eq!(OnionKey::read_service_dir(&dir).unwrap().address(), address);
        assert_eq!(
            std::fs::read_to_string(dir.join("hostname")).unwrap(),
            format!("{address}\n")
        );
        let public = std::fs::read(dir.join("hs_ed25519_public_key")).unwrap();
        assert_eq!(&public[..32], PUBLIC_HEADER);
        assert_eq!(public.len(), 64);
        // An existing folder is not overwritten.
        assert!(key.write_service_dir(&dir).is_err());
        // A file that is not C Tor's key is refused, and reveals nothing.
        std::fs::write(dir.join("hs_ed25519_secret_key"), b"== something else ==").unwrap();
        assert!(matches!(
            OnionKey::read_service_dir(&dir).unwrap_err(),
            KeyFileError::Malformed {
                why: KeyError::NotAddressKey,
                ..
            }
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                OnionKey::read_service_dir(&dir).unwrap_err(),
                KeyFileError::NotPrivate { .. }
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_onion_addr_is_read_and_written_as_host_and_port() {
        let text = format!("{SERVICE}.onion:443");
        let addr: OnionAddr = text.parse().unwrap();
        assert_eq!(addr.host(), format!("{SERVICE}.onion"));
        assert_eq!(addr.port(), 443);
        assert_eq!(addr.to_string(), text);
        assert_eq!(
            OnionAddr::new(&SERVICE.to_uppercase(), 80).unwrap().port(),
            80
        );
        for (bad, why) in [
            ("example.onion:80", OnionAddrError::Host),
            ("nope", OnionAddrError::Port),
            (&format!("{SERVICE}.onion:x"), OnionAddrError::Port),
            (&format!("{SERVICE}.onion:65536"), OnionAddrError::Port),
            (&format!("{SERVICE}.onion"), OnionAddrError::Port),
        ] {
            assert_eq!(bad.parse::<OnionAddr>().unwrap_err(), why, "{bad}");
        }
        assert_eq!(
            OnionAddr::new("example.onion", 80).unwrap_err(),
            OnionAddrError::Host
        );
    }

    #[test]
    fn a_client_key_issued_gives_the_public_half_its_address_admits() {
        // RFC 7748's first X25519 key pair.
        let mut secret: [u8; 32] =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let key = ClientKey::from_bytes(SERVICE, &mut secret).unwrap();
        let public = key.public_key();
        assert_eq!(
            public.public.to_vec(),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let written = public.to_string();
        assert!(written.starts_with("descriptor:x25519:"), "{written}");
        assert_eq!(
            ClientPublicKey::parse(format!(" {written}\n").as_bytes()).unwrap(),
            public
        );
        for bad in [
            "descriptor:x25519",
            "client:x25519:AAAA",
            "descriptor:ed25519:AAAA",
            "descriptor:x25519:AAAA",
        ] {
            assert!(ClientPublicKey::parse(bad.as_bytes()).is_err(), "{bad}");
        }

        assert_eq!(written.parse::<ClientPublicKey>().unwrap(), public);
        assert_eq!(ClientPublicKey::from_bytes(public.to_bytes()), public);
        let issued = ClientKey::generate(&format!("{SERVICE}.onion")).unwrap();
        let admitted = issued.public_key();
        assert_eq!(issued.address(), format!("{SERVICE}.onion"));
        assert_eq!(
            ClientKey::generate("example.onion").unwrap_err(),
            KeyError::Address
        );
        let dir = std::env::temp_dir().join(format!("underneath-issued-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let file = dir.join("issued.auth_private");
        issued.write_file(&file).unwrap();
        assert!(issued.write_file(&file).is_err());
        let read = ClientKey::read_file(&file).unwrap();
        assert_eq!(read.address(), format!("{SERVICE}.onion"));
        assert_eq!(read.public_key(), admitted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_onion_key_keeps_the_clients_it_admits_as_c_tor_does() {
        let one = ClientKey::generate(SERVICE).unwrap().public_key();
        let two = ClientKey::generate(SERVICE).unwrap().public_key();
        let key = OnionKey::generate().unwrap();
        assert_eq!(key.clients(), &[] as &[ClientPublicKey]);
        let key = key.with_client(one).with_clients([one, two]);
        assert_eq!(key.clients(), [one, two]);
        assert_eq!(
            key.clone().without_clients().clients(),
            &[] as &[ClientPublicKey]
        );
        assert_eq!(
            key.clone().without_clients().with_clients([two]).clients(),
            [two]
        );

        let dir = std::env::temp_dir().join(format!("underneath-admits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        key.write_service_dir(&dir).unwrap();
        let read = OnionKey::read_service_dir(&dir).unwrap();
        assert_eq!(read.address(), key.address());
        assert_eq!(read.clients(), [one, two]);
        assert_eq!(
            std::fs::read_to_string(dir.join("authorized_clients/client1.auth")).unwrap(),
            format!("{two}\n")
        );
        // A file in the folder that is not `.auth` is not read.
        std::fs::write(dir.join("authorized_clients/notes.txt"), b"nothing").unwrap();
        assert_eq!(OnionKey::read_service_dir(&dir).unwrap().clients().len(), 2);
        // How an address is defended is not part of its key.
        let defended = OnionKey::read_service_dir(&dir)
            .unwrap()
            .with_defences(Defences::new().with_introduction_points(5));
        assert_eq!(defended.defences().introduction_points(), Some(5));
        assert_eq!(
            OnionKey::read_service_dir(&dir).unwrap().defences(),
            Defences::new()
        );
        // A malformed file is named in the error.
        let bad = dir.join("authorized_clients/bad.auth");
        std::fs::write(&bad, b"nothing").unwrap();
        #[cfg(unix)]
        {
            // A client file others can read is refused as the key is.
            use std::os::unix::fs::PermissionsExt;
            assert!(matches!(
                OnionKey::read_service_dir(&dir).unwrap_err(),
                KeyFileError::NotPrivate { path, .. } if path.ends_with("bad.auth")
            ));
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            OnionKey::read_service_dir(&dir).unwrap_err(),
            KeyFileError::Malformed { path, .. } if path.ends_with("bad.auth")
        ));
        // An entry for the clients that cannot be followed fails, and never
        // opens the address to any client.
        #[cfg(unix)]
        {
            let clients = dir.join("authorized_clients");
            std::fs::remove_dir_all(&clients).unwrap();
            std::os::unix::fs::symlink(dir.join("nowhere"), &clients).unwrap();
            assert!(OnionKey::read_service_dir(&dir).is_err());
            std::fs::remove_file(&clients).unwrap();
            std::os::unix::fs::symlink(&clients, &clients).unwrap();
            assert!(OnionKey::read_service_dir(&dir).is_err());
            std::fs::remove_file(&clients).unwrap();
            assert_eq!(OnionKey::read_service_dir(&dir).unwrap().clients(), &[]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bytes_that_are_plainly_no_key_of_an_address_are_refused() {
        let refused = |secret: [u8; 64], what: &str| {
            let mut given = secret;
            assert_eq!(
                OnionKey::from_expanded(&mut given).unwrap_err(),
                KeyError::NotAddressKey,
                "{what}"
            );
            // A refused secret is left as it was given.
            assert_eq!(given, secret, "{what}");
        };
        refused([0; 64], "all zeros");
        // The scalar zero, with a nonzero second half.
        let mut zero = [7; 64];
        zero[..32].fill(0);
        refused(zero, "the scalar zero");
        // The order of the curve's group, which is zero as a scalar.
        let mut order = [7; 64];
        order[..32].copy_from_slice(&hex(
            "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        ));
        refused(order, "the group's order");
        // A second half of zeros, under a scalar that is a valid key's.
        let mut seed = [9; 32];
        let whole = OnionKey::from_seed(&mut seed).unwrap();
        let mut halved = whole.secret;
        halved[32..].fill(0);
        refused(halved, "a second half of zeros");
        // The key itself is accepted, as C Tor's file holds it.
        let mut secret = whole.secret;
        let key = OnionKey::from_expanded(&mut secret).unwrap();
        assert_eq!(key.address(), whole.address());
        assert_eq!(secret, [0; 64]);

        // A file with C Tor's header and such bytes holds no key.
        let dir = std::env::temp_dir().join(format!("underneath-nokey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        whole.write_service_dir(&dir).unwrap();
        let file = dir.join(SECRET_FILE);
        let written = std::fs::read(&file).unwrap();
        assert_eq!(written.len(), 96);
        for bytes in [
            [SECRET_HEADER.as_slice(), &[0; 64]].concat(),
            // And a file longer than C Tor's is not read as one.
            [written.as_slice(), b"more"].concat(),
        ] {
            std::fs::remove_file(&file).unwrap();
            write_private(&file, &bytes).unwrap();
            assert_eq!(
                OnionKey::read_file(&file).unwrap_err(),
                KeyFileError::Malformed {
                    path: file.clone(),
                    why: KeyError::NotAddressKey
                }
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn only_files_of_a_keys_length_are_read_from_folders_of_their_number() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("underneath-bounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::private::folder_builder().create(&dir).unwrap();
        let unreadable = |path: &Path, kind| KeyFileError::Unreadable {
            path: path.to_owned(),
            kind,
        };
        let too_long = std::io::ErrorKind::InvalidData;
        let not_a_file = std::io::ErrorKind::InvalidInput;
        let line = format!("{SERVICE}:descriptor:x25519:{KEY}\n");
        // A file far longer than a key, full of the whitespace a key's text
        // may have around it, is not read to find one.
        let long = dir.join("long.auth_private");
        write_private(
            &long,
            format!("{}{line}", " ".repeat(LONGEST_KEY_FILE)).as_bytes(),
        )
        .unwrap();
        assert_eq!(
            ClientKey::read_file(&long).unwrap_err(),
            unreadable(&long, too_long)
        );
        assert_eq!(
            ClientPublicKey::read_file(&long).unwrap_err(),
            unreadable(&long, too_long)
        );
        // Nor is anything that is not a file, such as a folder or a device.
        let folder = dir.join("folder.auth");
        std::fs::create_dir(&folder).unwrap();
        for other in [folder.as_path(), Path::new("/dev/null")] {
            assert_eq!(
                ClientPublicKey::read_file(other).unwrap_err(),
                unreadable(other, not_a_file)
            );
        }
        std::fs::remove_dir(&folder).unwrap();
        std::fs::remove_file(&long).unwrap();

        // A folder is listed up to a limit on the number of files, and no
        // further.
        for name in ["a.auth_private", "b.auth_private", "c.txt"] {
            write_private(&dir.join(name), line.as_bytes()).unwrap();
        }
        assert_eq!(files_ending(&dir, KEY_ENDING, 3).unwrap().len(), 2);
        assert_eq!(
            files_ending(&dir, KEY_ENDING, 2).unwrap_err(),
            unreadable(&dir, too_long)
        );
        assert_eq!(ClientKey::read_dir(&dir).unwrap().len(), 2);
        // A file a key is written to belongs to the user alone from the
        // start.
        let mode = std::fs::metadata(dir.join("a.auth_private"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_file_or_folder_is_not_found_by_every_reader() {
        let dir = std::env::temp_dir().join(format!("underneath-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let missing = |path: &Path| KeyFileError::Unreadable {
            path: path.to_owned(),
            kind: std::io::ErrorKind::NotFound,
        };
        let file = dir.join("key");
        assert_eq!(ClientKey::read_file(&file).unwrap_err(), missing(&file));
        assert_eq!(ClientKey::read_dir(&dir).unwrap_err(), missing(&dir));
        assert_eq!(
            ClientPublicKey::read_file(&file).unwrap_err(),
            missing(&file)
        );
        assert_eq!(ClientPublicKey::read_dir(&dir).unwrap_err(), missing(&dir));
        assert_eq!(OnionKey::read_file(&file).unwrap_err(), missing(&file));
        assert_eq!(OnionKey::read_service_dir(&dir).unwrap_err(), missing(&dir));
        // As an I/O error, it is not found too, and keeps what it was.
        let error = std::io::Error::from(missing(&file));
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(error.get_ref().unwrap().is::<KeyFileError>());
    }

    #[test]
    fn a_public_key_written_to_a_file_is_read_back_as_c_tor_reads_it() {
        let public = ClientKey::generate(SERVICE).unwrap().public_key();
        let dir = std::env::temp_dir().join(format!("underneath-public-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::private::folder_builder().create(&dir).unwrap();
        let file = dir.join("one.auth");
        public.write_file(&file).unwrap();
        assert!(public.write_file(&file).is_err());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{public}\n")
        );
        assert_eq!(ClientPublicKey::read_dir(&dir).unwrap(), [public]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_errors_become_io_errors_of_their_kind() {
        let kind = |error: std::io::Error| error.kind();
        assert_eq!(
            kind(KeyError::NotText.into()),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(kind(KeyError::NoRandom.into()), std::io::ErrorKind::Other);
        assert_eq!(
            kind(OnionAddrError::Host.into()),
            std::io::ErrorKind::InvalidInput
        );
        let refused = KeyFileError::NotPrivate {
            path: PathBuf::from("/k"),
            why: NotPrivate::NotFile,
        };
        assert_eq!(kind(refused.into()), std::io::ErrorKind::PermissionDenied);
        let malformed = KeyFileError::Malformed {
            path: PathBuf::from("/k"),
            why: KeyError::PartCount,
        };
        assert_eq!(kind(malformed.into()), std::io::ErrorKind::InvalidData);
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn base32_is_written_and_read_back() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base32_decode(base32_encode(data).as_bytes()).unwrap(), data);
        }
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn base32_is_read_in_either_case_without_padding() {
        // RFC 4648's test vectors, without their padding.
        for (text, data) in [
            ("", &b""[..]),
            ("MY", b"f"),
            ("MZXQ", b"fo"),
            ("MZXW6", b"foo"),
            ("MZXW6YQ", b"foob"),
            ("MZXW6YTB", b"fooba"),
            ("mzxw6ytboi", b"foobar"),
        ] {
            assert_eq!(base32_decode(text.as_bytes()).unwrap(), data, "{text}");
        }
        // Leftover bits that are not zero, a length no bytes produce, and
        // characters outside the alphabet.
        for text in ["MZ", "M", "MZX", "MZXW6YT", "MZ1Q", "MZXQ===="] {
            assert_eq!(base32_decode(text.as_bytes()), None, "{text}");
        }
    }
}

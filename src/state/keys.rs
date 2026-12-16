//! The onion keys an application keeps between runs, under names of its
//! own.
//!
//! They are kept in one file beside the Tor state and sealed the same way,
//! but with a key that does not change from week to week, because an
//! address's key must last as long as the application wants the address.
//! Unlike the Tor state, a file that cannot be opened is never silently
//! discarded: the addresses its keys own would be lost with it.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use super::seal::{self, Identity, Kept, Kind};
use super::{
    Held, LARGEST, hold, hold_existing, location, make_parent, open_kept, put, undate, wipe_file,
};
use crate::onion::OnionKey;

/// The name of the file in the state's folder.
pub(super) const FILE_NAME: &str = "onion-keys";

/// The slot the keys are sealed in. It is not any week's slot, so the keys
/// never expire and no key of the Tor state opens them.
const SLOT: u64 = u64::MAX;

/// The longest name a key can be kept under.
const LONGEST_NAME: usize = 255;

/// The onion keys of one application, for this user on this machine.
pub(crate) struct Keys {
    path: PathBuf,
    application: String,
    basis: super::identity::Basis,
}

impl Keys {
    /// Returns the kept keys of `application`, if there is a folder to keep
    /// them in.
    pub(crate) fn of(
        application: &str,
        base: Option<&Path>,
        basis: super::identity::Basis,
    ) -> std::io::Result<Self> {
        let folder = location(application, base).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "no folder to keep onion keys in is known on this system",
            )
        })?;
        Ok(Self {
            path: folder.join(FILE_NAME),
            application: application.to_owned(),
            basis,
        })
    }

    /// Returns the key kept as `name`, creating and keeping it the first
    /// time.
    ///
    /// # Errors
    ///
    /// Fails if the kept keys cannot be read or opened, for any reason
    /// other than there being none. The file is then left as it is, and no
    /// key is created in place of one it may hold.
    pub(crate) fn get_or_make(&self, name: &str) -> std::io::Result<OnionKey> {
        check_name(name)?;
        let folder = self.path.parent().unwrap_or(Path::new("."));
        make_parent(folder)?;
        // Learning the machine's identity can wait on the system, which no
        // other run should wait for behind the folder's lock.
        self.basis.learn();
        let held = hold(folder).map_err(|error| unusable_folder(&error))?;
        let identity = self.identity(&held)?;
        let mut keys = Cleared(self.read(&identity, &held)?);
        if let Some(kept) = keys.0.iter().find(|kept| kept.name == name) {
            return key_of(kept);
        }
        // A sealed file holds at most this many, and one that held more
        // would never open again.
        if keys.0.len() >= seal::MAX_FILES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::QuotaExceeded,
                format!(
                    "at most {} onion keys are kept: forget one before keeping another",
                    seal::MAX_FILES
                ),
            ));
        }
        let key = OnionKey::generate()?;
        keys.0.push(Kept {
            kind: Kind::OnionKey,
            name: name.to_owned(),
            data: key.secret.to_vec(),
        });
        self.write(&keys.0, &identity, &held)?;
        Ok(key)
    }

    /// Forgets the key kept as `name`, if any, and returns it. The key is
    /// wiped from the disk, along with the file if it was the last.
    ///
    /// # Errors
    ///
    /// The same as [`Keys::get_or_make`]: keys that cannot be read are not
    /// treated as no keys.
    pub(crate) fn forget(&self, name: &str) -> std::io::Result<Option<OnionKey>> {
        check_name(name)?;
        let folder = self.path.parent().unwrap_or(Path::new("."));
        // No folder is created to forget a key: without one, no key is
        // kept.
        match std::fs::symlink_metadata(folder) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unusable_folder(&error)),
            Ok(_) => {}
        }
        if !super::trusted(folder) {
            return Err(unusable_folder(
                &std::io::ErrorKind::PermissionDenied.into(),
            ));
        }
        self.basis.learn();
        let held = match hold_existing(folder) {
            Ok(held) => held,
            // Removed a moment ago by a run that left it empty.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unusable_folder(&error)),
        };
        let identity = self.identity(&held)?;
        let mut keys = Cleared(self.read(&identity, &held)?);
        let Some(at) = keys.0.iter().position(|kept| kept.name == name) else {
            return Ok(None);
        };
        let removed = Cleared(vec![keys.0.remove(at)]);
        let forgotten = key_of(&removed.0[0])?;
        if keys.0.is_empty() {
            wipe_file(&self.path, &held)?;
        } else {
            self.write(&keys.0, &identity, &held)?;
        }
        Ok(Some(forgotten))
    }

    /// Returns what the keys are sealed with. As for the Tor state, it
    /// includes the owner of the state's folder, which is `held`.
    fn identity(&self, held: &Held) -> std::io::Result<Identity> {
        Ok(super::identity::of(
            &self.application,
            held.owner()?,
            &self.basis,
        ))
    }

    /// Returns the kept keys in the folder `held`: none if there is no
    /// file, and only then.
    ///
    /// A file that exists and cannot be read, or anything else under its
    /// name, is an error. Treated as no keys, it would be overwritten by
    /// the next key kept.
    fn read(&self, identity: &Identity, held: &Held) -> std::io::Result<Vec<Kept>> {
        // The only copy may be aside, in which case nothing is read, and
        // no new file is written over it.
        #[cfg(any(windows, test))]
        super::recover(&self.path, held).map_err(|error| unreadable(&error))?;
        #[cfg(not(any(windows, test)))]
        let _ = held;
        match std::fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(unreadable(&error)),
            Ok(_) => {}
        }
        // Something other than a file under its name cannot be opened as
        // the keys; a file the system will not open keeps the system's
        // reason, such as a permission it lacks.
        let file = open_kept(&self.path, true).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                unusable()
            } else {
                unreadable(&error)
            }
        })?;
        let length = file.metadata().map_err(|error| unreadable(&error))?.len();
        if length > LARGEST {
            return Err(unusable());
        }
        let mut sealed = Vec::new();
        let read = (&file).take(LARGEST).read_to_end(&mut sealed);
        // Reading it may have changed its access time.
        let _ = undate(&file);
        read.map_err(|error| unreadable(&error))?;
        let keys = seal::open(&sealed, identity, [SLOT]).ok_or_else(unusable)?;
        if keys.iter().any(|kept| kept.kind != Kind::OnionKey) {
            drop(Cleared(keys));
            return Err(unusable());
        }
        Ok(keys)
    }

    fn write(&self, keys: &[Kept], identity: &Identity, held: &Held) -> std::io::Result<()> {
        let sealed = seal::seal(keys, identity, SLOT)
            .ok_or_else(|| std::io::Error::other("the onion keys could not be sealed"))?;
        // Nothing makes up for a lost file of keys, so the file it replaces
        // is overwritten only once the new one is sure to take its name.
        put(&self.path, &sealed, held, true)
    }
}

/// Returns the error for kept keys that exist but do not open with this
/// session's identity, or hold what no file of keys holds.
fn unusable() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "the onion keys kept cannot be opened, as when they were kept for another identity, \
         user or machine: they are left as they are",
    )
}

/// Returns the error for kept keys that exist but could not be read.
fn unreadable(error: &std::io::Error) -> std::io::Error {
    std::io::Error::new(
        error.kind(),
        format!("the onion keys kept could not be read, and are left as they are: {error}"),
    )
}

fn unusable_folder(error: &std::io::Error) -> std::io::Error {
    std::io::Error::new(
        error.kind(),
        format!("the folder onion keys are kept in cannot be used: {error}"),
    )
}

/// Kept keys held unsealed, cleared when dropped so no key stays behind in
/// memory that is reused.
struct Cleared(Vec<Kept>);

impl Drop for Cleared {
    fn drop(&mut self) {
        for kept in &mut self.0 {
            crate::onion::clear(&mut kept.data);
        }
    }
}

/// Returns the key that `kept` holds.
fn key_of(kept: &Kept) -> std::io::Result<OnionKey> {
    let mut secret: [u8; 64] = kept.data.as_slice().try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "a kept onion key is malformed",
        )
    })?;
    let key = OnionKey::from_expanded(&mut secret)
        .map_err(|why| std::io::Error::new(std::io::ErrorKind::InvalidData, why));
    crate::onion::clear(&mut secret);
    key
}

fn check_name(name: &str) -> std::io::Result<()> {
    if name.is_empty() || name.len() > LONGEST_NAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "an onion key is kept by a name of 1 to 255 bytes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(dir: &Path) -> Keys {
        // The folder does not exist yet; the first key creates it.
        Keys {
            path: dir.join("app").join(FILE_NAME),
            application: "app".to_owned(),
            basis: super::super::Basis::Detected { sandboxed: false },
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("underneath-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_key_is_kept_by_its_name_until_forgotten() {
        // Long enough that the sealed file's random bytes never contain it.
        const NAME: &str = "a-web-service-of-the-application";
        let dir = scratch("kept");
        let kept = keys(&dir);
        // Forgetting a key creates no folder to look for it in.
        assert!(kept.forget(NAME).unwrap().is_none());
        assert!(!dir.join("app").exists());
        let web = kept.get_or_make(NAME).unwrap();
        let mail = kept.get_or_make("mail").unwrap();
        assert_ne!(web.address(), mail.address());
        assert_eq!(kept.get_or_make(NAME).unwrap().address(), web.address());
        // Nothing of a key, or of its name, is in the clear.
        let file = std::fs::read(&kept.path).unwrap();
        assert!(
            !file
                .windows(NAME.len())
                .any(|window| window == NAME.as_bytes())
        );
        assert_eq!(file.len() % 1024, 0);

        assert_eq!(kept.forget(NAME).unwrap().unwrap().address(), web.address());
        assert!(kept.forget("nothing").unwrap().is_none());
        assert_ne!(kept.get_or_make(NAME).unwrap().address(), web.address());
        assert_eq!(kept.get_or_make("mail").unwrap().address(), mail.address());
        // The file's dates reveal nothing, whether it is read or written.
        let dated = std::time::UNIX_EPOCH + super::super::DATED;
        let about = std::fs::metadata(&kept.path).unwrap();
        assert_eq!(about.modified().unwrap(), dated);
        assert_eq!(about.accessed().unwrap(), dated);
        kept.forget(NAME).unwrap();
        kept.forget("mail").unwrap();
        assert!(!kept.path.exists());
        assert!(kept.get_or_make("").is_err());
        assert!(kept.get_or_make(&"x".repeat(256)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_more_keys_are_kept_than_the_file_can_open() {
        let dir = scratch("full");
        let kept = keys(&dir);
        let first = kept.get_or_make("key-0").unwrap();
        for at in 1..seal::MAX_FILES {
            kept.get_or_make(&format!("key-{at}")).unwrap();
        }
        let refused = kept.get_or_make("one-more").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::QuotaExceeded);
        // The file still opens, with every key in it, and a key that is
        // kept already is still given.
        assert_eq!(
            kept.get_or_make("key-0").unwrap().address(),
            first.address()
        );
        kept.forget("key-1").unwrap();
        kept.get_or_make("one-more").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keys_that_cannot_be_opened_are_an_error_and_left_alone() {
        let dir = scratch("unopened");
        let kept = keys(&dir);
        let web = kept.get_or_make("web").unwrap();
        let sealed = std::fs::read(&kept.path).unwrap();
        // Sealed for someone else, as for another user or machine.
        let elsewhere = Keys {
            path: kept.path.clone(),
            application: "another".to_owned(),
            basis: super::super::Basis::Detected { sandboxed: false },
        };
        let error = elsewhere.get_or_make("web").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        // The error names no folder, and so neither the user nor the
        // application.
        assert!(!error.to_string().contains("app"), "{error}");
        assert!(elsewhere.forget("web").is_err());
        assert_eq!(std::fs::read(&kept.path).unwrap(), sealed);
        assert_eq!(kept.get_or_make("web").unwrap().address(), web.address());
        // The Tor state's keys open none of it.
        let held = hold_existing(&dir.join("app")).unwrap();
        let identity = kept.identity(&held).unwrap();
        assert!(seal::open(&sealed, &identity, super::super::slots_to_try()).is_none());
        assert!(seal::open(&sealed, &identity, [SLOT]).is_some());
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writes `records` sealed as the keys of `kept` would be, as a file
    /// someone with the user's files could craft, and returns its bytes.
    fn crafted(kept: &Keys, records: &[Kept]) -> Vec<u8> {
        let folder = kept.path.parent().unwrap();
        make_parent(folder).unwrap();
        let held = hold(folder).unwrap();
        let identity = kept.identity(&held).unwrap();
        kept.write(records, &identity, &held).unwrap();
        drop(held);
        std::fs::read(&kept.path).unwrap()
    }

    /// A file of keys that opens but holds what no key file holds is an
    /// error, and left exactly as it is: keys are never discarded.
    #[test]
    fn keys_that_open_but_are_not_keys_are_an_error_and_left_alone() {
        let dir = scratch("crafted");
        let kept = keys(&dir);
        let guards = Kept {
            kind: Kind::Guards,
            name: String::new(),
            data: b"{}".to_vec(),
        };
        let sealed = crafted(&kept, &[guards]);
        assert_eq!(
            kept.get_or_make("web").unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            kept.forget("web").unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(std::fs::read(&kept.path).unwrap(), sealed);

        // A key of the wrong length is an error under its own name. Keeping
        // another key keeps it too, unchanged. Forgetting it is an error as
        // well, which leaves it in the file: only a purge removes it.
        let short = Kept {
            kind: Kind::OnionKey,
            name: "short".to_owned(),
            data: vec![7; 10],
        };
        std::fs::remove_file(&kept.path).unwrap();
        crafted(&kept, &[short]);
        assert_eq!(
            kept.get_or_make("short").unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        let web = kept.get_or_make("web").unwrap();
        assert_eq!(
            kept.get_or_make("short").unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(kept.get_or_make("web").unwrap().address(), web.address());
        assert_eq!(
            kept.forget("short").unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(kept.get_or_make("web").unwrap().address(), web.address());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn only_a_file_that_is_not_there_means_no_keys() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("unread");
        let kept = keys(&dir);
        let web = kept.get_or_make("web").unwrap();
        let sealed = std::fs::read(&kept.path).unwrap();
        let invalid = std::io::ErrorKind::InvalidData;

        // A dangling link in place of the file does not count as no keys:
        // no key is created, and nothing replaces the link.
        let away = dir.join("app").join("moved-away");
        std::fs::rename(&kept.path, &away).unwrap();
        std::os::unix::fs::symlink(dir.join("nowhere"), &kept.path).unwrap();
        assert_eq!(kept.get_or_make("web").unwrap_err().kind(), invalid);
        assert_eq!(kept.get_or_make("new").unwrap_err().kind(), invalid);
        assert_eq!(kept.forget("web").unwrap_err().kind(), invalid);
        assert!(kept.path.is_symlink());
        // A link to the keys is not followed either, and a folder does not
        // count as no keys.
        std::fs::remove_file(&kept.path).unwrap();
        std::os::unix::fs::symlink(&away, &kept.path).unwrap();
        assert_eq!(kept.get_or_make("web").unwrap_err().kind(), invalid);
        std::fs::remove_file(&kept.path).unwrap();
        std::fs::create_dir(&kept.path).unwrap();
        assert_eq!(kept.get_or_make("new").unwrap_err().kind(), invalid);
        std::fs::remove_dir(&kept.path).unwrap();
        std::fs::rename(&away, &kept.path).unwrap();

        // A file that exists and cannot be read is an error the application
        // sees, with the system's reason, and is left as it is. A user who
        // may read any file, such as root in a container, is not refused
        // this one.
        std::fs::set_permissions(&kept.path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&kept.path).is_err() {
            let error = kept.get_or_make("new").unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{error}"
            );
            assert!(kept.forget("web").is_err());
        }
        std::fs::set_permissions(&kept.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&kept.path).unwrap(), sealed);
        assert_eq!(kept.get_or_make("web").unwrap().address(), web.address());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keys_moved_aside_by_a_run_that_ended_are_the_keys_still() {
        let dir = scratch("aside");
        let kept = keys(&dir);
        let web = kept.get_or_make("web").unwrap();
        // As left by a run that ended between moving the file aside and
        // putting the new one in its place.
        let aside = super::super::aside_of(&kept.path);
        std::fs::rename(&kept.path, &aside).unwrap();
        assert_eq!(kept.get_or_make("web").unwrap().address(), web.address());
        assert!(kept.path.exists() && !aside.exists());
        std::fs::rename(&kept.path, &aside).unwrap();
        assert_eq!(
            kept.forget("web").unwrap().unwrap().address(),
            web.address()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

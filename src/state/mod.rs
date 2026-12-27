//! What is kept of Tor between runs, so Tor starts warm.
//!
//! The state is one file, sealed with a key derived from the user, the
//! machine and the week it was written in. A run unseals it into Arti's
//! working folder, and the end of a run seals it again. Every failure means
//! a fresh start, and a state that failed is discarded only once a start
//! from nothing has worked, not before. The state's folder exists only
//! while it holds something: a run that leaves it empty removes it, and so
//! does a purge. See `docs/STATE.md`.

mod deflate;
mod hold;
mod identity;
mod keys;
mod prune;
mod seal;

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hold::{Held, hold, hold_existing, open_folder, remove_if_empty};
pub(crate) use identity::Basis;
pub(crate) use keys::Keys;
use seal::{Identity, Kept, Kind};

use crate::bridge::Bridge;
use crate::config::Keep;
use crate::reach::Way;

/// The longest name an application's folders can have.
const LONGEST_NAME: usize = 64;

/// Returns whether `name` is short and a plain file name on every system,
/// so an application's folders can be named by it.
pub(crate) fn is_plain_name(name: &str) -> bool {
    name.len() <= LONGEST_NAME && prune::is_plain_name(name)
}

/// Fails unless `application` can name the application's folders.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig)
/// for a name that is not a plain file name on every system.
pub(crate) fn check_application(application: &str) -> Result<(), crate::Error> {
    if is_plain_name(application) {
        Ok(())
    } else {
        Err(crate::Error::invalid_config(
            "the application's name is not a plain file name, which its folders are named by: \
             letters, digits, `-`, `_` and `.`, 64 bytes at most, with no dot first or last, \
             and no name Windows reserves for a device",
        ))
    }
}

/// How long one key is valid: a week.
const SLOT: u64 = 7 * 24 * 60 * 60;

/// How many slots back a state is opened from, including the current one:
/// a state no run has written for about a month expires.
const SLOTS_TRIED: u64 = 5;

/// The name of the state file in its folder.
const FILE_NAME: &str = "tor-state";

/// The prefix of the name of a kept file being written, before it takes
/// its place.
const WRITING: &str = ".tor-state-";

/// The prefix of the name of a kept file moved aside for another to take
/// its place, on systems that cannot replace an open file.
#[cfg(any(windows, test))]
const ASIDE: &str = ".replaced-";

/// The largest state file that is read, and so the largest written.
///
/// A state is a few megabytes: the directory and one document, padded.
/// Anything larger is not one this crate wrote, and reading it whole could
/// exhaust memory.
const LARGEST: u64 = 64 * 1024 * 1024;

/// How old a file being written must be before a later run treats it as
/// left behind by a crash.
const ABANDONED: Duration = Duration::from_secs(600);

/// The last access and modification time given to the kept files and
/// their folder, whenever they were written: the start of 2001.
///
/// The time of the last metadata change is set by the system, and stays.
const DATED: Duration = Duration::from_hours(271_752);

/// Where Arti keeps its files in the working folder: its cache folder and
/// its state folder, as `src/arti/mod.rs` configures them, and the folder
/// inside the state folder where Arti writes its state.
pub(crate) const CACHE: &str = "cache";
pub(crate) const STATE: &str = "state";
const ARTI_STATE: &str = "state/state";

/// The way that worked last, in the working folder: [`note_way`] writes it.
const WAY: &str = "way";

/// The bridges the Tor Project gave, in the working folder: [`note_given`]
/// writes them.
const GIVEN: &str = "given";

/// The guard set and the vanguard sets, in Arti's state folder.
const GUARDS: &str = "guards.json";
const VANGUARDS: &str = "vanguards.json";

/// The state file of this user on this machine.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a fact of its own about this run's state, not a mode"
)]
pub(crate) struct Store {
    path: PathBuf,
    identity: Identity,
    /// The owner of the state's folder, as recorded in the identity: a
    /// state is sealed only into a folder with that owner.
    owner: [u8; 4],
    drop_guards: bool,
    /// The state this run found, as it was opened for reading. A discard
    /// overwrites this file, whatever has taken its name since.
    read: Option<File>,
    /// Whether the state this run found could not be used, whether it
    /// failed to open or the client failed to start from it, with no start
    /// from nothing having worked since. Until one does, nothing shows that
    /// the state was at fault, so it is left as it is and nothing is sealed
    /// in its place.
    failed: bool,
    /// Whether a state is there that this run could not read: it could not
    /// be held or opened. Nothing shows what it holds, so this run neither
    /// discards it nor seals over it, even once a start from nothing works.
    unread: bool,
    /// Whether the last start from nothing discarded the state.
    discarded: bool,
    /// A digest of what this run sealed last, so unchanged contents are not
    /// sealed again.
    sealed: Option<u64>,
}

/// The outcome of restoring the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Restored {
    /// Nothing was unsealed: there was no state, or none that opened. A
    /// state that did not open is left as it is until [`Store::started`]
    /// reports that a start from nothing has worked.
    Nothing,
    /// The state was unsealed into the working folder.
    Warm,
}

/// Why no state is kept this run, although the session was asked to keep
/// one. Nothing is then read, written or wiped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotKept {
    /// The system has no known folder to keep it in, or the folder above
    /// the state's folder cannot be created.
    NoFolder,
    /// The state's folder does not belong to the user alone, or cannot be
    /// created.
    NotPrivate,
    /// The state's folder cannot be locked, as on a file system without
    /// locks, so no run could tell what another is writing.
    NotHeld,
}

impl Store {
    /// Returns the store of `application`, or `None` if `keep` asks for
    /// nothing to be kept.
    ///
    /// # Errors
    ///
    /// Returns why no state is kept this run, if `keep` asks for one.
    pub(crate) fn open_or_why(
        application: &str,
        keep: Keep,
        base: Option<&Path>,
        basis: &Basis,
    ) -> Result<Option<Self>, NotKept> {
        if keep == Keep::Nothing {
            return Ok(None);
        }
        let folder = location(application, base).ok_or(NotKept::NoFolder)?;
        Self::open_in(application, &folder, keep, basis).map(Some)
    }

    /// Returns the store of `application` whose state is kept in `folder`,
    /// sealed for the identity `basis` gives.
    fn open_in(
        application: &str,
        folder: &Path,
        keep: Keep,
        basis: &Basis,
    ) -> Result<Self, NotKept> {
        make_parent(folder).map_err(|_| NotKept::NoFolder)?;
        state_folder(folder).map_err(|_| NotKept::NotPrivate)?;
        // Learning the machine's identity can wait on the system, which no
        // other run should wait for behind the folder's lock.
        basis.learn();
        let opened = hold(folder).map_err(|_| NotKept::NotHeld).and_then(|held| {
            let _ = clean_up(&held, folder, false);
            // Read from the held folder: reading by name could reach a
            // folder another run has just removed.
            let owner = held.owner().map_err(|_| NotKept::NotHeld)?;
            let identity = identity::of(application, owner, basis);
            Ok((owner, identity))
        });
        match opened {
            Ok((owner, identity)) => Ok(Self {
                path: folder.join(FILE_NAME),
                identity,
                owner,
                drop_guards: keep == Keep::StateWithNewGuards,
                read: None,
                failed: false,
                unread: false,
                discarded: false,
                sealed: None,
            }),
            Err(why) => {
                remove_if_empty(folder);
                Err(why)
            }
        }
    }

    /// Unseals the state into `work`, Arti's empty working folder.
    ///
    /// A state that cannot be opened, or holds anything other than what is
    /// kept, is left exactly as it is, and `work` is left empty. The state
    /// may not be what is wrong: the clock, from which the week of its key
    /// is read, or what the environment says about the user could be. It
    /// is discarded by [`Store::started`], and until then nothing is sealed
    /// in its place.
    pub(crate) fn restore(&mut self, work: &Path) -> Restored {
        self.read = None;
        self.failed = false;
        self.unread = false;
        let folder = self.path.parent().unwrap_or(Path::new("."));
        // Held while it is read, so no run replaces it and overwrites it
        // half-read. A folder that does not exist holds no state.
        // Only a state that is not there is no state: one that cannot be
        // held or opened has failed, and is not sealed over.
        let held = match hold_existing(folder) {
            Ok(held) => held,
            Err(error) => {
                self.failed = error.kind() != std::io::ErrorKind::NotFound;
                self.unread = self.failed;
                return Restored::Nothing;
            }
        };
        #[cfg(any(windows, test))]
        if recover(&self.path, &held).is_err() {
            // The only copy may be aside: nothing is sealed over it.
            self.failed = true;
            self.unread = true;
            return Restored::Nothing;
        }
        let file = match open_kept(&self.path, true) {
            Ok(file) => file,
            Err(error) => {
                self.failed = error.kind() != std::io::ErrorKind::NotFound;
                self.unread = self.failed;
                return Restored::Nothing;
            }
        };
        let mut sealed = Vec::new();
        // Whether the file is no larger than any state this crate writes,
        // and was read whole.
        let read = file.metadata().and_then(|about| {
            if about.len() > LARGEST {
                return Ok(false);
            }
            (&file).take(LARGEST).read_to_end(&mut sealed).map(|_| true)
        });
        // Reading it may have changed its access time.
        let _ = undate(&file);
        drop(held);
        self.unseal(file, read.ok(), &sealed, work)
    }

    /// Unseals `sealed`, read from `file`, into `work`, given how reading
    /// it went: whether the file was small enough to be a state and read
    /// whole, or `None` if reading it failed.
    fn unseal(&mut self, file: File, read: Option<bool>, sealed: &[u8], work: &Path) -> Restored {
        // A file that could not be read shows nothing of what it holds, as
        // one that could not be opened: it is neither discarded nor sealed
        // over. One too large to be a state is not one this crate wrote.
        let Some(fits) = read else {
            self.failed = true;
            self.unread = true;
            return Restored::Nothing;
        };
        let restored = fits
            .then(|| seal::open(sealed, &self.identity, slots_to_try()))
            .flatten()
            .and_then(|files| {
                place(&files, work, self.drop_guards)?;
                // A client starts from what a client left, and from nothing
                // where the state holds only what the session noted.
                let left = |file: &Kept| !matches!(file.kind, Kind::Way | Kind::Given);
                Some(files.iter().any(left))
            });
        self.read = Some(file);
        match restored {
            Some(true) => return Restored::Warm,
            Some(false) => return Restored::Nothing,
            None => {}
        }
        self.failed = true;
        empty(work);
        Restored::Nothing
    }

    /// Starts again from nothing after a start from the state restored into
    /// `work` failed: `work` is emptied and `start` is run.
    ///
    /// The kept state is discarded only if that start works, which shows
    /// the state was at fault. If it fails too, as with no route to the Tor
    /// network, the state was not the cause and is kept for the next run:
    /// someone who can block one start must not be able to make it choose
    /// new guards. A start that is cut short leaves the state to
    /// [`Store::started`], in case a later one works.
    pub(crate) async fn start_over<T, E, F>(
        &mut self,
        work: &Path,
        start: impl FnOnce() -> F,
    ) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        self.failed = true;
        empty(work);
        let started = start().await;
        if started.is_ok() {
            self.discarded = self.started();
        }
        started
    }

    /// Reports that the client has started, and returns whether a state
    /// was discarded.
    ///
    /// If the state this run found could not be used, the start was from
    /// nothing, and its success shows that the state was at fault, not the
    /// clock or the network. The state is then discarded, overwritten
    /// through the handle it was read from, and from now on this run's
    /// state is sealed in its place. A newer state that another run has put
    /// there in the meantime is left alone.
    pub(crate) fn started(&mut self) -> bool {
        // A state this run could not read stays as it is, and so does the
        // rule that nothing is sealed over it.
        if self.unread {
            return false;
        }
        if !std::mem::take(&mut self.failed) {
            return false;
        }
        match self.read.take() {
            Some(file) => {
                discard_read(&self.path, file);
                true
            }
            None => false,
        }
    }

    /// Returns, once, whether the last start from nothing discarded the
    /// state.
    pub(crate) fn take_discarded(&mut self) -> bool {
        std::mem::take(&mut self.discarded)
    }

    /// Returns whether this run keeps nothing because a state is there
    /// that it could not read.
    pub(crate) fn keeps_nothing(&self) -> bool {
        self.unread
    }

    /// Seals what is worth keeping of `work`, Arti's working folder, into
    /// the state file.
    ///
    /// This works whether Arti is running or has stopped: its directory is
    /// read from a copy, and its guards are files it replaces whole.
    /// Nothing is sealed, or reported, while the state this run found has
    /// failed and no start from nothing has worked.
    ///
    /// # Errors
    ///
    /// Fails if the state cannot be sealed or put in place; the previous
    /// state then stays.
    pub(crate) fn save(&mut self, work: &Path) -> std::io::Result<()> {
        self.seal_from(work, false)
    }

    /// Seals what is worth keeping of `work`, as [`Store::save`] does,
    /// unless it is what this run sealed last.
    ///
    /// # Errors
    ///
    /// The same as [`Store::save`].
    pub(crate) fn save_changed(&mut self, work: &Path) -> std::io::Result<()> {
        self.seal_from(work, true)
    }

    fn seal_from(&mut self, work: &Path, only_changed: bool) -> std::io::Result<()> {
        if self.failed {
            // Nothing shows yet that the kept state was at fault, so it is
            // not overwritten.
            return Ok(());
        }
        let mut files = Vec::new();
        let cache = work.join(CACHE);
        let copy = format!("{}.copy", crate::random::name()?);
        if let Some(pruned) = prune::prune(&cache, &copy) {
            let document = fs::read(cache.join(prune::DOCUMENTS).join(&pruned.document));
            if let Ok(document) = document {
                files.push(kept(Kind::Directory, "", pruned.database));
                files.push(kept(Kind::Document, &pruned.document, document));
            }
        }
        for (kind, name) in [(Kind::Guards, GUARDS), (Kind::Vanguards, VANGUARDS)] {
            match fs::read(work.join(ARTI_STATE).join(name)) {
                Ok(data) => files.push(kept(kind, "", data)),
                // Not written by the Tor client yet, or removed by it.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                // A set that cannot be read is not left out of what is
                // sealed: the seal it would replace keeps it.
                Err(error) => return Err(error),
            }
        }
        // Kept whether or not a client ever started: when the Tor Project
        // was asked has to outlast a run that reached nothing.
        if let Ok(given) = fs::read(work.join(GIVEN)) {
            files.push(kept(Kind::Given, "", given));
        }
        if files.is_empty() {
            return Ok(());
        }
        if let Ok(note) = fs::read(work.join(WAY)) {
            files.push(kept(Kind::Way, "", note));
        }
        let digest = digest_of(&files);
        if only_changed && self.sealed == Some(digest) {
            return Ok(());
        }
        let sealed = seal::seal(&files, &self.identity, current_slot())
            .ok_or_else(|| std::io::Error::other("the state could not be sealed"))?;
        let held = hold(self.path.parent().unwrap_or(Path::new(".")))?;
        // The folder may have been removed and created again since the
        // store was opened. A state sealed for one owner in a folder owned
        // by another would open for no later run.
        if held.owner()? != self.owner {
            return Err(std::io::Error::other(
                "the state's folder has another owner than the state is sealed for",
            ));
        }
        put(&self.path, &sealed, &held, false)?;
        self.sealed = Some(digest);
        Ok(())
    }
}

/// Returns a digest of `files` to tell whether they changed. It is not
/// kept, and is no defence against anyone.
fn digest_of(files: &[Kept]) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for file in files {
        (file.kind as u8).hash(&mut hasher);
        file.name.hash(&mut hasher);
        file.data.hash(&mut hasher);
    }
    hasher.finish()
}

/// Replaces the kept file at `path`, in the folder `held`, with `sealed`,
/// atomically.
///
/// The replaced file is overwritten once the folder has been written to
/// disk: until then, a power loss could leave the name pointing at the
/// replaced file, and overwriting it first would leave nothing. If the
/// folder cannot be written to disk, as on Windows, the replaced file is
/// overwritten anyway, unless the file is `precious`, meaning nothing can
/// make up for its loss; such a file is then left as it was, without its
/// name.
///
/// # Errors
///
/// Fails if the system provides no random name, if `sealed` is longer than
/// any kept file that is read back, or if the file cannot be written or put
/// in place. The kept file is then as it was.
pub(super) fn put(path: &Path, sealed: &[u8], held: &Held, precious: bool) -> std::io::Result<()> {
    if u64::try_from(sealed.len()).map_or(true, |length| length > LARGEST) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "more than is kept in one file",
        ));
    }
    let folder = path.parent().unwrap_or(Path::new("."));
    let writing = folder.join(format!("{WRITING}{}", crate::random::name()?));
    let mut file = private_file(&writing)?;
    let written = file
        .write_all(sealed)
        .and_then(|()| file.sync_all())
        .and_then(|()| replace(&writing, path, held, precious));
    if let Err(error) = written {
        let _ = fs::remove_file(&writing);
        return Err(error);
    }
    // Dated only once it is in place: a file being written keeps its
    // creation date, by which a later run recognizes one left by a crash.
    let _ = undate(&file);
    held.undate();
    Ok(())
}

/// Replaces the file at `path` with the one at `writing`, in the folder
/// `held`, and overwrites the replaced file, as [`put`] describes.
#[cfg(not(windows))]
fn replace(writing: &Path, path: &Path, held: &Held, precious: bool) -> std::io::Result<()> {
    replace_synced(writing, path, precious, || held.sync())
}

/// Replaces the file at `path` with the one at `writing`, and overwrites
/// the replaced file once `sync` has written the folder to disk, or anyway
/// unless the file is `precious`.
fn replace_synced(
    writing: &Path,
    path: &Path,
    precious: bool,
    sync: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    // The folder is held, so the file opened here is the one the rename
    // replaces.
    let replaced = open_kept(path, false).ok();
    fs::rename(writing, path)?;
    let synced = sync().is_ok();
    if let Some(mut replaced) = replaced
        && (synced || !precious)
    {
        overwrite(&mut replaced);
    }
    Ok(())
}

/// Replaces the file at `path` with the one at `writing`, in the folder
/// `held`, as [`put`] describes.
///
/// When Windows will not replace an open file, the replaced file is first
/// moved aside under a name of its own, then wiped once the new file is in
/// place, or only removed if it is `precious`: no folder is written to
/// disk here, and an overwritten file could be what a power loss leaves
/// under the name. A run that ends between the two moves leaves no file
/// under the name; the next run that holds the folder moves the one set
/// aside back.
#[cfg(windows)]
fn replace(writing: &Path, path: &Path, held: &Held, precious: bool) -> std::io::Result<()> {
    // The name always has a file when a single rename does the job.
    if replace_synced(writing, path, precious, || held.sync()).is_ok() {
        return Ok(());
    }
    let aside = aside_of(path);
    recover(path, held)?;
    let moved = is_plain_file(path);
    if moved {
        fs::rename(path, &aside)?;
    }
    if let Err(error) = fs::rename(writing, path) {
        if moved {
            let _ = fs::rename(&aside, path);
        }
        return Err(error);
    }
    if moved && precious {
        let _ = fs::remove_file(&aside);
    } else if moved {
        let _ = wipe_file(&aside, held);
    }
    Ok(())
}

/// Returns the name the kept file at `path` is moved aside under while
/// another takes its place.
#[cfg(any(windows, test))]
fn aside_of(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!("{ASIDE}{name}"))
}

/// Deals with a kept file that a run moved aside from `path`, in the folder
/// `held`, and did not wipe.
///
/// If nothing has the name, that run ended before the new file took it, so
/// the file moved aside is the only one and is moved back. If a file has
/// the name, the moved file was replaced, and is wiped.
///
/// # Errors
///
/// Fails if the file moved aside, or the name, cannot be looked at, or the
/// file moved aside could not be moved back: the name then has no file,
/// and the only copy is aside. The caller reads nothing and writes nothing
/// over it.
#[cfg(any(windows, test))]
fn recover(path: &Path, held: &Held) -> std::io::Result<()> {
    let aside = aside_of(path);
    match fs::symlink_metadata(&aside) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(about) if !about.file_type().is_file() => return Ok(()),
        Ok(_) => {}
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let moved = fs::rename(&aside, path);
            held.undate();
            moved
        }
        Ok(about) if about.file_type().is_file() => {
            // Replaced: a copy that cannot be wiped is still only a copy.
            let _ = wipe_file(&aside, held);
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Overwrites the state that `file` was opened on, and removes it from
/// `path` if it is shown to be what is still there.
fn discard_read(path: &Path, mut file: File) {
    overwrite(&mut file);
    let folder = path.parent().unwrap_or(Path::new("."));
    // Held, so no newer state takes the name between the check and the
    // removal. If the folder cannot be held, nothing is removed by name.
    let held = hold_existing(folder);
    let still_there = held.is_ok() && shown_at(&file, path);
    if !still_there {
        // Once overwritten, it stays where it is: without a name, or under
        // its own until a state is put in its place.
        let _ = undate(&file);
    }
    // Windows cannot remove an open file, and it is open until closed.
    drop(file);
    if still_there {
        let _ = fs::remove_file(path);
    }
    if let Ok(held) = &held {
        held.undate();
    }
}

/// Returns whether the file at `path` is shown to be the one `file` was
/// opened on, by the identifiers the system knows it by.
#[cfg(unix)]
fn shown_at(file: &File, path: &Path) -> bool {
    crate::working_dir::still_at(file, path)
}

/// Returns whether the file at `path` is shown to be the one `file` was
/// opened on.
///
/// Windows gives the standard library no way to identify a file, and a
/// file having the name does not show which file it is, so it is
/// identified by its contents.
#[cfg(not(unix))]
fn shown_at(file: &File, path: &Path) -> bool {
    holds_alike(file, path)
}

/// Returns whether the file at `path` holds what `file` does: the same
/// length, and the same first bytes.
///
/// `file` has just been overwritten with random bytes, or is a state as it
/// was sealed, which starts with random bytes of its own, so no other file
/// a run puts in its place starts the same way. A file too short to judge
/// is not shown to be the same.
#[cfg(any(not(unix), test))]
fn holds_alike(file: &File, path: &Path) -> bool {
    /// Enough bytes that no two files share them by chance.
    const COMPARED: usize = 32;
    let start_of = |mut file: &File| {
        let length = file.metadata().ok()?.len();
        file.rewind().ok()?;
        let mut start = Vec::with_capacity(COMPARED);
        file.take(COMPARED as u64).read_to_end(&mut start).ok()?;
        (start.len() == COMPARED).then_some((length, start))
    };
    let Ok(named) = open_kept(path, true) else {
        return false;
    };
    let (ours, theirs) = (start_of(file), start_of(&named));
    ours.is_some() && ours == theirs
}

impl Drop for Store {
    /// Leaves no empty folder behind: if the run kept no state, or discarded
    /// the one it found, nothing reveals that the application ran.
    fn drop(&mut self) {
        if let Some(folder) = self.path.parent() {
            remove_if_empty(folder);
        }
    }
}

/// Deletes the state that `application` keeps, including the onion keys
/// kept with it, and its folder, without creating either. The name is
/// folded to lower case, as [`Config::new`](crate::Config::new) folds it.
///
/// Each file is overwritten before it is removed, as are the files a run
/// that ended while writing one left. This keeps their contents from being
/// read back where the system writes in place, but does not reach copies
/// that a solid-state drive, a copy-on-write file system, a snapshot or
/// swap may hold. Success means every file was overwritten, flushed to the
/// disk and removed; a file that could not be opened or overwritten, such
/// as a read-only file, is still removed where the system allows it, and
/// the error returned. The keys' addresses are lost for good. A folder that
/// does not belong to the user alone is left as it is.
///
/// Only the folder named after `application` is purged. A session on a
/// private network keeps its Tor state in a folder of its own beside it,
/// named after the application followed by `.private-` and eight
/// hexadecimal digits, which this leaves as it is: purge it by that
/// name.
///
/// # Examples
///
/// ```no_run
/// // The user asked for nothing of the application to be left on the disk.
/// underneath::purge("myapp")?;
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` for an application name that
/// [`Config::new`](crate::Config::new) does not accept, holding an
/// [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig): no state
/// is ever kept under such a name. Returns
/// `io::ErrorKind::PermissionDenied` if the folder does not belong to the
/// user alone, in which case it is left as it is, and any error from the
/// system while the folder is looked at or the files are overwritten or
/// removed. If no folder is known on the system, nothing is kept and there
/// is nothing to purge.
pub fn purge(application: &str) -> std::io::Result<()> {
    // Folded as `Config::new` folds it, so the name purges what a session
    // of that name kept, in any case.
    let application = &application.to_ascii_lowercase();
    check_application(application)?;
    match location(application, None) {
        Some(folder) => wipe_folder(&folder),
        None => Ok(()),
    }
}

/// Deletes the state that `application`, folded to lower case as
/// [`Config::new`](crate::Config::new) folds it, keeps in `folder`, as
/// [`Config::state_folder`](crate::Config::state_folder) names it,
/// including the onion keys kept with it, and the application's folder
/// inside `folder`, but not `folder` itself.
///
/// Everything [`purge`] says of how files are removed holds here.
///
/// # Examples
///
/// ```no_run
/// underneath::purge_in("/tmp/state", "myapp")?;
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// # Errors
///
/// As [`purge`], and also `io::ErrorKind::InvalidInput`, holding an
/// [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig), if
/// `folder` is not named by a full path on this machine, as
/// [`Config::state_folder`](crate::Config::state_folder) requires.
pub fn purge_in(folder: impl AsRef<Path>, application: &str) -> std::io::Result<()> {
    let application = &application.to_ascii_lowercase();
    check_application(application)?;
    let folder = folder.as_ref();
    if !crate::names::names_a_local_file(folder) {
        return Err(crate::Error::invalid_config(
            "the folder for the state is not named by a full path on this machine",
        )
        .into());
    }
    match location(application, Some(folder)) {
        Some(folder) => wipe_folder(&folder),
        None => Ok(()),
    }
}

/// Deletes the state in `folder`, and the folder with it, if it is a folder
/// the state is kept in; any other folder is left as it is.
fn wipe_folder(folder: &Path) -> std::io::Result<()> {
    // Only a folder that is not there has nothing to purge: one that
    // cannot be looked at is an error, not a purge that worked.
    match fs::symlink_metadata(folder) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    if !trusted(folder) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the folder the state is kept in is not the user's alone, and is left as it is",
        ));
    }
    let wiped = match hold_existing(folder) {
        Ok(held) => {
            let cleaned = clean_up(&held, folder, true);
            let wiped = wipe_file(&folder.join(FILE_NAME), &held);
            cleaned
                .and(wiped)
                .and(wipe_file(&folder.join(keys::FILE_NAME), &held))
        }
        // Removed by another run a moment ago: nothing is left.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    remove_if_empty(folder);
    wiped
}

/// Overwrites the kept file at `path`, in the folder `held`, with random
/// bytes, and removes it.
///
/// A missing file counts as already wiped. Anything else under its name,
/// such as a link, is not a kept file and is left alone: overwriting
/// through a link would destroy the file it points to. The folder is held,
/// so the file opened is the one removed, and not one a run has just put
/// in its place.
///
/// A file that cannot be looked at, opened or overwritten is an error. One
/// that cannot be opened or overwritten, such as a read-only file, is
/// removed all the same, so its name leads to nothing, and the error is
/// returned, along with any error of the removal.
pub(super) fn wipe_file(path: &Path, held: &Held) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(about) if !about.file_type().is_file() => return Ok(()),
        Ok(_) => {}
    }
    let mut how = OpenOptions::new();
    how.write(true);
    crate::private::no_follow(&mut how);
    let mut file = match how.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            let _ = fs::remove_file(path);
            held.undate();
            return Err(error);
        }
    };
    let overwritten = try_overwrite(&mut file);
    drop(file);
    let removed = fs::remove_file(path);
    // The removal changed the folder's date.
    held.undate();
    overwritten.and(removed)
}

/// Returns whether `path` is a file itself: not a link to one, a folder or
/// anything else.
#[cfg(any(windows, test))]
fn is_plain_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|about| about.file_type().is_file())
}

/// Opens the kept file at `path` for writing, and for reading if `read`
/// says so, if it is a file itself.
///
/// It is checked before it is opened, opened without following links where
/// the system supports that, and checked again as opened.
///
/// # Errors
///
/// Returns `io::ErrorKind::NotFound` if nothing has the name,
/// `io::ErrorKind::InvalidData` if something other than a file has it,
/// such as a link or a folder, and any error from the system as it is
/// looked at or opened, with its kind, such as
/// `io::ErrorKind::PermissionDenied`.
fn open_kept(path: &Path, read: bool) -> std::io::Result<File> {
    let not_a_file = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "something other than a file has the name of a kept file",
        )
    };
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(not_a_file());
    }
    let mut how = OpenOptions::new();
    how.read(read).write(true);
    crate::private::no_follow(&mut how);
    let file = how.open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(not_a_file())
    }
}

/// Returns whether the existing state's folder belongs to the user alone,
/// by the same check as Arti's working folder.
///
/// If the folder's parent is writable by others, another user could have
/// created the folder, or a link in its place, to make this crate
/// overwrite one of the user's files or start from a state of theirs.
fn trusted(folder: &Path) -> bool {
    if !crate::working_dir::is_private(folder) {
        return false;
    }
    // The check created a file in the folder and removed it, which changed
    // the folder's date.
    if let Ok(folder) = open_folder(folder) {
        let _ = undate(&folder);
    }
    true
}

/// Creates the state's folder, one only the user may enter, unless it
/// already exists and is [`trusted`]. A folder that is not trusted is no
/// place for the state: nothing is read, written or removed in it.
fn state_folder(path: &Path) -> std::io::Result<()> {
    match private_folder_new(path) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && trusted(path) => Ok(()),
        other => other,
    }
}

/// Creates the folder that contains the state's folder at `folder`, if it
/// is missing, as with the user's cache folder on a system that has not
/// created one yet. It is a folder only the user may enter, as that folder
/// should be, along with each folder above it that must be created too.
fn make_parent(folder: &Path) -> std::io::Result<()> {
    match folder.parent() {
        Some(parent) => crate::private::folder_builder()
            .recursive(true)
            .create(parent),
        None => Ok(()),
    }
}

/// Removes what a run that ended while writing a kept file left behind in
/// `folder`, which is `held`: no live run is writing one now.
///
/// Files being written are recognized by their exact names. Only those
/// old enough to have been left by a crash are removed, unless `every`,
/// for a purge, which removes them all, along with the files moved aside
/// on Windows, and returns the first failure to wipe one.
fn clean_up(held: &Held, folder: &Path, every: bool) -> std::io::Result<()> {
    let mut wiped = Ok(());
    #[cfg(any(windows, test))]
    for name in [FILE_NAME, keys::FILE_NAME] {
        let path = folder.join(name);
        let recovered = recover(&path, held);
        if every {
            // Whatever became of it, a purge leaves no copy aside, where
            // a later run would move it back.
            let aside = wipe_file(&aside_of(&path), held);
            if wiped.is_ok() {
                wiped = recovered.and(aside);
            }
        }
    }
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if every => return Err(error),
        Err(_) => return Ok(()),
    };
    for entry in entries {
        // A purge reports what it could not look at; a clean-up passes on.
        let about = entry.and_then(|entry| entry.metadata().map(|about| (entry, about)));
        let (entry, about) = match about {
            Ok(found) => found,
            Err(error) => {
                if every && wiped.is_ok() {
                    wiped = Err(error);
                }
                continue;
            }
        };
        let abandoned = about
            .modified()
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > ABANDONED);
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let writing = name
            .strip_prefix(WRITING)
            .is_some_and(crate::random::is_name);
        if writing && (abandoned || every) {
            let result = wipe_file(&entry.path(), held);
            if wiped.is_ok() {
                wiped = result;
            }
        } else if abandoned
            && about.is_file()
            && about.len() == 0
            && name.strip_prefix('.').is_some_and(crate::random::is_name)
        {
            // The empty file that a check of the folder's owner creates and
            // removes, left by a run that ended in between.
            let _ = fs::remove_file(entry.path());
        }
    }
    // Listing the folder may have changed its access time.
    held.undate();
    if every { wiped } else { Ok(()) }
}

fn kept(kind: Kind, name: &str, data: Vec<u8>) -> Kept {
    Kept {
        kind,
        name: name.to_owned(),
        data,
    }
}

/// Writes the unsealed `files` where Arti looks for them in `work`, without
/// the guard sets if they are to be dropped. Returns `None` if any file is
/// not one that is kept, or cannot be written.
fn place(files: &[Kept], work: &Path, drop_guards: bool) -> Option<()> {
    let cache = work.join(CACHE);
    let documents = cache.join(prune::DOCUMENTS);
    let state = work.join(ARTI_STATE);
    for folder in [&cache, &documents, &work.join(STATE), &state] {
        private_folder(folder).ok()?;
    }
    for file in files {
        let path = match file.kind {
            Kind::Directory if file.name.is_empty() => cache.join(prune::DATABASE),
            Kind::Document if prune::is_plain_name(&file.name) => documents.join(&file.name),
            Kind::Guards | Kind::Vanguards if drop_guards => continue,
            Kind::Guards if file.name.is_empty() => state.join(GUARDS),
            Kind::Vanguards if file.name.is_empty() => state.join(VANGUARDS),
            Kind::Way if file.name.is_empty() && file.data.len() == WAY_LENGTH => work.join(WAY),
            Kind::Given if file.name.is_empty() && file.data.len() <= LONGEST_GIVEN => {
                work.join(GIVEN)
            }
            _ => return None,
        };
        private_file(&path).ok()?.write_all(&file.data).ok()?;
    }
    Some(())
}

/// How long the note of the way that worked last is: which way, and the
/// SHA-256 digest of the bridges the session was given.
const WAY_LENGTH: usize = 33;

/// Returns the note that `way` worked with `bridges` given.
fn way_note(way: Way, bridges: &[Bridge]) -> Vec<u8> {
    let mut lines = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for bridge in bridges {
        // A line holds no newline.
        lines.update(bridge.line().as_bytes());
        lines.update(b"\n");
    }
    let mut note = vec![match way {
        Way::Relays => 1,
        Way::Bridges => 2,
        // What is fetched in one run is kept in the next.
        Way::Kept | Way::Fetched => 3,
    }];
    note.extend_from_slice(lines.finish().as_ref());
    note
}

/// Notes in `work` that `way` worked, for the state to keep. Without the
/// note, the next run only begins with another way.
pub(crate) fn note_way(work: &Path, way: Way, bridges: &[Bridge]) {
    let path = work.join(WAY);
    let _ = fs::remove_file(&path);
    let _ = private_file(&path)
        .and_then(|mut file| file.write_all(&way_note(way, bridges)))
        .inspect_err(|_| {
            let _ = fs::remove_file(&path);
        });
}

/// Returns the way noted in `work`, if the session was given the same
/// `bridges` then: a user who gives another means it to be tried.
pub(crate) fn noted_way(work: &Path, bridges: &[Bridge]) -> Option<Way> {
    // Restored at its one length, or written here.
    let note = fs::read(work.join(WAY)).ok()?;
    [Way::Relays, Way::Bridges, Way::Kept]
        .into_iter()
        .find(|way| note == way_note(*way, bridges))
}

/// The bridges the Tor Project gave.
#[derive(Clone)]
pub(crate) struct Given {
    /// When it was last asked and answered.
    pub(crate) asked: SystemTime,
    /// In the order they are to be tried.
    pub(crate) bridges: Vec<Bridge>,
}

/// The most bridges of the Tor Project's that are kept.
pub(crate) const MOST_GIVEN: usize = 16;

/// The longest note of them: the time, and each line with its end.
const LONGEST_GIVEN: usize = 8 + MOST_GIVEN * (crate::bridge::LONGEST_LINE + 1);

/// Notes `given` in `work`, for the state to keep. Without the note, a later
/// run may ask again sooner.
pub(crate) fn note_given(work: &Path, given: &Given) {
    let asked = given
        .asked
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut note = asked.to_be_bytes().to_vec();
    for bridge in given.bridges.iter().take(MOST_GIVEN) {
        note.extend_from_slice(bridge.line().as_bytes());
        note.push(b'\n');
    }
    let path = work.join(GIVEN);
    let _ = fs::remove_file(&path);
    let _ = private_file(&path)
        .and_then(|mut file| file.write_all(&note))
        .inspect_err(|_| {
            let _ = fs::remove_file(&path);
        });
}

/// Returns the bridges noted in `work`, if any note is there.
pub(crate) fn noted_given(work: &Path) -> Option<Given> {
    // Restored at a bounded length, or written here.
    let note = fs::read(work.join(GIVEN)).ok()?;
    let (asked, lines) = note.split_first_chunk()?;
    let asked = Duration::from_secs(u64::from_be_bytes(*asked));
    Some(Given {
        asked: UNIX_EPOCH.checked_add(asked)?,
        bridges: std::str::from_utf8(lines)
            .ok()?
            .lines()
            .take(MOST_GIVEN)
            .filter_map(|line| line.parse().ok())
            .collect(),
    })
}

/// Leaves `work` empty, overwriting its files first where it is on a
/// disk, as the working folder's are when it is removed.
fn empty(work: &Path) {
    if !crate::working_dir::in_memory(work) {
        crate::working_dir::overwrite_all(work);
    }
    if let Ok(entries) = fs::read_dir(work) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                let _ = fs::remove_dir_all(path);
            } else {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Overwrites an open file over its full length with random bytes, and has
/// the system write them to disk.
///
/// If the system provides no random bytes, zeros are used, so the file's
/// contents are overwritten anyway. A file larger than any state holds
/// nothing kept to overwrite, and only regular files are written to.
/// Failures are not reported: the file is removed next, overwritten or
/// not.
pub(crate) fn overwrite(file: &mut File) {
    let _ = try_overwrite(file);
}

/// Overwrites an open file as [`overwrite`] does, and fails if it could
/// not: a file larger than any state holds, or one whose rewind, write or
/// flush to disk fails.
fn try_overwrite(file: &mut File) -> std::io::Result<()> {
    let about = file.metadata()?;
    if !about.is_file() || about.len() > LARGEST {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a file of the size a kept file has, so not overwritten",
        ));
    }
    let mut left = about.len();
    file.rewind()?;
    let mut noise = vec![0_u8; 64 * 1024];
    while left > 0 {
        let now = usize::try_from(left).map_or(noise.len(), |left| left.min(noise.len()));
        if !crate::random::fill(&mut noise[..now]) {
            noise[..now].fill(0);
        }
        file.write_all(&noise[..now])?;
        left -= now as u64;
    }
    file.sync_all()
}

/// Sets a file's or folder's last access and modification times, and on
/// Windows its creation time too, to the fixed date if they differ from
/// it.
///
/// On Unix, setting them moves the time of the last metadata change, which
/// no program can set, to now, so they are set only when one has changed.
pub(super) fn undate(file: &File) -> std::io::Result<()> {
    let dated = UNIX_EPOCH + DATED;
    let about = file.metadata()?;
    let made = cfg!(not(windows)) || about.created().ok() == Some(dated);
    if made && about.modified().ok() == Some(dated) && about.accessed().ok() == Some(dated) {
        return Ok(());
    }
    let times = fs::FileTimes::new().set_accessed(dated).set_modified(dated);
    #[cfg(windows)]
    let times = std::os::windows::fs::FileTimesExt::set_created(times, dated);
    file.set_times(times)
}

/// Returns the current week, counted since 1970.
fn current_slot() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / SLOT)
}

/// Returns the weeks a state may have been written in: this one and those
/// before it, newest first, and finally the next one.
fn slots_to_try() -> impl Iterator<Item = u64> {
    slots_around(current_slot())
}

/// Returns the weeks tried in the week `now`.
///
/// The next week is tried too: a state sealed in the first moments of a
/// week is read, by a clock slightly behind the one that sealed it, as if
/// in the week before. The week is not a secret, and trying one more opens
/// nothing that the correct clock would not; a state still expires when no
/// run has sealed it for about a month.
fn slots_around(now: u64) -> impl Iterator<Item = u64> {
    (0..SLOTS_TRIED)
        .filter_map(move |back| now.checked_sub(back))
        .chain(now.checked_add(1))
}

/// Returns the location of the state file's folder, whether or not it
/// exists, or `None` if none can be found.
///
/// It is in the user's cache folder, which backups commonly skip and the
/// system or the user may empty, or on Windows in the user's local
/// application data, which does not roam to other machines. Values from
/// the environment are used only if they are absolute paths: a relative
/// one would depend on where the application happens to run.
///
/// With `base`, the folder the application named with
/// [`Config::state_folder`](crate::Config::state_folder), the state's folder
/// is in it instead, if it is a full path on this machine.
fn location(application: &str, base: Option<&Path>) -> Option<PathBuf> {
    match base {
        Some(base) => (is_plain_name(application) && crate::names::names_a_local_file(base))
            .then(|| base.join(application)),
        None => location_from(application, |variable| std::env::var_os(variable)),
    }
}

/// Returns the location of the state file's folder, with `environment`
/// giving the value of each environment variable.
fn location_from(
    application: &str,
    environment: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if !is_plain_name(application) {
        return None;
    }
    // Only a full path on this machine: on Windows, a folder on another
    // machine would be reached over the network, outside Tor.
    let named = |variable: &str| {
        environment(variable)
            .map(PathBuf::from)
            .filter(|path| crate::names::names_a_local_file(path))
    };
    let cache = if cfg!(target_os = "macos") {
        named("HOME")?.join("Library/Caches")
    } else if cfg!(unix) {
        named("XDG_CACHE_HOME").or_else(|| named("HOME").map(|home| home.join(".cache")))?
    } else if cfg!(windows) {
        // The user's folder on this machine, which does not roam.
        named("LOCALAPPDATA")?
    } else {
        // No folder for the state is known on other systems, so nothing is
        // kept there.
        return None;
    };
    Some(cache.join(application))
}

/// Creates a folder only the user may enter, unless it already exists. This
/// is for the folders inside Arti's working folder, which belongs to the
/// run.
fn private_folder(path: &Path) -> std::io::Result<()> {
    match private_folder_new(path) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        other => other,
    }
}

/// Creates a new folder only the user may enter.
fn private_folder_new(path: &Path) -> std::io::Result<()> {
    crate::private::folder_builder().create(path)
}

/// Creates a new file only the user may read.
fn private_file(path: &Path) -> std::io::Result<File> {
    let mut how = OpenOptions::new();
    how.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    how.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The identity the tests seal for: the detected one.
    const DETECTED: Basis = Basis::Detected { sandboxed: false };

    fn store(dir: &Path) -> Store {
        Store {
            path: dir.join(FILE_NAME),
            identity: Identity::new(&[b"test"]),
            owner: owner_here(dir),
            drop_guards: false,
            read: None,
            failed: false,
            unread: false,
            discarded: false,
            sealed: None,
        }
    }

    /// Returns the owner a folder created at `dir` would have: that of the
    /// nearest existing folder above it, which the tests created.
    fn owner_here(dir: &Path) -> [u8; 4] {
        #[cfg(unix)]
        {
            let there = dir.ancestors().find(|folder| folder.exists()).unwrap();
            std::os::unix::fs::MetadataExt::uid(&fs::metadata(there).unwrap()).to_be_bytes()
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            [0; 4]
        }
    }

    fn folder_for(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("underneath-state-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("work")).unwrap();
        only_the_users(&dir);
        dir
    }

    /// Lets nobody but the user into `dir`, as when the state's folder is
    /// created.
    fn only_the_users(dir: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = dir;
    }

    fn files_arti_leaves(work: &Path) {
        fs::create_dir_all(work.join(ARTI_STATE)).unwrap();
        fs::write(work.join(ARTI_STATE).join(GUARDS), b"{\"guards\":1}").unwrap();
        fs::write(work.join(ARTI_STATE).join("circuit_timeouts.json"), b"{}").unwrap();
        fs::create_dir_all(work.join(CACHE)).unwrap();
        fs::write(work.join(CACHE).join("dir.lock"), b"").unwrap();
    }

    /// Returns the times a program can set on the file or folder at `path`.
    fn dates(path: &Path) -> (SystemTime, SystemTime) {
        let about = fs::metadata(path).unwrap();
        (about.modified().unwrap(), about.accessed().unwrap())
    }

    #[test]
    fn the_guards_are_kept_and_nothing_else_without_a_directory() {
        let dir = folder_for("keep");
        let mut store = store(&dir);
        files_arti_leaves(&dir.join("work"));
        store.save(&dir.join("work")).unwrap();
        let sealed = fs::read(dir.join(FILE_NAME)).unwrap();
        assert_eq!(sealed.len() % (64 * 1024), 0);
        // The file's dates reveal nothing.
        let modified = fs::metadata(dir.join(FILE_NAME))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(modified, UNIX_EPOCH + DATED);

        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(store.restore(&fresh), Restored::Warm);
        assert_eq!(
            fs::read(fresh.join(ARTI_STATE).join(GUARDS)).unwrap(),
            b"{\"guards\":1}"
        );
        assert!(
            !fresh
                .join(ARTI_STATE)
                .join("circuit_timeouts.json")
                .exists()
        );
        assert!(!fresh.join(CACHE).join("dir.lock").exists());
        // A state that opened and was started from is not discarded by the
        // start.
        assert!(!store.started());
        assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), sealed);
        // A guard set that cannot be read fails the seal, which keeps the
        // one before rather than seal the rest without it.
        let guards = dir.join("work").join(ARTI_STATE).join(GUARDS);
        fs::remove_file(&guards).unwrap();
        fs::create_dir(&guards).unwrap();
        assert!(store.save(&dir.join("work")).is_err());
        assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), sealed);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A state that exists but cannot be opened has failed: nothing is
    /// sealed over it until a start from nothing has worked.
    #[cfg(unix)]
    #[test]
    fn a_state_that_cannot_be_opened_is_not_sealed_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder_for("read-only");
        files_arti_leaves(&dir.join("work"));
        store(&dir).save(&dir.join("work")).unwrap();
        let sealed = fs::read(dir.join(FILE_NAME)).unwrap();
        let path = dir.join(FILE_NAME);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        // Root opens the file all the same, so there is nothing to show.
        if File::options().write(true).open(&path).is_err() {
            let mut again = store(&dir);
            let fresh = dir.join("fresh");
            fs::create_dir_all(&fresh).unwrap();
            assert_eq!(again.restore(&fresh), Restored::Nothing);
            files_arti_leaves(&fresh);
            again.save(&fresh).unwrap();
            // A start from nothing that works shows nothing about a state
            // this run never read: it is neither discarded nor sealed over,
            // and the run keeps nothing.
            assert!(!again.started());
            assert!(again.keeps_nothing());
            again.save(&fresh).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(fs::read(&path).unwrap(), sealed);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The whole state goes through a seal and back: the pruned directory
    /// and its document, the guards and the vanguards, each where Arti
    /// looks for it.
    #[test]
    fn the_directory_guards_and_vanguards_are_kept_and_put_back() {
        let dir = folder_for("whole");
        let work = dir.join("work");
        files_arti_leaves(&work);
        fs::write(work.join(ARTI_STATE).join(VANGUARDS), b"{\"vanguards\":1}").unwrap();
        let document = prune::tests::a_directory_in(&work.join(CACHE));
        store(&dir).save(&work).unwrap();

        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(store(&dir).restore(&fresh), Restored::Warm);
        assert_eq!(
            fs::read(fresh.join(ARTI_STATE).join(GUARDS)).unwrap(),
            b"{\"guards\":1}"
        );
        assert_eq!(
            fs::read(fresh.join(ARTI_STATE).join(VANGUARDS)).unwrap(),
            b"{\"vanguards\":1}"
        );
        let cache = fresh.join(CACHE);
        assert_eq!(
            fs::read(cache.join(prune::DOCUMENTS).join(&document)).unwrap(),
            b"network-status-version 3"
        );
        // The database is the pruned copy, and holds the consensus.
        let connection = rusqlite::Connection::open(cache.join(prune::DATABASE)).unwrap();
        let consensuses: i64 = connection
            .query_row("SELECT count(*) FROM Consensuses", [], |row| row.get(0))
            .unwrap();
        assert_eq!(consensuses, 1);
        // Nothing else of what Arti left is put back.
        assert!(
            !fresh
                .join(ARTI_STATE)
                .join("circuit_timeouts.json")
                .exists()
        );
        assert!(!cache.join("dir.lock").exists());
        drop(connection);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guards_are_dropped_when_asked() {
        let dir = folder_for("drop");
        files_arti_leaves(&dir.join("work"));
        store(&dir).save(&dir.join("work")).unwrap();
        let mut dropping = store(&dir);
        dropping.drop_guards = true;
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(dropping.restore(&fresh), Restored::Warm);
        assert!(!fresh.join(ARTI_STATE).join(GUARDS).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_that_does_not_open_is_left_as_it_is_until_a_start_from_nothing_works() {
        let dir = folder_for("unopened");
        let work = dir.join("work");
        files_arti_leaves(&work);
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        // Sealed for another user or machine, and in a week far from this
        // run's clock: one week too far ahead, and one too far behind.
        let elsewhere = Identity::new(&[b"someone else"]);
        let now = current_slot();
        for (who, week) in [
            (&elsewhere, now),
            (&Identity::new(&[b"test"]), now + 2),
            (&Identity::new(&[b"test"]), now - SLOTS_TRIED),
        ] {
            let files = [kept(Kind::Guards, "", b"{\"guards\":1}".to_vec())];
            let sealed = seal::seal(&files, who, week).unwrap();
            {
                let held = hold_existing(&dir).unwrap();
                put(&dir.join(FILE_NAME), &sealed, &held, false).unwrap();
            }
            let dated = dates(&dir.join(FILE_NAME));

            // Restoring leaves it byte for byte, with its dates unchanged.
            let mut reading = store(&dir);
            assert_eq!(reading.restore(&fresh), Restored::Nothing);
            // The dates first: reading it back here changes its access
            // time where the system records one.
            assert_eq!(dates(&dir.join(FILE_NAME)), dated);
            assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), sealed);
            assert_eq!(fs::read_dir(&fresh).unwrap().count(), 0);

            // Nothing is sealed over it, while the client runs or when the
            // session ends, as long as no start has worked.
            reading.save_changed(&work).unwrap();
            reading.save(&work).unwrap();
            assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), sealed);
            // A run that ends there leaves it for the next.
            drop(reading);
            assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), sealed);

            // Only a successful start from nothing shows the state was at
            // fault: then it is removed, and this run's state is kept.
            let mut reading = store(&dir);
            assert_eq!(reading.restore(&fresh), Restored::Nothing);
            assert!(reading.started());
            assert!(!dir.join(FILE_NAME).exists());
            assert!(!reading.started());
            reading.save_changed(&work).unwrap();
            assert_eq!(store(&dir).restore(&fresh), Restored::Warm);
            empty(&fresh);
            fs::remove_file(dir.join(FILE_NAME)).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_state_thrown_away_was_overwritten() {
        let dir = folder_for("thrown");
        fs::write(dir.join(FILE_NAME), b"not a state at all").unwrap();
        // A second name for the file shows what becomes of it.
        fs::hard_link(dir.join(FILE_NAME), dir.join("other-name")).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Nothing);
        assert_eq!(
            fs::read(dir.join("other-name")).unwrap(),
            b"not a state at all"
        );
        assert!(reading.started());
        assert!(!dir.join(FILE_NAME).exists());
        let left = fs::read(dir.join("other-name")).unwrap();
        assert_eq!(left.len(), 18);
        assert_ne!(left, b"not a state at all");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_week_after_is_tried_and_a_state_still_expires() {
        let tried: Vec<u64> = slots_around(100).collect();
        assert_eq!(tried, [100, 99, 98, 97, 96, 101]);
        // The first weeks there were, and the last there can be.
        assert_eq!(slots_around(1).collect::<Vec<_>>(), [1, 0, 2]);
        assert_eq!(slots_around(u64::MAX).count(), 5);

        // A state sealed as a week began, read by a clock slightly behind,
        // in the week before: it opens.
        let dir = folder_for("week");
        let files = [kept(Kind::Guards, "", b"{}".to_vec())];
        let identity = Identity::new(&[b"test"]);
        let sealed = seal::seal(&files, &identity, current_slot() + 1).unwrap();
        fs::write(dir.join(FILE_NAME), sealed).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(store(&dir).restore(&fresh), Restored::Warm);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_that_has_not_changed_is_not_sealed_again() {
        let dir = folder_for("unchanged");
        let state = dir.join("kept");
        let work = dir.join("work");
        files_arti_leaves(&work);
        let mut keeper = store(&state);
        keeper.save_changed(&work).unwrap();
        assert!(state.join(FILE_NAME).exists());
        // Nothing changed, so nothing is written, and a removed file stays
        // removed.
        fs::remove_file(state.join(FILE_NAME)).unwrap();
        keeper.save_changed(&work).unwrap();
        assert!(!state.join(FILE_NAME).exists());
        // New guards are sealed.
        fs::write(work.join(ARTI_STATE).join(GUARDS), b"{\"guards\":2}").unwrap();
        keeper.save_changed(&work).unwrap();
        let mut reader = store(&state);
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(reader.restore(&fresh), Restored::Warm);
        assert_eq!(
            fs::read(fresh.join(ARTI_STATE).join(GUARDS)).unwrap(),
            b"{\"guards\":2}"
        );
        // The end of a session seals whatever it holds.
        fs::remove_file(state.join(FILE_NAME)).unwrap();
        keeper.save(&work).unwrap();
        assert!(state.join(FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_left_empty_is_removed_and_made_again_to_write() {
        let dir = folder_for("empty");
        let state = dir.join("kept");
        let work = dir.join("work");
        files_arti_leaves(&work);
        // Writing creates the folder, and a folder that holds a state stays.
        let mut keeper = store(&state);
        keeper.save(&work).unwrap();
        drop(keeper);
        assert!(state.join(FILE_NAME).exists());
        let mut stranger = store(&state);
        stranger.identity = Identity::new(&[b"someone else"]);
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(stranger.restore(&fresh), Restored::Nothing);
        assert!(stranger.started());
        drop(stranger);
        assert!(!state.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_is_a_link_or_open_to_others_holds_no_state() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = folder_for("folder");
        let work = dir.join("work");
        files_arti_leaves(&work);
        // A link to a folder of the user's own, where the state's folder
        // would be.
        let real = dir.join("real");
        fs::create_dir(&real).unwrap();
        only_the_users(&real);
        fs::write(real.join(FILE_NAME), b"another file").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(state_folder(&link).is_err());
        assert!(store(&link).save(&work).is_err());
        assert_eq!(
            Store::open_in("test", &link, Keep::State, &DETECTED).err(),
            Some(NotKept::NotPrivate)
        );
        assert_eq!(
            wipe_folder(&link).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read(real.join(FILE_NAME)).unwrap(), b"another file");
        assert!(link.is_symlink());

        // A folder the group or others may enter.
        for mode in [0o750, 0o705, 0o777] {
            let open = dir.join(format!("open-{mode:o}"));
            fs::create_dir(&open).unwrap();
            fs::set_permissions(&open, fs::Permissions::from_mode(mode)).unwrap();
            fs::write(open.join(FILE_NAME), b"another file").unwrap();
            assert!(state_folder(&open).is_err(), "{mode:o}");
            assert!(store(&open).save(&work).is_err(), "{mode:o}");
            assert_eq!(
                Store::open_in("test", &open, Keep::State, &DETECTED).err(),
                Some(NotKept::NotPrivate),
                "{mode:o}"
            );
            assert!(wipe_folder(&open).is_err(), "{mode:o}");
            assert_eq!(
                fs::read(open.join(FILE_NAME)).unwrap(),
                b"another file",
                "{mode:o}"
            );
            // Nothing was created in it, and its dates were not changed.
            assert_eq!(fs::read_dir(&open).unwrap().count(), 1, "{mode:o}");
            assert_ne!(
                fs::metadata(&open).unwrap().modified().unwrap(),
                UNIX_EPOCH + DATED,
                "{mode:o}"
            );
        }

        // The user's own folder is used, and purged with its contents.
        let own = dir.join("own");
        fs::create_dir(&own).unwrap();
        only_the_users(&own);
        assert!(state_folder(&own).is_ok());
        store(&own).save(&work).unwrap();
        assert!(own.join(FILE_NAME).exists());
        wipe_folder(&own).unwrap();
        assert!(!own.exists());
        // A purge creates nothing where there is nothing.
        wipe_folder(&own).unwrap();
        assert!(!own.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_store_is_opened_on_a_folder_made_for_the_user_alone_and_leaves_none_empty() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = folder_for("open");
        // Neither the cache folder nor the state's folder exists yet.
        let folder = dir.join("cache").join("application");
        let opened = Store::open_in("application", &folder, Keep::State, &DETECTED).unwrap();
        for made in [&dir.join("cache"), &folder] {
            let mode = fs::metadata(made).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", made.display());
        }
        assert_eq!(opened.owner, owner_here(&dir));
        // A run that kept nothing leaves no folder for the application.
        drop(opened);
        assert!(!folder.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_state_is_not_sealed_into_a_folder_of_another_owner_than_its_key_has() {
        let dir = folder_for("owner");
        let work = dir.join("work");
        files_arti_leaves(&work);
        let mut keeper = store(&dir);
        // The owner could not be read when the store was opened, or another
        // run has since created the folder anew.
        keeper.owner = u32::MAX.to_be_bytes();
        assert!(keeper.save(&work).is_err());
        assert!(!dir.join(FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_state_files_place_is_left_alone_and_what_it_leads_to() {
        let dir = folder_for("link");
        let other = dir.join("other");
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let link = dir.join(FILE_NAME);
        let relink = || {
            let _ = fs::remove_file(&link);
            fs::write(&other, b"the user's own file").unwrap();
            std::os::unix::fs::symlink(&other, &link).unwrap();
        };
        let untouched = |after: &str| {
            assert_eq!(
                fs::read(&other).unwrap(),
                b"the user's own file",
                "after {after}"
            );
        };
        relink();
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Nothing);
        untouched("a restore");
        assert!(link.is_symlink());
        assert!(!reading.started());
        untouched("a start");
        assert!(link.is_symlink());
        assert_eq!(
            open_kept(&link, true).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        {
            let held = hold_existing(&dir).unwrap();
            wipe_file(&link, &held).unwrap();
        }
        untouched("a wipe");
        assert!(link.is_symlink());
        wipe_folder(&dir).unwrap();
        untouched("a purge");
        // A link under the name of a file being written, as a clean-up
        // wipes those left behind by a crash.
        let writing = dir.join(format!("{WRITING}abandoned"));
        std::os::unix::fs::symlink(&other, &writing).unwrap();
        {
            let held = hold_existing(&dir).unwrap();
            wipe_file(&writing, &held).unwrap();
        }
        untouched("a clean-up");
        assert!(writing.is_symlink());
        // Writing a state replaces the link, not the file it pointed to.
        files_arti_leaves(&dir.join("work"));
        store(&dir).save(&dir.join("work")).unwrap();
        untouched("a save");
        assert!(is_plain_file(&link));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Creates a file being written, as a crash leaves one, `age` ago.
    fn left_writing(dir: &Path, name: &str, age: Duration) -> PathBuf {
        let path = dir.join(format!("{WRITING}{name}"));
        fs::write(&path, b"sealed").unwrap();
        aged(&path, age);
        path
    }

    /// Sets the file at `path` as last written `age` ago.
    fn aged(path: &Path, age: Duration) {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() - age)
            .unwrap();
    }

    /// A purge that cannot look at the folder fails, rather than report a
    /// purge that did nothing.
    #[cfg(unix)]
    #[test]
    fn a_purge_that_cannot_look_reports_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder_for("unseen");
        let closed = dir.join("closed");
        fs::create_dir(&closed).unwrap();
        fs::create_dir(closed.join("app")).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        // Root looks into any folder, so there is nothing to show as root.
        let as_root = fs::read_dir(&closed).is_ok();
        let purged = wipe_folder(&closed.join("app"));
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        if !as_root {
            assert!(purged.is_err(), "{purged:?}");
        }
        assert!(wipe_folder(&dir.join("never")).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_file_a_crash_left_is_cleaned_up() {
        let dir = folder_for("abandoned");
        let old = left_writing(&dir, "00000000000000a1", ABANDONED * 2);
        let new = left_writing(&dir, "00000000000000a2", Duration::ZERO);
        // A file of another name that starts the same is not one.
        let notes = left_writing(&dir, "notes", ABANDONED * 2);
        // The empty file that a check of the folder's owner leaves when a
        // run ends before removing it; one just created may belong to a
        // live run; and files with other names, or with contents, are not
        // such files.
        let probe = dir.join(".0123456789abcdef");
        let live = dir.join(".fedcba9876543210");
        let other = dir.join(".0123456789abcdeg");
        let full = dir.join(".00112233445566ff");
        for file in [&probe, &live, &other] {
            fs::write(file, b"").unwrap();
        }
        fs::write(&full, b"something").unwrap();
        for file in [&probe, &other, &full] {
            aged(file, ABANDONED * 2);
        }
        let held = hold_existing(&dir).unwrap();
        clean_up(&held, &dir, false).unwrap();
        assert!(!old.exists());
        assert_eq!(fs::read(&new).unwrap(), b"sealed");
        assert!(!probe.exists());
        assert!(live.exists() && other.exists() && full.exists());
        assert!(notes.exists());
        // A purge removes every file being written, however recent.
        drop(held);
        wipe_folder(&dir).unwrap();
        assert!(!new.exists());
        assert!(notes.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clean_up_waits_for_a_file_being_put_in_place() {
        let dir = folder_for("race");
        // A run is putting a file in place: it holds the folder, and its
        // file is old enough to be mistaken for one left by a crash.
        let held = hold_existing(&dir).unwrap();
        let writing = left_writing(&dir, "00000000000000a3", ABANDONED * 2);
        let (started, starting) = std::sync::mpsc::channel();
        let folder = dir.clone();
        let cleaning = std::thread::spawn(move || {
            started.send(()).unwrap();
            // As a starting run does.
            let held = hold_existing(&folder).unwrap();
            clean_up(&held, &folder, false).unwrap();
        });
        starting.recv().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(fs::read(&writing).unwrap(), b"sealed");
        fs::rename(&writing, dir.join(keys::FILE_NAME)).unwrap();
        drop(held);
        cleaning.join().unwrap();
        assert_eq!(fs::read(dir.join(keys::FILE_NAME)).unwrap(), b"sealed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_waits_for_a_state_being_put_in_place() {
        let dir = folder_for("reading");
        files_arti_leaves(&dir.join("work"));
        store(&dir).save(&dir.join("work")).unwrap();
        // A run is putting a state in place: it holds the folder.
        let held = hold_existing(&dir).unwrap();
        let (done, reading) = std::sync::mpsc::channel();
        let folder = dir.clone();
        let restoring = std::thread::spawn(move || {
            let fresh = folder.join("fresh");
            fs::create_dir_all(&fresh).unwrap();
            let restored = store(&folder).restore(&fresh);
            done.send(restored).unwrap();
        });
        // Nothing is read while it does.
        assert!(reading.recv_timeout(Duration::from_millis(200)).is_err());
        drop(held);
        assert_eq!(
            reading.recv_timeout(Duration::from_secs(30)).unwrap(),
            Restored::Warm
        );
        restoring.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_put_in_place_is_dated_and_what_it_replaced_overwritten() {
        let dir = folder_for("put");
        let path = dir.join(FILE_NAME);
        fs::write(&path, b"the state before").unwrap();
        // A second name for the file it replaces shows what becomes of it.
        let before = dir.join("before");
        fs::hard_link(&path, &before).unwrap();
        let held = hold_existing(&dir).unwrap();
        put(&path, b"the state after", &held, false).unwrap();
        drop(held);
        assert_eq!(fs::read(&path).unwrap(), b"the state after");
        let replaced = fs::read(&before).unwrap();
        assert_eq!(replaced.len(), 16);
        assert_ne!(replaced, b"the state before");
        let dated = UNIX_EPOCH + DATED;
        for about in [fs::metadata(&path).unwrap(), fs::metadata(&dir).unwrap()] {
            assert_eq!(about.modified().unwrap(), dated);
        }
        // Nothing is left under the name of a file being written.
        let left = fs::read_dir(&dir).unwrap().flatten();
        assert!(
            left.into_iter()
                .all(|entry| { !entry.file_name().to_string_lossy().starts_with(WRITING) })
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn what_a_file_replaces_is_overwritten_only_once_the_folder_is_on_the_disk() {
        let dir = folder_for("durable");
        let path = dir.join(keys::FILE_NAME);
        let before = dir.join("before");
        let writing = dir.join("writing");
        let begin = || {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(&before);
            fs::write(&path, b"the keys before").unwrap();
            fs::hard_link(&path, &before).unwrap();
            fs::write(&writing, b"the keys after").unwrap();
        };
        // When the folder is written to disk, the new file has the name and
        // the replaced one is still whole: whichever of the two a power
        // loss leaves under the name, it is a file of keys.
        begin();
        replace_synced(&writing, &path, true, || {
            assert_eq!(fs::read(&path).unwrap(), b"the keys after");
            assert_eq!(fs::read(&before).unwrap(), b"the keys before");
            Ok(())
        })
        .unwrap();
        assert_ne!(fs::read(&before).unwrap(), b"the keys before");

        // If the folder cannot be written to disk, a file whose loss
        // nothing can make up for is left as it was, without its name.
        begin();
        let refused = || -> std::io::Result<()> { Err(std::io::ErrorKind::Unsupported.into()) };
        replace_synced(&writing, &path, true, refused).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"the keys after");
        assert_eq!(fs::read(&before).unwrap(), b"the keys before");
        // The Tor state, which a cold start replaces, is overwritten.
        begin();
        replace_synced(&writing, &path, false, refused).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"the keys after");
        assert_ne!(fs::read(&before).unwrap(), b"the keys before");

        // The folder is written to disk when a file is put in it.
        let held = hold_existing(&dir).unwrap();
        held.sync().unwrap();
        // And a file of keys is put in place the same way.
        begin();
        put(&path, b"the keys after", &held, true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"the keys after");
        assert_ne!(fs::read(&before).unwrap(), b"the keys before");
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_is_known_again_by_what_it_holds_where_the_system_knows_it_by_nothing() {
        let dir = folder_for("alike");
        let path = dir.join(FILE_NAME);
        let files = [kept(Kind::Guards, "", b"{}".to_vec())];
        let identity = Identity::new(&[b"test"]);
        fs::write(&path, seal::seal(&files, &identity, 1).unwrap()).unwrap();
        let mut read = open_kept(&path, true).unwrap();
        assert!(holds_alike(&read, &path));
        // Once overwritten as it is discarded, it is still the file with
        // that name.
        overwrite(&mut read);
        assert!(holds_alike(&read, &path));
        // A newer state is another file, whether or not it seals the same
        // files again. It is put at a name of its own: what a name removed
        // while open refers to afterwards is up to the system, and differs
        // between systems.
        let newer = dir.join("newer");
        fs::write(&newer, seal::seal(&files, &identity, 1).unwrap()).unwrap();
        assert!(!holds_alike(&read, &newer));
        // No file with the name, and a file too short to judge: neither is
        // shown to be the same.
        assert!(!holds_alike(&read, &dir.join("missing")));
        let short_path = dir.join("short");
        fs::write(&short_path, b"short").unwrap();
        let short = open_kept(&short_path, true).unwrap();
        assert!(!holds_alike(&short, &short_path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_kept_file_moved_aside_and_not_replaced_is_put_back() {
        let dir = folder_for("aside");
        let path = dir.join(keys::FILE_NAME);
        let aside = aside_of(&path);
        assert_eq!(aside, dir.join(".replaced-onion-keys"));
        // A run moved the file aside and ended before the new one took its
        // name: it is the only file of keys there is.
        fs::write(&aside, b"the only keys").unwrap();
        aged(&aside, ABANDONED * 2);
        {
            let held = hold_existing(&dir).unwrap();
            // No clean-up mistakes it for a file a crash left to be wiped.
            clean_up(&held, &dir, false).unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), b"the only keys");
        assert!(!aside.exists());

        // One that was replaced, and not yet wiped, is wiped.
        fs::write(&aside, b"the keys before").unwrap();
        {
            let held = hold_existing(&dir).unwrap();
            recover(&path, &held).unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), b"the only keys");
        assert!(!aside.exists());
        // One that cannot be moved back is an error, and stays where it is.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::rename(&path, &aside).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            let held = hold_existing(&dir).unwrap();
            // Root moves it all the same.
            let as_root = File::create(dir.join("probe")).is_ok();
            let recovered = recover(&path, &held);
            drop(held);
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            if !as_root {
                assert!(recovered.is_err());
                assert_eq!(fs::read(&aside).unwrap(), b"the only keys");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_that_was_read_stays_dated() {
        let dir = folder_for("read");
        files_arti_leaves(&dir.join("work"));
        store(&dir).save(&dir.join("work")).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Warm);
        let about = fs::metadata(dir.join(FILE_NAME)).unwrap();
        assert_eq!(about.accessed().unwrap(), UNIX_EPOCH + DATED);
        assert_eq!(about.modified().unwrap(), UNIX_EPOCH + DATED);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_discard_leaves_a_newer_state_put_in_its_place() {
        let dir = folder_for("newer");
        let work = dir.join("work");
        files_arti_leaves(&work);
        store(&dir).save(&work).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Warm);
        // Another run ends and puts its state in place before a start from
        // nothing shows that this run's state was at fault.
        store(&dir).save(&work).unwrap();
        let newer = fs::read(dir.join(FILE_NAME)).unwrap();
        let started: Result<(), ()> = reading.start_over(&fresh, || async { Ok(()) }).await;
        assert_eq!(started, Ok(()));
        assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), newer);
        // The state this run found was discarded all the same: overwritten
        // where it lies, with no name. Only the newer one is kept.
        assert!(reading.take_discarded());
        // Its own state, it removes, and says so once.
        let mut own = store(&dir);
        assert_eq!(own.restore(&fresh), Restored::Warm);
        let started: Result<(), ()> = own.start_over(&fresh, || async { Ok(()) }).await;
        assert_eq!(started, Ok(()));
        assert!(!dir.join(FILE_NAME).exists());
        assert!(own.take_discarded());
        assert!(!own.take_discarded());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_state_is_discarded_only_when_a_start_from_nothing_works() {
        let dir = folder_for("over");
        let work = dir.join("work");
        files_arti_leaves(&work);
        store(&dir).save(&work).unwrap();
        let kept = fs::read(dir.join(FILE_NAME)).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();

        // The start from the state failed, and so does one from nothing,
        // as with no network: the state is left as it was for the next run,
        // and this run seals nothing over it when it ends.
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Warm);
        let failed: Result<(), &str> = reading
            .start_over(&fresh, || async {
                assert_eq!(fs::read_dir(&fresh).unwrap().count(), 0);
                Err("unreachable")
            })
            .await;
        assert_eq!(failed, Err("unreachable"));
        reading.save(&work).unwrap();
        assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), kept);
        assert_eq!(store(&dir).restore(&fresh), Restored::Warm);
        // Its run ends: Windows cannot remove a file another run has open.
        drop(reading);

        // The start from nothing works, so the state was at fault.
        let mut reading = store(&dir);
        empty(&fresh);
        assert_eq!(reading.restore(&fresh), Restored::Warm);
        let started: Result<(), &str> = reading.start_over(&fresh, || async { Ok(()) }).await;
        assert_eq!(started, Ok(()));
        assert!(!dir.join(FILE_NAME).exists());
        // It was discarded once, and is not reported again.
        assert!(!reading.started());
        drop(reading);

        // The start from nothing is cut short and a later one works: the
        // state is discarded then.
        store(&dir).save(&work).unwrap();
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Warm);
        let cut = tokio::time::timeout(
            Duration::from_millis(10),
            reading.start_over(&fresh, std::future::pending::<Result<(), &str>>),
        )
        .await;
        assert!(cut.is_err());
        assert!(dir.join(FILE_NAME).exists());
        assert!(reading.started());
        assert!(!dir.join(FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_file_too_large_to_be_one_is_left_unread() {
        let dir = folder_for("large");
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        // Sparse: none of it is written.
        File::create(dir.join(FILE_NAME))
            .unwrap()
            .set_len(LARGEST + 1)
            .unwrap();
        let mut reading = store(&dir);
        assert_eq!(reading.restore(&fresh), Restored::Nothing);
        assert!(dir.join(FILE_NAME).exists());
        assert!(reading.started());
        assert!(!dir.join(FILE_NAME).exists());
        // Nor is more put in place than is read back.
        let held = hold_existing(&dir).unwrap();
        let most = usize::try_from(LARGEST).unwrap();
        assert!(put(&dir.join(FILE_NAME), &vec![0; most + 1], &held, false).is_err());
        assert!(!dir.join(FILE_NAME).exists());
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A state that opened but could not be read, as on a failing device,
    /// shows nothing of what it holds: a start from nothing that works
    /// neither discards it nor seals over it.
    #[test]
    fn a_state_that_could_not_be_read_is_not_discarded() {
        let dir = folder_for("unreadable");
        files_arti_leaves(&dir.join("work"));
        store(&dir).save(&dir.join("work")).unwrap();
        let sealed = fs::read(dir.join(FILE_NAME)).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let mut reading = store(&dir);
        let file = open_kept(&dir.join(FILE_NAME), true).unwrap();
        assert_eq!(reading.unseal(file, None, &[], &fresh), Restored::Nothing);
        assert!(!reading.started());
        assert!(reading.keeps_nothing());
        files_arti_leaves(&fresh);
        reading.save(&fresh).unwrap();
        assert_eq!(fs::read(dir.join(FILE_NAME)).unwrap(), sealed);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A purge leaves no copy that a run moved aside, whether the file it
    /// was moved aside for took its name or not, and a file it cannot
    /// overwrite, such as a read-only one, is removed all the same and
    /// reported.
    #[test]
    fn a_purge_leaves_no_copy_aside_and_removes_what_it_cannot_overwrite() {
        let dir = folder_for("purge-aside");
        let keys = dir.join(keys::FILE_NAME);
        let state = dir.join(FILE_NAME);
        // Replaced, and not yet wiped.
        fs::write(&keys, b"the keys").unwrap();
        fs::write(aside_of(&keys), b"the keys before").unwrap();
        // Moved aside, with nothing in its place.
        fs::write(aside_of(&state), b"the only state").unwrap();
        wipe_folder(&dir).unwrap();
        for path in [&keys, &aside_of(&keys), &state, &aside_of(&state)] {
            assert!(!path.exists(), "{}", path.display());
        }
        let _ = fs::remove_dir_all(&dir);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = folder_for("purge-read-only");
            let keys = dir.join(keys::FILE_NAME);
            let aside = aside_of(&keys);
            fs::write(&keys, b"the keys").unwrap();
            fs::write(&aside, b"the keys before").unwrap();
            for path in [&keys, &aside] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
            }
            // Root writes to it all the same, so there is no error to show.
            let as_root = File::options().write(true).open(&keys).is_ok();
            let purged = wipe_folder(&dir);
            if !as_root {
                assert_eq!(
                    purged.unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
            }
            assert!(!keys.exists() && !aside.exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_folder_the_application_names_holds_the_state_in_a_folder_of_its_own() {
        let base = folder_for("named-base");
        assert_eq!(location("app", Some(&base)), Some(base.join("app")));
        // Only a full path, and only a plain application name.
        assert_eq!(location("app", Some(Path::new("state"))), None);
        assert_eq!(location("../app", Some(&base)), None);
        // The application's folder is made, private, and holds what is kept.
        let store = Store::open_or_why("app", Keep::State, Some(&base), &DETECTED).unwrap();
        assert!(store.is_some());
        let folder = base.join("app");
        assert!(trusted(&folder));
        // A folder left empty is removed, as in the cache folder.
        drop(store);
        assert!(!folder.exists());
        let store = Store::open_or_why("app", Keep::State, Some(&base), &DETECTED).unwrap();
        fs::write(folder.join(FILE_NAME), b"sealed").unwrap();
        drop(store);
        assert!(folder.join(FILE_NAME).exists());
        // Purged there, and nowhere else: the named folder itself stays.
        purge_in(&base, "app").unwrap();
        assert!(!folder.exists());
        assert!(base.exists());
        // Purging again finds nothing, and a relative folder is refused.
        purge_in(&base, "app").unwrap();
        let refused = purge_in("state", "app").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_way_that_worked_is_kept_for_the_same_bridges() {
        let dir = folder_for("way");
        let work = dir.join("work");
        let bridge = |line: &str| line.parse::<Bridge>().unwrap();
        let one = bridge("192.0.2.7:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413");
        let two = bridge("192.0.2.8:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413");
        assert_eq!(noted_way(&work, &[]), None);
        files_arti_leaves(&work);
        note_way(&work, Way::Bridges, &[]);
        note_way(&work, Way::Relays, std::slice::from_ref(&one));
        let mut store = store(&dir);
        store.save(&work).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(store.restore(&fresh), Restored::Warm);
        let noted = |bridges: &[Bridge]| noted_way(&fresh, bridges);
        assert_eq!(noted(std::slice::from_ref(&one)), Some(Way::Relays));
        // Another bridge is given to be tried.
        for others in [&[][..], std::slice::from_ref(&two), &[one, two.clone()]] {
            assert_eq!(noted(others), None);
        }
        // Only a note of its length is restored.
        let long = [kept(Kind::Way, "", vec![1; WAY_LENGTH + 1])];
        assert_eq!(place(&long, &dir.join("long"), false), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// They outlast a run whose client never started, and make no kept state
    /// for a client to start from.
    #[test]
    fn the_bridges_given_are_kept_with_when_they_were_asked_for() {
        let dir = folder_for("given");
        let work = dir.join("work");
        fs::create_dir_all(&work).unwrap();
        assert!(noted_given(&work).is_none());
        let bridge = |port: u16| {
            let line = format!("192.0.2.7:{port} 4352E58420E68F5E40BF7C74FADDCCD9D1349413");
            line.parse::<Bridge>().unwrap()
        };
        let asked = UNIX_EPOCH + Duration::from_hours(500_000);
        let bridges: Vec<Bridge> = (1..40).map(bridge).collect();
        note_given(&work, &Given { asked, bridges });
        let mut store = store(&dir);
        store.save(&work).unwrap();
        let fresh = dir.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        assert_eq!(store.restore(&fresh), Restored::Nothing);
        assert!(!store.started(), "nothing was wrong with it");
        let given = noted_given(&fresh).unwrap();
        assert_eq!(given.asked, asked);
        let kept: Vec<Bridge> = (1..).map(bridge).take(MOST_GIVEN).collect();
        assert_eq!(given.bridges, kept);
        let long = [super::kept(Kind::Given, "", vec![b'x'; LONGEST_GIVEN + 1])];
        assert_eq!(place(&long, &dir.join("long"), false), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_that_were_not_kept_are_not_restored() {
        let dir = folder_for("foreign");
        let work = dir.join("work");
        let bad = [kept(Kind::Document, "../escape", b"x".to_vec())];
        assert_eq!(place(&bad, &work, false), None);
        assert!(!dir.join("escape").exists());
        let named = [kept(Kind::Guards, "other.json", b"x".to_vec())];
        assert_eq!(place(&named, &work, false), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_application_is_named_by_a_short_plain_name_good_on_every_system() {
        for good in ["app", "my-app_2", "app.d", "console", &"a".repeat(64)] {
            assert!(is_plain_name(good), "{good}");
        }
        for bad in [
            "", ".app", "app.", "a/b", "a b", "CON", "nul", "aux.d", "Com1", "lpt9.x",
        ] {
            assert!(!is_plain_name(bad), "{bad}");
        }
        assert!(!is_plain_name(&"a".repeat(65)));
    }

    /// Returns an environment that has `set`, and nothing else.
    fn environment(set: &[(&str, &str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        let set: Vec<(String, String)> = set
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        move |variable| {
            set.iter()
                .find(|(name, _)| name == variable)
                .map(|(_, value)| value.into())
        }
    }

    #[test]
    fn the_state_is_kept_only_where_the_environment_names_an_absolute_path() {
        let homes = [("HOME", "/home/user"), ("LOCALAPPDATA", r"C:\home")];
        let root = if cfg!(windows) {
            r"C:\home"
        } else {
            "/home/user"
        };
        let found = location_from("app", environment(&homes)).unwrap();
        assert!(found.starts_with(root), "{}", found.display());
        assert!(found.ends_with("app"));
        // A relative path counts as none: it would depend on where the
        // application happens to run.
        for relative in ["", ".", "home/user", "../user"] {
            let set = [
                ("HOME", relative),
                ("XDG_CACHE_HOME", relative),
                ("LOCALAPPDATA", relative),
            ];
            assert_eq!(location_from("app", environment(&set)), None, "{relative}");
        }
        assert_eq!(location_from("app", environment(&[])), None);
        // On Windows, neither is a folder on another machine or a device.
        if cfg!(windows) {
            for remote in [
                r"\\server\share\cache",
                r"\\.\pipe\cache",
                r"\\?\UNC\server\share",
            ] {
                let set = [("LOCALAPPDATA", remote)];
                assert_eq!(location_from("app", environment(&set)), None, "{remote}");
            }
        }
        // A name that is not plain is kept nowhere.
        assert_eq!(location_from("../app", environment(&homes)), None);
    }
}

//! The folder Arti works in during a session, removed when the session
//! ends.
//!
//! It is created in memory where the system already offers such a place
//! with room for it: on Linux, the first of the user's runtime folder,
//! `/dev/shm` and `/tmp` whose file system keeps its files in memory. No
//! RAM disk is created for it: on macOS the system log would record each
//! one, and elsewhere it needs rights an ordinary user lacks. Otherwise it
//! is created in the system's temporary folder. Either way it sits in a
//! folder only the user may enter, beside a lock that the run holds for as
//! long as it lasts, so the next run finds and removes the folder of a run
//! that crashed.
//!
//! When the folder is on a disk, its files are overwritten before they are
//! removed, as the kept files are: by the run itself when it ends normally,
//! and by the next run for one that did not. A run that is killed leaves
//! its working files on the disk as Arti wrote them, readable by the user,
//! until the same user runs the same application again.
//!
//! When the base is a folder only the user may enter, all of a user's runs
//! of one application share a folder whose name is specific to that user
//! and application. In a shared base, such as `/tmp`, anyone could create
//! a folder of that name first and keep that user's runs from starting, so
//! each run creates a folder of its own there instead, and the next run
//! removes those of the same user that have ended.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

/// The suffix of a lock's name, beside the folder it guards.
const LOCK: &str = ".lock";

/// The maximum number of files and folders examined in a folder being
/// cleaned up or overwritten, and the maximum depth. Arti's working folder
/// holds a few dozen files, three folders deep.
const MOST_ENTRIES: u32 = 4096;
const DEEPEST: u8 = 8;

/// How often the removal of a run's own folder is tried, and the time between
/// two tries: for a quarter of a second in all.
const REMOVALS: u32 = 25;
const REMOVE_AGAIN: std::time::Duration = std::time::Duration::from_millis(10);

pub(crate) struct WorkingDir {
    path: PathBuf,
    lock: PathBuf,
    /// Held while the folder is in use. The system releases it when the
    /// process ends, however it ends.
    held: Option<File>,
    /// The folder itself, locked while in use, because cleaners of
    /// temporary folders, such as systemd's, skip a locked folder: a
    /// process that runs for weeks keeps its working files.
    _guarded: Option<File>,
    /// Whether the folder is on a disk, where removed data can be read
    /// back, rather than in memory.
    on_disk: bool,
}

impl WorkingDir {
    /// Creates a fresh, empty working folder, first removing those of runs
    /// that ended without removing theirs. `application` keeps each
    /// application's folders apart. With `base`, the folder the application
    /// names for it, it is made there and nowhere else.
    pub(crate) fn create(application: &str, base: Option<&Path>) -> io::Result<Self> {
        if let Some(base) = base {
            sweep(base, application);
            return Self::create_in(base, application);
        }
        // Every place a run may have used is cleaned, not only those tried
        // now: one left on disk while memory was full is found once memory
        // has room again.
        for base in known_bases() {
            sweep(&base, application);
        }
        let mut last = None;
        for base in bases() {
            match Self::create_in(&base, application) {
                Ok(dir) => return Ok(dir),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("no folder to work in")))
    }

    fn create_in(base: &Path, application: &str) -> io::Result<Self> {
        let on_disk = !in_memory(base);
        let parent = parent_in(base, application)?;
        remove_abandoned(&parent, on_disk);
        for _ in 0..16 {
            let name = crate::random::name()?;
            let lock = parent.join(format!("{name}{LOCK}"));
            let held = match lock_options().open(&lock) {
                Ok(held) => held,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // A run that ended a moment ago found the folder empty
                    // and removed it.
                    make_private_dir(&parent)?;
                    continue;
                }
                Err(_) => continue,
            };
            if held.try_lock().is_err() || !still_at(&held, &lock) {
                continue;
            }
            let path = parent.join(&name);
            match make_private_dir(&path) {
                Ok(()) => {
                    let guarded = guard(&path);
                    return Ok(Self {
                        path,
                        lock,
                        held: Some(held),
                        _guarded: guarded,
                        on_disk,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&lock);
                }
                Err(error) => {
                    let _ = fs::remove_file(&lock);
                    return Err(error);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a fresh working folder",
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// Returns how a run creates the lock file of its working folder.
///
/// On Windows, another process may open the lock while it is held, but not
/// delete it: the standard library lets others delete a file it opens, and
/// a cleaner of temporary files that removed a live run's lock would make
/// its folder look abandoned to the next run. The run releases its lock
/// before removing it.
fn lock_options() -> fs::OpenOptions {
    let mut how = File::options();
    how.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_SHARE_READ | FILE_SHARE_WRITE, without FILE_SHARE_DELETE.
        how.share_mode(0x1 | 0x2);
    }
    how
}

/// Opens the folder at `path` and takes a shared lock on it, where the
/// system can lock a folder.
fn guard(path: &Path) -> Option<File> {
    if !cfg!(unix) {
        return None;
    }
    let folder = File::open(path).ok()?;
    folder.lock_shared().ok()?;
    Some(folder)
}

impl Drop for WorkingDir {
    fn drop(&mut self) {
        // What is still written there keeps the folder from being removed, so
        // it is tried again. Nothing useful can be done if it stays.
        for _ in 0..REMOVALS {
            if self.on_disk {
                overwrite_all(&self.path);
            }
            match fs::remove_dir_all(&self.path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    std::thread::sleep(REMOVE_AGAIN);
                }
                _ => break,
            }
        }
        // Windows cannot remove an open file, so there the lock is released
        // first. Elsewhere it is held until its file is gone, so no other
        // run takes the folder's name in the meantime.
        if cfg!(windows) {
            drop(self.held.take());
        }
        let _ = fs::remove_file(&self.lock);
        // The folder shared by all runs is removed too, unless another run
        // is in it: removing a folder that is not empty fails.
        if let Some(parent) = self.path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

/// Returns the folder in `base` that this user's working folders are
/// created in, creating it if it is missing.
///
/// In a base only this user may enter, it is a folder with a fixed name,
/// shared by this user's runs. In any other base, a folder that no one
/// else can have created first is created for this run alone, after this
/// user's folders there from runs that have ended are removed.
fn parent_in(base: &Path, application: &str) -> io::Result<PathBuf> {
    if is_private(base) {
        let parent = base.join(parent_name(application));
        make_private_dir(&parent).or_else(|error| match error.kind() {
            io::ErrorKind::AlreadyExists if is_private(&parent) => Ok(()),
            _ => Err(error),
        })?;
        return Ok(parent);
    }
    remove_abandoned_parents(base, application);
    for _ in 0..16 {
        let parent = base.join(format!(
            "{}-{}",
            parent_name(application),
            crate::random::name()?
        ));
        match make_private_dir(&parent) {
            // Created by this call, so owned by this user, and the same
            // checks as for an existing folder confirm it is private.
            Ok(()) if is_private(&parent) => return Ok(parent),
            Ok(()) => {
                let _ = fs::remove_dir(&parent);
                return Err(io::Error::other("could not make a private folder"));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a folder for the working folder",
    ))
}

/// Removes the working folders of ended runs from this user's folders in
/// `base`, and removes those folders once they are empty.
///
/// Only a folder with exactly the name this module gives, owned by this
/// user and closed to everyone else, is looked into, and only what has the
/// shape this module creates is removed from it: anyone can work out the
/// start of the name, and move a folder of the user's own under such a
/// name.
fn remove_abandoned_parents(base: &Path, application: &str) {
    let prefix = format!("{}-", parent_name(application));
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    let on_disk = !in_memory(base);
    for entry in entries.flatten() {
        let path = entry.path();
        let ours = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .is_some_and(crate::random::is_name);
        if ours && is_private(&path) {
            remove_abandoned(&path, on_disk);
            // Fails while a live run is in it, as it should.
            let _ = fs::remove_dir(&path);
        }
    }
}

/// Returns every place a run may have put its working folder, whether or
/// not it would be used now: the in-memory folders, room or not, and the
/// temporary folder.
fn known_bases() -> Vec<PathBuf> {
    let mut bases: Vec<PathBuf> = in_memory_candidates()
        .into_iter()
        .filter(|base| local(base) && base.is_dir())
        .collect();
    let temporary = std::env::temp_dir();
    if local(&temporary) {
        bases.push(temporary);
    } else if cfg!(unix) {
        bases.push(PathBuf::from("/tmp"));
    }
    bases.dedup();
    bases
}

/// Removes what runs that ended left under `base`, creating nothing.
fn sweep(base: &Path, application: &str) {
    if is_private(base) {
        let parent = base.join(parent_name(application));
        if is_private(&parent) {
            remove_abandoned(&parent, !in_memory(base));
            // Fails while a live run is in it, as it should.
            let _ = fs::remove_dir(&parent);
        }
    } else {
        remove_abandoned_parents(base, application);
    }
}

/// Returns the places a working folder may be created, in order of
/// preference: the in-memory folders with room for it, then the system's
/// temporary folder.
fn bases() -> Vec<PathBuf> {
    let mut bases: Vec<PathBuf> = in_memory_candidates()
        .into_iter()
        .filter(|base| local(base) && base.is_dir() && in_memory_with_room(base))
        .collect();
    // The environment's temporary folder is used only if it is a full path
    // on this machine: a relative one would depend on where the application
    // happens to run, and on Windows one on another machine is reached over
    // the network, outside Tor.
    let temporary = std::env::temp_dir();
    if local(&temporary) {
        bases.push(temporary);
    } else if cfg!(unix) {
        bases.push(PathBuf::from("/tmp"));
    }
    bases
}

/// Returns whether `base` is a full path on this machine, checked before
/// anything is asked of the system about it.
fn local(base: &Path) -> bool {
    crate::names::names_a_local_file(base)
}

/// Returns the folders Linux systems usually keep in memory: the user's
/// runtime folder, shared memory and, on many systems, `/tmp`.
#[cfg(target_os = "linux")]
fn in_memory_candidates() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    candidates.extend(["/dev/shm", "/tmp"].map(PathBuf::from));
    candidates
}

/// Elsewhere no folder is known to be kept in memory. macOS could create a
/// RAM disk for an ordinary user, but the system log records each one with
/// its time and place, which would mark every run.
#[cfg(not(target_os = "linux"))]
fn in_memory_candidates() -> Vec<PathBuf> {
    Vec::new()
}

/// The free space an in-memory folder must have. A cold start of Arti
/// fills about 15 MB; a fuller folder would fail the run, where the
/// temporary folder would not.
#[cfg(target_os = "linux")]
const ROOM: u64 = 32 * 1024 * 1024;

/// Returns whether the file system of `path` keeps its files in memory and
/// has room for Arti's: tmpfs within its size, or ramfs, which has no
/// limit.
#[cfg(target_os = "linux")]
fn in_memory_with_room(path: &Path) -> bool {
    use underneath_system::file_system::Memory;
    match underneath_system::file_system::in_memory(path) {
        Some(Memory::Tmpfs { free }) => free >= ROOM,
        Some(_) => true,
        None => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn in_memory_with_room(_path: &Path) -> bool {
    false
}

/// Returns whether the file system of `path` keeps its files in memory,
/// whatever room it has: what is removed from it is on no disk. Only Linux
/// is known to have such a file system for an ordinary user.
pub(crate) fn in_memory(path: &Path) -> bool {
    underneath_system::file_system::in_memory(path).is_some()
}

/// Overwrites the files of the working folder at `folder`, which is removed
/// next, as a kept file is overwritten before it is removed.
///
/// Each file is overwritten over its full length, through a handle that
/// follows no link. Anything deeper or more numerous than Arti's files, or
/// larger than any kept file, is removed without being overwritten.
pub(crate) fn overwrite_all(folder: &Path) {
    let mut left = MOST_ENTRIES;
    overwrite_files(folder, DEEPEST, &mut left);
}

/// Overwrites the files in `folder` and its subfolders, at most `deeper`
/// folders down and at most `left` files and folders.
fn overwrite_files(folder: &Path, deeper: u8, left: &mut u32) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        if *left == 0 {
            return;
        }
        *left -= 1;
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && deeper > 0 {
            overwrite_files(&entry.path(), deeper - 1, left);
        } else if kind.is_file() {
            let mut how = File::options();
            how.write(true);
            crate::private::no_follow(&mut how);
            if let Ok(mut file) = how.open(entry.path()) {
                crate::state::overwrite(&mut file);
            }
        }
    }
}

/// Returns the name of the folder that the working folders of
/// `application` are created in.
///
/// It is the same for every run of this user, and does not spell out the
/// user's or the application's name. It is not a secret: anyone who
/// guesses both can work it out, and so tell whose folder it is and what
/// for.
fn parent_name(application: &str) -> String {
    let user = ["USER", "USERNAME", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var_os(name).filter(|value| !value.is_empty()))
        .unwrap_or_default();
    // FNV-1a, which gives the same name from one version to the next.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in application
        .as_bytes()
        .iter()
        .chain(b" working folders\0")
        .chain(user.as_encoded_bytes())
    {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    format!("w{:012x}", hash >> 16)
}

/// Removes the working folders in `parent` whose runs have ended,
/// overwriting their files first if they are `on_disk`.
///
/// Nothing is removed unless everything in `parent` has the shape this
/// module creates: folders with random names, each beside a lock of the
/// same name, and nothing else. A folder counts as left behind only if no
/// run holds its lock or the folder itself, and it holds nothing but what
/// Arti is given; anything else is not this module's to remove.
fn remove_abandoned(parent: &Path, on_disk: bool) {
    let Some(runs) = runs_in(parent) else {
        return;
    };
    for name in runs {
        let folder = parent.join(&name);
        let lock = parent.join(format!("{name}{LOCK}"));
        // Held until both are removed. A run starting now creates this lock
        // before locking it, and continues only if the lock it then holds
        // is still the file of that name.
        let Ok(held) = lock_of(&lock) else {
            continue;
        };
        if folder_is_left(&folder) {
            if on_disk {
                overwrite_all(&folder);
            }
            let _ = fs::remove_dir_all(&folder);
            let _ = fs::remove_file(&lock);
        }
        // Released at once: a process that another thread is starting holds
        // a copy of this handle, and of its lock, until it runs its program.
        if let Some(held) = held {
            let _ = held.unlock();
        }
    }
}

/// Returns the names of the runs whose folder or lock is in `parent`.
///
/// Returns `None` if anything in it is not of this module's making, or it
/// holds more than runs leave: a folder with a random name, a file of that
/// name with the lock's suffix, or the empty file that a check of the
/// folder's owner creates and removes. That file is removed here if a run
/// that ended in between left it.
fn runs_in(parent: &Path) -> Option<std::collections::BTreeSet<String>> {
    let mut runs = std::collections::BTreeSet::new();
    let mut left = MOST_ENTRIES;
    for entry in fs::read_dir(parent).ok()? {
        left = left.checked_sub(1)?;
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let kind = entry.file_type().ok()?;
        if kind.is_dir() && crate::random::is_name(&name) {
            runs.insert(name);
        } else if kind.is_file()
            && let Some(run) = name.strip_suffix(LOCK)
            && crate::random::is_name(run)
        {
            runs.insert(run.to_owned());
        } else if kind.is_file()
            && name.strip_prefix('.').is_some_and(crate::random::is_name)
            && entry.metadata().is_ok_and(|about| about.len() == 0)
        {
            let _ = fs::remove_file(entry.path());
        } else {
            return None;
        }
    }
    Some(runs)
}

/// Returns the lock at `lock`, locked, if no run holds it, or `None` if it
/// does not exist, as after a cleaner of temporary files removed it.
///
/// Returns `Err` if a run holds it, or it is not a lock of this module's
/// making: an empty file that is still the file of that name once locked.
fn lock_of(lock: &Path) -> Result<Option<File>, ()> {
    let mut how = File::options();
    how.write(true);
    crate::private::no_follow(&mut how);
    let held = match how.open(lock) {
        Ok(held) => held,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let empty_file = held
        .metadata()
        .is_ok_and(|about| about.is_file() && about.len() == 0);
    if empty_file && held.try_lock().is_ok() && still_at(&held, lock) {
        Ok(Some(held))
    } else {
        Err(())
    }
}

/// The folders a working folder holds: the ones the Tor client is given, and
/// those programs run for trials alone keep theirs in.
const GIVEN: [&str; 3] = [
    crate::state::CACHE,
    crate::state::STATE,
    crate::arti::ADMITTED,
];

/// The files the session itself writes beside them.
const NOTES: [&str; 2] = [crate::state::WAY, crate::state::GIVEN];

/// Returns the folder that programs run for trials alone keep theirs in, in
/// the working folder at `folder`: one that a later run knows to remove.
pub(crate) fn for_programs(folder: &Path) -> PathBuf {
    folder.join(crate::state::STATE)
}

/// Returns whether the working folder at `folder` was left behind by a run,
/// or does not exist at all.
///
/// A left folder holds nothing but the folders the Tor client is given (its
/// cache and state, and the empty folder of client keys that an onion
/// address read while it was not published) and the session's notes of the
/// way that worked last and of the bridges it was given. No run guards it, which the
/// system can tell on Unix. Elsewhere its lock has already told: a run
/// opens its lock so that Windows lets no one delete it while it is open,
/// so a folder without one belongs to no live run.
fn folder_is_left(folder: &Path) -> bool {
    let Ok(entries) = fs::read_dir(folder) else {
        return !folder.exists();
    };
    let most = GIVEN.len() + NOTES.len();
    let only_those = entries.take(most + 1).all(|entry| {
        entry.is_ok_and(|entry| {
            let named = |names: &[&str]| names.iter().any(|name| entry.file_name() == *name);
            entry.file_type().is_ok_and(|kind| {
                (kind.is_dir() && named(&GIVEN)) || (kind.is_file() && named(&NOTES))
            })
        })
    });
    if !only_those {
        return false;
    }
    if !cfg!(unix) {
        return true;
    }
    // A run holds a shared lock on its folder while it lasts.
    File::open(folder).is_ok_and(|handle| {
        let free = handle.try_lock().is_ok();
        let _ = handle.unlock();
        free
    })
}

/// Returns whether the file or folder at `path` is still the one `held` was
/// opened on. Another run may have removed it, or put another in its place,
/// in the meantime; a lock file may have been mistaken for an abandoned one
/// before it was locked.
pub(crate) fn still_at(held: &File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        match (held.metadata(), fs::symlink_metadata(path)) {
            (Ok(open), Ok(named)) => open.ino() == named.ino() && open.dev() == named.dev(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = held;
        path.exists()
    }
}

/// Returns whether an existing folder can be trusted with Arti's files or
/// with the state kept of them: a folder itself, not a link to one, that
/// only its owner may enter, and that this user owns. Nothing is created in
/// a folder that is not.
pub(crate) fn is_private(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(about) = fs::symlink_metadata(path) else {
            return false;
        };
        // Neither the group nor others have any permission on it.
        let others = 0o077;
        if !about.is_dir() || about.mode() & others != 0 {
            return false;
        }
        // A file created inside it shows who this user is.
        let Ok(name) = crate::random::name() else {
            return false;
        };
        let probe = path.join(format!(".{name}"));
        let mine = File::options()
            .write(true)
            .create_new(true)
            .open(&probe)
            .and_then(|file| file.metadata())
            .is_ok_and(|probed| probed.uid() == about.uid());
        let _ = fs::remove_file(&probe);
        mine
    }
    // Windows' own permissions are not read. A folder is trusted if it is a
    // folder itself, not a link or a junction, in a place that the system's
    // permissions reserve for the user.
    #[cfg(not(unix))]
    {
        fs::symlink_metadata(path).is_ok_and(|about| about.is_dir())
    }
}

#[cfg(unix)]
fn make_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn make_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "test";

    /// A name of the form a run's folder has.
    const CRASHED: &str = "00000000000000aa";
    const UNLOCKED: &str = "00000000000000bb";
    const UNPUBLISHED: &str = "00000000000000ab";
    #[cfg(unix)]
    const STARTING: &str = "00000000000000cc";
    #[cfg(unix)]
    const RUNNING: &str = "00000000000000dd";
    const AUTOMATIC: &str = "00000000000000ff";
    const TRIED: &str = "00000000000000ac";

    /// Creates a working folder at `path` as a killed run leaves one, with
    /// one of Arti's files in it.
    fn left_by_a_run(path: &Path) {
        fs::create_dir_all(path.join(crate::state::CACHE)).unwrap();
        fs::create_dir_all(path.join(crate::state::STATE)).unwrap();
        fs::write(path.join(crate::state::CACHE).join("dir.sqlite3"), b"x").unwrap();
    }

    #[test]
    fn folders_of_runs_that_ended_are_removed_and_live_ones_kept() {
        let base = std::env::temp_dir().join(format!("underneath-work-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        make_private_dir(&base).unwrap();
        let live = WorkingDir::create_in(&base, APP).unwrap();
        fs::write(live.path().join("arti"), b"x").unwrap();
        let parent = live.path().parent().unwrap().to_owned();
        // A crashed run's folder whose lock nobody holds, one with no lock
        // at all, as after a cleaner of temporary files removed it, and the
        // empty file that a check of the folder's owner left.
        left_by_a_run(&parent.join(CRASHED));
        fs::write(parent.join(format!("{CRASHED}{LOCK}")), b"").unwrap();
        left_by_a_run(&parent.join(UNLOCKED));
        fs::write(parent.join(".00000000000000ee"), b"").unwrap();
        // One of a run that kept an onion address from being published.
        left_by_a_run(&parent.join(UNPUBLISHED));
        fs::create_dir(parent.join(UNPUBLISHED).join(crate::arti::ADMITTED)).unwrap();
        fs::write(parent.join(format!("{UNPUBLISHED}{LOCK}")), b"").unwrap();
        // One of an automatic session, with the bridges it was given.
        left_by_a_run(&parent.join(AUTOMATIC));
        for note in NOTES {
            fs::write(parent.join(AUTOMATIC).join(note), b"x").unwrap();
        }
        // One of a session that tried a bridge by a program, which has a
        // folder under its own name.
        let tried = parent.join(TRIED);
        make_private_dir(&tried).unwrap();
        fs::create_dir_all(for_programs(&tried).join("snowflake-client")).unwrap();
        fs::write(parent.join(format!("{TRIED}{LOCK}")), b"").unwrap();

        let second = WorkingDir::create_in(&base, APP).unwrap();
        assert!(live.path().join("arti").exists());
        assert!(!parent.join(CRASHED).exists());
        assert!(!parent.join(format!("{CRASHED}{LOCK}")).exists());
        assert!(!parent.join(UNLOCKED).exists());
        assert!(!parent.join(".00000000000000ee").exists());
        assert!(!parent.join(UNPUBLISHED).exists());
        assert!(!parent.join(AUTOMATIC).exists());
        assert!(!parent.join(TRIED).exists());
        assert_ne!(second.path(), live.path());

        let path = live.path().to_owned();
        drop(live);
        assert!(!path.exists());
        // The folder they were created in stays while a run is in it, and
        // goes with the last.
        assert!(parent.exists());
        drop(second);
        assert!(!parent.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_folder_still_written_in_is_removed_all_the_same() {
        let base =
            std::env::temp_dir().join(format!("underneath-work-late-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        make_private_dir(&base).unwrap();
        let live = WorkingDir::create_in(&base, APP).unwrap();
        let parent = live.path().parent().unwrap().to_owned();
        let state = live.path().join(crate::state::STATE);
        fs::create_dir(&state).unwrap();
        let began = std::sync::Arc::new(std::sync::Barrier::new(2));
        let writes = std::sync::Arc::clone(&began);
        let writing = std::thread::spawn(move || {
            let until = std::time::Instant::now() + std::time::Duration::from_millis(100);
            let mut number = 0;
            while std::time::Instant::now() < until {
                // As a file is replaced: written beside it, in a folder that
                // is made if it is missing.
                let _ = fs::create_dir(&state);
                let _ = fs::write(state.join(number.to_string()), b"x");
                number += 1;
                if number == 1 {
                    writes.wait();
                }
            }
        });
        began.wait();
        drop(live);
        writing.join().unwrap();
        assert!(!parent.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_whose_lock_is_gone_is_kept_while_its_run_lasts() {
        let base =
            std::env::temp_dir().join(format!("underneath-work-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        make_private_dir(&base).unwrap();
        let live = WorkingDir::create_in(&base, APP).unwrap();
        left_by_a_run(live.path());
        // A cleaner of temporary files removed the old lock, and skipped
        // the folder, which the run holds.
        fs::remove_file(&live.lock).unwrap();
        let parent = live.path().parent().unwrap().to_owned();
        remove_abandoned(&parent, true);
        assert!(live.path().join(crate::state::CACHE).exists());
        let path = live.path().to_owned();
        drop(live);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// A run left under another place than the one chosen now is still
    /// removed, and a live run there is kept.
    #[test]
    fn a_place_not_chosen_now_is_still_cleaned() {
        let other =
            std::env::temp_dir().join(format!("underneath-work-other-{}", std::process::id()));
        let _ = fs::remove_dir_all(&other);
        make_private_dir(&other).unwrap();
        let live = WorkingDir::create_in(&other, APP).unwrap();
        let parent = live.path().parent().unwrap().to_owned();
        left_by_a_run(&parent.join(CRASHED));
        fs::write(parent.join(format!("{CRASHED}{LOCK}")), b"").unwrap();
        sweep(&other, APP);
        assert!(!parent.join(CRASHED).exists());
        assert!(live.path().exists());
        drop(live);
        // With no run left, the application's folder goes too.
        sweep(&other, APP);
        assert!(!parent.exists());
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn nothing_is_removed_from_a_folder_that_is_not_of_this_modules_making() {
        let base =
            std::env::temp_dir().join(format!("underneath-work-shape-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        make_private_dir(&base).unwrap();
        let kept = |parent: &Path, what: &str| {
            remove_abandoned(parent, true);
            assert!(parent.join(what).exists(), "{what}");
        };
        // A folder of the user's own, whatever its name, holding folders of
        // any name with no lock beside them.
        let photos = base.join("photos");
        fs::create_dir_all(photos.join("summer")).unwrap();
        fs::write(photos.join("summer").join("one.jpg"), b"x").unwrap();
        kept(&photos, "summer/one.jpg");
        // One whose folders are named like a run's but hold what Arti's do
        // not.
        let named = base.join("named");
        fs::create_dir_all(named.join(CRASHED)).unwrap();
        fs::write(named.join(CRASHED).join("letter.txt"), b"x").unwrap();
        kept(&named, &format!("{CRASHED}/letter.txt"));
        fs::write(named.join(format!("{CRASHED}{LOCK}")), b"").unwrap();
        kept(&named, &format!("{CRASHED}/letter.txt"));
        // One that holds a run's leftovers and something else besides.
        let mixed = base.join("mixed");
        left_by_a_run(&mixed.join(CRASHED));
        fs::write(mixed.join(format!("{CRASHED}{LOCK}")), b"").unwrap();
        fs::write(mixed.join("notes.txt"), b"x").unwrap();
        kept(&mixed, &format!("{CRASHED}/cache/dir.sqlite3"));
        // A lock that is not this module's: it has contents.
        let locked = base.join("locked");
        left_by_a_run(&locked.join(CRASHED));
        fs::write(locked.join(format!("{CRASHED}{LOCK}")), b"something").unwrap();
        kept(&locked, &format!("{CRASHED}/cache/dir.sqlite3"));
        kept(&locked, &format!("{CRASHED}{LOCK}"));
        // What this module made is removed.
        fs::remove_file(mixed.join("notes.txt")).unwrap();
        remove_abandoned(&mixed, true);
        assert!(fs::read_dir(&mixed).unwrap().next().is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn the_files_of_a_folder_on_a_disk_are_overwritten_before_they_are_removed() {
        let base =
            std::env::temp_dir().join(format!("underneath-work-wipe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        make_private_dir(&base).unwrap();
        // A second name for each file shows what becomes of it.
        let seen = |name: &str| base.join(name);
        let written = |folder: &Path, name: &str| {
            left_by_a_run(folder);
            let file = folder.join(crate::state::STATE).join("guards.json");
            fs::write(&file, b"{\"guards\":1}").unwrap();
            fs::hard_link(&file, seen(name)).unwrap();
        };
        let overwritten = |name: &str| {
            let left = fs::read(seen(name)).unwrap();
            left.len() == 12 && left != b"{\"guards\":1}"
        };
        // As when a run ends normally.
        let mut ending = WorkingDir::create_in(&base, APP).unwrap();
        ending.on_disk = true;
        written(ending.path(), "ended");
        let parent = ending.path().parent().unwrap().to_owned();
        // As when the next run finds the folder of one that was killed.
        written(&parent.join(CRASHED), "killed");
        fs::write(parent.join(format!("{CRASHED}{LOCK}")), b"").unwrap();
        assert!(!overwritten("ended") && !overwritten("killed"));
        remove_abandoned(&parent, true);
        assert!(!parent.join(CRASHED).exists());
        assert!(overwritten("killed"));
        drop(ending);
        assert!(overwritten("ended"));
        // In memory nothing is overwritten: there is no disk to read it
        // back from.
        let mut ending = WorkingDir::create_in(&base, APP).unwrap();
        ending.on_disk = false;
        written(ending.path(), "in-memory");
        drop(ending);
        assert!(!overwritten("in-memory"));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_taken_for_abandoned_before_it_was_locked_is_not_used() {
        let parent =
            std::env::temp_dir().join(format!("underneath-work-early-{}", std::process::id()));
        let _ = fs::remove_dir_all(&parent);
        make_private_dir(&parent).unwrap();
        // A starting run has created its lock but not yet locked it when
        // another run cleans up.
        let lock = parent.join(format!("{STARTING}{LOCK}"));
        let held = File::options()
            .write(true)
            .create_new(true)
            .open(&lock)
            .unwrap();
        assert!(still_at(&held, &lock));
        remove_abandoned(&parent, true);
        // The lock it then takes is on a file that is gone, and it notices.
        assert!(held.try_lock().is_ok());
        assert!(!still_at(&held, &lock));
        // A locked lock is left alone, with its folder.
        let lock = parent.join(format!("{RUNNING}{LOCK}"));
        let held = File::options()
            .write(true)
            .create_new(true)
            .open(&lock)
            .unwrap();
        held.try_lock().unwrap();
        left_by_a_run(&parent.join(RUNNING));
        remove_abandoned(&parent, true);
        assert!(still_at(&held, &lock));
        assert!(parent.join(RUNNING).exists());
        let _ = fs::remove_dir_all(&parent);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_file_system_in_memory_is_taken_for_one() {
        // Shared memory is tmpfs on Linux systems, including the test
        // container; the source tree is not.
        assert!(in_memory_with_room(Path::new("/dev/shm")));
        assert!(in_memory(Path::new("/dev/shm")));
        assert!(!in_memory_with_room(Path::new(env!("CARGO_MANIFEST_DIR"))));
        assert!(!in_memory(Path::new(env!("CARGO_MANIFEST_DIR"))));
        assert!(bases().contains(&PathBuf::from("/dev/shm")));
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_locked_against_cleaners_while_in_use() {
        let dir = WorkingDir::create(APP, None).unwrap();
        let folder = File::open(dir.path()).unwrap();
        // A cleaner asks for an exclusive lock on the folder, and is told
        // to skip it.
        assert!(folder.try_lock().is_err());
        let path = dir.path().to_owned();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn the_temporary_folder_comes_last_and_every_base_is_an_absolute_path() {
        assert_eq!(bases().last(), Some(&std::env::temp_dir()));
        assert!(bases().iter().all(|base| base.is_absolute()));
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_others_may_enter_is_not_used() {
        use std::os::unix::fs::PermissionsExt as _;
        let base =
            std::env::temp_dir().join(format!("underneath-work-open-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        make_private_dir(&base).unwrap();
        make_private_dir(&base.join(parent_name(APP))).unwrap();
        fs::set_permissions(
            base.join(parent_name(APP)),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(WorkingDir::create_in(&base, APP).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    /// A shared folder, as `/tmp` is: anyone may create a folder in it.
    #[cfg(unix)]
    fn shared_base(name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let base =
            std::env::temp_dir().join(format!("underneath-work-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).unwrap();
        base
    }

    #[cfg(unix)]
    #[test]
    fn a_name_someone_else_took_first_in_a_shared_folder_stops_no_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = shared_base("taken");
        // What another user could do: create the fixed name first, open to
        // everyone, as a file, or as a link to somewhere else.
        let fixed = base.join(parent_name(APP));
        fs::create_dir(&fixed).unwrap();
        fs::set_permissions(&fixed, fs::Permissions::from_mode(0o777)).unwrap();
        let first = WorkingDir::create_in(&base, APP).unwrap();
        assert!(!first.path().starts_with(&fixed));
        drop(first);
        fs::remove_dir(&fixed).unwrap();
        fs::write(&fixed, b"").unwrap();
        let second = WorkingDir::create_in(&base, APP).unwrap();
        assert!(!second.path().starts_with(&fixed));
        drop(second);
        fs::remove_file(&fixed).unwrap();
        let elsewhere =
            std::env::temp_dir().join(format!("underneath-work-away-{}", std::process::id()));
        let _ = fs::remove_dir_all(&elsewhere);
        fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &fixed).unwrap();
        let third = WorkingDir::create_in(&base, APP).unwrap();
        assert!(!third.path().starts_with(&fixed));
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
        drop(third);
        let _ = fs::remove_dir_all(&elsewhere);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn each_run_in_a_shared_folder_has_a_folder_of_its_own_and_the_next_cleans_up() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = shared_base("each");
        let one = WorkingDir::create_in(&base, APP).unwrap();
        let two = WorkingDir::create_in(&base, APP).unwrap();
        assert_ne!(one.path().parent(), two.path().parent());
        let parent = one.path().parent().unwrap().to_owned();
        let mode = fs::metadata(&parent).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // A crashed run leaves its folder and an unheld lock in a folder of
        // its own; the next run of this user removes both.
        let crashed = base.join(format!("{}-{CRASHED}", parent_name(APP)));
        make_private_dir(&crashed).unwrap();
        left_by_a_run(&crashed.join(UNLOCKED));
        fs::write(crashed.join(format!("{UNLOCKED}{LOCK}")), b"").unwrap();
        // A folder of the same shape that others may enter is left alone.
        let foreign = base.join(format!("{}-{RUNNING}", parent_name(APP)));
        fs::create_dir(&foreign).unwrap();
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o777)).unwrap();
        left_by_a_run(&foreign.join(UNLOCKED));
        let three = WorkingDir::create_in(&base, APP).unwrap();
        assert!(!crashed.exists());
        assert!(foreign.join(UNLOCKED).exists());
        // The running runs are not disturbed.
        assert!(one.path().exists() && two.path().exists() && three.path().exists());
        drop((one, two, three));
        assert!(!parent.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_of_the_users_own_moved_under_a_matching_name_is_not_emptied() {
        let base = shared_base("moved");
        let prefix = parent_name(APP);
        // Anyone can work out the start of the name, and move a folder of
        // the user's, which only the user may enter, under a name that
        // starts that way: with any suffix, or one of this module's form.
        for moved in [format!("{prefix}-x"), format!("{prefix}-{STARTING}")] {
            let folder = base.join(moved);
            make_private_dir(&folder).unwrap();
            fs::create_dir(folder.join("photos")).unwrap();
            fs::write(folder.join("photos").join("one.jpg"), b"x").unwrap();
            // Named like a run's folder, but not holding what one holds.
            fs::create_dir(folder.join(CRASHED)).unwrap();
            fs::write(folder.join(CRASHED).join("letter.txt"), b"x").unwrap();
        }
        let run = WorkingDir::create_in(&base, APP).unwrap();
        for moved in [format!("{prefix}-x"), format!("{prefix}-{STARTING}")] {
            let folder = base.join(moved);
            assert!(folder.join("photos").join("one.jpg").exists());
            assert!(folder.join(CRASHED).join("letter.txt").exists());
        }
        drop(run);
        let _ = fs::remove_dir_all(&base);
    }
}

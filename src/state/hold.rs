//! Holds the state's folder for one run at a time, so no run wipes what
//! another is putting in place, and removes the folder once it is empty.
//!
//! On Unix the folder itself is locked. Windows cannot lock a folder, so
//! there a lock file inside the folder is locked instead, and the folder
//! counts as empty when it holds nothing but its lock. The lock file is
//! removed only by a run that has it open exclusively, which no run holding
//! the folder allows, and it is removed as that run closes it, so no other
//! run can take it in between.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use super::undate;

/// The name of the lock file in the state's folder, on Windows.
#[cfg(windows)]
pub(super) const LOCK: &str = "lock";

/// The state's folder, held for this run alone until dropped.
pub(crate) struct Held {
    /// The folder, opened so its dates can be set; on Unix, this is what is
    /// locked.
    folder: File,
    /// The locked lock file in the folder, on Windows.
    #[cfg(windows)]
    lock: File,
}

impl Held {
    /// Resets the folder to the fixed date after something in it has
    /// changed.
    pub(super) fn undate(&self) {
        let _ = undate(&self.folder);
    }

    /// Has the system write the folder itself to disk: the names in it, as
    /// after a file was renamed into place, which syncing the file alone
    /// does not cover.
    ///
    /// # Errors
    ///
    /// Fails if the system refuses, and always on Windows: there a folder
    /// is opened only for its dates, and the standard library has no call
    /// that writes one to disk.
    #[cfg_attr(
        windows,
        expect(
            clippy::unused_self,
            reason = "the folder is written to the disk on every other system"
        )
    )]
    pub(super) fn sync(&self) -> io::Result<()> {
        #[cfg(not(windows))]
        {
            self.folder.sync_all()
        }
        #[cfg(windows)]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Returns the owner of the held folder, read from the folder as it was
    /// opened rather than from whatever now has its name: its user ID on
    /// Unix, and zeros on Windows, where safe code cannot read it.
    #[cfg_attr(
        not(unix),
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "on Unix the owner is read from the folder, which can fail"
        )
    )]
    pub(super) fn owner(&self) -> io::Result<[u8; 4]> {
        #[cfg(unix)]
        {
            let about = self.folder.metadata()?;
            Ok(std::os::unix::fs::MetadataExt::uid(&about).to_be_bytes())
        }
        #[cfg(not(unix))]
        {
            Ok([0; 4])
        }
    }
}

impl Drop for Held {
    /// Releases the folder at once.
    ///
    /// Closing the handle alone would not: a process that another thread is
    /// starting holds a copy of every handle, and with it the lock, until
    /// it runs its program, so the run's own purge would find the folder
    /// still held and leave it behind.
    fn drop(&mut self) {
        #[cfg(not(windows))]
        let _ = self.folder.unlock();
        #[cfg(windows)]
        let _ = self.lock.unlock();
    }
}

/// How long a run waits for another to release the state's folder. A run
/// holds it only while it writes or removes a file, which takes a moment;
/// one that holds it longer, such as a process that is suspended, is not
/// waited for without end.
const LONGEST_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Locks `file` exclusively, waiting at most [`LONGEST_WAIT`] for whoever
/// holds it, and fails with `io::ErrorKind::TimedOut` after that.
fn lock_within(file: &File) -> io::Result<()> {
    let until = std::time::Instant::now() + LONGEST_WAIT;
    let mut pause = std::time::Duration::from_millis(1);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::Error(error)) => return Err(error),
            Err(fs::TryLockError::WouldBlock) => {}
        }
        let now = std::time::Instant::now();
        if now >= until {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "another run held the state's folder for too long",
            ));
        }
        std::thread::sleep(pause.min(until - now));
        pause = (pause * 2).min(std::time::Duration::from_millis(100));
    }
}

/// Holds the state's folder, creating it if it is missing: another run that
/// found it empty may have removed it.
///
/// Only a failure that a run ending a moment ago can cause is tried again;
/// any other, such as a wait for the lock that timed out, is returned at
/// once, so no call waits longer than [`LONGEST_WAIT`] for the lock.
pub(super) fn hold(folder: &Path) -> io::Result<Held> {
    let mut last = None;
    for attempt in 0_u64..8 {
        super::state_folder(folder)?;
        match hold_existing(folder) {
            Ok(held) => return Ok(held),
            Err(error) if passing(&error) => last = Some(error),
            Err(error) => return Err(error),
        }
        #[cfg(windows)]
        std::thread::sleep(std::time::Duration::from_millis(1 << attempt));
        #[cfg(not(windows))]
        let _ = attempt;
    }
    Err(last.unwrap_or_else(|| io::Error::other("the state's folder cannot be held")))
}

/// Returns whether `error`, from holding a folder that was just there, can
/// come from a run that ended a moment ago: the folder was removed, or on
/// Windows its lock is still open exclusively, or about to be removed, by
/// that run.
fn passing(error: &io::Error) -> bool {
    /// Windows' `ERROR_SHARING_VIOLATION` and `ERROR_LOCK_VIOLATION`.
    const SHARING: [i32; 2] = [32, 33];
    error.kind() == io::ErrorKind::NotFound
        || (cfg!(windows)
            && (error.kind() == io::ErrorKind::PermissionDenied
                || error
                    .raw_os_error()
                    .is_some_and(|code| SHARING.contains(&code))))
}

/// Holds the existing state's folder, waiting for any run that holds it to
/// release it.
#[cfg(not(windows))]
pub(super) fn hold_existing(folder: &Path) -> io::Result<Held> {
    let handle = File::open(folder)?;
    lock_within(&handle)?;
    // A run that found the folder empty removes it while holding it, so the
    // folder now held may be one that is gone.
    if crate::working_dir::still_at(&handle, folder) {
        Ok(Held { folder: handle })
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}

/// Holds the existing state's folder, waiting for any run that holds it to
/// release it.
///
/// Once the lock is open, the folder stays: a folder with a file in it is
/// not removed, and the lock is removed only by a run that has it open
/// exclusively.
#[cfg(windows)]
pub(super) fn hold_existing(folder: &Path) -> io::Result<Held> {
    let handle = open_folder(folder)?;
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join(LOCK))?;
    lock_within(&lock)?;
    // Its dates reveal no more than the state's.
    let _ = undate(&lock);
    Ok(Held {
        folder: handle,
        lock,
    })
}

/// Opens a folder so its dates can be read and set.
#[cfg(not(windows))]
pub(super) fn open_folder(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Opens a folder so its dates can be read and set.
///
/// A folder opens only with the backup-semantics flag, and a link is opened
/// as itself, not what it leads to. Nothing that others do with the folder
/// is blocked.
#[cfg(windows)]
pub(super) fn open_folder(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    File::options()
        .access_mode(windows::READ_ATTRIBUTES | windows::WRITE_ATTRIBUTES)
        .share_mode(windows::SHARE_ALL)
        .custom_flags(windows::BACKUP_SEMANTICS | windows::OPEN_REPARSE_POINT)
        .open(path)
}

/// Removes the state's folder unless something is in it or a run holds it
/// to put something in it: removing a folder that is not empty fails.
#[cfg(not(windows))]
pub(super) fn remove_if_empty(folder: &Path) {
    let Ok(handle) = File::open(folder) else {
        return;
    };
    if handle.try_lock().is_ok() {
        let _ = fs::remove_dir(folder);
    }
}

/// Removes the state's folder if it holds nothing but its lock and no run
/// has the lock open, as a run that holds the folder does.
#[cfg(windows)]
pub(super) fn remove_if_empty(folder: &Path) {
    use std::os::windows::fs::OpenOptionsExt as _;
    let only_the_lock = fs::read_dir(folder)
        .is_ok_and(|entries| entries.flatten().all(|entry| entry.file_name() == LOCK));
    if !only_the_lock {
        return;
    }
    // Opened only if no other handle to it is open, and removed when
    // closed, before any run can open it again.
    let alone = File::options()
        .access_mode(windows::DELETE)
        .share_mode(0)
        .custom_flags(windows::DELETE_ON_CLOSE)
        .open(folder.join(LOCK));
    match alone {
        Ok(lock) => drop(lock),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        // A run has it open.
        Err(_) => return,
    }
    if fs::remove_dir(folder).is_err() {
        // A run held the folder and put something in it a moment ago, and
        // removing the lock changed the folder's date.
        if let Ok(handle) = open_folder(folder) {
            let _ = undate(&handle);
        }
    }
}

/// The access rights, sharing modes and flags of Windows' `CreateFileW`
/// that the standard library has no names for.
#[cfg(windows)]
mod windows {
    pub(super) const DELETE: u32 = 0x0001_0000;
    pub(super) const READ_ATTRIBUTES: u32 = 0x0080;
    pub(super) const WRITE_ATTRIBUTES: u32 = 0x0100;
    /// Reading, writing and deleting by others.
    pub(super) const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    pub(super) const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    pub(super) const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub(super) const DELETE_ON_CLOSE: u32 = 0x0400_0000;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder removed a moment ago is held on the next try; a wait that
    /// timed out is not tried again, or the wait would start over.
    #[test]
    fn only_what_a_run_ending_causes_is_tried_again() {
        assert!(passing(&io::ErrorKind::NotFound.into()));
        assert!(!passing(&io::ErrorKind::TimedOut.into()));
        assert!(!passing(&io::ErrorKind::InvalidData.into()));
        assert_eq!(
            passing(&io::ErrorKind::PermissionDenied.into()),
            cfg!(windows)
        );
    }
}

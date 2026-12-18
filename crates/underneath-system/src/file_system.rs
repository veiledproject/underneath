//! Whether a folder's file system keeps its files in memory.

use std::path::{Component, Path};

/// The longest path, in bytes, that is passed to the system: `PATH_MAX`
/// on Linux, less its terminating NUL.
const LONGEST_PATH: usize = 4095;

/// The largest block size a file system is believed to report. Linux's
/// memory file systems report the page size, at most 64 KiB; anything
/// larger than this is taken as a misread.
#[cfg(any(target_os = "linux", test))]
const LARGEST_BLOCK: u64 = 1 << 20;

/// `TMPFS_MAGIC`, from Linux's `linux/magic.h`.
#[cfg(any(target_os = "linux", test))]
const TMPFS_MAGIC: i128 = 0x0102_1994;

/// `RAMFS_MAGIC`, from Linux's `linux/magic.h`.
#[cfg(any(target_os = "linux", test))]
const RAMFS_MAGIC: i128 = 0x8584_58f6;

/// A file system that keeps its files in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Memory {
    /// tmpfs, with the bytes still free for an unprivileged user.
    Tmpfs {
        /// The bytes free.
        free: u64,
    },
    /// ramfs, which has no limit.
    Ramfs,
}

/// Returns the memory file system that holds `path`, or `None` if its file
/// system is another, if it cannot be told, or on a system other than
/// Linux.
///
/// `path` must be absolute, at most 4095 bytes long, with no NUL byte and
/// no `..` component; any other path is refused before the system is
/// asked.
pub fn in_memory(path: &Path) -> Option<Memory> {
    let path = checked_path(path)?;
    #[cfg(target_os = "linux")]
    {
        let about = statfs(&path)?;
        interpret(
            i128::from(about.f_type),
            i128::from(about.f_bsize),
            u128::from(about.f_bavail),
            u128::from(about.f_blocks),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// Returns `path` as the system takes it, if it passes the checks
/// [`in_memory`] states.
fn checked_path(path: &Path) -> Option<std::ffi::CString> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return None;
    }
    let bytes = path_bytes(path)?;
    if bytes.is_empty() || bytes.len() > LONGEST_PATH {
        return None;
    }
    // Refuses a NUL byte anywhere in the path.
    std::ffi::CString::new(bytes).ok()
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same call as where a path may not be passed"
)]
fn path_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(path.as_os_str().as_bytes().to_vec())
}

/// Elsewhere a path is passed only if it is valid Unicode.
#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Option<Vec<u8>> {
    path.to_str().map(|text| text.as_bytes().to_vec())
}

/// Asks the system about the file system of `path`.
#[cfg(target_os = "linux")]
fn statfs(path: &std::ffi::CStr) -> Option<libc::statfs> {
    let mut about = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    #[expect(unsafe_code, reason = "statfs(2), into a buffer of the crate's own")]
    // SAFETY: `path` is a valid NUL-terminated string that outlives the
    // call, and `about` is a writable `statfs` of the size the call
    // expects. The call keeps neither pointer.
    let status = unsafe { libc::statfs(path.as_ptr(), about.as_mut_ptr()) };
    if status != 0 {
        return None;
    }
    #[expect(unsafe_code, reason = "reading the statfs the call filled")]
    // SAFETY: `about` was zeroed, which is a valid `statfs` since every
    // field is an integer or an array of them, and the call succeeded, so
    // it was filled.
    Some(unsafe { about.assume_init() })
}

/// Returns what the fields of a `statfs` say, if they are within reason:
/// the file system's type, its block size, the blocks free to an
/// unprivileged user and the blocks in all.
#[cfg(any(target_os = "linux", test))]
fn interpret(kind: i128, block_size: i128, available: u128, total: u128) -> Option<Memory> {
    match kind {
        RAMFS_MAGIC => Some(Memory::Ramfs),
        TMPFS_MAGIC => {
            let block_size = u64::try_from(block_size).ok()?;
            if block_size == 0 || block_size > LARGEST_BLOCK || available > total {
                return None;
            }
            let free = u64::try_from(available).ok()?.checked_mul(block_size)?;
            Some(Memory::Tmpfs { free })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_absolute_path_is_passed_on() {
        // An absolute path starts at a root on Unix, and at a drive's root
        // on Windows.
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        let refused = [
            String::new(),
            "relative/folder".to_owned(),
            format!("{root}dev/../tmp"),
            format!("{root}dev/shm/.."),
        ];
        for path in &refused {
            assert!(checked_path(Path::new(path)).is_none(), "{path:?}");
        }
        assert!(checked_path(Path::new(&format!("{root}dev/shm"))).is_some());
        assert!(checked_path(Path::new(&format!("{root}dev/./shm"))).is_some());
        let longest = format!("{root}{}", "a".repeat(LONGEST_PATH - root.len()));
        assert!(checked_path(Path::new(&longest)).is_some());
        let longer = format!("{root}{}", "a".repeat(LONGEST_PATH + 1 - root.len()));
        assert!(checked_path(Path::new(&longer)).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_nul_byte_is_refused() {
        use std::os::unix::ffi::OsStrExt as _;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/dev/shm\0/x"));
        assert!(checked_path(path).is_none());
    }

    #[test]
    fn the_fields_are_read_within_reason() {
        assert_eq!(interpret(RAMFS_MAGIC, 0, 0, 0), Some(Memory::Ramfs));
        assert_eq!(
            interpret(TMPFS_MAGIC, 4096, 10, 20),
            Some(Memory::Tmpfs { free: 40960 })
        );
        // Another file system, and fields out of reason.
        assert_eq!(interpret(0xEF53, 4096, 10, 20), None);
        assert_eq!(interpret(TMPFS_MAGIC, 0, 10, 20), None);
        assert_eq!(interpret(TMPFS_MAGIC, -4096, 10, 20), None);
        assert_eq!(interpret(TMPFS_MAGIC, 1 << 21, 10, 20), None);
        assert_eq!(interpret(TMPFS_MAGIC, 4096, 21, 20), None);
        assert_eq!(interpret(TMPFS_MAGIC, 4096, u128::MAX, u128::MAX), None);
        assert_eq!(
            interpret(TMPFS_MAGIC, 1 << 20, u64::MAX.into(), u64::MAX.into()),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_on_disk_is_not_in_memory() {
        assert_eq!(in_memory(Path::new("/proc")), None);
        assert_eq!(in_memory(Path::new("/proc/../dev/shm")), None);
    }
}

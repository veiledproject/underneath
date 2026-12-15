//! Checks that a file or folder belongs to the user alone, using the Tor
//! client's checks of its own files as this crate configures them: no
//! group is trusted, whatever the environment says. Also opens this
//! crate's own files and reads small files so that neither a link nor an
//! endless file is mistaken for one of them.

use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Makes `how` refuse to open a file through a link: the open fails if the
/// last component of the path is a link.
///
/// This is set on Linux, Apple's systems and Windows. On other systems it
/// does nothing, and the checks made everywhere, of the path before the
/// open and of the opened file after it, have to suffice.
pub(crate) fn no_follow(how: &mut std::fs::OpenOptions) {
    #[cfg(target_os = "linux")]
    {
        // The flag's value differs between architectures.
        let flag = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0);
        std::os::unix::fs::OpenOptionsExt::custom_flags(how, flag);
    }
    #[cfg(target_vendor = "apple")]
    {
        /// `O_NOFOLLOW`, as the headers of every Apple system define it.
        const NO_FOLLOW: i32 = 0x0100;
        std::os::unix::fs::OpenOptionsExt::custom_flags(how, NO_FOLLOW);
    }
    #[cfg(windows)]
    {
        /// `FILE_FLAG_OPEN_REPARSE_POINT`: a link is opened as itself,
        /// which the check of the opened file then refuses.
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::os::windows::fs::OpenOptionsExt::custom_flags(how, OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple", windows)))]
    let _ = how;
}

/// Reads the file at `path`, which must be a file of at most `most` bytes.
///
/// The buffer is allocated at its full size and never grows, so no copy of
/// what was read is left behind in a reallocated buffer. A caller that
/// reads a secret clears the result.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` for anything other than a file,
/// such as a folder, a named pipe or a device; `io::ErrorKind::InvalidData`
/// for a longer file; and any error from the system.
pub(crate) fn read_file(path: &Path, most: usize) -> std::io::Result<Vec<u8>> {
    let not_a_file = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file");
    let too_long =
        || std::io::Error::new(std::io::ErrorKind::InvalidData, "longer than any such file");
    // Checked before opening as well, since opening a named pipe waits for
    // a writer.
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let mut file = std::fs::File::open(path)?;
    let about = file.metadata()?;
    if !about.is_file() {
        return Err(not_a_file());
    }
    if usize::try_from(about.len()).map_or(true, |length| length > most) {
        return Err(too_long());
    }
    // One byte more than the limit, to detect a file that has grown since.
    let mut buffer = vec![0; most + 1];
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                zeroize::Zeroize::zeroize(buffer.as_mut_slice());
                return Err(error);
            }
        }
    }
    if filled > most {
        zeroize::Zeroize::zeroize(buffer.as_mut_slice());
        return Err(too_long());
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// Returns a builder of folders only the user may enter: mode 0700 on Unix.
/// On Windows a new folder takes the permissions of its parent.
#[cfg(unix)]
pub(crate) fn folder_builder() -> std::fs::DirBuilder {
    let mut builder = std::fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
}

/// Returns a folder builder. On Windows, a new folder takes the permissions
/// of its parent.
#[cfg(not(unix))]
pub(crate) fn folder_builder() -> std::fs::DirBuilder {
    std::fs::DirBuilder::new()
}

/// What [`check_private`] expects to find.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expect {
    /// A file.
    File,
    /// A folder.
    Folder,
}

/// Why a file or folder does not belong to the user alone.
///
/// When a folder above it is at fault, that folder is named; otherwise the
/// path is the one checked, made absolute.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotPrivate {
    /// It is not a file.
    NotFile,
    /// It is not a folder.
    NotDir,
    /// Other users may read this path.
    ReadableByOthers(PathBuf),
    /// Other users may change this path.
    WritableByOthers(PathBuf),
    /// This path belongs to another user.
    OwnedByOther(PathBuf),
    /// It could not be read.
    Unreadable,
    /// Its permissions could not be checked.
    Unchecked,
}

impl std::fmt::Display for NotPrivate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFile => f.write_str("it is not a file"),
            Self::NotDir => f.write_str("it is not a folder"),
            Self::ReadableByOthers(at) => write!(f, "{} may be read by other users", at.display()),
            Self::WritableByOthers(at) => {
                write!(f, "{} may be changed by other users", at.display())
            }
            Self::OwnedByOther(at) => write!(f, "{} belongs to another user", at.display()),
            Self::Unreadable => f.write_str("it could not be read"),
            Self::Unchecked => f.write_str("its permissions could not be checked"),
        }
    }
}

impl std::error::Error for NotPrivate {}

/// Why a path fails [`check_private`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// It, or a folder above it, does not exist. A key reader reports
    /// this as the file being unreadable, with `io::ErrorKind::NotFound`,
    /// as the system would.
    Missing,
    /// It exists, and does not belong to the user alone.
    NotPrivate(NotPrivate),
}

impl std::fmt::Display for Unfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("it does not exist"),
            Self::NotPrivate(why) => why.fmt(f),
        }
    }
}

/// Checks that `path` is what `expect` says, that only the user may read
/// it, and that only the user or the system's administrator may change it
/// or any folder above it, up to the root.
///
/// Nothing is read. On Windows nothing is checked, as the Tor client
/// checks nothing there.
///
/// # Errors
///
/// Returns the reason if `path` fails the check, or if the check cannot be
/// made.
pub(crate) fn check_private(path: &Path, expect: Expect) -> Result<(), Unfit> {
    crate::arti::check_private(path, expect)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn only_a_file_no_longer_than_asked_is_read() {
        let dir = std::env::temp_dir().join(format!("underneath-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"12345678").unwrap();
        assert_eq!(read_file(&file, 8).unwrap(), b"12345678");
        assert_eq!(read_file(&file, 64).unwrap(), b"12345678");
        assert_eq!(
            read_file(&file, 7).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        // Neither a folder nor a device is a file.
        for other in [dir.as_path(), Path::new("/dev/null")] {
            assert_eq!(
                read_file(other, 8).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{}",
                other.display()
            );
        }
        assert_eq!(
            read_file(&dir.join("missing"), 8).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_link_is_not_opened_where_no_link_is_to_be_followed() {
        let dir = std::env::temp_dir().join(format!("underneath-nofollow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("file"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("file"), dir.join("link")).unwrap();
        let mut how = std::fs::OpenOptions::new();
        how.read(true);
        no_follow(&mut how);
        assert!(how.open(dir.join("file")).is_ok());
        if cfg!(any(target_os = "linux", target_vendor = "apple")) {
            assert!(how.open(dir.join("link")).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

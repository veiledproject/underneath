//! Arti's checks that a file or folder belongs to the user alone, set up
//! the way the Tor client sets them up for its own files.

use std::path::Path;

use crate::private::{Expect, NotPrivate, Unfit};

/// Checks `path` as described in [`crate::private::check_private`].
pub(crate) fn check_private(path: &Path, expect: Expect) -> Result<(), Unfit> {
    let mut builder = fs_mistrust::Mistrust::builder();
    #[cfg(all(
        target_family = "unix",
        not(target_os = "ios"),
        not(target_os = "android"),
        not(target_os = "tvos"),
    ))]
    builder.trust_no_group_id();
    builder.ignore_environment();
    let mistrust = builder
        .build()
        .map_err(|_| Unfit::NotPrivate(NotPrivate::Unchecked))?;
    let verifier = mistrust.verifier();
    let verifier = match expect {
        Expect::Folder => verifier.require_directory(),
        Expect::File => verifier.require_file(),
    };
    verifier
        .check(path)
        .map_err(|error| not_private(&error, expect))
}

/// Checks that `path` is a program that is safe to run as the user.
///
/// The file, and every folder above it up to the root, may be changed only
/// by the user or the system's administrator. Others may read it, as they
/// may read any program of the system. On Windows, the check is only that
/// `path` is a file.
pub(crate) fn check_program(path: &Path) -> Result<(), Unfit> {
    let mut builder = fs_mistrust::Mistrust::builder();
    #[cfg(all(
        target_family = "unix",
        not(target_os = "ios"),
        not(target_os = "android"),
        not(target_os = "tvos"),
    ))]
    builder.trust_no_group_id();
    builder.ignore_environment();
    let mistrust = builder
        .build()
        .map_err(|_| Unfit::NotPrivate(NotPrivate::Unchecked))?;
    mistrust
        .verifier()
        .require_file()
        .permit_readable()
        .check(path)
        .map_err(|error| not_private(&error, Expect::File))
}

/// Translates the reason Arti's check gives for a file or folder not being
/// private into this crate's terms.
fn not_private(error: &fs_mistrust::Error, expect: Expect) -> Unfit {
    use fs_mistrust::Error as Why;
    Unfit::NotPrivate(match error {
        Why::NotFound(_) => return Unfit::Missing,
        Why::BadPermission(at, _, bad) if bad & 0o222 == 0 => {
            NotPrivate::ReadableByOthers(at.clone())
        }
        Why::BadPermission(at, _, _) => NotPrivate::WritableByOthers(at.clone()),
        Why::BadOwner(at, _) => NotPrivate::OwnedByOther(at.clone()),
        Why::BadType(_) => match expect {
            Expect::Folder => NotPrivate::NotDir,
            Expect::File => NotPrivate::NotFile,
        },
        Why::Multiple(errors) => {
            return errors
                .first()
                .map_or(Unfit::NotPrivate(NotPrivate::Unchecked), |first| {
                    not_private(first, expect)
                });
        }
        _ => NotPrivate::Unreadable,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn a_file_or_folder_must_be_the_users_alone() {
        let dir = std::env::temp_dir().join(format!("underneath-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&dir, 0o700);
        let file = dir.join("a.auth_private");
        std::fs::write(&file, "x").unwrap();
        mode(&file, 0o600);
        let file_at = std::fs::canonicalize(&file).unwrap();
        assert_eq!(check_private(&file, Expect::File), Ok(()));
        assert_eq!(check_private(&dir, Expect::Folder), Ok(()));
        assert_eq!(
            check_private(&file, Expect::Folder),
            Err(Unfit::NotPrivate(NotPrivate::NotDir))
        );
        assert_eq!(
            check_private(&dir, Expect::File),
            Err(Unfit::NotPrivate(NotPrivate::NotFile))
        );
        mode(&file, 0o640);
        assert_eq!(
            check_private(&file, Expect::File),
            Err(Unfit::NotPrivate(NotPrivate::ReadableByOthers(
                file_at.clone()
            )))
        );
        mode(&file, 0o602);
        assert_eq!(
            check_private(&file, Expect::File),
            Err(Unfit::NotPrivate(NotPrivate::WritableByOthers(file_at)))
        );
        mode(&file, 0o600);
        // The error names the folder above that others may change.
        mode(&dir, 0o777);
        assert_eq!(
            check_private(&file, Expect::File),
            Err(Unfit::NotPrivate(NotPrivate::WritableByOthers(
                std::fs::canonicalize(&dir).unwrap()
            )))
        );
        mode(&dir, 0o700);
        assert_eq!(
            check_private(&dir.join("missing"), Expect::File),
            Err(Unfit::Missing)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

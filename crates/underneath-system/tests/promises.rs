//! The crate's promises, checked against the real system through its
//! public interface. The crate's own documentation lists them.

use std::path::Path;

use underneath_system::{file_system, machine};

#[test]
fn a_path_that_fails_the_checks_is_refused() {
    let root = if cfg!(windows) { r"C:\" } else { "/" };
    let refused = [
        String::new(),
        "relative/folder".to_owned(),
        format!("{root}tmp/../tmp"),
        format!("{root}{}", "a".repeat(4096)),
        format!("{root}{}", "a".repeat(128 * 1024)),
    ];
    for path in &refused {
        assert_eq!(file_system::in_memory(Path::new(path)), None, "{path:.40}");
    }
}

#[cfg(unix)]
#[test]
fn a_path_with_a_nul_byte_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::OsStr::from_bytes(b"/dev/shm\0/../etc");
    assert_eq!(file_system::in_memory(Path::new(path)), None);
}

#[cfg(target_os = "linux")]
#[test]
fn memory_is_told_from_disk_on_linux() {
    assert_eq!(file_system::in_memory(Path::new("/proc")), None);
    assert!(
        matches!(
            file_system::in_memory(Path::new("/dev/shm")),
            Some(file_system::Memory::Tmpfs { .. } | file_system::Memory::Ramfs)
        ),
        "/dev/shm is kept in memory on every Linux the crate is tested on"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn no_folder_is_in_memory_elsewhere() {
    assert_eq!(file_system::in_memory(&std::env::temp_dir()), None);
}

#[cfg(unix)]
#[test]
fn the_open_flags_are_the_systems() {
    use underneath_system::open::{NO_FOLLOW, NO_WAITING};
    if let (Some(follow), Some(waiting)) = (NO_FOLLOW, NO_WAITING) {
        assert_eq!(follow.count_ones(), 1);
        assert_eq!(waiting.count_ones(), 1);
        assert_ne!(follow, waiting);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_identifier_is_the_one_ioreg_prints() {
    let printed = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .expect("ioreg runs");
    let printed = String::from_utf8_lossy(&printed.stdout);
    let uuid = printed
        .lines()
        .find(|line| line.contains("IOPlatformUUID"))
        .and_then(|line| line.rsplit('"').nth(1))
        .expect("ioreg prints the UUID");
    assert_eq!(machine::identifier().as_deref(), Some(uuid));
    assert_eq!(machine::identifier().as_deref(), Some(uuid));
}

#[cfg(windows)]
#[test]
fn the_identifier_is_the_one_reg_prints() {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let reg = Path::new(&root).join("System32").join("reg.exe");
    let printed = std::process::Command::new(reg)
        .args([
            r"query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .output()
        .expect("reg runs");
    let printed = String::from_utf8_lossy(&printed.stdout);
    let guid = printed
        .lines()
        .find(|line| line.contains("MachineGuid"))
        .and_then(|line| line.split_whitespace().last())
        .expect("reg prints the GUID");
    assert_eq!(machine::identifier().as_deref(), Some(guid));
}

#[cfg(not(any(target_os = "macos", windows)))]
#[test]
fn no_identifier_is_asked_for_elsewhere() {
    assert_eq!(machine::identifier(), None);
}

#[test]
fn an_interface_is_found_by_its_name_and_nothing_else_is() {
    use underneath_system::interface::index;
    // The loopback interface, under each system's name for it.
    let loopback = if cfg!(windows) {
        "Loopback Pseudo-Interface 1"
    } else if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };
    if cfg!(any(windows, target_os = "linux", target_vendor = "apple")) {
        assert!(index(loopback).is_some_and(|index| index > 0), "{loopback}");
    }
    for refused in ["", ".", "..", "../lo", "lo\0", "no-such-interface"] {
        assert_eq!(index(refused), None, "{refused:?}");
    }
    assert_eq!(index(&"x".repeat(128 * 1024)), None);
}

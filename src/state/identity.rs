//! Who and where a state is kept for: what its key is derived from, besides
//! the week.

use std::ffi::OsStr;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::seal::Identity;

/// The maximum read from a program's output, or from a file, for the
/// machine's identifier. Each is a few hundred bytes.
const MOST: usize = 64 * 1024;

/// How long a program run for the machine's identifier may take; it needs
/// a moment.
const LONGEST: Duration = Duration::from_secs(5);

/// The folder Windows is installed in on nearly every machine.
const SYSTEM_ROOT: &str = r"C:\Windows";

/// Returns who and where: the application, the user's name, `owner` (the
/// owner of the state's folder), and the machine's identifier where the
/// system has one.
///
/// Returns `None` if the system has an identifier and it could not be
/// read. A key derived without it would be a different key, which opens
/// nothing kept, and nothing could open again what was sealed with it.
pub(super) fn of(application: &str, owner: [u8; 4]) -> Option<Identity> {
    let machine = machine_id()?;
    let user = ["USER", "USERNAME", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var_os(name).filter(|value| !value.is_empty()))
        .unwrap_or_default();
    Some(Identity::new(&[
        application.as_bytes(),
        user.as_encoded_bytes(),
        &owner,
        machine,
    ]))
}

/// Returns the machine's identifier: systemd's on Linux, the hardware's on
/// macOS, the one Windows creates when it is installed, or empty on a
/// system that has none. Returns `None` if it could not be read.
///
/// It is read once in the life of the process, whatever the result, so no
/// program is run a second time and every session of the process gets the
/// same answer.
pub(super) fn machine_id() -> Option<&'static [u8]> {
    static READ: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    READ.get_or_init(read_machine_id).as_deref()
}

fn read_machine_id() -> Option<Vec<u8>> {
    if cfg!(windows) {
        let reg = reg_program(std::env::var_os("SystemRoot").as_deref())?;
        let mut reg = Command::new(reg);
        reg.args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ]);
        return machine_guid(&printed_by(&mut reg)?);
    }
    if cfg!(target_os = "macos") {
        // ioreg is part of macOS, in a folder only the system writes to;
        // its full path keeps PATH out of the lookup.
        let mut ioreg = Command::new("/usr/sbin/ioreg");
        ioreg.args(["-rd1", "-c", "IOPlatformExpertDevice"]);
        return platform_uuid(&printed_by(&mut ioreg)?);
    }
    id_in_files(&[
        Path::new("/etc/machine-id"),
        Path::new("/var/lib/dbus/machine-id"),
    ])
}

/// Returns where Windows' `reg` is, given the environment's `SystemRoot`:
/// in the system folder of [`SYSTEM_ROOT`], and only if the environment
/// agrees that this is the system folder.
///
/// Safe code can neither ask Windows for its folder nor read who may write
/// to a folder. If Windows is installed elsewhere, [`SYSTEM_ROOT`] may be
/// a folder any user can create, and a folder the environment names may
/// belong to anyone. No program is run from either, and the identifier
/// counts as unread.
fn reg_program(system_root: Option<&OsStr>) -> Option<PathBuf> {
    let root = system_root?.to_str()?.trim_end_matches('\\');
    root.eq_ignore_ascii_case(SYSTEM_ROOT)
        .then(|| PathBuf::from(format!(r"{SYSTEM_ROOT}\System32\reg.exe")))
}

/// Returns what `program` prints when run with no input, an environment of
/// its own, and limits on how much is read and how long it takes.
///
/// Returns `None` if it cannot be run, fails, prints too much or takes too
/// long. In those cases it is stopped, never left running.
fn printed_by(program: &mut Command) -> Option<Vec<u8>> {
    program
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    // Windows programs look for the system folder in the environment.
    if cfg!(windows) {
        program.env("SystemRoot", SYSTEM_ROOT);
    }
    // No console window is shown for it from an application without one.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(program, 0x0800_0000);
    let mut child = program.spawn().ok()?;
    let until = Instant::now() + LONGEST;
    let (printed, printing) = std::sync::mpsc::channel();
    if let Some(output) = child.stdout.take() {
        // Read on a separate thread, so a program that neither prints nor
        // exits is not waited for beyond its time. The thread ends when the
        // program does.
        // If the system gives no thread, nothing is read, and the program
        // is stopped below as one that printed nothing in time.
        let _ = std::thread::Builder::new().spawn(move || {
            let mut read = Vec::new();
            let whole = output
                .take(MOST as u64 + 1)
                .read_to_end(&mut read)
                .is_ok_and(|length| length <= MOST);
            let _ = printed.send(whole.then_some(read));
        });
    } else {
        drop(printed);
    }
    let read = printing.recv_timeout(LONGEST).ok().flatten();
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if read.is_some() && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    read.filter(|_| ended)
}

/// Returns the machine's identifier from the first of `files` that holds
/// one.
///
/// Returns an empty identifier if none of the files exists: the system has
/// no identifier, and that is the same from run to run. Returns `None` if a
/// file exists but none gives an identifier, for example because it is
/// empty, not yet written by a system booting for the first time, or
/// unreadable: the system has an identifier that this run cannot learn.
fn id_in_files(files: &[&Path]) -> Option<Vec<u8>> {
    let mut none_there = true;
    for file in files {
        match crate::private::read_file(file, MOST) {
            Ok(read) => {
                let id = read.trim_ascii();
                if !id.is_empty() && id != b"uninitialized" {
                    return Some(id.to_vec());
                }
                none_there = false;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => none_there = false,
        }
    }
    none_there.then(Vec::new)
}

/// Returns the `IOPlatformUUID` from the output of macOS's `ioreg`.
fn platform_uuid(printed: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(printed);
    let line = text
        .lines()
        .find(|line| line.contains("\"IOPlatformUUID\""))?;
    let value = line.split('=').nth(1)?.trim().trim_matches('"');
    (!value.is_empty()).then(|| value.as_bytes().to_vec())
}

/// Returns the `MachineGuid` from the output of Windows' `reg query`.
fn machine_guid(printed: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(printed);
    let line = text.lines().find(|line| line.contains("MachineGuid"))?;
    let mut fields = line.split_whitespace();
    fields.find(|field| *field == "REG_SZ")?;
    let value = fields.next()?;
    Some(value.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program that never ends, or prints too much, gives nothing and is
    /// stopped in time; one that fails gives nothing; one that prints and
    /// ends gives what it printed.
    #[cfg(unix)]
    #[test]
    fn a_program_is_read_within_its_limits_and_stopped() {
        let started = Instant::now();
        assert_eq!(printed_by(Command::new("/bin/sleep").arg("30")), None);
        assert!(started.elapsed() < LONGEST + Duration::from_secs(2));
        // More than is read, from a bounded source.
        let too_much = (MOST + 1000).to_string();
        let mut head = Command::new("/usr/bin/head");
        head.args(["-c", &too_much, "/dev/zero"]);
        assert_eq!(printed_by(&mut head), None);
        assert_eq!(printed_by(&mut Command::new("/usr/bin/false")), None);
        let mut echo = Command::new("/bin/echo");
        echo.arg("an id");
        assert_eq!(printed_by(&mut echo), Some(b"an id\n".to_vec()));
    }

    #[test]
    fn the_platform_uuid_is_read_from_ioreg() {
        let printed = b"+-o Mac  <class IOPlatformExpertDevice>\n  {\n    \"IOPlatformUUID\" = \"1234-ABCD\"\n  }\n";
        assert_eq!(platform_uuid(printed), Some(b"1234-ABCD".to_vec()));
        assert_eq!(platform_uuid(b"nothing"), None);
    }

    #[test]
    fn the_machine_guid_is_read_from_reg() {
        let printed = b"\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    1234-abcd\r\n\r\n";
        assert_eq!(machine_guid(printed), Some(b"1234-abcd".to_vec()));
        assert_eq!(machine_guid(b"ERROR: nothing"), None);
    }

    #[test]
    fn reg_is_run_only_from_the_system_folder_the_system_names() {
        let reg = Some(PathBuf::from(r"C:\Windows\System32\reg.exe"));
        for root in [r"C:\Windows", r"c:\windows", r"C:\WINDOWS\"] {
            assert_eq!(reg_program(Some(OsStr::new(root))), reg, "{root}");
        }
        // Windows installed elsewhere, a folder the environment chose, a
        // relative folder, and no `SystemRoot` at all.
        for root in [
            r"D:\Windows",
            r"C:\Users\Public\Windows",
            r"C:\Windows\..\Users\Public",
            "Windows",
            "",
        ] {
            assert_eq!(reg_program(Some(OsStr::new(root))), None, "{root}");
        }
        assert_eq!(reg_program(None), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_program_is_run_without_the_environment_and_within_its_limits() {
        let mut printing = Command::new("/bin/echo");
        printing.arg("printed");
        assert_eq!(printed_by(&mut printing), Some(b"printed\n".to_vec()));
        // Nothing of this process's environment reaches the program.
        let mut environment = Command::new("/usr/bin/env");
        environment.env("UNDERNEATH_TEST_MARK", "1");
        assert_eq!(printed_by(&mut environment), Some(Vec::new()));
        // A program that fails and one that does not exist give nothing.
        assert_eq!(printed_by(&mut Command::new("/usr/bin/false")), None);
        assert_eq!(printed_by(&mut Command::new("/nowhere/program")), None);
    }

    #[cfg(unix)]
    #[test]
    fn an_identifier_that_cannot_be_read_is_not_taken_for_none() {
        let dir = std::env::temp_dir().join(format!("underneath-machine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (first, second) = (dir.join("first"), dir.join("second"));
        let read = || id_in_files(&[&first, &second]);
        // A system with neither file has no identifier.
        assert_eq!(read(), Some(Vec::new()));
        // An empty file holds no identifier, so the next file is read.
        std::fs::write(&first, b"\n").unwrap();
        assert_eq!(read(), None);
        std::fs::write(&second, b"0123abcd\n").unwrap();
        assert_eq!(read(), Some(b"0123abcd".to_vec()));
        // The first file that holds one is used.
        std::fs::write(&first, b"4567cdef\n").unwrap();
        assert_eq!(read(), Some(b"4567cdef".to_vec()));
        // A system booting for the first time has not written one yet.
        std::fs::write(&first, b"uninitialized\n").unwrap();
        std::fs::remove_file(&second).unwrap();
        assert_eq!(read(), None);
        // A file that cannot be read is not mistaken for a system without
        // an identifier.
        std::fs::remove_file(&first).unwrap();
        std::fs::create_dir(&first).unwrap();
        assert_eq!(read(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn the_system_gives_its_identifier_the_same_each_time() {
        let id = machine_id().unwrap();
        assert_ne!(id, b"");
        assert_eq!(machine_id(), Some(id));
    }
}

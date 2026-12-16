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

/// Marks the identity an application gives, so that no detected identity
/// can be read as the same bytes.
const GIVEN: &[u8] = b"underneath: an identity the application gives";

/// What a session's state is sealed for, besides the application.
#[derive(Clone)]
pub(crate) enum Basis {
    /// The identity the crate detects: the user's name, the owner of the
    /// state's folder and the machine's identifier. With `sandboxed`, no
    /// program is run to learn the identifier.
    Detected {
        /// Whether the session may start no program.
        sandboxed: bool,
    },
    /// The application's own identity, in place of all three.
    Given(crate::config::Given),
}

impl Basis {
    /// Gathers what the detected identity is made of, if it is detected.
    /// The first call in a process may run system programs and wait for
    /// them, unless the session is sandboxed.
    pub(crate) fn learn(&self) {
        if let Self::Detected { sandboxed } = self {
            let _ = machine(*sandboxed);
        }
    }
}

/// Returns who and where the state of `application` is kept for, by
/// `basis`: the identity the application gives, or the detected one, made
/// of the user's name, `owner` (the owner of the state's folder) and
/// whatever identifies the machine. The application is part of either, so
/// two applications never share a key.
///
/// It never fails. A source of the detected identity that does not answer
/// is left out, so a run that cannot reach one derives another key, which
/// opens nothing kept: the state is then started afresh and sealed anew,
/// not given up.
pub(super) fn of(application: &str, owner: [u8; 4], basis: &Basis) -> Identity {
    let sandboxed = match basis {
        Basis::Given(given) => {
            return Identity::new(&[application.as_bytes(), GIVEN, given.as_ref()]);
        }
        Basis::Detected { sandboxed } => *sandboxed,
    };
    let user = user();
    let machine = machine(sandboxed);
    // The machine's identifier comes fourth, as before more was gathered,
    // so where nothing else answers a state kept then still opens.
    let mut parts: Vec<&[u8]> = vec![
        application.as_bytes(),
        user.as_encoded_bytes(),
        &owner,
        &machine.identifier,
    ];
    parts.extend(machine.more.iter().map(Vec::as_slice));
    Identity::new(&parts)
}

/// Returns the user's name, from the environment, or empty.
fn user() -> std::ffi::OsString {
    ["USER", "USERNAME", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var_os(name).filter(|value| !value.is_empty()))
        .unwrap_or_default()
}

/// What identifies the machine.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Machine {
    /// The first of the system's identifiers that answered, or empty if
    /// none did.
    identifier: Vec<u8>,
    /// What else identifies it, where it can be read, such as the
    /// hardware's UUID on Linux.
    more: Vec<Vec<u8>>,
}

/// Returns what identifies the machine, gathered once in the life of the
/// process for sandboxed sessions and once for others, so no program is
/// run a second time and every session of the process gets the same
/// answer.
pub(super) fn machine(sandboxed: bool) -> &'static Machine {
    static SANDBOXED: OnceLock<Machine> = OnceLock::new();
    static FREE: OnceLock<Machine> = OnceLock::new();
    if sandboxed {
        SANDBOXED.get_or_init(|| gather(true))
    } else {
        FREE.get_or_init(|| gather(false))
    }
}

/// A source of what identifies the machine, which gives nothing if it does
/// not answer.
type Source = Box<dyn Fn() -> Option<Vec<u8>>>;

/// Gathers what identifies the machine from every source the system
/// offers, skipping each that does not answer. A sandboxed session runs no
/// program, and so skips the sources only a program can read.
fn gather(sandboxed: bool) -> Machine {
    let programs = !sandboxed;
    let sysctl = |name: &'static str| -> Source {
        Box::new(move || printed_line(Command::new("/sbin/sysctl").args(["-n", name])))
    };
    let mut identifiers: Vec<Source> = Vec::new();
    if cfg!(any(target_os = "macos", windows)) {
        // Through the system's own interface, which a sandbox allows: the
        // hardware's UUID on macOS (`gethostuuid`), and on Windows the
        // identifier made when it was installed (`MachineGuid`).
        identifiers.push(Box::new(system_identifier));
        if programs {
            identifiers.push(Box::new(identifier_by_program));
        }
    } else if cfg!(any(target_os = "freebsd", target_os = "dragonfly")) {
        // The host's UUID, written at the first boot, or the hardware's.
        identifiers.push(Box::new(|| text_in_files(&[Path::new("/etc/hostid")])));
        if programs {
            identifiers.push(Box::new(|| {
                printed_line(Command::new("/bin/kenv").args(["-q", "smbios.system.uuid"]))
            }));
        }
    } else if cfg!(target_os = "openbsd") {
        if programs {
            identifiers.push(sysctl("hw.uuid"));
        }
    } else if cfg!(target_os = "netbsd") {
        // The hardware's UUID, which only the superuser may read on most
        // systems.
        if programs {
            identifiers.push(sysctl("machdep.dmi.system-uuid"));
        }
    } else {
        identifiers.push(Box::new(|| {
            text_in_files(&[
                Path::new("/etc/machine-id"),
                Path::new("/var/lib/dbus/machine-id"),
            ])
        }));
    }
    let mut more: Vec<Source> = Vec::new();
    if cfg!(target_os = "linux") {
        // The hardware's UUID, which only the superuser may read on most
        // systems: a process run by others does without it.
        more.push(Box::new(|| {
            text_in_files(&[Path::new("/sys/class/dmi/id/product_uuid")])
        }));
    }
    assemble(&identifiers, &more)
}

/// Returns what identifies the machine: the first of `identifiers` that
/// answers, or nothing if none does, and every one of `more` that answers.
/// No source of `identifiers` is asked after one has answered.
fn assemble(identifiers: &[Source], more: &[Source]) -> Machine {
    Machine {
        identifier: identifiers
            .iter()
            .find_map(|source| source())
            .unwrap_or_default(),
        more: more.iter().filter_map(|source| source()).collect(),
    }
}

/// Returns the machine's identifier through the system's own interface,
/// on macOS and Windows.
#[cfg(any(target_os = "macos", windows))]
fn system_identifier() -> Option<Vec<u8>> {
    machine_uid::get()
        .ok()
        .map(|id| id.trim().as_bytes().to_vec())
        .filter(|id| !id.is_empty())
}

#[cfg(not(any(target_os = "macos", windows)))]
fn system_identifier() -> Option<Vec<u8>> {
    None
}

/// Returns the machine's identifier as a system program prints it: `ioreg`
/// on macOS and `reg` on Windows.
fn identifier_by_program() -> Option<Vec<u8>> {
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
    // ioreg is part of macOS, in a folder only the system writes to; its
    // full path keeps PATH out of the lookup.
    let mut ioreg = Command::new("/usr/sbin/ioreg");
    ioreg.args(["-rd1", "-c", "IOPlatformExpertDevice"]);
    platform_uuid(&printed_by(&mut ioreg)?)
}

/// Returns the first line `program` prints, trimmed, if it is not empty.
fn printed_line(program: &mut Command) -> Option<Vec<u8>> {
    let printed = printed_by(program)?;
    let line = printed.split(|byte| *byte == b'\n').next()?.trim_ascii();
    (!line.is_empty()).then(|| line.to_vec())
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

/// Returns what the first of `files` that can be read holds, trimmed, or
/// `None` if none holds anything: missing, empty, unreadable, or not yet
/// written by a system booting for the first time (`uninitialized`).
fn text_in_files(files: &[&Path]) -> Option<Vec<u8>> {
    files.iter().find_map(|file| {
        let read = crate::private::read_file(file, MOST).ok()?;
        let text = read.trim_ascii();
        (!text.is_empty() && text != b"uninitialized").then(|| text.to_vec())
    })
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
    fn each_source_that_does_not_answer_is_passed_over() {
        let dir = std::env::temp_dir().join(format!("underneath-machine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (first, second) = (dir.join("first"), dir.join("second"));
        let read = || text_in_files(&[&first, &second]);
        // Neither file: nothing.
        assert_eq!(read(), None);
        // An empty file holds nothing, so the next file is read.
        std::fs::write(&first, b"\n").unwrap();
        assert_eq!(read(), None);
        std::fs::write(&second, b"0123abcd\n").unwrap();
        assert_eq!(read(), Some(b"0123abcd".to_vec()));
        // The first file that holds something is used.
        std::fs::write(&first, b"4567cdef\n").unwrap();
        assert_eq!(read(), Some(b"4567cdef".to_vec()));
        // A system booting for the first time has not written one yet, and
        // a file that cannot be read is passed over too.
        std::fs::write(&first, b"uninitialized\n").unwrap();
        assert_eq!(read(), Some(b"0123abcd".to_vec()));
        std::fs::remove_file(&first).unwrap();
        std::fs::create_dir(&first).unwrap();
        assert_eq!(read(), Some(b"0123abcd".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The first identifier that answers is used, and no later one is
    /// asked; every further source that answers is added, and one that
    /// does not is left out. With no source answering, the identifier is
    /// empty, and that is no failure.
    #[test]
    fn the_machine_is_identified_by_the_sources_that_answer() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = Arc::new(AtomicUsize::new(0));
        let answering =
            |answer: &'static [u8]| -> Source { Box::new(move || Some(answer.to_vec())) };
        let silent = || -> Source { Box::new(|| None) };
        let counted = {
            let asked = Arc::clone(&asked);
            Box::new(move || {
                asked.fetch_add(1, Ordering::Relaxed);
                Some(b"never".to_vec())
            }) as Source
        };
        let machine = assemble(
            &[silent(), answering(b"first"), counted],
            &[answering(b"hardware"), silent(), answering(b"more")],
        );
        assert_eq!(machine.identifier, b"first");
        assert_eq!(machine.more, [b"hardware".to_vec(), b"more".to_vec()]);
        assert_eq!(asked.load(Ordering::Relaxed), 0);

        let nothing = assemble(&[silent(), silent()], &[silent()]);
        assert_eq!(nothing, Machine::default());
        assert_eq!(assemble(&[], &[]), Machine::default());
    }

    /// Detection gives the same answer each time on this machine, whatever
    /// it finds, and is done once per process for each kind of session.
    #[test]
    fn the_machine_is_detected_alike_each_time_and_once() {
        for sandboxed in [false, true] {
            assert_eq!(gather(sandboxed), gather(sandboxed));
            assert!(std::ptr::eq(machine(sandboxed), machine(sandboxed)));
        }
    }

    #[test]
    fn a_given_identity_replaces_the_detected_one_and_the_application_stays_apart() {
        let given = crate::config::Given::new(b"a secret the host keeps".to_vec());
        let one = of("one", [0; 4], &Basis::Given(given.clone()));
        let other = of("other", [0; 4], &Basis::Given(given));
        let detected = of("one", [0; 4], &Basis::Detected { sandboxed: false });
        assert_ne!(one, other);
        assert_ne!(one, detected);
        // The owner is part of the detected identity only.
        let given = crate::config::Given::new(b"a secret the host keeps".to_vec());
        assert_eq!(one, of("one", [1, 2, 3, 4], &Basis::Given(given)));
        assert_ne!(
            detected,
            of("one", [1, 2, 3, 4], &Basis::Detected { sandboxed: false })
        );
    }
}

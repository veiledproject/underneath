//! A stand-in for the system that answers every call with arbitrary
//! statuses, sizes and contents, as a system that fuzzes would, and the
//! tests that hold the crate to what it promises whatever the answer.
#![expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "the stand-in cuts random numbers to the width of each answer on purpose, \
              and builds its answers by index, failing the test on a fault"
)]

use std::cell::{Cell, RefCell};
use std::ffi::CString;
use std::path::Path;

use crate::calls::{
    ALIAS_UNITS, AliasIndex, Calls, Connection, GUID_UNITS, Handle, HostUuid, MachineGuid, Secured,
    Statfs, TOKEN_WORDS, TokenUser,
};

/// Rounds of each test: enough for every branch of every check to be hit
/// many times over, in well under a second.
const ROUNDS: u64 = 200_000;

/// Values every answer is drawn from often: the edges of each type, and
/// those the checks compare against.
const EDGES: [i128; 16] = [
    0,
    1,
    -1,
    2,
    4096,
    1 << 20,
    (1 << 20) + 1,
    0x0102_1994,
    0x8584_58f6,
    i32::MAX as i128,
    i32::MIN as i128,
    u32::MAX as i128,
    i64::MAX as i128,
    i64::MIN as i128,
    u64::MAX as i128,
    i128::MAX,
];

/// A system that answers at random, from a fixed seed, so every run sees
/// the same answers and a failure can be repeated.
struct Fuzzing {
    state: Cell<u64>,
    /// The paths the crate passed to `statfs`.
    paths: RefCell<Vec<CString>>,
    /// The interface names and aliases the crate passed on.
    names: RefCell<Vec<CString>>,
    aliases: RefCell<Vec<Vec<u16>>>,
    /// What a connection was last to be set to.
    set: Cell<Option<i32>>,
}

impl Fuzzing {
    fn new(seed: u64) -> Self {
        Self {
            state: Cell::new(seed),
            paths: RefCell::default(),
            names: RefCell::default(),
            aliases: RefCell::default(),
            set: Cell::default(),
        }
    }

    /// The next number of splitmix64.
    fn next(&self) -> u64 {
        let state = self.state.get().wrapping_add(0x9E37_79B9_7F4A_7C15);
        self.state.set(state);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number that is an edge half the time, and any other the rest.
    fn wide(&self) -> i128 {
        let pick = self.next();
        if pick.is_multiple_of(2) {
            let at = usize::try_from(pick / 2 % 16).unwrap_or(0);
            EDGES.get(at).copied().unwrap_or(0)
        } else {
            (i128::from(self.next()) << 64) | i128::from(self.next())
        }
    }

    /// A status: success a third of the time, anything else otherwise.
    fn status(&self) -> i64 {
        match self.next() % 3 {
            0 => 0,
            _ => self.wide() as i64,
        }
    }
}

impl Calls for Fuzzing {
    fn statfs(&self, path: &std::ffi::CStr) -> Statfs {
        self.paths.borrow_mut().push(path.to_owned());
        Statfs {
            status: self.status() as i32,
            kind: match self.next() % 3 {
                0 => 0x0102_1994,
                1 => 0x8584_58f6,
                _ => self.wide(),
            },
            block_size: self.wide(),
            available: self.wide().cast_unsigned(),
            total: self.wide().cast_unsigned(),
        }
    }

    fn host_uuid(&self) -> HostUuid {
        let mut uuid = [0; 16];
        match self.next() % 4 {
            0 => {}
            1 => uuid = [0xff; 16],
            _ => uuid.iter_mut().for_each(|byte| *byte = self.next() as u8),
        }
        HostUuid {
            status: self.status() as i32,
            uuid,
        }
    }

    fn machine_guid(&self) -> MachineGuid {
        let mut data = [0; GUID_UNITS];
        // Now a GUID, now one damaged, now noise; each with a size that
        // fits it, or any other.
        let guid: Vec<u16> = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
            .encode_utf16()
            .collect();
        match self.next() % 3 {
            0 => data
                .iter_mut()
                .zip(&guid)
                .for_each(|(unit, from)| *unit = *from),
            1 => {
                data.iter_mut()
                    .zip(&guid)
                    .for_each(|(unit, from)| *unit = *from);
                let at = usize::try_from(self.next() % 40).unwrap_or(0);
                if let Some(unit) = data.get_mut(at) {
                    *unit = self.next() as u16;
                }
            }
            _ => data.iter_mut().for_each(|unit| *unit = self.next() as u16),
        }
        let size = match self.next() % 3 {
            0 => 74,
            1 => u32::try_from(self.next() % 256).unwrap_or(0),
            _ => self.wide() as u32,
        };
        MachineGuid {
            status: self.status() as u32,
            data,
            size,
        }
    }

    fn name_to_index(&self, name: &std::ffi::CStr) -> u32 {
        self.names.borrow_mut().push(name.to_owned());
        self.wide() as u32
    }

    fn alias_to_index(&self, alias: &[u16]) -> AliasIndex {
        self.aliases.borrow_mut().push(alias.to_vec());
        AliasIndex {
            to_luid: self.status() as u32,
            to_index: self.status() as u32,
            index: self.wide() as u32,
        }
    }

    fn secure_pipe(&self, _pipe: usize, sddl: &[u16]) -> Secured {
        self.aliases.borrow_mut().push(sddl.to_vec());
        Secured {
            built: self.next().is_multiple_of(2),
            set: self.next().is_multiple_of(2),
        }
    }

    fn pipe_client_user(&self, _pipe: usize) -> TokenUser {
        self.token_user()
    }

    fn own_user(&self) -> TokenUser {
        self.token_user()
    }

    fn connection(&self, _socket: Handle) -> Connection {
        Connection {
            status: self.status() as i32,
            written: self.wide() as u64,
            needed: self.wide() as u64,
            room: self.wide() as u64,
            unacknowledged: self.wide() as u64,
            arrived: self.next(),
            round_trip: self.wide() as u64,
            resent: self.next(),
            resent_after: self.wide() as u64,
        }
    }

    fn limit_resending(&self, _socket: Handle, milliseconds: i32) -> i32 {
        assert!((1000..=120_000).contains(&milliseconds));
        self.set.set(Some(milliseconds));
        self.status() as i32
    }

    fn keep_resending(&self, _socket: Handle, seconds: i32) -> i32 {
        assert!((1..=120).contains(&seconds));
        self.set.set(Some(seconds));
        self.status() as i32
    }
}

impl Fuzzing {
    /// A token's user: now a whole one, now one with a field damaged, now
    /// noise, each with any size written and any address.
    fn token_user(&self) -> TokenUser {
        let base = (self.next() as usize) & !7;
        let mut buffer = [0_u64; TOKEN_WORDS];
        let mut sid = vec![1_u8, 5, 0, 0, 0, 0, 0, 5];
        for value in [21_u32, 1, 2, 3, 1001] {
            sid.extend(value.to_le_bytes());
        }
        let mut bytes = vec![0_u8; TOKEN_WORDS * 8];
        match self.next() % 3 {
            0 | 1 => {
                bytes[..8].copy_from_slice(&(base.wrapping_add(16) as u64).to_ne_bytes());
                bytes[16..16 + sid.len()].copy_from_slice(&sid);
                if self.next() % 3 == 1 {
                    let at = (self.next() % 64) as usize;
                    bytes[at] = self.next() as u8;
                }
            }
            _ => bytes.iter_mut().for_each(|byte| *byte = self.next() as u8),
        }
        for (word, chunk) in buffer.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_ne_bytes(*chunk);
        }
        TokenUser {
            found: !self.next().is_multiple_of(4),
            buffer,
            written: match self.next() % 3 {
                0 => 16 + sid.len() as u32,
                1 => (self.next() % 512) as u32,
                _ => self.wide() as u32,
            },
            base,
        }
    }
}

#[test]
fn a_file_system_is_reported_only_from_an_answer_within_reason() {
    let system = Fuzzing::new(1);
    let folder = Path::new(if cfg!(windows) { r"C:\shm" } else { "/dev/shm" });
    let mut given = [false; 2];
    for _ in 0..ROUNDS {
        let before = system.state.get();
        let found = crate::file_system::in_memory_with(&system, folder);
        // The same answer, drawn again, to judge what was made of it.
        let again = Fuzzing::new(0);
        again.state.set(before);
        let answer = again.statfs(c"/dev/shm");
        match found {
            None => {}
            Some(crate::file_system::Memory::Ramfs) => {
                given[0] = true;
                assert_eq!(answer.status, 0);
                assert_eq!(answer.kind, 0x8584_58f6);
            }
            Some(crate::file_system::Memory::Tmpfs { free }) => {
                given[1] = true;
                assert_eq!(answer.status, 0);
                assert_eq!(answer.kind, 0x0102_1994);
                assert!((1..=1 << 20).contains(&answer.block_size));
                assert!(answer.available <= answer.total);
                assert_eq!(
                    u128::from(free),
                    answer.available * answer.block_size.cast_unsigned()
                );
            }
        }
    }
    assert_eq!(system.paths.borrow().len(), ROUNDS as usize);
    assert!(given[0], "no answer was whole");
}

#[test]
fn only_a_checked_path_reaches_the_system() {
    let system = Fuzzing::new(2);
    let root = if cfg!(windows) { r"C:\" } else { "/" };
    let refused = [
        String::new(),
        "relative".to_owned(),
        format!("{root}a/../b"),
        format!("{root}{}", "a".repeat(5000)),
    ];
    for path in &refused {
        assert_eq!(
            crate::file_system::in_memory_with(&system, Path::new(path)),
            None
        );
    }
    assert!(
        system.paths.borrow().is_empty(),
        "a refused path was passed on"
    );
    for length in [1, 100, 4094] {
        let path = format!("{root}{}", "a".repeat(length));
        let _ = crate::file_system::in_memory_with(&system, Path::new(&path));
    }
    for path in system.paths.borrow().iter() {
        let bytes = path.as_bytes();
        assert!(bytes.len() <= 4095);
        assert!(!bytes.contains(&0));
    }
}

#[test]
fn a_hardware_uuid_is_given_only_in_its_form() {
    let system = Fuzzing::new(3);
    for _ in 0..ROUNDS {
        if let Some(text) = crate::machine::from_host_uuid(&system) {
            assert_eq!(text.len(), 36, "{text}");
            for (at, byte) in text.bytes().enumerate() {
                if matches!(at, 8 | 13 | 18 | 23) {
                    assert_eq!(byte, b'-', "{text}");
                } else {
                    assert!(
                        byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase(),
                        "{text}"
                    );
                }
            }
            assert_ne!(text, "00000000-0000-0000-0000-000000000000");
            assert_ne!(text, "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF");
        }
    }
}

#[test]
fn a_machine_guid_is_given_only_whole_and_in_its_form() {
    let system = Fuzzing::new(4);
    let mut given = 0;
    for _ in 0..ROUNDS {
        if let Some(text) = crate::machine::from_machine_guid(&system) {
            given += 1;
            assert_eq!(text.len(), 36, "{text}");
            for (at, byte) in text.bytes().enumerate() {
                if matches!(at, 8 | 13 | 18 | 23) {
                    assert_eq!(byte, b'-', "{text}");
                } else {
                    assert!(byte.is_ascii_hexdigit(), "{text}");
                }
            }
        }
    }
    // Some answers were whole, so the check was reached, not only refused.
    assert!(given > 0);
}

#[test]
fn a_system_that_fails_every_call_gives_nothing() {
    struct Failing;
    impl Calls for Failing {
        fn statfs(&self, _: &std::ffi::CStr) -> Statfs {
            Statfs {
                status: -1,
                kind: 0x8584_58f6,
                ..Statfs::default()
            }
        }
        fn host_uuid(&self) -> HostUuid {
            HostUuid {
                status: 5,
                uuid: [7; 16],
            }
        }
        fn machine_guid(&self) -> MachineGuid {
            let mut data = [0; GUID_UNITS];
            for (unit, from) in data
                .iter_mut()
                .zip("1b4e28ba-2fa1-11d2-883f-0016d3cca427".encode_utf16())
            {
                *unit = from;
            }
            MachineGuid {
                status: 2,
                data,
                size: 74,
            }
        }
        fn name_to_index(&self, _: &std::ffi::CStr) -> u32 {
            0
        }
        fn alias_to_index(&self, _: &[u16]) -> AliasIndex {
            AliasIndex {
                to_luid: 0,
                to_index: 1168,
                index: 7,
            }
        }
        fn secure_pipe(&self, _: usize, _: &[u16]) -> Secured {
            Secured {
                built: true,
                set: false,
            }
        }
        fn pipe_client_user(&self, _: usize) -> TokenUser {
            TokenUser::none()
        }
        fn own_user(&self) -> TokenUser {
            TokenUser::none()
        }
        fn connection(&self, _: Handle) -> Connection {
            Connection {
                status: -1,
                written: 232,
                needed: 8,
                room: u64::MAX,
                unacknowledged: 1,
                arrived: 7,
                round_trip: 9,
                resent: 1,
                resent_after: 9,
            }
        }
        fn limit_resending(&self, _: Handle, _: i32) -> i32 {
            -1
        }
        fn keep_resending(&self, _: Handle, _: i32) -> i32 {
            -1
        }
    }
    assert_eq!(
        crate::file_system::in_memory_with(
            &Failing,
            Path::new(if cfg!(windows) { r"C:\x" } else { "/x" })
        ),
        None
    );
    assert_eq!(crate::interface::from_name(&Failing, "en0"), None);
    assert_eq!(crate::interface::from_alias(&Failing, "Ethernet"), None);
    assert!(!crate::pipe::admit_only_with(&Failing, 4, &["S-1-5-18"]));
    assert_eq!(crate::pipe::sid_of(&Failing.own_user()), None);
    assert_eq!(crate::tcp::connection_with(&Failing, 3), None);
    let second = std::time::Duration::from_secs(1);
    assert!(!crate::tcp::limit_resending_with(&Failing, 3, second));
    assert!(!crate::tcp::keep_resending_with(&Failing, 3, second));
    assert_eq!(crate::machine::from_host_uuid(&Failing), None);
    assert_eq!(crate::machine::from_machine_guid(&Failing), None);
}

#[test]
fn an_interface_index_is_given_only_from_a_whole_answer() {
    let system = Fuzzing::new(5);
    let names = [
        "en0",
        "eth0",
        "",
        "a/b",
        "fifteen-bytes-x",
        "sixteen-bytes-xx",
    ];
    let aliases = ["Ethernet", "Wi-Fi 2", "", "a\0b"];
    for round in 0..ROUNDS {
        let at = usize::try_from(round).unwrap_or(0);
        let name = names.get(at % names.len()).copied().unwrap_or("");
        let before = system.state.get();
        if let Some(index) = crate::interface::from_name(&system, name) {
            assert_ne!(index, 0);
        }
        // A refused name draws nothing, and so was never passed on.
        if crate::interface::from_name(&Fuzzing::new(0), name).is_none()
            && system.state.get() == before
        {
            assert!(
                name.is_empty() || name.contains('/') || name.len() > 15,
                "{name:?}"
            );
        }
        let alias = aliases.get(at % aliases.len()).copied().unwrap_or("");
        let before = system.state.get();
        let again = Fuzzing::new(0);
        again.state.set(before);
        if let Some(index) = crate::interface::from_alias(&system, alias) {
            let answer = again.alias_to_index(&[0]);
            assert_eq!((answer.to_luid, answer.to_index), (0, 0));
            assert_eq!(index, answer.index);
            assert_ne!(index, 0);
        }
    }
    for name in system.names.borrow().iter() {
        let bytes = name.as_bytes();
        assert!(
            (1..=15).contains(&bytes.len()) && !bytes.contains(&b'/'),
            "{name:?}"
        );
    }
    for alias in system.aliases.borrow().iter() {
        assert!(
            alias.len() >= 2 && alias.len() <= ALIAS_UNITS + 1,
            "{alias:?}"
        );
        assert_eq!(alias.last(), Some(&0));
        let (_, units) = alias.split_last().unwrap_or((&0, &[]));
        assert!(!units.contains(&0));
    }
}

#[test]
fn a_pipes_client_is_named_only_from_a_whole_answer() {
    let system = Fuzzing::new(6);
    let mut named = 0;
    for _ in 0..ROUNDS {
        if let Some(sid) = crate::pipe::sid_of(&system.pipe_client_user(4)) {
            named += 1;
            assert_eq!(crate::pipe::checked_sid(&sid), Some(sid.as_str()));
        }
    }
    assert!(named > 0);
}

#[test]
fn a_pipe_is_secured_only_by_a_checked_list_and_a_whole_answer() {
    let system = Fuzzing::new(7);
    for round in 0..ROUNDS {
        let accounts: &[&str] = match round % 4 {
            0 => &["S-1-5-21-1-2-3-1001"],
            1 => &["S-1-5-18)(A;;GA;;;WD"],
            2 => &[],
            _ => &["S-1-5-18", "S-1-5-19"],
        };
        let before = system.aliases.borrow().len();
        let secured = crate::pipe::admit_only_with(&system, 4, accounts);
        let asked = system.aliases.borrow().len() > before;
        // A list that fails the checks is never passed on.
        if round % 4 == 1 || round % 4 == 2 {
            assert!(!asked && !secured);
        }
    }
    for sddl in system.aliases.borrow().iter() {
        let (last, text) = sddl.split_last().unwrap_or((&1, &[]));
        assert_eq!(*last, 0);
        let text = String::from_utf16(text).unwrap_or_default();
        if text.starts_with("D:") {
            assert!(
                text.starts_with("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;OW)"),
                "{text}"
            );
            assert!(!text.contains(";WD)"), "{text}");
        }
    }
}

#[test]
fn a_connection_is_told_only_from_a_whole_answer() {
    let system = Fuzzing::new(7);
    for _ in 0..ROUNDS {
        let again = Fuzzing::new(0);
        again.state.set(system.state.get());
        let told = crate::tcp::connection_with(&system, 3);
        let answer = again.connection(3);
        let whole =
            answer.status == 0 && answer.written >= answer.needed && answer.written <= answer.room;
        assert_eq!(told.is_some(), whole);
        if let Some(told) = told {
            assert_eq!(
                told.awaiting == crate::tcp::Awaiting::Nothing,
                answer.unacknowledged == 0
            );
            assert!(
                told.round_trip
                    .is_none_or(|taken| !taken.is_zero() && taken.as_secs() <= 300)
            );
            assert!(
                told.resending
                    .is_none_or(|told| !told.after.is_zero() && told.after.as_secs() <= 300)
            );
        }
    }
}

#[test]
fn a_connections_answer_fits_the_room_there_was() {
    for (written, whole) in [(99, false), (100, true), (512, true), (513, false)] {
        let told = Connection {
            written,
            needed: 100,
            room: 512,
            ..Default::default()
        };
        assert_eq!(crate::tcp::is_whole(&told), whole, "{written}");
    }
}

/// The stand-in checks each value that reaches the system.
#[test]
fn a_connection_is_set_only_within_bounds() {
    use std::time::Duration;
    let system = Fuzzing::new(11);
    for milliseconds in [0, 1, 999, 120_001, u64::from(u32::MAX), u64::MAX] {
        let pause = Duration::from_millis(milliseconds);
        assert!(!crate::tcp::limit_resending_with(&system, 3, pause));
        assert!(!crate::tcp::keep_resending_with(&system, 3, pause));
    }
    for out in [
        Duration::from_nanos(999_999_999),
        Duration::from_nanos(120_000_000_001),
    ] {
        assert!(!crate::tcp::limit_resending_with(&system, 3, out));
        assert!(!crate::tcp::keep_resending_with(&system, 3, out));
    }
    assert_eq!(system.set.take(), None);
    // Each reaches the system as it is, and is set only if the system says so.
    for (milliseconds, seconds) in [(1000, 1), (1999, 1), (119_999, 119), (120_000, 120)] {
        let time = Duration::from_millis(milliseconds);
        let mut done = [false; 2];
        for _ in 0..100 {
            done[0] |= crate::tcp::limit_resending_with(&system, 3, time);
            assert_eq!(system.set.take(), i32::try_from(milliseconds).ok());
            done[1] |= crate::tcp::keep_resending_with(&system, 3, time);
            assert_eq!(system.set.take(), Some(seconds));
        }
        assert_eq!(done, [true; 2]);
    }
}

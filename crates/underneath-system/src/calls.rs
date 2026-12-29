//! The system calls themselves, behind a seam that tests replace.
//!
//! [`System`] makes each call and gives back what the system answered,
//! status and buffer, untouched. Everything that reads an answer is safe
//! code that takes it from [`Calls`], so the tests can hand it any status,
//! length and contents, as a system that fuzzes would, on every system.
//! This file holds every `unsafe` block of the crate.

/// What `statfs` answered: its status, and the fields read from the
/// structure it filled, each widened to hold any system's type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Statfs {
    pub(crate) status: i32,
    pub(crate) kind: i128,
    pub(crate) block_size: i128,
    pub(crate) available: u128,
    pub(crate) total: u128,
}

/// What `gethostuuid` answered: its status, and the buffer it wrote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostUuid {
    pub(crate) status: i32,
    pub(crate) uuid: [u8; 16],
}

/// How many UTF-16 units the buffer for `MachineGuid` holds: room for a
/// GUID with braces and its NUL, and more. A longer value fails the call
/// rather than being cut short.
pub(crate) const GUID_UNITS: usize = 64;

/// What `RegGetValueW` answered for `MachineGuid`: its status, the buffer
/// it wrote, and the size in bytes it says it wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MachineGuid {
    pub(crate) status: u32,
    pub(crate) data: [u16; GUID_UNITS],
    pub(crate) size: u32,
}

/// The longest interface alias Windows keeps, in UTF-16 units, without
/// its NUL: `NDIS_IF_MAX_STRING_SIZE`.
pub(crate) const ALIAS_UNITS: usize = 256;

/// What Windows answered for an interface alias: the status of turning it
/// into the interface's LUID, and of turning that into its index, with the
/// index written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AliasIndex {
    pub(crate) to_luid: u32,
    pub(crate) to_index: u32,
    pub(crate) index: u32,
}

/// How many 8-byte words the buffer for a token's user holds: room for
/// `TOKEN_USER` and the longest SID, and more.
pub(crate) const TOKEN_WORDS: usize = 32;

/// What Windows answered for a token's user: whether each step worked (a
/// nonzero `BOOL`), the buffer `GetTokenInformation` wrote, how many bytes
/// it says it wrote, and the buffer's address during the call, which the
/// SID's pointer inside it is read against. The address is never used to
/// reach memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TokenUser {
    pub(crate) found: bool,
    pub(crate) buffer: [u64; TOKEN_WORDS],
    pub(crate) written: u32,
    pub(crate) base: usize,
}

/// What Windows answered when a pipe's security was replaced: whether the
/// descriptor was built from its text, and whether it was set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Secured {
    pub(crate) built: bool,
    pub(crate) set: bool,
}

/// A socket, as the system names one.
#[cfg(unix)]
pub(crate) type Handle = std::os::fd::RawFd;
#[cfg(not(unix))]
pub(crate) type Handle = usize;

/// What the system answered for a TCP connection: its status, how many bytes
/// it says it wrote, how many the fields below take, how many there was room
/// for, how much is not acknowledged or not sent yet, a number that changes as
/// the other end shows that it is there, the round trip in
/// microseconds, how many times something was sent again, and how long the
/// system now waits before the next time, in microseconds, zero if it does not
/// say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Connection {
    pub(crate) status: i32,
    pub(crate) written: u64,
    pub(crate) needed: u64,
    pub(crate) room: u64,
    pub(crate) unacknowledged: u64,
    pub(crate) arrived: u64,
    pub(crate) round_trip: u64,
    pub(crate) resent: u64,
    pub(crate) resent_after: u64,
}

/// The calls the crate makes, each answering as the system did, unchecked.
pub(crate) trait Calls {
    /// Asks for the file system of `path`, a checked, NUL-terminated path.
    fn statfs(&self, path: &std::ffi::CStr) -> Statfs;
    /// Asks for the machine's hardware UUID.
    fn host_uuid(&self) -> HostUuid;
    /// Asks the registry for `MachineGuid`.
    fn machine_guid(&self) -> MachineGuid;
    /// Asks for the index of the network interface `name`, a checked,
    /// NUL-terminated name, through `if_nametoindex` on macOS and the
    /// BSDs, where it reads the interface list and opens no socket. Zero
    /// is no interface.
    fn name_to_index(&self, name: &std::ffi::CStr) -> u32;
    /// Asks Windows for the index of the interface whose alias is `alias`,
    /// checked, NUL-terminated UTF-16.
    fn alias_to_index(&self, alias: &[u16]) -> AliasIndex;
    /// Replaces the security of the pipe whose handle is `pipe` with the
    /// descriptor written in `sddl`, checked, NUL-terminated UTF-16.
    fn secure_pipe(&self, pipe: usize, sddl: &[u16]) -> Secured;
    /// Asks for the user of the process that is the client of the pipe
    /// whose handle is `pipe`.
    fn pipe_client_user(&self, pipe: usize) -> TokenUser;
    /// Asks for the user of this process.
    fn own_user(&self) -> TokenUser;
    /// Asks for the state of the TCP connection `socket`.
    fn connection(&self, socket: Handle) -> Connection;
    /// Has the system wait at most `milliseconds` before it sends anything
    /// again on the TCP connection `socket`, and returns its status.
    fn limit_resending(&self, socket: Handle, milliseconds: i32) -> i32;
    /// Has the system send again for `seconds` before it gives the TCP
    /// connection `socket` up, and returns its status.
    fn keep_resending(&self, socket: Handle, seconds: i32) -> i32;
}

/// The system's own calls. On a system without one, the call answers with
/// a failing status.
#[derive(Clone, Copy, Debug)]
pub(crate) struct System;

/// The status a call answers with on a system that does not have it.
const ABSENT: i32 = -1;

impl Calls for System {
    #[cfg(target_os = "linux")]
    fn statfs(&self, path: &std::ffi::CStr) -> Statfs {
        let mut about = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        #[expect(unsafe_code, reason = "statfs(2), into a buffer of the crate's own")]
        // SAFETY: `path` is a valid NUL-terminated string that outlives the
        // call, and `about` is a writable `statfs` of the size the call
        // expects. The call keeps neither pointer.
        let status = unsafe { libc::statfs(path.as_ptr(), about.as_mut_ptr()) };
        #[expect(unsafe_code, reason = "reading the statfs, zeroed or filled")]
        // SAFETY: `about` was zeroed, which is a valid `statfs` since every
        // field is an integer or an array of them; the call either filled it
        // or left it so. Its fields are read whatever the status says, and
        // checked by the caller with the status.
        let about = unsafe { about.assume_init() };
        Statfs {
            status,
            kind: crate::file_system::kind_from(
                i128::from(about.f_type),
                size_of_val(&about.f_type),
            ),
            block_size: i128::from(about.f_bsize),
            available: u128::from(about.f_bavail),
            total: u128::from(about.f_blocks),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn statfs(&self, _path: &std::ffi::CStr) -> Statfs {
        Statfs {
            status: ABSENT,
            ..Statfs::default()
        }
    }

    #[cfg(target_os = "macos")]
    fn host_uuid(&self) -> HostUuid {
        let mut uuid = [0_u8; 16];
        // A zero wait would mean no limit; the identifier is known from
        // early in boot, and this bounds the call if it is not.
        let wait = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        #[expect(
            unsafe_code,
            reason = "gethostuuid(2), into a buffer of the crate's own"
        )]
        // SAFETY: `uuid` is a writable buffer of the 16 bytes the call
        // writes, and `wait` a valid `timespec`; both outlive the call,
        // which keeps neither pointer.
        let status = unsafe { libc::gethostuuid(uuid.as_mut_ptr(), &raw const wait) };
        HostUuid { status, uuid }
    }

    #[cfg(not(target_os = "macos"))]
    fn host_uuid(&self) -> HostUuid {
        HostUuid {
            status: ABSENT,
            uuid: [0; 16],
        }
    }

    #[cfg(windows)]
    fn machine_guid(&self) -> MachineGuid {
        use windows_sys::Win32::System::Registry::{
            HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
        };

        /// The key and value, as NUL-terminated UTF-16.
        const KEY: [u16; 32] = crate::wide(r"SOFTWARE\Microsoft\Cryptography");
        const VALUE: [u16; 12] = crate::wide("MachineGuid");

        let mut data = [0_u16; GUID_UNITS];
        // The buffer's size in bytes, which fits a u32 for any GUID_UNITS
        // this crate sets; a failed conversion is answered as a failed call.
        let Ok(mut size) = u32::try_from(size_of_val(&data)) else {
            return MachineGuid {
                status: u32::MAX,
                data,
                size: 0,
            };
        };
        #[expect(unsafe_code, reason = "RegGetValueW, into a buffer of the crate's own")]
        // SAFETY: the key and value are NUL-terminated constants; `data` is
        // a writable buffer of `size` bytes, and `size` a writable `u32`;
        // all outlive the call, which keeps no pointer. The type is not
        // asked for, which the call allows. Only a string value is accepted,
        // and from the 64-bit view whatever the process is.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                KEY.as_ptr(),
                VALUE.as_ptr(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                std::ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        MachineGuid { status, data, size }
    }

    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    fn name_to_index(&self, name: &std::ffi::CStr) -> u32 {
        #[expect(
            unsafe_code,
            reason = "if_nametoindex(3), which reads the interface list"
        )]
        // SAFETY: `name` is a valid NUL-terminated string that outlives the
        // call, which keeps no pointer and writes nothing of ours.
        unsafe {
            libc::if_nametoindex(name.as_ptr())
        }
    }

    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    fn name_to_index(&self, _name: &std::ffi::CStr) -> u32 {
        0
    }

    #[cfg(windows)]
    fn alias_to_index(&self, alias: &[u16]) -> AliasIndex {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        // The caller checked the alias, so its last unit is the NUL; a slice
        // without one is answered as a failed call, never passed on.
        if alias.last() != Some(&0) {
            return AliasIndex {
                to_luid: u32::MAX,
                ..AliasIndex::default()
            };
        }
        let mut luid = NET_LUID_LH { Value: 0 };
        #[expect(
            unsafe_code,
            reason = "ConvertInterfaceAliasToLuid, into a value of our own"
        )]
        // SAFETY: `alias` is NUL-terminated UTF-16 that outlives the call,
        // and `luid` a writable `NET_LUID_LH`; the call keeps no pointer.
        let to_luid = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &raw mut luid) };
        let mut index = 0_u32;
        if to_luid != 0 {
            return AliasIndex {
                to_luid,
                to_index: 0,
                index,
            };
        }
        #[expect(
            unsafe_code,
            reason = "ConvertInterfaceLuidToIndex, into a value of our own"
        )]
        // SAFETY: `luid` is the value the call above wrote, and `index` a
        // writable `u32`; both outlive the call, which keeps no pointer.
        let to_index = unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) };
        AliasIndex {
            to_luid,
            to_index,
            index,
        }
    }

    #[cfg(not(windows))]
    fn alias_to_index(&self, _alias: &[u16]) -> AliasIndex {
        AliasIndex {
            to_luid: ABSENT.unsigned_abs(),
            ..AliasIndex::default()
        }
    }

    #[cfg(windows)]
    fn secure_pipe(&self, pipe: usize, sddl: &[u16]) -> Secured {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetKernelObjectSecurity,
        };
        // The caller checked the text, so its last unit is the NUL; a slice
        // without one is answered as a failed call, never passed on.
        if sddl.last() != Some(&0) {
            return Secured::default();
        }
        let mut descriptor = std::ptr::null_mut();
        #[expect(
            unsafe_code,
            reason = "building a security descriptor from checked text"
        )]
        // SAFETY: `sddl` is NUL-terminated UTF-16 that outlives the call, and
        // `descriptor` a writable pointer, which the call sets to memory it
        // allocates; the size is not asked for, which the call allows.
        let built = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        } != 0;
        if !built || descriptor.is_null() {
            return Secured::default();
        }
        let handle = std::ptr::without_provenance_mut(pipe);
        #[expect(
            unsafe_code,
            reason = "setting a pipe's access list from that descriptor"
        )]
        // SAFETY: `descriptor` is the valid descriptor the call above made,
        // and `handle` the pipe's handle, which the caller holds open; an
        // invalid handle fails the call, which reads only the descriptor.
        let set = unsafe {
            SetKernelObjectSecurity(
                handle,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        } != 0;
        #[expect(unsafe_code, reason = "freeing the descriptor the system allocated")]
        // SAFETY: `descriptor` was allocated by the call above with
        // `LocalAlloc`, as its documentation says, and is freed once.
        unsafe {
            LocalFree(descriptor);
        }
        Secured { built, set }
    }

    #[cfg(not(windows))]
    fn secure_pipe(&self, _pipe: usize, _sddl: &[u16]) -> Secured {
        Secured::default()
    }

    #[cfg(windows)]
    fn pipe_client_user(&self, pipe: usize) -> TokenUser {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let handle = std::ptr::without_provenance_mut(pipe);
        let mut id = 0_u32;
        #[expect(unsafe_code, reason = "the process id of a pipe's client")]
        // SAFETY: `handle` is the pipe's handle, which the caller holds
        // open, and `id` a writable u32; an invalid handle fails the call.
        let named = unsafe { GetNamedPipeClientProcessId(handle, &raw mut id) } != 0;
        if !named {
            return TokenUser::none();
        }
        #[expect(unsafe_code, reason = "opening that process to read its token alone")]
        // SAFETY: the call takes plain values and returns a handle or null.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
        if process.is_null() {
            return TokenUser::none();
        }
        let user = token_user(process);
        #[expect(unsafe_code, reason = "closing the process handle opened above")]
        // SAFETY: `process` is the handle opened above, closed once.
        unsafe {
            CloseHandle(process);
        }
        user
    }

    #[cfg(not(windows))]
    fn pipe_client_user(&self, _pipe: usize) -> TokenUser {
        TokenUser::none()
    }

    #[cfg(windows)]
    fn own_user(&self) -> TokenUser {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        #[expect(unsafe_code, reason = "this process's own pseudo-handle")]
        // SAFETY: the call takes nothing and returns a pseudo-handle, which
        // needs no closing.
        let process = unsafe { GetCurrentProcess() };
        token_user(process)
    }

    #[cfg(not(windows))]
    fn own_user(&self) -> TokenUser {
        TokenUser::none()
    }

    #[cfg(not(windows))]
    fn machine_guid(&self) -> MachineGuid {
        MachineGuid {
            status: ABSENT.unsigned_abs(),
            data: [0; GUID_UNITS],
            size: 0,
        }
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    fn connection(&self, socket: Handle) -> Connection {
        #[cfg(target_vendor = "apple")]
        const ASKED: i32 = libc::TCP_CONNECTION_INFO;
        #[cfg(target_os = "linux")]
        const ASKED: i32 = libc::TCP_INFO;

        // Where the fields begin in what the system writes. The last one of
        // all is `UNSENT` on Linux and `RESENT` on Apple's systems.
        #[cfg(target_os = "linux")]
        const UNACKNOWLEDGED: usize = std::mem::offset_of!(libc::tcp_info, tcpi_unacked);
        #[cfg(target_os = "linux")]
        const RESENT: usize = std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans);
        #[cfg(target_os = "linux")]
        const RESENT_AFTER: usize = std::mem::offset_of!(libc::tcp_info, tcpi_rto);
        // What the system could not send yet: a firewall of the machine that
        // drops what it sends leaves it here, and none unacknowledged.
        #[cfg(target_os = "linux")]
        const UNSENT: usize = std::mem::offset_of!(libc::tcp_info, tcpi_notsent_bytes);
        #[cfg(target_os = "linux")]
        const ARRIVED: usize = std::mem::offset_of!(libc::tcp_info, tcpi_segs_in);
        #[cfg(target_os = "linux")]
        const ROUND_TRIP: usize = std::mem::offset_of!(libc::tcp_info, tcpi_rtt);
        // `tcpi_snd_sbbytes`, `tcpi_rxpackets`, `tcpi_srtt`,
        // `tcpi_txretransmitpackets` and `tcpi_rto` of `<netinet/tcp.h>`. The
        // structure in `libc` has a whole integer for each of its one-bit
        // fields, so the offsets there are not the system's. The first counts
        // what is not sent yet too.
        #[cfg(target_vendor = "apple")]
        const UNACKNOWLEDGED: usize = 32;
        #[cfg(target_vendor = "apple")]
        const RESENT: usize = 104;
        #[cfg(target_vendor = "apple")]
        const RESENT_AFTER: usize = 12;
        #[cfg(target_vendor = "apple")]
        const ARRIVED: usize = 80;
        #[cfg(target_vendor = "apple")]
        const ROUND_TRIP: usize = 44;
        // Linux gives it in microseconds, and Apple's systems in milliseconds.
        #[cfg(target_os = "linux")]
        const MICROSECONDS: u64 = 1;
        #[cfg(target_vendor = "apple")]
        const MICROSECONDS: u64 = 1000;

        // Larger than the structure of any system.
        const SIZE: libc::socklen_t = 512;
        let mut about = [0_u8; 512];
        let failed = Connection {
            status: ABSENT,
            ..Connection::default()
        };
        let mut size = SIZE;
        #[expect(
            unsafe_code,
            reason = "getsockopt(2), into a buffer of the crate's own"
        )]
        // SAFETY: `about` is a writable buffer of `size` bytes, which the call
        // is told, and `size` a writable `socklen_t`. The call keeps neither
        // pointer. A `socket` that is not one fails it.
        let status = unsafe {
            libc::getsockopt(
                socket,
                libc::IPPROTO_TCP,
                ASKED,
                about.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        let small = |at: usize| {
            let field = about.get(at..)?.first_chunk()?;
            Some(u64::from(u32::from_ne_bytes(*field)))
        };
        #[cfg(target_vendor = "apple")]
        let large = |at: usize| {
            let field = about.get(at..)?.first_chunk()?;
            Some(u64::from_ne_bytes(*field))
        };
        #[cfg(target_os = "linux")]
        let (large, unsent, needed) = (small, small(UNSENT), UNSENT.saturating_add(4));
        #[cfg(target_vendor = "apple")]
        let (unsent, needed) = (Some(0), RESENT.saturating_add(8));
        let (
            Some(unacknowledged),
            Some(unsent),
            Some(arrived),
            Some(round_trip),
            Some(resent),
            Some(resent_after),
        ) = (
            small(UNACKNOWLEDGED),
            unsent,
            large(ARRIVED),
            small(ROUND_TRIP),
            large(RESENT),
            small(RESENT_AFTER),
        )
        else {
            return failed;
        };
        Connection {
            status,
            written: u64::from(size),
            needed: u64::try_from(needed).unwrap_or(u64::MAX),
            room: u64::from(SIZE),
            unacknowledged: unacknowledged.saturating_add(unsent),
            arrived,
            round_trip: round_trip.saturating_mul(MICROSECONDS),
            resent,
            resent_after: resent_after.saturating_mul(MICROSECONDS),
        }
    }

    #[cfg(windows)]
    fn connection(&self, socket: Handle) -> Connection {
        use windows_sys::Win32::Networking::WinSock::{SIO_TCP_INFO, TCP_INFO_v0, WSAIoctl};

        let failed = Connection {
            status: ABSENT,
            ..Connection::default()
        };
        // The version of the structure asked for.
        let version = 0_u32;
        let mut about = std::mem::MaybeUninit::<TCP_INFO_v0>::zeroed();
        let (Ok(asked), Ok(size)) = (
            u32::try_from(size_of_val(&version)),
            u32::try_from(size_of::<TCP_INFO_v0>()),
        ) else {
            return failed;
        };
        let mut written = 0_u32;
        #[expect(unsafe_code, reason = "WSAIoctl, into a buffer of the crate's own")]
        // SAFETY: `version` is readable for `asked` bytes, `about` writable for
        // `size`, and `written` a writable `u32`; all outlive the call, which
        // is not overlapped and keeps none. A `socket` that is not one fails
        // it.
        let status = unsafe {
            WSAIoctl(
                socket,
                SIO_TCP_INFO,
                (&raw const version).cast(),
                asked,
                about.as_mut_ptr().cast(),
                size,
                &raw mut written,
                std::ptr::null_mut(),
                None,
            )
        };
        if status != 0 {
            return failed;
        }
        #[expect(unsafe_code, reason = "reading the structure the call filled")]
        // SAFETY: `about` was zeroed, which is a valid value since every field
        // is an integer.
        let about = unsafe { about.assume_init() };
        Connection {
            status,
            written: u64::from(written),
            needed: u64::from(size),
            room: u64::from(size),
            unacknowledged: u64::from(about.BytesInFlight),
            // Nothing counts plain acknowledgements, but each that is for new
            // data changes the round trip, which a connection that sends alone
            // shows by nothing else.
            arrived: about
                .BytesIn
                .wrapping_add(u64::from(about.DupAcksIn))
                .wrapping_add(u64::from(about.RttUs) << 32),
            round_trip: u64::from(about.RttUs),
            resent: u64::from(about.TimeoutEpisodes),
            // This version of the structure does not say.
            resent_after: 0,
        }
    }

    #[cfg(not(any(target_os = "linux", target_vendor = "apple", windows)))]
    fn connection(&self, _socket: Handle) -> Connection {
        Connection {
            status: ABSENT,
            ..Connection::default()
        }
    }

    #[cfg(target_os = "linux")]
    fn limit_resending(&self, socket: Handle, milliseconds: i32) -> i32 {
        // `TCP_RTO_MAX_MS` of `<linux/tcp.h>`, since Linux 6.15, which `libc`
        // does not have. An older system refuses it.
        const LIMIT: i32 = 44;
        let Ok(size) = u32::try_from(size_of_val(&milliseconds)) else {
            return ABSENT;
        };
        #[expect(unsafe_code, reason = "setsockopt(2), from a value of the crate's own")]
        // SAFETY: `milliseconds` is readable for `size` bytes and outlives the
        // call, which keeps no pointer to it. A `socket` that is not one fails
        // the call.
        unsafe {
            libc::setsockopt(
                socket,
                libc::IPPROTO_TCP,
                LIMIT,
                (&raw const milliseconds).cast(),
                size,
            )
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn limit_resending(&self, _socket: Handle, _milliseconds: i32) -> i32 {
        ABSENT
    }

    #[cfg(windows)]
    fn keep_resending(&self, socket: Handle, seconds: i32) -> i32 {
        use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, TCP_MAXRT, setsockopt};

        let Ok(size) = i32::try_from(size_of_val(&seconds)) else {
            return ABSENT;
        };
        #[expect(unsafe_code, reason = "setsockopt, from a value of the crate's own")]
        // SAFETY: `seconds` is readable for `size` bytes and outlives the
        // call, which keeps no pointer to it. A `socket` that is not one fails
        // the call.
        unsafe {
            setsockopt(
                socket,
                IPPROTO_TCP,
                TCP_MAXRT,
                (&raw const seconds).cast(),
                size,
            )
        }
    }

    #[cfg(not(windows))]
    fn keep_resending(&self, _socket: Handle, _seconds: i32) -> i32 {
        ABSENT
    }
}

impl TokenUser {
    /// An answer of a call that failed.
    pub(crate) fn none() -> Self {
        Self {
            found: false,
            buffer: [0; TOKEN_WORDS],
            written: 0,
            base: 0,
        }
    }
}

/// Reads the user of the token of `process`, a handle the caller holds.
#[cfg(windows)]
fn token_user(process: windows_sys::Win32::Foundation::HANDLE) -> TokenUser {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenUser};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut token = std::ptr::null_mut();
    #[expect(unsafe_code, reason = "opening a process's token to read it")]
    // SAFETY: `process` is a handle the caller holds, and `token` a writable
    // handle; an invalid handle fails the call.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } != 0;
    if !opened || token.is_null() {
        return TokenUser::none();
    }
    let mut buffer = [0_u64; TOKEN_WORDS];
    let base = buffer.as_ptr().addr();
    let mut written = 0_u32;
    let found = match u32::try_from(size_of_val(&buffer)) {
        Ok(length) => {
            #[expect(
                unsafe_code,
                reason = "reading a token's user into a buffer of our own"
            )]
            // SAFETY: `token` was opened above for queries; `buffer` is
            // writable for `length` bytes and aligned for the pointer the
            // call writes; `written` is a writable u32.
            let found = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    length,
                    &raw mut written,
                )
            };
            found != 0
        }
        Err(_) => false,
    };
    #[expect(unsafe_code, reason = "closing the token opened above")]
    // SAFETY: `token` is the handle opened above, closed once.
    unsafe {
        CloseHandle(token);
    }
    TokenUser {
        found,
        buffer,
        written,
        base,
    }
}

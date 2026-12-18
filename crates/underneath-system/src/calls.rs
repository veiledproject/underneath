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
            kind: i128::from(about.f_type),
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

    #[cfg(not(windows))]
    fn machine_guid(&self) -> MachineGuid {
        MachineGuid {
            status: ABSENT.unsigned_abs(),
            data: [0; GUID_UNITS],
            size: 0,
        }
    }
}

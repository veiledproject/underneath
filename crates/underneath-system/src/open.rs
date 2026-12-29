//! Flags for opening a file, as the system defines them.
//!
//! Each is `None` on a system where this crate does not take its value
//! from the system's own definitions.

/// `O_NOFOLLOW`: opening fails if the last component of the path is a
/// link.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub const NO_FOLLOW: Option<i32> = Some(libc::O_NOFOLLOW);

/// `O_NOFOLLOW`, not known on this system.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
pub const NO_FOLLOW: Option<i32> = None;

/// `O_NONBLOCK`: opening a FIFO returns at once instead of waiting for
/// the other end.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub const NO_WAITING: Option<i32> = Some(libc::O_NONBLOCK);

/// `O_NONBLOCK`, not known on this system.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
pub const NO_WAITING: Option<i32> = None;

#[cfg(all(test, any(target_os = "linux", target_vendor = "apple")))]
mod tests {
    use super::*;

    #[test]
    fn the_flags_are_the_systems_distinct_single_bits() {
        let (Some(follow), Some(waiting)) = (NO_FOLLOW, NO_WAITING) else {
            panic!("both flags are known here");
        };
        assert_eq!(follow.count_ones(), 1);
        assert_eq!(waiting.count_ones(), 1);
        assert_ne!(follow, waiting);
        assert_eq!((follow, waiting), (libc::O_NOFOLLOW, libc::O_NONBLOCK));
    }
}

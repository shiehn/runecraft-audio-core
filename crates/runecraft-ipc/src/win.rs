//! The Windows helpers the crate's Windows bodies share: owning a raw handle at once (every handle is an
//! `OwnedHandle` from the moment it exists), the last error, wide strings, deadlines as wait timeouts, and the
//! system random source.
//!
//! # SAFETY contract of this module
//! [`own`] takes a handle a Win32 call has just returned to this process and that nothing else owns; it is wrapped
//! exactly once. [`raw`] borrows an owned handle's value for a call that does not outlive the borrow.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::time::Instant;

use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};

/// A raw handle a Win32 call has just returned, owned at once; the last error when it is null or invalid.
pub(crate) fn own(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle this process owns and nothing else has wrapped (the module contract).
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// The value of an owned handle, for a call within the borrow.
#[inline]
pub(crate) fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

/// The calling thread's last Win32 error.
#[inline]
pub(crate) fn last_error() -> u32 {
    // SAFETY: no preconditions.
    unsafe { GetLastError() }
}

/// `s` as a NUL-terminated UTF-16 string.
pub(crate) fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// The milliseconds left until `deadline`, rounded **up** (so a wait never returns before the deadline only to wait
/// again for 0 ms), capped below `INFINITE`. A deadline already past is 0.
pub(crate) fn ms_until(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    let ms = left.as_nanos().div_ceil(1_000_000);
    ms.min(u128::from(u32::MAX - 1)) as u32
}

/// 8 random bytes from the system's preferred random source (`BCryptGenRandom`), or the status it failed with.
pub(crate) fn random_u64() -> Result<u64, i32> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut b = [0u8; 8];
    // SAFETY: a live 8-byte buffer and its length; no algorithm handle with the system-preferred flag.
    let st = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            b.as_mut_ptr(),
            b.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st < 0 {
        return Err(st);
    }
    Ok(u64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_deadline_rounds_up_and_a_past_one_is_zero() {
        assert_eq!(ms_until(Instant::now()), 0);
        let d = Instant::now() + Duration::from_micros(1500);
        assert!((1..=2).contains(&ms_until(d)), "{}", ms_until(d));
        assert!(ms_until(Instant::now() + Duration::from_secs(1)) >= 999);
    }

    #[test]
    fn a_null_or_invalid_handle_is_refused() {
        assert!(own(std::ptr::null_mut()).is_err());
        assert!(own(INVALID_HANDLE_VALUE).is_err());
    }

    #[test]
    fn the_random_source_answers() {
        let (a, b) = (random_u64().unwrap(), random_u64().unwrap());
        assert_ne!(a, b);
    }
}

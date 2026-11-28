//! When `mlock` is refused, `LockedRegion::lock` says so with an error the caller can count, and the
//! region stays usable unwired. Its own test binary (one process), because it lowers this process's RLIMIT_MEMLOCK
//! (Windows: the floor's own soft limit, `os/win.rs`).

use runecraft_rt::os::LockedRegion;

#[test]
fn a_refused_mlock_is_an_error_and_the_region_stays_usable() {
    // Lower the soft limit to 0 bytes (a process may always lower its own limit).
    assert!(runecraft_rt::os::set_memlock_soft_limit(0), "setrlimit");
    let mut r = LockedRegion::map(4 << 20).unwrap();
    r.as_f32_mut().fill(0.25);
    let before = LockedRegion::live_wired_bytes();
    let err = r.lock().expect_err("mlock over RLIMIT_MEMLOCK must fail");
    assert_eq!(err.bytes, r.mapped_len());
    #[cfg(unix)]
    assert!(
        err.errno == libc::EAGAIN || err.errno == libc::ENOMEM || err.errno == libc::EPERM,
        "{err}"
    );
    // Windows: the floor's soft limit refuses with ERROR_WORKING_SET_QUOTA, the code a working set too small gives.
    #[cfg(windows)]
    assert_eq!(err.errno, 1453, "{err}");
    assert!(err.to_string().contains("unwired"), "{err}");
    assert!(!r.is_locked());
    assert_eq!(LockedRegion::live_wired_bytes(), before);
    assert!(r.as_f32().iter().all(|x| *x == 0.25), "still usable");
}

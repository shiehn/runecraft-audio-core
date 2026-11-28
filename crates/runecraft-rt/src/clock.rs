//! The host clock: `mach_absolute_time` ticks, the `mach_timebase_info` timebase and the two
//! conversions. Its own module, outside the `cfg(not(loom))` gates of [`crate::bridge`] and [`crate::shm`] (which
//! re-export these names, so their callers are unchanged): a crate that only reads the clock (the log crate's records) must
//! build under `--cfg loom` too, because the loom models of the crates above it (the region
//! exchange, the handover) link it. Nothing here is loom-typed: the clock is not model-checked, and the two
//! `OnceLock`s are std's in every build (a loom model never reads the timebase from more than one model thread).
//!
//! # SAFETY contract of this module
//!
//! Two foreign calls on macOS. `mach_absolute_time` takes nothing and has no preconditions.
//! `mach_timebase_info` writes one `mach_timebase_info_data_t` (`{u32 numer; u32 denom}`, declared here `#[repr(C)]`
//! with that layout) through a pointer to a live local. Two on Windows: `QueryPerformanceCounter` and
//! `QueryPerformanceFrequency` each write one `i64` through a pointer to a live local (neither can fail on a Windows the
//! toolkit supports).

/// The host clock in ticks (`mach_absolute_time`: a user-space counter read on arm64, no syscall). Windows:
/// `QueryPerformanceCounter`, the system-wide counter (one clock for every process, so an engine and its child read
/// the same one; 13.6 ns a call at 10 MHz on the lab machine).
#[inline]
pub fn host_ticks() -> u64 {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn mach_absolute_time() -> u64;
        }
        // SAFETY: no preconditions.
        unsafe { mach_absolute_time() }
    }
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;
        static T0: OnceLock<std::time::Instant> = OnceLock::new();
        T0.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64
    }
    #[cfg(windows)]
    {
        let mut t = 0i64;
        // SAFETY: `t` is a live out-parameter of the documented type (module contract).
        unsafe { windows_sys::Win32::System::Performance::QueryPerformanceCounter(&mut t) };
        t as u64
    }
}

/// Host ticks to nanoseconds (the timebase is read once).
pub fn ticks_to_ns(ticks: u64) -> u64 {
    use std::sync::OnceLock;
    static TB: OnceLock<(u32, u32)> = OnceLock::new();
    let (n, d) = *TB.get_or_init(host_timebase);
    ((ticks as u128 * n as u128) / d.max(1) as u128) as u64
}

/// Nanoseconds to host ticks.
pub fn ns_to_ticks(ns: u64) -> u64 {
    use std::sync::OnceLock;
    static TB: OnceLock<(u32, u32)> = OnceLock::new();
    let (n, d) = *TB.get_or_init(host_timebase);
    ((ns as u128 * d as u128) / n.max(1) as u128) as u64
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mach_timebase_info(info: *mut MachTimebase) -> libc::c_int;
}

/// The host-time timebase `(numer, denom)` for the header: macOS `mach_timebase_info` (host ticks × numer / denom =
/// ns); Windows `10^9 / QueryPerformanceFrequency`, reduced ((100, 1) at the usual 10 MHz); Linux (1, 1), host times
/// being nanoseconds.
pub fn host_timebase() -> (u32, u32) {
    #[cfg(target_os = "macos")]
    {
        let mut tb = MachTimebase { numer: 0, denom: 0 };
        // SAFETY: tb is a live out-parameter of the declared layout (mach_timebase_info_data_t).
        if unsafe { mach_timebase_info(&mut tb) } == 0 && tb.denom != 0 {
            return (tb.numer, tb.denom);
        }
        (1, 1)
    }
    #[cfg(target_os = "linux")]
    {
        (1, 1)
    }
    #[cfg(windows)]
    {
        let mut f = 0i64;
        // SAFETY: `f` is a live out-parameter of the documented type (module contract).
        unsafe { windows_sys::Win32::System::Performance::QueryPerformanceFrequency(&mut f) };
        qpc_timebase(f.max(0) as u64)
    }
}

/// `10^9 / freq` as a `(numer, denom)` pair of `u32`s: reduced by their gcd, then (for a frequency above `u32::MAX`,
/// which no shipping counter has) both halved until they fit. (1, 1) for a zero frequency.
#[cfg(any(windows, test))]
fn qpc_timebase(freq: u64) -> (u32, u32) {
    if freq == 0 {
        return (1, 1);
    }
    let (mut a, mut b) = (1_000_000_000u64, freq);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    let (mut n, mut d) = (1_000_000_000 / a, freq / a);
    while d > u64::from(u32::MAX) || n > u64::from(u32::MAX) {
        n = (n / 2).max(1);
        d = (d / 2).max(1);
    }
    (n as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_qpc_timebase_is_reduced_and_fits() {
        assert_eq!(qpc_timebase(10_000_000), (100, 1), "the usual 10 MHz");
        assert_eq!(qpc_timebase(1_000_000_000), (1, 1));
        assert_eq!(qpc_timebase(3_000_000), (1000, 3));
        assert_eq!(qpc_timebase(2_742_188), (250_000_000, 685_547));
        let (n, d) = qpc_timebase(u64::MAX);
        assert!(n >= 1 && d >= 1);
        assert_eq!(qpc_timebase(0), (1, 1));
    }

    /// The clock moves forward, and a second of its ticks reads as a second.
    #[cfg(windows)]
    #[test]
    fn the_windows_clock_ticks_forward_and_converts() {
        let (n, d) = host_timebase();
        let t0 = host_ticks();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let t1 = host_ticks();
        assert!(t1 > t0);
        let ns = ticks_to_ns(t1 - t0);
        assert!(
            (15_000_000..2_000_000_000).contains(&ns),
            "{ns} ns for a 20 ms sleep"
        );
        let one_s = 1_000_000_000u64 * u64::from(d) / u64::from(n);
        assert_eq!(ticks_to_ns(one_s), 1_000_000_000);
        assert_eq!(ns_to_ticks(1_000_000_000), one_s);
    }
}

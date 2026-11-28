//! The Linux bodies of the memory queries: `/proc/<pid>/statm`, `/proc/meminfo` and the pressure-stall information
//! (`/proc/pressure/memory`), each read bounded and parsed strictly; and of the stack's bounds (`pthread_getattr_np`). A file over its bound or a malformed line is no
//! answer (`None`), never a panic and never a guess.

use std::io::Read;

/// The most bytes read from `/proc/<pid>/statm` (seven numbers on one line).
const STATM_MAX: u64 = 1024;
/// The most bytes read from `/proc/meminfo` (about 50 lines of a few dozen bytes).
const MEMINFO_MAX: u64 = 64 * 1024;
/// The most bytes read from `/proc/pressure/memory` (two lines).
const PSI_MAX: u64 = 1024;

/// The stall share, in percent over the last 10 s, at which the level is WARN (`some`: at least one task waited on
/// memory) or CRITICAL (`full`: every non-idle task waited at once).
pub(crate) const PSI_WARN_PERCENT: f64 = 10.0;
pub(crate) const PSI_CRITICAL_PERCENT: f64 = 10.0;

/// At most `max` bytes of `path`; `None` when it cannot be read or is longer.
pub(crate) fn read_bounded(path: &str, max: u64) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let cap = if cfg!(mutant_linux_mem_read_unbounded) {
        u64::MAX
    } else {
        max + 1
    };
    f.take(cap).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max || cfg!(mutant_linux_mem_read_unbounded)).then_some(buf)
}

/// A decimal field: ASCII digits only (no sign, no space), in range.
fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The resident pages of a `statm` line (its second field).
pub(crate) fn parse_statm_resident(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    let mut f = text.split_ascii_whitespace();
    let _size = number(f.next()?)?;
    number(f.next()?)
}

/// The resident size of `path`'s `statm`, in bytes.
pub(crate) fn resident_bytes(path: &str, page: u64) -> Option<u64> {
    parse_statm_resident(&read_bounded(path, STATM_MAX)?)?.checked_mul(page)
}

/// `/proc/<pid>/statm` of `pid` (None for 0 or a pid out of `pid_t`'s range).
pub(crate) fn statm_path(pid: u32) -> Option<String> {
    (pid != 0 && pid <= i32::MAX as u32).then(|| format!("/proc/{pid}/statm"))
}

/// `MemAvailable` of a `/proc/meminfo` text, in bytes (the kernel's estimate of what can be given without swapping).
pub(crate) fn parse_mem_available(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
    let mut f = line.split_ascii_whitespace();
    let kib = number(f.next()?)?;
    if f.next()? != "kB" || f.next().is_some() {
        return None;
    }
    kib.checked_mul(1024)
}

/// [`super::available_memory`] on Linux.
pub(crate) fn available_memory() -> Option<u64> {
    parse_mem_available(&read_bounded("/proc/meminfo", MEMINFO_MAX)?)
}

/// `avg10` of the `some` and `full` lines of a `/proc/pressure/memory` text.
pub(crate) fn parse_psi_avg10(text: &[u8]) -> Option<(f64, f64)> {
    let text = std::str::from_utf8(text).ok()?;
    let avg10 = |kind: &str| -> Option<f64> {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(kind)?.strip_prefix(' '))?;
        let v = line
            .split_ascii_whitespace()
            .find_map(|kv| kv.strip_prefix("avg10="))?;
        let (int, frac) = v.split_once('.')?;
        if number(int).is_none() || frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v.parse::<f64>().ok().filter(|p| (0.0..=100.0).contains(p))
    };
    Some((avg10("some")?, avg10("full")?))
}

/// The level of two `avg10` shares, in the macOS encoding the callers map (1 normal, 2 warn, 4 critical).
pub(crate) fn psi_level(some: f64, full: f64) -> u32 {
    if full >= PSI_CRITICAL_PERCENT {
        4
    } else if some >= PSI_WARN_PERCENT {
        2
    } else {
        1
    }
}

/// [`super::memory_pressure_level`] on Linux: None where the kernel has no pressure-stall information.
pub(crate) fn memory_pressure_level() -> Option<u32> {
    let (some, full) = parse_psi_avg10(&read_bounded("/proc/pressure/memory", PSI_MAX)?)?;
    Some(psi_level(some, full))
}

/// The largest stack the bounds check accepts (1 TiB): a size above it is not a thread stack.
pub(crate) const STACK_MAX: usize = 1 << 40;

/// The bounds `pthread_attr_getstack` gave (its lowest address and size) as `(top, size)`, checked: a zero address or
/// size, a size over [`STACK_MAX`], or a top past the address space is no answer.
pub(crate) fn checked_stack(low: usize, size: usize) -> Option<(usize, usize)> {
    if cfg!(mutant_stack_bounds_unchecked) {
        return Some((low.wrapping_add(size), size));
    }
    if low == 0 || size == 0 || size > STACK_MAX {
        return None;
    }
    Some((low.checked_add(size)?, size))
}

/// [`super::stack_bounds`] on Linux: `pthread_getattr_np` of the calling thread, then `pthread_attr_getstack` (glibc
/// reports a created thread's stack without its guard page; for the main thread it reads `/proc/self/maps` and the
/// stack rlimit), checked by [`checked_stack`].
pub(crate) fn stack_bounds() -> Option<(usize, usize)> {
    let mut attr = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
    // SAFETY: pthread_self is the calling thread, alive for the call; attr is a live out-parameter that the call
    // initialises on success (0), and only then is it read and destroyed below.
    if unsafe { libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()) } != 0 {
        return None;
    }
    let mut low: *mut libc::c_void = std::ptr::null_mut();
    let mut size: libc::size_t = 0;
    // SAFETY: attr was initialised by pthread_getattr_np above; low and size are live out-parameters.
    let rc = unsafe { libc::pthread_attr_getstack(attr.as_ptr(), &mut low, &mut size) };
    // SAFETY: attr is initialised and destroyed exactly once here; nothing reads it afterwards.
    unsafe { libc::pthread_attr_destroy(attr.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    checked_stack(low as usize, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Implausible bounds are no answer (`--cfg mutant_stack_bounds_unchecked` must fail this).
    #[test]
    fn implausible_stack_bounds_are_no_answer() {
        assert_eq!(
            checked_stack(0x7000_0000, 1 << 20),
            Some((0x7000_0000 + (1 << 20), 1 << 20))
        );
        assert_eq!(checked_stack(0, 1 << 20), None);
        assert_eq!(checked_stack(0x7000_0000, 0), None);
        assert_eq!(checked_stack(0x7000_0000, STACK_MAX + 1), None);
        assert_eq!(
            checked_stack(usize::MAX - 4096, 1 << 20),
            None,
            "a top past the address space"
        );
    }

    /// A thread's own stack holds its locals, on a spawned thread of a known size and on this test's thread.
    #[test]
    fn the_stack_bounds_hold_the_threads_own_locals() {
        let here = |()| {
            let local = 0u8;
            let at = std::hint::black_box(&local) as *const u8 as usize;
            let (top, size) = super::super::stack_bounds().expect("the bounds");
            assert!(
                top - size <= at && at < top,
                "{at:#x} in [{:#x}, {top:#x})",
                top - size
            );
            size
        };
        let size = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || here(()))
            .unwrap()
            .join()
            .unwrap();
        assert!(size >= 1 << 20, "{size}");
        here(());
    }

    #[test]
    fn statm_meminfo_and_psi_are_parsed_strictly() {
        assert_eq!(parse_statm_resident(b"2129 253 210 4 0 113 0\n"), Some(253));
        for bad in [
            &b""[..],
            b"2129",
            b"2129 -3 1",
            b"2129 x 1",
            b"2129 99999999999999999999 1",
        ] {
            assert_eq!(
                parse_statm_resident(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let info = b"MemTotal:       16303460 kB\nMemFree:         1205160 kB\nMemAvailable:    9876543 kB\n";
        assert_eq!(parse_mem_available(info), Some(9_876_543 * 1024));
        for bad in [
            &b"MemTotal: 1 kB\n"[..],
            b"MemAvailable: 12 MB\n",
            b"MemAvailable: 12\n",
            b"MemAvailable: -12 kB\n",
            b"MemAvailable: 12 kB extra\n",
            b"MemAvailable: 99999999999999999999 kB\n",
        ] {
            assert_eq!(
                parse_mem_available(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let psi = b"some avg10=12.50 avg60=3.00 avg300=1.00 total=401171\nfull avg10=0.25 avg60=0.00 avg300=0.00 total=1\n";
        assert_eq!(parse_psi_avg10(psi), Some((12.5, 0.25)));
        for bad in [
            &b"some avg10=1.00 avg60=0 avg300=0 total=1\n"[..],
            b"some avg10=x avg60=0\nfull avg10=0.00\n",
            b"some avg10=-1.00\nfull avg10=0.00\n",
            b"some avg10=101.00\nfull avg10=0.00\n",
            b"some avg10=1e2\nfull avg10=0.00\n",
            b"someavg10=1.00\nfull avg10=0.00\n",
        ] {
            assert_eq!(
                parse_psi_avg10(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_pressure_levels_are_the_callers_encoding() {
        assert_eq!(psi_level(0.0, 0.0), 1);
        assert_eq!(psi_level(9.99, 9.99), 1);
        assert_eq!(psi_level(10.0, 0.0), 2);
        assert_eq!(psi_level(50.0, 10.0), 4);
    }

    /// A file over the bound is no answer (`--cfg mutant_linux_mem_read_unbounded` must fail this).
    #[test]
    fn a_proc_file_over_its_bound_is_no_answer() {
        let d = std::env::temp_dir().join(format!("runecraft-mem-bound-{}", std::process::id()));
        std::fs::write(&d, vec![b'1'; 2000]).unwrap();
        let p = d.to_str().unwrap();
        assert_eq!(read_bounded(p, STATM_MAX), None);
        assert_eq!(read_bounded(p, 2000).map(|b| b.len()), Some(2000));
        let _ = std::fs::remove_file(&d);
    }

    #[test]
    fn this_machine_answers() {
        let own = super::super::process_memory_of(std::process::id()).expect("our own statm");
        assert!(own.resident > 0);
        assert_eq!(own.footprint, own.resident);
        assert!(super::super::process_memory().is_some_and(|m| m.resident > 0));
        assert!(super::super::available_memory().is_some_and(|b| b > 0));
        assert_eq!(super::super::process_memory_of(0), None);
        assert_eq!(super::super::process_memory_of(u32::MAX), None);
        // A kernel without pressure-stall information answers None; with it, one of the three levels.
        let has_psi = std::path::Path::new("/proc/pressure/memory").exists();
        let level = super::super::memory_pressure_level();
        assert_eq!(level.is_some(), has_psi, "{level:?}");
        assert!(level.is_none_or(|l| matches!(l, 1 | 2 | 4)), "{level:?}");
    }
}

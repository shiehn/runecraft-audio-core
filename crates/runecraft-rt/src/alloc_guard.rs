//! N1: the audio callback never allocates. A counting global allocator for debug builds: a thread inside a
//! [`RealtimeScope`] that allocates, reallocates or frees aborts the process at once (a report on stderr first).
//! Binaries opt in with `#[global_allocator] static A: runecraft_rt::alloc_guard::GuardedAlloc = GuardedAlloc;` (release
//! builds keep the system allocator untouched).
//!
//! **How a violation ends the process.** Without the `lab-death` feature (every binary): the fixed message on stderr,
//! then `abort()`. With the
//! `lab-death` feature (enabled only from `[dev-dependencies]`, so only in test builds; never in a `cargo build` of a
//! binary): the same message, then `_exit(`[`N1_VIOLATION_EXIT`]`)`, so a test's deliberate violation (the N1 positive
//! controls) writes no crash report into the user's `~/Library/Logs/DiagnosticReports`, and the test can assert the
//! guard's own exit code rather than "it died". What the positive controls prove (an allocation inside a
//! [`RealtimeScope`] is caught and reported) is the same either way; the abort is only the reporting.
//!
//! SAFETY contract of this module: `GuardedAlloc` forwards every call unchanged to `std::alloc::System`, which upholds
//! GlobalAlloc's contract; the realtime check reads a thread-local `Cell<bool>` (const-initialised, no allocation, no
//! destructor), and the violation path writes a fixed message with `libc::write` (no allocation), then ends the
//! process with `abort()` or (`lab-death`) `_exit`, neither of which allocates, unwinds or returns. Windows: the
//! message goes through [`crate::os::write_stderr_raw`] (`WriteFile` to the stderr handle, no allocation), and
//! `lab-death` ends the process with `TerminateProcess(GetCurrentProcess(), N1_VIOLATION_EXIT)`, which runs no DLL
//! detach, atexit handler or destructor and so is `_exit`'s counterpart; Windows Error Reporting sees no crash.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

pub use runecraft_core::scope::{
    RealtimeScope, in_realtime, leave_realtime_for_unwind, on_realtime_thread, prime_thread,
    thread_primed,
};

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

/// The exit status of a guard violation in a `lab-death` build (test builds only): distinctive on purpose, so a test
/// can tell the guard's own death from any other. Not a sysexits code (64-78), not Rust's panic status (101), below 128
/// (so it is never read as a signal).
pub const N1_VIOLATION_EXIT: i32 = 113;

/// Whether this build has the `lab-death` feature (a violation `_exit`s with [`N1_VIOLATION_EXIT`] instead of
/// aborting). The positive controls assert it at compile time, so a test build that lost the feature fails to build
/// instead of quietly writing crash reports again.
pub const LAB_DEATH: bool = cfg!(feature = "lab-death");

/// Allocations seen so far (any thread).
pub fn allocation_count() -> u64 {
    ALLOCATIONS.load(Ordering::Relaxed)
}

fn violation(what: &[u8]) -> ! {
    let msg: &[u8] = b"runecraft-rt alloc_guard: N1 violated: ";
    #[cfg(windows)]
    for part in [msg, what, b"\n"] {
        crate::os::write_stderr_raw(part);
    }
    #[cfg(unix)]
    // SAFETY: fd 2 is stderr; both slices are live for the calls.
    unsafe {
        libc::write(2, msg.as_ptr() as *const libc::c_void, msg.len());
        libc::write(2, what.as_ptr() as *const libc::c_void, what.len());
        libc::write(2, b"\n".as_ptr() as *const libc::c_void, 1);
    }
    #[cfg(all(feature = "lab-death", unix))]
    // SAFETY: `_exit` has no preconditions; it ends the process at once (no atexit handlers, no destructors, no
    // unwinding, no allocation) and never returns.
    unsafe {
        libc::_exit(N1_VIOLATION_EXIT);
    }
    #[cfg(all(feature = "lab-death", windows))]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
        // SAFETY: the pseudo-handle of this process, valid for the call; terminating the calling process does not
        // return (its threads, this one included, are ended), so the abort below is never reached.
        unsafe {
            TerminateProcess(GetCurrentProcess(), N1_VIOLATION_EXIT as u32);
        }
        std::process::abort();
    }
    #[cfg(not(feature = "lab-death"))]
    std::process::abort();
}

/// Whether an allocation, reallocation or free on this thread breaks N1: inside a [`RealtimeScope`] and not panicking.
/// A panicking thread's call is already lost (it plays silence and is reported); its panic machinery allocates (a
/// formatted message, the payload's box) before any hook can run, so those pass instead of ending the process. The
/// panic count `std::thread::panicking` reads is raised before the message is formatted and lowered once the panic is
/// caught, so the window is exactly the unwind. `--cfg mutant_guard_blocks_panicking` (never in a normal build) checks
/// the scope alone: tests/alloc_guard.rs's formatted-panic test fails.
#[inline]
fn breaks_n1() -> bool {
    in_realtime() && (cfg!(mutant_guard_blocks_panicking) || !std::thread::panicking())
}

/// The guarded allocator: the system allocator plus the realtime check (always on where it is installed; install it in
/// debug builds and tests).
pub struct GuardedAlloc;

// SAFETY: every method forwards to System with the same arguments; the extra code allocates nothing.
unsafe impl GlobalAlloc for GuardedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if breaks_n1() {
            violation(b"allocation inside the audio callback");
        }
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: forwarded unchanged; the caller upholds GlobalAlloc::alloc's contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if breaks_n1() {
            violation(b"free inside the audio callback");
        }
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if breaks_n1() {
            violation(b"reallocation inside the audio callback");
        }
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

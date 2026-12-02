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
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

thread_local! {
    static IN_REALTIME: Cell<bool> = const { Cell::new(false) };
    /// This thread has run [`prime_thread`].
    static PRIMED: Cell<bool> = const { Cell::new(false) };
    /// [`leave_realtime_for_unwind`] ran on this thread and the outermost [`RealtimeScope`] has not ended
    /// yet: the thread is still a realtime thread, unwinding.
    static RT_UNWINDING: Cell<bool> = const { Cell::new(false) };
}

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

/// Marks the current thread as running realtime code until dropped (the audio callback wraps its body in one).
pub struct RealtimeScope {
    was: bool,
}

impl RealtimeScope {
    /// Enters the scope on this thread (nested scopes restore the outer state on drop).
    pub fn enter() -> RealtimeScope {
        let was = IN_REALTIME.with(|f| f.replace(true));
        RealtimeScope { was }
    }
}

impl Drop for RealtimeScope {
    fn drop(&mut self) {
        IN_REALTIME.with(|f| f.set(self.was));
        if !self.was {
            // The outermost scope ended: an unwind out of it (if any) has left the realtime code.
            let _ = RT_UNWINDING.try_with(|f| f.set(false));
        }
    }
}

/// Touches every thread-local the realtime path reads ([`RealtimeScope`]'s flag, this marker) on the calling thread,
/// outside any realtime scope. On a thread the process did not create (the HAL's IO thread), the first touch of a
/// thread-local is dyld's TLV bootstrap, which allocates with the system `malloc`; a priming call takes it, so the
/// callback window itself never does. Idempotent.
pub fn prime_thread() {
    let _ = IN_REALTIME.try_with(|f| f.get());
    let _ = RT_UNWINDING.try_with(|f| f.get());
    let _ = PRIMED.try_with(|p| p.set(true));
}

/// Whether [`prime_thread`] has run on this thread. Its first call on a new thread is itself the TLV touch, so call it
/// only outside the realtime scope (the IOProc checks it before it enters the scope).
pub fn thread_primed() -> bool {
    PRIMED.try_with(|p| p.get()).unwrap_or(false)
}

/// Whether this thread is inside a [`RealtimeScope`] now (false during thread teardown).
pub fn in_realtime() -> bool {
    IN_REALTIME.try_with(|f| f.get()).unwrap_or(false)
}

/// Whether this thread is running realtime code: inside a [`RealtimeScope`] ([`in_realtime`]), or
/// unwinding out of one after the crash log's hook called [`leave_realtime_for_unwind`] (which clears
/// [`in_realtime`] so the unwind's own allocations pass N1's guard, but leaves the thread a realtime thread until the
/// outermost scope ends). The arena's handles read it in `Drop`: on such a thread a block goes to the orphan ring,
/// never to the free list (`crate::arena`).
pub fn on_realtime_thread() -> bool {
    in_realtime() || RT_UNWINDING.try_with(|f| f.get()).unwrap_or(false)
}

/// Ends this thread's realtime scope for the
/// rest of an unwind: the crash log's panic hook calls it on a realtime thread (after its one `write(2)` and its count)
/// and returns, so the unwind's own allocations (the payload's box) reach the callback boundary's `catch_unwind` (the
/// HAL trampoline, the dummy device) instead of N1's abort. The block then plays silence. The enclosing
/// [`RealtimeScope`]'s drop restores the flag it found, as always.
pub fn leave_realtime_for_unwind() {
    let _ = IN_REALTIME.try_with(|f| {
        if f.replace(false) {
            let _ = RT_UNWINDING.try_with(|u| u.set(true));
        }
    });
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

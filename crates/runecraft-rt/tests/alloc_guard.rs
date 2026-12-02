//! N1: an allocation inside a RealtimeScope is caught and reported (the guard's message, then the process ends);
//! outside, allocation is untouched. The violation is observed from a child process (this test binary re-run with a
//! marker in the environment). This binary is built with runecraft-rt's `lab-death` feature (its dev-dependency), so the
//! child ends with `_exit(N1_VIOLATION_EXIT)` after the message rather than `abort()`: no crash report in the user's
//! DiagnosticReports, and the exit code names the guard as the killer (a release or `cargo build` keeps the abort).

use std::process::Command;

use runecraft_rt::alloc_guard::{
    GuardedAlloc, LAB_DEATH, N1_VIOLATION_EXIT, RealtimeScope, allocation_count,
};

#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

// This binary must build runecraft-rt with `lab-death` (its dev-dependency), else the control aborts and writes a crash
// report: checked at compile time.
const _: () = assert!(
    LAB_DEATH,
    "runecraft-rt's tests need its `lab-death` feature"
);

const CHILD: &str = "RUNECRAFT_RT_ALLOC_GUARD_CHILD";

#[test]
fn allocating_in_the_callback_is_caught_and_reported() {
    if std::env::var(CHILD).as_deref() == Ok("alloc") {
        let _rt = RealtimeScope::enter();
        let v: Vec<u8> = Vec::with_capacity(16); // the guard ends the process here
        std::hint::black_box(v);
        std::process::exit(0); // unreachable when the guard works
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "allocating_in_the_callback_is_caught_and_reported",
            "--nocapture",
        ])
        .env(CHILD, "alloc")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(N1_VIOLATION_EXIT),
        "the child must end with the guard's exit code: {:?}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("N1 violated: allocation inside the audio callback"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A panic with a formatted message inside the scope: its machinery allocates (the message, the payload's box) while the
/// thread is panicking, before any hook can run, and those pass; the panic is caught and the process lives on. Once it
/// is caught the window is closed: the next allocation in the same scope is caught as before.
#[test]
fn a_formatted_panic_in_the_callback_unwinds_and_the_window_closes_after_it() {
    match std::env::var(CHILD).as_deref() {
        Ok("panic") => {
            let n = std::hint::black_box(7u32);
            let r = std::panic::catch_unwind(|| {
                let _rt = RealtimeScope::enter();
                panic!("a formatted panic: {n}");
            });
            assert!(r.is_err());
            std::process::exit(0);
        }
        Ok("after") => {
            let _rt = RealtimeScope::enter();
            let n = std::hint::black_box(7u32);
            let r = std::panic::catch_unwind(|| panic!("a formatted panic: {n}"));
            std::mem::forget(r); // its box is not freed inside the scope
            let v: Vec<u8> = Vec::with_capacity(16); // not panicking any more: the guard ends the process here
            std::hint::black_box(v);
            std::process::exit(0);
        }
        _ => {}
    }
    let run = |mode: &str| {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_formatted_panic_in_the_callback_unwinds_and_the_window_closes_after_it",
                "--nocapture",
            ])
            .env(CHILD, mode)
            .output()
            .unwrap()
    };
    let out = run("panic");
    assert_eq!(
        out.status.code(),
        Some(0),
        "the panicking thread's allocations pass: {:?}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("a formatted panic: 7"));
    let out = run("after");
    assert_eq!(
        out.status.code(),
        Some(N1_VIOLATION_EXIT),
        "after the panic is caught the guard is back: {:?}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("N1 violated: allocation inside the audio callback")
    );
}

#[test]
fn no_allocation_inside_the_scope_is_fine_and_outside_is_counted() {
    let before = allocation_count();
    {
        let _rt = RealtimeScope::enter();
        let mut acc = 0u64;
        for i in 0..1000u64 {
            acc = acc.wrapping_add(i * i); // arithmetic only: the realtime path's shape
        }
        std::hint::black_box(acc);
    }
    let v = vec![1u8; 32];
    std::hint::black_box(v);
    assert!(allocation_count() > before);
}

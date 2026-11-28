//! `safe_eprintln!`'s formatting and buffering allocate nothing: `runecraft_rt::stderr::write_to` into a fixed
//! slice, inside a `RealtimeScope` under the guarded allocator (an allocation there ends the process with
//! `N1_VIOLATION_EXIT`, `tests/alloc_guard.rs`). Run in a child (this binary re-run with a marker), so the other tests'
//! threads cannot disturb it. (The macros themselves are still not for the callback: the stream's lock and the write
//! are an OS lock and a syscall; see `src/stderr.rs`.)

use std::io::Cursor;
use std::process::Command;

use runecraft_rt::alloc_guard::{GuardedAlloc, LAB_DEATH, N1_VIOLATION_EXIT, RealtimeScope};

#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

const _: () = assert!(
    LAB_DEATH,
    "runecraft-rt's tests need its `lab-death` feature"
);

const CHILD: &str = "RUNECRAFT_RT_STDERR_LINE_CHILD";

fn child(mode: &str) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "formatting_a_line_allocates_nothing",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, mode)
        .output()
        .unwrap()
}

#[test]
fn formatting_a_line_allocates_nothing() {
    match std::env::var(CHILD).as_deref() {
        Ok("format") => {
            let mut buf = [0u8; 4 * runecraft_rt::stderr::LINE_BUFFER];
            let long = "z".repeat(3 * runecraft_rt::stderr::LINE_BUFFER); // built before the scope
            let written = {
                let _rt = RealtimeScope::enter();
                let mut c = Cursor::new(&mut buf[..]);
                runecraft_rt::stderr::write_to(
                    &mut c,
                    format_args!(
                        "engine: {} {:?} {:.3} {}",
                        42u64,
                        "q",
                        1.5f32,
                        long.as_str()
                    ),
                    true,
                );
                c.position() as usize
            };
            let want = format!("engine: 42 \"q\" 1.500 {long}\n");
            assert_eq!(&buf[..written], want.as_bytes());
            std::process::exit(0);
        }
        Ok("control") => {
            let _rt = RealtimeScope::enter();
            let v: Vec<u8> = Vec::with_capacity(8); // the guard ends the process here
            std::hint::black_box(v);
            std::process::exit(0);
        }
        _ => {}
    }
    let ok = child("format");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "the formatting allocated or failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    // The positive control: the same child, allocating in the scope, is caught (so the pass above is not vacuous).
    let bad = child("control");
    assert_eq!(bad.status.code(), Some(N1_VIOLATION_EXIT));
}

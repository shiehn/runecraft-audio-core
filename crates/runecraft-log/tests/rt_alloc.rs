//! The realtime log path allocates, frees, locks and syscalls nothing. One test in this binary, so no
//! other test thread allocates while it runs; the guarded allocator aborts (`_exit` 113 in this test build) on the
//! first allocation inside the realtime scope, and the count around the scope must not move. Every area is at
//! `trace`, the ring is small, so the full-ring drop path runs thousands of times inside the scope.
//! The mutant `--cfg mutant_rt_log_formats` formats on the realtime thread: this test must fail under it.
use runecraft_log::{Level, rt_pair, uniform};
use runecraft_rt::alloc_guard::{RealtimeScope, allocation_count, prime_thread};
#[path = "common/example_vocab.rs"]
mod example_vocab;
use example_vocab::*;

#[global_allocator]
static ALLOC: runecraft_rt::alloc_guard::GuardedAlloc = runecraft_rt::alloc_guard::GuardedAlloc;

#[test]
fn the_realtime_log_path_never_allocates_at_trace_even_when_full() {
    runecraft_log::set_levels(uniform(Level::Trace), None);
    let (mut log, mut reader) = rt_pair(&EVENTS, "audio", 64);
    prime_thread();
    // The host timebase and the clock are touched once outside the scope (the drainer converts, never the thread).
    let _ = runecraft_rt::clock::host_ticks();
    let before = allocation_count();
    {
        let _rt = RealtimeScope::enter();
        for i in 0..10_000u64 {
            log.event(code::BLOCK, 0, [i, 512, i * 512, 0, 0]);
            log.event(code::ADOPT, 0x1234, [i, i, 0, 0, 0]);
            log.event(code::LATE, 0, [i, 1, 512, i, 0]);
        }
    }
    let after = allocation_count();
    assert_eq!(after, before, "allocations inside the realtime log path");
    assert_eq!(
        log.drops(),
        30_000 - 64,
        "the ring kept the first 64 and counted the rest"
    );
    let mut n = 0;
    reader.drain(|r| {
        assert!(r.seq >= 1);
        n += 1;
    });
    assert_eq!(n, 64);
}

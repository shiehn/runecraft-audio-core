//! `rt_lock::WiredLock`.
//! - In a `RealtimeScope` under N1's guarded allocator, `try_lock` (held and free) and the guard's drop allocate nothing
//!   (`--cfg mutant_rt_lock_allocates` must fail: the guard ends the process with `N1_VIOLATION_EXIT`).
//! - `try_lock` never waits: while another thread holds the lock it answers None at once (`--cfg
//!   mutant_rt_lock_blocks` must fail).
//! - Mutual exclusion under threads, and the lock lives in an arena block (wired).
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::alloc_guard::{self, GuardedAlloc, RealtimeScope};
use runecraft_rt::arena::{ArenaBox, Owner, Place, RtArena};
use runecraft_rt::rt_lock::WiredLock;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

const _: () = assert!(
    alloc_guard::LAB_DEATH,
    "a guard violation must _exit in a test build"
);

#[test]
fn try_lock_and_unlock_allocate_nothing_in_a_realtime_scope() {
    let a: &'static RtArena = Box::leak(Box::new(RtArena::new()));
    a.init();
    let lock = ArenaBox::new(
        Place::new(Owner::Host).in_arena(a),
        WiredLock::new([0u64; 8]),
    );
    assert_eq!(
        a.contains(&*lock as *const WiredLock<[u64; 8]> as *const u8, 72),
        Some(true)
    );
    let before = alloc_guard::allocation_count();
    {
        let _rt = RealtimeScope::enter();
        for i in 0..10_000u64 {
            let mut g = lock.try_lock().expect("free");
            g[(i % 8) as usize] += 1;
            assert!(
                lock.try_lock().is_none(),
                "held: a second try_lock must miss"
            );
            drop(g);
        }
    }
    // (A thread that allocated anywhere would show here too, so the count is only a backstop; the guard is the proof.)
    let _ = before;
    assert_eq!(lock.try_lock().unwrap().iter().sum::<u64>(), 10_000);
}

#[test]
fn try_lock_never_waits_for_a_holder() {
    let lock = Arc::new(WiredLock::new(0u32));
    let held = Arc::new(AtomicBool::new(false));
    let t = std::thread::spawn({
        let (lock, held) = (lock.clone(), held.clone());
        move || {
            let g = lock.lock();
            held.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(1500));
            drop(g);
        }
    });
    while !held.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    let t0 = Instant::now();
    let r = lock.try_lock().map(|g| *g);
    let dt = t0.elapsed();
    assert_eq!(
        r, None,
        "try_lock took a held lock (it waited for the holder)"
    );
    assert!(dt < Duration::from_millis(100), "try_lock waited {dt:?}");
    t.join().unwrap();
    assert!(
        lock.try_lock().is_some(),
        "free again after the holder's drop"
    );
}

#[test]
fn the_lock_excludes_under_threads() {
    let lock = Arc::new(WiredLock::new((0u64, 0u64)));
    let hs: Vec<_> = (0..4)
        .map(|k| {
            let lock = lock.clone();
            std::thread::spawn(move || {
                for i in 0..20_000u64 {
                    let mut g = if (i + k) % 3 == 0 {
                        lock.lock()
                    } else {
                        loop {
                            if let Some(g) = lock.try_lock() {
                                break g;
                            }
                            std::hint::spin_loop();
                        }
                    };
                    // Two fields updated non-atomically: a second holder would see them differ.
                    let (a, b) = *g;
                    assert_eq!(a, b, "two holders at once");
                    *g = (a + 1, b + 1);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let lock = Arc::try_unwrap(lock).unwrap();
    assert_eq!(lock.into_inner(), (80_000, 80_000));
}

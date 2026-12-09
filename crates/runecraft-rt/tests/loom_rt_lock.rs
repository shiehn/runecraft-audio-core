//! a loom model of `rt_lock::WiredLock` (the shipped code, compiled against loom's atomics and cell): two
//! threads, one `try_lock`ing (the realtime side) and one `lock`ing, each incrementing a pair; the pair never tears and
//! the final count is every success. Run: `RUSTFLAGS="--cfg loom" cargo test -p runecraft-rt --test loom_rt_lock --release`.
#![cfg(loom)]

mod both_ways;

use both_ways::model;
use loom::sync::Arc;
use runecraft_rt::rt_lock::WiredLock;

#[test]
fn try_lock_and_lock_exclude_each_other() {
    model("try_lock_and_lock_exclude_each_other", || {
        let lock = Arc::new(WiredLock::new((0u32, 0u32)));
        let l2 = lock.clone();
        let rt = both_ways::spawn(move || {
            let mut n = 0;
            for _ in 0..2 {
                if let Some(mut g) = l2.try_lock() {
                    let (a, b) = *g;
                    assert_eq!(a, b);
                    *g = (a + 1, b + 1);
                    n += 1;
                }
            }
            n
        });
        {
            let mut g = lock.lock();
            let (a, b) = *g;
            assert_eq!(a, b);
            *g = (a + 1, b + 1);
        }
        let n = rt.join().unwrap();
        assert_eq!(*lock.lock(), (n + 1, n + 1));
    });
}

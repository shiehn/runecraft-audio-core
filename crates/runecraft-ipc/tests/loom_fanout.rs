//! The Windows FanOut doorbell's protocol (design v3.1 §5, `bridge/windows.rs`), model-checked with loom.
//!
//! **The form under test** is the crate's, access for access. The ringer: `word.swap(v, AcqRel)`, then `m =
//! mask.fetch_or(0, AcqRel) & owned`, then the event of every bit of `m` (a store-less wake, a ping, is the fan-out
//! alone). A waiter, for one call: drain its own auto-reset event (a stale signal), `mask.fetch_or(bit, AcqRel)`, then
//! `word.fetch_add(0, AcqRel)`: changed is a return; else **one** wait on its event, and a signal is a return (a ring
//! or a ping); then `mask.fetch_and(!bit, AcqRel)`. A caller re-checks its word and calls again (spurious returns are
//! the portable contract's). A ping sent before a waiter's registration is not its wake (as with a unix futex).
//!
//! **The models:**
//! 1. two waiters, two rounds: every ring wakes every waiter registered for it (a waiter that sleeps through its ring
//!    leaves the ringer waiting for its ack forever: a deadlock);
//! 2. a ping that changes no word: two waiters blocked in their wait return.
//!
//! **The negative controls**, each a deadlock loom must find:
//! - `--cfg mutant_fanout_semaphore`: design v3's single semaphore with `n` anonymous permits per ring (model 1);
//! - `--cfg mutant_fanout_check_first`: the word is read before the registration (model 1);
//! - `--cfg mutant_ping_waits`: a signal with the word unchanged waits again, the old loop (model 2).
//!
//! The models are **bounded**, not exhaustive: `preemption_bound = 3` (loom's standard bound for models of this size).
//!
//!   RUSTFLAGS="--cfg loom" cargo test -p runecraft-ipc --release --test loom_fanout -- --test-threads 1
#![cfg(loom)]

mod both_ways;

use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use loom::sync::{Arc, Condvar, Mutex};
use loom::thread;

/// A counting semaphore (the negative control's).
struct Semaphore {
    permits: Mutex<u32>,
    cv: Condvar,
}

impl Semaphore {
    fn release(&self, n: u32) {
        *self.permits.lock().unwrap() += n;
        self.cv.notify_all();
    }
    fn acquire(&self) {
        let mut p = self.permits.lock().unwrap();
        while *p == 0 {
            p = self.cv.wait(p).unwrap();
        }
        *p -= 1;
    }
}

/// An auto-reset event: `set` signals it, `wait` blocks until signalled and resets it, `drain` resets it without
/// blocking (a zero-timeout wait).
struct Event {
    set: Mutex<bool>,
    cv: Condvar,
}

impl Event {
    fn set(&self) {
        *self.set.lock().unwrap() = true;
        self.cv.notify_all();
    }
    fn wait(&self) {
        let mut s = self.set.lock().unwrap();
        while !*s {
            s = self.cv.wait(s).unwrap();
        }
        *s = false;
    }
    fn drain(&self) {
        *self.set.lock().unwrap() = false;
    }
}

const WAITERS: usize = 2;
const SEMAPHORE: bool = cfg!(mutant_fanout_semaphore);
const CHECK_FIRST: bool = cfg!(mutant_fanout_check_first);
const PING_WAITS: bool = cfg!(mutant_ping_waits);

struct Bell {
    word: AtomicU64,
    mask: AtomicU64,
    /// The slots the ringer holds an event for.
    owned: u64,
    count: AtomicU32,
    sem: Semaphore,
    events: [Event; WAITERS],
    acks: Mutex<u32>,
    acked: Condvar,
}

impl Bell {
    fn ring(&self, v: u64) {
        self.word.swap(v, Ordering::AcqRel);
        if SEMAPHORE {
            let n = self.count.fetch_add(0, Ordering::AcqRel);
            if n > 0 {
                self.sem.release(n);
            }
            return;
        }
        self.fan();
    }

    /// The fan-out alone: a ring's second half, and the whole of a store-less wake.
    fn fan(&self) {
        let mut bits = self.mask.fetch_or(0, Ordering::AcqRel) & self.owned;
        while bits != 0 {
            let slot = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            self.events[slot].set();
        }
    }

    /// One call of a waiter's wait; `registered` runs once its bit is in the mask (model 2's handshake).
    fn wait(&self, slot: usize, seen: u64, registered: impl Fn()) {
        let bit = 1u64 << slot;
        if SEMAPHORE {
            self.count.fetch_add(1, Ordering::AcqRel);
            registered();
            if self.word.fetch_add(0, Ordering::AcqRel) == seen {
                self.sem.acquire();
            }
            self.count.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let early = CHECK_FIRST && self.word.fetch_add(0, Ordering::AcqRel) != seen;
        self.events[slot].drain();
        self.mask.fetch_or(bit, Ordering::AcqRel);
        registered();
        let changed = if CHECK_FIRST {
            early
        } else {
            self.word.fetch_add(0, Ordering::AcqRel) != seen
        };
        if !changed {
            self.events[slot].wait();
            if PING_WAITS {
                while self.word.fetch_add(0, Ordering::AcqRel) == seen {
                    self.events[slot].wait();
                }
            }
        }
        self.mask.fetch_and(!bit, Ordering::AcqRel);
    }

    fn ack(&self) {
        *self.acks.lock().unwrap() += 1;
        self.acked.notify_all();
    }

    fn until_acks(&self, n: u32) {
        let mut a = self.acks.lock().unwrap();
        while *a < n {
            a = self.acked.wait(a).unwrap();
        }
    }
}

fn bell() -> Arc<Bell> {
    let ev = || Event {
        set: Mutex::new(false),
        cv: Condvar::new(),
    };
    Arc::new(Bell {
        word: AtomicU64::new(0),
        mask: AtomicU64::new(0),
        owned: (1 << WAITERS) - 1,
        count: AtomicU32::new(0),
        sem: Semaphore {
            permits: Mutex::new(0),
            cv: Condvar::new(),
        },
        events: [ev(), ev()],
        acks: Mutex::new(0),
        acked: Condvar::new(),
    })
}

/// Loom's root closure runs on a small stack that overflows on Windows, so the body runs in a spawned loom thread
/// with 1 MiB, and so do the waiters.
const STACK: usize = 1 << 20;

fn spawn<F: FnOnce() + Send + 'static>(f: F) -> thread::JoinHandle<()> {
    let thread = thread::Builder::new().stack_size(STACK).spawn(f).unwrap();
    both_ways::after_spawn();
    thread
}

/// Model 1: two waiters, two rounds; each waiter's caller re-checks its word and calls again until it moves.
#[test]
fn every_ring_wakes_every_registered_waiter_over_two_rounds() {
    both_ways::bounded(
        "every_ring_wakes_every_registered_waiter_over_two_rounds",
        Some(3),
        || {
            spawn(|| {
                let b = bell();
                let ws: Vec<_> = (0..WAITERS)
                    .map(|slot| {
                        let b = b.clone();
                        spawn(move || {
                            for round in 0..2u64 {
                                while b.word.load(Ordering::Acquire) == round {
                                    b.wait(slot, round, || {});
                                }
                                b.ack();
                            }
                        })
                    })
                    .collect();
                b.ring(1);
                b.until_acks(WAITERS as u32);
                b.ring(2);
                b.until_acks(2 * WAITERS as u32);
                for w in ws {
                    w.join().unwrap();
                }
            })
            .join()
            .unwrap();
        },
    );
}

/// Model 2: a store-less wake returns the waiters already registered: two waiters wait (once each) for a change of a
/// word that never changes; once both are registered the ringer pings once and waits for both to return.
#[test]
fn a_store_less_wake_returns_its_waiters() {
    both_ways::bounded("a_store_less_wake_returns_its_waiters", Some(3), || {
        spawn(|| {
            let b = bell();
            let ready = Arc::new((Mutex::new(0u32), Condvar::new()));
            let ws: Vec<_> = (0..WAITERS)
                .map(|slot| {
                    let (b, ready) = (b.clone(), ready.clone());
                    spawn(move || {
                        b.wait(slot, 0, || {
                            *ready.0.lock().unwrap() += 1;
                            ready.1.notify_all();
                        });
                        b.ack();
                    })
                })
                .collect();
            {
                let mut r = ready.0.lock().unwrap();
                while *r < WAITERS as u32 {
                    r = ready.1.wait(r).unwrap();
                }
            }
            b.fan();
            b.until_acks(WAITERS as u32);
            assert_eq!(b.word.load(Ordering::Relaxed), 0, "no store");
            for w in ws {
                w.join().unwrap();
            }
        })
        .join()
        .unwrap();
    });
}

//! The Linux bodies of the doorbell's waits: a polling stub (a 1 ms cadence) until a futex doorbell replaces it.
//! A Linux futex word is 32 bits and the doorbell's words are 64, so that is a layout change and design-first.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::sync::Waited;

/// The polling cadence.
const POLL: Duration = Duration::from_millis(1);

/// [`super::sync::wait`] on Linux: one poll. A changed word is `Woken`; an unchanged one sleeps one cadence and returns
/// `Woken` too, a spurious return the contract allows (the caller re-checks). It never returns `TimedOut`.
pub(super) fn wait(word: &AtomicU64, expected: u64) -> Waited {
    if word.load(Ordering::Acquire) == expected {
        std::thread::sleep(POLL);
    }
    Waited::Woken
}

/// [`super::sync::wait_timeout`] on Linux: poll every [`POLL`] (or less near the deadline) until the word no longer
/// holds `expected` (`Woken`) or `timeout` has passed (`TimedOut`). Never `TimedOut` before the deadline. A timeout
/// too large for the clock waits until the word changes.
pub(super) fn wait_timeout(word: &AtomicU64, expected: u64, timeout: Duration) -> Waited {
    if cfg!(mutant_poll_timeout_early) {
        // The stub before the fix: one poll, then TimedOut whatever the timeout.
        if word.load(Ordering::Acquire) == expected {
            std::thread::sleep(timeout.min(POLL));
            return Waited::TimedOut;
        }
        return Waited::Woken;
    }
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if word.load(Ordering::Acquire) != expected {
            return Waited::Woken;
        }
        let step = match deadline {
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Waited::TimedOut;
                }
                left.min(POLL)
            }
            None => POLL,
        };
        std::thread::sleep(step);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A wait with no ring lasts its whole timeout, short and long, and is `TimedOut` only then (`--cfg
    /// mutant_poll_timeout_early` fails this: the old stub gave up after 1 ms).
    #[test]
    fn an_unrung_wait_lasts_its_timeout() {
        let w = AtomicU64::new(7);
        for ms in [5u64, 60] {
            let t0 = Instant::now();
            assert_eq!(
                wait_timeout(&w, 7, Duration::from_millis(ms)),
                Waited::TimedOut
            );
            let took = t0.elapsed();
            assert!(
                took >= Duration::from_millis(ms),
                "{ms} ms: returned after {took:?}"
            );
            assert!(
                took < Duration::from_millis(ms + 500),
                "{ms} ms: overslept to {took:?}"
            );
        }
    }

    /// A ring during a long wait is `Woken`, within a few cadences of the ring, never `TimedOut` first.
    #[test]
    fn a_ring_during_a_long_wait_wakes_it_promptly() {
        let w = Arc::new(AtomicU64::new(0));
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            let t0 = Instant::now();
            (wait_timeout(&w2, 0, Duration::from_secs(5)), t0.elapsed())
        });
        std::thread::sleep(Duration::from_millis(80));
        w.fetch_add(1, Ordering::Release);
        let (got, took) = t.join().unwrap();
        assert_eq!(got, Waited::Woken);
        assert!(
            took >= Duration::from_millis(80) && took < Duration::from_millis(600),
            "{took:?}"
        );
    }

    /// A word that already changed is `Woken` at once; a zero timeout on an unchanged word is `TimedOut` at once.
    #[test]
    fn a_changed_word_and_a_zero_timeout_return_at_once() {
        let w = AtomicU64::new(3);
        let t0 = Instant::now();
        assert_eq!(wait_timeout(&w, 2, Duration::from_secs(5)), Waited::Woken);
        assert_eq!(wait_timeout(&w, 3, Duration::ZERO), Waited::TimedOut);
        assert!(t0.elapsed() < Duration::from_millis(100));
    }
}

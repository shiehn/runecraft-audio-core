//! The realtime half. A realtime thread owns one [`RtLog`]: the producer end of a `runecraft_rt::handoff` SPSC ring of
//! fixed 64-byte [`RtRecord`]s. [`RtLog::event`] is one relaxed load of the level word, one `mach_absolute_time` read
//! (a user-space counter on arm64, no syscall), a store into a prefaulted slot and a Release store of the tail: no
//! formatting, no allocation, no lock, no syscall. A full ring counts a drop in an atomic and returns. The drainer
//! (never the realtime thread) reads the ring, looks the `code` up in the vocabulary's event table (the
//! application's rows) and formats the line. The ring's end holds that table (`&'static`, copied on control when the
//! ring is made), so the realtime thread reads no global beyond the level word.

use crate::Event;
#[cfg(test)]
use crate::Level;
use runecraft_rt::handoff::{Consumer, Producer};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, fence};

/// One realtime record: exactly 64 bytes, `Copy`, no pointer; the contract's
/// [`runecraft_contracts::log::RtEvent`] (`code` a row of the event table, `corr` [`crate::corr_hash`] of the id).
pub use runecraft_contracts::log::RtEvent as RtRecord;

pub(crate) struct RtShared {
    pub(crate) drops: AtomicU64,
}

/// The realtime thread's end: owned by that thread, `Send`, never shared.
pub struct RtLog {
    tx: Producer<RtRecord>,
    events: &'static [Event],
    shared: Arc<RtShared>,
    seq: u32,
}

/// The drainer's end of one realtime ring.
pub struct RtReader {
    rx: Consumer<RtRecord>,
    shared: Arc<RtShared>,
    /// The name of the realtime thread that writes this ring (its records' `thread`).
    pub thread: &'static str,
    seen_drops: u64,
}

/// A ring pair of `capacity` records (prefaulted on the calling thread: call it on control, never on the
/// realtime thread). [`RtLog::new`] hands the reader to the installed drainer; tests read it themselves.
pub fn rt_pair(
    events: &'static [Event],
    thread: &'static str,
    capacity: usize,
) -> (RtLog, RtReader) {
    let (tx, rx) = runecraft_rt::handoff::ring::<RtRecord>(capacity);
    let shared = Arc::new(RtShared {
        drops: AtomicU64::new(0),
    });
    (
        RtLog {
            tx,
            events,
            shared: shared.clone(),
            seq: 0,
        },
        RtReader {
            rx,
            shared,
            thread,
            seen_drops: 0,
        },
    )
}

impl RtLog {
    /// A ring of [`crate::RT_RING`] records whose reader goes to the installed drainer; None when no drainer runs
    /// (nothing would read it). Control calls it before the realtime thread starts.
    pub fn new(thread: &'static str) -> Option<RtLog> {
        let v = crate::vocab().filter(|_| crate::installed())?;
        let (log, reader) = rt_pair(v.events, thread, crate::RT_RING);
        crate::drainer::register(reader, thread).then_some(log)
    }

    /// One event, if its area's level is on. Realtime-safe (module docs).
    #[inline]
    pub fn event(&mut self, code: u16, corr: u64, a: [u64; 5]) {
        let Some(ev) = self.events.get(code as usize) else {
            return;
        };
        if !crate::enabled(ev.area, ev.level) {
            return;
        }
        #[cfg(mutant_rt_log_formats)]
        {
            // The mutant: format on the realtime thread (an allocation; tests/rt_alloc.rs must catch it).
            std::hint::black_box(format!("{} {:?}", ev.name, a));
        }
        self.seq = self.seq.wrapping_add(1);
        let r = RtRecord {
            mono: runecraft_rt::clock::host_ticks(),
            code,
            area: ev.area.id(),
            level: ev.level as u8,
            seq: self.seq,
            corr,
            a,
        };
        if self.tx.push(r).is_err() {
            self.shared.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Drops counted so far (a full ring).
    pub fn drops(&self) -> u64 {
        self.shared.drops.load(Ordering::Relaxed)
    }
}

impl RtReader {
    /// The records published when the drain begins (a bounded drain: at most the ring's capacity), oldest first.
    pub fn drain(&mut self, mut f: impl FnMut(&RtRecord)) -> usize {
        let mut n = 0;
        for r in self.rx.drain() {
            f(&r);
            n += 1;
        }
        n
    }

    /// Drops since the last call.
    pub fn new_drops(&mut self) -> u64 {
        let d = self.shared.drops.load(Ordering::Relaxed);
        let new = d.saturating_sub(self.seen_drops);
        self.seen_drops = d;
        new
    }

    /// The realtime end is gone (its thread's context was dropped): the drainer forgets the ring after a last drain.
    pub fn producer_gone(&self) -> bool {
        Arc::strong_count(&self.shared) == 1
    }

    /// A drain that also says whether it was the ring's last: true only when the realtime end was already gone before
    /// the drain began, so the drain saw every record it published. Asking after the drain instead would forget the
    /// records the realtime end published between the two (it can push and drop while the drain runs).
    pub fn drain_last(&mut self, f: impl FnMut(&RtRecord)) -> (usize, bool) {
        let gone = self.producer_gone();
        if gone {
            // Pairs with the release decrement in the realtime end's Arc drop: every push made before that drop is
            // visible to the drain below.
            fence(Ordering::Acquire);
        }
        (self.drain(f), gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::example_vocab::{EVENTS, code};

    #[test]
    fn a_ring_is_last_only_when_its_producer_left_before_the_drain() {
        let _g = crate::TEST_LEVELS.lock().unwrap_or_else(|e| e.into_inner());
        crate::store_levels(crate::uniform(Level::Trace));
        let (log, mut rd) = rt_pair(&EVENTS, "t", 8);
        let mut log = Some(log);
        log.as_mut()
            .unwrap()
            .event(code::RT_TEST, 0, [1, 0, 0, 0, 0]);
        // While this drain runs, the realtime end publishes one more record and leaves.
        let mut seen = Vec::new();
        let (n, last) = rd.drain_last(|r| {
            seen.push(r.a[0]);
            if let Some(mut l) = log.take() {
                l.event(code::RT_TEST, 0, [2, 0, 0, 0, 0]);
            }
        });
        assert!(
            n >= 1 && !last,
            "the producer was still there when the drain began: not the last drain"
        );
        // The next drain is the last one, and it carries the record published during the previous drain.
        let (_, last) = rd.drain_last(|r| seen.push(r.a[0]));
        assert!(last);
        assert_eq!(seen, vec![1, 2]);
    }

    #[test]
    fn a_full_ring_drops_and_counts_and_never_blocks() {
        let _g = crate::TEST_LEVELS.lock().unwrap_or_else(|e| e.into_inner());
        crate::store_levels(crate::uniform(Level::Trace));
        let (mut log, mut rd) = rt_pair(&EVENTS, "t", 8);
        for i in 0..20u64 {
            log.event(code::RT_TEST, 0, [i, 0, 0, 0, 0]);
        }
        assert_eq!(log.drops(), 12);
        let mut got = Vec::new();
        rd.drain(|r| got.push(r.a[0]));
        assert_eq!(got, (0..8).collect::<Vec<_>>());
        assert_eq!(rd.new_drops(), 12);
        assert_eq!(rd.new_drops(), 0);
        assert!(!rd.producer_gone());
        drop(log);
        assert!(rd.producer_gone());
        crate::store_levels(crate::DEFAULT_LEVELS);
    }

    #[test]
    fn an_off_area_pushes_nothing_and_every_code_has_a_row() {
        let _g = crate::TEST_LEVELS.lock().unwrap_or_else(|e| e.into_inner());
        crate::store_levels(crate::uniform(Level::Off));
        let (mut log, mut rd) = rt_pair(&EVENTS, "t", 8);
        log.event(code::ADOPT, 0, [0; 5]);
        log.event(999, 0, [0; 5]);
        assert_eq!(rd.drain(|_| {}), 0);
        for (i, e) in EVENTS.iter().enumerate() {
            assert!(e.fields.len() <= 5, "{}", e.name);
            assert!(!e.name.is_empty(), "row {i}");
        }
        assert_eq!(EVENTS.len(), code::LAST as usize + 1);
        assert_eq!(EVENTS[code::CHAIN_BLOCK as usize].name, "chain.block");
        assert_eq!(EVENTS[code::CHAIN_SLOW as usize].name, "chain.slow");
        assert_eq!(EVENTS[code::CHAIN_SLOW as usize].fields[0], "chain");
        assert_eq!(EVENTS[code::LATE as usize].level, Level::Info);
        crate::store_levels(crate::DEFAULT_LEVELS);
    }
}

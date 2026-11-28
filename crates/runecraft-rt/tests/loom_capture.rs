//! The capture handoff (the req/ack pair, "both rings or neither"): loom models of
//! `runecraft_rt::handoff`'s capture rings and take-epoch words, run as
//! `RUSTFLAGS="--cfg loom" cargo test -p runecraft-rt --release --test loom_capture -- --nocapture --test-threads 1`.
//! loom 0.7 at its defaults (no preemption bound): every interleaving and every Acquire/Release outcome is explored;
//! each model prints its iteration count. Every frame slot is a loom cell, so a read racing a write is a causality
//! violation.
//!
//! - a block is its stamp and exactly its frames: a consumer running beside the producer that pops a stamp always
//!   finds that stamp's frames, with the values written, through a ring that wraps;
//! - the take epoch: control starts a take (odd), stops it (even) and parks until the IOProc acknowledges the stop or
//!   a later epoch (or the IO thread has ended: the device stopped). Everything of the take is then published, and no
//!   block of the take can follow; also with a new take started at once after the stop, before any block (the
//!   stop completes on the start's ack). The IO side is the shipped `CaptureProducer::cycle` (S6);
//! - two mutants as `should_panic` models: the stamp pushed before the frames are published, and the ack stored
//!   `Relaxed`. loom must find both.
#![cfg(loom)]

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use runecraft_rt::handoff::{BlockStamp, capture_rings};

fn model(name: &str, f: impl Fn() + Sync + Send + 'static) {
    use std::sync::atomic::AtomicUsize as StdCount;
    let count = std::sync::Arc::new(StdCount::new(0));
    let c = count.clone();
    loom::model(move || {
        c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        f();
    });
    println!(
        "loom {name}: {} iterations",
        count.load(std::sync::atomic::Ordering::Relaxed)
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum V {
    Shipped,
    StampFirst,
    AckRelaxed,
}

/// Producer: three one-frame blocks of take 1 through a two-frame ring; the consumer beside it pops what it finds.
fn frames_model(v: V) {
    let (mut p, mut c, sh) = capture_rings(2, 1, 2).unwrap();
    sh.request_epoch(1);
    let producer = loom::thread::spawn(move || {
        let mut sent = 0u64;
        for _ in 0..4 {
            if sent == 3 {
                break;
            }
            let mut cyc = p.cycle();
            let e = cyc.epoch();
            match cyc.begin(1) {
                Some(mut w) => {
                    w.write(&[sent as f32 + 1.0]);
                    let s = BlockStamp {
                        take_epoch: e,
                        sample_time: sent,
                        ..BlockStamp::default()
                    };
                    if v == V::StampFirst {
                        w.commit_stamp_first_mutant(s);
                    } else {
                        w.commit(s);
                    }
                    sent += 1;
                }
                None => loom::thread::yield_now(),
            }
            drop(cyc); // the block's ack
        }
        sent
    });
    let mut got = 0u64;
    for _ in 0..4 {
        match c.pop_stamp() {
            Some(s) => {
                assert_eq!(s.frames, 1);
                assert_eq!(s.sample_time, got, "stamps in order, exactly once");
                let mut x = [0f32; 1];
                assert_eq!(c.read(&mut x), 1, "a popped stamp's frames are published");
                assert_eq!(x[0], got as f32 + 1.0, "the frame written for that stamp");
                got += 1;
            }
            None => loom::thread::yield_now(),
        }
    }
    let sent = producer.join().unwrap();
    while let Some(s) = c.pop_stamp() {
        assert_eq!(s.sample_time, got);
        let mut x = [0f32; 1];
        assert_eq!(c.read(&mut x), 1);
        assert_eq!(x[0], got as f32 + 1.0);
        got += 1;
    }
    assert_eq!(got, sent);
}

/// Control starts take 1, stops it (epoch 2) and parks on the ack; the IOProc makes two blocks. With `restart`,
/// control starts take 3 at once after the stop, before any block: the stop completes on an ack of 3.
///
/// NEW-N4: the IO thread records that it ran a block after `req = 3` (`saw3`); then the stop must read as complete,
/// so a regression of `acked_at_least` to `== epoch` fails the restart model instead of falling through `done`.
/// NEW-N5: each capturing block records the take's bounds (`note_bounds`, Relaxed, published by the cycle's ack); after
/// the stop's ack the take's end must equal the end of the last take-1 block popped.
fn epoch_model(v: V, restart: bool) {
    let (mut p, mut c, sh) = capture_rings(4, 1, 4).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let d = done.clone();
    let saw3 = Arc::new(AtomicBool::new(false));
    let s3 = saw3.clone();
    let io = loom::thread::spawn(move || {
        for b in 0..2u64 {
            let mut cyc = p.cycle(); // the epoch, once per block
            let e = cyc.epoch();
            if e & 1 == 1
                && let Some(mut w) = cyc.begin(1)
            {
                w.write(&[b as f32 + 1.0]);
                w.commit(BlockStamp {
                    take_epoch: e,
                    sample_time: b,
                    ..BlockStamp::default()
                });
                cyc.note_bounds((b == 0).then_some(0), b + 1);
            }
            if v == V::AckRelaxed {
                cyc.ack_relaxed_mutant();
            } else {
                drop(cyc);
            }
            if e == 3 {
                s3.store(true, Ordering::Release);
            }
        }
        d.store(true, Ordering::Release);
    });
    sh.request_epoch(1);
    sh.request_epoch(2);
    if restart {
        sh.request_epoch(3);
    }
    // n2: control checks the ack on its tick and parks; it never blocks. The IO thread's end stands for "control has
    // reclaimed the input owner word" (the device stopped), the other way a stop completes.
    let acked = loop {
        if sh.acked_at_least(2) {
            break true;
        }
        if done.load(Ordering::Acquire) {
            break false;
        }
        loom::thread::yield_now();
    };
    let mut at_stop = 0;
    let mut last_end = None;
    while let Some(s) = c.pop_stamp() {
        let mut x = [0f32; 1];
        assert_eq!(c.read(&mut x), 1);
        if s.take_epoch == 1 {
            at_stop += 1;
            last_end = Some(s.sample_time + 1);
        }
    }
    if acked && v == V::Shipped && last_end.is_some() {
        assert_eq!(
            sh.take_end(1),
            last_end,
            "the bounds published with the ack"
        );
    }
    io.join().unwrap();
    let mut after = 0;
    while let Some(s) = c.pop_stamp() {
        let mut x = [0f32; 1];
        assert_eq!(c.read(&mut x), 1);
        if s.take_epoch == 1 {
            after += 1;
        }
    }
    if saw3.load(Ordering::Acquire) {
        assert!(
            sh.acked_at_least(2),
            "a block acknowledged 3: the stop of 2 is complete"
        );
    }
    if acked {
        assert_eq!(
            after, 0,
            "a block of take 1 was published after its stop was acknowledged ({at_stop} seen at the stop)"
        );
    }
}

#[test]
fn a_popped_stamp_always_finds_exactly_its_frames() {
    model("a_popped_stamp_always_finds_exactly_its_frames", || {
        frames_model(V::Shipped)
    });
}

#[test]
fn a_stop_that_saw_its_ack_has_the_whole_take_and_nothing_follows() {
    model(
        "a_stop_that_saw_its_ack_has_the_whole_take_and_nothing_follows",
        || epoch_model(V::Shipped, false),
    );
}

#[test]
fn a_stop_followed_at_once_by_a_start_completes_and_nothing_of_the_old_take_follows() {
    model(
        "a_stop_followed_at_once_by_a_start_completes_and_nothing_of_the_old_take_follows",
        || epoch_model(V::Shipped, true),
    );
}

#[test]
#[should_panic]
fn mutant_the_stamp_pushed_before_the_frames_fails() {
    model("mutant_the_stamp_pushed_before_the_frames_fails", || {
        frames_model(V::StampFirst)
    });
}

#[test]
#[should_panic]
fn mutant_a_relaxed_ack_fails() {
    model("mutant_a_relaxed_ack_fails", || {
        epoch_model(V::AckRelaxed, false)
    });
}

//! A realtime handover: an audio-style thread hands each block's peak to a control thread through the wait-free
//! single-producer, single-consumer ring (`handoff::ring`), never blocking and never allocating on its side; a full
//! ring drops the reading rather than wait. Run it with `cargo run -p runecraft-rt --example meter_ring`.
use runecraft_rt::handoff::ring;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// One block's reading, a plain `Copy` value (nothing to free on either side).
#[derive(Clone, Copy, Debug)]
struct Peak {
    block: u64,
    peak: f32,
}

const BLOCKS: u64 = 2_000;

fn main() {
    // The ring is made on the control side, before the realtime thread starts: its one allocation.
    let (mut tx, mut rx) = ring::<Peak>(256);
    let done = Arc::new(AtomicBool::new(false));
    let producer_done = done.clone();
    let audio = std::thread::spawn(move || {
        let mut buf = [0.0f32; 64];
        let mut dropped = 0u64;
        for block in 0..BLOCKS {
            // "Render" a block: a ramp whose height follows the block number.
            let h = (block % 100) as f32 / 100.0;
            for (i, s) in buf.iter_mut().enumerate() {
                *s = h * i as f32 / 63.0;
            }
            let peak = buf.iter().fold(0.0f32, |m, s| m.max(s.abs()));
            // Wait-free: a full ring gives the value back instead of blocking.
            if tx.push(Peak { block, peak }).is_err() {
                dropped += 1;
            }
            if block % 64 == 0 {
                std::thread::yield_now();
            }
        }
        producer_done.store(true, Ordering::Release);
        dropped
    });
    let (mut got, mut last, mut max) = (0u64, None::<u64>, 0.0f32);
    loop {
        let finished = done.load(Ordering::Acquire);
        while let Some(p) = rx.pop() {
            // Readings arrive in order; a dropped one leaves a gap, never a reorder.
            assert!(
                last.is_none_or(|l| p.block > l),
                "out of order at {}",
                p.block
            );
            last = Some(p.block);
            max = max.max(p.peak);
            got += 1;
        }
        // `finished` was read before this drain, so every reading pushed before it was set has been taken.
        if finished {
            break;
        }
        std::thread::yield_now();
    }
    let dropped = audio.join().expect("the audio thread");
    assert_eq!(
        got + dropped,
        BLOCKS,
        "every block is either received or counted as dropped"
    );
    println!("{got} readings received, {dropped} dropped by a full ring, the loudest {max:.2}");
}

#[test]
fn the_example_runs() {
    main();
}

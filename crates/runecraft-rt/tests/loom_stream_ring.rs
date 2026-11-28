//! Loom models of `runecraft_rt::handoff`'s stream ring, run as
//! `RUSTFLAGS="--cfg loom" cargo test -p runecraft-rt --release --test loom_stream_ring -- --nocapture --test-threads 1`.
//! loom 0.7 at its defaults (no preemption bound): every interleaving and every Acquire/Release outcome is explored;
//! each model prints its iteration count. Every slot is a loom cell, so a frame read racing its write (or a write
//! racing a read) is a causality violation.
//!
//! - frames arrive in order, exactly once, through a ring of 2 frames that wraps, with the consumer keeping time;
//! - a relocation: after the consumer switches epochs it never plays a frame of the old epoch, and the producer
//!   refills the new one from the consumer's position;
//! - a kill from control (a third thread) and the natural end only shorten what plays;
//! - and two mutants as `should_panic` models: the producer publishing `write` with Relaxed, and the consumer storing
//!   `read` before it has copied the frames out. loom must find both races.
#![cfg(loom)]

use runecraft_rt::handoff::stream_ring;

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

#[test]
fn frames_arrive_in_order_exactly_once_through_a_wrapping_ring() {
    model(
        "frames_arrive_in_order_exactly_once_through_a_wrapping_ring",
        || {
            let (mut p, mut c, _ring) = stream_ring(2, 1).unwrap();
            let producer = loom::thread::spawn(move || {
                let mut next = 0u64;
                for _ in 0..4 {
                    if next == 3 {
                        break;
                    }
                    if p.room() > 0 {
                        next += p.push(&[&[next as f32 + 1.0]]) as u64;
                    } else {
                        loom::thread::yield_now();
                    }
                }
                next
            });
            let mut got = Vec::new();
            for _ in 0..3 {
                let n = {
                    let w = c.window();
                    let mut out = [0f32; 2];
                    let n = w.copy(0, 0, &mut out);
                    for (i, v) in out[..n].iter().enumerate() {
                        assert_eq!(
                            *v,
                            (w.read + i as u64) as f32 + 1.0,
                            "a frame of the wrong stream time"
                        );
                    }
                    got.extend_from_slice(&out[..n]);
                    n
                };
                if n > 0 {
                    c.advance(n as u64);
                } else {
                    loom::thread::yield_now();
                }
            }
            let sent = producer.join().unwrap();
            // Drain the rest after the producer is done.
            let w = c.window();
            let mut out = [0f32; 2];
            let n = w.copy(0, 0, &mut out);
            got.extend_from_slice(&out[..n]);
            assert_eq!(got, (0..sent).map(|f| f as f32 + 1.0).collect::<Vec<_>>());
        },
    );
}

#[test]
fn after_a_relocation_no_frame_of_the_old_epoch_plays() {
    model("after_a_relocation_no_frame_of_the_old_epoch_plays", || {
        let (mut p, mut c, _ring) = stream_ring(2, 1).unwrap();
        // Epoch 0's frame f holds 1000 + f, epoch 1's 2000 + f.
        let producer = loom::thread::spawn(move || {
            p.push(&[&[1000.0, 1001.0]]);
            for _ in 0..3 {
                if let Some((tag, first)) = p.follow_epoch() {
                    assert_eq!(tag, 1);
                    let v = [2000.0 + first as f32, 2001.0 + first as f32];
                    p.push(&[&v]);
                    return true;
                }
                loom::thread::yield_now();
            }
            false
        });
        // One block in epoch 0 (one frame if it is there), then the relocation, then a block in epoch 1.
        {
            let w = c.window();
            let mut o = [0f32; 1];
            if w.copy(0, 0, &mut o) == 1 {
                assert_eq!(o[0], 1000.0);
            }
        }
        c.advance(1);
        c.relocate(1);
        let followed = producer.join().unwrap();
        let w = c.window();
        let mut o = [0f32; 2];
        let n = w.copy(0, 0, &mut o);
        for (i, v) in o[..n].iter().enumerate() {
            assert_eq!(*v, 2001.0 + i as f32, "epoch 1 from frame 1, never epoch 0");
        }
        if followed {
            assert_eq!(
                n, 2,
                "epoch 1 refilled from the consumer's read (frame 1): frames 1 and 2"
            );
        }
    });
}

#[test]
fn a_kill_from_control_and_the_end_only_shorten_what_plays() {
    model(
        "a_kill_from_control_and_the_end_only_shorten_what_plays",
        || {
            let (mut p, mut c, ring) = stream_ring(2, 1).unwrap();
            let ctl = {
                let ring = ring.clone();
                loom::thread::spawn(move || ring.kill(1))
            };
            let producer = loom::thread::spawn(move || {
                p.set_end(2);
                p.push(&[&[1.0, 2.0]]);
            });
            let mut played = 0u64;
            for _ in 0..2 {
                let w = c.window();
                let k = w.kill;
                let n = w.playable();
                if k != u64::MAX {
                    // A kill behind the read position (the consumer got there first) leaves nothing to play.
                    assert!(n <= k.saturating_sub(w.read), "nothing at or past the kill");
                }
                assert!(w.read + n <= 2, "nothing past the end");
                let mut o = [0f32; 2];
                let got = w.copy(0, 0, &mut o[..n as usize]);
                assert_eq!(got as u64, n);
                for (i, v) in o[..got].iter().enumerate() {
                    assert_eq!(*v, (w.read + i as u64) as f32 + 1.0);
                }
                played += n;
                c.advance(n.max(1));
            }
            ctl.join().unwrap();
            producer.join().unwrap();
            assert!(played <= 2);
            assert_eq!(ring.killed_at(), Some(1));
        },
    );
}

#[test]
#[should_panic(expected = "Causality violation")]
fn mutant_relaxed_publish_is_a_race() {
    model("mutant_relaxed_publish_is_a_race", || {
        let (mut p, c, _ring) = stream_ring(1, 1).unwrap();
        let producer = loom::thread::spawn(move || {
            p.push_relaxed_mutant(&[&[7.0]]);
        });
        let w = c.window();
        let mut o = [0f32; 1];
        w.copy(0, 0, &mut o);
        producer.join().unwrap();
    });
}

#[test]
#[should_panic(expected = "Causality violation")]
fn mutant_read_released_before_the_copy_is_a_race() {
    model("mutant_read_released_before_the_copy_is_a_race", || {
        let (mut p, mut c, _ring) = stream_ring(1, 1).unwrap();
        p.push(&[&[1.0]]);
        let producer = loom::thread::spawn(move || {
            for _ in 0..2 {
                if p.room() > 0 {
                    p.push(&[&[2.0]]);
                    return;
                }
                loom::thread::yield_now();
            }
        });
        let mut o = [0f32; 1];
        c.read_after_release_mutant(&mut o);
        producer.join().unwrap();
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Plan-addressed rings. Frame f's sample is f itself (a plan-addressed ring holds plan position
// f's sample at frame f in every epoch), so every model asserts "each frame read equals its frame number".
// ---------------------------------------------------------------------------------------------------------------------

/// Push frames from the producer's write position, each valued at its own frame.
fn push_own(p: &mut runecraft_rt::handoff::StreamProducer, n: usize) -> usize {
    let w = p.write_frame();
    let v: Vec<f32> = (0..n as u64).map(|i| (w + i) as f32).collect();
    p.push(&[&v])
}

fn assert_own(c: &runecraft_rt::handoff::StreamConsumer, want: usize) -> usize {
    let w = c.window();
    let mut o = [0f32; 2];
    let n = w.copy(0, 0, &mut o[..want]);
    for (i, v) in o[..n].iter().enumerate() {
        assert_eq!(
            *v,
            (w.read + i as u64) as f32,
            "a slot that does not hold its own frame"
        );
    }
    n
}

#[test]
fn a_plan_addressed_seek_backward_reads_only_its_own_frames() {
    model(
        "a_plan_addressed_seek_backward_reads_only_its_own_frames",
        || {
            let (mut p, mut c, _ring) = runecraft_rt::handoff::stream_ring_at(2, 1, 10).unwrap();
            let producer = loom::thread::spawn(move || {
                for _ in 0..2 {
                    p.follow_epoch();
                    push_own(&mut p, 1);
                }
            });
            let n = assert_own(&c, 1);
            c.advance(n as u64);
            // Backward past the run (a new epoch): only its own frames, whenever the producer follows.
            assert!(c.seek(4), "the opening epoch is acknowledged");
            assert_own(&c, 2);
            producer.join().unwrap();
            assert_own(&c, 2);
        },
    );
}

#[test]
fn one_seek_in_flight_a_new_tag_only_after_the_producer_followed() {
    model(
        "one_seek_in_flight_a_new_tag_only_after_the_producer_followed",
        || {
            let (mut p, mut c, ring) = runecraft_rt::handoff::stream_ring_at(2, 1, 0).unwrap();
            let producer = loom::thread::spawn(move || {
                for _ in 0..2 {
                    if p.follow_epoch().is_some() {
                        return;
                    }
                    loom::thread::yield_now();
                }
            });
            assert!(c.seek(8), "the opening epoch is acknowledged");
            for target in [16u64, 24] {
                // Independent of `seek_acknowledged` (which the mutant `mutant_seek_unacked` forces true): a seek
                // succeeds only while the producer is on the consumer's tag, so after it the producer's run is that
                // tag or the new one, never an older one (two tags live at most).
                let before = c.epoch_tag();
                if c.seek(target) {
                    let run = ring.producer_run().0;
                    assert!(
                        run == before || run == c.epoch_tag(),
                        "a second seek issued before the producer followed the first"
                    );
                }
            }
            producer.join().unwrap();
        },
    );
}

#[test]
fn a_colliding_tag_at_another_lap_reads_nothing_but_its_own_frames() {
    model(
        "a_colliding_tag_at_another_lap_reads_nothing_but_its_own_frames",
        || {
            // A run of tag 0 writes frames 0..4 through a 2-frame ring: slots 0 and 1 end holding frames 2 and 3.
            let (mut p, mut c, _ring) = runecraft_rt::handoff::stream_ring_at(2, 1, 0).unwrap();
            let producer = loom::thread::spawn(move || {
                let mut sent = 0;
                for _ in 0..6 {
                    if sent == 4 {
                        break;
                    }
                    if p.room() > 0 {
                        sent += push_own(&mut p, 2);
                    } else {
                        loom::thread::yield_now();
                    }
                }
                sent
            });
            let mut read = 0;
            for _ in 0..6 {
                if read == 4 {
                    break;
                }
                let n = assert_own(&c, 2);
                if n > 0 {
                    c.advance(n as u64);
                    read += n;
                } else {
                    loom::thread::yield_now();
                }
            }
            let sent = producer.join().unwrap();
            if sent < 4 {
                return;
            }
            // The test seam forces the stale run's own tag (0) at a different lap: below write - cap nothing is
            // admitted; at and inside [write - cap, write) only slots holding their own frames.
            c.seek_forced_for_tests(0, 0);
            assert_eq!(
                c.window().avail,
                0,
                "a frame two laps behind write was admitted"
            );
            c.seek_forced_for_tests(0, 1);
            assert_eq!(
                c.window().avail,
                0,
                "a frame a lap behind write was admitted"
            );
            c.seek_forced_for_tests(0, 2);
            assert_eq!(assert_own(&c, 2), 2);
            c.seek_forced_for_tests(0, 3);
            assert_eq!(assert_own(&c, 2), 1);
        },
    );
}

#[test]
fn one_epoch_writer_through_the_context_hand_off() {
    model("one_epoch_writer_through_the_context_hand_off", || {
        use runecraft_rt::handoff::Exclusive;
        let (mut p, c, _ring) = runecraft_rt::handoff::stream_ring_at(2, 1, 0).unwrap();
        let ctx = Exclusive::new_shared(c);
        let producer = loom::thread::spawn(move || {
            for _ in 0..2 {
                if p.follow_epoch().is_some() {
                    push_own(&mut p, 2);
                    return;
                }
                loom::thread::yield_now();
            }
        });
        // The callback seeks inside a cycle; control, once it holds the context, seeks again: the second owner must see
        // the first's consumer state (its tag and read), through the owner word's Acquire/Release.
        let cb = {
            let ctx = ctx.clone();
            loom::thread::spawn(move || {
                if let Ok(mut g) = ctx.enter() {
                    g.with(|c| {
                        c.seek(6);
                    });
                }
            })
        };
        if let Some(mut g) = Exclusive::claim(&ctx) {
            g.with(|c| {
                let before = c.epoch_tag();
                if c.seek(12) {
                    assert_eq!(c.read_frame(), 12);
                    assert_eq!(c.epoch_tag(), before.wrapping_add(1));
                }
                assert_own(c, 2);
            });
        }
        cb.join().unwrap();
        producer.join().unwrap();
    });
}

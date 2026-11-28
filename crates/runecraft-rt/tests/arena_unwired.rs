//! The unwired fallback: under a 0 memlock limit the arena's chunks, its large regions and its
//! orphan ring are unwired, usable, prefaulted and counted (never a refusal); `retry_unwired()` wires them once the
//! limit is raised. One `#[test]`: the memlock limit and the fault counter are process-wide.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::arena::{ArenaArc, ArenaBox, ArenaSlice, CHUNK_BYTES, Owner, Place, RtArena};
use runecraft_rt::os;

#[inline(never)]
fn pass(large: &mut [f32], small: &[ArenaSlice<f32>]) -> f64 {
    for x in large.iter_mut() {
        *x += 0.25;
    }
    let mut sum = 0.0f64;
    for s in small {
        sum += s[0] as f64 + s[255] as f64;
    }
    sum
}

#[test]
fn under_a_zero_memlock_limit_the_arena_is_unwired_counted_usable_and_rewired_later() {
    // every code page of the binary mapped first, so a window counts data faults only, whatever the link layout
    // (as the prefault-sites tests do).
    let _ = runecraft_rt::os::touch_image_text();
    let before = os::memlock_limit().expect("getrlimit");
    assert!(os::set_memlock_soft_limit(0), "lower RLIMIT_MEMLOCK");
    assert_eq!(os::memlock_limit().map(|l| l.soft), Some(0));

    let a: &'static RtArena = Box::leak(Box::new(RtArena::new()));
    a.init();
    let p = Place::new(Owner::Control).in_arena(a);
    let small: Vec<ArenaSlice<f32>> = (0..300)
        .map(|i| ArenaSlice::filled(p, 256, i as f32))
        .collect();
    let boxed = ArenaBox::new(p.line_aligned(), [7u64; 4]);
    let shared = ArenaArc::<[u32]>::from_fn(p, 100, |i| i as u32);
    let mut large = ArenaSlice::<f32>::filled(p, 1 << 20, 0.25);

    let s = a.stats();
    assert!(
        !s.orphan_ring_wired,
        "the orphan ring wired under a 0 limit: {s:?}"
    );
    assert_eq!(s.wired_bytes, 0, "{s:?}");
    assert!(s.chunks >= 2 && s.large_blocks == 1, "{s:?}");
    assert_eq!(
        s.lock_refused,
        s.chunks as u64 + 1,
        "every chunk and the large region counted as refused: {s:?}"
    );
    assert_eq!(
        s.unwired_bytes, s.live_bytes,
        "every live byte is on an unwired chunk: {s:?}"
    );
    assert_eq!(s.over_cap, 0, "{s:?}");
    assert_eq!(s.unwired_regions, s.chunks + 1, "{s:?}");
    assert!(!large.is_wired());
    assert_eq!(
        a.contains(large.as_ptr().cast(), large.len() * 4),
        Some(false)
    );
    assert_eq!(a.contains(small[0].as_ptr().cast(), 1024), Some(false));

    // Usable, and resident: they were prefaulted, so a pass over every page faults nothing. The pass's code is run
    // once first over a small heap copy, so a first execution of its text page is not counted as the arena's fault.
    let mut warm = vec![0.0f32; 16];
    let warm_small = vec![ArenaSlice::filled(
        Place::new(Owner::Render).in_arena(a),
        256,
        0.0f32,
    )];
    let _ = pass(&mut warm, &warm_small);
    let f0 = os::minor_faults();
    let sum = pass(&mut large, &small);
    let f = os::minor_faults() - f0;
    assert_eq!(f, 0, "a pass over the unwired (prefaulted) blocks faulted");
    assert!(large.iter().all(|&x| x == 0.5));
    assert_eq!(sum, 2.0 * (0..300).map(|i| i as f64).sum::<f64>());
    assert_eq!(boxed[3], 7);
    assert_eq!(shared[99], 99);

    // Still refused while the limit is 0: nothing wires, nothing breaks.
    assert_eq!(a.retry_unwired(), 0);

    // The limit raised: the retry wires every chunk, the large region and the ring.
    assert!(
        os::raise_memlock_soft_limit().is_some_and(|r| r.refused.is_none()),
        "raise RLIMIT_MEMLOCK"
    );
    assert_eq!(
        os::memlock_limit(),
        Some(before),
        "the soft limit is back at the hard one"
    );
    let s0 = a.stats();
    let n = a.retry_unwired();
    let s = a.stats();
    assert_eq!(
        n,
        s0.chunks as usize + 1 + 1,
        "chunks + the large region + the ring: {s:?}"
    );
    assert!(s.orphan_ring_wired, "{s:?}");
    assert_eq!(s.unwired_regions, 0, "{s:?}");
    assert!(large.is_wired() && small[0].is_wired());
    assert_eq!(s.unwired_bytes, 0, "the gauge recovers: {s:?}");
    assert_eq!(s.wired_bytes, s.mapped_bytes, "{s:?}");
    assert_eq!(
        a.contains(large.as_ptr().cast(), large.len() * 4),
        Some(true)
    );
    assert_eq!(a.contains(small[299].as_ptr().cast(), 1024), Some(true));
    assert_eq!(s.lock_refused, s0.lock_refused, "the events stay counted");

    // New chunks wire again.
    let more: Vec<ArenaSlice<u8>> = (0..(2 * CHUNK_BYTES / 4096))
        .map(|_| ArenaSlice::filled(p, 4096, 1))
        .collect();
    let s = a.stats();
    assert_eq!(s.unwired_bytes, 0, "{s:?}");
    assert!(
        more.iter()
            .all(|m| a.contains(m.as_ptr(), 4096) == Some(true))
    );
}

//! An unwired chunk is prefaulted whole when it is mapped, not only where a block is written. Every arena constructor
//! writes its own elements, so a pass over live blocks cannot tell a prefaulted chunk from one faulted by those
//! writes; this test instead writes new blocks into the part of an unwired chunk no block has touched yet, which
//! faults nothing only if the chunk was prefaulted. Past the soft cap (here 1 byte) every chunk is unwired, so no
//! memlock limit is changed. `--cfg mutant_no_prefault` must fail it. One `#[test]`: the fault counter is
//! process-wide.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::arena::{ArenaSlice, CHUNK_BYTES, Owner, Place, RtArena};
use runecraft_rt::os;

/// 1 KiB blocks: one chunk holds `CHUNK_BYTES / 1024` of them.
const ELEMS: usize = 256;
const BLOCK_BYTES: usize = ELEMS * 4;

#[test]
fn an_unwired_chunk_is_prefaulted_beyond_the_blocks_written() {
    // every code page of the binary mapped first, so the window counts data faults only.
    let _ = os::touch_image_text();
    let a: &'static RtArena = Box::leak(Box::new(RtArena::with_soft_cap(1)));
    a.init();
    let p = Place::new(Owner::Control).in_arena(a);

    // The constructor's code run once on the heap (a render block), so its first execution is not counted.
    let _warm = ArenaSlice::filled(Place::new(Owner::Render).in_arena(a), ELEMS, 0.0f32);

    // The first block maps the chunk, over the cap: unwired, counted, prefaulted.
    let first = ArenaSlice::filled(p, ELEMS, 1.0f32);
    let s = a.stats();
    assert_eq!(s.chunks, 1, "{s:?}");
    assert_eq!(s.wired_bytes, 0, "{s:?}");
    assert!(s.over_cap >= 1 && s.unwired_regions >= 1, "{s:?}");
    assert!(!first.is_wired());

    // Most of the chunk's other blocks: pages no block has written yet.
    let n = CHUNK_BYTES / BLOCK_BYTES * 3 / 4;
    // Each block's construction alone is counted: the Vec's own first writes into its heap storage are not.
    let mut later: Vec<ArenaSlice<f32>> = Vec::with_capacity(n);
    let mut f = 0;
    for i in 0..n {
        let f0 = os::minor_faults();
        let b = ArenaSlice::filled(p, ELEMS, i as f32);
        f += os::minor_faults() - f0;
        later.push(b);
    }

    let s = a.stats();
    assert_eq!(s.chunks, 1, "the blocks stayed in the one chunk: {s:?}");
    assert_eq!(
        f, 0,
        "writing {n} new blocks into an unwired chunk faulted {f} times: it was not prefaulted"
    );
    assert_eq!(first[ELEMS - 1], 1.0);
    assert!(
        later
            .iter()
            .enumerate()
            .all(|(i, b)| b[0] == i as f32 && b[ELEMS - 1] == i as f32)
    );
}

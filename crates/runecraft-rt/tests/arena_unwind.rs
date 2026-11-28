//! an arena handle dropped on a realtime thread never touches
//! the free list. Two cases, the arena form of a graph's unwind test:
//! - a drop inside a realtime scope (the callback's own `RealtimeScope`);
//! - a panic unwinding through such a scope, with the crash log's realtime hook semantics (it clears the scope flag
//!   for the unwind, `leave_realtime_for_unwind`, so the unwind's own allocations pass N1's guard), over an
//!   `Install`-like value whose cell is arena-backed.
//!
//! Both leave the free list consistent: the block reaches the orphan ring (it is not handed out again before control
//! drains it), and `drain_orphans()` reclaims it. N1's guard is on (the guarded allocator): a free-list operation that
//! freed heap memory on the realtime thread would end the process with `N1_VIOLATION_EXIT`.
//! `--cfg mutant_arena_free_inline` (the `Drop` frees inline) must fail both.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::alloc_guard::{self, GuardedAlloc, RealtimeScope};
use runecraft_rt::arena::{ArenaBox, ArenaSlice, Owner, Place, RtArena};

#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

const _: () = assert!(
    alloc_guard::LAB_DEATH,
    "a guard violation must _exit, not abort, in a test build"
);

fn arena() -> &'static RtArena {
    let a: &'static RtArena = Box::leak(Box::new(RtArena::new()));
    a.init();
    a
}

/// The crash log's realtime branch (`crash_log::install_at`'s hook), without its signal handlers and file: on a
/// realtime thread, end the scope for the unwind and return; elsewhere the default hook.
fn install_realtime_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if alloc_guard::in_realtime() {
                alloc_guard::leave_realtime_for_unwind();
                return;
            }
            previous(info);
        }));
    });
}

/// A state cell like the graph's (`SamplerState`'s voices), arena-backed.
struct CellState {
    voices: ArenaSlice<f32>,
    gain: f32,
}

/// An `Install` in flight: the cell a publish hands the callback.
struct Install {
    slot: u32,
    cell: ArenaBox<CellState>,
}

fn install(a: &'static RtArena, slot: u32) -> Install {
    let p = Place::new(Owner::Control).in_arena(a);
    Install {
        slot,
        cell: ArenaBox::new(
            p,
            CellState {
                voices: ArenaSlice::filled(p, 512, 0.0),
                gain: 1.0,
            },
        ),
    }
}

fn addrs(i: &Install) -> (usize, usize) {
    (
        &*i.cell as *const CellState as usize,
        i.cell.voices.as_ptr() as usize,
    )
}

/// After the realtime drop: both blocks still live and pending in the orphan ring, not on the free list (a fresh
/// allocation of the same classes does not get them); the drain frees them, and then they are reused.
fn check_orphaned_then_reclaimed(a: &'static RtArena, before: u64, cell: usize, voices: usize) {
    let s = a.stats();
    assert_eq!(
        s.orphans_pending, 2,
        "the realtime drop did not reach the orphan ring: {s:?}"
    );
    assert_eq!(
        s.live_blocks, before,
        "the realtime drop changed the free list: {s:?}"
    );
    assert_eq!(s.orphaned, 0, "{s:?}");
    let probe = install(a, 9);
    let (pc, pv) = addrs(&probe);
    assert!(
        pc != cell && pv != voices,
        "an orphaned block was handed out again before the drain"
    );
    drop(probe);
    assert_eq!(a.drain_orphans(), 2);
    let s = a.stats();
    assert_eq!(
        (s.orphans_pending, s.orphans_reclaimed, s.live_blocks),
        (0, 2, before - 2),
        "{s:?}"
    );
    // The free list is consistent: allocations after the drain are disjoint and live.
    let more: Vec<Install> = (0..64).map(|i| install(a, i)).collect();
    let mut r: Vec<(usize, usize)> = more
        .iter()
        .flat_map(|i| {
            let (c, v) = addrs(i);
            [(c, std::mem::size_of::<CellState>()), (v, 512 * 4)]
        })
        .collect();
    r.sort_unstable();
    for w in r.windows(2) {
        assert!(
            w[0].0 + w[0].1 <= w[1].0,
            "overlapping blocks after the drain"
        );
    }
    assert!(
        more.iter()
            .all(|i| i.cell.voices.iter().all(|&x| x == 0.0) && i.cell.gain == 1.0)
    );
    drop(more);
    assert_eq!(a.stats().live_blocks, before - 2);
}

#[test]
fn a_drop_inside_a_realtime_scope_orphans_the_block() {
    let a = arena();
    let keep = install(a, 1); // a neighbour, so the chunks never empty
    let x = install(a, 2);
    let (cell, voices) = addrs(&x);
    let before = a.stats().live_blocks;
    {
        let _rt = RealtimeScope::enter();
        assert_eq!(x.slot, 2);
        drop(x);
    }
    check_orphaned_then_reclaimed(a, before, cell, voices);
    drop(keep);
}

#[test]
fn a_panic_unwinding_through_a_realtime_scope_orphans_the_block() {
    install_realtime_hook();
    let a = arena();
    let keep = install(a, 1);
    let x = install(a, 3);
    let (cell, voices) = addrs(&x);
    let before = a.stats().live_blocks;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _rt = RealtimeScope::enter();
        // The install is a local of the unwound frame (an `Install` in flight in `process_block`).
        let held = x;
        if held.slot == 3 {
            panic!("a node panics over a block holding an install");
        }
        drop(held);
    }));
    assert!(r.is_err(), "the panic did not fire, so this proves nothing");
    assert!(
        !alloc_guard::on_realtime_thread(),
        "the thread is still marked realtime after the scope ended"
    );
    check_orphaned_then_reclaimed(a, before, cell, voices);
    drop(keep);
}

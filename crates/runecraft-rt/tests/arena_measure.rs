//! step 0's measurements (S4), `#[ignore]`d: run by hand in the lab env, never in a gate.
//! - `memlock_and_wire_limits`: `RLIMIT_MEMLOCK`, `vm.user_wire_limit`, `vm.global_user_wire_limit`, RAM and the
//!   arena's default soft cap, as this process reads them (it inherits the shell's limits, as the lab engine does; an
//!   app-spawned core inherits launchd's and Electron's, which only the app can show).
//! - `main_image_mlock`: this test binary's own `__TEXT` / `__DATA_CONST` / `__DATA` (never a live host application's): whether
//!   `mlock` returns 0 on each, and the VM map entries' share mode, wired count and dirtied pages before and after,
//!   to see whether wiring the signed, read-only text keeps it shared and clean.
//!
//! `cargo test -p runecraft-rt --test arena_measure -- --ignored --nocapture --test-threads=1`
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::arena::{ArenaBox, Owner, RtArena};
use runecraft_rt::os;

fn show(v: u64) -> String {
    if v == u64::MAX {
        "unlimited".into()
    } else {
        format!("{v} B ({:.2} GiB)", v as f64 / (1u64 << 30) as f64)
    }
}

#[test]
#[ignore = "a measurement, run by hand"]
fn memlock_and_wire_limits() {
    let m = os::memlock_limit().expect("getrlimit");
    let (user, global) = os::user_wire_limits();
    println!("RLIMIT_MEMLOCK soft {} hard {}", show(m.soft), show(m.hard));
    println!(
        "vm.user_wire_limit {}",
        user.map_or("unreadable".into(), show)
    );
    println!(
        "vm.global_user_wire_limit {}",
        global.map_or("unreadable".into(), show)
    );
    println!(
        "hw.memsize {}",
        os::physical_memory().map_or("unreadable".into(), show)
    );
    let a: &'static RtArena = Box::leak(Box::new(RtArena::new()));
    let _b = ArenaBox::new(
        runecraft_rt::arena::Place::new(Owner::Control).in_arena(a),
        0u64,
    );
    println!("arena soft cap {}", show(a.stats().soft_cap));
}

fn entries(lo: usize, hi: usize) -> Vec<os::VmRegionInfo> {
    let mut out = Vec::new();
    let mut at = lo;
    while at < hi {
        let Some(r) = os::vm_region_info(at) else {
            break;
        };
        if r.start as usize >= hi {
            break;
        }
        at = (r.start + r.size) as usize;
        out.push(r);
    }
    out
}

fn summary(tag: &str, v: &[os::VmRegionInfo]) {
    for r in v {
        println!(
            "  {tag} [{:#x}, +{} KiB) prot {:#x} share_mode {} wired {} resident {} dirtied {} shared_now_private {} swapped {} refs {}",
            r.start,
            r.size / 1024,
            r.protection,
            r.share_mode,
            r.user_wired_count,
            r.pages_resident,
            r.pages_dirtied,
            r.pages_shared_now_private,
            r.pages_swapped_out,
            r.ref_count
        );
    }
}

#[test]
#[ignore = "a measurement, run by hand (on this test binary, never a live core)"]
fn main_image_mlock() {
    let segs = os::image_segments();
    assert!(!segs.is_empty(), "no image segments read");
    let total: usize = segs.iter().map(|s| s.size()).sum();
    println!("main image: {} segments, {} KiB", segs.len(), total / 1024);
    for s in &segs {
        let lo = s.addr();
        let hi = lo + s.size();
        println!("{} [{:#x}, +{} KiB)", s.name(), lo, s.size() / 1024);
        summary("before", &entries(lo, hi));
        let w0 = os::process_memory().map_or(0, |m| m.wired);
        let t = std::time::Instant::now();
        let r = os::lock_image_segment(s);
        let dt = t.elapsed();
        let w1 = os::process_memory().map_or(0, |m| m.wired);
        println!(
            "  mlock -> {:?} in {:.3} ms; process wired {} -> {} KiB",
            r,
            dt.as_secs_f64() * 1e3,
            w0 / 1024,
            w1 / 1024
        );
        summary("after ", &entries(lo, hi));
        if r.is_err() {
            let one = os::image_segment_prefix(s, os::page_size());
            let r1 = os::lock_image_segment(&one);
            println!("  mlock of its first page alone -> {r1:?}");
            if r1.is_ok() {
                let _ = os::unlock_image_segment(&one);
            }
        }
        if r.is_ok() {
            println!("  munlock -> {:?}", os::unlock_image_segment(s));
            summary("unlock", &entries(lo, hi));
        }
    }
}

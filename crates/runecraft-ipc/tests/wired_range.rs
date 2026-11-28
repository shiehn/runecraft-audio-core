//! Memory wired in place.
//! - `os::wire_range`: page-rounded, counted in `wired_range_bytes` and `LockedRegion::live_wired_bytes`, and read
//!   back wired by the VM map (`user_wired_count`); its guard's `Drop` unwires (`--cfg mutant_wired_range_kept`
//!   skips the `munlock`: this test must fail).
//! - `bridge::Mapping::wire` (behind the region views' wiring): idempotent, counted, unwired
//!   before the unmap.
//! - `os::wire_stack_top` on a thread of its own, clamped to the stack; `os::stack_high_water` sees a probe's depth.
//!
//! One `#[test]`: the counters are process-wide.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::os;

fn wired_count(addr: usize) -> u16 {
    os::vm_region_info(addr)
        .filter(|r| (r.start as usize) <= addr)
        .map_or(0, |r| r.user_wired_count)
}

#[inline(never)]
#[cfg(not(target_os = "linux"))]
fn deep(n: usize) -> u64 {
    let mut a = [0u8; 4096];
    a[n % 4096] = n as u8;
    let a = std::hint::black_box(a);
    if n == 0 {
        a[0] as u64
    } else {
        a[1] as u64 + deep(n - 1)
    }
}

#[test]
fn memory_wired_in_place_is_counted_read_back_and_unwired_on_drop() {
    let page = os::page_size();
    let total0 = os::LockedRegion::live_wired_bytes();
    let r0 = os::wired_range_bytes();

    // wire_range on an unwired anonymous region: rounded out to whole pages.
    let region = os::LockedRegion::map(3 * page).unwrap();
    let p = region.as_bytes().as_ptr();
    // SAFETY: inside `region`, which outlives the guard (dropped below, before the region).
    let w = unsafe { os::wire_range(p.wrapping_add(page / 2), page + 1) }
        .expect("mlock (no limit in a test)");
    assert_eq!(
        w.len(),
        2 * page,
        "[page/2, page/2 + page + 1) rounds to two pages"
    );
    assert_eq!(w.start_addr(), p as usize);
    assert_eq!(os::wired_range_bytes(), r0 + 2 * page);
    assert_eq!(
        os::LockedRegion::live_wired_bytes(),
        total0 + 2 * page,
        "the process total includes ranges"
    );
    // The VM map's wired count is read through `os::vm_region_info`, which is macOS's (`None` elsewhere): the
    // read-back runs there; the counters above and below run on every OS.
    let vm_map = cfg!(target_os = "macos");
    if vm_map {
        assert!(
            wired_count(p as usize) >= 1,
            "the VM map does not read the range wired"
        );
    } else {
        eprintln!("wired_range: the VM map read-back is skipped: os::vm_region_info is macOS only");
    }
    drop(w);
    assert_eq!(os::wired_range_bytes(), r0);
    if vm_map {
        assert_eq!(
            wired_count(p as usize),
            0,
            "the guard's drop left the range wired (no munlock)"
        );
    }
    // An empty range: nothing, no syscall.
    // SAFETY: a zero-length range names no memory.
    let e = unsafe { os::wire_range(p, 0) }.unwrap();
    assert!(e.is_empty());
    drop(e);
    drop(region);

    // A shm mapping (the bridge's Region / ChildPage view): idempotent, counted, unwired before the unmap.
    // The mapping rounds its length up to `bridge::PAGE`, which need not be the platform's page (4 KiB on Linux).
    let (m, _fd) = runecraft_ipc::bridge::Mapping::create(5 * page).unwrap();
    let len = (5 * page).div_ceil(runecraft_ipc::bridge::PAGE) * runecraft_ipc::bridge::PAGE;
    assert_eq!(m.wired_bytes(), 0);
    assert_eq!(m.wire().unwrap(), len);
    assert_eq!(m.wire().unwrap(), len, "idempotent");
    assert_eq!(m.wired_bytes(), len);
    assert_eq!(
        os::wired_range_bytes(),
        r0 + len,
        "wired once, counted once"
    );
    drop(m);
    assert_eq!(os::wired_range_bytes(), r0, "the mapping's drop unwired it");

    // The stack: on a thread of its own, the top K wired, clamped to the stack; the high-water mark of a probe.
    // The stack's bounds are read on macOS and Windows; on Linux `stack_bounds` is not implemented yet (see
    // `the_stack_bounds_are_not_yet_read_on_linux`).
    #[cfg(not(target_os = "linux"))]
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            let (top, size) = os::stack_bounds().expect("pthread stack bounds");
            assert!(size >= 1 << 20, "{size}");
            let w = os::wire_stack_top(64 * 1024).expect("mlock of the stack top");
            assert_eq!(w.len(), 64 * 1024);
            assert_eq!(
                w.start_addr() + w.len(),
                top & !(page - 1),
                "the top K, ending at the stack's top"
            );
            assert!(
                wired_count(w.start_addr()) >= 1,
                "the stack top is not read back wired"
            );
            drop(w);
            // Clamped: more than the stack asks for the stack less a page.
            let all = os::wire_stack_top(usize::MAX).expect("mlock of the whole stack");
            assert_eq!(all.len(), (size - page) & !(page - 1));
            assert!(
                all.start_addr() > top - size,
                "the bottom page is never named"
            );
            drop(all);
            let shallow = os::stack_high_water(|| {
                std::hint::black_box(1 + 1);
            })
            .unwrap();
            let deep_w = os::stack_high_water(|| {
                std::hint::black_box(deep(40)); // about 40 x 4 KiB frames
            })
            .unwrap();
            assert!(shallow.used <= shallow.floor + 16 * 1024, "{shallow:?}");
            assert!(
                deep_w.used >= 40 * 4096,
                "the painter missed the probe's frames: {deep_w:?}"
            );
            assert!(deep_w.used < size, "{deep_w:?}");
            eprintln!("stack high water: shallow {shallow:?}, 40 x 4 KiB frames {deep_w:?}");
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(os::wired_range_bytes(), r0, "every stack guard unwired");
}

/// The documented gap: Linux does not read a thread's stack bounds yet, so the stack wiring above is not run there.
/// When the Linux reads land, this test must be updated (it then fails, by design).
#[cfg(target_os = "linux")]
#[test]
fn the_stack_bounds_are_not_yet_read_on_linux() {
    assert_eq!(
        os::stack_bounds(),
        None,
        "Linux reads stack bounds now: update this test and wired_range"
    );
}

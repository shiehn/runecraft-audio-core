#![cfg(windows)]

use runecraft_rt::clock::{host_ticks, host_timebase, ns_to_ticks, ticks_to_ns};

/// The clock moves forward, and a second of its ticks reads as a second.
#[test]
fn the_windows_clock_ticks_forward_and_converts() {
    let (n, d) = host_timebase();
    let t0 = host_ticks();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let t1 = host_ticks();
    assert!(t1 > t0);
    let ns = ticks_to_ns(t1 - t0);
    assert!(
        (15_000_000..2_000_000_000).contains(&ns),
        "{ns} ns for a 20 ms sleep"
    );
    let one_s = 1_000_000_000u64 * u64::from(d) / u64::from(n);
    assert_eq!(ticks_to_ns(one_s), 1_000_000_000);
    assert_eq!(ns_to_ticks(1_000_000_000), one_s);
}

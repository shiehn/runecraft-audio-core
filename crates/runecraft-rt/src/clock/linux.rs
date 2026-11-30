use std::sync::OnceLock;
use std::time::Instant;

#[inline]
pub(super) fn host_ticks() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

#[inline]
pub(super) fn host_timebase() -> (u32, u32) {
    (1, 1)
}

/// `10^9 / freq` as a `(numer, denom)` pair of `u32`s: reduced by their gcd, then (for a frequency above `u32::MAX`,
/// which no shipping counter has) both halved until they fit. (1, 1) for a zero frequency.
pub(in crate::clock) fn qpc_timebase(freq: u64) -> (u32, u32) {
    if freq == 0 {
        return (1, 1);
    }
    let (mut a, mut b) = (1_000_000_000u64, freq);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    let (mut n, mut d) = (1_000_000_000 / a, freq / a);
    while d > u64::from(u32::MAX) || n > u64::from(u32::MAX) {
        n = (n / 2).max(1);
        d = (d / 2).max(1);
    }
    (n as u32, d as u32)
}

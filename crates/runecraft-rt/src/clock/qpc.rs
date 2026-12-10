// The arithmetic is tested on every OS. Windows already compiles it into its clock, so the test reads that copy:
// a file loaded twice as a module is a lint error.
#[cfg(not(windows))]
#[path = "qpc_math.rs"]
mod math;
#[cfg(windows)]
use super::platform::qpc as math;

#[cfg(test)]
mod tests {
    use super::math::qpc_timebase;

    #[test]
    fn the_qpc_timebase_is_reduced_and_fits() {
        assert_eq!(qpc_timebase(10_000_000), (100, 1), "the usual 10 MHz");
        assert_eq!(qpc_timebase(1_000_000_000), (1, 1));
        assert_eq!(qpc_timebase(3_000_000), (1000, 3));
        assert_eq!(qpc_timebase(2_742_188), (250_000_000, 685_547));
        let (n, d) = qpc_timebase(u64::MAX);
        assert!(n >= 1 && d >= 1);
        assert_eq!(qpc_timebase(0), (1, 1));
    }
}

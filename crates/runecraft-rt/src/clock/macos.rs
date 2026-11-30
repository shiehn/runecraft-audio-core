#[repr(C)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

unsafe extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebase) -> libc::c_int;
}

#[inline]
pub(super) fn host_ticks() -> u64 {
    // SAFETY: no preconditions.
    unsafe { mach_absolute_time() }
}

#[inline]
pub(super) fn host_timebase() -> (u32, u32) {
    let mut tb = MachTimebase { numer: 0, denom: 0 };
    // SAFETY: tb is a live out-parameter of the declared layout.
    if unsafe { mach_timebase_info(&mut tb) } == 0 && tb.denom != 0 {
        return (tb.numer, tb.denom);
    }
    (1, 1)
}

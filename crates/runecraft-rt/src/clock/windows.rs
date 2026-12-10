#[path = "qpc_math.rs"]
pub(super) mod qpc;

use qpc::qpc_timebase;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

#[inline]
pub(super) fn host_ticks() -> u64 {
    let mut t = 0i64;
    // SAFETY: t is a live i64 out-parameter of the documented type.
    unsafe { QueryPerformanceCounter(&mut t) };
    t as u64
}

#[inline]
pub(super) fn host_timebase() -> (u32, u32) {
    let mut f = 0i64;
    // SAFETY: f is a live i64 out-parameter of the documented type.
    unsafe { QueryPerformanceFrequency(&mut f) };
    qpc_timebase(f.max(0) as u64)
}

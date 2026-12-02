//! The per-OS bodies of the realtime role grant, chosen once here.

/// Linux: SCHED_FIFO, then RealtimeKit over the system bus, then denied.
#[cfg(target_os = "linux")]
pub(super) mod linux;

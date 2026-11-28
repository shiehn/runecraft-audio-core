//! The Windows bodies of [`super`] (the control channel): **owned by the Windows port**, written after the portable
//! surface it implements. Not built on any target yet (the crate refuses non-unix targets in `lib.rs`).
//!
//! What goes here: the one-instance named pipe with the peer check before the child gets a byte (pid, job, token),
//! byte-mode records carrying up to `MAX_OBJECTS` duplicated handles, overlapped I/O for `ChanTx::send`'s whole-send
//! deadline and `ChanRx::recv`'s `RecvStatus` (every cancel names its OVERLAPPED), and `ChildEnd` as the pipe's name
//! (the child is spawned with no inherited handle). The twin of `channel::unix`'s extension traits is
//! `channel::windows`.

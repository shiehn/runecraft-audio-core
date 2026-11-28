//! The Windows bodies of [`super`] (the spawn, the child and its exit): **owned by the Windows port**, written after
//! the portable surface it implements. Not built on any target yet (the crate refuses non-unix targets in `lib.rs`).
//!
//! What goes here: `spawn_child` / `spawn_group` as `CreateProcessW(SUSPENDED)` with the child's job by
//! `PROC_THREAD_ATTRIBUTE_JOB_LIST`, no inherited handles and the channel's pipe name in argv; `Child { pid, handle,
//! job }` with the same reaped flag under a lock (`kill` = `TerminateJobObject(job, KILLED_EXIT)`, refused once
//! reaped; drop kills and reaps unless reaped); `ChildExit::Killed` for the private `KILLED_EXIT`, `Exception` for an
//! NTSTATUS error code; `ChildIdentity` adding the process handle for the channel's peer check.

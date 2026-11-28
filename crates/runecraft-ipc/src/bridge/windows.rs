//! The Windows bodies of [`super`] (the shared region and the doorbell): **owned by the Windows port**, written after
//! the portable surface it implements. Not built on any target yet (the crate refuses non-unix targets in `lib.rs`).
//!
//! What goes here:
//! - `Mapping`'s body: an unnamed section (`CreateFileMappingW` on the page file), `MapViewOfFile`, the peer's
//!   `VirtualQuery` proof that the region is at least the geometry's length (the `fstat` counterpart), and the
//!   section as the `Transferable` the parent duplicates into the child.
//! - The doorbell's OS half (`os_bell::{Bell, BellRef, WaiterBell}` on unix): `One` an auto-reset event; `FanOut`
//!   one auto-reset event per registered waiter (at most `FAN_SLOTS`) and the registration mask's owner; the ring is
//!   the word's AcqRel `swap`, the mask's `fetch_or(0)` masked by the owned slots, then one `SetEvent` per bit; a
//!   waiter registers its bit, re-checks the word with RMW reads around a wait on its own event for the time left to
//!   its deadline, and clears its bit. `Doorbell::transferables` / `from_transferables` / `endpoint` carry the
//!   events.
//! - The hub set's OS half (`os_bell::HubSetOs`): one section of `[u32 magic 0x4255_4852 "RHUB", u16 version 1,
//!   u16 groups]` then one u64 mask per group (8 + 8 x groups bytes, page-rounded; the creator writes the header, the
//!   peer proves the length with `VirtualQuery` and checks magic, version and groups, each an `InvalidData` naming
//!   which); `HubSet::doorbell(g)` binds group g's FanOut doorbell to its mask, `Doorbell::receive_endpoint` takes
//!   the slot's event from the front of the objects, and `FanOutEndpoint::from_transferables` refuses with
//!   `InvalidInput` ("needs its group's hub: Doorbell::receive_endpoint").

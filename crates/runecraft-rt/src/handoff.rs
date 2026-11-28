//! Every handover between control and the audio callback: the single-slot mailbox with its epoch,
//! the SPSC rings (the 4,096-entry return ring, the 4,096-entry parameter command ring), the `owner` word, and
//! the stream rings.
//!
//! # SAFETY contract of this module
//!
//! **Mailbox** ([`mailbox`]). A [`Parcel`] is a header `H` (what the callback may read before it owns the parcel: the
//! generation and `due`) and a payload `P` (the schedule, the parameter block, installs, releases, graveyard). Control
//! allocates a parcel and stores its pointer (the only non-null store); the callback takes it with a CAS to null.
//! - *Who touches what.* Before winning, the callback reads only the header, and only through a [`Peek`], which borrows
//!   the [`Taker`] so that it ends before [`Taker::end_cycle`]. After a successful take the callback owns the whole parcel
//!   ([`Taken`]). Control touches the payload of a parcel only after its own `swap(null)` returned it (the callback can
//!   then never win it, so nobody else touches the payload: [`Settled::Retracted`] moves it out at once, which is what
//!   "installs move forward" needs). Control frees the parcel itself (the header) only after the epoch
//!   rule below.
//! - *The epoch rule.* The callback dereferences a pointer only after pinning it with an RMW, `compare_exchange(p, p)`
//!   (AcqRel). Control's `swap(null)` (AcqRel) then reads the epoch (Acquire) as `e0`. If the callback's pin is before the
//!   swap in the pointer's modification order, the pin synchronises with the swap, so every epoch increment of the
//!   callback's earlier cycles is visible to control's read: the pinning cycle's own increment is at most `e0 + 1`. When
//!   control later reads `epoch > e0` (Acquire, synchronising with that increment through the RMW chain), the pinning
//!   cycle's header reads happen-before the free. If the pin is after the swap, it fails (the slot holds null or a newer
//!   pointer) and the callback does not dereference, unless the same address was republished, in which case it is the
//!   live parcel. A plain `load` instead of the pin is the store-buffering shape (control: write slot, read epoch;
//!   callback: write epoch, read slot) that Acquire/Release does not exclude; the loom model of it fails.
//! - *Bound.* Control keeps retracted headers on a drop list of fixed capacity (64 in the graph, D3 "drop-list bound").
//!   At the bound [`Publisher::settle`] refuses without touching the slot; the box in the mailbox stays adoptable.
//!
//! **Rings** ([`ring`]). Lamport single-producer single-consumer: the producer writes slot `tail % cap` then stores
//! `tail + 1` (Release); the consumer reads `tail` (Acquire), reads the slot, then stores `head + 1` (Release), which the
//! producer reads (Acquire) before reusing the slot. Each end is a unique `&mut` handle, so there is one producer and
//! one consumer: neither [`Producer`] nor [`Consumer`] is `Clone` or `Sync` (a `PhantomData<Cell<()>>` marker; the
//! `compile_fail` doc-tests on [`Producer`] pin it), so an end is moved to one thread and used there through `&mut`
//! only. In the graph crate the parameter command ring's producer is a private field of `Control`, and `Control`'s one
//! publication path (`Control::send`, through `publish_commands`) is its only user. Items left in the ring are
//! dropped with the ring. A batch ([`Producer::push_all`])
//! writes slots `tail .. tail + n`, all outside `[head, tail)`, then stores `tail + n` once (Release): the consumer's
//! Acquire load of `tail` returns the old value or the new one, so it sees none of the batch or all of it, and reads
//! each slot only after the store that published it. A batch never exceeds the ring (`n <= capacity`, asserted in
//! debug; one that did could never be published, and the caller's full-ring path must take it instead).
//! *The drain is bounded* ([`Consumer::drain`]): it loads `tail` **once** (Acquire) and takes `[head, tail)` as it
//! was then, at most `capacity` entries, however fast the producer keeps publishing; a pop loop that reloads `tail`
//! each time it catches up could chase a producer indefinitely. One load sees each batch whole or not at all, so a
//! drain still ends on a batch boundary.
//! *The drain's head release*. `drain` is an iterator, [`Drain`]: the one `tail` load
//! is in `drain` (line 645); each `next` moves one entry out of its slot (`read_head`, the `assume_init_read` at
//! line 677), which only advances the consumer's local `head`; and `head` is stored **once per drain**, with Release,
//! in `Drain`'s drop (`release`, line 686, called from line 725), that is after the caller's loop has taken (and, in the
//! callback, applied) every entry. So no slot of `[head, tail)` goes back to the producer while the drain can still
//! read it: the producer's Acquire load of `head` (`has_room`, `has_room_for`) sees the old value until every read
//! of the drain is done, and its writes to those slots happen after them. A producer that publishes between the
//! drain's `tail` load and its `head` store writes only outside `[head, tail)` (the slots the ring had free), and the
//! drain never reads them (its `end` is the loaded `tail`); the next drain takes them. A [`Drain`] dropped part way
//! stores the `head` it reached; one leaked with `mem::forget` stores nothing, and [`Consumer`]'s drop (line 695)
//! stores the local `head`, so the ring's drop never drops an entry twice. `pop` keeps its store per entry (control's
//! return-ring loop). N1: no allocation, lock or syscall: one load, a move per entry, one store.
//!
//! **Owner word** ([`Exclusive`]). The callback context `T` is reached only through a guard: the callback's
//! [`CycleGuard`] (CAS `Idle -> InCycle`, Acquire; drop stores `Idle`, Release) or control's [`ControlGuard`] (CAS
//! `Idle -> Control`, Acquire; drop stores `Idle`, Release). The CAS admits one owner at a time, and the Release/Acquire
//! pair makes each owner's writes visible to the next. A late IOProc call that finds `Control` gets
//! [`Late`] and touches nothing in `T`.
//!
//! **Stream ring** ([`stream_ring`]). The SPSC f32 frame ring of one streamed voice: producer the
//! stream thread, consumer the voice in the callback, addressed in stream time with an epoch for
//! relocation, a natural end and a kill word. Its contract is at its section below.
//!
//! **Capture rings** ([`capture_rings`]). The input IOProc's frame ring and stamp ring, filled
//! both or neither, and the take-epoch req/ack pair. Their contract is in [`capture`].
//!
//! The atomics and cells come from `loom` under `cfg(loom)`, so the loom models check this code, not a copy.

pub mod capture;
pub use capture::{
    BOUND_FRAME_MAX, BlockCycle, BlockStamp, BlockWriter, CaptureConsumer, CaptureProducer,
    CaptureShared, STAMP_CLOCK_RESET, STAMP_FORWARD_JUMP, STAMP_RING_ENTRIES, SUPERSEDED,
    StopAnswer, TakeControl, capture_rings,
};

use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::{self, NonNull};

#[cfg(loom)]
use loom::cell::UnsafeCell;
#[cfg(loom)]
use loom::sync::Arc;
#[cfg(loom)]
use loom::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering};

#[cfg(not(loom))]
use std::sync::Arc;
#[cfg(not(loom))]
use std::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// `std::cell::UnsafeCell` with loom's closure API, so one body serves both builds.
#[cfg(not(loom))]
#[derive(Debug)]
struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

#[cfg(not(loom))]
impl<T> UnsafeCell<T> {
    fn new(v: T) -> Self {
        UnsafeCell(std::cell::UnsafeCell::new(v))
    }
    fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.0.get())
    }
    fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Mailbox
// ---------------------------------------------------------------------------------------------------------------------

/// One published box: a header the callback may read before owning it, and a payload only its owner touches.
pub struct Parcel<H, P> {
    header: H,
    payload: UnsafeCell<Option<P>>,
}

struct MailboxShared<H, P> {
    slot: AtomicPtr<Parcel<H, P>>,
    epoch: AtomicU64,
}

/// Creates a mailbox whose drop list holds at most `drop_list_cap` retracted headers.
pub fn mailbox<H: Send + Sync, P: Send>(drop_list_cap: usize) -> (Publisher<H, P>, Taker<H, P>) {
    let shared = Arc::new(MailboxShared {
        slot: AtomicPtr::new(ptr::null_mut()),
        epoch: AtomicU64::new(0),
    });
    let publisher = Publisher {
        shared: shared.clone(),
        outstanding: false,
        drop_list: Vec::with_capacity(drop_list_cap),
        cap: drop_list_cap,
    };
    (publisher, Taker { shared })
}

/// What [`Publisher::settle`] found.
pub enum Settled<H, P> {
    /// Nothing was outstanding, or the callback took the last published parcel (it is current).
    Adopted,
    /// The last published parcel was never taken: its header (cloned) and its payload, moved out to control.
    Retracted(H, P),
}

/// [`Publisher::settle`] refused: the drop list is at its bound (`dropListFull`).
#[derive(Debug, PartialEq, Eq)]
pub struct DropListFull;

/// Control's end of the mailbox.
pub struct Publisher<H, P> {
    shared: Arc<MailboxShared<H, P>>,
    /// A parcel was stored and not yet settled.
    outstanding: bool,
    /// Retracted parcels (payload already moved out) and the epoch read just after their retraction.
    drop_list: Vec<(u64, NonNull<Parcel<H, P>>)>,
    cap: usize,
}

// SAFETY: the drop list holds headers that only control frees (after the epoch rule); H: Send + Sync, P: Send.
unsafe impl<H: Send + Sync, P: Send> Send for Publisher<H, P> {}

impl<H: Send + Sync + Clone, P: Send> Publisher<H, P> {
    /// Whether a published parcel has not been settled yet (it is in the mailbox or was taken).
    pub fn outstanding(&self) -> bool {
        self.outstanding
    }

    /// Retracted headers waiting for the epoch.
    pub fn drop_list_len(&self) -> usize {
        self.drop_list.len()
    }

    /// The drop list is at its bound: [`settle`](Self::settle) would refuse.
    pub fn drop_list_full(&self) -> bool {
        self.outstanding && self.drop_list.len() >= self.cap
    }

    /// The callback's epoch (blocks completed since creation).
    pub fn epoch(&self) -> u64 {
        self.shared.epoch.load(Ordering::Acquire)
    }

    /// Whether the callback has taken the outstanding parcel, without retracting it (a load: only control stores a
    /// non-null pointer, so null means taken). On true the parcel is settled as adopted.
    pub fn poll_adopted(&mut self) -> bool {
        if self.outstanding && self.shared.slot.load(Ordering::Acquire).is_null() {
            self.outstanding = false;
            return true;
        }
        false
    }

    /// D3 step 2: `swap(null)`. Tells exactly whether the last published parcel was adopted.
    pub fn settle(&mut self) -> Result<Settled<H, P>, DropListFull> {
        if !self.outstanding {
            return Ok(Settled::Adopted);
        }
        if self.drop_list.len() >= self.cap {
            return Err(DropListFull);
        }
        let p = self.shared.slot.swap(ptr::null_mut(), Ordering::AcqRel);
        self.outstanding = false;
        let Some(p) = NonNull::new(p) else {
            return Ok(Settled::Adopted);
        };
        let e0 = self.shared.epoch.load(Ordering::Acquire);
        // SAFETY: the swap returned p, so the callback can never win it and never touches its payload (contract);
        // control is the only one reading it now. The header is read shared (the callback may read it too).
        let (header, payload) = unsafe {
            let parcel = p.as_ref();
            let payload = parcel.payload.with_mut(|cell| (*cell).take());
            (parcel.header.clone(), payload)
        };
        self.drop_list.push((e0, p));
        // The payload is Some: only this function empties one, and only once (the parcel then leaves the slot).
        let payload = payload.expect("a published parcel carries its payload");
        Ok(Settled::Retracted(header, payload))
    }

    /// D3 step 5: stores a new parcel. Panics if the previous one was not settled (a control-side bug: the diff of
    /// step 3 needs to know which generation is current).
    pub fn publish(&mut self, header: H, payload: P) {
        assert!(
            !self.outstanding,
            "handoff: publish without settling the previous parcel"
        );
        let parcel = Box::new(Parcel {
            header,
            payload: UnsafeCell::new(Some(payload)),
        });
        let p = Box::into_raw(parcel);
        self.shared.slot.store(p, Ordering::Release);
        self.outstanding = true;
    }

    /// Frees the retracted headers whose epoch has passed. Returns how many remain.
    pub fn reclaim(&mut self) -> usize {
        if self.drop_list.is_empty() {
            return 0;
        }
        let now = self.shared.epoch.load(Ordering::Acquire);
        self.drop_list.retain(|&(e0, p)| {
            if now > e0 {
                // SAFETY: p came from Box::into_raw in publish; the epoch rule (contract) proves no cycle that pinned
                // it is still running; it is removed from the list here, so it is freed exactly once.
                drop(unsafe { Box::from_raw(p.as_ptr()) });
                false
            } else {
                true
            }
        });
        self.drop_list.len()
    }

    /// Frees every retracted header now. Only for control while it owns the callback context (D5: there is no epoch to
    /// wait for once the callback cannot run, "the epoch drop list is emptied at reclaim"). The caller proves that by
    /// holding the [`ControlGuard`] of the context that holds this mailbox's [`Taker`].
    pub fn clear_drop_list<T>(&mut self, _proof: &ControlGuard<T>) {
        for (_, p) in self.drop_list.drain(..) {
            // SAFETY: as in reclaim; the callback cannot be in a cycle while control holds the owner word.
            drop(unsafe { Box::from_raw(p.as_ptr()) });
        }
    }
}

impl<H, P> Drop for Publisher<H, P> {
    fn drop(&mut self) {
        // Publisher drop is control's teardown, after the callback context is gone (D5: the context is freed only
        // after AudioDeviceDestroyIOProcID); the slot is ours again.
        let p = self.shared.slot.swap(ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: p came from Box::into_raw and was never taken (the swap returned it).
            drop(unsafe { Box::from_raw(p) });
        }
        for (_, p) in self.drop_list.drain(..) {
            // SAFETY: as in reclaim.
            drop(unsafe { Box::from_raw(p.as_ptr()) });
        }
    }
}

/// The callback's end of the mailbox.
pub struct Taker<H, P> {
    shared: Arc<MailboxShared<H, P>>,
}

impl<H: Send + Sync, P: Send> Taker<H, P> {
    /// D3 callback step 1: the parcel in the mailbox, pinned for this cycle, or None (empty, or control just replaced
    /// it: try again next block).
    #[inline]
    pub fn peek(&mut self) -> Option<Peek<'_, H, P>> {
        let p = self.shared.slot.load(Ordering::Relaxed);
        if p.is_null() {
            return None;
        }
        // The pin (contract, "the epoch rule"): an RMW, so the epoch argument holds under Acquire/Release.
        self.shared
            .slot
            .compare_exchange(p, p, Ordering::AcqRel, Ordering::Relaxed)
            .ok()?;
        // SAFETY: p is non-null and pinned: control frees it only after this cycle's end_cycle, which the borrow of
        // self by the Peek orders after every use of the reference.
        let parcel = unsafe { &*p };
        Some(Peek {
            shared: &self.shared,
            parcel,
            ptr: p,
        })
    }

    /// **A mutant, for the loom model only**: [`peek`](Self::peek)
    /// with the pin replaced by a plain `load(Acquire)`, the store-buffering shape the module contract rules out.
    /// `loom_handoff.rs` keeps it as a `should_panic` model: loom must find the use-after-free of a retracted header.
    /// Compiled only under `cfg(loom)`, so no shipped build contains it.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn peek_plain_load_mutant(&mut self) -> Option<Peek<'_, H, P>> {
        let p = self.shared.slot.load(Ordering::Acquire);
        if p.is_null() {
            return None;
        }
        // SAFETY: none: this is the broken variant the loom model must catch (compiled only under cfg(loom)).
        let parcel = unsafe { &*p };
        Some(Peek {
            shared: &self.shared,
            parcel,
            ptr: p,
        })
    }

    /// D3 callback step 4: `epoch += 1` (Release), at the end of every cycle.
    #[inline]
    pub fn end_cycle(&mut self) {
        self.shared.epoch.fetch_add(1, Ordering::Release);
    }
}

/// A pinned view of the parcel in the mailbox, valid until the end of the cycle (it borrows the [`Taker`]).
pub struct Peek<'a, H, P> {
    shared: &'a MailboxShared<H, P>,
    parcel: &'a Parcel<H, P>,
    ptr: *mut Parcel<H, P>,
}

impl<H, P> Peek<'_, H, P> {
    /// The header (`due`): the only part the callback reads before it owns the parcel.
    #[inline]
    pub fn header(&self) -> &H {
        &self.parcel.header
    }

    /// D3 callback step 2: `compare_exchange(p, null)`. Some means the callback owns the parcel; None means control
    /// replaced it (try again next block).
    #[inline]
    pub fn take(self) -> Option<Taken<H, P>> {
        match self.shared.slot.compare_exchange(
            self.ptr,
            ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            // SAFETY: the CAS moved ownership of the parcel (allocated by Box::into_raw in publish) to us.
            Ok(p) => Some(Taken {
                parcel: unsafe { Box::from_raw(p) },
            }),
            Err(_) => None,
        }
    }
}

/// A parcel the callback won. It travels back to control through the return ring and is dropped there.
pub struct Taken<H, P> {
    parcel: Box<Parcel<H, P>>,
}

impl<H, P> Taken<H, P> {
    /// The parcel's header.
    #[inline]
    pub fn header(&self) -> &H {
        &self.parcel.header
    }

    /// The parcel's payload.
    #[inline]
    pub fn payload(&self) -> &P {
        // SAFETY: Taken owns the parcel uniquely; a won parcel's payload is Some (only a retract empties one).
        unsafe {
            self.parcel
                .payload
                .with(|p| (*p).as_ref().unwrap_unchecked())
        }
    }

    /// The parcel's payload, mutably (the taker owns it alone).
    #[inline]
    pub fn payload_mut(&mut self) -> &mut P {
        // SAFETY: as in payload, and &mut self is unique.
        unsafe {
            self.parcel
                .payload
                .with_mut(|p| (*p).as_mut().unwrap_unchecked())
        }
    }

    /// Splits the parcel (control side: this frees the allocation).
    pub fn into_parts(self) -> (H, P) {
        let Parcel { header, payload } = *self.parcel;
        // SAFETY: we own the cell; a won parcel's payload is Some.
        let payload = unsafe { payload.with_mut(|p| (*p).take().unwrap_unchecked()) };
        (header, payload)
    }

    /// Wraps a parcel control builds and adopts itself while it owns the callback context (D5, an ASAP swap while
    /// stopped), so the context's "current" is always a `Taken`.
    pub fn adopt_directly(header: H, payload: P) -> Taken<H, P> {
        Taken {
            parcel: Box::new(Parcel {
                header,
                payload: UnsafeCell::new(Some(payload)),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// SPSC ring
// ---------------------------------------------------------------------------------------------------------------------

struct RingShared<T> {
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
}

// SAFETY: the slots are handed over by the head/tail protocol of the contract; T: Send.
unsafe impl<T: Send> Sync for RingShared<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Send for RingShared<T> {}

impl<T> Drop for RingShared<T> {
    fn drop(&mut self) {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let mut i = head;
        while i != tail {
            // SAFETY: slots in [head, tail) hold initialised values that were never read out.
            self.buf[i & self.mask].with_mut(|p| unsafe { (*p).assume_init_drop() });
            i = i.wrapping_add(1);
        }
    }
}

/// Prefaulted: the slots of a fresh ring are uninitialised heap that nothing has touched,
/// so the callback's first push or pop in each page would fault on the audio thread. Every page is touched here, by
/// the thread that creates the ring (control, never the callback): a volatile zero byte once a stride of slots, and
/// the whole last slot.
#[cfg(not(loom))]
fn prefault_slots<T>(buf: &[UnsafeCell<MaybeUninit<T>>]) {
    let size = std::mem::size_of::<T>();
    if size == 0 {
        return;
    }
    for i in crate::os::prefault_points(buf.len(), size) {
        // SAFETY: the ring is not shared yet (no handle exists), so this is the only access; a slot is MaybeUninit<T>
        // storage of `size` bytes, in which zero bytes are valid.
        buf[i].with_mut(|p| unsafe { crate::os::prefault_raw(p.cast::<u8>(), size) });
    }
}

/// A single-producer single-consumer ring of `capacity` entries (rounded up to a power of two). Its slots are
/// prefaulted on the creating thread.
pub fn ring<T: Send>(capacity: usize) -> (Producer<T>, Consumer<T>) {
    let cap = capacity.max(1).next_power_of_two();
    let buf: Box<[UnsafeCell<MaybeUninit<T>>]> = (0..cap)
        .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
        .collect();
    #[cfg(not(loom))]
    prefault_slots(&buf);
    let shared = Arc::new(RingShared {
        buf,
        mask: cap - 1,
        head: AtomicUsize::new(0),
        tail: AtomicUsize::new(0),
    });
    (
        Producer {
            shared: shared.clone(),
            tail: 0,
            head_cache: 0,
            _one_end: PhantomData,
        },
        Consumer {
            shared,
            head: 0,
            tail_cache: 0,
            _one_end: PhantomData,
        },
    )
}

/// Makes a ring end `Send` but not `Sync` (`Cell<()>` is `Send + !Sync`, zero-sized): a shared reference to an end
/// can never cross a thread, so its one owner uses it through `&mut` (the *Rings* contract above).
type OneEnd = PhantomData<std::cell::Cell<()>>;

/// The producing end of a [`ring`]: exactly one per ring, `Send` but neither `Clone` nor `Sync`.
///
/// ```
/// fn send<T: Send>() {}
/// send::<runecraft_rt::handoff::Producer<u64>>();
/// send::<runecraft_rt::handoff::Consumer<u64>>();
/// ```
/// Not `Sync`:
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<runecraft_rt::handoff::Producer<u64>>();
/// ```
/// Not `Clone`:
/// ```compile_fail,E0277
/// fn clone<T: Clone>() {}
/// clone::<runecraft_rt::handoff::Producer<u64>>();
/// ```
/// The consumer is neither:
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<runecraft_rt::handoff::Consumer<u64>>();
/// ```
/// ```compile_fail,E0277
/// fn clone<T: Clone>() {}
/// clone::<runecraft_rt::handoff::Consumer<u64>>();
/// ```
pub struct Producer<T> {
    shared: Arc<RingShared<T>>,
    tail: usize,
    head_cache: usize,
    _one_end: OneEnd,
}

impl<T: Send> Producer<T> {
    /// The ring's slot count (a power of two).
    pub fn capacity(&self) -> usize {
        self.shared.mask + 1
    }

    /// Whether a push would succeed now.
    #[inline]
    pub fn has_room(&mut self) -> bool {
        if self.tail.wrapping_sub(self.head_cache) <= self.shared.mask {
            return true;
        }
        self.head_cache = self.shared.head.load(Ordering::Acquire);
        self.tail.wrapping_sub(self.head_cache) <= self.shared.mask
    }

    /// Pushes, or gives the value back when the ring is full (never blocks, never allocates).
    #[inline]
    pub fn push(&mut self, v: T) -> Result<(), T> {
        if !self.has_room() {
            return Err(v);
        }
        let slot = &self.shared.buf[self.tail & self.shared.mask];
        // SAFETY: the slot is outside [head, tail): the consumer released it (Acquire on head above), and only this
        // unique producer writes it.
        slot.with_mut(|p| unsafe { (*p).write(v) });
        self.tail = self.tail.wrapping_add(1);
        self.shared.tail.store(self.tail, Ordering::Release);
        Ok(())
    }

    /// Whether `n` entries fit now (the consumer's head re-read only when the cached one is not enough).
    #[inline]
    fn has_room_for(&mut self, n: usize) -> bool {
        let cap = self.shared.mask + 1;
        if n > cap {
            return false;
        }
        if self.tail.wrapping_sub(self.head_cache) <= cap - n {
            return true;
        }
        self.head_cache = self.shared.head.load(Ordering::Acquire);
        self.tail.wrapping_sub(self.head_cache) <= cap - n
    }

    /// Pushes every value of `vs` in **one publication**, or none (a flush is one ring entry as the
    /// consumer sees it). With room for all of them, each is written to its slot and then `tail` is stored **once**
    /// (Release), so the consumer's Acquire load of `tail` sees none of them or all of them: a consumer that drains
    /// ([`Consumer::drain`]) takes the whole batch in one drain. False, with nothing written, when the ring has no room
    /// for all of `vs`. Never blocks, never allocates.
    ///
    /// **The caller bounds the batch by the ring** (`vs.len() <= capacity`, a `debug_assert`): a larger batch could
    /// never be one publication, so a caller that retried it would wait for room that never comes. It is still
    /// refused (false, nothing written) in a release build. The graph crate's `Control::send` sends a batch over the ring
    /// straight to D4's full-ring path, and bounds its own handoff batches far lower (`owners::MAX_FLUSH_SLOTS`).
    #[inline]
    pub fn push_all(&mut self, vs: &[T]) -> bool
    where
        T: Copy,
    {
        debug_assert!(
            vs.len() <= self.capacity(),
            "a batch of {} over the ring's {}: it can never be one publication",
            vs.len(),
            self.capacity()
        );
        if !self.has_room_for(vs.len()) {
            return false;
        }
        for (i, &v) in vs.iter().enumerate() {
            let slot = &self.shared.buf[self.tail.wrapping_add(i) & self.shared.mask];
            // SAFETY: the slots tail .. tail + len are outside [head, tail): the consumer released them (Acquire on
            // head in `has_room_for`), and only this unique producer writes them. The consumer reads none of them
            // before the one tail store below (Release), which publishes them together.
            slot.with_mut(|p| unsafe { (*p).write(v) });
        }
        self.tail = self.tail.wrapping_add(vs.len());
        self.shared.tail.store(self.tail, Ordering::Release);
        true
    }

    /// **A mutant, for the loom model only**: [`push_all`](Self::push_all) as one publication per
    /// entry (a [`push`](Self::push) each: the flush before the batch). `loom_handoff.rs` keeps it as a
    /// `should_panic` model: loom must find the drain that sees part of the batch. Compiled only under `cfg(loom)`.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn push_all_per_entry_mutant(&mut self, vs: &[T]) -> bool
    where
        T: Copy,
    {
        if !self.has_room_for(vs.len()) {
            return false;
        }
        for &v in vs {
            assert!(self.push(v).is_ok(), "the room was checked");
        }
        true
    }
}

/// The consuming end of a [`ring`]: exactly one per ring, `Send` but neither `Clone` nor `Sync` (doc-tests on
/// [`Producer`]).
pub struct Consumer<T> {
    shared: Arc<RingShared<T>>,
    head: usize,
    tail_cache: usize,
    _one_end: OneEnd,
}

impl<T: Send> Consumer<T> {
    /// Pops the oldest entry (never blocks, never allocates). A loop of pops reloads `tail` whenever it catches up, so
    /// it can chase a producer that keeps publishing: the callback drains with [`drain`](Self::drain).
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        if self.head == self.tail_cache {
            self.tail_cache = self.shared.tail.load(Ordering::Acquire);
            if self.head == self.tail_cache {
                return None;
            }
        }
        let v = self.read_head();
        self.release();
        Some(v)
    }

    /// The entries published when the drain begins, oldest first, as an iterator: **one** Acquire load of `tail`, then
    /// `[head, tail)` as it was then, so at most [`capacity`](Producer::capacity) entries however fast the producer
    /// keeps publishing (the *Rings* contract: a bounded drain). Each batch of [`Producer::push_all`] is in it whole or
    /// not at all. Each entry is moved out of its slot by [`Drain::next`]; **`head` is stored once**, when the iterator
    /// is dropped (the end of the caller's `for` loop), so no slot goes back to the producer until every entry the
    /// drain took is out of the ring. Entries the iterator is dropped before reaching stay in the ring. Never blocks,
    /// never allocates.
    #[inline]
    pub fn drain(&mut self) -> Drain<'_, T> {
        self.tail_cache = self.shared.tail.load(Ordering::Acquire);
        Drain {
            end: self.tail_cache,
            start: self.head,
            ring: self,
        }
    }

    /// **A mutant, for the loom model only** (A (i)): [`drain`](Self::drain) with the
    /// `head` store moved before the reads (it hands `[head, tail)` back at once, then reads it). `loom_handoff.rs` keeps
    /// it as a `should_panic` model: loom must find the producer's write into a slot the drain has not read yet.
    /// Compiled only under `cfg(loom)`.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn drain_head_first_mutant(&mut self) -> Drain<'_, T> {
        self.tail_cache = self.shared.tail.load(Ordering::Acquire);
        self.shared.head.store(self.tail_cache, Ordering::Release);
        Drain {
            end: self.tail_cache,
            start: self.head,
            ring: self,
        }
    }

    /// Moves the entry at `head` out of its slot and advances the local `head`. The slot is **not** handed back:
    /// [`release`](Self::release) does that. The caller has seen `head != tail` on a `tail` it loaded.
    #[inline]
    fn read_head(&mut self) -> T {
        let slot = &self.shared.buf[self.head & self.shared.mask];
        // SAFETY: the slot is inside [head, tail): the producer published it (Acquire on tail, by the caller), and only
        // this unique consumer reads it. The producer cannot reuse it before a later `release` stores a head past it
        // (Release), which happens after this read: the read is a move out, so nothing refers to the slot after it.
        let v = slot.with(|p| unsafe { (*p).assume_init_read() });
        self.head = self.head.wrapping_add(1);
        v
    }

    /// Hands every slot read so far back to the producer: one Release store of the local `head`, which the producer
    /// reads (Acquire) before it writes any of them again.
    #[inline]
    fn release(&mut self) {
        self.shared.head.store(self.head, Ordering::Release);
    }
}

impl<T> Drop for Consumer<T> {
    /// A [`Drain`] that was leaked (`mem::forget`, safe Rust) never stored its `head`: the entries it moved out would
    /// still look published to [`RingShared`]'s drop, which would drop them a second time. The consumer's own drop
    /// stores the local `head` first, so the ring's drop sees exactly the entries never read.
    fn drop(&mut self) {
        self.shared.head.store(self.head, Ordering::Release);
    }
}

/// [`Consumer::drain`]: the entries up to the `tail` loaded when it began. Its drop stores `head` once (Release) for
/// every entry it took.
pub struct Drain<'a, T: Send> {
    ring: &'a mut Consumer<T>,
    end: usize,
    /// `head` when the drain began: the drop stores only if the drain took something.
    start: usize,
}

impl<T: Send> Iterator for Drain<'_, T> {
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        if self.ring.head == self.end {
            return None;
        }
        Some(self.ring.read_head())
    }
}

impl<T: Send> Drop for Drain<'_, T> {
    /// The drain's one `head` store (Release), after every entry it took was moved out (*Rings* contract).
    #[inline]
    fn drop(&mut self) {
        if self.ring.head != self.start {
            self.ring.release();
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The D5 owner word
// ---------------------------------------------------------------------------------------------------------------------

const IDLE: u8 = 0;
const IN_CYCLE: u8 = 1;
const CONTROL: u8 = 2;

/// Who owns the callback context: `Idle`, `InCycle` (the callback) or `Control`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Nobody holds it.
    Idle,
    /// The callback holds it for one cycle.
    InCycle,
    /// Control holds it (the device is stopped).
    Control,
}

/// The callback context behind the D5 owner word.
pub struct Exclusive<T> {
    owner: AtomicU8,
    late: AtomicU64,
    value: UnsafeCell<T>,
}

// SAFETY: T is reached only through a guard, and the owner word admits one guard at a time (contract).
unsafe impl<T: Send> Sync for Exclusive<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Send for Exclusive<T> {}

/// A callback cycle found the word at `Control`: it must zero its output and return (the call was counted).
#[derive(Debug, PartialEq, Eq)]
pub struct Late;

impl<T: Send> Exclusive<T> {
    /// A new context, starting `Idle`.
    pub fn new(value: T) -> Exclusive<T> {
        Exclusive {
            owner: AtomicU8::new(IDLE),
            late: AtomicU64::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// A new shared context (the `Arc` of this module's facade: `std`, or `loom` under `cfg(loom)`).
    pub fn new_shared(value: T) -> Arc<Exclusive<T>> {
        Arc::new(Exclusive::new(value))
    }

    /// The callback's entry: `compare_exchange(Idle, InCycle, Acquire)`. `Err(Late)` (counted) when control owns it.
    #[inline]
    pub fn enter(&self) -> Result<CycleGuard<'_, T>, Late> {
        match self
            .owner
            .compare_exchange(IDLE, IN_CYCLE, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => Ok(CycleGuard {
                ex: self,
                _not_send: PhantomData,
            }),
            Err(_) => {
                self.late.fetch_add(1, Ordering::Relaxed);
                Err(Late)
            }
        }
    }

    /// Control's claim on its tick: `compare_exchange(Idle, Control, Acquire)`. None while a cycle runs (try the next
    /// tick; control never waits) or when control already holds it.
    pub fn claim(this: &Arc<Self>) -> Option<ControlGuard<T>> {
        this.owner
            .compare_exchange(IDLE, CONTROL, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| ControlGuard { ex: this.clone() })
    }

    /// Late IOProc calls seen so far (`lateIoProc`, a 0004 counter).
    pub fn late_calls(&self) -> u64 {
        self.late.load(Ordering::Relaxed)
    }

    /// A snapshot of the owner word (diagnostics and tests only; it can change right after).
    pub fn owner(&self) -> Owner {
        match self.owner.load(Ordering::Relaxed) {
            IDLE => Owner::Idle,
            IN_CYCLE => Owner::InCycle,
            _ => Owner::Control,
        }
    }

    /// The value, for the last owner of the `Arc` (teardown after AudioDeviceDestroyIOProcID).
    pub fn into_inner(self) -> T {
        self.value.with_mut(|p| {
            // SAFETY: by value: no guard can exist (they borrow self or hold an Arc to it).
            unsafe { ptr::read(p) }
        })
    }
}

/// The callback's ownership of the context for one cycle; drop stores `Idle` (Release).
pub struct CycleGuard<'a, T> {
    ex: &'a Exclusive<T>,
    _not_send: PhantomData<*const ()>,
}

impl<T> CycleGuard<'_, T> {
    /// Runs `f` on the context, which this guard holds alone.
    #[inline]
    pub fn with<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: the owner word is InCycle and this is its only guard; &mut self makes the borrow unique.
        self.ex.value.with_mut(|p| f(unsafe { &mut *p }))
    }
}

impl<T> Drop for CycleGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Mutation (`mutant_handover_relaxed`): the hand-off publishes Relaxed, so the next
        // owner may not see this cycle's writes (a plan-addressed ring's consumer seek); `loom_stream_ring.rs`'s
        // one-writer model must find the race.
        let order = if cfg!(mutant_handover_relaxed) {
            Ordering::Relaxed
        } else {
            Ordering::Release
        };
        self.ex.owner.store(IDLE, order);
    }
}

/// Control's ownership of the context while the device is stopped; drop stores `Idle` (Release), which control does
/// just before `AudioDeviceStart`.
pub struct ControlGuard<T> {
    ex: Arc<Exclusive<T>>,
}

impl<T> ControlGuard<T> {
    /// Runs `f` on the context, which this guard holds alone.
    pub fn with<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: the owner word is Control and this is its only guard; &mut self makes the borrow unique.
        self.ex.value.with_mut(|p| f(unsafe { &mut *p }))
    }
}

impl<T> Drop for ControlGuard<T> {
    fn drop(&mut self) {
        let order = if cfg!(mutant_handover_relaxed) {
            Ordering::Relaxed
        } else {
            Ordering::Release
        };
        self.ex.owner.store(IDLE, order);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Stream ring
// ---------------------------------------------------------------------------------------------------------------------
//
// SAFETY contract of the stream ring, in addition to the module's:
//
// A [`StreamRing`] holds `cap` frames of `channels` planar f32 runs (channel `c` is slots `c * cap .. (c + 1) * cap`)
// in one wired anonymous mapping ([`crate::os::LockedRegion`]; plain loom cells under `cfg(loom)`). It is addressed in
// *stream time*: frame `f` lives in slot `f % cap`. One producer ([`StreamProducer`], the stream thread)
// and one consumer ([`StreamConsumer`], the voice in the audio callback) each hold a unique handle; control holds the
// shared `Arc<StreamRing>` for the kill and the gauges, which touch no slot.
//
// Words (every one an `AtomicU64`; `(tag, frame)` words pack a 16-bit epoch tag over a 48-bit frame):
// - `read` (consumer, Release): frames consumed. The consumer stores it only after its last read of the frames
//   below it, so a producer that loads it (Acquire) may overwrite every slot of a frame below it.
// - `epoch` `(tag, frame)` (consumer, Release): the consumer's current epoch and the stream frame where it began
//   (its `read` at the switch). Stored only after every read of the previous epoch.
// - `start` `(tag, frame)` and `write` `(tag, frame)` (producer, Release, `start` first): the frames
//   `[start, write)` of epoch `tag` are written. The producer writes a slot only for a frame `f` with
//   `write <= f < read + cap` (read loaded with Acquire), and stores `write` after the slots, so a consumer that
//   loads `write` (Acquire) and then `start` (Acquire) and finds both tagged with its own epoch may read every frame
//   in `[max(read, start), write)`: those slots were written before the store it synchronised with, and the producer
//   cannot touch them again until `read` passes them.
// - The producer switches to a new tag only after loading it from `epoch` (Acquire), which orders every consumer read
//   of the old epoch before every producer write of the new one; it begins the new epoch at the epoch's frame, which
//   is the consumer's `read`, so no frame the consumer might still read is in the new run.
// - `start` is stored before `write`; a consumer that sees a newer `start` with an older `write` computes an empty
//   or shorter window (never a longer one), because a run only ever begins at or past the previous `write`.
// - `end` `(tag, frame)` (producer, Release): the natural end of the epoch (a non-looping plan's last frame + 1), or
//   none (frame bits all set). `kill` (any holder, `fetch_min`, AcqRel): the first frame that must not play (a bad
//   chunk, a read error, the background verifier). Neither guards a slot; they only shorten what plays.
// - The consumer's reads go through a [`StreamWindow`] that borrows the consumer, so `advance` and `relocate`
//   (`&mut self`) cannot run while a window (and the `avail` it computed) is alive.
// - The mapping is unmapped only when the last `Arc` drops, after both handles are gone: never on the audio thread
//   (the ring is released on an audio I/O thread after the graveyard is back).
// - *(plan-addressed rings)* A ring made by [`stream_ring_at`] is addressed in plan positions: its
//   stream frame `f` is plan position `f` in every epoch, and the consumer may move `read` backward or forward with
//   [`StreamConsumer::seek`], which stores `read` and then `epoch (tag, frame)` (both Release) with a new tag. One
//   writer (A1): only the consumer handle stores `epoch`; it lives in the callback's context and passes to control only
//   through [`Exclusive`]'s Acquire/Release owner word. **One seek in flight** (A4, decision (i)): `seek` issues a new
//   tag only once the producer's `start` carries the current one (it has followed), so at most two tags are live and a
//   16-bit tag never collides with a live run. **The lap bound** (A4, decision (ii)): a window admits frames only while
//   `write - read <= cap`, so even a colliding tag (a stale run at another lap of the ring, which only the test seam
//   [`StreamConsumer::seek_forced_for_tests`] can make) reads nothing but slots that hold their own frames. A slot
//   holds frame `f` only for `f` in `[write - cap, write)` of its run: the run reuses slot `f % cap`.

const FRAME_BITS: u32 = 48;
const FRAME_MASK: u64 = (1 << FRAME_BITS) - 1;
/// No natural end / no kill.
const NO_FRAME: u64 = FRAME_MASK;

#[inline]
fn pack(tag: u16, frame: u64) -> u64 {
    (u64::from(tag) << FRAME_BITS) | (frame & FRAME_MASK)
}

#[inline]
fn tag_of(w: u64) -> u16 {
    (w >> FRAME_BITS) as u16
}

#[inline]
fn frame_of(w: u64) -> u64 {
    w & FRAME_MASK
}

#[cfg(not(loom))]
struct StreamStorage {
    /// Keeps the mapping alive (and wired) for the ring's life; never borrowed after `base` was taken.
    region: crate::os::LockedRegion,
    base: *mut f32,
    wire: Result<(), crate::os::LockError>,
}

#[cfg(not(loom))]
impl StreamStorage {
    fn new(slots: usize) -> Result<StreamStorage, crate::os::MapError> {
        let bytes = slots.checked_mul(4).ok_or(crate::os::MapError {
            bytes: usize::MAX,
            errno: libc::ENOMEM,
        })?;
        let mut region = crate::os::LockedRegion::map(bytes)?;
        let wire = region.lock();
        if wire.is_err() {
            // an unwired ring is a fresh zero-fill-on-demand mapping, and its first writer may be
            // the input IOProc (a capture ring); touch every page here, on the creating thread (control). Later reclaim
            // of an unwired page is not covered; `audioUnwiredBytes` counts the case.
            crate::os::prefault(region.as_f32_mut(), 0.0);
        }
        let base = region.as_f32_mut().as_mut_ptr();
        Ok(StreamStorage { region, base, wire })
    }

    /// # Safety
    /// `at + src.len()` is within the slots, and no other access to those slots runs concurrently (contract).
    #[inline]
    unsafe fn write_run(&self, at: usize, src: &[f32]) {
        // SAFETY: forwarded from the caller; base points to the region's slots, which are valid f32s.
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(at), src.len()) }
    }

    /// # Safety
    /// As `write_run`, for reads.
    #[inline]
    unsafe fn read_run(&self, at: usize, dst: &mut [f32]) {
        // SAFETY: forwarded from the caller.
        unsafe { ptr::copy_nonoverlapping(self.base.add(at), dst.as_mut_ptr(), dst.len()) }
    }
}

#[cfg(loom)]
struct StreamStorage {
    cells: Box<[UnsafeCell<f32>]>,
}

#[cfg(loom)]
impl StreamStorage {
    fn new(slots: usize) -> Result<StreamStorage, crate::os::MapError> {
        Ok(StreamStorage {
            cells: (0..slots).map(|_| UnsafeCell::new(0.0)).collect(),
        })
    }

    unsafe fn write_run(&self, at: usize, src: &[f32]) {
        for (i, v) in src.iter().enumerate() {
            // SAFETY (loom): the model checks the contract; a racing access is a causality violation.
            self.cells[at + i].with_mut(|p| unsafe { *p = *v });
        }
    }

    unsafe fn read_run(&self, at: usize, dst: &mut [f32]) {
        for (i, d) in dst.iter_mut().enumerate() {
            // SAFETY (loom): as above.
            *d = self.cells[at + i].with(|p| unsafe { *p });
        }
    }
}

/// The SPSC frame ring of one streamed voice. Shared as `Arc<StreamRing>` by the producer, the
/// consumer and control; only the two handles touch frames.
pub struct StreamRing {
    storage: StreamStorage,
    cap: u64,
    channels: usize,
    read: AtomicU64,
    epoch: AtomicU64,
    start: AtomicU64,
    write: AtomicU64,
    end: AtomicU64,
    kill: AtomicU64,
    late_starts: AtomicU64,
}

// SAFETY: the slots are reached only through the unique producer and consumer handles, under the word protocol of
// the contract above; the words are atomics.
unsafe impl Send for StreamRing {}
// SAFETY: as above: `&StreamRing` alone (control's handle) touches only atomics.
unsafe impl Sync for StreamRing {}

/// A new ring of `frames` frames × `channels` planar channels (both at least 1; frames at most 2^47), zero-filled and
/// wired if `mlock` allows (else usable unwired: see [`StreamRing::is_wired`]). Control calls it (D2: control
/// allocates and wires a ring), never the callback.
pub fn stream_ring(
    frames: usize,
    channels: usize,
) -> Result<(StreamProducer, StreamConsumer, Arc<StreamRing>), crate::os::MapError> {
    stream_ring_at(frames, channels, 0)
}

/// Re-base a ring that was never handed out (both handles still here, on control: an ahead-pool
/// ring) to epoch 0 at stream frame `first`, as [`stream_ring_at`] would have made it. Its slots were never written.
/// Panics if the handles are not one ring's.
pub fn rebase_unused(p: &mut StreamProducer, c: &mut StreamConsumer, first: u64) {
    assert!(Arc::ptr_eq(&p.ring, &c.ring), "one ring's handles");
    let first = first.min(NO_FRAME - 1);
    let r = &*p.ring;
    r.read.store(first, Ordering::Release);
    r.epoch.store(pack(0, first), Ordering::Release);
    r.start.store(pack(0, first), Ordering::Release);
    r.write.store(pack(0, first), Ordering::Release);
    r.end.store(pack(0, NO_FRAME), Ordering::Release);
    (p.tag, p.write) = (0, first);
    (c.tag, c.read) = (0, first);
}

/// A ring whose epoch 0 begins at stream frame `first`: the consumer reads from `first` and the
/// producer's first run starts there. A plan-addressed ring (a placed clip's) is made with its prime plan position;
/// [`stream_ring`] is `first = 0`.
pub fn stream_ring_at(
    frames: usize,
    channels: usize,
    first: u64,
) -> Result<(StreamProducer, StreamConsumer, Arc<StreamRing>), crate::os::MapError> {
    let first = first.min(NO_FRAME - 1);
    let frames = frames.clamp(1, 1 << 47);
    let channels = channels.max(1);
    let slots = frames.checked_mul(channels).ok_or(crate::os::MapError {
        bytes: usize::MAX,
        errno: libc::ENOMEM,
    })?;
    let ring = Arc::new(StreamRing {
        storage: StreamStorage::new(slots)?,
        cap: frames as u64,
        channels,
        read: AtomicU64::new(first),
        epoch: AtomicU64::new(pack(0, first)),
        start: AtomicU64::new(pack(0, first)),
        write: AtomicU64::new(pack(0, first)),
        end: AtomicU64::new(pack(0, NO_FRAME)),
        kill: AtomicU64::new(NO_FRAME),
        late_starts: AtomicU64::new(0),
    });
    Ok((
        StreamProducer {
            ring: ring.clone(),
            tag: 0,
            write: first,
        },
        StreamConsumer {
            ring: ring.clone(),
            tag: 0,
            read: first,
        },
        ring,
    ))
}

impl StreamRing {
    /// Frames the ring holds.
    pub fn capacity_frames(&self) -> u64 {
        self.cap
    }

    /// The interleaved channels per frame.
    pub fn channels(&self) -> usize {
        self.channels
    }

    /// The bytes of frame memory (frames × channels × 4), what the wire budget counts.
    pub fn bytes(&self) -> u64 {
        self.cap * self.channels as u64 * 4
    }

    /// Whether `mlock` wired the ring (false under loom).
    pub fn is_wired(&self) -> bool {
        #[cfg(not(loom))]
        {
            self.storage.wire.is_ok() && self.storage.region.is_locked()
        }
        #[cfg(loom)]
        {
            false
        }
    }

    /// Why `mlock` refused, if it did.
    #[cfg(not(loom))]
    pub fn lock_error(&self) -> Option<crate::os::LockError> {
        self.storage.wire.err()
    }

    /// Frames the consumer has consumed (a gauge for control).
    pub fn read_frame(&self) -> u64 {
        self.read.load(Ordering::Acquire)
    }

    /// The producer's run `(tag, first frame)` (its `start` word): a seek is acknowledged when this tag is the
    /// consumer's (tests and gauges).
    pub fn producer_run(&self) -> (u16, u64) {
        let s = self.start.load(Ordering::Acquire);
        (tag_of(s), frame_of(s))
    }

    /// The consumer's epoch `(tag, first frame)`.
    pub fn consumer_epoch(&self) -> (u16, u64) {
        let e = self.epoch.load(Ordering::Acquire);
        (tag_of(e), frame_of(e))
    }

    /// The frames written in the consumer's epoch ahead of its read (0 when the producer is in another epoch).
    pub fn fill(&self) -> u64 {
        let (tag, _) = self.consumer_epoch();
        let w = self.write.load(Ordering::Acquire);
        if tag_of(w) != tag {
            return 0;
        }
        let s = self.start.load(Ordering::Acquire);
        let r = self.read.load(Ordering::Acquire);
        if tag_of(s) != tag || r < frame_of(s) {
            return 0;
        }
        frame_of(w).saturating_sub(r)
    }

    /// D4's kill: no frame at or past `frame` (stream time) plays; the consumer fades out before it. Only ever moves
    /// earlier. Any holder (the producer on a bad chunk or a read error, control on the background verifier).
    pub fn kill(&self, frame: u64) {
        self.kill.fetch_min(frame.min(NO_FRAME), Ordering::AcqRel);
    }

    /// The kill frame, if killed.
    pub fn killed_at(&self) -> Option<u64> {
        let k = self.kill.load(Ordering::Acquire);
        (k != NO_FRAME).then_some(k)
    }

    /// Epochs in which the consumer began playing before any frame was there (`streamLateStarts`, control's word).
    pub fn late_starts(&self) -> u64 {
        self.late_starts.load(Ordering::Relaxed)
    }
}

/// What the consumer may play at its read position, captured once per block.
pub struct StreamWindow<'a> {
    consumer: &'a StreamConsumer,
    /// Frames from `read` that are written in this epoch (before any kill or end is applied).
    pub avail: u64,
    /// The epoch's natural end (stream time), or `u64::MAX`.
    pub end: u64,
    /// The kill frame (stream time), or `u64::MAX`.
    pub kill: u64,
    /// The consumer's read position (stream time).
    pub read: u64,
}

impl StreamWindow<'_> {
    /// Frames playable from `read`: written, before the end and before the kill.
    #[inline]
    pub fn playable(&self) -> u64 {
        self.avail
            .min(self.end.saturating_sub(self.read))
            .min(self.kill.saturating_sub(self.read))
    }

    /// Copy channel `ch`'s frames `[read + offset, read + offset + dst.len())` into `dst`, clamped to `avail` (the
    /// rest of `dst` is left as it is). Returns the frames copied. Never allocates, never blocks.
    #[inline]
    pub fn copy(&self, ch: usize, offset: u64, dst: &mut [f32]) -> usize {
        let ring = &*self.consumer.ring;
        if ch >= ring.channels || offset >= self.avail {
            return 0;
        }
        let n = (dst.len() as u64).min(self.avail - offset) as usize;
        let first = self.read + offset;
        let cap = ring.cap;
        let slot = (first % cap) as usize;
        let head = n.min((cap as usize) - slot);
        let base = ch * cap as usize;
        // SAFETY: frames [first, first + n) lie in [read, write) of the consumer's epoch, so their slots are written
        // and the producer cannot touch them until `read` passes them; the window borrows the consumer, so `read`
        // cannot move meanwhile (contract). Both runs are inside channel ch's slots.
        unsafe {
            ring.storage.read_run(base + slot, &mut dst[..head]);
            ring.storage.read_run(base, &mut dst[head..n]);
        }
        n
    }
}

/// The consuming end: the voice's state in the callback. Unique.
pub struct StreamConsumer {
    ring: Arc<StreamRing>,
    tag: u16,
    read: u64,
}

impl StreamConsumer {
    /// The shared ring.
    pub fn ring(&self) -> &StreamRing {
        &self.ring
    }

    /// The read position (stream time).
    #[inline]
    pub fn read_frame(&self) -> u64 {
        self.read
    }

    /// The epoch tag this consumer reads under (its producer's tag when they pair).
    #[inline]
    pub fn epoch_tag(&self) -> u16 {
        self.tag
    }

    /// The frames playable at the read position, for one block.
    #[inline]
    pub fn window(&self) -> StreamWindow<'_> {
        let ring = &*self.ring;
        let w = ring.write.load(Ordering::Acquire);
        let mut avail = 0;
        if tag_of(w) == self.tag {
            let s = ring.start.load(Ordering::Acquire);
            // (ii), the lap bound: the run's slots hold their own frames only for [write - cap, write), so a
            // read further behind `write` than one ring (a colliding tag at another lap) sees nothing. A no-op for an
            // unplaced ring, whose producer never writes past `read + cap`. Mutation: `mutant_window_no_lap_bound`.
            let lapped = frame_of(w).saturating_sub(self.read) > ring.cap
                && !cfg!(mutant_window_no_lap_bound);
            if tag_of(s) == self.tag && self.read >= frame_of(s) && !lapped {
                avail = frame_of(w).saturating_sub(self.read);
            }
        }
        let e = ring.end.load(Ordering::Acquire);
        let end = if tag_of(e) == self.tag && frame_of(e) != NO_FRAME {
            frame_of(e)
        } else {
            u64::MAX
        };
        let k = ring.kill.load(Ordering::Acquire);
        StreamWindow {
            consumer: self,
            avail,
            end,
            kill: if k == NO_FRAME { u64::MAX } else { k },
            read: self.read,
        }
    }

    /// Consume `n` frames (always, whether they were there or not: the stream keeps time, D2).
    #[inline]
    pub fn advance(&mut self, n: u64) {
        self.read = (self.read + n).min(NO_FRAME - 1);
        self.ring.read.store(self.read, Ordering::Release);
    }

    /// Switch to epoch `tag` at the current read position (a relocation or a re-prime, D2 / C4): every frame of the
    /// previous epoch counts as absent from now on.
    #[inline]
    pub fn relocate(&mut self, tag: u16) {
        self.tag = tag;
        self.ring
            .epoch
            .store(pack(tag, self.read), Ordering::Release);
    }

    /// Whether the producer has followed the consumer's current epoch (its `start` carries
    /// the consumer's tag): only then may [`seek`](Self::seek) issue another.
    #[inline]
    pub fn seek_acknowledged(&self) -> bool {
        cfg!(mutant_seek_unacked) || tag_of(self.ring.start.load(Ordering::Acquire)) == self.tag
    }

    /// *(plan-addressed rings)* Move to stream frame `frame` under a new epoch: `read` then `epoch`
    /// stored with Release, so the producer restarts its run there (`follow_epoch`). Every frame of the previous epoch
    /// is absent from now on. Returns false, changing nothing, while the previous seek is not yet acknowledged (one
    /// seek in flight: no 16-bit tag can then collide with a live run); the caller keeps its target and asks again.
    /// Two atomic stores: no allocation, lock or syscall (N1).
    #[inline]
    pub fn seek(&mut self, frame: u64) -> bool {
        if !self.seek_acknowledged() {
            return false;
        }
        let tag = self.tag.wrapping_add(1);
        self.seek_to(tag, frame);
        true
    }

    /// Test seam: a seek under `tag`, acknowledged or not, so a model can force a tag that collides with
    /// a stale run. Built only for the loom models and this crate's own tests: no production build has it.
    #[cfg(any(loom, test))]
    #[doc(hidden)]
    pub fn seek_forced_for_tests(&mut self, tag: u16, frame: u64) {
        self.seek_to(tag, frame);
    }

    #[inline]
    fn seek_to(&mut self, tag: u16, frame: u64) {
        self.tag = tag;
        self.read = frame.min(NO_FRAME - 1);
        self.ring.read.store(self.read, Ordering::Release);
        self.ring
            .epoch
            .store(pack(tag, self.read), Ordering::Release);
    }

    /// Count a block that began an epoch before any of its frames was there.
    #[inline]
    pub fn note_late_start(&self) {
        self.ring.late_starts.fetch_add(1, Ordering::Relaxed);
    }

    /// **A mutant, for the loom model only**: consume `dst.len()` frames of channel 0 but store `read` BEFORE copying
    /// them out, so the producer may overwrite them during the copy. `loom_stream_ring.rs` must find the race.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn read_after_release_mutant(&mut self, dst: &mut [f32]) -> usize {
        let avail = {
            let w = self.window();
            w.avail
        };
        let n = (dst.len() as u64).min(avail) as usize;
        let first = self.read;
        self.read += dst.len() as u64;
        self.ring.read.store(self.read, Ordering::Release);
        let cap = self.ring.cap;
        for (i, d) in dst[..n].iter_mut().enumerate() {
            let slot = ((first + i as u64) % cap) as usize;
            // SAFETY: none: this is the broken variant the loom model must catch.
            unsafe { self.ring.storage.read_run(slot, std::slice::from_mut(d)) };
        }
        n
    }
}

/// The producing end: the stream thread's. Unique.
pub struct StreamProducer {
    ring: Arc<StreamRing>,
    tag: u16,
    write: u64,
}

impl StreamProducer {
    /// The shared ring.
    pub fn ring(&self) -> &StreamRing {
        &self.ring
    }

    /// The epoch the producer fills.
    pub fn tag(&self) -> u16 {
        self.tag
    }

    /// The next frame the producer writes (stream time).
    pub fn write_frame(&self) -> u64 {
        self.write
    }

    /// If the consumer has switched epochs, follow it: the producer's run restarts at the epoch's first frame, empty.
    /// Returns the new `(tag, first frame)`.
    pub fn follow_epoch(&mut self) -> Option<(u16, u64)> {
        let e = self.ring.epoch.load(Ordering::Acquire);
        if tag_of(e) == self.tag {
            return None;
        }
        self.tag = tag_of(e);
        self.begin_run(frame_of(e));
        Some((self.tag, self.write))
    }

    /// The consumer's read position.
    pub fn consumer_read(&self) -> u64 {
        self.ring.read.load(Ordering::Acquire)
    }

    /// Restart the run at `frame` (stream time), at or past the current write position: used when the consumer ran
    /// past the producer (D2: the producer skips ahead). Frames before it count as absent.
    pub fn skip_to(&mut self, frame: u64) {
        if frame > self.write {
            self.begin_run(frame);
        }
    }

    fn begin_run(&mut self, frame: u64) {
        self.write = frame.min(NO_FRAME - 1);
        self.ring
            .start
            .store(pack(self.tag, self.write), Ordering::Release);
        self.ring
            .write
            .store(pack(self.tag, self.write), Ordering::Release);
    }

    /// Frames the producer may write now (0 when the ring is full).
    pub fn room(&self) -> u64 {
        let r = self.ring.read.load(Ordering::Acquire);
        (r + self.ring.cap)
            .saturating_sub(self.write)
            .min(self.ring.cap)
    }

    /// Set the epoch's natural end (a non-looping plan): call it before the push that reaches it, so the consumer
    /// never mistakes the end for lateness.
    pub fn set_end(&mut self, frame: u64) {
        self.ring
            .end
            .store(pack(self.tag, frame.min(NO_FRAME)), Ordering::Release);
    }

    /// Write the next frames: `chans[c]` is channel `c`'s run (all the same length; missing channels are left as
    /// they are), at most [`room`](Self::room) frames, then publish them. Returns the frames written.
    pub fn push(&mut self, chans: &[&[f32]]) -> usize {
        let n = self.write_slots(chans);
        self.write += n as u64;
        self.ring
            .write
            .store(pack(self.tag, self.write), Ordering::Release);
        n
    }

    /// **A mutant, for the loom model only**: [`push`](Self::push) with the publishing store `Relaxed`, so the slot
    /// writes are not ordered before it. `loom_stream_ring.rs` must find the race.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn push_relaxed_mutant(&mut self, chans: &[&[f32]]) -> usize {
        let n = self.write_slots(chans);
        self.write += n as u64;
        self.ring
            .write
            .store(pack(self.tag, self.write), Ordering::Relaxed);
        n
    }

    fn write_slots(&mut self, chans: &[&[f32]]) -> usize {
        let len = chans.iter().map(|c| c.len()).min().unwrap_or(0) as u64;
        let n = len.min(self.room()) as usize;
        if n == 0 {
            return 0;
        }
        let cap = self.ring.cap;
        let slot = (self.write % cap) as usize;
        let head = n.min(cap as usize - slot);
        for (c, src) in chans.iter().take(self.ring.channels).enumerate() {
            let base = c * cap as usize;
            // SAFETY: frames [write, write + n) are below read + cap (room, Acquire on read), so the consumer has
            // released their slots and reads none of them until the Release store of `write` that follows (contract);
            // this handle is the only producer. Both runs are inside channel c's slots.
            unsafe {
                self.ring.storage.write_run(base + slot, &src[..head]);
                self.ring.storage.write_run(base, &src[head..n]);
            }
        }
        n
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    struct Hd {
        g: u64,
        due: u64,
    }

    #[test]
    fn newest_wins_and_settle_reports_adoption() {
        let (mut publ, mut take) = mailbox::<Hd, Vec<u32>>(64);
        publ.publish(Hd { g: 1, due: 0 }, vec![1]);
        // Control replaces it before the callback looks: retracted, payload moved back.
        match publ.settle().unwrap() {
            Settled::Retracted(h, p) => assert_eq!((h.g, p), (1, vec![1])),
            Settled::Adopted => panic!("not taken"),
        }
        assert_eq!(publ.drop_list_len(), 1);
        publ.publish(Hd { g: 2, due: 0 }, vec![2]);
        let peek = take.peek().unwrap();
        assert_eq!(peek.header().g, 2);
        assert!(!publ.poll_adopted(), "still in the mailbox");
        let taken = peek.take().unwrap();
        assert!(publ.poll_adopted());
        assert!(!publ.outstanding());
        assert_eq!(taken.payload(), &vec![2]);
        assert!(
            matches!(publ.settle().unwrap(), Settled::Adopted),
            "nothing outstanding after the poll"
        );
        assert_eq!(publ.reclaim(), 1, "epoch has not moved");
        take.end_cycle();
        assert_eq!(publ.reclaim(), 0);
        let (h, p) = taken.into_parts();
        assert_eq!((h.g, p), (2, vec![2]));
    }

    #[test]
    fn drop_list_bound_refuses_settle_without_touching_the_slot() {
        let (mut publ, mut take) = mailbox::<Hd, u32>(2);
        for g in 0..2 {
            publ.publish(Hd { g, due: 0 }, g as u32);
            assert!(matches!(publ.settle().unwrap(), Settled::Retracted(..)));
        }
        publ.publish(Hd { g: 9, due: 0 }, 9);
        assert!(publ.drop_list_full());
        assert_eq!(publ.settle().err(), Some(DropListFull));
        // The box in the mailbox is still adoptable.
        assert_eq!(take.peek().unwrap().header().g, 9);
        take.end_cycle();
        assert_eq!(publ.reclaim(), 0);
        assert!(matches!(
            publ.settle().unwrap(),
            Settled::Retracted(Hd { g: 9, .. }, 9)
        ));
    }

    #[test]
    fn ring_is_fifo_bounded_and_drops_leftovers() {
        let (mut tx, mut rx) = ring::<Box<u32>>(3);
        assert_eq!(tx.capacity(), 4);
        for i in 0..4 {
            tx.push(Box::new(i)).unwrap();
        }
        assert!(!tx.has_room());
        assert_eq!(*tx.push(Box::new(9)).unwrap_err(), 9);
        assert_eq!(*rx.pop().unwrap(), 0);
        tx.push(Box::new(4)).unwrap();
        for i in 1..5 {
            assert_eq!(*rx.pop().unwrap(), i);
        }
        assert!(rx.pop().is_none());
        tx.push(Box::new(5)).unwrap();
        drop((tx, rx)); // the leftover is dropped (Miri/ASan would flag a leak or double free)
    }

    /// The *Rings* contract's bounded drain: a drain takes what was published when it began (one load of `tail`), never
    /// what the producer publishes while it runs, so it can never chase a producer. A pop loop, which reloads `tail`
    /// whenever it catches up, takes the later batch too: that is the unbounded drain the callback no longer uses.
    #[test]
    fn a_drain_takes_what_was_published_when_it_began_and_never_chases_the_producer() {
        let (mut tx, mut rx) = ring::<u32>(8);
        assert!(tx.push_all(&[1, 2, 3]));
        let mut d = rx.drain();
        assert_eq!(d.next(), Some(1));
        // The producer publishes again mid-drain.
        assert!(tx.push_all(&[4, 5]));
        assert_eq!(
            d.collect::<Vec<_>>(),
            vec![2, 3],
            "the drain ends where it began"
        );
        assert_eq!(rx.drain().collect::<Vec<_>>(), vec![4, 5], "the next drain");
        assert_eq!(rx.drain().next(), None);
        // The pop loop, for contrast: it reloads `tail` and takes the batch published while it ran.
        assert!(tx.push_all(&[6, 7]));
        let mut got = vec![rx.pop().unwrap()];
        assert!(tx.push_all(&[8]));
        while let Some(v) = rx.pop() {
            got.push(v);
        }
        assert_eq!(got, vec![6, 7, 8]);
    }

    /// A drain takes at most the ring's capacity, even against a producer that tries to refill every slot at once:
    /// the drain hands no slot back until it ends (one `head` store, in its drop), so the producer finds the ring full
    /// throughout, and the slots come back together after it.
    #[test]
    fn a_drain_is_bounded_by_the_capacity_against_a_producer_that_keeps_publishing() {
        let (mut tx, mut rx) = ring::<u32>(4);
        let mut next = 0u32;
        while tx.push(next).is_ok() {
            next += 1;
        }
        assert_eq!(next, 4);
        let mut taken = 0;
        for v in rx.drain() {
            assert_eq!(v, taken);
            taken += 1;
            // The producer tries to publish again at once: no slot is back yet, though this one was read out.
            assert!(!tx.has_room(), "a slot was handed back mid-drain");
            assert_eq!(tx.push(next), Err(next));
        }
        assert_eq!(taken, 4, "one drain, one capacity's worth");
        // The drain's one head store gave every slot back.
        for v in 4..8 {
            assert!(tx.push(v).is_ok());
        }
        assert_eq!(rx.drain().collect::<Vec<_>>(), vec![4, 5, 6, 7]);
        // A drain dropped part way gives back what it took, no more.
        assert!(tx.push_all(&[8, 9, 10]));
        assert_eq!(rx.drain().next(), Some(8));
        assert!(tx.push(11).is_ok() && tx.push(12).is_ok() && !tx.has_room());
        assert_eq!(rx.drain().collect::<Vec<_>>(), vec![9, 10, 11, 12]);
    }

    /// A drain leaked with `mem::forget` (safe Rust) never stores its `head`; the consumer's drop does, so every entry
    /// is dropped exactly once: those the drain moved out by their taker, the rest by the ring.
    #[test]
    fn a_leaked_drain_drops_no_entry_twice() {
        use std::sync::atomic::AtomicUsize as Count;
        struct D(std::sync::Arc<Count>);
        impl Drop for D {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let drops = std::sync::Arc::new(Count::new(0));
        let (mut tx, mut rx) = ring::<D>(4);
        for _ in 0..3 {
            assert!(tx.push(D(drops.clone())).is_ok());
        }
        let mut d = rx.drain();
        drop(d.next());
        drop(d.next());
        std::mem::forget(d);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        drop((tx, rx));
        assert_eq!(drops.load(Ordering::Relaxed), 3, "each entry dropped once");
    }

    /// A batch over the ring is the caller's error (debug); in a release build it is refused, nothing written.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "can never be one publication")
    )]
    fn a_batch_over_the_ring_is_refused() {
        let (mut tx, mut rx) = ring::<u32>(4);
        assert!(!tx.push_all(&[0; 5]));
        assert!(rx.pop().is_none());
        assert!(
            tx.push_all(&[0; 4]),
            "a batch of the ring's size fits an empty ring"
        );
    }

    #[test]
    fn owner_word_excludes_and_counts_late_calls() {
        let ex = Arc::new(Exclusive::new(0u32));
        {
            let mut g = ex.enter().unwrap();
            g.with(|v| *v += 1);
            assert!(
                Exclusive::claim(&ex).is_none(),
                "control must not claim during a cycle"
            );
        }
        let mut c = Exclusive::claim(&ex).unwrap();
        assert_eq!(ex.owner(), Owner::Control);
        assert_eq!(ex.enter().err(), Some(Late));
        assert_eq!(ex.late_calls(), 1);
        c.with(|v| *v += 10);
        drop(c);
        ex.enter().unwrap().with(|v| assert_eq!(*v, 11));
        assert_eq!(Arc::try_unwrap(ex).ok().unwrap().into_inner(), 11);
    }

    fn frames(from: u64, n: usize) -> Vec<f32> {
        (0..n).map(|i| (from + i as u64) as f32).collect()
    }

    #[test]
    fn stream_ring_wraps_keeps_time_and_counts_absent_frames_of_an_old_epoch() {
        let (mut p, mut c, ring) = stream_ring(8, 2).unwrap();
        assert_eq!(
            (ring.capacity_frames(), ring.channels(), ring.bytes()),
            (8, 2, 64)
        );
        assert!(ring.is_wired() || ring.lock_error().is_some());
        let l = frames(0, 6);
        let r: Vec<f32> = l.iter().map(|x| -x).collect();
        assert_eq!(p.push(&[&l, &r]), 6);
        assert_eq!((p.room(), ring.fill()), (2, 6));
        {
            let w = c.window();
            assert_eq!((w.avail, w.read, w.playable()), (6, 0, 6));
            let mut out = [0f32; 4];
            assert_eq!(w.copy(1, 2, &mut out), 4);
            assert_eq!(out, [-2.0, -3.0, -4.0, -5.0]);
            assert_eq!(w.copy(2, 0, &mut out), 0, "no channel 2");
        }
        c.advance(5);
        // 7 frames of room: wrap around the end of the slots.
        let l = frames(6, 7);
        assert_eq!(p.push(&[&l, &l]), 7);
        assert_eq!(p.room(), 0);
        assert_eq!(p.push(&[&l, &l]), 0, "full");
        let mut out = [0f32; 8];
        let w = c.window();
        assert_eq!(w.avail, 8);
        assert_eq!(w.copy(0, 0, &mut out), 8);
        assert_eq!(out, [5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0]);
        // The consumer keeps time past the producer: nothing is available; the producer skips ahead.
        c.advance(20);
        assert_eq!(c.window().avail, 0);
        p.skip_to(p.consumer_read() + 2);
        assert_eq!(p.write_frame(), 27);
        p.push(&[&frames(27, 4), &frames(27, 4)]);
        assert_eq!(
            c.window().avail,
            0,
            "frames before the run's start are absent"
        );
        c.advance(2);
        assert_eq!((c.read_frame(), c.window().avail), (27, 4));
        // A relocation: the old epoch's frames are absent at once; the producer follows and refills.
        c.relocate(1);
        assert_eq!((c.window().avail, ring.fill()), (0, 0));
        assert_eq!(p.follow_epoch(), Some((1, 27)));
        assert_eq!(p.follow_epoch(), None);
        p.push(&[&[100.0, 101.0], &[0.0, 0.0]]);
        let w = c.window();
        assert_eq!(w.avail, 2);
        let mut o = [0f32; 2];
        w.copy(0, 0, &mut o);
        assert_eq!(o, [100.0, 101.0]);
        assert_eq!(ring.consumer_epoch(), (1, 27));
    }

    #[test]
    fn stream_ring_end_and_kill_shorten_what_plays() {
        let (mut p, c, ring) = stream_ring(16, 1).unwrap();
        p.set_end(10);
        p.push(&[&frames(0, 12)]);
        let w = c.window();
        assert_eq!((w.avail, w.end, w.playable()), (12, 10, 10));
        ring.kill(7);
        ring.kill(9); // only earlier
        assert_eq!(ring.killed_at(), Some(7));
        assert_eq!(c.window().playable(), 7);
        // An end of another epoch does not apply.
        let mut c = c;
        c.relocate(3);
        assert_eq!(c.window().end, u64::MAX);
        c.note_late_start();
        assert_eq!(ring.late_starts(), 1);
    }
}

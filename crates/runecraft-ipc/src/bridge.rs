//! The plugin-host child bridge's FFI surface: the unlinked shm regions and the child page, the
//! doorbell (`os_sync_wake_by_address_all`), the supervisor's and the child's waits, the time-constraint policy of a
//! chain thread, and the mach channel (route B's registered port, route A's bootstrap name, port messages).
//! The spawn itself, with its registration window, is `process::spawn_stdio_only`.
//!
//! # SAFETY contract of this module
//!
//! **Mappings** ([`Mapping`]).
//! - [`Mapping::create`] does `shm_open(O_CREAT | O_EXCL | O_RDWR, 0600)` on a fresh name, `shm_unlink` at once (no
//!   name outlives the call), one `ftruncate`, and one `mmap(MAP_SHARED, PROT_READ | PROT_WRITE)` of the whole
//!   length. [`unix::MappingExt::from_fd`] maps a received descriptor (the child side) after `fstat` proves the object is at
//!   least the length the caller's own geometry says. Either mapping is page aligned, never resized, and unmapped only
//!   in `Drop`; every reference handed out borrows the `Mapping`, so none outlives it.
//! - Access is **only** through `AtomicU32` / `AtomicU64` at 4- / 8-aligned offsets that the accessors bounds-check
//!   against the length (a violation panics: it is a bug of the caller's geometry, never of the peer). There is no
//!   `&[u8]`, no `&mut` and no plain load or store into the mapping. `AtomicU32` / `AtomicU64` have the in-memory
//!   representation of `u32` / `u64`, every bit pattern is valid, and the peer process accesses the same words with
//!   atomics or plain stores of the same width, so a peer that breaks the protocol races on atomics (defined), never
//!   on non-atomic memory. **Every value read is untrusted**: the accessors return raw integers that the caller
//!   clamps (summoner-rt's region views do).
//!
//! **Doorbell and waits.** `ring` is the callback's only syscall (N1): `os_sync_wake_by_address_all(addr, 8,
//! SHARED)` on a borrowed `&AtomicU64` (8-aligned by type, live for the call by the borrow). It allocates nothing in
//! user space and never panics; `ENOENT` (no waiter) is success. The waits and the single wake ([`sync`]) block or
//! wake a peer and are for the supervisor, the render worker and the child; the realtime code may not name them (the
//! graph crate's clippy list bans them).
//!
//! **Mach ports** ([`MachReceive`], [`MachSend`]). Each value owns exactly one user reference of one right in this
//! task and releases it in `Drop` (`mach_port_mod_refs(RECEIVE, -1)` / `mach_port_deallocate`). Messages are built
//! in local `#[repr(C, packed(4))]` structs whose layout is the kernel's (`mach_msg_header_t`, one
//! `mach_msg_port_descriptor_t`, a `u64` token; the audit trailer on receive), sized with `size_of`, and every right a
//! received message carries is wrapped at once (or destroyed with `mach_msg_destroy` when the message is not ours).
//! `mach_ports_register` is called only by `os::spawn_stdio_only`, which unregisters on every return path.
//!
//! On Linux the doorbell and its waits are a shared futex on the low 32 bits of each 64-bit word (`bridge/linux.rs`);
//! the mach channel reports `Unsupported` off macOS.

use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
// (`Ordering` is the unix bodies' and the tests'.)
#[cfg_attr(windows, allow(unused_imports))]
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(unix)]
use std::time::Duration;

// ---------------------------------------------------------------------------------------------------------------------
// Mappings
// ---------------------------------------------------------------------------------------------------------------------

/// The page the bridge rounds regions to (16 KiB, the arm64 page).
pub const PAGE: usize = 16 * 1024;

#[cfg(unix)]
static NEXT_NAME: AtomicU32 = AtomicU32::new(0);

/// A shared mapping of an unlinked shm object (a chain region or the child page).
pub struct Mapping {
    ptr: NonNull<u8>,
    len: usize,
    /// The mapping wired in place ([`Mapping::wire`]); dropped (`munlock`) before the `munmap`.
    wired: std::sync::Mutex<Option<runecraft_rt::os::WiredRange>>,
}

// SAFETY: the mapping is shared memory accessed only through atomics; the pointer and length never change after
// creation, and Drop runs once.
unsafe impl Send for Mapping {}
// SAFETY: as above: `&Mapping` hands out only `&AtomicU32` / `&AtomicU64`, which are Sync.
unsafe impl Sync for Mapping {}

impl std::fmt::Debug for Mapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mapping({} bytes)", self.len)
    }
}

#[cfg(unix)]
fn set_cloexec(fd: BorrowedFd<'_>) {
    // SAFETY: fd is open for the call; F_SETFD takes an int flag.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
}

#[cfg(unix)]
fn map_fd(fd: BorrowedFd<'_>, len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: a fresh shared RW mapping of `len` bytes of an open descriptor at offset 0; the kernel picks the address,
    // so nothing existing is replaced.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(p.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))
}

impl Mapping {
    /// Creation: `shm_open("/rc-cb-<pid>-<n>", O_CREAT | O_EXCL | O_RDWR, 0600)`, `shm_unlink` at once, one
    /// `ftruncate` to `len` (rounded up to [`PAGE`]), `mmap`. Returns the mapping (zero-filled) and the object that
    /// travels to the child: on unix the close-on-exec descriptor, given read-write, that rides
    /// `SCM_RIGHTS` exactly as before.
    #[cfg(unix)]
    pub fn create(len: usize) -> io::Result<(Mapping, crate::channel::Transferable)> {
        let (m, fd) = Mapping::create_fd(len)?;
        Ok((
            m,
            crate::channel::unix::TransferableExt::from_fd(fd, crate::channel::Access::ReadWrite),
        ))
    }

    /// The peer side: map a received object of at least `len` bytes (the length the caller's geometry
    /// gives), which this consumes. On unix: [`unix::MappingExt::from_fd`]'s `fstat` length check and `mmap`; the descriptor
    /// closes once mapped (a shared mapping outlives it).
    #[cfg(unix)]
    pub fn from_transferable(t: crate::channel::Transferable, len: usize) -> io::Result<Mapping> {
        let fd = crate::channel::unix::TransferableExt::into_fd(t);
        Mapping::from_fd_unix(fd.as_fd(), len)
    }

    /// [`Mapping::create`]'s unix body: the mapping and its raw descriptor.
    #[cfg(unix)]
    fn create_fd(len: usize) -> io::Result<(Mapping, OwnedFd)> {
        let len = len.max(1).div_ceil(PAGE) * PAGE;
        let pid = std::process::id();
        let mut tries = 0;
        let fd = loop {
            let n = NEXT_NAME.fetch_add(1, Ordering::Relaxed);
            let name = std::ffi::CString::new(format!("/rc-cb-{pid}-{n}")).expect("no NUL");
            debug_assert!(name.as_bytes().len() <= 24, "PSHMNAMLEN headroom");
            // SAFETY: name is NUL-terminated and live; macOS's variadic shm_open takes the mode promoted to c_uint.
            #[cfg(target_os = "macos")]
            let raw = unsafe {
                libc::shm_open(
                    name.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    0o600 as libc::c_uint,
                )
            };
            // SAFETY: as above (Linux takes a mode_t).
            #[cfg(target_os = "linux")]
            let raw = unsafe {
                libc::shm_open(
                    name.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    0o600,
                )
            };
            if raw < 0 {
                let e = io::Error::last_os_error();
                tries += 1;
                if e.raw_os_error() == Some(libc::EEXIST) && tries < 16 {
                    continue;
                }
                return Err(e);
            }
            // SAFETY: shm_open returned a fresh descriptor nothing else owns; the name is unlinked at once, so a crash
            // on either side leaves nothing behind.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: name is NUL-terminated and live.
            unsafe { libc::shm_unlink(name.as_ptr()) };
            break fd;
        };
        set_cloexec(fd.as_fd());
        // SAFETY: fd is the open object just created; the size is positive.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let ptr = map_fd(fd.as_fd(), len)?;
        // No page faults on the realtime path: the callback writes these pages; touch each one here, on the creating thread, so its
        // first store does not fault on the audio thread.
        // SAFETY: a fresh, zero-filled RW mapping of `len` bytes that only this call can reach yet (the descriptor has
        // not left it), so a zero byte stored anywhere in it changes nothing.
        unsafe { runecraft_rt::os::prefault_raw(ptr.as_ptr(), len) };
        Ok((
            Mapping {
                ptr,
                len,
                wired: std::sync::Mutex::new(None),
            },
            fd,
        ))
    }

    /// The child side by descriptor (the unix body of [`Mapping::from_transferable`], public as
    /// [`unix::MappingExt::from_fd`]): map a received descriptor of at least `len` bytes.
    #[cfg(unix)]
    fn from_fd_unix(fd: BorrowedFd<'_>, len: usize) -> io::Result<Mapping> {
        // SAFETY: an all-zero stat is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open for the call; st is a live out-parameter.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // The mutation check (never in a normal build): the length check skipped.
        // `a_mapping_travels_as_a_transferable_and_its_length_is_checked` must fail.
        if ((st.st_size as u64) < len as u64 || len == 0) && !cfg!(mutant_mapping_len_unchecked) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "shm object is {} bytes, the geometry needs {len}",
                    st.st_size
                ),
            ));
        }
        let ptr = map_fd(fd, len)?;
        Ok(Mapping {
            ptr,
            len,
            wired: std::sync::Mutex::new(None),
        })
    }

    /// The mapping's length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Wire this process's view of the mapping in
    /// place (`mlock`), counted in `os::wired_range_bytes`. Idempotent: the bytes wired (page-rounded). A refusal
    /// leaves it unwired and usable, as `LockedRegion`'s. Control / message thread only (a syscall).
    pub fn wire(&self) -> Result<usize, runecraft_rt::os::LockError> {
        let mut g = self
            .wired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(w) = g.as_ref() {
            return Ok(w.len());
        }
        // SAFETY: this mapping's own range, mapped until `Drop`, which drops the guard before its `munmap` (the
        // section contract of `os::wire_range`).
        let w = unsafe { runecraft_rt::os::wire_range(self.ptr.as_ptr(), self.len) }?;
        let n = w.len();
        *g = Some(w);
        Ok(n)
    }

    /// The bytes [`Mapping::wire`] wired (0: not wired).
    pub fn wired_bytes(&self) -> usize {
        self.wired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |w| w.len())
    }

    /// Whether the mapping is 0 bytes long (never true of a mapping this module made).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `u32` word at `off` (4-aligned, inside the mapping; panics otherwise: a geometry bug).
    #[inline]
    pub fn u32(&self, off: usize) -> &AtomicU32 {
        assert!(off.is_multiple_of(4) && off + 4 <= self.len, "u32 at {off}");
        // SAFETY: the module contract: inside a live mapping, 4-aligned (the base is page aligned), any bit pattern
        // valid, accessed only atomically; the reference borrows self.
        unsafe { &*self.ptr.as_ptr().add(off).cast::<AtomicU32>() }
    }

    /// The `u64` word at `off` (8-aligned, inside the mapping).
    #[inline]
    pub fn u64(&self, off: usize) -> &AtomicU64 {
        assert!(off.is_multiple_of(8) && off + 8 <= self.len, "u64 at {off}");
        // SAFETY: as `u32`, 8-aligned.
        unsafe { &*self.ptr.as_ptr().add(off).cast::<AtomicU64>() }
    }

    /// `n` consecutive `u32` words from `off` (a plane, f32 samples as bits).
    #[inline]
    pub fn u32s(&self, off: usize, n: usize) -> &[AtomicU32] {
        assert!(
            off.is_multiple_of(4) && n.checked_mul(4).is_some_and(|b| off + b <= self.len),
            "u32 x {n} at {off}"
        );
        // SAFETY: as `u32`: n words inside the mapping, each a valid AtomicU32.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(off).cast::<AtomicU32>(), n) }
    }
}

#[cfg(unix)]
impl Drop for Mapping {
    fn drop(&mut self) {
        // unwire first, while the range is still this mapping's.
        drop(
            self.wired
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        // SAFETY: Drop runs once; every reference into the mapping borrowed self, so none is alive.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Doorbell and waits
// ---------------------------------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod os_sync {
    pub const WAIT_SHARED: u32 = 1;
    pub const WAKE_SHARED: u32 = 1;
    pub const OS_CLOCK_MACH_ABSOLUTE_TIME: u32 = 32;
    unsafe extern "C" {
        pub fn os_sync_wait_on_address(
            addr: *mut libc::c_void,
            value: u64,
            size: usize,
            flags: u32,
        ) -> libc::c_int;
        pub fn os_sync_wait_on_address_with_timeout(
            addr: *mut libc::c_void,
            value: u64,
            size: usize,
            flags: u32,
            clockid: u32,
            timeout_ns: u64,
        ) -> libc::c_int;
        pub fn os_sync_wake_by_address_any(
            addr: *mut libc::c_void,
            size: usize,
            flags: u32,
        ) -> libc::c_int;
        pub fn os_sync_wake_by_address_all(
            addr: *mut libc::c_void,
            size: usize,
            flags: u32,
        ) -> libc::c_int;
    }
}

#[cfg(target_os = "macos")]
#[inline]
#[cfg(unix)]
fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// The doorbell: wake every waiter on `word` (one ring group's hub). `Ok` when it woke someone or there was no
/// waiter (`ENOENT`); `Err(errno)` otherwise (the caller counts it). No allocation, no panic.
#[inline]
#[cfg(unix)]
pub(crate) fn ring(word: &AtomicU64) -> Result<(), i32> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: word is a live, 8-aligned u64 (the borrow); size 8 and the SHARED flag match every waiter's.
        let rc = unsafe {
            os_sync::os_sync_wake_by_address_all(word.as_ptr().cast(), 8, os_sync::WAKE_SHARED)
        };
        if rc >= 0 {
            return Ok(());
        }
        match errno() {
            libc::ENOENT => Ok(()),
            e => Err(e),
        }
    }
    #[cfg(target_os = "linux")]
    {
        linux::wake(word, i32::MAX)
    }
}

/// The waits and the single wake: supervisor, render worker and child only, never the callback.
pub mod sync {
    #[cfg_attr(windows, allow(unused_imports))]
    use super::*;

    /// How a wait ended.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Waited {
        /// Woken, or the word no longer held `expected` when the kernel compared it (the lost-wakeup guard). An
        /// interrupted wait (`EINTR`) is one too: a spurious return, which the caller re-checks.
        Woken,
        /// The timeout passed with no wake.
        TimedOut,
        /// The OS wait itself failed (an errno the wait call does not document as a wake or a timeout; on Windows a
        /// `WAIT_FAILED`). The word may or may not have moved: the caller re-checks it, and must not wait again at
        /// once in a loop (it would spin).
        Failed(WaitError),
    }

    /// A wait that failed at the OS level: the errno of the wait call. `Copy` and allocation-free, as
    /// [`WakeError`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WaitError(pub(crate) i32);

    impl WaitError {
        /// The errno (on Windows, `GetLastError`'s code).
        pub fn errno(self) -> i32 {
            self.0
        }
    }

    impl std::fmt::Display for WaitError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "the doorbell's wait failed (errno {})", self.0)
        }
    }

    impl std::error::Error for WaitError {}

    /// A wait call's failure, read from errno: an interruption is a (spurious) wake, the timeout is a timeout, any
    /// other errno is [`Waited::Failed`]. No allocation (errno is a thread-local read).
    #[cfg(target_os = "macos")]
    #[inline]
    fn failed_wait(timed: bool) -> Waited {
        match errno() {
            libc::EINTR => Waited::Woken,
            libc::ETIMEDOUT if timed => Waited::TimedOut,
            // The mutation check (never in a normal build): a failed wait reads as a wake.
            _ if cfg!(mutant_wait_failed_ignored) => Waited::Woken,
            e => Waited::Failed(WaitError(e)),
        }
    }

    /// Wake one waiter on `word` (a parked chain's `seq`, a render set's `seq` or `ack`).
    #[cfg(unix)]
    pub(crate) fn wake_one(word: &AtomicU64) -> Result<(), i32> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: as `ring`.
            let rc = unsafe {
                os_sync::os_sync_wake_by_address_any(word.as_ptr().cast(), 8, os_sync::WAKE_SHARED)
            };
            if rc >= 0 || errno() == libc::ENOENT {
                Ok(())
            } else {
                Err(errno())
            }
        }
        #[cfg(target_os = "linux")]
        {
            super::linux::wake(word, 1)
        }
    }

    /// Block while `word == expected` (returns at once if it already differs). Spurious returns are possible; the
    /// caller re-checks its condition.
    #[cfg(unix)]
    pub(crate) fn wait(word: &AtomicU64, expected: u64) -> Waited {
        #[cfg(target_os = "macos")]
        {
            wait_flags(word, expected, os_sync::WAIT_SHARED)
        }
        #[cfg(target_os = "linux")]
        {
            super::linux::wait(word, expected)
        }
    }

    /// [`wait`]'s body with its flags: the shared flag in every caller; the unit test's seam passes an invalid one to
    /// make the OS call fail.
    #[cfg(target_os = "macos")]
    fn wait_flags(word: &AtomicU64, expected: u64, flags: u32) -> Waited {
        // SAFETY: word is a live, 8-aligned u64 (the borrow) for the whole call; size and flag match the wakers'
        // (an invalid flag is refused by the call with EINVAL, nothing else).
        let rc =
            unsafe { os_sync::os_sync_wait_on_address(word.as_ptr().cast(), expected, 8, flags) };
        if rc >= 0 {
            Waited::Woken
        } else {
            failed_wait(false)
        }
    }

    /// The seam of the failed-wait test: [`wait`] with any flags.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn wait_with_flags_for_tests(word: &AtomicU64, expected: u64, flags: u32) -> Waited {
        wait_flags(word, expected, flags)
    }

    /// As [`wait`], at most `timeout` (rounded up to 1 µs).
    #[cfg(unix)]
    pub(crate) fn wait_timeout(word: &AtomicU64, expected: u64, timeout: Duration) -> Waited {
        #[cfg(target_os = "macos")]
        {
            let ns = (timeout.as_nanos() as u64).max(1000);
            // SAFETY: as `wait`; the clock id is the documented mach absolute clock and the timeout is non-zero.
            let rc = unsafe {
                os_sync::os_sync_wait_on_address_with_timeout(
                    word.as_ptr().cast(),
                    expected,
                    8,
                    os_sync::WAIT_SHARED,
                    os_sync::OS_CLOCK_MACH_ABSOLUTE_TIME,
                    ns,
                )
            };
            if rc >= 0 {
                Waited::Woken
            } else {
                failed_wait(true)
            }
        }
        #[cfg(target_os = "linux")]
        {
            super::linux::wait_timeout(word, expected, timeout)
        }
    }
}

/// Which wake a [`Doorbell`] makes: every waiter (a ring group's hub, which one thread per chain waits on) or one
/// waiter (a region's `seq` and `ack` words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DoorbellKind {
    /// `os_sync_wake_by_address_all` (`ring`).
    FanOut,
    /// `os_sync_wake_by_address_any` (`sync::wake_one`).
    One,
}

/// The Linux bodies of the doorbell and its waits: a shared futex on each word's low 32 bits.
#[cfg(target_os = "linux")]
mod linux;
/// The Windows bodies (the Windows port's file; not built until it is written).
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os_bell;
/// The doorbell waits that failed in this process and the last OS error (Windows: a failed wait reads as a timeout).
#[cfg(windows)]
pub use windows::wait_failures;

/// The OS half of one doorbell: on unix nothing (the kernel compares the shared word itself), so a ZST;
/// on Windows (`bridge/windows.rs`) the event or the FanOut slots' events and the registration mask's owner.
#[cfg(unix)]
mod os_bell {
    /// The owned half: nothing on unix.
    #[derive(Debug, Default)]
    pub(super) struct Bell;

    /// The borrowed half a [`super::Waker`] carries: nothing on unix (no byte added to the callback's handle).
    #[derive(Clone, Copy, Debug)]
    pub(super) struct BellRef<'a>(std::marker::PhantomData<&'a Bell>);

    impl Bell {
        #[inline]
        pub(super) fn borrow(&self) -> BellRef<'_> {
            BellRef(std::marker::PhantomData)
        }
    }

    /// One FanOut waiter's own half: nothing on unix (every waiter waits on the shared word).
    #[derive(Debug, Default)]
    pub(super) struct WaiterBell;

    /// A [`super::HubSet`]'s OS half: nothing on unix (each group's hub is its shared word); on Windows
    /// (`bridge/windows.rs`, the Windows port's) the section holding the groups' FanOut registration masks.
    #[derive(Debug, Default)]
    pub(super) struct HubSetOs;
}

/// The owned doorbell of one shared word: its kind and its OS half. Not `Copy`, not
/// `Clone`: whoever owns the word's mapping ([`Mapping`], through a region or the child page) owns its doorbell, and
/// the realtime code holds only the borrowed [`Waker`]. On unix the OS half is empty, so a doorbell is its kind alone.
///
/// ```compile_fail
/// fn copy<T: Copy>() {}
/// copy::<runecraft_ipc::bridge::Doorbell>();
/// ```
/// ```compile_fail
/// fn clone<T: Clone>() {}
/// clone::<runecraft_ipc::bridge::Doorbell>();
/// ```
#[derive(Debug)]
pub struct Doorbell {
    kind: DoorbellKind,
    os: os_bell::Bell,
}

/// A FanOut ring group holds at most this many registered waiters (one per chain: a u64 mask on Windows).
pub const FAN_SLOTS: u8 = 64;

/// A 65th waiter of one ring group: refused, and nothing registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TooManyWaiters {
    /// The slot asked for.
    pub slot: u8,
}

impl TooManyWaiters {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(slot: u8) -> TooManyWaiters {
        TooManyWaiters { slot }
    }
}

impl std::fmt::Display for TooManyWaiters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "fan-out slot {} is past the {FAN_SLOTS} waiters a ring group holds",
            self.slot
        )
    }
}

impl std::error::Error for TooManyWaiters {}

impl Doorbell {
    /// The doorbell of a word this process creates (the host application's region or page).
    #[cfg(unix)]
    pub fn create(kind: DoorbellKind) -> io::Result<Doorbell> {
        Ok(Doorbell {
            kind,
            os: os_bell::Bell,
        })
    }

    /// The peer's doorbell of a received word, taking its OS objects from `objs` (on unix it takes none).
    #[cfg(unix)]
    pub fn from_transferables(
        kind: DoorbellKind,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<Doorbell> {
        let _ = objs;
        Ok(Doorbell {
            kind,
            os: os_bell::Bell,
        })
    }

    /// The OS objects the peer's [`Doorbell::from_transferables`] needs, to send beside the mapping: none on unix, so
    /// a frame carries exactly its mapping (`region + doorbell.transferables()`).
    #[cfg(unix)]
    pub fn transferables(&self) -> io::Result<Vec<crate::channel::Transferable>> {
        Ok(Vec::new())
    }

    /// Its kind.
    #[inline]
    pub fn kind(&self) -> DoorbellKind {
        self.kind
    }

    /// The borrowed handle of this doorbell on `word` (the word its owner maps): what the callback rings.
    #[inline]
    pub fn waker<'a>(&'a self, word: &'a AtomicU64) -> Waker<'a> {
        Waker {
            word,
            kind: self.kind,
            os: self.os.borrow(),
        }
    }

    /// FanOut only: waiter `slot`'s own endpoint and the objects its process needs (none on unix, where every waiter
    /// waits on the shared word). A slot past [`FAN_SLOTS`] is [`TooManyWaiters`], with nothing registered.
    #[cfg(unix)]
    pub fn endpoint(
        &self,
        slot: u8,
    ) -> Result<(FanOutEndpoint, Vec<crate::channel::Transferable>), TooManyWaiters> {
        // The mutation check (never in a normal build): every slot is accepted.
        // `a_65th_waiter_is_too_many_and_nothing_is_registered` must fail.
        if slot >= FAN_SLOTS && !cfg!(mutant_endpoint_unbounded) {
            return Err(TooManyWaiters { slot });
        }
        Ok((
            FanOutEndpoint {
                slot,
                os: os_bell::WaiterBell,
            },
            Vec::new(),
        ))
    }
}

/// The most ring groups a [`HubSet`] holds (its Windows section carries one u64 FanOut mask per group).
const HUB_SET_MAX_GROUPS: u8 = 64;

/// The FanOut doorbells of a child page's ring groups, as one set: the host application's side creates it, the child
/// opens it from the objects that travel with its page.
///
/// - **unix:** no object. [`HubSet::create`] returns none, so the page's frame carries exactly what it carried before;
///   [`HubSet::doorbell`] is a plain [`DoorbellKind::FanOut`] doorbell, the kernel comparing each group's hub word
///   itself.
/// - **Windows** (the Windows port's body): one section, `[u32 magic "RHUB", u16 version 1, u16 groups]` then one
///   u64 registration mask per group (8 + 8 x groups bytes, page-rounded), which each group's doorbell and its
///   endpoints share.
#[derive(Debug)]
#[non_exhaustive]
pub struct HubSet {
    groups: u8,
    #[allow(dead_code)] // the Windows body's
    os: os_bell::HubSetOs,
}

fn hub_set_groups(groups: u8) -> io::Result<()> {
    if groups == 0 || groups > HUB_SET_MAX_GROUPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a hub set holds 1..={HUB_SET_MAX_GROUPS} ring groups, not {groups}"),
        ));
    }
    Ok(())
}

impl HubSet {
    /// The host application's side: a hub set of `groups` ring groups (1..=64) and the objects the child needs to open
    /// it (none on unix). `InvalidInput` for 0 or more than 64 groups; an OS failure is its error.
    #[cfg(unix)]
    pub fn create(groups: u8) -> io::Result<(HubSet, Vec<crate::channel::Transferable>)> {
        hub_set_groups(groups)?;
        Ok((
            HubSet {
                groups,
                os: os_bell::HubSetOs,
            },
            Vec::new(),
        ))
    }

    /// The child's side: the hub set of `groups` ring groups, taking its objects from the front of `objs` (none on
    /// unix). `InvalidInput` for 0 or more than 64 groups; on Windows a missing, short or mismatched section is
    /// `InvalidData`, naming what differs.
    #[cfg(unix)]
    pub fn from_transferables(
        groups: u8,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<HubSet> {
        let _ = objs;
        hub_set_groups(groups)?;
        Ok(HubSet {
            groups,
            os: os_bell::HubSetOs,
        })
    }

    /// Its ring groups.
    #[inline]
    pub fn groups(&self) -> u8 {
        self.groups
    }

    /// Group `group`'s FanOut doorbell (bound to its mask on Windows). A group outside the set is `InvalidInput`.
    #[cfg(unix)]
    pub fn doorbell(&self, group: u8) -> io::Result<Doorbell> {
        // The mutation check (never in a normal build): every group is accepted.
        // `a_hub_set_is_no_object_on_unix_and_bounds_its_groups` must fail.
        if group >= self.groups && !cfg!(mutant_hub_set_group_unbounded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a group outside the hub set ({group}; it holds {})",
                    self.groups
                ),
            ));
        }
        Doorbell::create(DoorbellKind::FanOut)
    }
}

impl Doorbell {
    /// The child's side of [`Doorbell::endpoint`]: waiter `slot`'s endpoint on this FanOut doorbell, taking its event
    /// from the front of `objs` on Windows (none on unix, where it is [`FanOutEndpoint::from_transferables`]). Not a
    /// FanOut doorbell: `InvalidInput`; a slot past [`FAN_SLOTS`]: `InvalidData` ([`TooManyWaiters`]).
    #[cfg(unix)]
    pub fn receive_endpoint(
        &self,
        slot: u8,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<FanOutEndpoint> {
        if self.kind != DoorbellKind::FanOut {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a waiter endpoint needs a FanOut doorbell",
            ));
        }
        FanOutEndpoint::from_transferables(slot, objs)
    }
}

/// The borrowed handle of a [`Doorbell`] on its word: `Copy`, what the callback and the wakers hold.
/// On unix it is the word and the kind, the 16 bytes today's handle had. [`Waker::ring`] is the one store and the one
/// wake the callback makes (no allocation, no lock, one syscall); [`Waker::wait`] is for the supervisor, the render
/// worker and the child only (the realtime modules' clippy lists ban it).
#[derive(Clone, Copy, Debug)]
pub struct Waker<'a> {
    word: &'a AtomicU64,
    kind: DoorbellKind,
    #[allow(dead_code)] // read by the Windows body; nothing on unix
    os: os_bell::BellRef<'a>,
}

impl<'a> Waker<'a> {
    /// Its kind.
    #[inline]
    pub fn kind(&self) -> DoorbellKind {
        self.kind
    }

    /// Its word.
    #[inline]
    pub fn word(&self) -> &'a AtomicU64 {
        self.word
    }

    /// `word.store(value, Release)`, then the wake of its kind. `Ok` when it woke someone or there was no waiter;
    /// [`WakeError`] otherwise (the caller counts it).
    ///
    /// **A new value must differ from the old one in its low 32 bits** (a doorbell word is a counter stepping by small
    /// amounts): the Linux futex compares only the low half, so a change confined to the high half would not end a
    /// waiter's sleep. Checked in debug builds.
    #[inline]
    #[cfg(unix)]
    pub fn ring(&self, value: u64) -> Result<(), WakeError> {
        // The mutation check (never in a normal build): the low-half check skipped.
        debug_assert!(
            cfg!(mutant_ring_low_half_unchecked) || {
                let old = self.word.load(Ordering::Relaxed);
                old == value || old as u32 != value as u32
            },
            "a doorbell word changed only in its high 32 bits"
        );
        self.word.store(value, Ordering::Release);
        self.wake()
    }

    /// The wake of its kind without a store (a wedge ping, a hub switch: the word was written before).
    #[inline]
    #[cfg(unix)]
    pub fn wake(&self) -> Result<(), WakeError> {
        let r = match self.kind {
            // The mutation check (never in a normal build): a FanOut ring wakes one waiter. The fan-out waiters test
            // must fail.
            DoorbellKind::FanOut if cfg!(mutant_waker_wakes_one) => sync::wake_one(self.word),
            DoorbellKind::FanOut => ring(self.word),
            DoorbellKind::One => sync::wake_one(self.word),
        };
        r.map_err(WakeError)
    }

    /// Wake every waiter of the word, whatever its kind (a chain's stop, a hub switch's wake of a parked `seq`).
    #[inline]
    #[cfg(unix)]
    pub fn wake_all(&self) -> Result<(), WakeError> {
        ring(self.word).map_err(WakeError)
    }

    /// Block while the word holds `seen`, or until `deadline` (an `Instant`; `None` waits for a wake).
    /// Spurious returns are possible; the caller re-checks. Never on the callback.
    #[cfg(unix)]
    pub fn wait(&self, seen: u64, deadline: Option<std::time::Instant>) -> sync::Waited {
        wait_word(self.word, seen, deadline)
    }
}

/// The unix extension of [`Mapping`]: the child side by descriptor.
#[cfg(unix)]
pub mod unix {
    use super::Mapping;
    use std::os::fd::BorrowedFd;

    mod sealed {
        pub trait Sealed {}
    }
    impl sealed::Sealed for Mapping {}

    /// [`Mapping`] from a descriptor (the portable path is [`Mapping::from_transferable`]).
    pub trait MappingExt: sealed::Sealed + Sized {
        /// Map a received descriptor of at least `len` bytes (the length the caller's geometry gives), after `fstat`
        /// proves the object is that long.
        fn from_fd(fd: BorrowedFd<'_>, len: usize) -> std::io::Result<Self>;
    }

    impl MappingExt for Mapping {
        fn from_fd(fd: BorrowedFd<'_>, len: usize) -> std::io::Result<Mapping> {
            Mapping::from_fd_unix(fd, len)
        }
    }
}

/// A wake that failed: the errno of the OS wake call. `Copy` and allocation-free, as the audio callback rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeError(i32);

impl WakeError {
    /// The errno.
    pub fn errno(self) -> i32 {
        self.0
    }
}

impl std::fmt::Display for WakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the doorbell's wake failed (errno {})", self.0)
    }
}

impl std::error::Error for WakeError {}

/// One FanOut waiter's own endpoint: on Windows a slot and an event; on unix the slot is kept for the
/// record and the wait is on the shared word.
#[derive(Debug)]
pub struct FanOutEndpoint {
    slot: u8,
    #[allow(dead_code)] // the Windows body's
    os: os_bell::WaiterBell,
}

impl FanOutEndpoint {
    /// The waiter's endpoint in the process that received it: its slot (the one the chain load names on Windows; unix
    /// sends none and passes 0) and its objects (none on unix).
    #[cfg(unix)]
    pub fn from_transferables(
        slot: u8,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<FanOutEndpoint> {
        let _ = objs;
        if slot >= FAN_SLOTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TooManyWaiters { slot },
            ));
        }
        Ok(FanOutEndpoint {
            slot,
            os: os_bell::WaiterBell,
        })
    }

    /// Its slot.
    pub fn slot(&self) -> u8 {
        self.slot
    }

    /// Block while the ring group's hub `word` holds `seen`, or until `deadline`. Spurious returns are possible.
    #[cfg(unix)]
    pub fn wait(
        &self,
        word: &AtomicU64,
        seen: u64,
        deadline: Option<std::time::Instant>,
    ) -> sync::Waited {
        wait_word(word, seen, deadline)
    }
}

/// The unix wait of a waker or an endpoint: the deadline becomes the remaining time of today's timed wait (the same
/// syscall); a deadline already past is a timeout with no syscall.
#[cfg(unix)]
fn wait_word(word: &AtomicU64, seen: u64, deadline: Option<std::time::Instant>) -> sync::Waited {
    match deadline {
        None => sync::wait(word, seen),
        Some(d) => {
            let left = d.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return sync::Waited::TimedOut;
            }
            sync::wait_timeout(word, seen, left)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Clock and thread policy
// ---------------------------------------------------------------------------------------------------------------------

/// The clock lives in [`runecraft_rt::clock`] (ungated, so its readers build under `--cfg loom`); these names stay
/// here for the bridge's callers.
pub use runecraft_rt::clock::{host_ticks, ns_to_ticks, ticks_to_ns};

/// The time-constraint policy lives with the other thread calls in the realtime floor; the name stays here.
pub use runecraft_rt::os::set_time_constraint;

// ---------------------------------------------------------------------------------------------------------------------
// The mach channel
// ---------------------------------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod mach {
    pub type Port = u32;
    pub const NULL: Port = 0;
    pub const RIGHT_SEND: u32 = 0;
    pub const RIGHT_RECEIVE: u32 = 1;
    pub const MOVE_SEND: u32 = 17;
    pub const COPY_SEND: u32 = 19;
    pub const MAKE_SEND: u32 = 20;
    pub const MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
    pub const PORT_DESCRIPTOR: u8 = 0;
    pub const SEND_MSG: i32 = 1;
    pub const RCV_MSG: i32 = 2;
    pub const SEND_TIMEOUT: i32 = 0x10;
    pub const RCV_TIMEOUT: i32 = 0x100;
    /// MACH_RCV_TRAILER_TYPE(FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT).
    pub const RCV_TRAILER_AUDIT: i32 = 3 << 24;
    /// The mach message id of the bridge's port message: historical wire magic, opaque (its four bytes spell no name
    /// the code reads; kept as they are, as the state blob's magic is).
    pub const BRIDGE_MSG_MAGIC: i32 = 0x5341_5342;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Header {
        pub bits: u32,
        pub size: u32,
        pub remote: Port,
        pub local: Port,
        pub voucher: Port,
        pub id: i32,
    }

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct PortDescriptor {
        pub name: Port,
        pub pad1: u32,
        pub pad2: u16,
        pub disposition: u8,
        pub kind: u8,
    }

    /// One port and one token: what every message of the channel is.
    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct PortMsg {
        pub header: Header,
        pub descriptors: u32,
        pub port: PortDescriptor,
        pub token: u64,
    }

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct AuditTrailer {
        pub kind: u32,
        pub size: u32,
        pub seqno: u32,
        pub sender: [u32; 2],
        pub audit: [u32; 8],
    }

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct PortMsgRecv {
        pub msg: PortMsg,
        pub trailer: AuditTrailer,
        /// Room for a larger foreign message, so it is received (and destroyed) instead of failing with TOO_LARGE.
        pub spare: [u32; 32],
    }

    const _: () = assert!(std::mem::size_of::<Header>() == 24);
    const _: () = assert!(std::mem::size_of::<PortDescriptor>() == 12);
    const _: () = assert!(std::mem::size_of::<PortMsg>() == 48);
    const _: () = assert!(std::mem::size_of::<AuditTrailer>() == 52);

    unsafe extern "C" {
        pub static mach_task_self_: Port;
        pub static bootstrap_port: Port;
        pub fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> i32;
        pub fn mach_port_insert_right(task: Port, name: Port, right: Port, kind: u32) -> i32;
        pub fn mach_port_mod_refs(task: Port, name: Port, right: u32, delta: i32) -> i32;
        pub fn mach_port_deallocate(task: Port, name: Port) -> i32;
        pub fn mach_ports_register(task: Port, ports: *mut Port, count: u32) -> i32;
        pub fn mach_ports_lookup(task: Port, ports: *mut *mut Port, count: *mut u32) -> i32;
        pub fn mach_msg(
            msg: *mut Header,
            option: i32,
            send_size: u32,
            rcv_size: u32,
            rcv_name: Port,
            timeout: u32,
            notify: Port,
        ) -> i32;
        pub fn mach_msg_destroy(msg: *mut Header);
        pub fn bootstrap_check_in(bp: Port, name: *const libc::c_char, sp: *mut Port) -> i32;
        pub fn bootstrap_look_up(bp: Port, name: *const libc::c_char, sp: *mut Port) -> i32;
    }

    pub fn task() -> Port {
        // SAFETY: mach_task_self_ is the process-global task port name, set before main and never changed.
        unsafe { mach_task_self_ }
    }
}

#[cfg(target_os = "macos")]
fn kr_err(what: &str, kr: i32) -> io::Error {
    io::Error::other(format!("{what}: kern_return {kr:#x}"))
}

#[cfg_attr(windows, allow(dead_code))] // Mach is `Unsupported` on Windows (as on Linux)
/// A receive right this task owns (the supervisor's channel port, the child's own port).
#[derive(Debug)]
pub struct MachReceive {
    #[cfg(target_os = "macos")]
    name: u32,
}

#[cfg_attr(windows, allow(dead_code))] // Mach is `Unsupported` on Windows (as on Linux)
/// One user reference of a send right.
#[derive(Debug)]
pub struct MachSend {
    #[cfg(target_os = "macos")]
    name: u32,
}

/// A received channel message: the token, the port it carried (if any), and the sender's pid from the audit trailer.
#[derive(Debug)]
#[non_exhaustive]
pub struct MachMessage {
    /// The message's token (the sender's word identifying it).
    pub token: u64,
    /// The send right the message carried, now owned by the receiver.
    pub port: Option<MachSend>,
    /// The sender's pid, from the kernel's audit trailer (not the sender's claim).
    pub sender_pid: i32,
}

impl MachMessage {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(token: u64, port: Option<MachSend>, sender_pid: i32) -> MachMessage {
        MachMessage {
            token,
            port,
            sender_pid,
        }
    }
}

#[cfg(target_os = "macos")]
impl MachReceive {
    /// A new receive right in this task (`mach_port_allocate`; dropped, the right and its port are destroyed).
    pub fn new() -> io::Result<MachReceive> {
        let mut name = mach::NULL;
        // SAFETY: name is a live out-parameter; the task port is ours.
        let kr = unsafe { mach::mach_port_allocate(mach::task(), mach::RIGHT_RECEIVE, &mut name) };
        if kr != 0 {
            return Err(kr_err("mach_port_allocate", kr));
        }
        Ok(MachReceive { name })
    }

    /// A new send right to this port.
    pub fn make_send(&self) -> io::Result<MachSend> {
        // SAFETY: we own the receive right `name`; MAKE_SEND adds one send reference under the same name.
        let kr = unsafe {
            mach::mach_port_insert_right(mach::task(), self.name, self.name, mach::MAKE_SEND)
        };
        if kr != 0 {
            return Err(kr_err("mach_port_insert_right", kr));
        }
        Ok(MachSend { name: self.name })
    }

    /// Route A: check in a one-shot bootstrap name; the receive right is ours and the name dies with it.
    pub fn check_in(service: &str) -> io::Result<MachReceive> {
        let c = std::ffi::CString::new(service).map_err(|_| io::Error::other("NUL in name"))?;
        let mut name = mach::NULL;
        // SAFETY: c is NUL-terminated and live; name is a live out-parameter; bootstrap_port is the task's.
        let kr = unsafe { mach::bootstrap_check_in(mach::bootstrap_port, c.as_ptr(), &mut name) };
        if kr != 0 {
            return Err(kr_err("bootstrap_check_in", kr));
        }
        Ok(MachReceive { name })
    }

    /// Receive one channel message, waiting at most `timeout_ms` (0 = poll). A message that is not ours (wrong id or
    /// shape) is destroyed and reported as `InvalidData`.
    pub fn recv(&self, timeout_ms: u32) -> io::Result<MachMessage> {
        let mut m = mach::PortMsgRecv::default();
        // SAFETY: m is a live buffer of the size passed; the kernel writes at most that many bytes into it.
        let kr = unsafe {
            mach::mach_msg(
                &mut m.msg.header,
                mach::RCV_MSG | mach::RCV_TIMEOUT | mach::RCV_TRAILER_AUDIT,
                0,
                std::mem::size_of::<mach::PortMsgRecv>() as u32,
                self.name,
                timeout_ms,
                mach::NULL,
            )
        };
        if kr == 0x1000_4003 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mach_msg receive timed out",
            ));
        }
        if kr != 0 {
            return Err(kr_err("mach_msg(receive)", kr));
        }
        let h = m.msg.header;
        let ok = h.id == mach::BRIDGE_MSG_MAGIC
            && h.bits & mach::MSGH_BITS_COMPLEX != 0
            && h.size as usize == std::mem::size_of::<mach::PortMsg>()
            && { m.msg.descriptors } == 1
            && { m.msg.port.kind } == mach::PORT_DESCRIPTOR;
        if !ok {
            // SAFETY: the kernel filled a well-formed message header in m; destroy releases every right it carries.
            unsafe { mach::mach_msg_destroy(&mut m.msg.header) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a foreign mach message",
            ));
        }
        let pname = m.msg.port.name;
        let trailer = m.trailer;
        Ok(MachMessage {
            token: m.msg.token,
            port: (pname != mach::NULL).then_some(MachSend { name: pname }),
            sender_pid: trailer.audit[5] as i32,
        })
    }
}

#[cfg(target_os = "macos")]
impl MachSend {
    /// Route A, the child: look up the supervisor's one-shot name.
    pub fn look_up(service: &str) -> io::Result<MachSend> {
        let c = std::ffi::CString::new(service).map_err(|_| io::Error::other("NUL in name"))?;
        let mut name = mach::NULL;
        // SAFETY: c is NUL-terminated and live; name is a live out-parameter.
        let kr = unsafe { mach::bootstrap_look_up(mach::bootstrap_port, c.as_ptr(), &mut name) };
        if kr != 0 {
            return Err(kr_err("bootstrap_look_up", kr));
        }
        Ok(MachSend { name })
    }

    /// Send `token` and (a copy of) `carry` to this port, waiting at most `timeout_ms` for queue space.
    pub fn send(&self, token: u64, carry: Option<&MachSend>, timeout_ms: u32) -> io::Result<()> {
        self.send_raw(token, carry.map(|c| (c.name, mach::COPY_SEND)), timeout_ms)
    }

    /// Send `token` and a new send right to `port` (MAKE_SEND), e.g. the child's own receive port.
    pub fn send_making(&self, token: u64, port: &MachReceive, timeout_ms: u32) -> io::Result<()> {
        self.send_raw(token, Some((port.name, mach::MAKE_SEND)), timeout_ms)
    }

    fn send_raw(&self, token: u64, carry: Option<(u32, u32)>, timeout_ms: u32) -> io::Result<()> {
        let (pname, disp) = carry.unwrap_or((mach::NULL, mach::COPY_SEND));
        let mut m = mach::PortMsg {
            header: mach::Header {
                bits: mach::COPY_SEND | mach::MSGH_BITS_COMPLEX,
                size: std::mem::size_of::<mach::PortMsg>() as u32,
                remote: self.name,
                local: mach::NULL,
                voucher: mach::NULL,
                id: mach::BRIDGE_MSG_MAGIC,
            },
            descriptors: 1,
            port: mach::PortDescriptor {
                name: pname,
                pad1: 0,
                pad2: 0,
                disposition: disp as u8,
                kind: mach::PORT_DESCRIPTOR,
            },
            token,
        };
        // SAFETY: m is a complete, live message of the size passed; the remote is a send right we own; the carried
        // name is a right we own with the disposition that matches it (COPY_SEND of a send right, MAKE_SEND of a
        // receive right), so the kernel's copyin is valid and our own reference is unchanged.
        let kr = unsafe {
            mach::mach_msg(
                &mut m.header,
                mach::SEND_MSG | mach::SEND_TIMEOUT,
                std::mem::size_of::<mach::PortMsg>() as u32,
                0,
                mach::NULL,
                timeout_ms,
                mach::NULL,
            )
        };
        if kr != 0 {
            return Err(kr_err("mach_msg(send)", kr));
        }
        Ok(())
    }

    /// The raw name (for `os::spawn_stdio_only`'s registration only).
    pub(crate) fn raw(&self) -> u32 {
        self.name
    }
}

/// Route B, the child: take the send right the supervisor registered around the spawn (slot 0), then clear this
/// task's registered ports so nothing the child spawns inherits it. `None` when slot 0 is empty.
#[cfg(target_os = "macos")]
pub fn take_registered_port() -> Option<MachSend> {
    let mut ports: *mut u32 = std::ptr::null_mut();
    let mut n: u32 = 0;
    // SAFETY: both are live out-parameters; on success the kernel gives us a vm array of n names.
    let kr = unsafe { mach::mach_ports_lookup(mach::task(), &mut ports, &mut n) };
    if kr != 0 || ports.is_null() {
        return None;
    }
    let mut first = None;
    for i in 0..n as usize {
        // SAFETY: i < n, inside the array the kernel returned.
        let name = unsafe { *ports.add(i) };
        if name == mach::NULL {
            continue;
        }
        if i == 0 {
            first = Some(MachSend { name });
        } else {
            // SAFETY: a send right the lookup gave us; we release it.
            unsafe { mach::mach_port_deallocate(mach::task(), name) };
        }
    }
    // SAFETY: the array was vm-allocated by the kernel for n names; it is released once.
    unsafe {
        libc::vm_deallocate(
            mach::task(),
            ports as libc::vm_address_t,
            (n as usize * std::mem::size_of::<u32>()) as libc::vm_size_t,
        );
        mach::mach_ports_register(mach::task(), std::ptr::null_mut(), 0);
    }
    first
}

/// `mach_ports_register` of one send right (Some) or none (None): only `os::spawn_stdio_only` calls it.
#[cfg(target_os = "macos")]
pub(crate) fn register_ports(port: Option<&MachSend>) -> io::Result<()> {
    let kr = match port {
        Some(p) => {
            let mut arr = [p.raw()];
            // SAFETY: arr is a live array of one send right we own; the kernel copies it.
            unsafe { mach::mach_ports_register(mach::task(), arr.as_mut_ptr(), 1) }
        }
        // SAFETY: a null array with count 0 clears the registration.
        None => unsafe { mach::mach_ports_register(mach::task(), std::ptr::null_mut(), 0) },
    };
    if kr != 0 {
        return Err(kr_err("mach_ports_register", kr));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl Drop for MachReceive {
    fn drop(&mut self) {
        // SAFETY: we own exactly this receive right; dropping it also destroys the port (and a route A name).
        unsafe { mach::mach_port_mod_refs(mach::task(), self.name, mach::RIGHT_RECEIVE, -1) };
    }
}

#[cfg(target_os = "macos")]
impl Drop for MachSend {
    fn drop(&mut self) {
        // SAFETY: we own exactly one user reference of this send right.
        unsafe { mach::mach_port_deallocate(mach::task(), self.name) };
    }
}

#[cfg(target_os = "macos")]
const _: u32 = mach::RIGHT_SEND + mach::MOVE_SEND;

#[cfg(any(target_os = "linux", windows))]
impl MachReceive {
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn new() -> io::Result<MachReceive> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn make_send(&self) -> io::Result<MachSend> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn check_in(_: &str) -> io::Result<MachReceive> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn recv(&self, _: u32) -> io::Result<MachMessage> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(any(target_os = "linux", windows))]
impl MachSend {
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn look_up(_: &str) -> io::Result<MachSend> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn send(&self, _: u64, _: Option<&MachSend>, _: u32) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported on Linux (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn send_making(&self, _: u64, _: &MachReceive, _: u32) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(any(target_os = "linux", windows))]
/// No port is ever registered on Linux: always `None`.
pub fn take_registered_port() -> Option<MachSend> {
    None
}

#[cfg_attr(windows, allow(dead_code))] // Mach is `Unsupported` on Windows (as on Linux)
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn register_ports(_: Option<&MachSend>) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn a_region_is_unlinked_page_rounded_and_shared_through_its_descriptor() {
        let (m, fd) = Mapping::create(67_456).unwrap();
        assert_eq!(m.len(), 80 * 1024);
        let peer = Mapping::from_fd_unix(fd.as_fd(), m.len()).unwrap();
        m.u64(128).store(7, Ordering::Release);
        assert_eq!(peer.u64(128).load(Ordering::Acquire), 7);
        peer.u32s(256, 4)[3].store(0x3f80_0000, Ordering::Relaxed);
        assert_eq!(m.u32(268).load(Ordering::Relaxed), 0x3f80_0000);
        assert!(Mapping::from_fd_unix(fd.as_fd(), m.len() + PAGE).is_err());
    }

    /// The mapping travels as a `Transferable` (read-write) and the peer maps it from one, with
    /// the same length check: a short object is `InvalidData`. `--cfg mutant_mapping_len_unchecked` must fail this.
    #[test]
    #[cfg(unix)]
    fn a_mapping_travels_as_a_transferable_and_its_length_is_checked() {
        let (m, t) = Mapping::create(PAGE).unwrap();
        assert_eq!(t.access(), crate::channel::Access::ReadWrite);
        let dup = crate::channel::unix::TransferableExt::from_fd(
            t.as_fd().try_clone_to_owned().unwrap(),
            crate::channel::Access::ReadWrite,
        );
        let e = Mapping::from_transferable(dup, 2 * PAGE).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        let peer = Mapping::from_transferable(t, PAGE).unwrap();
        m.u64(64).store(9, Ordering::Release);
        assert_eq!(peer.u64(64).load(Ordering::Acquire), 9);
    }

    #[test]
    #[should_panic]
    fn an_offset_outside_the_geometry_panics() {
        let (m, _fd) = Mapping::create(PAGE).unwrap();
        let _ = m.u64(PAGE - 4);
    }

    #[test]
    #[cfg(unix)]
    fn ring_without_a_waiter_is_success_and_a_wait_returns_on_a_changed_word() {
        let w = AtomicU64::new(1);
        assert_eq!(ring(&w), Ok(()));
        assert_eq!(sync::wait(&w, 0), sync::Waited::Woken);
        assert_eq!(
            sync::wait_timeout(&w, 1, Duration::from_millis(5)),
            sync::Waited::TimedOut
        );
    }

    /// A hub set on unix: no object to send or take, a FanOut doorbell per group inside it, `InvalidInput` for a group
    /// outside it and for 0 or more than 64 groups; its doorbells' endpoints are today's. `--cfg
    /// mutant_hub_set_group_unbounded` (every group accepted) must fail this.
    #[cfg(unix)]
    #[test]
    fn a_hub_set_is_no_object_on_unix_and_bounds_its_groups() {
        let (set, objs) = HubSet::create(4).unwrap();
        assert!(
            objs.is_empty(),
            "no object on unix: the page's frame is unchanged"
        );
        assert_eq!(set.groups(), 4);
        for g in 0..4 {
            assert_eq!(set.doorbell(g).unwrap().kind(), DoorbellKind::FanOut);
        }
        let e = set.doorbell(4).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        assert!(e.to_string().contains("a group outside the hub set"), "{e}");
        for bad in [0u8, 65, 255] {
            let e = HubSet::create(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad}: {e}");
            let e = HubSet::from_transferables(bad, &mut Vec::new()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad}: {e}");
        }
        assert_eq!(HubSet::create(64).unwrap().0.groups(), 64);
        let child = HubSet::from_transferables(4, &mut Vec::new()).unwrap();
        assert_eq!(child.groups(), 4);
        // The child's endpoint is today's FanOutEndpoint: the same slot, the same refusals, the same wait.
        let bell = child.doorbell(2).unwrap();
        let ep = bell.receive_endpoint(3, &mut Vec::new()).unwrap();
        let today = FanOutEndpoint::from_transferables(3, &mut Vec::new()).unwrap();
        assert_eq!(ep.slot(), today.slot());
        let e = bell
            .receive_endpoint(FAN_SLOTS, &mut Vec::new())
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert_eq!(
            e.kind(),
            FanOutEndpoint::from_transferables(FAN_SLOTS, &mut Vec::new())
                .unwrap_err()
                .kind()
        );
        let one = Doorbell::create(DoorbellKind::One).unwrap();
        let e = one.receive_endpoint(0, &mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        // A ring of the group's doorbell reaches its endpoint (the word moved: the wait returns at once).
        let hub = AtomicU64::new(0);
        set.doorbell(2).unwrap().waker(&hub).ring(1).unwrap();
        assert_eq!(
            ep.wait(
                &hub,
                0,
                Some(std::time::Instant::now() + Duration::from_millis(50))
            ),
            sync::Waited::Woken
        );
    }

    /// A wait the OS refuses is `Failed` with its errno, never a wake (the seam passes an invalid flag: EINVAL);
    /// an interrupted or timed-out wait is not a failure. `--cfg mutant_wait_failed_ignored` (a failure read as a
    /// wake) must fail this.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_wait_the_os_refuses_is_failed_with_its_errno() {
        let w = AtomicU64::new(0);
        match sync::wait_with_flags_for_tests(&w, 0, 0xffff_0000) {
            sync::Waited::Failed(e) => {
                assert_eq!(e.errno(), libc::EINVAL, "{e}");
                assert_eq!(
                    e.to_string(),
                    format!("the doorbell's wait failed (errno {})", libc::EINVAL)
                );
            }
            other => panic!("an OS-refused wait is Failed, got {other:?}"),
        }
        assert_eq!(
            sync::wait_timeout(&w, 0, Duration::from_millis(2)),
            sync::Waited::TimedOut
        );
    }

    /// A doorbell's ring is the store (Release) then the wake of its kind; with no waiter it is Ok and the word holds
    /// the value. A fan-out ring wakes both waiters of a word; a single one wakes a waiter; a wait with a timeout and
    /// no ring times out.
    #[cfg(unix)]
    #[test]
    fn a_doorbell_stores_then_wakes_its_kind() {
        use std::sync::Arc;
        use std::time::Instant;
        let w = AtomicU64::new(0);
        let fan = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let one = Doorbell::create(DoorbellKind::One).unwrap();
        let b = fan.waker(&w);
        assert_eq!(b.kind(), DoorbellKind::FanOut);
        assert_eq!(b.ring(7), Ok(()));
        assert_eq!(w.load(Ordering::Acquire), 7);
        assert_eq!(one.waker(&w).ring(8), Ok(()));
        assert_eq!(w.load(Ordering::Acquire), 8);
        assert_eq!(
            one.waker(&w)
                .wait(8, Some(Instant::now() + Duration::from_millis(5))),
            sync::Waited::TimedOut
        );
        assert_eq!(
            one.waker(&w).wait(8, Some(Instant::now())),
            sync::Waited::TimedOut,
            "a deadline already past is a timeout"
        );
        // `--cfg mutant_waker_wakes_one` (a FanOut ring wakes one waiter) fails the FanOut row: the second waiter
        // sleeps to its 5 s deadline.
        for (kind, waiters) in [(DoorbellKind::FanOut, 2), (DoorbellKind::One, 1)] {
            let word = Arc::new(AtomicU64::new(0));
            let bell = Arc::new(Doorbell::create(kind).unwrap());
            let ts: Vec<_> = (0..waiters)
                .map(|_| {
                    let (w, bell) = (word.clone(), bell.clone());
                    std::thread::spawn(move || {
                        let until = Instant::now() + Duration::from_secs(5);
                        while w.load(Ordering::Acquire) == 0 && Instant::now() < until {
                            bell.waker(&w).wait(0, Some(until));
                        }
                    })
                })
                .collect();
            std::thread::sleep(Duration::from_millis(20));
            let t0 = std::time::Instant::now();
            bell.waker(&word).ring(1).unwrap();
            for t in ts {
                t.join().unwrap();
            }
            assert!(
                t0.elapsed() < Duration::from_secs(4),
                "{kind:?}: the ring woke the waiters"
            );
        }
    }

    /// The realtime handle adds no byte on unix (the word and the kind, as before), and the
    /// owned doorbell is its kind alone; it travels with no object, so a frame carries exactly its mapping.
    #[cfg(unix)]
    #[test]
    fn a_waker_is_the_word_and_the_kind_and_a_doorbell_sends_nothing() {
        assert_eq!(std::mem::size_of::<Waker<'static>>(), 16);
        assert_eq!(
            std::mem::size_of::<Doorbell>(),
            std::mem::size_of::<DoorbellKind>()
        );
        let d = Doorbell::create(DoorbellKind::One).unwrap();
        assert!(d.transferables().unwrap().is_empty());
        let mut none = Vec::new();
        let peer = Doorbell::from_transferables(DoorbellKind::One, &mut none).unwrap();
        assert_eq!(peer.kind(), DoorbellKind::One);
    }

    /// A ring changes its word's low 32 bits (the Linux futex compares only them): a step of one and a repeat of the
    /// same value ring; a change only in the high half is caught in debug builds (`--cfg
    /// mutant_ring_low_half_unchecked` fails this).
    #[test]
    #[cfg(unix)]
    fn a_ring_must_change_the_low_half_of_its_word() {
        let d = Doorbell::create(DoorbellKind::One).unwrap();
        let w = AtomicU64::new(u64::from(u32::MAX));
        assert_eq!(d.waker(&w).ring(1 << 32), Ok(()));
        assert_eq!(d.waker(&w).ring(1 << 32), Ok(()));
        if cfg!(debug_assertions) {
            // No crash log: a unit test catching the debug_assert panic it provokes (no production site).
            let high_only = std::panic::catch_unwind(|| d.waker(&w).ring(2 << 32));
            assert!(high_only.is_err(), "a high-half-only change was not caught");
        }
    }

    /// A FanOut waiter's endpoint is per slot; slot 63 is the last, a 65th waiter (slot 64) is
    /// `TooManyWaiters` and nothing is registered; on unix an endpoint carries no object. `--cfg
    /// mutant_endpoint_unbounded` must fail this.
    #[test]
    #[cfg(unix)]
    fn a_65th_waiter_is_too_many_and_nothing_is_registered() {
        let d = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let (e, objs) = d.endpoint(FAN_SLOTS - 1).unwrap();
        assert_eq!(e.slot(), 63);
        assert!(objs.is_empty());
        assert_eq!(
            d.endpoint(FAN_SLOTS).unwrap_err(),
            TooManyWaiters { slot: 64 }
        );
        let mut none = Vec::new();
        assert!(FanOutEndpoint::from_transferables(64, &mut none).is_err());
        let ep = FanOutEndpoint::from_transferables(0, &mut none).unwrap();
        let w = AtomicU64::new(3);
        assert_eq!(
            ep.wait(&w, 3, Some(std::time::Instant::now())),
            sync::Waited::TimedOut
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_port_message_carries_a_right_and_the_senders_pid() {
        let a = MachReceive::new().unwrap();
        let to_a = a.make_send().unwrap();
        let b = MachReceive::new().unwrap();
        let to_b = b.make_send().unwrap();
        to_a.send(42, Some(&to_b), 100).unwrap();
        let m = a.recv(100).unwrap();
        assert_eq!(m.token, 42);
        assert_eq!(m.sender_pid, std::process::id() as i32);
        // The carried right reaches b.
        m.port.unwrap().send(43, None, 100).unwrap();
        let m2 = b.recv(100).unwrap();
        assert_eq!(m2.token, 43);
        assert!(m2.port.is_none());
        assert_eq!(
            a.recv(0).unwrap_err().kind(),
            io::ErrorKind::TimedOut,
            "nothing left"
        );
    }
}

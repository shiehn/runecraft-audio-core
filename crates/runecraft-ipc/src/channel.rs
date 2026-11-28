//! The control channel between a parent and a child it spawns, as split halves bound to the child after the spawn.
//!
//! - [`channel_pair`] makes the pair before the spawn: the [`ChildEnd`] is what the spawn hands the child (today its
//!   descriptor 3), the [`ParentEnd`] stays here.
//! - [`ParentEnd::bind`] binds the parent's end to the spawned child and splits it into an owned send half
//!   ([`ChanTx`], the supervisor's thread) and an owned receive half ([`ChanRx`], a reader thread): no lock around a
//!   whole channel, so a reader blocked in `recv` never wedges a send.
//! - A [`Transferable`] is an OS object given to the peer with a frame, carrying its access. On macOS (and Linux) it
//!   is an owned descriptor riding `SCM_RIGHTS` ([`crate::uds`]).
//! - The portable surface names no descriptor: making a [`Transferable`] from one, taking one out of it or out of a
//!   [`ChildEnd`], and `AsFd`, are the unix extension traits in [`unix`] (the std pattern, `std::os::unix::*Ext`).
//!
//! Rules: an unbound end refuses to send objects; more than [`MAX_OBJECTS`] objects in one send, or a received
//! control message the kernel truncated, is a fail-closed error; a send that fails (a timeout, a partial write, a
//! closed peer) poisons its half, and every later send fails at once, so no second frame is ever written behind a
//! partial one. The macOS bodies are today's: the socket pair, `try_clone`, `sendmsg` / `recvmsg` with one
//! descriptor per frame, `write_all` of the rest.

#[cfg(unix)]
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

#[cfg(unix)]
/// The most objects one received message may carry ([`crate::uds::MAX_FDS`]).
pub const MAX_OBJECTS: usize = crate::uds::MAX_FDS;

/// What the peer may do with a [`Transferable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The peer may only read the object.
    ReadOnly,
    /// The peer may read and write the object.
    ReadWrite,
}

#[cfg(unix)]
/// An owned OS object given to the peer with a frame (a region, a page), with its access.
#[derive(Debug)]
pub struct Transferable {
    object: OwnedFd,
    access: Access,
}

#[cfg(unix)]
impl Transferable {
    /// Its access.
    pub fn access(&self) -> Access {
        self.access
    }
}

#[cfg(unix)]
/// A channel pair: the parent's end and the end the spawn hands the child.
pub fn channel_pair() -> io::Result<(ParentEnd, ChildEnd)> {
    let (ours, theirs) = UnixStream::pair()?;
    Ok((ParentEnd { sock: ours }, ChildEnd { sock: theirs }))
}

#[cfg(unix)]
/// The child's end, before the spawn: what the spawn hands the child (its descriptor 3). Dropped (closed) in the
/// parent once the child has it.
#[derive(Debug)]
pub struct ChildEnd {
    sock: UnixStream,
}

#[cfg(unix)]
/// The parent's end, before it is bound to a child.
#[derive(Debug)]
pub struct ParentEnd {
    sock: UnixStream,
}

/// The Windows bodies (the Windows port's file; not built until it is written).
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::{ChanRx, ChanTx, ChildEnd, MAX_OBJECTS, ParentEnd, Transferable, channel_pair};

/// How a [`ChanRx::recv`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvStatus {
    /// This many bytes were read (and any objects that came with them collected).
    Data(usize),
    /// The peer closed its end (end of stream).
    Eof,
    /// The deadline passed with nothing to read; nothing was consumed.
    TimedOut,
}

#[cfg(unix)]
impl ParentEnd {
    /// A send before the bind: bytes only. Objects are refused (`InvalidInput`): a channel carries objects only to the
    /// child it is bound to.
    pub fn send(&mut self, bytes: &[u8], objs: &[&Transferable]) -> io::Result<()> {
        // `--cfg mutant_channel_unbound_objects` (never in a normal build): the refusal is skipped (the objects
        // are dropped unsent); objects_need_a_bound_channel_and_a_bounded_count fails.
        if !objs.is_empty() && !cfg!(mutant_channel_unbound_objects) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a channel carries objects only once it is bound to its child",
            ));
        }
        self.sock.write_all(bytes)
    }

    /// Bind to the spawned `child` (a [`crate::process::Child`] or [`crate::process::GroupLeader`]: never a bare
    /// pid) and split into the send and the receive half. On unix the binding records the child's pid
    /// ([`ChanTx::peer`]); the Windows body checks the peer before the child gets a byte.
    pub fn bind(self, child: &impl crate::process::ChildIdentity) -> io::Result<(ChanTx, ChanRx)> {
        let child_pid = child.child_pid();
        let rx = self.sock.try_clone()?;
        Ok((
            ChanTx {
                sock: self.sock,
                poisoned: false,
                peer: child_pid,
            },
            ChanRx { sock: rx },
        ))
    }
}

#[cfg(unix)]
/// The send half of a bound channel.
#[derive(Debug)]
pub struct ChanTx {
    sock: UnixStream,
    poisoned: bool,
    peer: u32,
}

#[cfg(unix)]
impl ChanTx {
    /// Send `bytes` (whole frames) with `objs` attached to their first byte, by `deadline` (an `Instant`). At most one
    /// object today; more than one is `Unsupported`, more than [`MAX_OBJECTS`] `InvalidInput`, both before anything is
    /// written. A deadline already past is `TimedOut`, also before anything is written. A failure poisons the half
    /// (the error is returned as the OS gave it: a timeout reads `WouldBlock` / `TimedOut`).
    ///
    /// The unix body: the socket's send timeout is set to the time left once, at the start, so each
    /// blocking write of this send waits at most that long, exactly as the fixed send timeout of before did (a caller
    /// passing `now + timeout` sends with today's timing; a frame that blocks more than once may take longer than its
    /// deadline). The Windows body bounds the whole send.
    pub fn send(
        &mut self,
        bytes: &[u8],
        objs: &[&Transferable],
        deadline: std::time::Instant,
    ) -> io::Result<()> {
        // `--cfg mutant_channel_unpoisoned`: a failed send leaves the half usable; a_timed_out_send_poisons_the_half
        // fails.
        if self.poisoned && !cfg!(mutant_channel_unpoisoned) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the channel is poisoned by an earlier failed send",
            ));
        }
        // `--cfg mutant_channel_objects_unbounded`: no count bound (the send then fails as Unsupported);
        // objects_need_a_bound_channel_and_a_bounded_count fails.
        if objs.len() > MAX_OBJECTS && !cfg!(mutant_channel_objects_unbounded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "more objects than a message carries",
            ));
        }
        // The mutation check (never in a normal build): the deadline is ignored (the socket keeps whatever timeout it
        // had). `a_send_past_its_deadline_writes_nothing` must fail.
        if !cfg!(mutant_send_deadline_ignored) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the send's deadline had passed before it began",
                ));
            }
            self.sock.set_write_timeout(Some(left))?;
        }
        let r = match objs {
            [] => self.sock.write_all(bytes),
            [o] => crate::uds::send_with_fd(&self.sock, bytes, o.as_fd())
                .and_then(|n| self.sock.write_all(&bytes[n..])),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "one object per frame",
                ));
            }
        };
        if r.is_err() {
            self.poisoned = true;
        }
        r
    }

    /// Whether a send failed (every later send fails at once).
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// The child this half is bound to.
    pub fn peer(&self) -> u32 {
        self.peer
    }

    /// Shut both directions of the channel (the peer reads the end of stream; a blocked reader returns).
    pub fn shutdown(&self) -> io::Result<()> {
        self.sock.shutdown(std::net::Shutdown::Both)
    }
}

#[cfg(unix)]
/// The receive half of a bound channel.
#[derive(Debug)]
pub struct ChanRx {
    sock: UnixStream,
}

#[cfg(unix)]
impl ChanRx {
    /// Receive into `buf`, collecting the objects that arrive into `objs`, until `deadline` (`None`: block, the
    /// readers' way, with no extra syscall). A truncated control message is `InvalidData` (the objects it lost are
    /// closed by the kernel). With a deadline the unix body first polls the socket for the time left (the extra
    /// `poll`, accepted); a deadline that passes with nothing to read is [`RecvStatus::TimedOut`], nothing consumed.
    pub fn recv(
        &mut self,
        buf: &mut [u8],
        objs: &mut Vec<Transferable>,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<RecvStatus> {
        // The mutation check (never in a normal build): the deadline is ignored (the read blocks).
        // `a_recv_past_its_deadline_is_timed_out_and_consumes_nothing` must fail.
        if let Some(d) = deadline
            && !cfg!(mutant_recv_deadline_ignored)
        {
            let left = d.saturating_duration_since(std::time::Instant::now());
            let ms = left.as_millis().min(i32::MAX as u128) as i32;
            if !crate::process::unix::poll_readable(self.sock.as_fd(), ms)? {
                return Ok(RecvStatus::TimedOut);
            }
        }
        Ok(match self.recv_bytes(buf, objs)? {
            0 => RecvStatus::Eof,
            n => RecvStatus::Data(n),
        })
    }

    /// The blocking receive: the bytes read (0: end of stream).
    fn recv_bytes(&mut self, buf: &mut [u8], objs: &mut Vec<Transferable>) -> io::Result<usize> {
        let mut fds = Vec::new();
        let n = crate::uds::recv_with_fds(&self.sock, buf, &mut fds)?;
        objs.extend(
            fds.into_iter()
                .map(|f| unix::TransferableExt::from_fd(f, Access::ReadWrite)),
        );
        Ok(n)
    }

    /// Shut both directions of the channel.
    pub fn shutdown(&self) -> io::Result<()> {
        self.sock.shutdown(std::net::Shutdown::Both)
    }
}

/// The unix half of the channel's surface: descriptors appear only here, so a [`Transferable`] or a [`ChildEnd`]
/// names no descriptor in the portable API (the std pattern, `std::os::unix::*Ext`).
///
/// ```compile_fail
/// // Without the extension trait in scope there is no way to make a Transferable from a descriptor.
/// use runecraft_ipc::channel::{Access, Transferable};
/// let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
/// let _ = Transferable::from_fd(a.into(), Access::ReadWrite);
/// ```
///
/// ```
/// use runecraft_ipc::channel::unix::TransferableExt;
/// use runecraft_ipc::channel::{Access, Transferable};
/// let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
/// let t = Transferable::from_fd(a.into(), Access::ReadWrite);
/// assert_eq!(t.access(), Access::ReadWrite);
/// let _fd: std::os::fd::OwnedFd = t.into_fd();
/// ```
#[cfg(unix)]
pub mod unix {
    use super::{Access, ChildEnd, Transferable};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

    /// A [`Transferable`] as an owned descriptor.
    pub trait TransferableExt: Sized {
        /// `object`, given with `access`.
        fn from_fd(object: OwnedFd, access: Access) -> Self;
        /// The owned descriptor.
        fn into_fd(self) -> OwnedFd;
    }

    impl TransferableExt for Transferable {
        fn from_fd(object: OwnedFd, access: Access) -> Transferable {
            Transferable { object, access }
        }

        fn into_fd(self) -> OwnedFd {
            self.object
        }
    }

    impl AsFd for Transferable {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.object.as_fd()
        }
    }

    /// A [`ChildEnd`] as an owned descriptor.
    pub trait ChildEndExt {
        /// The owned end (a test playing the child, or a child adopting its inherited end).
        fn into_fd(self) -> OwnedFd;
    }

    impl ChildEndExt for ChildEnd {
        fn into_fd(self) -> OwnedFd {
            self.sock.into()
        }
    }

    impl AsFd for ChildEnd {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.sock.as_fd()
        }
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::unix::{ChildEndExt, TransferableExt};
    use super::*;
    use std::io::Read;
    use std::time::{Duration, Instant};

    /// Today's send window (the supervisors pass `now + 2 s`).
    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    fn object() -> Transferable {
        let (a, _b) = UnixStream::pair().unwrap();
        Transferable::from_fd(a.into(), Access::ReadWrite)
    }

    /// The pair carries bytes and one object each way it is used today; the child's end reads them as the spawned
    /// child does (a plain socket).
    #[test]
    fn a_bound_channel_carries_bytes_and_one_object() {
        let (p, c) = channel_pair().unwrap();
        let (mut tx, mut rx) = p.bind(&crate::process::testing::Unspawned(4242)).unwrap();
        assert_eq!(tx.peer(), 4242);
        let child = UnixStream::from(c.into_fd());
        let o = object();
        tx.send(b"hello", &[&o], soon()).unwrap();
        let mut buf = [0u8; 16];
        let mut fds = Vec::new();
        let n = crate::uds::recv_with_fds(&child, &mut buf, &mut fds).unwrap();
        assert_eq!((&buf[..n], fds.len()), (&b"hello"[..], 1));
        (&child).write_all(b"back").unwrap();
        let mut objs = Vec::new();
        let RecvStatus::Data(n) = rx.recv(&mut buf, &mut objs, None).unwrap() else {
            panic!("data")
        };
        assert_eq!((&buf[..n], objs.len()), (&b"back"[..], 0));
        drop(child);
        assert_eq!(
            rx.recv(&mut buf, &mut objs, None).unwrap(),
            RecvStatus::Eof,
            "end of stream"
        );
    }

    /// An unbound end refuses objects; too many objects are refused before anything is written.
    #[test]
    fn objects_need_a_bound_channel_and_a_bounded_count() {
        let (mut p, c) = channel_pair().unwrap();
        let o = object();
        assert_eq!(
            p.send(b"x", &[&o]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        p.send(b"y", &[]).unwrap();
        let (mut tx, _rx) = p.bind(&crate::process::testing::Unspawned(1)).unwrap();
        let five: Vec<Transferable> = (0..MAX_OBJECTS + 1).map(|_| object()).collect();
        let refs: Vec<&Transferable> = five.iter().collect();
        assert_eq!(
            tx.send(b"z", &refs, soon()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            tx.send(b"z", &refs[..2], soon()).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(
            !tx.is_poisoned(),
            "a refusal before writing is no failed send"
        );
        let mut child = UnixStream::from(c.into_fd());
        child.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            child.read(&mut buf).unwrap(),
            1,
            "only the unbound send's byte"
        );
    }

    /// A send that times out poisons the half: the next send fails at once and writes nothing.
    #[test]
    fn a_timed_out_send_poisons_the_half() {
        let (p, c) = channel_pair().unwrap();
        let (mut tx, _rx) = p.bind(&crate::process::testing::Unspawned(1)).unwrap();
        let _child = c; // open, never read
        let big = vec![0u8; 16 << 20];
        let e = tx
            .send(&big, &[], Instant::now() + Duration::from_millis(20))
            .unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{e:?}"
        );
        assert!(tx.is_poisoned());
        assert_eq!(
            tx.send(b"next", &[], soon()).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    /// A send whose deadline has passed is `TimedOut` before anything is written, and poisons nothing.
    /// `--cfg mutant_send_deadline_ignored` must fail this.
    #[test]
    fn a_send_past_its_deadline_writes_nothing() {
        let (p, c) = channel_pair().unwrap();
        let (mut tx, _rx) = p.bind(&crate::process::testing::Unspawned(1)).unwrap();
        let e = tx.send(b"late", &[], Instant::now()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(!tx.is_poisoned(), "nothing was written");
        let mut child = UnixStream::from(c.into_fd());
        child.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            child.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "no byte reached the peer"
        );
    }

    /// A receive with a deadline and nothing to read is `TimedOut` at about the deadline, never before, and
    /// consumes nothing; the bytes that come later are read whole. `--cfg mutant_recv_deadline_ignored` must fail
    /// this (the read blocks until the peer's bytes, a `Data`, not a `TimedOut`).
    #[test]
    fn a_recv_past_its_deadline_is_timed_out_and_consumes_nothing() {
        let (p, c) = channel_pair().unwrap();
        let (_tx, mut rx) = p.bind(&crate::process::testing::Unspawned(1)).unwrap();
        let child = UnixStream::from(c.into_fd());
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            (&child).write_all(b"later").unwrap();
            child
        });
        let (mut buf, mut objs) = ([0u8; 16], Vec::new());
        let t0 = Instant::now();
        let got = rx
            .recv(&mut buf, &mut objs, Some(t0 + Duration::from_millis(50)))
            .unwrap();
        assert_eq!(got, RecvStatus::TimedOut);
        assert!(t0.elapsed() >= Duration::from_millis(45), "not before");
        let _child = writer.join().unwrap();
        assert_eq!(
            rx.recv(
                &mut buf,
                &mut objs,
                Some(Instant::now() + Duration::from_secs(5))
            )
            .unwrap(),
            RecvStatus::Data(5)
        );
        assert_eq!(&buf[..5], b"later");
    }
}

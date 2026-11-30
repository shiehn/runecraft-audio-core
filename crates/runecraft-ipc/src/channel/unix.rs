//! The Unix stream implementation behind the channel facade.
use super::{
    Access, ChanRx, ChanTx, ChildEnd, MAX_OBJECTS, ParentEnd, RecvStatus, Transferable, unix,
};
use unix::{ChildEndExt, TransferableExt};

pub(super) use std::io;
use std::io::Write;
pub(super) use std::os::fd::OwnedFd;
use std::os::fd::{AsFd, BorrowedFd};
pub(super) use std::os::unix::net::UnixStream;

pub(super) fn channel_pair() -> io::Result<(ParentEnd, ChildEnd)> {
    let (ours, theirs) = UnixStream::pair()?;
    Ok((ParentEnd { sock: ours }, ChildEnd { sock: theirs }))
}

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

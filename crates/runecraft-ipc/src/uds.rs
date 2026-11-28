//! Unix-domain-socket calls that `std` does not have on stable: the peer's credentials
//! (`getpeereid` + `LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux) and descriptor passing with `SCM_RIGHTS`
//! (`sendmsg` / `recvmsg` with one control message). `UnixListener` / `UnixStream` themselves are safe `std`.
//!
//! SAFETY contract of this module: every call takes a borrowed, open socket (`AsFd`) that the caller keeps open for
//! the call; every buffer passed to the kernel is a live Rust slice whose length is passed with it; the control
//! message buffer is a `u64`-aligned local array sized with `CMSG_SPACE` for the descriptors it may carry, and is
//! walked only with the `CMSG_*` macros inside `msg_controllen`; every descriptor received is wrapped in an
//! `OwnedFd` at once (so it is closed exactly once) and marked close-on-exec; nothing retains a pointer after the
//! call returns.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// The most descriptors one [`recv_with_fds`] accepts (the host application sends one).
pub const MAX_FDS: usize = 4;

/// Space for MAX_FDS descriptors' control message, in u64 words (so the buffer is aligned for `cmsghdr`).
const CMSG_WORDS: usize = 16;

/// The peer of a connected Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerCred {
    /// The peer's effective uid.
    pub uid: u32,
    /// The peer's effective gid.
    pub gid: u32,
    /// The peer's pid when the platform reports it (`LOCAL_PEERPID`, `SO_PEERCRED`).
    pub pid: Option<u32>,
}

impl PeerCred {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(uid: u32, gid: u32, pid: Option<u32>) -> PeerCred {
        PeerCred { uid, gid, pid }
    }
}

/// This process's effective uid.
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The peer's credentials, as the kernel recorded them at `connect`.
pub fn peer_cred(sock: &impl AsFd) -> io::Result<PeerCred> {
    let fd = sock.as_fd().as_raw_fd();
    #[cfg(target_os = "macos")]
    {
        let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
        // SAFETY: fd is an open socket; uid and gid are live out-parameters.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: pid is a live out-parameter of the length passed in len.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        Ok(PeerCred {
            uid,
            gid,
            pid: (rc == 0 && pid > 0).then_some(pid as u32),
        })
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: an all-zero ucred is a valid out-parameter.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred is a live out-parameter of the length passed in len.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCred {
            uid: cred.uid,
            gid: cred.gid,
            pid: (cred.pid > 0).then_some(cred.pid as u32),
        })
    }
}

#[cfg(target_os = "macos")]
const SEND_FLAGS: libc::c_int = 0; // SIGPIPE is ignored by the Rust runtime and by the engine
#[cfg(target_os = "linux")]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;

/// `sendmsg` of `data` with `fd` attached (`SCM_RIGHTS`). Returns the bytes sent (at least 1 on success: the
/// descriptor rides with them); the caller writes the rest of `data` with a plain `write_all`. `EINTR` is retried.
pub fn send_with_fd(sock: &impl AsFd, data: &[u8], fd: BorrowedFd<'_>) -> io::Result<usize> {
    if data.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a descriptor needs at least one byte of data",
        ));
    }
    let mut cbuf = [0u64; CMSG_WORDS];
    // SAFETY: CMSG_SPACE / CMSG_LEN are pure size arithmetic.
    let (space, clen) = unsafe {
        (
            libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize,
            libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize,
        )
    };
    assert!(space <= std::mem::size_of_val(&cbuf));
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: an all-zero msghdr is a valid starting value; every pointer set below is live for the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: msg_control points to `space` zeroed, aligned bytes, so CMSG_FIRSTHDR is non-null and inside cbuf; the
    // header and its int payload (clen bytes) fit in space.
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        assert!(!c.is_null());
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = clen as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), fd.as_raw_fd());
    }
    loop {
        // SAFETY: sock is open; msg and everything it points to are live for the call.
        let n = unsafe { libc::sendmsg(sock.as_fd().as_raw_fd(), &msg, SEND_FLAGS) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// `recvmsg` into `buf`, collecting any descriptors that arrive (`SCM_RIGHTS`) into `fds` as owned, close-on-exec
/// descriptors. Returns the bytes read (0 = end of stream). A control message truncated by the kernel is an error
/// (the descriptors it lost are closed by the kernel). `EINTR` is retried.
pub fn recv_with_fds(
    sock: &impl AsFd,
    buf: &mut [u8],
    fds: &mut Vec<OwnedFd>,
) -> io::Result<usize> {
    let mut cbuf = [0u64; CMSG_WORDS];
    // SAFETY: pure size arithmetic.
    let space =
        unsafe { libc::CMSG_SPACE((MAX_FDS * std::mem::size_of::<libc::c_int>()) as u32) as usize };
    assert!(space <= std::mem::size_of_val(&cbuf));
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero msghdr is a valid starting value; every pointer set below is live for the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    #[cfg(target_os = "macos")]
    let flags = 0;
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    let n = loop {
        // SAFETY: sock is open; msg, buf and cbuf are live for the call.
        let n = unsafe { libc::recvmsg(sock.as_fd().as_raw_fd(), &mut msg, flags) };
        if n >= 0 {
            break n as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    let before = fds.len();
    // SAFETY: the kernel set msg_controllen to the bytes it wrote into cbuf; CMSG_FIRSTHDR / CMSG_NXTHDR stay inside
    // it, and each SCM_RIGHTS payload holds (cmsg_len - CMSG_LEN(0)) / sizeof(int) descriptors that are now ours.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let payload = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(c).cast::<libc::c_int>();
                for i in 0..payload / std::mem::size_of::<libc::c_int>() {
                    let raw = std::ptr::read_unaligned(data.add(i));
                    let fd = OwnedFd::from_raw_fd(raw);
                    libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                    fds.push(fd);
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        fds.truncate(before);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS control message truncated",
        ));
    }
    Ok(n)
}

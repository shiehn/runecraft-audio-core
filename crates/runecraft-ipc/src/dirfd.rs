//! Operations relative to a folder held open by descriptor: after the
//! diagnostic log's install no path is walked. Every name is a single component (a `/` in it is refused with
//! `EINVAL` before any call), and nothing follows a link.
//!
//! SAFETY contract of this module: each call passes a borrowed, open descriptor and NUL-terminated C strings that live
//! for the call; out-parameters are live, zero-initialised plain structs; a descriptor the kernel returns is wrapped
//! in an owner at once (or closed by `closedir`).

use std::ffi::{CStr, CString};
use std::io::{Error, ErrorKind, Result};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

fn name_c(name: &str) -> Result<CString> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(Error::from_raw_os_error(libc::EINVAL));
    }
    CString::new(name).map_err(|_| Error::from(ErrorKind::InvalidInput))
}

fn rc(r: libc::c_int) -> Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

/// The names in `dir` (without `.` and `..`), through a duplicate of the descriptor (`fdopendir` takes it over).
pub fn list(dir: BorrowedFd<'_>) -> Result<Vec<String>> {
    // SAFETY: dir is open; F_DUPFD_CLOEXEC returns a new descriptor or -1.
    let fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor owned here; on success the DIR stream owns it (closedir closes it).
    let d = unsafe { libc::fdopendir(fd) };
    if d.is_null() {
        let e = Error::last_os_error();
        // SAFETY: fdopendir failed, so fd is still ours to close.
        unsafe { libc::close(fd) };
        return Err(e);
    }
    // SAFETY: d is a live DIR stream; rewinddir resets the shared offset of the duplicated descriptor.
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    loop {
        // SAFETY: d is live; readdir returns a pointer valid until the next readdir/closedir, or null at the end.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        // SAFETY: d_name is a NUL-terminated array inside the live entry.
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        if let Ok(s) = n.to_str()
            && s != "."
            && s != ".."
        {
            out.push(s.to_string());
        }
    }
    // SAFETY: d is live and closed exactly once.
    unsafe { libc::closedir(d) };
    Ok(out)
}

/// What `name` is in `dir`, not following a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// A regular file.
    pub is_file: bool,
    /// A symbolic link (not followed).
    pub is_link: bool,
    /// The size in bytes.
    pub len: u64,
    /// The modification time, in seconds since the epoch.
    pub mtime_secs: i64,
    /// The hard-link count.
    pub links: u64,
}

impl Entry {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(is_file: bool, is_link: bool, len: u64, mtime_secs: i64, links: u64) -> Entry {
        Entry {
            is_file,
            is_link,
            len,
            mtime_secs,
            links,
        }
    }
}

/// `fstatat(dir, name, AT_SYMLINK_NOFOLLOW)`; `None` when nothing is there.
pub fn stat(dir: BorrowedFd<'_>, name: &str) -> Result<Option<Entry>> {
    let c = name_c(name)?;
    // SAFETY: an all-zero stat is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the module's contract.
    let r = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r != 0 {
        let e = Error::last_os_error();
        return if e.kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(e)
        };
    }
    let fmt = st.st_mode & libc::S_IFMT;
    #[allow(clippy::unnecessary_cast)]
    Ok(Some(Entry {
        is_file: fmt == libc::S_IFREG,
        is_link: fmt == libc::S_IFLNK,
        len: st.st_size as u64,
        mtime_secs: st.st_mtime as i64,
        links: st.st_nlink as u64,
    }))
}

/// `unlinkat(dir, name, 0)` (a file or a link; never a folder).
pub fn unlink(dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    let c = name_c(name)?;
    // SAFETY: the module's contract.
    rc(unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) })
}

/// `symlinkat(target, dir, name)`; `target` must itself be a single component (a name in the same folder).
pub fn symlink(target: &str, dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    let t = name_c(target)?;
    let c = name_c(name)?;
    // SAFETY: the module's contract.
    rc(unsafe { libc::symlinkat(t.as_ptr(), dir.as_raw_fd(), c.as_ptr()) })
}

/// `renameat(dir, from, dir, to)`: replaces `to` (the links' atomic swap).
pub fn rename(dir: BorrowedFd<'_>, from: &str, to: &str) -> Result<()> {
    let f = name_c(from)?;
    let t = name_c(to)?;
    // SAFETY: the module's contract.
    rc(unsafe { libc::renameat(dir.as_raw_fd(), f.as_ptr(), dir.as_raw_fd(), t.as_ptr()) })
}

/// `rename` that never replaces: macOS `renameatx_np(RENAME_EXCL)`, Linux `renameat2(RENAME_NOREPLACE)`.
pub fn rename_excl(dir: BorrowedFd<'_>, from: &str, to: &str) -> Result<()> {
    let f = name_c(from)?;
    let t = name_c(to)?;
    #[cfg(target_os = "macos")]
    // SAFETY: the module's contract.
    let r = unsafe {
        libc::renameatx_np(
            dir.as_raw_fd(),
            f.as_ptr(),
            dir.as_raw_fd(),
            t.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(not(target_os = "macos"))]
    // SAFETY: the module's contract.
    let r = unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            f.as_ptr(),
            dir.as_raw_fd(),
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    rc(r)
}

/// `readlinkat(dir, name)`: the link's target, if `name` is a link with a UTF-8 target.
pub fn readlink(dir: BorrowedFd<'_>, name: &str) -> Option<String> {
    let c = name_c(name).ok()?;
    let mut buf = [0u8; 1024];
    // SAFETY: the module's contract; buf is live and its length passed.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            c.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n <= 0 || n as usize >= buf.len() {
        return None;
    }
    std::str::from_utf8(&buf[..n as usize])
        .ok()
        .map(str::to_string)
}

fn open(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> Result<std::fs::File> {
    let c = name_c(name)?;
    // SAFETY: the module's contract.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor this call owns.
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// `openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)`.
pub fn open_read(dir: BorrowedFd<'_>, name: &str) -> Result<std::fs::File> {
    open(dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
}

/// `openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)`: a new file, never an existing one.
pub fn create_excl(dir: BorrowedFd<'_>, name: &str, mode: u32) -> Result<std::fs::File> {
    open(
        dir,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        mode as libc::c_uint,
    )
}

/// `openat(dir, name, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, mode)`, refused unless the result is a
/// regular file with one name (`fstat`).
pub fn open_append(dir: BorrowedFd<'_>, name: &str, mode: u32) -> Result<std::fs::File> {
    let f = open(
        dir,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
        mode as libc::c_uint,
    )?;
    let m = f.metadata()?;
    use std::os::unix::fs::MetadataExt;
    if !m.file_type().is_file() || m.nlink() != 1 {
        return Err(Error::from_raw_os_error(libc::EPERM));
    }
    Ok(f)
}

/// `mkdirat(parent, name, mode)`.
pub fn mkdir(parent: BorrowedFd<'_>, name: &str, mode: u32) -> Result<()> {
    let c = name_c(name)?;
    // SAFETY: the module's contract.
    rc(unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), mode as libc::mode_t) })
}

/// `fstatfs(fd)`: the bytes an unprivileged writer may still use on the volume holding the open `fd` (a folder that
/// was unlinked or moved still answers for its own volume).
pub fn free_bytes(fd: BorrowedFd<'_>) -> Option<u64> {
    // SAFETY: an all-zero statfs is a valid out-parameter.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open; st is live.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((st.f_bavail as u64).saturating_mul(st.f_bsize as u64))
}

// ---------------------------------------------------------------------------------------------------------------
// The copy converter's held-root operations.

/// `O_NOFOLLOW_ANY` (macOS 11+: a link in ANY component of the path is refused with `ELOOP`); elsewhere `O_NOFOLLOW`
/// (the last component only: Linux CI, never a shipped target).
#[cfg(target_os = "macos")]
const NOFOLLOW_ANY: libc::c_int = libc::O_NOFOLLOW_ANY;
#[cfg(not(target_os = "macos"))]
const NOFOLLOW_ANY: libc::c_int = libc::O_NOFOLLOW;

fn path_c(path: &std::path::Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() {
        return Err(Error::from_raw_os_error(libc::EINVAL));
    }
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::from(ErrorKind::InvalidInput))
}

fn owned(fd: libc::c_int) -> Result<OwnedFd> {
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor the caller's call returned; it is owned here from now on.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)`: an absolute path with no link in any component.
pub fn open_dir_path_nofollow_any(path: &std::path::Path) -> Result<OwnedFd> {
    let c = path_c(path)?;
    // SAFETY: the module's contract.
    owned(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | NOFOLLOW_ANY | libc::O_CLOEXEC,
        )
    })
}

/// `open(path, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC)`: an absolute path with no link in any component, to read.
pub fn open_path_read_nofollow_any(path: &std::path::Path) -> Result<std::fs::File> {
    let c = path_c(path)?;
    // SAFETY: the module's contract.
    let fd =
        owned(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | NOFOLLOW_ANY | libc::O_CLOEXEC) })?;
    Ok(std::fs::File::from(fd))
}

/// `openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`: a sub-folder, never through a link.
pub fn open_dir(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    let c = name_c(name)?;
    // SAFETY: the module's contract.
    owned(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })
}

/// `unlinkat(dir, name, AT_REMOVEDIR)`: an empty folder.
pub fn rmdir(dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    let c = name_c(name)?;
    // SAFETY: the module's contract.
    rc(unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) })
}

/// `fstat(fd)`'s `(st_dev, st_ino)`: an open file's identity.
pub fn id(fd: BorrowedFd<'_>) -> Result<(u64, u64)> {
    // SAFETY: an all-zero stat is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open; st is live.
    rc(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) })?;
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino as u64))
}

/// What `name` is in `dir`, by identity, not following a link: `(dev, ino, is_dir, is_link)`; `None` when absent.
pub fn stat_id(dir: BorrowedFd<'_>, name: &str) -> Result<Option<(u64, u64, bool, bool)>> {
    let c = name_c(name)?;
    // SAFETY: an all-zero stat is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the module's contract.
    let r = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r != 0 {
        let e = Error::last_os_error();
        return if e.kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(e)
        };
    }
    let fmt = st.st_mode & libc::S_IFMT;
    #[allow(clippy::unnecessary_cast)]
    Ok(Some((
        st.st_dev as u64,
        st.st_ino as u64,
        fmt == libc::S_IFDIR,
        fmt == libc::S_IFLNK,
    )))
}

/// `rename` from one held folder to another that never replaces: macOS `renameatx_np(RENAME_EXCL)`, Linux
/// `renameat2(RENAME_NOREPLACE)`.
pub fn rename_excl_between(
    from_dir: BorrowedFd<'_>,
    from: &str,
    to_dir: BorrowedFd<'_>,
    to: &str,
) -> Result<()> {
    let f = name_c(from)?;
    let t = name_c(to)?;
    #[cfg(target_os = "macos")]
    // SAFETY: the module's contract.
    let r = unsafe {
        libc::renameatx_np(
            from_dir.as_raw_fd(),
            f.as_ptr(),
            to_dir.as_raw_fd(),
            t.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(not(target_os = "macos"))]
    // SAFETY: the module's contract.
    let r = unsafe {
        libc::renameat2(
            from_dir.as_raw_fd(),
            f.as_ptr(),
            to_dir.as_raw_fd(),
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    rc(r)
}

/// macOS `fclonefileat(src, dir, name, 0)`: `name` in `dir` becomes a copy-on-write clone of the OPEN file `src` (no
/// path is resolved for the source). `ENOTSUP` / `EXDEV` where the volume cannot clone, and on other targets.
pub fn clone_from_fd(src: BorrowedFd<'_>, dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    let c = name_c(name)?;
    #[cfg(target_os = "macos")]
    {
        // SAFETY: the module's contract (src is an open descriptor).
        rc(unsafe { libc::fclonefileat(src.as_raw_fd(), dir.as_raw_fd(), c.as_ptr(), 0) })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (src, dir, c);
        Err(Error::from_raw_os_error(libc::ENOTSUP))
    }
}

/// Remove everything inside the held folder `dir` (not `dir` itself), never following a link and never leaving its
/// device: each entry is stat'ed with `AT_SYMLINK_NOFOLLOW`, and one on another device than `dir`'s
/// own (a mount point inside the tree) stops the removal with `EXDEV` before anything below it is touched; a folder is
/// opened with `O_NOFOLLOW` and emptied through its own descriptor, then removed by name from its parent's; anything
/// else is unlinked. At most `depth` levels (`ELOOP` beyond).
pub fn remove_contents(dir: BorrowedFd<'_>, depth: usize) -> Result<()> {
    let (dev, _) = id(dir)?;
    remove_contents_on(dir, dev, depth)
}

/// [`remove_contents`] bounded to the device `dev` (the tree's root's).
pub fn remove_contents_on(dir: BorrowedFd<'_>, dev: u64, depth: usize) -> Result<()> {
    if depth == 0 {
        return Err(Error::from_raw_os_error(libc::ELOOP));
    }
    if id(dir)?.0 != dev {
        return Err(Error::from_raw_os_error(libc::EXDEV));
    }
    for name in list(dir)? {
        match stat_id(dir, &name)? {
            None => {}
            Some((d, _, _, _)) if d != dev => return Err(Error::from_raw_os_error(libc::EXDEV)),
            Some((_, _, true, false)) => {
                let sub = open_dir(dir, &name)?;
                remove_contents_on(std::os::fd::AsFd::as_fd(&sub), dev, depth - 1)?;
                drop(sub);
                rmdir(dir, &name)?;
            }
            Some(_) => unlink(dir, &name)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;

    #[test]
    fn every_operation_stays_in_the_held_folder() {
        let d = std::env::temp_dir().join(format!("runecraft-ipc-dirfd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let fd = crate::process::unix::open_dir_nofollow(None, &d).unwrap();
        let dir = fd.as_fd();
        for bad in ["", "a/b", "..", "."] {
            assert!(create_excl(dir, bad, 0o600).is_err(), "{bad:?}");
        }
        let mut f = create_excl(dir, "a.tmp", 0o600).unwrap();
        f.write_all(b"x").unwrap();
        assert!(create_excl(dir, "a.tmp", 0o600).is_err(), "O_EXCL");
        assert!(rename_excl(dir, "a.tmp", "a").is_ok());
        let mut g = create_excl(dir, "b.tmp", 0o600).unwrap();
        g.write_all(b"y").unwrap();
        assert!(rename_excl(dir, "b.tmp", "a").is_err(), "never replaces");
        symlink("a", dir, "cur.tmp").unwrap();
        rename(dir, "cur.tmp", "cur").unwrap();
        assert_eq!(readlink(dir, "cur").as_deref(), Some("a"));
        assert!(symlink("../x", dir, "bad").is_err());
        let e = stat(dir, "a").unwrap().unwrap();
        assert!(e.is_file && e.len == 1 && e.links == 1);
        assert!(stat(dir, "cur").unwrap().unwrap().is_link);
        assert!(stat(dir, "none").unwrap().is_none());
        assert!(open_read(dir, "cur").is_err(), "never through a link");
        let mut l = list(dir).unwrap();
        l.sort();
        assert_eq!(l, vec!["a", "b.tmp", "cur"]);
        unlink(dir, "b.tmp").unwrap();
        mkdir(dir, "sub", 0o700).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(d.join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(free_bytes(dir).unwrap() > 0);
        // Renamed away: the held folder still answers, the old path does not exist.
        let moved = d.with_extension("moved");
        let _ = std::fs::remove_dir_all(&moved);
        std::fs::rename(&d, &moved).unwrap();
        assert!(stat(dir, "a").unwrap().is_some());
        std::fs::remove_dir_all(&moved).unwrap();
        assert!(free_bytes(dir).is_some());
    }

    #[test]
    fn remove_contents_never_leaves_its_device() {
        // `open_dir_path_nofollow_any` refuses a link in ANY component, so the root must be the temp folder's real
        // path: on macOS the default temp folder is under `/var`, a link to `/private/var`.
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("runecraft-ipc-rmtree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/f"), b"x").unwrap();
        std::fs::write(d.join("g"), b"y").unwrap();
        let fd = open_dir_path_nofollow_any(&d).unwrap();
        // A tree root on "another device" (a dev that is not the tree's): refused before anything is removed.
        let (dev, _) = id(std::os::fd::AsFd::as_fd(&fd)).unwrap();
        let e = remove_contents_on(std::os::fd::AsFd::as_fd(&fd), dev ^ 1, 8).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EXDEV));
        assert!(d.join("a/b/f").exists() && d.join("g").exists());
        // On its own device it empties the tree.
        remove_contents(std::os::fd::AsFd::as_fd(&fd), 8).unwrap();
        assert!(std::fs::read_dir(&d).unwrap().next().is_none());
        drop(fd);
        std::fs::remove_dir(&d).unwrap();
    }
}

//! The files. Owned by the drainer thread alone.
//!
//! - One file per session, `<comp>-<UTC>-<pid>.log`, rotated at `rotate_bytes` to `<comp>-<UTC>-<pid>-<n>.log`.
//! - The active file is opened with `openat` in the folder held open since install (`O_WRONLY | O_CREAT | O_APPEND |
//!   O_CLOEXEC | O_NOFOLLOW`, a regular file with one name, as a crash log's file is opened)
//!   and held under `flock(LOCK_EX)`, so no sweeper (this one, another core's, the app's) deletes a live file.
//! - `current` links to the active file; `previous` to the last file of the session before. A previous file whose last
//!   complete line is not `session.end` was unclean; the file is never renamed.
//! - The caps (per component, at start and at each rotation): at most `files` files, `bytes` bytes, `age` old; oldest
//!   first, never a locked file. The global cap and gzip are the app's (decision 1).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
#[path = "writer/unix.rs"]
mod os;
#[cfg(windows)]
#[path = "writer/windows.rs"]
mod os;

use os::{AsFd, BorrowedFd, OwnedFd, osp, read_link, set_link};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// The per-component caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Caps {
    /// The most files kept.
    pub files: usize,
    /// The most bytes kept, summed over the files.
    pub bytes: u64,
    /// The oldest file kept.
    pub age: Duration,
}

impl Caps {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(files: usize, bytes: u64, age: Duration) -> Caps {
        Caps { files, bytes, age }
    }
}

impl Default for Caps {
    fn default() -> Caps {
        Caps {
            files: 20,
            bytes: 200 * 1024 * 1024,
            age: Duration::from_secs(14 * 24 * 3600),
        }
    }
}

/// Writing stops below `stop_below` free bytes and resumes above `resume_above`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiskRule {
    /// Writing stops below this many free bytes.
    pub stop_below: u64,
    /// Writing resumes above this many free bytes.
    pub resume_above: u64,
}

impl DiskRule {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(stop_below: u64, resume_above: u64) -> DiskRule {
        DiskRule {
            stop_below,
            resume_above,
        }
    }
}

impl Default for DiskRule {
    fn default() -> DiskRule {
        DiskRule {
            stop_below: 2 << 30,
            resume_above: 3 << 30,
        }
    }
}

/// The lab folder: `<home>/Library/Logs/<v's folder>/<comp>`, contained as a crash log's folder is
/// (`runecraft_ipc::process::unix::resolve_dir`: a canonical home, each level opened with `O_DIRECTORY | O_NOFOLLOW`, a missing
/// one made with `mkdirat` in its opened parent; never through a link). Refused when `v` names no folder.
pub fn lab_dir(
    v: &crate::Vocab,
    home: &Path,
    comp: &str,
) -> Result<(OwnedFd, PathBuf), crate::Error> {
    lab_dir_why(v, home, comp).map_err(crate::Error)
}

fn lab_dir_why(v: &crate::Vocab, home: &Path, comp: &str) -> Result<(OwnedFd, PathBuf), String> {
    let folder = v
        .folder
        .ok_or("this vocabulary names no log folder (the folder is the parent's)")?;
    let (mut fd, mut path) = osp::resolve_dir(home)?;
    for part in [folder, comp] {
        path.push(part);
        let next = match osp::open_dir_nofollow(Some(fd.as_fd()), Path::new(part)) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                runecraft_ipc::dirfd::mkdir(fd.as_fd(), part, 0o700)
                    .map_err(|e| format!("mkdir {}: {e}", path.display()))?;
                osp::open_dir_nofollow(Some(fd.as_fd()), Path::new(part))
                    .map_err(|e| format!("{}: {e} (refused)", path.display()))?
            }
            Err(e) => return Err(format!("{}: {e} (refused)", path.display())),
        };
        fd = next;
    }
    Ok((fd, path))
}

pub(crate) struct Writer {
    dir: OwnedFd,
    pub(crate) path: PathBuf,
    comp: &'static str,
    base: String,
    part: u32,
    file: File,
    pub(crate) name: String,
    size: u64,
    buf: Vec<u8>,
    buf_lines: u64,
    rotate_bytes: u64,
    caps: Caps,
    pub(crate) previous: Option<String>,
    pub(crate) previous_clean: Option<bool>,
    /// The `current` file is still held by a live process (another writer in this folder): not a previous session.
    pub(crate) previous_running: bool,
    /// A failed rotation is retried no sooner than this.
    retry_at: Option<Instant>,
    last_complaint: Option<Instant>,
    /// Lines that never reached the file (the hard ceiling, a failed write).
    pub(crate) lost: u64,
    /// The prefix of this writer's own stderr complaints (the vocabulary's `tag`; the drainer sets it).
    pub(crate) tag: &'static str,
}

/// The log files' and the salt's mode.
pub(crate) const FILE_MODE: u32 = 0o600;
/// Past a failed rotation the file may grow to this many times the rotation size, never more.
pub(crate) const CEILING_FACTOR: u64 = 2;
/// The wait before a failed rotation is tried again.
pub(crate) const ROTATE_RETRY: Duration = Duration::from_millis(250);

fn open_locked(dir: &OwnedFd, folder: &Path, name: &str) -> Result<File, String> {
    let f = runecraft_ipc::dirfd::open_append(dir.as_fd(), name, FILE_MODE).map_err(|e| {
        format!(
            "{} could not be opened as a plain file: {e} (refused)",
            folder.join(name).display()
        )
    })?;
    if !osp::flock_exclusive_nonblocking(f.as_fd()) {
        return Err(format!(
            "{} is locked by another process",
            folder.join(name).display()
        ));
    }
    Ok(f)
}

/// Whether another holder has `name` under flock (an open that fails counts as locked: never delete what we cannot
/// check).
pub(crate) fn locked_elsewhere(dir: BorrowedFd<'_>, name: &str) -> bool {
    let Ok(f) = runecraft_ipc::dirfd::open_read(dir, name) else {
        return true;
    };
    if osp::flock_exclusive_nonblocking(f.as_fd()) {
        osp::flock_unlock(f.as_fd());
        false
    } else {
        true
    }
}

/// Whether a live process holds `name` under flock: Some(true) only for a held flock; Some(false) for a file
/// nobody holds; None when nothing (or a dangling link's nothing) is there.
pub(crate) fn held_by_another(dir: BorrowedFd<'_>, name: &str) -> Option<bool> {
    let f = runecraft_ipc::dirfd::open_read(dir, name).ok()?;
    if osp::flock_exclusive_nonblocking(f.as_fd()) {
        osp::flock_unlock(f.as_fd());
        Some(false)
    } else {
        Some(true)
    }
}

/// Whether the file's last complete line is `session.end` (a torn last line is skipped).
pub(crate) fn ended_clean(dir: BorrowedFd<'_>, name: &str) -> Option<bool> {
    let mut f = runecraft_ipc::dirfd::open_read(dir, name).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(8192);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail).ok()?;
    let complete = match tail.iter().rposition(|&b| b == b'\n') {
        Some(i) => &tail[..i],
        None => return Some(false),
    };
    let last = complete.rsplit(|&b| b == b'\n').next().unwrap_or(complete);
    Some(
        last.windows(b"\"msg\":\"session.end\"".len())
            .any(|w| w == b"\"msg\":\"session.end\""),
    )
}

/// The plain file name the platform pointer names, if it is one of `comp`'s logs.
fn link_target(dir: BorrowedFd<'_>, link: &str, comp: &str) -> Option<String> {
    read_link(dir, link).filter(|s| s.starts_with(&format!("{comp}-")) && s.ends_with(".log"))
}

/// The file a log folder's `current` names (its link on unix, its pointer file on Windows), if it is one of `comp`'s
/// files: callers read it the same way on every OS.
pub fn resolve_current(folder: &Path, comp: &str) -> Option<String> {
    let dir = osp::open_dir_nofollow(None, folder).ok()?;
    link_target(dir.as_fd(), "current", comp)
}

/// As [`resolve_current`], for `previous` (the last file of the session before).
pub fn resolve_previous(folder: &Path, comp: &str) -> Option<String> {
    let dir = osp::open_dir_nofollow(None, folder).ok()?;
    link_target(dir.as_fd(), "previous", comp)
}

impl Writer {
    pub(crate) fn open(
        dir: OwnedFd,
        path: PathBuf,
        comp: &'static str,
        rotate_bytes: u64,
        caps: Caps,
        now_ns: u64,
    ) -> Result<Writer, String> {
        let mut previous = link_target(dir.as_fd(), "current", comp);
        let mut previous_clean = None;
        let mut previous_running = false;
        if let Some(p) = &previous {
            match held_by_another(dir.as_fd(), p) {
                // A live session, not a previous one: `previous` is left where it is.
                Some(true) => previous_running = true,
                Some(false) => previous_clean = ended_clean(dir.as_fd(), p),
                // `current` dangles (its file is gone, or unreadable): the previous session was unclean.
                None => previous_clean = Some(false),
            }
        }
        let base = format!(
            "{comp}-{}-{}",
            crate::json::utc_stamp(now_ns),
            std::process::id()
        );
        let name = format!("{base}.log");
        let file = open_locked(&dir, &path, &name)?;
        let size = file.metadata().map_or(0, |m| m.len());
        if previous_running {
            previous = None;
        } else if let Some(p) = &previous {
            set_link(dir.as_fd(), "previous", p);
        }
        set_link(dir.as_fd(), "current", &name);
        let mut w = Writer {
            dir,
            path,
            comp,
            base,
            part: 0,
            file,
            name,
            size,
            buf: Vec::with_capacity(64 * 1024),
            buf_lines: 0,
            rotate_bytes: rotate_bytes.max(4096),
            caps,
            previous,
            previous_clean,
            previous_running,
            retry_at: None,
            last_complaint: None,
            lost: 0,
            tag: "log",
        };
        w.enforce_caps();
        Ok(w)
    }

    pub(crate) fn dir_fd(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }

    /// One whole line (with its `\n`) into the buffer; rotation first when it would cross the size limit. False: the
    /// line was dropped at the hard ceiling and counted in `lost`.
    pub(crate) fn push_line(&mut self, line: &[u8]) -> bool {
        let pending = self.size + self.buf.len() as u64;
        if pending + line.len() as u64 > self.rotate_bytes && pending > 0 {
            let due = self.retry_at.is_none_or(|t| Instant::now() >= t);
            if due {
                self.flush();
                if self.rotate() {
                    self.retry_at = None;
                } else {
                    self.retry_at = Some(Instant::now() + ROTATE_RETRY);
                }
            }
        }
        if self.size + (self.buf.len() + line.len()) as u64 > CEILING_FACTOR * self.rotate_bytes {
            self.lost += 1;
            return false;
        }
        self.buf.extend_from_slice(line);
        self.buf_lines += 1;
        true
    }

    /// Bytes buffered and not yet written.
    pub(crate) fn pending(&self) -> usize {
        self.buf.len()
    }

    /// `write(2)` of the buffer (O_APPEND: two writers in one folder never interleave inside a line, since each line
    /// is inside one write of whole lines). No fsync: a `kill -9` keeps every written byte (the page cache). True when
    /// every byte landed. A partial write (ENOSPC) is ended with a `\n`, so the torn piece is a line of its own that
    /// readers skip, never glued to the next record; its lines count as lost.
    pub(crate) fn flush(&mut self) -> bool {
        if self.buf.is_empty() {
            return true;
        }
        let mut done = 0;
        let mut ok = true;
        while done < self.buf.len() {
            match self.file.write(&self.buf[done..]) {
                Ok(0) => {
                    ok = false;
                    break;
                }
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        self.size += done as u64;
        if !ok {
            if done > 0
                && self.buf.get(done - 1) != Some(&b'\n')
                && self.file.write_all(b"\n").is_ok()
            {
                self.size += 1;
            }
            self.lost += self.buf_lines;
            self.complain("a write failed; its lines are lost");
        }
        self.buf.clear();
        self.buf_lines = 0;
        ok
    }

    /// One stderr line per minute at most.
    fn complain(&mut self, what: &str) {
        let now = Instant::now();
        if self
            .last_complaint
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(60))
        {
            return;
        }
        self.last_complaint = Some(now);
        runecraft_rt::os::write_stderr_raw(
            format!("{}: {}: {what}\n", self.tag, self.path.display()).as_bytes(),
        );
    }

    fn rotate(&mut self) -> bool {
        let name = format!("{}-{}.log", self.base, self.part + 1);
        match open_locked(&self.dir, &self.path, &name) {
            Ok(f) => {
                // The old file's descriptor closes here, which releases its flock.
                self.part += 1;
                self.file = f;
                self.name = name;
                self.size = self.file.metadata().map_or(0, |m| m.len());
                set_link(self.dir.as_fd(), "current", &self.name);
                self.enforce_caps();
                true
            }
            Err(e) => {
                self.complain(&format!(
                    "rotation refused ({e}); writing on to at most {CEILING_FACTOR}x the size"
                ));
                false
            }
        }
    }

    /// The caps, oldest first, never the active file or a locked one (all through the held folder).
    pub(crate) fn enforce_caps(&mut self) {
        let dir = self.dir.as_fd();
        let Ok(names) = runecraft_ipc::dirfd::list(dir) else {
            return;
        };
        let prefix = format!("{}-", self.comp);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let mut files: Vec<(i64, String, u64)> = Vec::new();
        for n in names {
            if n == self.name
                || !n.starts_with(&prefix)
                || !(n.ends_with(".log") || n.ends_with(".log.gz"))
            {
                continue;
            }
            let Ok(Some(e)) = runecraft_ipc::dirfd::stat(dir, &n) else {
                continue;
            };
            if !e.is_file {
                continue;
            }
            files.push((e.mtime_secs, n, e.len));
        }
        files.sort();
        let mut count = files.len() + 1;
        let mut total: u64 = files.iter().map(|f| f.2).sum::<u64>() + self.size;
        let max_age = self.caps.age.as_secs() as i64;
        for (mtime, n, len) in files {
            let old = now.saturating_sub(mtime) > max_age;
            if !(count > self.caps.files || total > self.caps.bytes || old) {
                break;
            }
            if locked_elsewhere(dir, &n) {
                continue;
            }
            if runecraft_ipc::dirfd::unlink(dir, &n).is_ok() {
                count -= 1;
                total = total.saturating_sub(len);
            }
        }
    }
}

/// Lowercase hex.
pub(crate) fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 32 hex digits to 16 bytes (the salt variable and the folder's `salt` file).
pub fn parse_salt(s: &str) -> Option<[u8; 16]> {
    let s = s.trim();
    if s.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for (i, out) in b.iter_mut().enumerate() {
        *out = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(b)
}

/// The standalone fallback when the salt variable is absent: the folder's `salt` file, 16 random bytes
/// as 32 hex, mode 0600. Made as `salt.<pid>.tmp` (`O_CREAT | O_EXCL | O_NOFOLLOW`), then moved into place with a
/// rename that never replaces, so two creators never mix; the loser (and any reader that finds it half-written)
/// reads the winner's, retrying briefly. `Err`: why there is no usable file salt (the caller records it, loudly).
pub(crate) fn folder_salt(dir: BorrowedFd<'_>) -> Result<[u8; 16], String> {
    let read = |dir: BorrowedFd<'_>| -> Option<Result<[u8; 16], String>> {
        let mut f = runecraft_ipc::dirfd::open_read(dir, "salt").ok()?;
        let mut s = String::new();
        if f.read_to_string(&mut s).is_err() {
            return Some(Err("the salt file is unreadable".into()));
        }
        Some(
            parse_salt(&s)
                .ok_or_else(|| format!("the salt file holds {} bytes, not 32 hex", s.len())),
        )
    };
    for attempt in 0..5 {
        match read(dir) {
            Some(Ok(b)) => return Ok(b),
            Some(Err(e)) if attempt == 4 => return Err(e),
            Some(Err(_)) => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            None => {}
        }
        let mut b = [0u8; 16];
        osp::getentropy(&mut b)
            .map_err(|e| format!("getentropy: errno {}", e.raw_os_error().unwrap_or(0)))?;
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let tmp = format!(
            "salt.{}.{}.tmp",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let mut f = runecraft_ipc::dirfd::create_excl(dir, &tmp, FILE_MODE)
            .map_err(|e| format!("the salt file could not be made: {e}"))?;
        let written = f.write_all(to_hex(&b).as_bytes()).is_ok();
        drop(f);
        if !written {
            let _ = runecraft_ipc::dirfd::unlink(dir, &tmp);
            return Err("the salt file could not be written".into());
        }
        if runecraft_ipc::dirfd::rename_excl(dir, &tmp, "salt").is_err() {
            // Another creator won: read theirs (the next turn of the loop).
            let _ = runecraft_ipc::dirfd::unlink(dir, &tmp);
        }
    }
    Err("the salt file could not be settled".into())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::example_vocab::EXAMPLE;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "runecraft-log-writer-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(d).unwrap()
    }

    fn open(dir: &Path, rotate: u64, caps: Caps) -> Result<Writer, String> {
        let (fd, p) = runecraft_ipc::process::unix::resolve_explicit_dir(dir)?;
        Writer::open(fd, p, "core", rotate, caps, 1_794_344_645_000_000_000)
    }

    fn logs(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("core-") && n.ends_with(".log"))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn current_and_previous_require_a_component_log_leaf() {
        let d = scratch("pointer-leaves");
        let dir = d.as_path();
        let valid = "core-valid.log";
        let wrong = "other-valid.log";
        let nested = "core-nested/inside.log";
        fs::write(dir.join(valid), b"").unwrap();
        fs::write(dir.join(wrong), b"").unwrap();
        fs::create_dir(dir.join("core-nested")).unwrap();
        fs::write(dir.join(nested), b"").unwrap();
        for (link, resolve) in [
            (
                "current",
                resolve_current as fn(&Path, &str) -> Option<String>,
            ),
            ("previous", resolve_previous),
        ] {
            let pointer = dir.join(link);
            std::os::unix::fs::symlink(valid, &pointer).unwrap();
            assert_eq!(resolve(dir, "core").as_deref(), Some(valid));
            for target in [wrong, nested] {
                fs::remove_file(&pointer).unwrap();
                std::os::unix::fs::symlink(target, &pointer).unwrap();
                assert_eq!(resolve(dir, "core"), None, "{link} target {target}");
            }
        }
    }

    #[test]
    fn failed_pointer_replacement_preserves_destination_and_removes_temp() {
        let dir = scratch("pointer-replacement");
        let target = "core-valid.log";
        fs::write(dir.join(target), b"").unwrap();
        let (fd, _) = runecraft_ipc::process::unix::resolve_explicit_dir(&dir).unwrap();
        set_link(fd.as_fd(), "current", target);
        assert_eq!(resolve_current(&dir, "core").as_deref(), Some(target));

        let blocked = dir.join("previous");
        fs::create_dir(&blocked).unwrap();
        let sentinel = blocked.join("keep");
        fs::write(&sentinel, b"keep").unwrap();
        set_link(fd.as_fd(), "previous", target);

        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
        assert_eq!(resolve_previous(&dir, "core"), None);
        assert_eq!(resolve_current(&dir, "core").as_deref(), Some(target));
        let temp = dir.join(format!(".previous.{}.tmp", std::process::id()));
        assert_eq!(
            fs::symlink_metadata(temp).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn rotation_at_the_limit_moves_current_and_never_splits_a_line() {
        let d = scratch("rotate");
        let mut w = open(&d, 4096, Caps::default()).unwrap();
        let line = format!("{{\"msg\":\"{}\"}}\n", "x".repeat(90));
        for _ in 0..200 {
            w.push_line(line.as_bytes());
        }
        w.flush();
        let files = logs(&d);
        assert!(files.len() >= 4, "{files:?}");
        let pid = std::process::id();
        assert!(
            files.contains(&format!("core-20261110T210405Z-{pid}.log")),
            "{files:?}"
        );
        assert!(
            files.contains(&format!("core-20261110T210405Z-{pid}-1.log")),
            "{files:?}"
        );
        let mut total = 0;
        for f in &files {
            let b = fs::read(d.join(f)).unwrap();
            assert!(b.len() as u64 <= 4096, "{f}: {}", b.len());
            assert!(b.ends_with(b"\n"));
            assert_eq!(b.len() % line.len(), 0, "{f}: whole lines only");
            total += b.len();
        }
        assert_eq!(total, 200 * line.len());
        let cur = fs::read_link(d.join("current")).unwrap();
        assert_eq!(cur.to_str().unwrap(), w.name);
        assert_eq!(&w.name, files.iter().max_by_key(|f| f.len()).unwrap());
    }

    #[test]
    fn caps_delete_oldest_first_and_never_a_locked_or_active_file() {
        let d = scratch("caps");
        let old = SystemTime::now() - Duration::from_secs(3600);
        for i in 0..25 {
            let p = d.join(format!("core-20200101T0000{i:02}Z-1.log"));
            fs::write(&p, vec![b'a'; 1000]).unwrap();
            let f = fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(old + Duration::from_secs(i)).unwrap();
        }
        // The oldest is held by "another core".
        let held = runecraft_ipc::process::unix::open_read_nofollow_nonblocking(
            &d.join("core-20200101T000000Z-1.log"),
        )
        .unwrap();
        assert!(runecraft_ipc::process::unix::flock_exclusive_nonblocking(
            held.as_fd()
        ));
        // An ancient one goes for its age, whatever the count.
        let ancient = d.join("core-20190101T000000Z-9.log");
        fs::write(&ancient, b"x\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&ancient)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(15 * 24 * 3600))
            .unwrap();
        let w = open(
            &d,
            1 << 20,
            Caps {
                files: 20,
                ..Caps::default()
            },
        )
        .unwrap();
        let files = logs(&d);
        assert!(!ancient.exists(), "older than 14 days");
        assert!(
            files.contains(&"core-20200101T000000Z-1.log".to_string()),
            "the locked file stays"
        );
        assert!(files.contains(&w.name));
        // 25 old + the active one, over 20: the oldest unlocked go (01..=06), the locked 00 stays.
        assert_eq!(files.len(), 20, "{files:?}");
        for i in 1..=6 {
            assert!(
                !files.contains(&format!("core-20200101T0000{i:02}Z-1.log")),
                "{i}"
            );
        }
        assert!(files.contains(&"core-20200101T000007Z-1.log".to_string()));
        drop(held);
        drop(w);
        // The byte cap: 2,999 bytes over 1,000-byte files keeps the newest two (and the empty active file).
        let d = scratch("caps-bytes");
        for i in 0..5 {
            let p = d.join(format!("core-20200101T0000{i:02}Z-1.log"));
            fs::write(&p, vec![b'a'; 1000]).unwrap();
            fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(old + Duration::from_secs(i))
                .unwrap();
        }
        let w = open(
            &d,
            1 << 20,
            Caps {
                bytes: 2999,
                ..Caps::default()
            },
        )
        .unwrap();
        let files = logs(&d);
        assert_eq!(files.len(), 3, "{files:?}");
        assert!(files.contains(&"core-20200101T000003Z-1.log".to_string()));
        assert!(files.contains(&"core-20200101T000004Z-1.log".to_string()));
        assert!(files.contains(&w.name));
    }

    #[test]
    fn a_second_writer_on_a_held_file_is_refused() {
        let d = scratch("held");
        let w = open(&d, 1 << 20, Caps::default()).unwrap();
        let e = open(&d, 1 << 20, Caps::default()).err().unwrap();
        assert!(e.contains("locked"), "{e}");
        drop(w);
        // Released with its descriptor: the same name opens again (O_APPEND, never truncated).
        assert!(open(&d, 1 << 20, Caps::default()).is_ok());
    }

    #[test]
    fn the_previous_session_is_marked_clean_or_unclean_and_a_torn_line_is_skipped() {
        let d = scratch("prev");
        let unclean = "core-20261109T000000Z-7.log";
        fs::write(
            d.join(unclean),
            b"{\"msg\":\"session.start\"}\n{\"msg\":\"x\"}\n{\"msg\":\"tor",
        )
        .unwrap();
        std::os::unix::fs::symlink(unclean, d.join("current")).unwrap();
        let w = open(&d, 1 << 20, Caps::default()).unwrap();
        assert_eq!(w.previous.as_deref(), Some(unclean));
        assert_eq!(w.previous_clean, Some(false));
        assert_eq!(
            fs::read_link(d.join("previous")).unwrap().to_str(),
            Some(unclean)
        );
        assert_eq!(
            fs::read_link(d.join("current")).unwrap().to_str(),
            Some(w.name.as_str())
        );
        drop(w);

        let d = scratch("prev-clean");
        let clean = "core-20261109T000000Z-8.log";
        fs::write(
            d.join(clean),
            b"{\"msg\":\"session.start\"}\n{\"msg\":\"session.end\",\"fields\":{}}\n{\"tor",
        )
        .unwrap();
        std::os::unix::fs::symlink(clean, d.join("current")).unwrap();
        let w = open(&d, 1 << 20, Caps::default()).unwrap();
        assert_eq!(
            w.previous_clean,
            Some(true),
            "a torn line after session.end is skipped"
        );
        drop(w);

        // A link that leaves the folder is not a previous file.
        let d = scratch("prev-out");
        std::os::unix::fs::symlink("/etc/passwd", d.join("current")).unwrap();
        let w = open(&d, 1 << 20, Caps::default()).unwrap();
        assert_eq!(w.previous, None);
    }

    #[test]
    fn the_lab_folder_is_made_inside_home_never_through_a_link() {
        let home = scratch("home");
        let (_, p) = lab_dir(&EXAMPLE, &home, "core").unwrap();
        assert_eq!(p, home.join("Library/Logs/Example App/core"));
        assert!(p.is_dir());
        let home2 = scratch("home-link");
        let outside = scratch("outside");
        fs::create_dir_all(home2.join("Library/Logs")).unwrap();
        std::os::unix::fs::symlink(&outside, home2.join("Library/Logs/Example App")).unwrap();
        assert!(lab_dir(&EXAMPLE, &home2, "core").is_err());
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn the_salt_is_made_once_0600_by_exclusive_create_and_a_bad_one_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("salt");
        let w = open(&d, 1 << 20, Caps::default()).unwrap();
        // Eight creators at once agree on one salt.
        let got: Vec<[u8; 16]> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..8)
                .map(|_| sc.spawn(|| folder_salt(w.dir_fd()).unwrap()))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(got.windows(2).all(|x| x[0] == x[1]), "{got:?}");
        assert_eq!(fs::read_to_string(d.join("salt")).unwrap().len(), 32);
        assert_eq!(
            fs::metadata(d.join("salt")).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!logs(&d).is_empty());
        assert_eq!(
            fs::metadata(d.join(&w.name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            fs::read_dir(&d)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp"))
        );
        let d2 = scratch("salt-bad");
        fs::write(d2.join("salt"), "0011").unwrap();
        let w2 = open(&d2, 1 << 20, Caps::default()).unwrap();
        assert!(folder_salt(w2.dir_fd()).unwrap_err().contains("not 32 hex"));
        assert_eq!(
            fs::read_to_string(d2.join("salt")).unwrap(),
            "0011",
            "never overwritten"
        );
        assert_eq!(
            parse_salt("000102030405060708090a0b0c0d0e0f").unwrap()[15],
            15
        );
    }

    /// A rotation that cannot open its file backs off (no per-line retry) and the file stops at the ceiling.
    #[test]
    fn a_failed_rotation_backs_off_and_the_file_stops_at_the_ceiling() {
        let d = scratch("rot-fail");
        let mut w = open(&d, 4096, Caps::default()).unwrap();
        // The next rotation's name is a folder: its open fails.
        fs::create_dir(d.join(format!("{}-1.log", w.base))).unwrap();
        let line = format!("{{\"msg\":\"{}\"}}\n", "y".repeat(90));
        let t = std::time::Instant::now();
        for _ in 0..2000 {
            w.push_line(line.as_bytes());
            w.flush();
        }
        assert!(t.elapsed() < Duration::from_secs(5));
        let size = fs::metadata(d.join(&w.name)).unwrap().len();
        assert!(size <= CEILING_FACTOR * 4096, "{size}");
        assert!(w.lost > 1500, "{}", w.lost);
        assert_eq!(w.part, 0);
        // The way is clear again: the next retry rotates.
        fs::remove_dir(d.join(format!("{}-1.log", w.base))).unwrap();
        std::thread::sleep(ROTATE_RETRY + Duration::from_millis(20));
        assert!(w.push_line(line.as_bytes()));
        assert_eq!(w.part, 1);
    }

    /// After the folder is moved away, the caps and links act in the moved folder, never in a new folder that now
    /// sits at the old path.
    #[test]
    fn caps_and_links_stay_in_the_held_folder_after_it_moves() {
        let d = scratch("moved");
        let mut w = open(
            &d,
            4096,
            Caps {
                files: 2,
                ..Caps::default()
            },
        )
        .unwrap();
        let moved = d.with_extension("away");
        let _ = fs::remove_dir_all(&moved);
        fs::rename(&d, &moved).unwrap();
        fs::create_dir(&d).unwrap();
        for i in 0..3 {
            fs::write(d.join(format!("core-20200101T00000{i}Z-1.log")), b"x").unwrap();
        }
        let line = format!("{{\"msg\":\"{}\"}}\n", "z".repeat(90));
        for _ in 0..200 {
            w.push_line(line.as_bytes());
        }
        w.flush();
        assert_eq!(
            logs(&d).len(),
            3,
            "the new folder at the old path is untouched"
        );
        assert!(!d.join("current").exists());
        assert!(logs(&moved).len() <= 2, "{:?}", logs(&moved));
        assert!(moved.join("current").symlink_metadata().is_ok());
    }

    /// A `current` still held by a live writer is not a previous session.
    #[test]
    fn a_running_session_is_not_taken_for_a_previous_one() {
        let d = scratch("running");
        let (fd, p) = runecraft_ipc::process::unix::resolve_explicit_dir(&d).unwrap();
        let first = Writer::open(
            fd,
            p,
            "core",
            1 << 20,
            Caps::default(),
            1_794_344_000_000_000_000,
        )
        .unwrap();
        let second = open(&d, 1 << 20, Caps::default()).unwrap();
        assert!(second.previous_running);
        assert_eq!(second.previous, None);
        assert_eq!(second.previous_clean, None);
        assert!(!d.join("previous").exists(), "previous is not moved");
        drop(first);
    }

    /// A dangling `current` is an unclean previous session, never a running one.
    #[test]
    fn a_dangling_current_is_an_unclean_previous_not_a_running_one() {
        let d = scratch("dangling");
        std::os::unix::fs::symlink("core-20261109T000000Z-9.log", d.join("current")).unwrap();
        let w = open(&d, 1 << 20, Caps::default()).unwrap();
        assert!(!w.previous_running);
        assert_eq!(w.previous.as_deref(), Some("core-20261109T000000Z-9.log"));
        assert_eq!(w.previous_clean, Some(false));
        assert_eq!(
            fs::read_link(d.join("current")).unwrap().to_str(),
            Some(w.name.as_str())
        );
    }
}

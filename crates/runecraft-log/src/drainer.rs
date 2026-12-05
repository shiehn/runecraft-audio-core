//! The drainer: one named thread (the vocabulary's `thread`), no async runtime. It owns the [`Writer`] and every
//! realtime ring's reader; nothing else touches them.
//!
//! - **Deferred open:** [`install_deferred`] starts the thread and settles the salt, but the
//!   session's file, the `current` / `previous` links and the cap sweep wait for [`open_file`], which the host application calls
//!   only once it serves (its `core.lock` held, its port bound). A refused start leaves the folder's links, its
//!   files and the caps untouched. Records before the open are kept in memory (at most [`PRE_OPEN_BYTES`]) and written
//!   after `session.start`; warnings and errors reach stderr at once either way.
//! - It wakes on `recv_timeout(50 ms)` (or a queued record). Realtime threads are pulled from and never signal.
//! - It writes a warning or an error at once (no drain pass between), flushes every `flush_every` (250 ms)
//!   otherwise, on [`flush_bounded`], and at [`shutdown`] (after `session.end`).
//! - Every `disk_every` (5 s) it reads the free space of the **held** folder (`fstatfs`); below the rule's floor
//!   it writes one `log.stopped {reason: "diskLow"}` and stops writing, and resumes (`log.resumed`) above its ceiling.
//! - Drops (a full queue, a full realtime ring, the file's hard ceiling or a failed write) are counted where they
//!   happen and written as `log.dropped`, coalesced to one per source a minute.
//! - An expiry of [`set_levels`]'s levels returns the levels to their launch values
//!   (`log.levels {reason: "expired"}`), under the one lock `set_levels` takes too.

use crate::rt::{RtReader, RtRecord};
use crate::writer::{Caps, DiskRule, Writer};
use crate::{Area, Level, Record, Value, Vocab};
#[cfg(windows)]
use runecraft_ipc::dirfd::os::{AsFd, BorrowedFd, OwnedFd};
use std::ffi::OsString;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// `log.dropped` per source at most this often (the first at once; the rest summed until then).
pub const DROP_REPORT_EVERY: Duration = Duration::from_secs(60);

fn note_drop(pending: &mut Vec<(&'static str, u64)>, thread: &'static str, n: u64) {
    match pending.iter_mut().find(|(t, _)| *t == thread) {
        Some((_, c)) => *c += n,
        None => pending.push((thread, n)),
    }
}

/// The most bytes of records kept before the file is open; later ones are counted as dropped.
pub const PRE_OPEN_BYTES: usize = 1 << 20;

/// The drainer's configuration.
#[non_exhaustive]
pub struct Config {
    /// `core`, `host` or `app` (the record's `comp`, the file prefix).
    pub comp: &'static str,
    /// The folder, held open; None: records at `warn` and above go to stderr, as today.
    pub dir: Option<(OwnedFd, PathBuf)>,
    /// The launch levels (the launch variable's spec over [`crate::DEFAULT_LEVELS`]).
    pub levels: u64,
    /// The salt variable's value (one salt per install, owned by the application): 32 hex digits. Absent: the folder's
    /// `salt` file (the lab and standalone fallback), else a salt for this process.
    pub salt: Option<String>,
    /// A file is rotated once it would pass this many bytes (at least 4 KiB).
    pub rotate_bytes: u64,
    /// The component's file count, byte and age caps: older files past them are deleted.
    pub caps: Caps,
    /// When writing stops and resumes on a filling disk.
    pub disk: DiskRule,
    /// The free-space probe of the held folder (a seam: tests pass their own).
    pub free_bytes: fn(BorrowedFd<'_>) -> Option<u64>,
    /// How often the drainer flushes the file.
    pub flush_every: Duration,
    /// How often the drainer reads the folder's free space.
    pub disk_every: Duration,
    /// Warnings and errors are echoed to stderr (a process's stderr is already logged by its parent).
    pub echo_stderr: bool,
    /// The application's words ([`crate::Vocab`]): every word the log writes.
    pub vocab: &'static Vocab,
    /// Called with the active file's name at the open and at each rotation (a crash handler's record names it).
    pub on_file: Option<fn(&str)>,
    /// Called with the last flushed line's `seq` at each flush (the same handler's).
    pub on_flushed: Option<fn(u64)>,
}

impl Config {
    /// The defaults for component `comp` with the application's words: no folder (stderr only), the default levels,
    /// 10 MiB files, 250 ms flushes, a 5 s disk check, stderr echo on, no hooks.
    pub fn new(comp: &'static str, vocab: &'static Vocab) -> Config {
        Config {
            comp,
            dir: None,
            levels: crate::DEFAULT_LEVELS,
            salt: None,
            rotate_bytes: 10 * 1024 * 1024,
            caps: Caps::default(),
            disk: DiskRule::default(),
            free_bytes: runecraft_ipc::dirfd::free_bytes,
            flush_every: Duration::from_millis(250),
            disk_every: Duration::from_secs(5),
            echo_stderr: true,
            vocab,
            on_file: None,
            on_flushed: None,
        }
    }
}

/// What [`open_file`] (or [`install`]) set up.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Installed {
    /// The session's file (None: no folder, stderr only).
    pub file: Option<PathBuf>,
    /// The previous session's file name, from the folder's `current` link (None: none).
    pub previous: Option<String>,
    /// Whether the previous session's file ended cleanly (None: no previous session).
    pub previous_clean: Option<bool>,
    /// The folder's `current` file is held by a live process (not a previous session).
    pub previous_running: bool,
}

impl Installed {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(
        file: Option<PathBuf>,
        previous: Option<String>,
        previous_clean: Option<bool>,
        previous_running: bool,
    ) -> Installed {
        Installed {
            file,
            previous,
            previous_clean,
            previous_running,
        }
    }
}

/// [`info`]'s answer.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Info {
    /// The log folder (None: stderr only).
    pub dir: Option<PathBuf>,
    /// The active file.
    pub file: Option<PathBuf>,
    /// Records dropped so far (a full queue or ring).
    pub drops: u64,
    /// Writing is stopped by the disk rule.
    pub stopped: bool,
    /// The level word in effect.
    pub levels: u64,
    /// The launch level word.
    pub launch_levels: u64,
    /// The time left before the levels return to the launch word (ms); None: no expiry.
    pub expires_in_ms: Option<u64>,
    /// `env`, `file` or `process`.
    pub salt_source: &'static str,
}

enum Msg {
    Rec(Record),
    Ring(RtReader),
    Open(SyncSender<Result<Installed, String>>),
    Flush(SyncSender<()>),
    Stop(SyncSender<()>),
}

struct Global {
    tx: SyncSender<Msg>,
    vocab: &'static Vocab,
    handle: Mutex<Option<JoinHandle<()>>>,
    dir: Option<PathBuf>,
}

static G: OnceLock<Global> = OnceLock::new();
static QUEUE_DROPS: AtomicU64 = AtomicU64::new(0);
static TOTAL_DROPS: AtomicU64 = AtomicU64::new(0);
static FLUSHED_SEQ: AtomicU64 = AtomicU64::new(0);
static WRITTEN: AtomicU64 = AtomicU64::new(0);
static STOPPED: AtomicBool = AtomicBool::new(false);
static LAUNCH: AtomicU64 = AtomicU64::new(crate::DEFAULT_LEVELS);
/// The expiry of [`set_levels`]'s levels, in host-clock ns (0: none).
static EXPIRES: AtomicU64 = AtomicU64::new(0);
/// `set_levels` and the expiry change the word and `EXPIRES` together under this (never a realtime thread).
/// It is held only for those stores and [`level_state`]'s
/// loads, never across I/O, a record's emission, a plugin call or any wait, so a child's Inline `log.set` (its reader
/// thread) never waits behind its message thread.
static LEVEL_LOCK: Mutex<()> = Mutex::new(());
/// Bumped by every [`set_levels`] (never by an expiry), under [`LEVEL_LOCK`]. Each bridge supervisor keeps
/// the last value it forwarded to its child.
static LEVEL_GEN: AtomicU64 = AtomicU64::new(0);
/// `log.set` outcomes, summed over every bridge of this process ([`Info`]'s child counts).
static CHILD_LOG_SET: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
static SALT_SOURCE: OnceLock<&'static str> = OnceLock::new();
/// The children's log folder: `--log-dir` for every child the host application spawns.
static CHILD_DIR: OnceLock<PathBuf> = OnceLock::new();

fn mono_ns() -> u64 {
    runecraft_rt::clock::ticks_to_ns(runecraft_rt::clock::host_ticks())
}

fn wall_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// Whether a drainer runs in this process.
pub fn installed() -> bool {
    G.get().is_some()
}

/// Lines written so far (tests).
pub fn record_count_for_tests() -> u64 {
    WRITTEN.load(Ordering::Relaxed)
}

/// The seq of the last line that reached the file (the crash line names it; only lines actually written).
pub fn flushed_seq() -> u64 {
    FLUSHED_SEQ.load(Ordering::Relaxed)
}

/// The levels word clamped to at most `max` in every area (a production launch above `info`).
pub fn clamp(word: u64, max: Level) -> u64 {
    let mut w = word;
    for a in crate::AREAS {
        if crate::level_of(word, a) > max {
            w = crate::with_level(w, a, max);
        }
    }
    w
}

/// The folder every child the host application spawns gets as `--log-dir` (once).
pub fn set_child_log_dir(dir: PathBuf) -> bool {
    CHILD_DIR.set(dir).is_ok()
}

/// The children's log-folder flag: every child that writes a log takes it.
pub const CHILD_LOG_DIR_FLAG: &str = "--log-dir";

/// The children's extra arguments: `--log-dir <dir>` when a child folder is set and a drainer runs.
pub fn child_args() -> Vec<OsString> {
    match CHILD_DIR.get() {
        Some(d) if installed() => vec![CHILD_LOG_DIR_FLAG.into(), d.clone().into_os_string()],
        _ => Vec::new(),
    }
}

/// The children's extra environment when a drainer runs: the launch variable (this process's LAUNCH levels, already
/// clamped as its own, never a temporary level) and the salt variable (the salt in effect: one key, so parent and
/// child hash a name alike).
pub fn child_env() -> Vec<(OsString, OsString)> {
    let Some(g) = G.get() else {
        return Vec::new();
    };
    vec![
        (
            g.vocab.env_levels.into(),
            crate::describe(g.vocab, LAUNCH.load(Ordering::Relaxed)).into(),
        ),
        (g.vocab.env_salt.into(), crate::salt_hex().into()),
    ]
}

/// `env` with every inherited copy of the two variables removed and [`child_env`] appended (one of each, no
/// duplicates). Without a drainer, `env` is unchanged.
pub fn with_child_env(mut env: Vec<(OsString, OsString)>) -> Vec<(OsString, OsString)> {
    let add = child_env();
    let Some(g) = G.get().filter(|_| !add.is_empty()) else {
        return env;
    };
    env.retain(|(k, _)| k != g.vocab.env_levels && k != g.vocab.env_salt);
    env.extend(add);
    env
}

/// [`install_deferred`] then [`open_file`] at once (tests, tools, and a process with nothing to refuse).
pub fn install(cfg: Config) -> Result<Installed, crate::Error> {
    install_why(cfg).map_err(crate::Error)
}

fn install_why(cfg: Config) -> Result<Installed, String> {
    install_deferred_why(cfg)?;
    open_file_why()
}

/// Starts the drainer (once per process) and settles the salt; the file waits for [`open_file`].
pub fn install_deferred(cfg: Config) -> Result<(), crate::Error> {
    install_deferred_why(cfg).map_err(crate::Error)
}

fn install_deferred_why(cfg: Config) -> Result<(), String> {
    if G.get().is_some() {
        return Err("the diagnostic log is already installed".into());
    }
    crate::set_vocab(cfg.vocab)?;
    let vocab = cfg.vocab;
    let now = wall_ns();
    let start_mono = mono_ns();
    let dir_path = cfg.dir.as_ref().map(|d| d.1.clone());
    // The salt, before any record can hash a name.
    let mut salt_notes: Vec<String> = Vec::new();
    let mut chosen: Option<([u8; 16], &'static str)> = None;
    if let Some(h) = &cfg.salt {
        match crate::writer::parse_salt(h) {
            Some(b) => chosen = Some((b, "env")),
            None => salt_notes.push(format!("{} is not 32 hex digits (ignored)", vocab.env_salt)),
        }
    }
    if chosen.is_none()
        && let Some((fd, _)) = &cfg.dir
    {
        match crate::writer::folder_salt(fd.as_fd()) {
            Ok(b) => chosen = Some((b, "file")),
            Err(e) => salt_notes.push(e),
        }
    }
    let source = match chosen {
        Some((b, src)) => {
            if crate::set_salt(&b) {
                src
            } else {
                salt_notes.push("a name was hashed before install: the process salt stays".into());
                "process"
            }
        }
        None => "process",
    };
    let _ = SALT_SOURCE.set(source);
    crate::store_levels(cfg.levels);
    LAUNCH.store(cfg.levels, Ordering::Relaxed);
    let (tx, rx) = std::sync::mpsc::sync_channel::<Msg>(crate::QUEUE);
    let d = Drainer {
        rx,
        writer: None,
        pending_dir: cfg.dir,
        pre_open: Vec::new(),
        pre_open_lost: 0,
        rings: Vec::new(),
        comp: cfg.comp,
        rotate_bytes: cfg.rotate_bytes,
        caps: cfg.caps,
        pid: std::process::id(),
        seq: 0,
        accepted_seq: 0,
        line: Vec::with_capacity(4096),
        urgent: false,
        last_flush: Instant::now(),
        last_disk: Instant::now(),
        disk: cfg.disk,
        free_bytes: cfg.free_bytes,
        disk_every: cfg.disk_every,
        flush_every: cfg.flush_every,
        echo: cfg.echo_stderr,
        stopped_lines: 0,
        reported_lost: 0,
        drops_pending: Vec::new(),
        last_drop_report: None,
        file_name: None,
        start_ns: now,
        start_mono,
        salt_source: source,
        salt_notes,
        vocab,
        on_file: cfg.on_file,
        on_flushed: cfg.on_flushed,
    };
    let handle = std::thread::Builder::new()
        .name(vocab.thread.into())
        .spawn(move || d.run())
        .map_err(|e| format!("the {} thread: {e}", vocab.thread))?;
    G.set(Global {
        tx,
        vocab,
        handle: Mutex::new(Some(handle)),
        dir: dir_path,
    })
    .map_err(|_| "the diagnostic log is already installed".to_string())?;
    Ok(())
}

/// Opens the session's file (links, cap sweep, `session.start`, then the records kept so far). Once; without a
/// folder it answers `file: None`.
pub fn open_file() -> Result<Installed, crate::Error> {
    open_file_why().map_err(crate::Error)
}

fn open_file_why() -> Result<Installed, String> {
    let Some(g) = G.get() else {
        return Err("the diagnostic log is not installed".into());
    };
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
    if !send_until(
        g,
        Msg::Open(ack_tx),
        Instant::now() + Duration::from_secs(2),
    ) {
        return Err(format!(
            "the {} thread did not take the open",
            g.vocab.thread
        ));
    }
    ack_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| format!("the {} thread did not answer the open", g.vocab.thread))?
}

/// The non-realtime path's hand-off: never blocks; a full queue drops and counts.
pub(crate) fn submit(rec: Record) {
    match G.get() {
        Some(g) => match g.tx.try_send(Msg::Rec(rec)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
                TOTAL_DROPS.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(Msg::Rec(r))) => to_stderr(&r),
            Err(TrySendError::Disconnected(_)) => {}
        },
        None => to_stderr(&rec),
    }
}

fn to_stderr(r: &Record) {
    if r.level > Level::Warn || r.level == Level::Off {
        return;
    }
    let mut out = Vec::with_capacity(128);
    let head = match crate::vocab() {
        Some(v) => format!(
            "{}: {} {}: {} ",
            v.tag,
            r.level.name(),
            v.area_name(r.area),
            r.msg
        ),
        None => format!("log: {} area{}: {} ", r.level.name(), r.area.id(), r.msg),
    };
    out.extend_from_slice(head.as_bytes());
    crate::json::push_fields(&mut out, r.fields.iter().map(|(k, v)| (*k, v)));
    out.push(b'\n');
    runecraft_rt::os::write_stderr_raw(&out);
}

/// Hands a realtime ring's reader to the drainer (false: no drainer, or its queue is full; a refusal is
/// counted and recorded, never silent).
pub(crate) fn register(r: RtReader, thread: &'static str) -> bool {
    let Some(g) = G.get() else { return false };
    if g.tx.try_send(Msg::Ring(r)).is_ok() {
        return true;
    }
    TOTAL_DROPS.fetch_add(1, Ordering::Relaxed);
    crate::emit(
        g.vocab.meta_area,
        Level::Warn,
        "log.ringRefused",
        vec![("thread", Value::Str(thread.into()))],
    );
    false
}

/// Sets the levels now, until `expires` (then the launch levels again); None: until changed.
pub fn set_levels(word: u64, expires: Option<Duration>) {
    {
        let _g = LEVEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::store_levels(word);
        EXPIRES.store(
            expires.map_or(0, |d| mono_ns().saturating_add(d.as_nanos() as u64).max(1)),
            Ordering::Relaxed,
        );
        LEVEL_GEN.fetch_add(1, Ordering::Release);
    }
    // Without a vocabulary (nothing set it) the record has no words to write: the level change stands, unrecorded.
    let Some(v) = crate::vocab() else { return };
    crate::emit(
        v.meta_area,
        Level::Info,
        "log.levels",
        vec![
            ("levels", Value::Str(crate::describe(v, word))),
            ("expiresInSec", expires.map(|d| d.as_secs()).into()),
        ],
    );
}

/// One consistent read of the level state (under `LEVEL_LOCK`), for a bridge supervisor forwarding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LevelState {
    /// [`set_levels`] calls so far.
    pub generation: u64,
    /// The word in effect.
    pub levels: u64,
    /// The launch word, restored at the expiry.
    pub launch: u64,
    /// The time left of the expiry (ms, floored; 0 once due, until the drainer restores the launch levels); None: no
    /// expiry.
    pub expires_in_ms: Option<u64>,
}

impl LevelState {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(
        generation: u64,
        levels: u64,
        launch: u64,
        expires_in_ms: Option<u64>,
    ) -> LevelState {
        LevelState {
            generation,
            levels,
            launch,
            expires_in_ms,
        }
    }
}

/// [`LevelState`] now. Never on a realtime thread.
pub fn level_state() -> LevelState {
    let _g = LEVEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let exp = EXPIRES.load(Ordering::Relaxed);
    LevelState {
        generation: LEVEL_GEN.load(Ordering::Acquire),
        levels: crate::levels(),
        launch: LAUNCH.load(Ordering::Relaxed),
        expires_in_ms: (exp != 0).then(|| exp.saturating_sub(mono_ns()) / 1_000_000),
    }
}

/// A `log.set` sent, and what the child answered: applied (the reply names the word sent), refused (an error
/// reply), or a different word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildLogSet {
    /// A `log.set` was sent.
    Sent = 0,
    /// The reply names the word sent.
    Applied = 1,
    /// An error reply.
    Refused = 2,
    /// The reply names another word.
    Mismatch = 3,
}

/// [`child_log_set`]'s sums. Every answer is one of `applied`, `refused`, `mismatch`, so `sent` minus their sum is the
/// frames not answered yet (or lost with a dead child).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChildLogSetCounts {
    /// Frames sent.
    pub sent: u64,
    /// Answers that applied the word sent.
    pub applied: u64,
    /// Error answers.
    pub refused: u64,
    /// Answers naming another word.
    pub mismatch: u64,
}

impl ChildLogSetCounts {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(sent: u64, applied: u64, refused: u64, mismatch: u64) -> ChildLogSetCounts {
        ChildLogSetCounts {
            sent,
            applied,
            refused,
            mismatch,
        }
    }
}

/// Count one `log.set` outcome (any bridge of this process).
pub fn note_child_log_set(o: ChildLogSet) {
    CHILD_LOG_SET[o as usize].fetch_add(1, Ordering::Relaxed);
}

/// The `log.set` sums over every bridge of this process.
pub fn child_log_set() -> ChildLogSetCounts {
    let n = |o: ChildLogSet| CHILD_LOG_SET[o as usize].load(Ordering::Relaxed);
    ChildLogSetCounts {
        sent: n(ChildLogSet::Sent),
        applied: n(ChildLogSet::Applied),
        refused: n(ChildLogSet::Refused),
        mismatch: n(ChildLogSet::Mismatch),
    }
}

/// The log state: levels, expiry, file, salt source and the children's `log.set` outcomes.
pub fn info() -> Info {
    let exp = EXPIRES.load(Ordering::Relaxed);
    Info {
        dir: G.get().and_then(|g| g.dir.clone()),
        file: FILE.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        drops: TOTAL_DROPS.load(Ordering::Relaxed),
        stopped: STOPPED.load(Ordering::Relaxed),
        levels: crate::levels(),
        launch_levels: LAUNCH.load(Ordering::Relaxed),
        expires_in_ms: (exp != 0).then(|| exp.saturating_sub(mono_ns()) / 1_000_000),
        salt_source: SALT_SOURCE.get().copied().unwrap_or("process"),
    }
}

fn send_until(g: &Global, mut m: Msg, deadline: Instant) -> bool {
    loop {
        match g.tx.try_send(m) {
            Ok(()) => return true,
            Err(TrySendError::Full(back)) if Instant::now() < deadline => {
                m = back;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return false,
        }
    }
}

/// The re-entry guard of [`flush_bounded`]: whether this is the drainer itself (its name is the installed vocabulary's
/// `thread`; with no drainer nothing is).
fn on_drainer_thread() -> bool {
    #[cfg(mutant_drainer_thread_literal)]
    return std::thread::current().name() == Some("log");
    #[cfg(not(mutant_drainer_thread_literal))]
    G.get()
        .is_some_and(|g| std::thread::current().name() == Some(g.vocab.thread))
}

/// Flushes what is queued and waits at most `timeout` (the panic hook's 20 ms). Never on a realtime thread; a no-op
/// on the drainer itself (a panic there) and without a drainer.
pub fn flush_bounded(timeout: Duration) {
    let Some(g) = G.get() else { return };
    if on_drainer_thread() || runecraft_rt::alloc_guard::in_realtime() {
        return;
    }
    let deadline = Instant::now() + timeout;
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
    if send_until(g, Msg::Flush(ack_tx), deadline) {
        let _ = ack_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

/// Writes `session.end` (when a file is open), flushes and joins the drainer (at most ~1 s). Records after it go to
/// stderr (warn and up). Every orderly exit of the host application calls it, a refused start included.
pub fn shutdown() {
    let Some(g) = G.get() else { return };
    let deadline = Instant::now() + Duration::from_secs(1);
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
    if send_until(g, Msg::Stop(ack_tx), deadline)
        && ack_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
        && let Some(h) = g.handle.lock().unwrap_or_else(|e| e.into_inner()).take()
    {
        let _ = h.join();
    }
}

struct Drainer {
    rx: Receiver<Msg>,
    writer: Option<Writer>,
    /// The folder, until [`open_file`].
    pending_dir: Option<(OwnedFd, PathBuf)>,
    /// The lines formatted before the open.
    pre_open: Vec<u8>,
    pre_open_lost: u64,
    rings: Vec<RtReader>,
    comp: &'static str,
    rotate_bytes: u64,
    caps: Caps,
    pid: u32,
    seq: u64,
    /// The seq of the last line the writer took.
    accepted_seq: u64,
    line: Vec<u8>,
    urgent: bool,
    last_flush: Instant,
    last_disk: Instant,
    disk: DiskRule,
    free_bytes: fn(BorrowedFd<'_>) -> Option<u64>,
    disk_every: Duration,
    flush_every: Duration,
    echo: bool,
    stopped_lines: u64,
    reported_lost: u64,
    /// Drops not yet reported, per source.
    drops_pending: Vec<(&'static str, u64)>,
    last_drop_report: Option<Instant>,
    file_name: Option<PathBuf>,
    start_ns: u64,
    start_mono: u64,
    salt_source: &'static str,
    salt_notes: Vec<String>,
    vocab: &'static Vocab,
    on_file: Option<fn(&str)>,
    on_flushed: Option<fn(u64)>,
}

impl Drainer {
    fn run(mut self) {
        loop {
            let first = self.rx.recv_timeout(Duration::from_millis(50));
            let mut stop = None;
            match first {
                Ok(m) => stop = self.handle(m),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            // Everything already queued, bounded by the queue's size.
            for _ in 0..crate::QUEUE {
                if stop.is_some() {
                    break;
                }
                match self.rx.try_recv() {
                    Ok(m) => stop = self.handle(m),
                    Err(_) => break,
                }
            }
            self.pull_rings();
            self.housekeeping();
            if let Some(ack) = stop {
                self.report_drops(true);
                if self.writer.is_some() {
                    let f = [("records", Value::U64(self.seq + 1))];
                    self.meta(
                        wall_ns(),
                        Level::Info,
                        self.vocab.meta_area,
                        "session.end",
                        &f,
                    );
                }
                self.flush();
                let _ = ack.send(());
                return;
            }
        }
        self.flush();
    }

    fn open(&mut self) -> Result<Installed, String> {
        if self.writer.is_some() {
            return Err("the session's file is already open".into());
        }
        let Some((fd, path)) = self.pending_dir.take() else {
            return Ok(Installed::default());
        };
        let mut w = Writer::open(
            fd,
            path,
            self.comp,
            self.rotate_bytes,
            self.caps,
            self.start_ns,
        )?;
        w.tag = self.vocab.tag;
        let installed = Installed {
            file: Some(w.path.join(&w.name)),
            previous: w.previous.clone(),
            previous_clean: w.previous_clean,
            previous_running: w.previous_running,
        };
        if let Some(f) = self.on_file {
            f(&w.name);
        }
        *FILE.lock().unwrap_or_else(|e| e.into_inner()) = installed.file.clone();
        self.file_name = installed.file.clone();
        self.writer = Some(w);
        // session.start first, stamped at install, so it sorts before every record of the session.
        let fields = [
            ("previous", installed.previous.clone().into()),
            ("previousClean", installed.previous_clean.into()),
            ("previousRunning", Value::Bool(installed.previous_running)),
            (
                "levels",
                Value::Str(crate::describe(self.vocab, crate::levels())),
            ),
        ];
        self.begin(
            self.start_ns,
            self.start_mono,
            Level::Info,
            self.vocab.meta_area,
            Some(self.vocab.thread),
            None,
            "session.start",
        );
        crate::json::push_fields(&mut self.line, fields.iter().map(|(k, v)| (*k, v)));
        self.end(Level::Info);
        // Where the salt came from; loud when it fell back.
        let notes = std::mem::take(&mut self.salt_notes);
        let level = if notes.is_empty() {
            Level::Info
        } else {
            Level::Warn
        };
        let f = [
            ("source", Value::Str(self.salt_source.into())),
            (
                "reason",
                (!notes.is_empty()).then(|| notes.join("; ")).into(),
            ),
        ];
        self.meta(wall_ns(), level, self.vocab.meta_area, "log.salt", &f);
        // The records kept before the open (their seq was assigned then; they follow session.start).
        let kept = std::mem::take(&mut self.pre_open);
        if let Some(w) = self.writer.as_mut() {
            for l in kept.split_inclusive(|&b| b == b'\n') {
                if w.push_line(l) {
                    WRITTEN.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.accepted_seq = self.seq;
        }
        if self.pre_open_lost > 0 {
            let f = [
                ("thread", Value::Str("preOpen".into())),
                ("count", Value::U64(self.pre_open_lost)),
            ];
            self.meta(
                wall_ns(),
                Level::Warn,
                self.vocab.meta_area,
                "log.dropped",
                &f,
            );
        }
        self.check_disk();
        self.flush();
        Ok(installed)
    }

    fn handle(&mut self, m: Msg) -> Option<SyncSender<()>> {
        match m {
            Msg::Rec(r) => self.record(&r),
            Msg::Ring(r) => self.rings.push(r),
            Msg::Open(ack) => {
                let r = self.open();
                let _ = ack.send(r);
            }
            Msg::Flush(ack) => {
                // Everything queued before the flush request first.
                while let Ok(m) = self.rx.try_recv() {
                    if let Some(stop) = self.handle(m) {
                        self.pull_rings();
                        self.flush();
                        let _ = ack.send(());
                        return Some(stop);
                    }
                }
                self.pull_rings();
                self.flush();
                let _ = ack.send(());
            }
            Msg::Stop(ack) => return Some(ack),
        }
        None
    }

    fn record(&mut self, r: &Record) {
        let mono = runecraft_rt::clock::ticks_to_ns(r.mono_ticks);
        self.begin(
            r.ts_ns,
            mono,
            r.level,
            r.area,
            r.thread.as_deref(),
            r.corr.as_deref(),
            &r.msg,
        );
        crate::json::push_fields(&mut self.line, r.fields.iter().map(|(k, v)| (*k, v)));
        self.end(r.level);
    }

    /// A record of the log itself: always written, whatever the levels.
    fn meta(
        &mut self,
        ts: u64,
        level: Level,
        area: Area,
        msg: &str,
        fields: &[(&'static str, Value)],
    ) {
        self.begin(
            ts,
            mono_ns(),
            level,
            area,
            Some(self.vocab.thread),
            None,
            msg,
        );
        crate::json::push_fields(&mut self.line, fields.iter().map(|(k, v)| (*k, v)));
        self.end(level);
    }

    fn rt(&mut self, thread: &'static str, r: &RtRecord, now_wall: u64, now_mono: u64) {
        let Some(ev) = self.vocab.events.get(r.code as usize) else {
            return;
        };
        let mono = runecraft_rt::clock::ticks_to_ns(r.mono);
        let ts = now_wall.saturating_sub(now_mono.saturating_sub(mono));
        let level = Level::from_u8(r.level).unwrap_or(ev.level);
        let area = Area::from_u8(r.area).unwrap_or(ev.area);
        self.begin(ts, mono, level, area, Some(thread), None, ev.name);
        let mut fields: Vec<(&str, Value)> = ev
            .fields
            .iter()
            .zip(r.a.iter())
            .map(|(k, v)| (*k, Value::U64(*v)))
            .collect();
        fields.push(("rtSeq", Value::U64(u64::from(r.seq))));
        if r.corr != 0 {
            fields.push(("corrHash", Value::Str(format!("{:016x}", r.corr))));
        }
        crate::json::push_fields(&mut self.line, fields.iter().map(|(k, v)| (*k, v)));
        self.end(level);
    }

    #[allow(clippy::too_many_arguments)]
    fn begin(
        &mut self,
        ts: u64,
        mono: u64,
        level: Level,
        area: Area,
        thread: Option<&str>,
        corr: Option<&str>,
        msg: &str,
    ) {
        self.seq += 1;
        self.line.clear();
        crate::json::push_head(
            &mut self.line,
            ts,
            mono,
            level.name(),
            self.vocab.area_name(area),
            thread,
            self.seq,
            self.pid,
            self.comp,
            corr,
            msg,
        );
    }

    fn end(&mut self, level: Level) {
        self.line.extend_from_slice(b"}\n");
        let loud = level != Level::Off && level <= Level::Warn;
        if loud && (self.echo || (self.writer.is_none() && self.pending_dir.is_none())) {
            let mut s = Vec::with_capacity(self.line.len() + 16);
            s.extend_from_slice(format!("{}{}: ", self.vocab.comp_prefix, self.comp).as_bytes());
            s.extend_from_slice(&self.line);
            runecraft_rt::os::write_stderr_raw(&s);
        }
        let Some(w) = self.writer.as_mut() else {
            if self.pending_dir.is_some() {
                // Kept until the open.
                if self.pre_open.len() + self.line.len() <= PRE_OPEN_BYTES {
                    self.pre_open.extend_from_slice(&self.line);
                } else {
                    self.pre_open_lost += 1;
                    TOTAL_DROPS.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        };
        if STOPPED.load(Ordering::Relaxed) {
            self.stopped_lines += 1;
            return;
        }
        if w.push_line(&self.line) {
            WRITTEN.fetch_add(1, Ordering::Relaxed);
            self.accepted_seq = self.seq;
        }
        if loud {
            // A warning or an error is written now, not after the rest of this drain pass.
            self.flush();
        }
    }

    fn pull_rings(&mut self) {
        if self.rings.is_empty() {
            return;
        }
        let now_wall = wall_ns();
        let now_mono = mono_ns();
        let mut rings = std::mem::take(&mut self.rings);
        let mut scratch: Vec<RtRecord> = Vec::new();
        let mut last = Vec::with_capacity(rings.len());
        for r in &mut rings {
            scratch.clear();
            // Whether this is the ring's last drain is decided before it (RtReader::drain_last).
            let (_, gone) = r.drain_last(|x| scratch.push(*x));
            last.push(gone);
            for x in &scratch {
                self.rt(r.thread, x, now_wall, now_mono);
            }
            let d = r.new_drops();
            if d > 0 {
                TOTAL_DROPS.fetch_add(d, Ordering::Relaxed);
                note_drop(&mut self.drops_pending, r.thread, d);
            }
        }
        // A ring whose realtime end was gone before the drain above is forgotten: that drain was its last.
        let mut last = last.into_iter();
        rings.retain(|_| !last.next().unwrap_or(false));
        self.rings = rings;
    }

    fn housekeeping(&mut self) {
        let q = QUEUE_DROPS.swap(0, Ordering::Relaxed);
        if q > 0 {
            note_drop(&mut self.drops_pending, "queue", q);
        }
        if let Some(w) = &self.writer {
            let lost = w.lost;
            if lost > self.reported_lost {
                let n = lost - self.reported_lost;
                self.reported_lost = lost;
                TOTAL_DROPS.fetch_add(n, Ordering::Relaxed);
                note_drop(&mut self.drops_pending, "file", n);
            }
        }
        self.report_drops(false);
        if EXPIRES.load(Ordering::Relaxed) != 0 {
            let expired = {
                let _g = LEVEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let exp = EXPIRES.load(Ordering::Relaxed);
                if exp != 0 && mono_ns() >= exp {
                    EXPIRES.store(0, Ordering::Relaxed);
                    let launch = LAUNCH.load(Ordering::Relaxed);
                    crate::store_levels(launch);
                    Some(launch)
                } else {
                    None
                }
            };
            if let Some(launch) = expired {
                let f = [
                    ("levels", Value::Str(crate::describe(self.vocab, launch))),
                    ("reason", Value::Str("expired".into())),
                ];
                self.meta(
                    wall_ns(),
                    Level::Info,
                    self.vocab.meta_area,
                    "log.levels",
                    &f,
                );
            }
        }
        if self.last_disk.elapsed() >= self.disk_every {
            self.check_disk();
        }
        if self.urgent || self.last_flush.elapsed() >= self.flush_every {
            self.flush();
        }
        if let Some(w) = &self.writer {
            let now = w.path.join(&w.name);
            if self.file_name.as_ref() != Some(&now) {
                *FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(now.clone());
                #[cfg(not(mutant_crash_diag_rotation_unwired))]
                if let Some(f) = self.on_file {
                    f(&w.name);
                }
                self.file_name = Some(now);
            }
        }
    }

    /// The drops, coalesced: at most one `log.dropped` per source a minute (the first at once), and at the end. A
    /// loss record that itself hits the file's ceiling is not counted again (no record-about-the-record loop).
    fn report_drops(&mut self, force: bool) {
        if self.drops_pending.is_empty() {
            return;
        }
        if !force
            && self
                .last_drop_report
                .is_some_and(|t| t.elapsed() < DROP_REPORT_EVERY)
        {
            return;
        }
        self.last_drop_report = Some(Instant::now());
        let pending = std::mem::take(&mut self.drops_pending);
        for (thread, count) in pending {
            let f = [
                ("thread", Value::Str(thread.into())),
                ("count", Value::U64(count)),
            ];
            self.meta(
                wall_ns(),
                Level::Warn,
                self.vocab.meta_area,
                "log.dropped",
                &f,
            );
        }
        if let Some(w) = &self.writer {
            self.reported_lost = w.lost;
        }
    }

    fn check_disk(&mut self) {
        self.last_disk = Instant::now();
        let Some(free) = self
            .writer
            .as_ref()
            .and_then(|w| (self.free_bytes)(w.dir_fd()))
        else {
            return;
        };
        let stopped = STOPPED.load(Ordering::Relaxed);
        if !stopped && free < self.disk.stop_below {
            let f = [
                ("reason", Value::Str("diskLow".into())),
                ("freeBytes", Value::U64(free)),
            ];
            self.meta(
                wall_ns(),
                Level::Warn,
                self.vocab.meta_area,
                "log.stopped",
                &f,
            );
            self.flush();
            STOPPED.store(true, Ordering::Relaxed);
        } else if stopped && free > self.disk.resume_above {
            STOPPED.store(false, Ordering::Relaxed);
            let f = [
                ("freeBytes", Value::U64(free)),
                ("linesLost", Value::U64(self.stopped_lines)),
            ];
            self.stopped_lines = 0;
            self.meta(
                wall_ns(),
                Level::Info,
                self.vocab.meta_area,
                "log.resumed",
                &f,
            );
        }
    }

    fn flush(&mut self) {
        self.urgent = false;
        self.last_flush = Instant::now();
        let ok = match self.writer.as_mut() {
            Some(w) if w.pending() > 0 => w.flush(),
            Some(_) => true,
            None => false,
        };
        if ok {
            // Only a seq that reached the file: the fatal-signal line names it.
            FLUSHED_SEQ.store(self.accepted_seq, Ordering::Relaxed);
            if let Some(f) = self.on_flushed {
                f(self.accepted_seq);
            }
        }
    }
}

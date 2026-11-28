//! `runecraft-log`: an opt-in diagnostic log for a realtime process.
//!
//! - **One switch** ([`enabled`]): one `AtomicU64` holds a level per area, 4 bits for each of the 16 [`Area`]s. A
//!   disabled site costs one relaxed load and a branch. The default is [`Level::Warn`] everywhere: errors and warnings
//!   stay on (and still reach stderr); `info`, `debug` and `trace` are off.
//! - **Non-realtime sites** use [`log!`]: it formats only after the level check, then `try_send`s one [`Record`] to a
//!   bounded queue ([`QUEUE`] records). A full queue drops and counts; the caller never blocks.
//! - **Realtime sites** never format, allocate, lock or make a syscall: each owns an [`RtLog`], a `runecraft_rt::handoff`
//!   SPSC ring of fixed 64-byte [`RtRecord`]s whose `code` names a row of the vocabulary's event table. A full ring
//!   counts a drop.
//! - **The drainer** is one named thread with no async runtime. It wakes on `recv_timeout(50 ms)`, pulls every ring,
//!   formats JSON Lines into a reused buffer and appends them with `write(2)` (`O_APPEND | O_CLOEXEC | O_NOFOLLOW`,
//!   `openat` in the held folder). It flushes on each warning or error, every 250 ms, and at exit.
//! - **Files**: `<comp>-<UTC>-<pid>.log`, one per session, rotated at 10 MiB, `current` / `previous` links, a `flock`
//!   on the active file, per-component caps (20 files, 200 MiB, 14 days), writing stopped below 2 GiB free and resumed
//!   above 3 GiB. No compression here.
//! - **Words**: the log names nothing itself. Every word it writes (the areas, the realtime rows, the folder, the
//!   environment variables, the drainer thread's name, the stderr prefixes) is the application's [`Vocab`], passed in
//!   [`Config`] and, for the pure functions ([`parse_levels`], [`describe`], [`lab_dir`]), as an argument.
//!
//! Privacy: names and paths from the user's document go through [`Value::hashed`] (`h:<8 hex>`, keyed with a
//! per-install salt). Params, results, audio and plugin state are never logged.
#![deny(missing_docs)]
// No std `eprintln!` / `println!` (they panic on a closed pipe): `runecraft_rt::safe_eprintln!` / `safe_println!`.
#![deny(clippy::print_stderr, clippy::print_stdout)]
#![forbid(unsafe_code)]

mod drainer;
mod json;
mod rt;
mod writer;

pub use drainer::{
    CHILD_LOG_DIR_FLAG, ChildLogSet, ChildLogSetCounts, Config, Info, Installed, LevelState,
    PRE_OPEN_BYTES, child_args, child_env, child_log_set, clamp, flush_bounded, flushed_seq, info,
    install, install_deferred, installed, level_state, note_child_log_set, open_file,
    record_count_for_tests, set_child_log_dir, set_levels, shutdown, with_child_env,
};
pub use json::{format_ts, utc_stamp};
pub use rt::{RtLog, RtReader, RtRecord, rt_pair};
pub use writer::{Caps, DiskRule, lab_dir, parse_salt, resolve_current, resolve_previous};

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

/// The non-realtime queue's bound (records). A full queue drops and counts.
pub const QUEUE: usize = 4096;
/// A realtime ring's entries (256 KiB of [`RtRecord`]s).
pub const RT_RING: usize = 4096;

/// An area, a realtime row and the application's words: the contract's types.
pub use runecraft_contracts::log::{AREAS, Area, Event, Vocab};

/// The log's refusal: why a vocabulary, a level spec, a folder or an install was refused. Its `Display` is the reason
/// exactly as the stderr warnings print it, and its `Debug` the reason's as a string's (the log goldens hold it).
#[derive(Clone, PartialEq, Eq)]
pub struct Error(String);

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

impl Error {
    /// The reason's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// The reason's text, for a caller that reports it in a message of its own.
impl From<Error> for String {
    fn from(e: Error) -> String {
        e.0
    }
}

static VOCAB: std::sync::OnceLock<&'static Vocab> = std::sync::OnceLock::new();

/// The process's vocabulary (once per process; the same one again is fine). [`install_deferred`] sets it from its
/// [`Config`]; a process that may log before it installs a drainer sets it first, so a warning on stderr has its words.
/// Refused: a second, different vocabulary, or one that fails [`Vocab::check`].
pub fn set_vocab(v: &'static Vocab) -> Result<(), crate::Error> {
    set_vocab_why(v).map_err(crate::Error)
}

fn set_vocab_why(v: &'static Vocab) -> Result<(), String> {
    v.check()
        .map_err(|e| format!("the vocabulary breaks the level grammar: {e}"))?;
    let set = VOCAB.get_or_init(|| v);
    if std::ptr::eq(*set, v) {
        Ok(())
    } else {
        Err("a second vocabulary in one process".into())
    }
}

/// The process's vocabulary, once set.
pub fn vocab() -> Option<&'static Vocab> {
    VOCAB.get().copied()
}

/// The levels, in order, and their words: the contract's ([`runecraft_contracts::log::Level`]).
pub use runecraft_contracts::log::{LEVELS, Level};
/// The correlation id's grammar, the one every hop checks (an application's wire, a parent -> child frame, the
/// child's echo): the contract's [`runecraft_contracts::log::corr_ok`], 1..=[`MAX_CORR_BYTES`] bytes of
/// `[A-Za-z0-9._:-]`.
pub use runecraft_contracts::log::{MAX_CORR_BYTES, corr_ok};

/// Every area at `level`.
pub const fn uniform(level: Level) -> u64 {
    (level as u64) * 0x1111_1111_1111_1111
}

/// The launch default: errors and warnings on everywhere (what stderr shows today), nothing else.
pub const DEFAULT_LEVELS: u64 = uniform(Level::Warn);

static WORD: AtomicU64 = AtomicU64::new(DEFAULT_LEVELS);

/// Whether a site of `area` at `level` is on. One relaxed load and a compare: realtime-safe.
#[inline(always)]
pub fn enabled(area: Area, level: Level) -> bool {
    ((WORD.load(Ordering::Relaxed) >> ((area.id() as u32) * 4)) & 0xF) >= level as u64
}

/// The contract's key of `area` over this process's level word: [`runecraft_contracts::log::AreaKey::enabled`] is then
/// exactly [`enabled`].
pub fn area_key(area: Area) -> runecraft_contracts::log::AreaKey {
    runecraft_contracts::log::AreaKey::new(&WORD, area.id())
}

/// The level word in effect.
pub fn levels() -> u64 {
    WORD.load(Ordering::Relaxed)
}

/// One area's level in `word` (an out-of-range nibble reads as `trace`, the highest).
pub fn level_of(word: u64, area: Area) -> Level {
    let v = ((word >> ((area.id() as u32) * 4)) & 0xF) as u8;
    Level::from_u8(v).unwrap_or(Level::Trace)
}

/// `word` with `area` at `level`.
pub fn with_level(word: u64, area: Area, level: Level) -> u64 {
    let shift = (area.id() as u32) * 4;
    (word & !(0xF << shift)) | ((level as u64) << shift)
}

/// Unit tests that move the level word hold this (they share one process).
#[cfg(test)]
pub(crate) static TEST_LEVELS: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn store_levels(word: u64) {
    WORD.store(word, Ordering::Relaxed);
}

/// The longest level spec [`parse_levels`] reads (a boundary: the environment and a runtime level change).
pub const MAX_SPEC_BYTES: usize = 1024;

/// A level spec (the launch variable's grammar): comma-separated items, each `level` (every area), `all=level` /
/// `*=level` (every area) or `area=level` (a word of `v`), applied left to right over `base`. Whitespace around an item
/// is ignored; an empty value is `base`. Anything else is refused whole, with the reason.
pub fn parse_levels(v: &Vocab, spec: &str, base: u64) -> Result<u64, crate::Error> {
    parse_levels_why(v, spec, base).map_err(crate::Error)
}

fn parse_levels_why(v: &Vocab, spec: &str, base: u64) -> Result<u64, String> {
    if spec.len() > MAX_SPEC_BYTES {
        return Err(format!(
            "a level spec of {} bytes is over {MAX_SPEC_BYTES}",
            spec.len()
        ));
    }
    let mut word = base;
    for item in spec.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (area, level) = match item.split_once('=') {
            None => (None, item),
            Some((a, l)) => (Some(a.trim()), l.trim()),
        };
        let level = Level::from_name(level).ok_or_else(|| {
            format!("unknown level {level:?} (off, error, warn, info, debug, trace)")
        })?;
        match area {
            None | Some("all") | Some("*") => word = uniform(level),
            Some(a) => {
                let area = v.area(a).ok_or_else(|| format!("unknown area {a:?}"))?;
                word = with_level(word, area, level);
            }
        }
    }
    Ok(word)
}

/// The level word as `area=level` pairs in nibble order, with `v`'s words (what a child is passed, and `session.start`'s
/// `levels`).
pub fn describe(v: &Vocab, word: u64) -> String {
    let mut s = String::new();
    for a in AREAS {
        if !s.is_empty() {
            s.push(',');
        }
        s.push_str(v.area_name(a));
        s.push('=');
        s.push_str(level_of(word, a).name());
    }
    s
}

/// A child process's areas from its parent's level spec. A parent passes its child `describe` of its launch levels:
/// 16 `word=level` pairs in nibble order. When `spec` is exactly that, its 16 words pass [`Vocab::check`] and the
/// words at the `pinned` nibbles equal `defaults`' words there, the child takes the parent's words (the rest of
/// `defaults` unchanged): the nibbles agree by construction, and the child writes its parent's words. Otherwise the
/// reason, and the caller keeps `defaults` (a partial or hand-written spec then parses against them as ever).
/// Called once, at start (the adopted vocabulary is leaked: one per process).
pub fn adopt_areas(
    spec: &str,
    defaults: &'static Vocab,
    pinned: &[u8],
) -> Result<&'static Vocab, crate::Error> {
    adopt_areas_why(spec, defaults, pinned).map_err(crate::Error)
}

fn adopt_areas_why(
    spec: &str,
    defaults: &'static Vocab,
    pinned: &[u8],
) -> Result<&'static Vocab, String> {
    if spec.len() > MAX_SPEC_BYTES {
        return Err(format!(
            "a level spec of {} bytes is over {MAX_SPEC_BYTES}",
            spec.len()
        ));
    }
    let items: Vec<&str> = spec.split(',').collect();
    if items.len() != 16 {
        return Err(format!(
            "not a complete area list ({} items, not 16)",
            items.len()
        ));
    }
    // Judged on the borrowed words first: a refused spec leaves nothing behind (nothing leaked, nothing kept).
    let mut words = [""; 16];
    for (i, item) in items.iter().enumerate() {
        let (w, l) = item
            .trim()
            .split_once('=')
            .ok_or_else(|| format!("item {i} is not area=level"))?;
        let (w, l) = (w.trim(), l.trim());
        if w == "all" || w == "*" || Level::from_name(l).is_none() {
            return Err(format!("item {i} is not area=level"));
        }
        words[i] = w;
    }
    for &n in pinned {
        let (theirs, ours) = (words[n as usize], defaults.areas[n as usize]);
        if theirs != ours && !cfg!(mutant_adopt_skips_pinned_words) {
            return Err(format!(
                "the parent's areas disagree with this process's at nibble {n}: {theirs} != {ours}"
            ));
        }
    }
    runecraft_contracts::log::check_words(&words)
        .map_err(|e| format!("the parent's areas break the level grammar: {e}"))?;
    if words == defaults.areas {
        return Ok(defaults);
    }
    // Accepted: only now is anything kept (one vocabulary per process, made once at start).
    let mut kept = [""; 16];
    for (k, w) in kept.iter_mut().zip(words) {
        *k = Box::leak(w.to_string().into_boxed_str());
    }
    let mut v = *defaults;
    v.areas = kept;
    Ok(Box::leak(Box::new(v)))
}

/// A field value of a non-realtime record.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// An unsigned integer.
    U64(u64),
    /// A signed integer.
    I64(i64),
    /// A float (a non-finite one is written as `null`).
    F64(f64),
    /// A boolean.
    Bool(bool),
    /// A text, written as it is.
    Str(String),
    /// JSON `null`.
    Null,
}

impl Value {
    /// A name or path from the user's document, as `h:<8 hex>`: the first 4 bytes of HMAC-SHA-256 keyed by the
    /// per-install salt over `s` ([`hash_name`]).
    pub fn hashed(s: &str) -> Value {
        Value::Str(hash_name(s))
    }
}

macro_rules! value_from {
    ($($t:ty => $v:ident as $c:ty),* $(,)?) => {
        $(impl From<$t> for Value {
            fn from(x: $t) -> Value {
                Value::$v(x as $c)
            }
        })*
    };
}
value_from!(u8 => U64 as u64, u16 => U64 as u64, u32 => U64 as u64, u64 => U64 as u64, usize => U64 as u64,
    i8 => I64 as i64, i16 => I64 as i64, i32 => I64 as i64, i64 => I64 as i64, isize => I64 as i64,
    f32 => F64 as f64, f64 => F64 as f64);

impl From<bool> for Value {
    fn from(x: bool) -> Value {
        Value::Bool(x)
    }
}
impl From<&str> for Value {
    fn from(x: &str) -> Value {
        Value::Str(x.to_string())
    }
}
impl From<String> for Value {
    fn from(x: String) -> Value {
        Value::Str(x)
    }
}
impl From<&String> for Value {
    fn from(x: &String) -> Value {
        Value::Str(x.clone())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(x: Option<T>) -> Value {
        x.map_or(Value::Null, Into::into)
    }
}

/// One non-realtime record, formatted by the drainer.
#[derive(Clone, Debug)]
pub struct Record {
    /// Wall clock, ns since the Unix epoch.
    pub ts_ns: u64,
    /// Host clock ticks (`mach_absolute_time`), converted to ns by the drainer.
    pub mono_ticks: u64,
    /// The record's level.
    pub level: Level,
    /// The record's area.
    pub area: Area,
    /// The writing thread's name, if it has one.
    pub thread: Option<String>,
    /// The correlation id of the request it was written for.
    pub corr: Option<String>,
    /// The message.
    pub msg: Cow<'static, str>,
    /// The named field values, in the order written.
    pub fields: Vec<(&'static str, Value)>,
}

thread_local! {
    /// The correlation id of the request this thread is serving (set by the wire's control loop).
    static CORR: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// `corr` is this thread's correlation id until the guard drops (the previous one is restored).
pub struct CorrScope {
    previous: Option<String>,
}

impl CorrScope {
    /// Sets this thread's correlation id to `corr` until the returned guard drops.
    pub fn enter(corr: Option<&str>) -> CorrScope {
        let previous = CORR.with(|c| c.replace(corr.map(str::to_string)));
        CorrScope { previous }
    }
}

impl Drop for CorrScope {
    fn drop(&mut self) {
        let p = self.previous.take();
        CORR.with(|c| *c.borrow_mut() = p);
    }
}

/// This thread's correlation id.
pub fn current_corr() -> Option<String> {
    CORR.with(|c| c.borrow().clone())
}

/// The 64-bit hash of a correlation id that realtime records carry (FNV-1a; 0 is "none").
pub fn corr_hash(corr: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in corr.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h.max(1)
}

/// `h:<8 hex>` of `s` under the salt: the first 8 hex digits (4 bytes) of HMAC-SHA256(key = the 16 salt bytes, msg =
/// the UTF-8 bytes of `s`). Every process of one install hashes alike (one salt).
pub fn hash_name(s: &str) -> String {
    hash_keyed(&salt(), s)
}

/// [`hash_name`] under an explicit salt (the vectors).
pub fn hash_keyed(salt: &[u8; 16], s: &str) -> String {
    let mac = hmac_sha256(salt, s.as_bytes());
    format!("h:{}", writer::to_hex(&mac[..4]))
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    #[cfg(target_os = "macos")]
    {
        let mut h = runecraft_ipc::digest::Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize()
    }
    #[cfg(not(target_os = "macos"))]
    {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }
}

/// HMAC-SHA256 (RFC 2104), over the system SHA-256 (CommonCrypto through `runecraft_ipc::digest` on macOS); checked
/// against RFC 4231.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: [u8; 64] = std::array::from_fn(|i| k[i] ^ 0x36);
    let opad: [u8; 64] = std::array::from_fn(|i| k[i] ^ 0x5c);
    let inner = sha256(&[&ipad, msg]);
    sha256(&[&opad, &inner])
}

static SALT: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();

/// The salt in effect: the salt variable's (one per install, from the application), else the folder's `salt` file
/// (the standalone fallback), else per process (set at install; a hash before install fixes the process salt).
pub(crate) fn salt() -> [u8; 16] {
    *SALT.get_or_init(|| {
        let mut b = [0u8; 16];
        #[cfg(unix)]
        let _ = runecraft_ipc::process::unix::getentropy(&mut b);
        #[cfg(windows)]
        let _ = runecraft_ipc::process::windows::getentropy(&mut b);
        b
    })
}

/// False when a salt was already in effect (a hash ran before install).
pub(crate) fn set_salt(bytes: &[u8; 16]) -> bool {
    SALT.set(*bytes).is_ok()
}

/// The salt in effect as 32 hex digits: what a parent passes its children in the salt variable. Never logged.
pub fn salt_hex() -> String {
    writer::to_hex(&salt())
}

/// The non-realtime entry point behind [`log!`] (call it only after [`enabled`] said yes).
pub fn emit(
    area: Area,
    level: Level,
    msg: impl Into<Cow<'static, str>>,
    fields: Vec<(&'static str, Value)>,
) {
    drainer::submit(stamped(area, level, msg.into(), fields, current_corr()));
}

/// A record of now, on this thread: what [`emit`] and [`Sink`] both submit.
fn stamped(
    area: Area,
    level: Level,
    msg: Cow<'static, str>,
    fields: Vec<(&'static str, Value)>,
    corr: Option<String>,
) -> Record {
    Record {
        ts_ns: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64),
        mono_ticks: runecraft_rt::clock::host_ticks(),
        level,
        area,
        thread: std::thread::current().name().map(str::to_string),
        corr,
        msg,
        fields,
    }
}

/// This log as the contract's [`runecraft_contracts::log::LogSink`]: a record is built as [`emit`] builds one, except
/// that its corr is the record's own (never this thread's), and a [`runecraft_contracts::log::Value::Hashed`] name is
/// written as [`Value::hashed`] writes it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sink;

impl Sink {
    fn record_of(r: &runecraft_contracts::log::Record<'_>) -> Record {
        use runecraft_contracts::log::Value as C;
        let fields = r
            .fields
            .iter()
            .map(|(k, v)| {
                let v = match v {
                    C::U64(x) => Value::U64(*x),
                    C::I64(x) => Value::I64(*x),
                    C::F64(x) => Value::F64(*x),
                    C::Bool(x) => Value::Bool(*x),
                    C::Str(x) => Value::Str(x.clone()),
                    C::Null => Value::Null,
                    C::Hashed(x) => Value::hashed(x),
                };
                (*k, v)
            })
            .collect();
        stamped(
            Area::from_u8_const(r.area.nibble()),
            r.level,
            r.msg.clone(),
            fields,
            r.corr.map(str::to_string),
        )
    }
}

impl runecraft_contracts::log::LogSink for Sink {
    fn record(&self, r: &runecraft_contracts::log::Record<'_>) {
        drainer::submit(Sink::record_of(r));
    }
}

/// A non-realtime record: `log!(area, Level::Info, "msg", key = value, ...)`. Nothing is evaluated past the
/// level check when the site is off. Never on a realtime thread (it allocates): those use [`RtLog`].
#[macro_export]
macro_rules! log {
    ($area:expr, $level:expr, $msg:expr $(, $k:ident = $v:expr)* $(,)?) => {
        if $crate::enabled($area, $level) {
            $crate::emit($area, $level, $msg, vec![$((stringify!($k), $crate::Value::from($v))),*]);
        }
    };
}

#[cfg(test)]
#[path = "../tests/common/example_vocab.rs"]
pub(crate) mod example_vocab;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::example_vocab::{CTL, EXAMPLE, NET, SOUND};

    #[test]
    fn the_default_is_warn_everywhere_and_a_site_costs_one_compare() {
        for a in AREAS {
            assert_eq!(level_of(DEFAULT_LEVELS, a), Level::Warn);
        }
        assert_eq!(DEFAULT_LEVELS, 0x2222_2222_2222_2222);
    }

    #[test]
    fn specs_parse_left_to_right_and_refuse_whole() {
        let w = parse_levels(&EXAMPLE, "debug", DEFAULT_LEVELS).unwrap();
        assert_eq!(w, uniform(Level::Debug));
        let w = parse_levels(
            &EXAMPLE,
            " all=error , net=trace,sound=off ",
            DEFAULT_LEVELS,
        )
        .unwrap();
        assert_eq!(level_of(w, NET), Level::Trace);
        assert_eq!(level_of(w, SOUND), Level::Off);
        assert_eq!(level_of(w, CTL), Level::Error);
        assert_eq!(parse_levels(&EXAMPLE, "", 7).unwrap(), 7);
        assert!(
            parse_levels(&EXAMPLE, "net=loud", DEFAULT_LEVELS)
                .unwrap_err()
                .as_str()
                .contains("unknown level")
        );
        assert!(
            parse_levels(&EXAMPLE, "nope=info", DEFAULT_LEVELS)
                .unwrap_err()
                .as_str()
                .contains("unknown area")
        );
        assert!(parse_levels(&EXAMPLE, &"a".repeat(MAX_SPEC_BYTES + 1), 0).is_err());
        let d = describe(&EXAMPLE, w);
        assert_eq!(
            parse_levels(&EXAMPLE, &d, 0).unwrap(),
            w,
            "describe round-trips"
        );
    }

    /// One line of `r` as the drainer writes it, with the time and the clock fixed (they are the call's own).
    fn line_of(r: &Record) -> String {
        let mut out = Vec::new();
        json::push_head(
            &mut out,
            0,
            0,
            r.level.name(),
            EXAMPLE.area_name(r.area),
            r.thread.as_deref(),
            1,
            2,
            "core",
            r.corr.as_deref(),
            &r.msg,
        );
        json::push_fields(&mut out, r.fields.iter().map(|(k, v)| (*k, v)));
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_sinks_line_is_the_macros_line() {
        use runecraft_contracts::log::{Record as C, Value as V};
        let area = EXAMPLE.area("link").unwrap();
        let t = std::thread::Builder::new()
            .name("sink-test".into())
            .spawn(move || {
                let _c = CorrScope::enter(Some("i-42"));
                // What `log!` hands the drainer (its corr this thread's).
                let ours = stamped(
                    area,
                    Level::Warn,
                    "link.x".into(),
                    vec![
                        ("u", Value::from(7u64)),
                        ("i", Value::from(-3i64)),
                        ("f", Value::from(1.5f64)),
                        ("b", Value::from(true)),
                        ("s", Value::from("quote \" tab \t")),
                        ("name", Value::hashed("My Plugin")),
                        ("none", Value::Null),
                    ],
                    current_corr(),
                );
                // The sink's, from the contract's record with the same inputs (its corr explicit).
                let theirs = Sink::record_of(&C {
                    level: Level::Warn,
                    area: area_key(area),
                    msg: "link.x".into(),
                    fields: vec![
                        ("u", V::from(7u64)),
                        ("i", V::from(-3i64)),
                        ("f", V::from(1.5f64)),
                        ("b", V::from(true)),
                        ("s", V::from("quote \" tab \t")),
                        ("name", V::Hashed("My Plugin".into())),
                        ("none", V::Null),
                    ],
                    corr: Some("i-42"),
                });
                assert_eq!(line_of(&ours), line_of(&theirs));
                // The sink never reads this thread's corr: only the record's.
                let none = Sink::record_of(&C {
                    level: Level::Info,
                    area: area_key(area),
                    msg: "link.y".into(),
                    fields: vec![],
                    corr: None,
                });
                assert_eq!(none.corr, None);
                assert_eq!(none.thread.as_deref(), Some("sink-test"));
            })
            .unwrap();
        t.join().unwrap();
    }

    #[test]
    fn an_area_key_is_enabled_exactly_when_the_log_is() {
        let _g = TEST_LEVELS.lock().unwrap_or_else(|e| e.into_inner());
        for word in [
            DEFAULT_LEVELS,
            uniform(Level::Off),
            uniform(Level::Trace),
            0x0123_4501_2345_0123,
        ] {
            store_levels(word);
            for a in AREAS {
                for l in LEVELS {
                    assert_eq!(
                        area_key(a).enabled(l),
                        enabled(a, l),
                        "{word:#x} {a:?} {l:?}"
                    );
                }
                assert_eq!(area_key(a).nibble(), a.id());
            }
        }
        store_levels(DEFAULT_LEVELS);
    }

    #[test]
    fn hashed_names_are_hmac_sha256_with_the_published_vectors() {
        // RFC 4231 test case 2.
        assert_eq!(
            writer::to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 test case 6 (a key longer than the block).
        assert_eq!(
            writer::to_hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // The name hash's own vectors are the application's (one definition across its processes).
        let a = hash_name("My Secret Song");
        assert_eq!(a, hash_name("My Secret Song"));
        assert!(a.starts_with("h:") && a.len() == 10, "{a}");
        assert_ne!(corr_hash("i-1"), corr_hash("i-2"));
        assert_ne!(corr_hash(""), 0);
    }
}

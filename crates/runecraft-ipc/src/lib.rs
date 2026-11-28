//! `runecraft-ipc`: the cross-process floor. One of the few crates allowed to hold `unsafe` code; each module states
//! its safety contract and each `unsafe` block states why it holds.
//!
//! - [`bridge`]: unlinked shared-memory regions and the child page, the doorbell, the waits, the mach channel (route
//!   B's registered port, route A's bootstrap name, port messages); the spawn and its registration window are
//!   [`process::spawn_child`] (and, on macOS, `process::macos::spawn_child_registering`).
//! - [`process`]: the parent watch and signals, a child's spawn and exit, a scan child's process group and its kill,
//!   process listings, `poll`, descriptor 3 of a supervised child.
//! - [`channel`]: the control channel to a spawned child, as split halves bound after the spawn, with the objects a
//!   frame gives the child.
//! - [`uds`]: a Unix socket's peer credentials and `SCM_RIGHTS` descriptor passing.
//! - [`instance`]: the random instance id a region header and a chain load carry.
//! - [`dirfd`]: operations relative to a held folder descriptor (list, stat, unlink, symlink, rename, readlink, open,
//!   mkdir, `fstatfs`), so a log or a store walks no path after it opened its folder.
//! - `digest` (macOS only): SHA-256 through CommonCrypto.
//! - [`process::unix`] holds the unix-only calls: the spawn by descriptor, the raw-pid waits, descriptor 3, and the
//!   file calls a log needs (`flock`, `getentropy`, `mkdirat`, the `Library/Logs` folder walk `resolve_dir`).
//! - [`Error`]: the crate's refusal with a reason (a folder refused, an OS call's errno).
//! - Errors: [`Error`] for the calls that refuse with a reason; the typed refusals [`process::GroupKillError`]
//!   (a group signal), [`bridge::TooManyWaiters`] (a doorbell's endpoints) and [`bridge::WakeError`] (a wake, `Copy`
//!   for the audio callback); every other call answers `io::Error`.
#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::print_stderr, clippy::print_stdout)]

// Per-OS bodies: every function has a macOS body and a Linux body (`cfg(target_os = "macos")` /
// `cfg(target_os = "linux")`, never "not macOS"); any other target fails here, loudly, before a silent stub compiles.
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
compile_error!("runecraft-ipc: no implementation for this target (macOS and Linux bodies only)");

#[cfg(not(loom))]
pub mod bridge;
pub mod channel;
// SHA-256 through CommonCrypto: macOS only by design (other targets hash with the portable `sha2` in their callers).
#[cfg(target_os = "macos")]
pub mod digest;
#[cfg(unix)]
pub mod dirfd;
/// The folder-relative file calls on Windows (`NtCreateFile` relative to a held folder; pointer files for links).
#[cfg(windows)]
#[path = "dirfd/windows.rs"]
pub mod dirfd;
pub mod instance;
pub mod process;
#[cfg(unix)]
pub mod uds;
// The helpers the Windows bodies share (handles owned at once, the last error, deadlines, the random source).
#[cfg(windows)]
mod win;

/// The crate's refusal with a reason, for the calls that are neither a raw `io::Error` nor a typed refusal of their own
/// ([`process::GroupKillError`], [`bridge::TooManyWaiters`], [`bridge::WakeError`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A folder the floor refuses to use; the text is the reason, as the logs print it.
    Refused(String),
    /// An OS call failed with this errno.
    Os(i32),
}

impl Error {
    /// The errno, when the error is an OS call's.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Error::Os(e) => Some(*e),
            Error::Refused(_) => None,
        }
    }
}

/// The reason exactly as the logs have always printed it (a refused folder's text; an errno as `io::Error` prints it).
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(why) => f.write_str(why),
            Error::Os(e) => write!(f, "{}", std::io::Error::from_raw_os_error(*e)),
        }
    }
}

impl std::error::Error for Error {}

/// The reason's text, for a caller that reports it in a message of its own.
impl From<Error> for String {
    fn from(e: Error) -> String {
        e.to_string()
    }
}

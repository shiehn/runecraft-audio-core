//! POSIX / Darwin process calls of the cross-process floor: the parent watch and signals, a child's spawn (with the
//! mach registration window) and its exit, the process group of a scan child and its kill, process listings, `poll`,
//! descriptor 3 of a supervised child.
//!
//! SAFETY contract of this module: every function takes only owned Rust values or borrowed file descriptors that the
//! caller keeps open for the duration of the call; every buffer passed to the C side is a live Rust allocation whose
//! length is passed with it; nothing returned to the caller borrows C memory (strings are copied out before the call's
//! buffer goes away); no function retains a pointer after it returns.

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
#[cfg_attr(windows, allow(unused_imports))]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

/// The unix-only calls (the spawn by descriptor, the raw-pid waits, descriptor 3, the log's file calls) and the unix
/// extension of [`GroupLeader`].
#[cfg(unix)]
pub mod unix;
#[cfg(unix)]
use unix::*;
/// The Linux bodies of the process queries (`/proc`).
#[cfg(target_os = "linux")]
mod linux;

#[cfg(unix)]
/// This process's parent pid now (`getppid`; 1 once the parent died and launchd adopted us).
pub fn parent_pid() -> u32 {
    // SAFETY: getppid has no preconditions and cannot fail.
    unsafe { libc::getppid() as u32 }
}

#[cfg(unix)]
/// The parent a process was started by, read once, on the first line of `main`: a parent read after set-up
/// is wrong when the parent died during it (the kernel has reparented us by then, so the read returns the new parent
/// and an exit-with-parent watch on it never fires). Only for a process that must exit with its parent (a supervised
/// child, or a program under its exit-with-parent mode): [`EntryParent::gone`] also counts launchd (pid 1) as gone,
/// which is wrong for a process launchd itself started.
///
/// On Linux an orphan is adopted by the nearest subreaper (such as `systemd --user`) or `init`, not always pid 1, so
/// [`EntryParent::read`] also records whether this process was adopted before it ran: its entry parent is in another
/// session and it leads no session of its own (a live parent shares its child's session; an adopter is in its own).
/// [`EntryParent::gone`] counts that as gone. Any `/proc` read or parse error is "not adopted". The false positive,
/// accepted as launchd's is: a live parent that moved itself to another session after the spawn reads as gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryParent(u32, #[cfg(target_os = "linux")] bool);

#[cfg(unix)]
impl EntryParent {
    /// Read the parent now. Call it before any set-up the parent could die during.
    pub fn read() -> EntryParent {
        let parent = parent_pid();
        #[cfg(target_os = "linux")]
        return EntryParent(parent, linux::adopted_at_entry(parent));
        #[cfg(not(target_os = "linux"))]
        EntryParent(parent)
    }

    /// The pid read at entry.
    pub fn pid(self) -> u32 {
        self.0
    }

    /// The parent is gone ([`parent_gone`] of the entry read and our parent now; on Linux, also adopted at entry).
    pub fn gone(self) -> bool {
        // The mutation check (never in a normal build): `--cfg mutant_entry_parent_adoption_ignored` drops the Linux
        // adoption rule; the callers' orphaned-before-main tests must fail.
        #[cfg(target_os = "linux")]
        if self.1 && !cfg!(mutant_entry_parent_adoption_ignored) {
            return true;
        }
        parent_gone(self.0, parent_pid())
    }

    /// Our parent now differs from the entry read (launchd as the entry parent is not taken as gone). Only for a
    /// caller's own mutation checks, which switch the launchd rule of [`EntryParent::gone`] off.
    #[doc(hidden)]
    pub fn changed(self) -> bool {
        parent_pid() != self.0
    }
}

#[cfg(unix)]
/// Whether a parent read as `at_entry` is gone when our parent is `now`: it changed, or it is launchd (pid 1). macOS
/// reparents every orphan to launchd, so a process orphaned before `main` ran starts with 1 as its parent: no later
/// change shows that death. For an exit-with-parent process only (see [`EntryParent`]).
pub fn parent_gone(at_entry: u32, now: u32) -> bool {
    // The mutation check (never in a normal build): `--cfg mutant_entry_parent_launchd_alive` drops the launchd
    // rule; this module's `a_parent_is_gone_once_changed_or_launchd` and the callers' orphan tests must fail.
    now != at_entry || (now == 1 && !cfg!(mutant_entry_parent_launchd_alive))
}

#[cfg(unix)]
/// Send `sig` to `pid` (a process this program started). True on success. Crate-private: a raw pid may have been
/// reaped and reused, so a caller outside the crate signals only through an owned handle ([`Child::kill`],
/// [`GroupLeader::kill_group`]).
pub(crate) fn signal_pid(pid: u32, sig: libc::c_int) -> bool {
    #[cfg(any(test, feature = "test-ledger"))]
    ledger::signalled(pid);
    // SAFETY: kill has no memory preconditions; the caller names its own child.
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

#[cfg(unix)]
/// Whether a process with this pid exists now (`kill(pid, 0)`: no signal is delivered). A probe of a pid this process
/// did not spawn (a supervised child's watch of its parent); the answer may be stale by the time it returns.
///
/// ```
/// assert!(runecraft_ipc::process::pid_exists(std::process::id()));
/// ```
///
/// The raw signals stay inside the crate: none of them compiles outside it.
///
/// ```compile_fail
/// runecraft_ipc::process::sigkill(std::process::id());
/// ```
///
/// ```compile_fail
/// runecraft_ipc::process::signal_pid(std::process::id(), 0);
/// ```
///
/// ```compile_fail
/// runecraft_ipc::process::sigterm(std::process::id());
/// ```
pub fn pid_exists(pid: u32) -> bool {
    signal_pid(pid, 0)
}

#[cfg(unix)]
/// [`signal_pid`] with SIGKILL.
pub(crate) fn sigkill(pid: u32) -> bool {
    signal_pid(pid, libc::SIGKILL)
}

/// How a child ended (`waitpid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildExit {
    /// Exited with this status.
    Exited(i32),
    /// Ended by this signal.
    Signaled(i32),
    /// Ended by an unhandled exception with this code (Windows' NTSTATUS). Never produced on macOS or Linux; every
    /// caller reads it as a crash.
    Exception(u32),
    /// Ended by our own kill: on unix a `SIGKILL` exit of a [`Child`] that [`Child::kill`] signalled,
    /// or of a [`GroupLeader`] whose group [`GroupLeader::kill_group`] SIGKILLed while it ran. A SIGKILL this process
    /// did not send stays [`ChildExit::Signaled`]. Windows maps its private kill exit code here, never an NTSTATUS.
    Killed,
}

#[cfg(unix)]
/// The exit as the logs and the events have always spelled it (the `Debug` form of before `Killed`): on unix our own
/// kill reads `Signaled(9)`, so every log line and golden that names an exit keeps its bytes.
impl std::fmt::Display for ChildExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildExit::Exited(n) => write!(f, "Exited({n})"),
            ChildExit::Signaled(s) => write!(f, "Signaled({s})"),
            ChildExit::Exception(c) => write!(f, "Exception({c})"),
            ChildExit::Killed => write!(f, "Signaled({})", libc::SIGKILL),
        }
    }
}

#[cfg(unix)]
/// `exit`, as [`ChildExit::Killed`] when it is a SIGKILL exit and this process sent it.
fn ours(exit: ChildExit, we_killed: bool) -> ChildExit {
    // The mutation check (never in a normal build): every SIGKILL exit is ours.
    // `a_sigkill_we_did_not_send_stays_signaled` must fail.
    match exit {
        ChildExit::Signaled(libc::SIGKILL) if we_killed || cfg!(mutant_killed_any_sigkill) => {
            ChildExit::Killed
        }
        e => e,
    }
}

/// The Windows bodies (the Windows port's file; not built until it is written).
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::{Child, ExitWaiter, GroupLeader, spawn_child, spawn_group};

/// What to spawn: the program, its arguments and its whole environment (nothing is inherited).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Spawn<'a> {
    /// The program's absolute path.
    pub program: &'a Path,
    /// Its arguments (argv[1..]).
    pub args: &'a [std::ffi::OsString],
    /// Its environment, exactly.
    pub env: &'a [(std::ffi::OsString, std::ffi::OsString)],
}

impl<'a> Spawn<'a> {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(
        program: &'a Path,
        args: &'a [std::ffi::OsString],
        env: &'a [(std::ffi::OsString, std::ffi::OsString)],
    ) -> Spawn<'a> {
        Spawn { program, args, env }
    }
}

/// Who a channel end may be bound to: a process this process spawned and still owns, a [`Child`] or a
/// [`GroupLeader`]. Sealed: a pid alone never binds (`ParentEnd::bind`), so a channel is only ever bound to our child.
///
/// ```compile_fail
/// let (p, _c) = runecraft_ipc::channel::channel_pair().unwrap();
/// let _ = p.bind(&4242u32);
/// ```
pub trait ChildIdentity: sealed::Sealed {
    /// The child's pid.
    fn child_pid(&self) -> u32;
    /// What the Windows peer check knows of the child (its handle, its job, its sandbox); `None` for a made-up peer,
    /// which therefore never passes the check.
    #[cfg(windows)]
    #[doc(hidden)]
    fn peer_identity(&self) -> Option<crate::channel::windows::PeerIdentity<'_>> {
        None
    }
}

mod sealed {
    /// The seal of [`super::ChildIdentity`].
    pub trait Sealed {}
}

impl sealed::Sealed for Child {}
impl ChildIdentity for Child {
    fn child_pid(&self) -> u32 {
        self.pid
    }
    #[cfg(windows)]
    fn peer_identity(&self) -> Option<crate::channel::windows::PeerIdentity<'_>> {
        Some(self.identity())
    }
}

impl sealed::Sealed for GroupLeader {}
impl ChildIdentity for GroupLeader {
    fn child_pid(&self) -> u32 {
        self.pid
    }
    #[cfg(windows)]
    fn peer_identity(&self) -> Option<crate::channel::windows::PeerIdentity<'_>> {
        Some(self.identity())
    }
}

/// A test's stand-in identity (test builds and the `test-peer` feature only): a pid with no process of ours behind it,
/// for the tests that bind a channel to a hand-made peer. Never in a shipped build; on Windows it fails the peer check
/// by construction.
#[cfg(any(test, feature = "test-peer"))]
#[doc(hidden)]
pub mod testing {
    /// A made-up peer pid.
    #[derive(Clone, Copy, Debug)]
    pub struct Unspawned(pub u32);

    impl super::sealed::Sealed for Unspawned {}
    impl super::ChildIdentity for Unspawned {
        fn child_pid(&self) -> u32 {
            self.0
        }
    }
}

#[cfg(unix)]
/// The portable spawn: `s`, with `end` as the child's end of the control channel (on unix its
/// descriptor 3; the parent's copy closes when this returns), no process group of its own and the caller's stderr:
/// the live child's spawn. The unix body is [`spawn_stdio_only`]'s.
#[cfg(not(loom))]
pub fn spawn_child(s: &Spawn<'_>, end: crate::channel::ChildEnd) -> std::io::Result<Child> {
    spawn_stdio_only(s.program, s.args, s.env, end.as_fd(), None).map(Child::from_spawned)
}

#[cfg(unix)]
/// The portable group spawn (the scan's): `s` leading a process group of its own, `end` as its channel end, and its
/// stderr on `stderr` (a pipe's write end, for the capture) or the caller's. The unix body is
/// [`spawn_stdio_only_in_group`]'s.
#[cfg(not(loom))]
pub fn spawn_group(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    stderr: Option<&std::io::PipeWriter>,
) -> std::io::Result<GroupLeader> {
    spawn_stdio_only_in_group(
        s.program,
        s.args,
        s.env,
        end.as_fd(),
        None,
        stderr.map(|w| w.as_fd()),
    )
}

/// The macOS extension of the spawn: route B's mach registration window.
#[cfg(all(target_os = "macos", not(loom)))]
pub mod macos {
    use super::{Child, Spawn};

    /// [`super::spawn_child`] with `register`'s send right registered with `mach_ports_register` just before the spawn
    /// and unregistered just after, on every return path (route B).
    pub fn spawn_child_registering(
        s: &Spawn<'_>,
        end: crate::channel::ChildEnd,
        register: &crate::bridge::MachSend,
    ) -> std::io::Result<Child> {
        use std::os::fd::AsFd;
        super::spawn_stdio_only(s.program, s.args, s.env, end.as_fd(), Some(register))
            .map(Child::from_spawned)
    }
}

#[cfg(unix)]
/// The opt-ins of one spawn. `Default` is the live child's spawn (none).
#[derive(Clone, Copy, Debug, Default)]
struct SpawnOptions {
    own_group: bool,
    /// A descriptor the caller keeps open for the duration of the spawn (the borrow in the public function).
    stderr: Option<libc::c_int>,
}

#[cfg(unix)]
#[cfg(not(loom))]
fn spawn_impl(
    program: &Path,
    args: &[std::ffi::OsString],
    env: &[(std::ffi::OsString, std::ffi::OsString)],
    fd3: BorrowedFd<'_>,
    register: Option<&crate::bridge::MachSend>,
    opts: SpawnOptions,
) -> std::io::Result<u32> {
    use std::io;
    let prog = cpath(program).ok_or_else(|| io::Error::other("NUL in the program path"))?;
    let mut argv_c: Vec<CString> = vec![prog.clone()];
    for a in args {
        argv_c
            .push(CString::new(a.as_bytes()).map_err(|_| io::Error::other("NUL in an argument"))?);
    }
    let mut env_c: Vec<CString> = Vec::with_capacity(env.len());
    for (k, v) in env {
        let mut kv = k.as_bytes().to_vec();
        kv.push(b'=');
        kv.extend_from_slice(v.as_bytes());
        env_c.push(CString::new(kv).map_err(|_| io::Error::other("NUL in the environment"))?);
    }
    let mut argv: Vec<*mut libc::c_char> = argv_c.iter().map(|c| c.as_ptr() as *mut _).collect();
    argv.push(std::ptr::null_mut());
    let mut envp: Vec<*mut libc::c_char> = env_c.iter().map(|c| c.as_ptr() as *mut _).collect();
    envp.push(std::ptr::null_mut());

    // SAFETY: zeroed values are the documented pre-init state of both opaque types on Darwin (pointers); each is
    // initialised by its _init call below and destroyed exactly once at the end.
    let mut fa: libc::posix_spawn_file_actions_t = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut attr: libc::posix_spawnattr_t = unsafe { std::mem::zeroed() };
    // SAFETY: fa and attr are live out-parameters.
    if unsafe { libc::posix_spawn_file_actions_init(&mut fa) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::posix_spawnattr_init(&mut attr) } != 0 {
        // SAFETY: fa was initialised.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut fa) };
        return Err(io::Error::last_os_error());
    }
    let raw3 = fd3.as_raw_fd();
    let mut rc = 0;
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn posix_spawn_file_actions_addinherit_np(
                fa: *mut libc::posix_spawn_file_actions_t,
                fd: libc::c_int,
            ) -> libc::c_int;
        }
        for fd in 0..3 {
            rc |= match (fd, opts.stderr) {
                // SAFETY: fa is initialised; `e` is open for the call (the public function's borrow). The dup2 runs
                // before descriptor 3's action below, so an `e` that is 3 itself is read before 3 is replaced.
                (2, Some(e)) => unsafe { libc::posix_spawn_file_actions_adddup2(&mut fa, e, 2) },
                // SAFETY: fa is initialised; 0..3 are the standard descriptors.
                _ => unsafe { posix_spawn_file_actions_addinherit_np(&mut fa, fd) },
            };
        }
        rc |= if raw3 == 3 {
            // SAFETY: fa is initialised; fd 3 is open (the borrow).
            unsafe { posix_spawn_file_actions_addinherit_np(&mut fa, 3) }
        } else {
            // SAFETY: fa is initialised; raw3 is open for the call (the borrow).
            unsafe { libc::posix_spawn_file_actions_adddup2(&mut fa, raw3, 3) }
        };
        let mut flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
        if opts.own_group {
            flags |= libc::POSIX_SPAWN_SETPGROUP;
            // SAFETY: attr is initialised; pgroup 0 means "a new group whose id is the child's pid" (posix_spawn(2)).
            rc |= unsafe { libc::posix_spawnattr_setpgroup(&mut attr, 0) };
        }
        // SAFETY: attr is initialised; both flags are documented Darwin flags.
        rc |= unsafe { libc::posix_spawnattr_setflags(&mut attr, flags as libc::c_short) };
    }
    #[cfg(target_os = "linux")]
    {
        // Linux has no CLOEXEC_DEFAULT: the caller's descriptors are close-on-exec (std and this crate set it).
        if let Some(e) = opts.stderr {
            // SAFETY: fa is initialised; `e` is open for the call (the public function's borrow).
            rc |= unsafe { libc::posix_spawn_file_actions_adddup2(&mut fa, e, 2) };
        }
        // SAFETY: fa is initialised; raw3 is open for the call.
        rc |= unsafe { libc::posix_spawn_file_actions_adddup2(&mut fa, raw3, 3) };
        if opts.own_group {
            // SAFETY: attr is initialised; pgroup 0 is a new group led by the child.
            rc |= unsafe { libc::posix_spawnattr_setpgroup(&mut attr, 0) };
            // SAFETY: attr is initialised; the flag is POSIX.
            rc |= unsafe {
                libc::posix_spawnattr_setflags(
                    &mut attr,
                    libc::POSIX_SPAWN_SETPGROUP as libc::c_short,
                )
            };
        }
    }
    let mut pid: libc::pid_t = 0;
    // The registration is task-wide: one spawn at a time in this process, so a child inherits only its own
    // supervisor's right (the supervisor is the only thread that spawns; several supervisors, e.g. a scan
    // child's or parallel tests', take turns here). A spawn by other means (std::process::Command) inside the window
    // would inherit the right too; the host application spawns nothing else.
    static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = SPAWN.lock().unwrap_or_else(|p| p.into_inner());
    let result = if rc != 0 {
        Err(io::Error::other("posix_spawn file actions / attributes"))
    } else {
        let reg = crate::bridge::register_ports(register);
        let spawned = match reg {
            Err(e) if register.is_some() => Err(e),
            _ => {
                // SAFETY: every pointer is live for the call: the program and the NUL-terminated argv / envp arrays
                // of live CStrings, the initialised file actions and attributes, and pid.
                let r = unsafe {
                    libc::posix_spawn(
                        &mut pid,
                        prog.as_ptr(),
                        &fa,
                        &attr,
                        argv.as_ptr(),
                        envp.as_ptr(),
                    )
                };
                if r == 0 {
                    #[cfg(any(test, feature = "test-ledger"))]
                    ledger::spawned(pid as u32);
                    Ok(pid as u32)
                } else {
                    Err(io::Error::from_raw_os_error(r))
                }
            }
        };
        if register.is_some() {
            // Unregister on every path.
            let _ = crate::bridge::register_ports(None);
        }
        spawned
    };
    // SAFETY: both were initialised above and are destroyed once.
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut fa);
        libc::posix_spawnattr_destroy(&mut attr);
    }
    result
}

#[cfg(unix)]
/// A child this process spawned and owns: its pid stays pinned (no reuse) until a [`Child::wait`] reaps it. Only
/// [`spawn_child`] makes one: a pid this process did not spawn cannot become a `Child` (whose `wait` and `kill` would
/// then reach a stranger).
///
/// **No signal after the reap.** The handle is shared (the supervisor keeps it, its reaper
/// thread waits on it), so the reap and every signal are serialised by one lock:
/// - [`Child::wait`] reaps only under the lock, and sets `reaped` in the same critical section. The blocking wait first
///   waits WITHOUT reaping (`waitid(WEXITED | WNOWAIT)`): the exited child stays an unreaped zombie, so its pid cannot
///   be handed to another process, until the locked `waitpid` takes it.
/// - [`Child::kill`] and `Drop` take the lock and send nothing once `reaped` is set. So a signal reaches our process or
///   our zombie (harmless), never a process that was given the freed pid.
/// - The contract this rests on, as [`GroupLeader`]'s: nothing else in the process reaps the pid (no `waitpid(-1)`, no
///   `wait()`, no `SIGCHLD` set to `SIG_IGN`; [`wait_child`] is never called on a `Child`'s pid).
///
/// Dropped unreaped, it is killed and reaped (fail closed): no child outlives a handle nobody waits on (the
/// supervisor's spawn error paths after the spawn). The supervisor's reaper holds a clone until it has reaped, so in
/// normal operation the last drop comes after the reap and sends nothing.
///
/// ```compile_fail
/// let _stranger = runecraft_ipc::process::Child::from_spawned(1);
/// ```
#[derive(Debug)]
pub struct Child {
    pid: u32,
    /// Whether [`Child::wait`] (or `Drop`) has reaped the pid: from then on it is not ours, and no signal is sent.
    reaped: std::sync::Mutex<bool>,
    /// Whether [`Child::kill`] sent its SIGKILL ([`ChildExit::Killed`]).
    killed: AtomicBool,
}

#[cfg(unix)]
/// `waitpid(pid, WNOHANG)`, `EINTR` retried: `Ok(Some(exit))` when it reaped, `Ok(None)` while the child runs.
fn reap_nohang(pid: u32) -> std::io::Result<Option<ChildExit>> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter; pid is a child of this process.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if r == pid as libc::pid_t {
            return Ok(Some(if libc::WIFSIGNALED(status) {
                ChildExit::Signaled(libc::WTERMSIG(status))
            } else {
                ChildExit::Exited(libc::WEXITSTATUS(status))
            }));
        }
        if r == 0 {
            return Ok(None);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(unix)]
/// How many times [`Child::wait`]'s blocking wait goes back to `waitid` when `waitpid` reaps nothing after it (1 ms
/// apart), before it returns the error.
const REAP_MISSES: u32 = 1000;

#[cfg(unix)]
/// The locked reap of the blocking wait: [`reap_nohang`], with the unit tests' miss seam in front of it.
fn reap_locked(pid: u32) -> std::io::Result<Option<ChildExit>> {
    #[cfg(test)]
    if misses::take(pid) {
        return Ok(None);
    }
    reap_nohang(pid)
}

#[cfg(unix)]
impl Child {
    /// The child `pid`, which this process spawned ([`spawn_stdio_only`]) and has not reaped.
    pub(crate) fn from_spawned(pid: u32) -> Child {
        Child {
            pid,
            reaped: std::sync::Mutex::new(false),
            killed: AtomicBool::new(false),
        }
    }

    /// Its pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn state(&self) -> std::sync::MutexGuard<'_, bool> {
        self.reaped.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Wait for its exit and reap it. `deadline` None: block until it exits; Some: return `Ok(None)` once the deadline
    /// passes with the child still running (polled every millisecond). `EINTR` is retried. Once reaped (by this call or
    /// an earlier one) it answers `ECHILD`, as `waitpid` of a pid that is no child does.
    /// A `SIGKILL` exit after [`Child::kill`] sent it is [`ChildExit::Killed`].
    pub fn wait(&self, deadline: Option<std::time::Instant>) -> std::io::Result<Option<ChildExit>> {
        let we_killed =
            |e: Option<ChildExit>| e.map(|e| ours(e, self.killed.load(Ordering::Acquire)));
        self.wait_reaping(deadline).map(we_killed)
    }

    /// [`Child::wait`]'s reap (the reaping body).
    fn wait_reaping(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> std::io::Result<Option<ChildExit>> {
        let Some(deadline) = deadline else {
            return self.wait_blocking().map(Some);
        };
        loop {
            {
                let mut reaped = self.state();
                if *reaped {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                if let Some(exit) = reap_nohang(self.pid)? {
                    *reaped = true;
                    #[cfg(any(test, feature = "test-ledger"))]
                    ledger::reaped(self.pid);
                    return Ok(Some(exit));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// The blocking wait: wait for the exit without reaping, then reap under the lock.
    fn wait_blocking(&self) -> std::io::Result<ChildExit> {
        // The mutation check (never in a normal build): the old order, a blocking reap and the flag set
        // after it, outside the lock. `a_kill_racing_the_reaper_never_follows_the_reap` must fail.
        #[cfg(mutant_child_reap_outside_lock)]
        {
            let exit = wait_child(self.pid)?;
            #[cfg(any(test, feature = "test-ledger"))]
            ledger::reaped(self.pid); // the kernel has reaped it: the ledger records the truth
            #[cfg(test)]
            hold::arrive(self.pid);
            *self.state() = true;
            return Ok(exit);
        }
        #[cfg(not(mutant_child_reap_outside_lock))]
        {
            let mut misses = 0u32;
            loop {
                if *self.state() {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                // Exited, not reaped: the zombie keeps the pid ours until the reap below.
                waitid_exit(self.pid, libc::WNOWAIT)?;
                #[cfg(test)]
                hold::arrive(self.pid);
                let mut reaped = self.state();
                if *reaped {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                if let Some(exit) = reap_locked(self.pid)? {
                    *reaped = true;
                    #[cfg(any(test, feature = "test-ledger"))]
                    ledger::reaped(self.pid);
                    return Ok(exit);
                }
                drop(reaped);
                // waitid saw an exit that waitpid did not reap (never seen; the kernel answers both from one
                // zombie): wait again rather than give up on a child that is still ours, but never spin. Each miss
                // sleeps 1 ms, and after REAP_MISSES (about 1 s) the error is returned; the handle stays unreaped,
                // so its drop still kills and reaps it.
                misses += 1;
                // The mutation check (never in a normal build): the first miss is returned at once (as before).
                // `a_reap_that_misses_waits_again_and_is_bounded` must fail.
                if misses >= REAP_MISSES || cfg!(mutant_reap_miss_returns) {
                    return Err(std::io::Error::other(
                        "waitid saw an exit that waitpid did not reap, REAP_MISSES times",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    /// SIGKILL it, unless it has been reaped. False when it has been reaped (no signal is sent: the pid may be another
    /// process's by now) or the signal could not be sent.
    pub fn kill(&self) -> bool {
        let reaped = self.state();
        // The mutation check (never in a normal build): the flag is ignored, so a kill after the reap signals the
        // pid. `a_reaped_child_is_never_signalled` and the bridge's `a_child_reaped_before_its_death_is_handled_is_
        // not_signalled` must fail.
        if *reaped && !cfg!(mutant_child_reaped_ignored) {
            #[cfg(any(test, feature = "test-ledger"))]
            ledger::refused();
            return false;
        }
        let sent = sigkill(self.pid);
        if sent {
            self.killed.store(true, Ordering::Release);
        }
        sent
    }
}

#[cfg(unix)]
impl Drop for Child {
    fn drop(&mut self) {
        // The mutation check (never in a normal build): today's drop, which neither kills nor reaps.
        // `a_dropped_unreaped_child_is_killed_and_reaped` must fail.
        if cfg!(mutant_child_drop_no_kill) {
            return;
        }
        let reaped = *self.reaped.get_mut().unwrap_or_else(|p| p.into_inner());
        if reaped && !cfg!(mutant_child_reaped_ignored) {
            return;
        }
        let _ = sigkill(self.pid);
        if !reaped {
            let _ = wait_child(self.pid);
            #[cfg(any(test, feature = "test-ledger"))]
            ledger::reaped(self.pid);
        }
    }
}

#[cfg(unix)]
/// The signal ledger (test builds and the `test-ledger` feature only, never a shipped binary): which pids a [`Child`]
/// has reaped, and every `kill(2)` this module sent to one of them afterwards. A test reads
/// [`signals_after_reap`] (must stay 0 in every test) and [`kills_refused_after_reap`] (the guard was exercised). A
/// spawn through this module takes its pid out of the reaped set (the kernel handed it to OUR new child).
#[cfg(any(test, feature = "test-ledger"))]
mod ledger {
    use std::sync::Mutex;

    struct Ledger {
        reaped: Vec<u32>,
        after_reap: u64,
        refused: u64,
    }

    static LEDGER: Mutex<Ledger> = Mutex::new(Ledger {
        reaped: Vec::new(),
        after_reap: 0,
        refused: 0,
    });

    fn with<T>(f: impl FnOnce(&mut Ledger) -> T) -> T {
        f(&mut LEDGER.lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub(super) fn spawned(pid: u32) {
        with(|l| l.reaped.retain(|p| *p != pid));
    }

    pub(super) fn reaped(pid: u32) {
        with(|l| {
            if !l.reaped.contains(&pid) {
                l.reaped.push(pid);
            }
        });
    }

    pub(super) fn signalled(pid: u32) {
        with(|l| {
            if l.reaped.contains(&pid) {
                l.after_reap += 1;
            }
        });
    }

    pub(super) fn refused() {
        with(|l| l.refused += 1);
    }

    pub(super) fn after_reap() -> u64 {
        with(|l| l.after_reap)
    }

    pub(super) fn refused_count() -> u64 {
        with(|l| l.refused)
    }
}

#[cfg(unix)]
/// The ledger's count of signals this module sent to a pid after a [`Child`] reaped it (test builds and the
/// `test-ledger` feature only). Every test must see 0.
#[cfg(any(test, feature = "test-ledger"))]
#[doc(hidden)]
pub fn signals_after_reap() -> u64 {
    ledger::after_reap()
}

#[cfg(unix)]
/// The ledger's count of [`Child::kill`] calls refused because the child was already reaped (test builds and the
/// `test-ledger` feature only).
#[cfg(any(test, feature = "test-ledger"))]
#[doc(hidden)]
pub fn kills_refused_after_reap() -> u64 {
    ledger::refused_count()
}

#[cfg(unix)]
/// The unit tests' miss seam: the next `n` locked reaps of one pid report "nothing reaped" (the waitid / waitpid
/// mismatch, which the kernel never produces on demand).
#[cfg(test)]
mod misses {
    use std::sync::Mutex;

    static MISSES: Mutex<Option<(u32, u32)>> = Mutex::new(None);

    pub(super) fn set(pid: u32, n: u32) {
        *MISSES.lock().unwrap() = Some((pid, n));
    }

    pub(super) fn take(pid: u32) -> bool {
        let mut m = MISSES.lock().unwrap();
        match m.as_mut() {
            Some((p, n)) if *p == pid && *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }

    pub(super) fn left(pid: u32) -> u32 {
        match *MISSES.lock().unwrap() {
            Some((p, n)) if p == pid => n,
            _ => 0,
        }
    }
}

#[cfg(unix)]
/// The unit tests' hold seam: a test parks the blocking wait of one pid right after it has seen the exit (and, under
/// the reap-outside-the-lock mutant, after its reap), and releases it.
#[cfg(test)]
mod hold {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    /// One hold: the pid, "arrived" to the test, "release" from the test.
    type Hold = (u32, Sender<()>, Receiver<()>);

    static HOLD: Mutex<Option<Hold>> = Mutex::new(None);

    pub(super) fn set(pid: u32, arrived: Sender<()>, release: Receiver<()>) {
        *HOLD.lock().unwrap() = Some((pid, arrived, release));
    }

    pub(super) fn arrive(pid: u32) {
        let taken = {
            let mut h = HOLD.lock().unwrap();
            match h.as_ref() {
                Some((p, _, _)) if *p == pid => h.take(),
                _ => None,
            }
        };
        if let Some((_, arrived, release)) = taken {
            let _ = arrived.send(());
            let _ = release.recv();
        }
    }
}

// ---------- GroupLeader (the scan child's process group) ----------
//
// SAFETY / soundness contract of the group calls, in addition to the module's (none of them touches memory the caller
// owns beyond a live local out-parameter; what they must guarantee is that a signal reaches only OUR processes):
// - A `GroupLeader` exists only as the value [`spawn_stdio_only_in_group`] returned: its `pid` is a child of this
//   process that leads its own group (`POSIX_SPAWN_SETPGROUP`, pgroup 0), so its pgid is its pid.
// - The leader is reaped only by [`GroupLeader::reap`] (which consumes it) or its `Drop`. Nothing else in the process
//   reaps it: the host application waits only by pid (`wait_child` names another child's pid), never `waitpid(-1)` or `wait()`,
//   and never sets SIGCHLD to SIG_IGN (which would reap it behind our back). [`wait_exit_nowait`] and
//   [`GroupLeader::has_exited`] read the exit with `WNOWAIT`, which leaves the zombie in place.
// - So while a `GroupLeader` exists its pid is a live process or an unreaped zombie of ours, the pid cannot be reused,
//   and no other group can have that id: `killpg(pgid, …)` reaches only the processes of the group we made (the
//   leader, and anything it started that stayed in its group). Every signal goes through [`group_target`] first,
//   which refuses an id ≤ 1 before any syscall (`kill(-1, …)` / `killpg(1, …)` reach every process the user may
//   signal; `killpg(0, …)` the caller's own group), and then through a `WNOHANG | WNOWAIT` probe that the leader is
//   still our unreaped child (`ECHILD` refuses).

/// Why a group signal was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupKillError {
    /// The id is ≤ 1 (or not a valid `pid_t`): refused before any syscall.
    Refused {
        /// The group id refused.
        pgid: u32,
    },
    /// The leader is not (or no longer) an unreaped child of this process (`waitid` said `ECHILD`): nothing sent.
    NotOurChild {
        /// The leader's pid.
        pid: u32,
    },
    /// `killpg` failed with this errno (`ESRCH`: no member of the group is left to signal).
    Os(i32),
}

#[cfg(unix)]
impl std::fmt::Display for GroupKillError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupKillError::Refused { pgid } => {
                write!(f, "a group id of {pgid} is never signalled")
            }
            GroupKillError::NotOurChild { pid } => {
                write!(
                    f,
                    "{pid} is not an unreaped child of this process: its group is not signalled"
                )
            }
            GroupKillError::Os(e) => write!(f, "killpg: {}", std::io::Error::from_raw_os_error(*e)),
        }
    }
}

#[cfg(unix)]
impl std::error::Error for GroupKillError {}

#[cfg(unix)]
/// The pure check every group signal passes through BEFORE any syscall: a group id ≤ 1, or one that is no valid
/// `pid_t`, is refused. Returns the id as a `pid_t`.
pub(crate) fn group_target(pgid: u32) -> Result<libc::pid_t, GroupKillError> {
    // The mutation check (never in a normal build): ids ≤ 1 pass. `a_group_at_or_below_one_is_refused_…` must fail.
    #[cfg(mutant_group_unrefused)]
    if pgid <= 1 {
        return Ok(pgid as libc::pid_t);
    }
    if pgid <= 1 || pgid > libc::pid_t::MAX as u32 {
        return Err(GroupKillError::Refused { pgid });
    }
    Ok(pgid as libc::pid_t)
}

#[cfg(unix)]
thread_local! {
    /// The `waitid` / `killpg` syscalls [`GroupLeader::kill_group`] made on this thread (a test reads it to prove a
    /// refusal made none). Per thread, so a parallel test's kills never move another test's count.
    static GROUP_SYSCALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(unix)]
/// The group syscalls [`GroupLeader::kill_group`] has made on the calling thread.
#[cfg(test)]
pub(crate) fn group_syscalls_on_this_thread() -> u64 {
    GROUP_SYSCALLS.with(|c| c.get())
}

#[cfg(unix)]
fn count_group_syscall() {
    GROUP_SYSCALLS.with(|c| c.set(c.get() + 1));
}

#[cfg(unix)]
/// The leader of a process group this process spawned ([`spawn_stdio_only_in_group`]), not yet reaped. Not `Clone`:
/// one owner, and the group can be signalled only through it, so only while the leader is still ours. Dropped
/// without [`GroupLeader::reap`], it SIGKILLs the group and reaps the leader (fail-closed: no scan child outlives its
/// owner).
#[derive(Debug)]
pub struct GroupLeader {
    pid: u32,
    reaped: bool,
    /// Whether [`GroupLeader::kill_group`] SIGKILLed the group while the leader still ran ([`ChildExit::Killed`]);
    /// shared with its [`ExitWaiter`].
    killed: std::sync::Arc<AtomicBool>,
}

#[cfg(unix)]
/// A scan supervisor's waiter of a [`GroupLeader`]'s exit, for another thread: it reads the exit without reaping it
/// (the leader stays ours until [`GroupLeader::reap`]).
#[derive(Debug)]
pub struct ExitWaiter {
    pid: u32,
    killed: std::sync::Arc<AtomicBool>,
}

#[cfg(unix)]
impl ExitWaiter {
    /// Block until the leader has exited, without reaping it ([`wait_exit_nowait`]); a SIGKILL exit after the owner's
    /// `kill_group(SIGKILL)` is [`ChildExit::Killed`].
    pub fn wait(&self) -> std::io::Result<ChildExit> {
        wait_exit_nowait(self.pid).map(|e| ours(e, self.killed.load(Ordering::Acquire)))
    }
}

#[cfg(unix)]
/// `waitid(P_PID, pid, WEXITED | flags)` on a live local siginfo. `Ok(None)`: not exited yet (only with `WNOHANG`).
fn waitid_exit(pid: u32, flags: libc::c_int) -> std::io::Result<Option<ChildExit>> {
    loop {
        // SAFETY: an all-zero siginfo_t (integers and a null pointer) is a valid out-parameter.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a live, writable local for the call; waitid writes only into it and keeps no pointer.
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | flags,
            )
        };
        if r == 0 {
            return Ok(siginfo_exit(&info));
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(unix)]
/// The exit a `waitid` wrote: None when it wrote none (`WNOHANG`, still running: `si_pid` stays 0).
fn siginfo_exit(info: &libc::siginfo_t) -> Option<ChildExit> {
    #[cfg(target_os = "macos")]
    let (pid, status) = (info.si_pid, info.si_status);
    #[cfg(target_os = "linux")]
    // SAFETY: waitid wrote a SIGCHLD siginfo (or left it zeroed), for which these union reads are the defined fields.
    let (pid, status) = unsafe { (info.si_pid(), info.si_status()) };
    if pid == 0 {
        return None;
    }
    Some(if info.si_code == libc::CLD_EXITED {
        ChildExit::Exited(status)
    } else {
        ChildExit::Signaled(status)
    })
}

#[cfg(unix)]
impl GroupLeader {
    /// The leader's pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The group's id, recorded at the spawn: the leader's pid (pgroup 0).
    pub fn pgid(&self) -> u32 {
        self.pid
    }

    /// The leader's exit if it has exited, read without reaping it (`WNOHANG | WNOWAIT`); None while it runs.
    pub fn has_exited(&self) -> std::io::Result<Option<ChildExit>> {
        let killed = self.killed.load(Ordering::Acquire);
        waitid_exit(self.pid, libc::WNOHANG | libc::WNOWAIT).map(|e| e.map(|e| ours(e, killed)))
    }

    /// A waiter of the leader's exit, for another thread (the pid-only [`wait_exit_nowait`], with [`ChildExit::Killed`]).
    pub fn exit_waiter(&self) -> ExitWaiter {
        ExitWaiter {
            pid: self.pid,
            killed: self.killed.clone(),
        }
    }

    /// SIGKILL every process of the group (`killpg`). `group_target` refuses an id ≤ 1 first, with no syscall; then a
    /// `WNOHANG | WNOWAIT` probe refuses a leader that is not an unreaped child of ours (the contract above makes that
    /// a bug, not a race). A group whose only member is the exited leader may answer `Os(ESRCH)`. Any other signal:
    /// [`unix::GroupLeaderExt::signal_group`].
    pub fn kill_group(&self) -> Result<(), GroupKillError> {
        // The mutation check (never in a normal build): the kill sends SIGTERM.
        // `a_group_spawn_leads_its_own_group_and_its_exit_is_read_without_reaping` must fail (a SIGTERM exit).
        let sig = if cfg!(mutant_kill_group_not_sigkill) {
            libc::SIGTERM
        } else {
            libc::SIGKILL
        };
        self.signal_group_raw(sig)
    }

    /// The one group signal: [`GroupLeader::kill_group`]'s and the unix extension's.
    fn signal_group_raw(&self, sig: libc::c_int) -> Result<(), GroupKillError> {
        let pgid = group_target(self.pgid())?;
        count_group_syscall();
        let running = match waitid_exit(self.pid, libc::WNOHANG | libc::WNOWAIT) {
            Ok(exit) => exit.is_none(),
            Err(e) => {
                return Err(match e.raw_os_error() {
                    Some(libc::ECHILD) => GroupKillError::NotOurChild { pid: self.pid },
                    other => GroupKillError::Os(other.unwrap_or(libc::EIO)),
                });
            }
        };
        let r = killpg_raw(pgid, sig);
        // Our kill ended the leader only if it still ran when we sent it (the sweep after an exit is not its death).
        if r.is_ok() && running && sig == libc::SIGKILL {
            self.killed.store(true, Ordering::Release);
        }
        r
    }

    /// Reap the leader (`waitpid`, blocking until it exits; `EINTR` retried). Consumes the handle, so the group can
    /// never be signalled after its id may have been released.
    pub fn reap(mut self) -> std::io::Result<ChildExit> {
        self.reaped = true;
        let killed = self.killed.load(Ordering::Acquire);
        wait_child(self.pid).map(|e| ours(e, killed))
    }
}

#[cfg(unix)]
impl Drop for GroupLeader {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.kill_group();
            let _ = wait_child(self.pid);
        }
    }
}

#[cfg(unix)]
/// The one `killpg` of the module, reached only from [`GroupLeader`]'s group signal after [`group_target`].
fn killpg_raw(pgid: libc::pid_t, sig: libc::c_int) -> Result<(), GroupKillError> {
    // The unit tests' fence: should a mutation ever let an id ≤ 1 through, the test binary panics here instead of
    // signalling every process of the user (or cargo's own group).
    #[cfg(test)]
    assert!(pgid > 1, "test fence: killpg({pgid}) reached the syscall");
    count_group_syscall();
    // SAFETY: killpg has no memory preconditions; `pgid` passed group_target (> 1) and names a group we lead (the
    // contract above).
    if unsafe { libc::killpg(pgid, sig) } == 0 {
        Ok(())
    } else {
        Err(GroupKillError::Os(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ))
    }
}

#[cfg(unix)]
/// `getpgid(pid)`: the process group of `pid` (0: this process). None when it fails (`ESRCH`).
pub fn process_group_of(pid: u32) -> Option<u32> {
    // SAFETY: getpgid has no memory preconditions.
    let g = unsafe { libc::getpgid(pid as libc::pid_t) };
    (g >= 0).then_some(g as u32)
}

#[cfg(unix)]
/// One process as the kernel describes it (macOS `proc_pidinfo(PROC_PIDTBSDINFO)`): what the scan supervisor needs to
/// count a group's leftovers and a scan's escapees. Read only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcInfo {
    /// The process id.
    pub pid: u32,
    /// Its parent's pid.
    pub ppid: u32,
    /// Its process group id.
    pub pgid: u32,
    /// The process's start time, in microseconds since the epoch: with the pid, its identity (a reused pid has
    /// another start).
    pub start_us: u64,
    /// An exited, unreaped process (`SZOMB`).
    pub zombie: bool,
}

#[cfg(unix)]
impl ProcInfo {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(pid: u32, ppid: u32, pgid: u32, start_us: u64, zombie: bool) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            pgid,
            start_us,
            zombie,
        }
    }
}

/// `pbi_status` of a zombie (`<sys/proc.h>` `SZOMB`).
#[cfg(target_os = "macos")]
const SZOMB: u32 = 5;

#[cfg(unix)]
/// The kernel's description of `pid` (None: no such process, or not readable). On Linux, from `/proc/<pid>/stat` read
/// bounded, with the start time on `/proc/stat`'s boot time (`btime`, whole seconds, read once per process) plus the
/// start ticks; a malformed line is None.
pub fn proc_info(pid: u32) -> Option<ProcInfo> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: an all-zero proc_bsdinfo (integers and byte arrays) is a valid out-parameter.
        let mut bi: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `bi` is a live, writable local of exactly `size` bytes, the size passed; the call keeps no pointer.
        let n = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut bi as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        (n == size).then_some(ProcInfo {
            pid: bi.pbi_pid,
            ppid: bi.pbi_ppid,
            pgid: bi.pbi_pgid,
            start_us: bi.pbi_start_tvsec * 1_000_000 + bi.pbi_start_tvusec,
            zombie: bi.pbi_status == SZOMB,
        })
    }
    #[cfg(target_os = "linux")]
    {
        linux::proc_info(pid)
    }
}

#[cfg(unix)]
/// The most pids one listing returns (a scan's tree or group larger than this is reported truncated at it).
pub const PID_LIST_MAX: usize = 4096;

/// `proc_listchildpids` / `proc_listpgrppids` into a fixed buffer.
#[cfg(target_os = "macos")]
fn list_pids(group: bool, id: u32) -> Vec<u32> {
    let mut buf = vec![0 as libc::pid_t; PID_LIST_MAX];
    let bytes = (buf.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: `buf` is a live, writable buffer of `bytes` bytes, the size passed; the call writes at most that many and
    // keeps no pointer. Both return the number of pids written, or -1.
    let n = unsafe {
        if group {
            libc::proc_listpgrppids(id as libc::pid_t, buf.as_mut_ptr().cast(), bytes)
        } else {
            libc::proc_listchildpids(id as libc::pid_t, buf.as_mut_ptr().cast(), bytes)
        }
    };
    if n <= 0 {
        return Vec::new();
    }
    buf.truncate((n as usize).min(PID_LIST_MAX));
    buf.into_iter()
        .filter(|p| *p > 0)
        .map(|p| p as u32)
        .collect()
}

#[cfg(unix)]
/// The children of `pid` (macOS `proc_listchildpids`; on Linux a scan of `/proc` by parent pid, ascending; empty on
/// failure).
pub fn child_pids(pid: u32) -> Vec<u32> {
    #[cfg(target_os = "macos")]
    {
        list_pids(false, pid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::pids_where(|s| s.ppid == pid)
    }
}

#[cfg(unix)]
/// The members of process group `pgid`, zombies included (macOS `proc_listpgrppids`; on Linux a scan of `/proc` by
/// process group, ascending; empty on failure and on other
/// targets). Read only: nothing is signalled.
pub fn group_pids(pgid: u32) -> Vec<u32> {
    #[cfg(target_os = "macos")]
    {
        list_pids(true, pgid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::pids_where(|s| s.pgrp == pgid)
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;

    /// The tests' spawn of a [`Child`] by descriptor: the unix body of the portable [`super::spawn_child`] (which takes
    /// a channel end), for the tests that hand the child a plain socket.
    fn spawn_child(
        program: &Path,
        args: &[std::ffi::OsString],
        env: &[(std::ffi::OsString, std::ffi::OsString)],
        fd3: BorrowedFd<'_>,
        register: Option<&crate::bridge::MachSend>,
    ) -> std::io::Result<Child> {
        super::spawn_stdio_only(program, args, env, fd3, register).map(Child::from_spawned)
    }

    /// The portable spawn takes the channel's child end (consumed: the parent's copy is closed when it
    /// returns, so the child's exit is the parent's EOF), and the group spawn takes a std pipe for stderr.
    #[test]
    fn the_portable_spawns_take_a_channel_end() {
        let s = Spawn {
            program: Path::new("/usr/bin/true"),
            args: &[],
            env: &[],
        };
        let (_p, c) = crate::channel::channel_pair().unwrap();
        let child = super::spawn_child(&s, c).unwrap();
        assert_eq!(child.wait(None).unwrap(), Some(ChildExit::Exited(0)));
        let (_p, c) = crate::channel::channel_pair().unwrap();
        let (_r, w) = std::io::pipe().unwrap();
        let leader = spawn_group(&s, c, Some(&w)).unwrap();
        assert_eq!(leader.pgid(), leader.pid());
        assert_eq!(leader.reap().unwrap(), ChildExit::Exited(0));
    }

    /// A SIGKILL this process did not send through the Child stays `Signaled(9)`; ours is `Killed`,
    /// and both display as `Signaled(9)` (the logs' bytes). `--cfg mutant_killed_any_sigkill` must fail this.
    #[test]
    fn a_sigkill_we_did_not_send_stays_signaled() {
        let (ours_, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(
            Path::new("/bin/sleep"),
            &["30".into()],
            &[],
            ours_.as_fd(),
            None,
        )
        .unwrap();
        assert!(sigkill(c.pid()), "a raw kill, not the Child's");
        let exit = c.wait(None).unwrap().unwrap();
        assert_eq!(exit, ChildExit::Signaled(libc::SIGKILL));
        assert_eq!(exit.to_string(), "Signaled(9)");
        assert_eq!(ChildExit::Killed.to_string(), "Signaled(9)");
        assert_eq!(
            ChildExit::Exited(3).to_string(),
            format!("{:?}", ChildExit::Exited(3))
        );
        assert_eq!(
            ChildExit::Signaled(6).to_string(),
            format!("{:?}", ChildExit::Signaled(6))
        );
        assert_eq!(
            ChildExit::Exception(0xC000_0005).to_string(),
            format!("{:?}", ChildExit::Exception(0xC000_0005))
        );
    }
    use std::os::fd::AsFd;

    /// a parent is gone once it changed, or once it is launchd (pid 1), even when pid 1 was the entry read (an
    /// orphan before `main`); the same live parent is not gone.
    #[test]
    fn a_parent_is_gone_once_changed_or_launchd() {
        assert!(!parent_gone(4242, 4242));
        assert!(parent_gone(4242, 1), "reparented to launchd");
        assert!(parent_gone(4242, 4343), "reparented elsewhere");
        assert!(parent_gone(1, 1), "orphaned before main");
        let here = EntryParent::read();
        assert_eq!(here.pid(), parent_pid());
        assert!(!here.gone(), "the test runner's parent is alive");
        assert!(!here.changed(), "and unchanged");
    }

    /// A Child is waited with a deadline (still running: None), killed, then reaped once with its signal.
    #[test]
    fn a_child_is_waited_killed_and_reaped() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(
            Path::new("/bin/sleep"),
            &["30".into()],
            &[],
            ours.as_fd(),
            None,
        )
        .unwrap();
        assert!(c.pid() > 1);
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(20);
        assert_eq!(c.wait(Some(soon)).unwrap(), None, "still running");
        assert!(c.kill());
        let later = std::time::Instant::now() + std::time::Duration::from_secs(10);
        assert_eq!(
            c.wait(Some(later)).unwrap(),
            Some(ChildExit::Killed),
            "our own kill"
        );
        assert!(
            c.wait(None).is_err(),
            "reaped once: the pid is no child any more"
        );
    }

    /// Once `wait` has reaped a Child, neither `kill` nor its drop sends a signal (the pid may be
    /// another process's by now). Pid reuse is never staged with a real stranger: the ledger records every `kill(2)` to
    /// a pid a Child reaped, and it must stay 0. `--cfg mutant_child_reaped_ignored` must fail this.
    #[test]
    fn a_reaped_child_is_never_signalled() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(Path::new("/usr/bin/true"), &[], &[], ours.as_fd(), None).unwrap();
        assert_eq!(c.wait(None).unwrap(), Some(ChildExit::Exited(0)));
        let refused = kills_refused_after_reap();
        assert!(!c.kill(), "a reaped child is not signalled");
        assert!(
            kills_refused_after_reap() > refused,
            "the refusal was counted"
        );
        drop(c);
        assert_eq!(signals_after_reap(), 0, "no signal reached a reaped pid");
    }

    /// The supervisor's shape (an `Arc<Child>`, a reaper thread in `wait(None)`, kills from another thread). The
    /// reaper is held right after it has seen the exit: a kill then reaches our zombie (the pid is still ours), and
    /// once the reaper is released and has reaped, a kill sends nothing. Deterministic: the hold seam, no sleeps.
    /// `--cfg mutant_child_reap_outside_lock` (the reap before the lock, as before the flag) must fail this.
    #[test]
    fn a_kill_racing_the_reaper_never_follows_the_reap() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = std::sync::Arc::new(
            spawn_child(
                Path::new("/bin/sleep"),
                &["30".into()],
                &[],
                ours.as_fd(),
                None,
            )
            .unwrap(),
        );
        let (arrived_tx, arrived) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        hold::set(c.pid(), arrived_tx, release_rx);
        let reaper = {
            let c = c.clone();
            std::thread::spawn(move || c.wait(None))
        };
        assert!(c.kill(), "alive: killed");
        arrived
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the reaper saw the exit");
        // Held between seeing the exit and the reap.
        let _ = c.kill();
        assert_eq!(
            signals_after_reap(),
            0,
            "a kill while the reaper is held reached our zombie, not a freed pid"
        );
        release.send(()).unwrap();
        assert_eq!(reaper.join().unwrap().unwrap(), Some(ChildExit::Killed));
        assert!(!c.kill(), "reaped: nothing is sent");
        drop(c);
        assert_eq!(signals_after_reap(), 0);
    }

    /// When `waitid` reports the exit but `waitpid` reaps nothing (the miss seam: the kernel never
    /// does this on demand), the blocking wait goes back to `waitid` and reaps on a later pass; past `REAP_MISSES` it
    /// returns the error rather than spin, and the handle, still unreaped, is killed and reaped by its drop.
    /// `--cfg mutant_reap_miss_returns` (the first miss returned, as before) must fail this.
    #[test]
    fn a_reap_that_misses_waits_again_and_is_bounded() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(Path::new("/usr/bin/true"), &[], &[], ours.as_fd(), None).unwrap();
        misses::set(c.pid(), 3);
        assert_eq!(
            c.wait(None).unwrap(),
            Some(ChildExit::Exited(0)),
            "reaped after 3 misses"
        );
        assert_eq!(misses::left(c.pid()), 0);
        drop(c);

        let c = spawn_child(Path::new("/usr/bin/true"), &[], &[], ours.as_fd(), None).unwrap();
        let pid = c.pid();
        misses::set(pid, u32::MAX);
        let t0 = std::time::Instant::now();
        let e = c.wait(None).unwrap_err();
        assert!(e.to_string().contains("REAP_MISSES"), "{e}");
        assert!(t0.elapsed() < std::time::Duration::from_secs(10), "bounded");
        assert_eq!(
            u32::MAX - misses::left(pid),
            REAP_MISSES,
            "exactly REAP_MISSES passes"
        );
        misses::set(pid, 0);
        drop(c); // unreaped: the drop kills (a zombie) and reaps it
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        assert!(r < 0, "the drop reaped it");
        assert_eq!(signals_after_reap(), 0);
    }

    /// The deliberate change: a Child dropped unreaped is killed and reaped (fail closed), so no child outlives a
    /// handle nobody waits on. `--cfg mutant_child_drop_no_kill` must fail this.
    #[test]
    fn a_dropped_unreaped_child_is_killed_and_reaped() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(
            Path::new("/bin/sleep"),
            &["60".into()],
            &[],
            ours.as_fd(),
            None,
        )
        .unwrap();
        let pid = c.pid();
        drop(c);
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        let gone = r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
        if !gone {
            // Clean up before failing (the mutant's run): never leave the sleeper behind.
            sigkill(pid);
            let _ = wait_child(pid);
        }
        assert!(
            gone,
            "the dropped child was killed and reaped (waitpid answered {r})"
        );
        assert_eq!(signals_after_reap(), 0);
    }

    // ---- The scan child's process group ----

    fn sleeper(secs: &str) -> (std::os::unix::net::UnixStream, Vec<std::ffi::OsString>) {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        (ours, vec![secs.into()])
    }

    /// A group id ≤ 1 is refused by the pure check, and `kill_group` on such a leader returns `Refused` having made
    /// no syscall (the per-thread count does not move). `--cfg mutant_group_unrefused` fails the first assert,
    /// before any kill is tried (and the fence in `killpg_raw` would stop it there anyway).
    #[test]
    fn a_group_at_or_below_one_is_refused_before_any_syscall() {
        for g in [0u32, 1, libc::pid_t::MAX as u32 + 1, u32::MAX] {
            assert_eq!(
                group_target(g),
                Err(GroupKillError::Refused { pgid: g }),
                "group {g}"
            );
        }
        assert_eq!(group_target(2), Ok(2));
        for g in [0u32, 1] {
            let leader = GroupLeader {
                pid: g,
                reaped: true, // a hand-made handle: its Drop must not wait on it
                killed: Default::default(),
            };
            let before = group_syscalls_on_this_thread();
            assert_eq!(
                leader.kill_group(),
                Err(GroupKillError::Refused { pgid: g })
            );
            assert_eq!(
                group_syscalls_on_this_thread(),
                before,
                "no syscall for {g}"
            );
        }
    }

    /// The opt-in spawn: the child leads its own group (pgid = pid), not ours; `wait_exit_nowait` sees its exit and
    /// leaves it unreaped (still visible to the `WNOWAIT` probe); `reap` then reaps it.
    #[test]
    fn a_group_spawn_leads_its_own_group_and_its_exit_is_read_without_reaping() {
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        assert_eq!(leader.pgid(), pid);
        assert_eq!(process_group_of(pid), Some(pid), "pgid = pid");
        assert_ne!(process_group_of(pid), process_group_of(0), "not our group");
        assert_eq!(leader.has_exited().unwrap(), None, "still running");
        let before = group_syscalls_on_this_thread();
        leader.kill_group().unwrap();
        assert_eq!(
            group_syscalls_on_this_thread(),
            before + 2,
            "the probe, then killpg"
        );
        assert_eq!(
            wait_exit_nowait(pid).unwrap(),
            ChildExit::Signaled(libc::SIGKILL),
            "the raw pid wait knows no owner"
        );
        assert_eq!(
            leader.exit_waiter().wait().unwrap(),
            ChildExit::Killed,
            "the waiter shares the leader's kill"
        );
        assert_eq!(
            leader.has_exited().unwrap(),
            Some(ChildExit::Killed),
            "WNOWAIT left it unreaped"
        );
        assert_eq!(leader.reap().unwrap(), ChildExit::Killed);
        assert!(wait_child(pid).is_err(), "reaped once, by reap");
    }

    /// The default spawn is unchanged: the child stays in the caller's group.
    #[test]
    fn the_default_spawn_keeps_the_callers_group() {
        let (sock, args) = sleeper("10");
        let pid =
            spawn_stdio_only(Path::new("/bin/sleep"), &args, &[], sock.as_fd(), None).unwrap();
        assert_eq!(process_group_of(pid), process_group_of(0));
        assert!(sigkill(pid));
        assert_eq!(wait_child(pid).unwrap(), ChildExit::Signaled(libc::SIGKILL));
    }

    /// The group is signalled only while its leader is an unreaped child of ours: a process that is not our child
    /// (our parent) and a leader already reaped are refused by the probe, and no `killpg` is made (signal 0 even so).
    #[test]
    fn a_group_is_signalled_only_while_its_leader_is_our_unreaped_child() {
        let not_ours = GroupLeader {
            pid: parent_pid(),
            reaped: true,
            killed: Default::default(),
        };
        let before = group_syscalls_on_this_thread();
        assert_eq!(
            unix::GroupLeaderExt::signal_group(&not_ours, 0),
            Err(GroupKillError::NotOurChild { pid: parent_pid() })
        );
        assert_eq!(
            group_syscalls_on_this_thread(),
            before + 1,
            "the probe only"
        );
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        leader.kill_group().unwrap();
        leader.reap().unwrap();
        let reaped = GroupLeader {
            pid,
            reaped: true,
            killed: Default::default(),
        };
        assert_eq!(
            unix::GroupLeaderExt::signal_group(&reaped, 0),
            Err(GroupKillError::NotOurChild { pid })
        );
    }

    /// A leader dropped without `reap` takes its group down and is reaped (fail-closed).
    #[test]
    fn a_dropped_leader_kills_its_group_and_is_reaped() {
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        drop(leader);
        let e = wait_child(pid).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ECHILD), "already reaped");
    }

    /// The process listings: a spawned group leader is its own group's member and our child, with its start time;
    /// `proc_info` of a pid that is gone is None.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_process_listings_see_a_group_leader() {
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        let me = std::process::id();
        let info = proc_info(pid).expect("its info");
        assert_eq!(
            (info.pid, info.ppid, info.pgid, info.zombie),
            (pid, me, pid, false)
        );
        assert!(info.start_us > 0);
        assert!(child_pids(me).contains(&pid));
        assert_eq!(group_pids(pid), vec![pid]);
        leader.kill_group().unwrap();
        wait_exit_nowait(pid).unwrap();
        assert!(
            proc_info(pid).is_none_or(|i| i.zombie),
            "a zombie, not yet reaped"
        );
        leader.reap().unwrap();
        assert!(proc_info(pid).is_none(), "gone");
        assert!(group_pids(pid).is_empty());
    }

    /// The stderr opt-in: the child's descriptor 2 is the given pipe; `poll_readable` sees the bytes, then EOF.
    #[test]
    fn the_stderr_opt_in_puts_a_pipe_on_descriptor_2() {
        use std::io::Read;
        let (mut r, w) = std::io::pipe().unwrap();
        let (sock, _) = sleeper("0");
        assert!(!poll_readable(r.as_fd(), 0).unwrap(), "nothing yet");
        let args: Vec<std::ffi::OsString> = vec!["-c".into(), "echo to-stderr >&2".into()];
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sh"),
            &args,
            &[],
            sock.as_fd(),
            None,
            Some(w.as_fd()),
        )
        .unwrap();
        drop(w);
        assert!(poll_readable(r.as_fd(), 5_000).unwrap());
        let mut got = String::new();
        r.read_to_string(&mut got).unwrap();
        assert_eq!(got, "to-stderr\n");
        assert_eq!(leader.reap().unwrap(), ChildExit::Exited(0));
        // A stderr that is fd3 itself is refused before any spawn.
        let e = spawn_stdio_only_in_group(
            Path::new("/bin/sh"),
            &args,
            &[],
            sock.as_fd(),
            None,
            Some(sock.as_fd()),
        )
        .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    }
}

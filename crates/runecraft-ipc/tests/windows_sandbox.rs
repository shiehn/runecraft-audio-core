//! The sandboxed child on Windows (`process::windows::{Sandbox, spawn_sandboxed_child, sweep}`): the test binary copies itself into a sandbox root and spawns the copy in an AppContainer with no
//! capability. Each test names the mutant that must turn it red.
//!
//! The profiles these tests create are named `runecraft-test-<pid>-…` and are deleted (and verified gone) by each
//! test; a crashed run's leftovers are found by `the_sweep_finds_and_removes_a_crashed_runs_profile`'s prefix rule.
#![cfg(all(windows, not(loom)))]
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use runecraft_ipc::channel::RecvStatus;
use runecraft_ipc::channel::windows::{ChildEndExt, channel_pair_with, take_child_end};
use runecraft_ipc::process::windows::{
    Grant, STALE_PROFILE, Sandbox, acl_mentions, all_application_packages, spawn_sandboxed_child,
    sweep,
};
use runecraft_ipc::process::{ChildExit, ChildIdentity, Spawn};

const PART: &str = "RUNECRAFT_IPC_SANDBOX_CHILD";

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// A fresh folder for one test, inside the test's target directory.
fn fresh(name: &str) -> PathBuf {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sbx-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn profile(tag: &str) -> String {
    format!("runecraft-test-{}-{tag}", std::process::id())
}

/// The sandboxed child: connect, say so, wait to be killed.
#[test]
fn sandbox_child_entry() {
    if std::env::var(PART).is_err() {
        return;
    }
    let end = take_child_end().expect("the pipe name is the first argument");
    let (mut tx, _rx) = end.connect(0).unwrap();
    tx.send(b"inac", &[], soon()).unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

/// A sandboxed child runs from its sandbox's root, connects to a pipe granted to its SID, and passes the peer check
/// that requires its token to be that AppContainer; its token holds **no capability** (`--cfg
/// mutant_sandbox_capability` must fail this); the guard's cleanup then verifies the profile, its mapping key and every
/// grant gone.
#[test]
fn a_sandboxed_child_runs_connects_and_has_no_capability() {
    let root = fresh("run");
    let bin = root.join("bin");
    let work = root.join("work");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    let exe = bin.join("child.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    let mut sb = Sandbox::create(&profile("run"), &root).unwrap();
    sb.grant(&bin, Grant::ReadExecute).unwrap();
    sb.grant(&work, Grant::ReadWrite).unwrap();
    let (p, c) = channel_pair_with("runecraft", Some(sb.sid())).unwrap();
    let args: Vec<OsString> = [
        "--exact",
        "sandbox_child_entry",
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    // An environment built from scratch (the design's), with the two folders Windows derives the AppContainer's
    // own from.
    let sysroot = std::env::var_os("SystemRoot").unwrap();
    let mut path = sysroot.clone();
    path.push(r"\System32");
    let mut env: Vec<(OsString, OsString)> = vec![
        ("PATH".into(), path),
        (
            "SystemDrive".into(),
            std::env::var_os("SystemDrive").unwrap(),
        ),
        ("SystemRoot".into(), sysroot.clone()),
        ("TEMP".into(), work.clone().into_os_string()),
        ("TMP".into(), work.clone().into_os_string()),
        ("windir".into(), sysroot),
        (PART.into(), "1".into()),
    ];
    let refused = spawn_sandboxed_child(
        &Spawn::new(&exe, &args, &env),
        channel_pair_with("runecraft", Some(sb.sid())).unwrap().1,
        &sb,
        &work,
    )
    .unwrap_err();
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::InvalidInput,
        "{refused}"
    );
    for k in ["USERPROFILE", "LOCALAPPDATA"] {
        env.push((k.into(), std::env::var_os(k).unwrap()));
    }
    let child = spawn_sandboxed_child(&Spawn::new(&exe, &args, &env), c, &sb, &work).unwrap();
    let (_tx, mut rx) = p
        .bind(&child)
        .expect("the AppContainer child passes the peer check");
    let mut buf = [0u8; 8];
    let mut objs = Vec::new();
    assert_eq!(
        rx.recv(&mut buf, &mut objs, Some(soon())).unwrap(),
        RecvStatus::Data(4)
    );
    assert_eq!(&buf[..4], b"inac");
    // The child's token, read from its own handle: an AppContainer, no capability.
    let who = child.peer_identity().unwrap();
    let (is_ac, caps) = token_facts(who.process);
    assert!(is_ac, "the child runs in an AppContainer");
    assert_eq!(caps, 0, "the child holds no capability");
    assert!(child.kill());
    assert_eq!(child.wait(Some(soon())).unwrap(), Some(ChildExit::Killed));
    drop(child);
    let c = sb.close();
    assert!(c.is_clean(), "{c:?}");
}

/// (TokenIsAppContainer, the capability count) of a process's token.
fn token_facts(process: std::os::windows::io::BorrowedHandle<'_>) -> (bool, u32) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TokenCapabilities, TokenIsAppContainer,
    };
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut tok = std::ptr::null_mut();
    // SAFETY: the child's live process handle and a live out-parameter; the token is closed below.
    assert_ne!(
        unsafe { OpenProcessToken(process.as_raw_handle() as _, TOKEN_QUERY, &mut tok) },
        0
    );
    let mut is_ac = 0u32;
    let mut len = 0u32;
    // SAFETY: the token and a u32 out-parameter of its size.
    unsafe {
        GetTokenInformation(
            tok,
            TokenIsAppContainer,
            (&mut is_ac as *mut u32).cast(),
            4,
            &mut len,
        )
    };
    let mut words = vec![0u64; 128];
    // SAFETY: the token and an aligned buffer of its real size; TOKEN_GROUPS starts with its group count.
    let ok = unsafe {
        GetTokenInformation(
            tok,
            TokenCapabilities,
            words.as_mut_ptr().cast(),
            1024,
            &mut len,
        )
    };
    // SAFETY: the token opened above.
    unsafe { windows_sys::Win32::Foundation::CloseHandle(tok) };
    assert_ne!(ok, 0);
    (is_ac != 0, words[0] as u32)
}

/// A grant outside the sandbox's root is refused before any ACL changes. `--cfg mutant_sandbox_root_unchecked`
/// must fail this.
#[test]
fn a_grant_outside_the_root_is_refused() {
    let root = fresh("root");
    let outside = fresh("outside");
    let mut sb = Sandbox::create(&profile("root"), &root).unwrap();
    let e = sb.grant(&outside, Grant::ReadExecute).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(
        !acl_mentions(&outside, sb.sid()).unwrap(),
        "nothing granted"
    );
    assert!(sb.close().is_clean());
}

/// A grant names the sandbox's SID alone: never ALL APPLICATION PACKAGES, never Everyone.
/// `--cfg mutant_sandbox_grant_all_packages` must fail this.
#[test]
fn a_grant_names_the_sandbox_alone() {
    let root = fresh("grant");
    let dir = root.join("plugin");
    std::fs::create_dir_all(&dir).unwrap();
    let mut sb = Sandbox::create(&profile("grant"), &root).unwrap();
    assert!(
        !acl_mentions(&dir, &all_application_packages()).unwrap(),
        "the folder starts clean"
    );
    sb.grant(&dir, Grant::ReadExecute).unwrap();
    assert!(
        acl_mentions(&dir, sb.sid()).unwrap(),
        "granted to the sandbox"
    );
    assert!(
        !acl_mentions(&dir, &all_application_packages()).unwrap(),
        "not to ALL APPLICATION PACKAGES"
    );
    let everyone = [1u8, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    assert!(!acl_mentions(&dir, &everyone).unwrap(), "not to Everyone");
    let c = sb.close();
    assert!(c.is_clean(), "{c:?}");
    assert!(!acl_mentions(&dir, &all_application_packages()).unwrap());
}

/// A profile that already exists is refused as stale, never adopted. `--cfg mutant_stale_profile_adopted` must
/// fail this.
#[test]
fn a_stale_profile_is_refused_not_adopted() {
    let root = fresh("stale");
    let first = Sandbox::create(&profile("stale"), &root).unwrap();
    let e = Sandbox::create(&profile("stale"), &root).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(e.to_string().starts_with(STALE_PROFILE), "{e}");
    assert!(first.close().is_clean());
}

/// A crashed run's profile (its guard never ran) is found by the run's prefix and removed by the start-of-run sweep;
/// counting alone deletes nothing (the end gate counts before it cleans). `--cfg mutant_sweep_skipped` must
/// fail this.
#[test]
fn the_sweep_finds_and_removes_a_crashed_runs_profile() {
    let root = fresh("sweep");
    let prefix = format!("runecraft-test-{}-sweep-", std::process::id());
    let crashed = Sandbox::create(&format!("{prefix}0"), &root).unwrap();
    std::mem::forget(crashed); // a crash: no cleanup ran
    assert_eq!(sweep(&prefix, &[&root], false).unwrap().len(), 1, "counted");
    assert_eq!(
        sweep(&prefix, &[&root], false).unwrap().len(),
        1,
        "counting deletes nothing"
    );
    assert_eq!(
        sweep(&prefix, &[&root], true).unwrap().len(),
        1,
        "found and removed"
    );
    assert!(sweep(&prefix, &[&root], false).unwrap().is_empty(), "gone");
}

/// Not a test of its own: removes every profile these tests ever made (a mutant run's leftovers). Run it after a
/// mutant run: `cargo test -p runecraft-ipc --test windows_sandbox -- --ignored sweep_every_test_profile`.
#[test]
#[ignore]
fn sweep_every_test_profile() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let removed = sweep("runecraft-test-", &[root], true).unwrap();
    println!("removed {} test profiles", removed.len());
    assert!(sweep("runecraft-test-", &[root], false).unwrap().is_empty());
}

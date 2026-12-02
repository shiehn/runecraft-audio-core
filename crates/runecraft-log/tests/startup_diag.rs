//! The ordinary start-up diagnostics on unix, through the paths a host's `diag::init` selects (component `host`,
//! stderr echo exactly when no folder is given), each logger arm in its own process (one drainer per process):
//! - no folder: a warning reaches stderr at once;
//! - an explicit folder ([`runecraft_ipc::process::unix::resolve_explicit_dir`]): the record and `session.end` are in the
//!   session's file, and nothing is echoed;
//! - an unsuitable explicit folder (relative, missing, an existing file, a symlink) is refused, and nothing is created
//!   or changed;
//! - [`runecraft_ipc::dirfd::open_append`]: two appends through one held file land in it after its folder moves, the
//!   replacement folder is untouched, and a hard-linked file, a symlink and a folder are refused.
#![cfg(unix)]
use std::io::Write;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use runecraft_log::{Config, Level, log};
#[path = "common/example_vocab.rs"]
mod example_vocab;
use example_vocab::*;

const ARM: &str = "RUNECRAFT_STARTUP_DIAG_ARM";
const MARK: &str = "startup.marker";

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("runecraft-startup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::canonicalize(d).unwrap()
}

/// The host's `diag::init` choices: component `host`, echo exactly when there is no folder.
fn init(dir: Option<(std::os::fd::OwnedFd, PathBuf)>) -> runecraft_log::Installed {
    let _ = runecraft_log::set_vocab(&EXAMPLE);
    let mut cfg = Config::new("host", &EXAMPLE);
    cfg.echo_stderr = dir.is_none();
    cfg.dir = dir;
    cfg.levels = runecraft_log::DEFAULT_LEVELS;
    runecraft_log::install(cfg).expect("install")
}

/// One logger arm, run in a child of this test binary.
fn child(arm: &str, dir: Option<&Path>) -> std::process::Output {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "arm", "--nocapture", "--test-threads=1"])
        .env(ARM, arm);
    if let Some(d) = dir {
        c.env("RUNECRAFT_STARTUP_DIAG_DIR", d);
    }
    c.output().unwrap()
}

/// The child's side (a no-op in the ordinary run).
#[test]
fn arm() {
    let Ok(arm) = std::env::var(ARM) else { return };
    match arm.as_str() {
        "nodir" => {
            let i = init(None);
            assert!(i.file.is_none());
            log!(HOST, Level::Warn, MARK, arm = "nodir");
            runecraft_log::shutdown();
        }
        "dir" => {
            let d = PathBuf::from(std::env::var("RUNECRAFT_STARTUP_DIAG_DIR").unwrap());
            let held =
                runecraft_ipc::process::unix::resolve_explicit_dir(&d).expect("an explicit folder");
            let i = init(Some(held));
            log!(HOST, Level::Warn, MARK, arm = "dir");
            runecraft_log::shutdown();
            println!("\nFILE={}", i.file.expect("a session file").display());
        }
        other => panic!("unknown arm {other}"),
    }
}

#[test]
fn without_a_folder_a_warning_reaches_stderr() {
    if std::env::var(ARM).is_ok() {
        return;
    }
    let out = child("nodir", None);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{out:?}");
    let line = err
        .lines()
        .find(|l| l.contains(MARK))
        .unwrap_or_else(|| panic!("no marker on stderr: {err}"));
    assert!(
        line.contains("warn") && line.contains("\"nodir\""),
        "{line}"
    );
}

#[test]
fn an_explicit_folder_gets_the_record_and_session_end_and_no_echo() {
    if std::env::var(ARM).is_ok() {
        return;
    }
    let d = scratch("dir");
    let out = child("dir", Some(&d));
    let (so, se) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.status.success(), "{out:?}");
    let file = so
        .lines()
        .find_map(|l| l.split_once("FILE=").map(|(_, f)| f.trim()))
        .unwrap_or_else(|| panic!("no file: {so}"));
    assert!(
        Path::new(file).starts_with(&d),
        "{file} under {}",
        d.display()
    );
    let text = std::fs::read_to_string(file).unwrap();
    let msgs: Vec<String> = text
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["msg"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(msgs.iter().any(|m| m == MARK), "{msgs:?}");
    assert_eq!(
        msgs.last().map(String::as_str),
        Some("session.end"),
        "{msgs:?}"
    );
    let first = text.lines().next().unwrap();
    assert!(first.contains("\"host\""), "the component: {first}");
    assert!(!se.contains(MARK), "no echo with a folder: {se}");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn an_unsuitable_explicit_folder_is_refused_and_nothing_changes() {
    if std::env::var(ARM).is_ok() {
        return;
    }
    let d = scratch("refuse");
    std::fs::create_dir(d.join("real")).unwrap();
    std::fs::write(d.join("file"), b"keep").unwrap();
    std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
    let cases: [(&str, PathBuf); 4] = [
        ("relative", PathBuf::from("relative/logs")),
        ("missing", d.join("missing")),
        ("existing file", d.join("file")),
        ("symlink", d.join("link")),
    ];
    for (what, p) in &cases {
        let r = runecraft_ipc::process::unix::resolve_explicit_dir(p);
        assert!(r.is_err(), "{what} accepted: {}", p.display());
        eprintln!("{what}: {}", r.err().unwrap());
    }
    assert!(
        !d.join("missing").exists(),
        "the missing folder was not created"
    );
    assert!(
        !Path::new("relative").exists(),
        "nothing made relative to the cwd"
    );
    assert_eq!(
        std::fs::read(d.join("file")).unwrap(),
        b"keep",
        "the file is unchanged"
    );
    assert_eq!(
        std::fs::read_dir(d.join("real")).unwrap().count(),
        0,
        "the link's target is untouched"
    );
    // The control: the canonical folder itself is accepted.
    assert!(runecraft_ipc::process::unix::resolve_explicit_dir(&d.join("real")).is_ok());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn two_appends_through_one_held_file_survive_a_move_and_unsuitable_files_are_refused() {
    if std::env::var(ARM).is_ok() {
        return;
    }
    use runecraft_ipc::dirfd;
    let d = scratch("append");
    std::fs::create_dir(d.join("logs")).unwrap();
    let held = runecraft_ipc::process::unix::resolve_explicit_dir(&d.join("logs"))
        .unwrap()
        .0;
    let mut f = dirfd::open_append(held.as_fd(), "host.jsonl", 0o600).unwrap();
    f.write_all(b"{\"n\":1}\n").unwrap();
    std::fs::rename(d.join("logs"), d.join("moved")).unwrap();
    std::fs::create_dir(d.join("logs")).unwrap();
    f.write_all(b"{\"n\":2}\n").unwrap();
    drop(f);
    // Reopened through the held descriptor: the same file, appended again.
    let mut g = dirfd::open_append(held.as_fd(), "host.jsonl", 0o600).unwrap();
    g.write_all(b"{\"n\":3}\n").unwrap();
    drop(g);
    assert_eq!(
        std::fs::read_to_string(d.join("moved/host.jsonl")).unwrap(),
        "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n"
    );
    assert_eq!(
        std::fs::read_dir(d.join("logs")).unwrap().count(),
        0,
        "the replacement folder is untouched"
    );
    // Refusals (decoys beside it): a second name, a symlink, a folder.
    std::fs::write(d.join("moved/target"), b"x").unwrap();
    std::fs::hard_link(d.join("moved/target"), d.join("moved/hard")).unwrap();
    std::os::unix::fs::symlink(d.join("moved/target"), d.join("moved/soft")).unwrap();
    std::fs::create_dir(d.join("moved/folder")).unwrap();
    for name in ["hard", "soft", "folder"] {
        let e = dirfd::open_append(held.as_fd(), name, 0o600).expect_err(name);
        eprintln!("{name}: {e}");
    }
    assert_eq!(
        std::fs::read(d.join("moved/target")).unwrap(),
        b"x",
        "the decoys' target is unchanged"
    );
    let _ = std::fs::remove_dir_all(d);
}

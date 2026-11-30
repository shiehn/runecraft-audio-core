//! The log on Windows, end to end through the one installed drainer (one per process, so one test): an explicit
//! folder held by handle; the previous session found through its `current.txt` pointer; the session's file written,
//! held so a sweeper cannot delete it, and named by the new pointer; `resolve_current` and `resolve_previous` read the
//! pointers as callers do on every OS; a malformed pointer names nothing.
#![cfg(windows)]
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_log::{Config, Level, log};
#[path = "common/example_vocab.rs"]
mod example_vocab;
use example_vocab::*;
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A fresh, canonical folder (the explicit-folder rule refuses a short or linked path).
fn folder(name: &str) -> PathBuf {
    let base = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = PathBuf::from(
        base.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string(),
    );
    let d = base.join(format!("winlog-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_windows_log_holds_its_file_and_points_at_it() {
    let dir = folder("session");
    // A previous session, ended cleanly, named by the pointer file.
    let old = "core-20260101T000000Z-1.log";
    std::fs::write(dir.join(old), b"{\"msg\":\"session.end\"}\n").unwrap();
    std::fs::write(dir.join("current.txt"), old.as_bytes()).unwrap();
    assert_eq!(
        runecraft_log::resolve_current(&dir, "core").as_deref(),
        Some(old)
    );

    let (h, path) = runecraft_ipc::process::windows::resolve_explicit_dir(&dir).unwrap();
    let mut cfg = Config::new("core", &EXAMPLE);
    cfg.dir = Some((h, path));
    cfg.echo_stderr = false;
    let inst = runecraft_log::install(cfg).unwrap();
    assert_eq!(
        inst.previous.as_deref(),
        Some(old),
        "the previous session, from its pointer"
    );
    assert_eq!(inst.previous_clean, Some(true));
    let file = inst.file.clone().expect("the session's file");
    log!(CTL, Level::Warn, "windows.line", n = 7u32); // (the default level of ctl is warn)
    runecraft_log::flush_bounded(Duration::from_secs(2));

    let name = file.file_name().unwrap().to_string_lossy().to_string();
    assert_eq!(
        runecraft_log::resolve_current(&dir, "core").as_deref(),
        Some(name.as_str())
    );
    assert_eq!(
        runecraft_log::resolve_previous(&dir, "core").as_deref(),
        Some(old)
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("windows.line"), "{text}");
    assert!(
        std::fs::remove_file(&file).is_err(),
        "the live file is held: a sweeper cannot delete it"
    );
    runecraft_log::shutdown();

    // A malformed pointer (a path, not a name) names nothing.
    std::fs::write(dir.join("current.txt"), b"..\\..\\elsewhere.log").unwrap();
    assert_eq!(runecraft_log::resolve_current(&dir, "core"), None);
    std::fs::write(dir.join("current.txt"), b"other-1.log").unwrap();
    assert_eq!(
        runecraft_log::resolve_current(&dir, "core"),
        None,
        "not one of this component's files"
    );
}

#[test]
fn current_and_previous_require_a_component_log_leaf() {
    let dir = folder("pointer-leaves");
    let valid = "core-valid.log";
    let wrong = "other-valid.log";
    let nested = "core-nested/inside.log";
    std::fs::write(dir.join(valid), b"").unwrap();
    std::fs::write(dir.join(wrong), b"").unwrap();
    std::fs::create_dir(dir.join("core-nested")).unwrap();
    std::fs::write(dir.join(nested), b"").unwrap();
    for (link, resolve) in [
        (
            "current.txt",
            runecraft_log::resolve_current as fn(&Path, &str) -> Option<String>,
        ),
        ("previous.txt", runecraft_log::resolve_previous),
    ] {
        let pointer = dir.join(link);
        std::fs::write(&pointer, valid).unwrap();
        assert_eq!(resolve(&dir, "core").as_deref(), Some(valid));
        for target in [wrong, nested] {
            std::fs::write(&pointer, target).unwrap();
            assert_eq!(resolve(&dir, "core"), None, "{link} target {target}");
        }
    }
}

#[test]
fn failed_pointer_replacement_preserves_destination_and_removes_temp() {
    let dir = folder("pointer-replacement");
    let target = "core-valid.log";
    std::fs::write(dir.join(target), b"").unwrap();
    let (handle, _) = runecraft_ipc::process::windows::resolve_explicit_dir(&dir).unwrap();
    runecraft_ipc::dirfd::write_pointer(handle.as_handle(), "current.txt", target).unwrap();
    assert_eq!(
        runecraft_log::resolve_current(&dir, "core").as_deref(),
        Some(target)
    );

    let blocked = dir.join("previous.txt");
    std::fs::create_dir(&blocked).unwrap();
    let sentinel = blocked.join("keep");
    std::fs::write(&sentinel, b"keep").unwrap();
    assert!(
        runecraft_ipc::dirfd::write_pointer(handle.as_handle(), "previous.txt", target).is_err()
    );

    assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(runecraft_log::resolve_previous(&dir, "core"), None);
    assert_eq!(
        runecraft_log::resolve_current(&dir, "core").as_deref(),
        Some(target)
    );
    assert_eq!(
        std::fs::symlink_metadata(dir.join("previous.txt.tmp"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
}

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
use std::path::PathBuf;
use std::time::Duration;

/// A fresh, canonical folder (the explicit-folder rule refuses a short or linked path).
fn folder() -> PathBuf {
    let base = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = PathBuf::from(
        base.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string(),
    );
    let d = base.join(format!("winlog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_windows_log_holds_its_file_and_points_at_it() {
    let dir = folder();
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

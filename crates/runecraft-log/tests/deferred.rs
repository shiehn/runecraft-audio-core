//! Before `open_file` the folder is untouched (no file, the links and the old files as
//! they were); the records made before the open follow `session.start`; `EXAMPLE_LOG_SALT` is the salt in effect, and
//! the children get it and the levels.
// unix links and descriptors throughout; the Windows log is tested in tests/windows_log.rs.
#![cfg(unix)]
use runecraft_log::{Config, Level, log};
#[path = "common/example_vocab.rs"]
mod example_vocab;
use example_vocab::*;
use std::path::Path;
use std::time::Duration;

fn snapshot(d: &Path) -> Vec<(String, Option<String>)> {
    let mut v: Vec<_> = std::fs::read_dir(d)
        .unwrap()
        .flatten()
        .map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let l = std::fs::read_link(e.path())
                .ok()
                .map(|p| p.display().to_string());
            (n, l)
        })
        .collect();
    v.sort();
    v
}

#[test]
fn nothing_touches_the_folder_before_the_open_and_the_env_salt_rules() {
    let home = std::env::temp_dir().join(format!("runecraft-log-deferred-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    let (fd, folder) = runecraft_log::lab_dir(&EXAMPLE, &home, "core").unwrap();
    // A crashed session's file, `current` at it.
    let crashed = "core-20261109T000000Z-7.log";
    std::fs::write(folder.join(crashed), b"{\"msg\":\"session.start\"}\n").unwrap();
    std::os::unix::fs::symlink(crashed, folder.join("current")).unwrap();
    let before = snapshot(&folder);

    let mut cfg = Config::new("core", &EXAMPLE);
    cfg.dir = Some((fd, folder.clone()));
    cfg.levels =
        runecraft_log::parse_levels(&EXAMPLE, "info", runecraft_log::DEFAULT_LEVELS).unwrap();
    cfg.salt = Some("000102030405060708090a0b0c0d0e0f".into());
    cfg.echo_stderr = false;
    runecraft_log::install_deferred(cfg).unwrap();
    log!(CTL, Level::Info, "before.open", n = 1u32);
    log!(CTL, Level::Error, "error.before.open");
    runecraft_log::flush_bounded(Duration::from_secs(1));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        snapshot(&folder),
        before,
        "the folder is untouched before the open"
    );
    assert_eq!(runecraft_log::info().file, None);

    // The env salt is the salt in effect; children get it and the levels; no --log-dir until one is set.
    let key: [u8; 16] = std::array::from_fn(|i| i as u8);
    // A fixed vector under the env salt (Python's hmac, key 00..0f): the env salt is the key in effect.
    assert_eq!(runecraft_log::hash_name("Lab Gain"), "h:2669afe9");
    assert_eq!(
        runecraft_log::hash_keyed(&key, "Lab Gain"),
        runecraft_log::hash_name("Lab Gain")
    );
    assert_eq!(runecraft_log::info().salt_source, "env");
    let env = runecraft_log::child_env();
    assert!(
        env.iter()
            .any(|(k, v)| k == "EXAMPLE_LOG_SALT" && v == "000102030405060708090a0b0c0d0e0f")
    );
    assert!(
        env.iter()
            .any(|(k, v)| k == "EXAMPLE_LOG" && v.to_str().unwrap().contains("net=info"))
    );
    // The LAUNCH levels, never a temporary level; inherited copies replaced, never duplicated.
    runecraft_log::set_levels(
        runecraft_log::uniform(Level::Trace),
        Some(Duration::from_secs(60)),
    );
    let env = runecraft_log::child_env();
    let lvl = env
        .iter()
        .find(|(k, _)| k == "EXAMPLE_LOG")
        .unwrap()
        .1
        .to_str()
        .unwrap()
        .to_string();
    assert!(lvl.contains("net=info") && !lvl.contains("trace"), "{lvl}");
    let merged = runecraft_log::with_child_env(vec![
        ("HOME".into(), "/h".into()),
        ("EXAMPLE_LOG".into(), "trace".into()),
        ("EXAMPLE_LOG_SALT".into(), "ffff".into()),
        ("EXAMPLE_LOG".into(), "debug".into()),
    ]);
    let n = |k: &str| merged.iter().filter(|(x, _)| x == k).count();
    assert_eq!(
        (n("EXAMPLE_LOG"), n("EXAMPLE_LOG_SALT"), n("HOME")),
        (1, 1, 1),
        "{merged:?}"
    );
    assert!(
        merged
            .iter()
            .any(|(k, v)| k == "EXAMPLE_LOG_SALT" && v == "000102030405060708090a0b0c0d0e0f")
    );
    runecraft_log::set_levels(
        runecraft_log::parse_levels(&EXAMPLE, "info", 0).unwrap(),
        None,
    );
    assert!(runecraft_log::child_args().is_empty());
    assert!(runecraft_log::set_child_log_dir(home.join("host")));
    assert_eq!(runecraft_log::child_args().len(), 2);
    assert!(
        !folder.join("salt").exists(),
        "with EXAMPLE_LOG_SALT no folder salt is made"
    );

    let inst = runecraft_log::open_file().unwrap();
    let file = inst.file.unwrap();
    assert_eq!(inst.previous.as_deref(), Some(crashed));
    assert_eq!(inst.previous_clean, Some(false));
    assert!(runecraft_log::open_file().is_err(), "once");
    runecraft_log::shutdown();
    let text = std::fs::read_to_string(&file).unwrap();
    let msgs: Vec<String> = text
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["msg"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(msgs[0], "session.start");
    assert!(msgs.contains(&"log.salt".to_string()));
    assert!(msgs.contains(&"before.open".to_string()));
    assert!(msgs.contains(&"error.before.open".to_string()));
    assert_eq!(msgs.last().unwrap(), "session.end");
    let salt = text.lines().find(|l| l.contains("\"log.salt\"")).unwrap();
    assert!(salt.contains("\"source\":\"env\""), "{salt}");
    assert!(
        !text.contains("000102030405060708090a0b0c0d0e0f"),
        "the salt is never logged"
    );
}

//! `set_levels` bumps the level generation (what each bridge supervisor compares with the
//! last one it forwarded) and an expiry does not; `level_state` reads the word, the launch word and the time left
//! together. One test: the log is process-wide.

use runecraft_log::Level;
#[path = "common/example_vocab.rs"]
mod example_vocab;
use example_vocab::*;
use std::time::{Duration, Instant};

#[test]
fn set_levels_moves_the_generation_and_an_expiry_does_not() {
    let mut cfg = runecraft_log::Config::new("core", &EXAMPLE);
    cfg.echo_stderr = false;
    runecraft_log::install(cfg).unwrap();
    let s0 = runecraft_log::level_state();
    assert_eq!(s0.levels, s0.launch);
    assert_eq!(s0.expires_in_ms, None);
    let w = runecraft_log::with_level(s0.launch, HOST, Level::Trace);
    runecraft_log::set_levels(w, Some(Duration::from_millis(300)));
    let s1 = runecraft_log::level_state();
    assert_eq!(s1.generation, s0.generation + 1);
    assert_eq!(s1.levels, w);
    assert!(
        s1.expires_in_ms.is_some_and(|ms| ms <= 300 && ms > 200),
        "{s1:?}"
    );
    // The drainer's expiry restores the launch word on its own clock, and never moves the generation.
    let t0 = Instant::now();
    while runecraft_log::levels() != s0.launch {
        assert!(t0.elapsed() < Duration::from_secs(5), "the expiry fired");
        std::thread::sleep(Duration::from_millis(10));
    }
    let s2 = runecraft_log::level_state();
    assert_eq!(
        s2.generation, s1.generation,
        "an expiry is not a set_levels"
    );
    assert_eq!((s2.levels, s2.expires_in_ms), (s0.launch, None));
    // A set_levels to the word in effect still moves it (a host's set-levels command is always forwarded).
    runecraft_log::set_levels(s0.launch, None);
    assert_eq!(runecraft_log::level_state().generation, s2.generation + 1);
    assert_eq!(
        runecraft_log::child_log_set(),
        runecraft_log::ChildLogSetCounts::default()
    );
    runecraft_log::note_child_log_set(runecraft_log::ChildLogSet::Sent);
    runecraft_log::note_child_log_set(runecraft_log::ChildLogSet::Applied);
    runecraft_log::note_child_log_set(runecraft_log::ChildLogSet::Mismatch);
    let k = runecraft_log::child_log_set();
    assert_eq!((k.sent, k.applied, k.refused, k.mismatch), (1, 1, 0, 1));
    runecraft_log::shutdown();
}

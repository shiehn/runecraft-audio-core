//! A library that logs through the contract alone: it names `LogSink`, `Record` and an `AreaKey`, never a particular
//! logger, and checks the level with one relaxed load before it builds a record. The application owns the level word
//! and the sink. Run it with `cargo run -p runecraft-contracts --example runecraft_contracts_quickstart`.
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use runecraft_contracts::log::{AreaKey, Level, LogSink, Record, Value, corr_ok};

/// The application's level word: 4 bits per area, every area at `warn` (2).
static LEVELS: AtomicU64 = AtomicU64::new(0x2222_2222_2222_2222);
/// The library's area: nibble 3 of the word.
static NET: AreaKey = AreaKey::new(&LEVELS, 3);

/// The library side: a retry loop that reports through whatever sink it is given.
fn connect(sink: &dyn LogSink, attempts: u32, corr: &str) {
    for attempt in 1..=attempts {
        if NET.enabled(Level::Info) {
            sink.record(&Record {
                level: Level::Info,
                area: NET,
                msg: "retrying".into(),
                fields: vec![("attempt", Value::from(attempt))],
                corr: corr_ok(corr).then_some(corr),
            });
        }
    }
    if NET.enabled(Level::Warn) {
        sink.record(&Record {
            level: Level::Warn,
            area: NET,
            msg: "gave up".into(),
            fields: vec![("attempts", attempts.into())],
            corr: Some(corr),
        });
    }
}

/// The application side: a sink that keeps one line per record.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn record(&self, r: &Record<'_>) {
        let line = format!(
            "{} area {} {} {:?} corr {:?}",
            r.level.name(),
            r.area.nibble(),
            r.msg,
            r.fields,
            r.corr
        );
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line);
    }
}

fn main() {
    let sink = Lines::default();
    // At the default `warn`, only the final warning is built.
    connect(&sink, 3, "req-1");
    // Raise the library's area to `info` (nibble 3 = 3) and the retries appear too.
    LEVELS.store(0x2222_2222_2222_3222, Ordering::Relaxed);
    connect(&sink, 2, "req-2");
    let lines = sink.0.into_inner().unwrap_or_else(|e| e.into_inner());
    assert_eq!(lines.len(), 1 + 3);
    for l in &lines {
        println!("{l}");
    }
}

#[test]
fn the_example_runs() {
    main();
}

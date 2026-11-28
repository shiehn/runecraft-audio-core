//! The log's two halves without a file: the level switch a non-realtime site checks, and a realtime ring whose fixed
//! records a drainer formats later. Every word the log writes comes from the application's vocabulary. With
//! `--install` it also installs the log (one drainer thread, JSON Lines files under the user's log folder). Run it
//! with `cargo run -p runecraft-log --example runecraft_log_quickstart`.
use runecraft_contracts::log::{Area, Event, Level, Vocab};
use runecraft_log::{
    Config, DEFAULT_LEVELS, describe, enabled, install, parse_levels, rt_pair, set_levels,
};

const AUDIO: Area = Area::from_u8_const(0);
const CONTROL: Area = Area::from_u8_const(1);

/// The realtime rows: a record's `code` is its row here.
static EVENTS: [Event; 1] = [Event {
    name: "audio.late",
    area: AUDIO,
    level: Level::Info,
    fields: &["frames", "budget"],
}];

/// The application's words: 16 area names, the area of the log's own records, the rows, and the names it writes.
static VOCAB: Vocab = Vocab::new(
    [
        "audio", "control", "disk", "net", "midi", "plugin", "ui", "rpc", "edit", "save", "scan",
        "meter", "render", "clock", "host", "misc",
    ],
    CONTROL,
    &EVENTS,
)
.with_folder("Example App")
.with_env("EXAMPLE_LOG", "EXAMPLE_LOG_SALT")
.with_stderr("example-log", "example-log", "example-");

const _: () = assert!(VOCAB.check().is_ok());

fn main() {
    if std::env::args().any(|a| a == "--install") {
        match install(Config::new("example", &VOCAB)) {
            Ok(i) => println!("logging to {:?}", i.file),
            Err(e) => eprintln!("no log: {}", e.as_str()),
        }
    }
    // The launch spec's grammar: every area at `warn`, the audio area at `info`.
    let word = parse_levels(&VOCAB, "warn,audio=info", DEFAULT_LEVELS).expect("a valid spec");
    set_levels(word, None);
    assert!(enabled(AUDIO, Level::Info) && !enabled(CONTROL, Level::Info));
    println!("levels: {}", describe(&VOCAB, word));

    // A non-realtime site: formats only after the level check, never blocks.
    runecraft_log::log!(CONTROL, Level::Warn, "quick start", areas = 16u32);

    // A realtime site: made on the control thread; `event` neither formats, allocates nor locks.
    let (mut rt, mut reader) = rt_pair(&EVENTS, "audio", 64);
    rt.event(0, 0, [96, 128, 0, 0, 0]);
    let n = reader.drain(|ev| {
        let row = &EVENTS[ev.code as usize];
        println!(
            "{} {}={} {}={}",
            row.name, row.fields[0], ev.a[0], row.fields[1], ev.a[1]
        );
    });
    assert_eq!((n, rt.drops()), (1, 0));
    runecraft_log::shutdown();
}

#[test]
fn the_example_runs() {
    main();
}

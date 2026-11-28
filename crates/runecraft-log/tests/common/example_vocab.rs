//! A neutral vocabulary for this crate's tests (an application of its own would pass its own): 16 area words, six
//! realtime rows, a folder, the two variables and the stderr words. The unit tests include this same file.
#![allow(dead_code)]

use runecraft_contracts::log::{Area, Event, Level, Vocab};

pub const NET: Area = Area::from_u8_const(0);
pub const CTL: Area = Area::from_u8_const(1);
pub const PLAN: Area = Area::from_u8_const(2);
pub const NODES: Area = Area::from_u8_const(3);
pub const SOUND: Area = Area::from_u8_const(4);
pub const DISK: Area = Area::from_u8_const(5);
pub const LINK: Area = Area::from_u8_const(6);
pub const PACK: Area = Area::from_u8_const(7);
pub const SAVE: Area = Area::from_u8_const(8);
pub const REC: Area = Area::from_u8_const(9);
pub const SEQ: Area = Area::from_u8_const(10);
pub const HOST: Area = Area::from_u8_const(11);
pub const PLUGIN: Area = Area::from_u8_const(12);
pub const UI: Area = Area::from_u8_const(13);
pub const RPC: Area = Area::from_u8_const(14);
pub const EDIT: Area = Area::from_u8_const(15);

/// The realtime codes (indexes into [`EVENTS`]).
pub mod code {
    pub const RT_TEST: u16 = 0;
    pub const ADOPT: u16 = 1;
    pub const BLOCK: u16 = 2;
    pub const LATE: u16 = 3;
    pub const CHAIN_BLOCK: u16 = 4;
    pub const CHAIN_SLOW: u16 = 5;
    pub const LAST: u16 = CHAIN_SLOW;
}

pub static EVENTS: [Event; 6] = [
    Event {
        name: "rt.test",
        area: SOUND,
        level: Level::Debug,
        fields: &["a0", "a1", "a2", "a3", "a4"],
    },
    Event {
        name: "ev.adopt",
        area: SOUND,
        level: Level::Debug,
        fields: &["generation", "frame", "offset", "lateFrames"],
    },
    Event {
        name: "ev.block",
        area: SOUND,
        level: Level::Trace,
        fields: &["ticks", "frames", "frame"],
    },
    Event {
        name: "ev.late",
        area: SOUND,
        level: Level::Info,
        fields: &["ticks", "periodTicks", "frames", "frame"],
    },
    Event {
        name: "chain.block",
        area: HOST,
        level: Level::Trace,
        fields: &["chain", "ticks", "frames", "seq"],
    },
    Event {
        name: "chain.slow",
        area: HOST,
        level: Level::Info,
        fields: &["chain", "ticks", "budgetTicks", "frames", "seq"],
    },
];

pub static EXAMPLE: Vocab = Vocab::new(
    [
        "net", "ctl", "plan", "nodes", "sound", "disk", "link", "pack", "save", "rec", "seq",
        "host", "plugin", "ui", "rpc", "edit",
    ],
    CTL,
    &EVENTS,
)
.with_folder("Example App")
.with_env("EXAMPLE_LOG", "EXAMPLE_LOG_SALT")
.with_stderr("example-log", "example-log", "example-");

const _: () = assert!(EXAMPLE.check().is_ok());

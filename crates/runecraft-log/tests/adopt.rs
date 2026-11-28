//! A child process adopts its area words from its parent's level spec (`adopt_areas`): exactly a complete, nibble-ordered
//! list of 16 `word=level` pairs whose words keep the grammar and whose pinned words are the child's own. Anything else
//! leaves the child's defaults (a partial spec then parses against them). The mutant `--cfg
//! mutant_adopt_skips_pinned_words` (the pinned words not compared) must fail
//! `a_parent_spec_whose_pinned_words_differ_is_not_adopted`.
#[path = "common/example_vocab.rs"]
mod example_vocab;

use example_vocab::*;
use runecraft_log::{
    DEFAULT_LEVELS, Level, adopt_areas, describe, level_of, parse_levels, with_level,
};

/// The child's own nibbles in these tests: `ctl`, `sound`, `host`, `plugin`.
const PINNED: [u8; 4] = [1, 4, 11, 12];

/// A parent's words: placeholders of its own, with the child's four pinned words kept at their nibbles.
const PARENT: [&str; 16] = [
    "p0", "ctl", "p2", "p3", "sound", "p5", "p6", "p7", "p8", "p9", "p10", "host", "plugin", "p13",
    "p14", "p15",
];

fn parent_spec(words: &[&str; 16], word: u64) -> String {
    (0..16)
        .map(|i| {
            let a = runecraft_log::Area::from_u8(i).unwrap();
            format!("{}={}", words[i as usize], level_of(word, a).name())
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn a_complete_ordered_parent_spec_names_the_areas() {
    let word = with_level(DEFAULT_LEVELS, HOST, Level::Trace);
    let spec = parent_spec(&PARENT, word);
    let v = adopt_areas(&spec, &EXAMPLE, &PINNED).expect("adopted");
    assert_eq!(v.areas, PARENT, "the parent's words, nibble for nibble");
    assert_eq!(
        describe(v, word),
        spec,
        "describe gives the parent's spec back, byte for byte"
    );
    assert_eq!(parse_levels(v, &spec, DEFAULT_LEVELS), Ok(word));
    // The rest of the child's vocabulary is the child's.
    assert_eq!(
        (v.meta_area, v.env_levels, v.thread),
        (EXAMPLE.meta_area, EXAMPLE.env_levels, EXAMPLE.thread)
    );
    assert_eq!(v.events.len(), EXAMPLE.events.len());
    // Its own words given back: the defaults themselves (nothing leaked).
    let own = adopt_areas(&describe(&EXAMPLE, word), &EXAMPLE, &PINNED).unwrap();
    assert!(std::ptr::eq(own, &EXAMPLE));
}

#[test]
fn a_parent_spec_whose_pinned_words_differ_is_not_adopted() {
    for (n, other) in [
        (1usize, "control"),
        (4, "audio"),
        (11, "hosts"),
        (12, "plug"),
    ] {
        let mut words = PARENT;
        words[n] = other;
        let e = adopt_areas(&parent_spec(&words, DEFAULT_LEVELS), &EXAMPLE, &PINNED)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("at nibble {n}")) && e.contains(other),
            "{e}"
        );
    }
}

#[test]
fn a_partial_or_unordered_spec_keeps_the_neutral_defaults() {
    let full = parent_spec(&PARENT, DEFAULT_LEVELS);
    let items: Vec<&str> = full.split(',').collect();
    // Fifteen items, a swapped pair touching a pinned nibble, `all=`, a bare level, a duplicate word, a capital.
    let mut swapped = items.clone();
    swapped.swap(0, 1);
    let mut dup = items.clone();
    dup[2] = "p0=warn";
    let mut cap = items.clone();
    cap[3] = "P3=warn";
    let mut all = items.clone();
    all[5] = "all=info";
    let mut bare = items.clone();
    bare[6] = "info";
    for (what, spec) in [
        ("15 items", items[..15].join(",")),
        ("swapped", swapped.join(",")),
        ("duplicate", dup.join(",")),
        ("capital", cap.join(",")),
        ("all", all.join(",")),
        ("bare level", bare.join(",")),
        ("partial", "host=trace,plugin=info".into()),
        ("empty", String::new()),
    ] {
        assert!(
            adopt_areas(&spec, &EXAMPLE, &PINNED).is_err(),
            "{what}: {spec}"
        );
    }
    // A partial spec of the child's own words parses against the defaults as ever.
    let w = parse_levels(&EXAMPLE, "host=trace,plugin=info", DEFAULT_LEVELS).unwrap();
    assert_eq!(level_of(w, HOST), Level::Trace);
    assert_eq!(level_of(w, PLUGIN), Level::Info);
}

//! Each loom model runs twice: as written, and with a yield after every spawn.
//!
//! loom 0.7 can miss orderings when one thread only reads an atomic and another reads it and then writes it. The yield
//! starts the exploration elsewhere, so each way finds orderings the other misses. The real code must pass both ways; a
//! mutant must be caught by at least one.
#![allow(dead_code)] // each test file uses its own part

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

thread_local! {
    /// loom runs all of a model's threads on the test's own thread, so this is per test.
    static YIELDS: Cell<bool> = const { Cell::new(false) };
}

/// `loom::thread::spawn`, then the second way's yield.
pub fn spawn<T: 'static>(f: impl FnOnce() -> T + 'static) -> loom::thread::JoinHandle<T> {
    let thread = loom::thread::spawn(f);
    after_spawn();
    thread
}

pub fn after_spawn() {
    if YIELDS.get() {
        loom::thread::yield_now();
    }
}

/// Runs `explore` both ways.
pub fn both_ways(explore: impl Fn()) {
    for yields in [false, true] {
        YIELDS.set(yields);
        explore();
    }
}

/// Real code that explored almost nothing has proved nothing.
pub fn explored(name: &str, orderings: usize) {
    let way = if YIELDS.get() {
        "with yields"
    } else {
        "as written"
    };
    println!("loom {name}, {way}: {orderings} iterations");
    assert!(orderings > 5, "{name}, {way}: only {orderings} orderings");
}

/// Real code: passes both ways. There is no preemption bound unless `bound` or `LOOM_MAX_PREEMPTIONS` sets one.
pub fn bounded(name: &str, bound: Option<usize>, f: impl Fn() + Sync + Send + 'static) {
    let f = Arc::new(f);
    both_ways(|| explored(name, check(bound, f.clone())));
}

pub fn model(name: &str, f: impl Fn() + Sync + Send + 'static) {
    bounded(name, None, f);
}

/// A mutant, for a `should_panic` test: one way that catches it is enough.
pub fn mutant(bound: Option<usize>, f: impl Fn() + Sync + Send + 'static) {
    let f = Arc::new(f);
    both_ways(|| {
        check(bound, f.clone());
    });
}

fn check(bound: Option<usize>, f: Arc<impl Fn() + Sync + Send + 'static>) -> usize {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = bound.or(builder.preemption_bound);
    builder.check(move || {
        seen.fetch_add(1, Ordering::Relaxed);
        f();
    });
    count.load(Ordering::Relaxed)
}

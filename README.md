![Runecraft](docs/images/audio-core.png)

# Runecraft

**The realtime floor: shared contracts, realtime safety, process isolation and logging.**

Runecraft is the component that holds the shared contracts and the realtime and cross-process primitives every
other component builds on, and is part of **Signals & Sorcery**, an ecosystem of Rust audio components for building
high-performance audio applications and DAWs.

**Status: In preparation: the code is being made ready for its first public release.** The parts described below
exist and are tested, but they live in another repository today, under working crate names. Published names and
some signatures may change before the first release.

**Documentation:** [signalsandsorcery.com/components/runecraft-audio-core](https://signalsandsorcery.com/components/runecraft-audio-core/) · [all twelve components](https://signalsandsorcery.com/components/) · [for agents](https://signalsandsorcery.com/#for-agents) · [llms.txt](https://signalsandsorcery.com/llms.txt)

## What it does

Every audio component needs the same small, sharp set of tools: types that two crates (or two processes) agree on,
a way to prove the audio thread never allocates, a way to hand data to and from that thread without locks, and a way
to talk to a helper process without sharing its fate. Runecraft is that set, written once, with every `unsafe` block
in one place and every safety contract written down.

It has four parts.

### 1. Shared contracts

Plain data types and traits with no dependencies and no unsafe code:

- **Log records and levels**: six levels, area keys whose enabled check is one relaxed atomic load (safe on the audio
  thread), structured records with an explicit correlation id, and a `LogSink` trait. A crate that writes records
  names these types, never a particular logger.
- **A fixed realtime event record**: 64 bytes, so a realtime thread can push it into a ring without formatting or
  allocating.
- **A state digest trait**: a host that hands bytes to its application (a plugin's saved state, say) asks an injected
  hasher for their digest, so it carries no hash implementation of its own.

The contracts will grow to cover audio buffers and channel layouts, timestamped events, parameter identifiers with
units and ranges, and the processor lifecycle (prepare, process, reset). Those parts are planned. The rule stays the
same: data and traits only, no threads, no I/O, no project types.

### 2. Realtime safety

- **An allocation guard.** A counting global allocator for debug and test builds. A thread inside a `RealtimeScope`
  that allocates, reallocates or frees stops the process at once with a clear message. Release builds keep the system
  allocator untouched.
- **A wired arena.** A process-wide allocator of locked (non-pageable) memory for everything the realtime path
  touches, with owning handles, O(1) size classes, and a deferred free: a handle dropped on the audio thread is queued
  and freed later on a control thread.
- **Handoffs between control and the audio thread.** A single-slot mailbox with an epoch rule for publishing a new
  schedule, single-producer single-consumer rings with batch push and bounded drain, and an owner word. They are
  model-checked with loom.
- **A one-word realtime lock.** `try_lock` is one compare-and-swap on the realtime side; other threads spin and yield.
  No OS mutex, no allocation, and it can live in wired memory.
- **Floating-point scopes.** Flush-to-zero for the audio callback and render threads (FPCR on arm64, FTZ and DAZ on
  x86_64), restored on exit.
- **Thread and memory calls.** Thread priority and time-constraint policy, prefaulting, memory locking and memory
  queries.
- **A host clock** with tick and nanosecond conversions.
- **A stderr writer** that never panics on a closed pipe.

### 3. Process isolation

The pieces a supervisor needs to run untrusted code in a child process:

- **Shared memory**: unlinked mappings (no name outlives the call that made them), accessed only through bounds-checked
  atomics, so a misbehaving peer can race on atomics but never on plain memory. Every value read is untrusted.
- **A doorbell and waits**: the audio thread wakes its peer with one call that allocates nothing; the waiting is done
  by non-realtime threads.
- **Child processes**: spawn, exit status, process groups (so a whole probe can be killed), and a watch that lets a
  child notice its parent is gone.
- **A control channel** to the child, split into owned send and receive halves so a blocked reader never wedges a
  sender. Frames can carry OS objects (descriptors) to the peer. A failed send poisons its half, so no frame is ever
  written behind a partial one.
- **Peer credentials** on local sockets, and a random instance id for each shared region.

### 4. Realtime-safe logging

A diagnostic log built on the contracts above. Non-realtime code formats a record only after the level check and
sends it to a bounded queue; a full queue drops and counts, and the caller never blocks. Realtime threads push fixed
records into their own rings. One drainer thread formats everything as JSON Lines and writes rotating files with
size, count and age caps. This part works today and is being moved in next to the others.

## How it is used

Most users meet Runecraft indirectly, through a component above it. You use it directly when you write your own
realtime code and want the same guarantees.

```rust
// Illustrative sketch: the planned shape of the public API, not final.
use runecraft::alloc_guard::{GuardedAlloc, RealtimeScope};
use runecraft::fpu::FzScope;
use runecraft::handoff::ring;

// Opt in to the allocation guard (it only checks in debug and test builds).
#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

// A ring from the control thread to the audio thread.
let (mut to_audio, mut from_control) = ring::<ParamChange>(4096);

// Control thread: push changes; a full ring is the caller's decision, never a wait.
to_audio.push(ParamChange { id, value })?;

// Audio callback:
fn callback(&mut self, out: &mut [f32]) {
    let _rt = RealtimeScope::enter();   // any allocation in here now stops the process in tests
    let _fz = FzScope::enter();         // denormals flush to zero, restored on return
    from_control.drain(|change| self.apply(change));
    self.render(out);
}
```

A supervisor of a helper process uses the isolation part:

```rust
// Illustrative sketch.
use runecraft::ipc::{channel_pair, Mapping, spawn};

let (region, fd) = Mapping::create(region_len)?;        // unlinked shared memory
let (parent, child_end) = channel_pair()?;               // the control channel
let child = spawn(&program, &args, child_end)?;          // the child gets its end, nothing else
let (mut tx, mut rx) = parent.bind(child.pid())?;        // owned halves for two threads
tx.send(&hello_frame, &[&fd.into()])?;                   // hand the region to the child
```

## Design principles

- **Realtime rules are written down and tested.** Each module says which thread may call each function and whether
  it may allocate, lock, block or make a system call. Tests run realtime code inside the allocation guard, and the
  handoffs are model-checked.
- **Unsafe code lives here and only here.** Components above Runecraft can be `#![forbid(unsafe_code)]`. Each unsafe
  module states its safety contract, and each `unsafe` block states why it holds.
- **No hidden dependencies.** The realtime floor depends on `libc` (and `windows-sys` on Windows). The contracts depend
  on nothing.
- **No global state you didn't ask for.** The one process-wide object, the wired arena, is explicit. Everything else is
  a value you create and own.
- **Fail closed.** An unsupported target fails at compile time instead of compiling a silent stub. A channel that
  failed once refuses to send again.
- **Headless.** Nothing here knows about windows or user interfaces.

## Platform support

| Part | macOS | Linux | Windows |
|---|---|---|---|
| Shared contracts | yes | yes | yes |
| Realtime safety | yes, used daily on Apple silicon | code paths exist, compile-checked | code paths exist |
| Process isolation | yes | compile-checked; the doorbell falls back to polling for now | planned |
| Logging | yes | not yet tested | not yet tested |

macOS on Apple silicon is where the code is exercised day to day. The contracts are pure Rust, so they are a natural
first candidate for a WebAssembly build. The realtime and process parts don't apply in a browser; mapping them onto
Web Audio's worklet model is a later exploration.

## How it fits

Runecraft is the bottom row of Signals & Sorcery, next to [Orrery](https://github.com/shiehn/orrery-musical-time).
It depends on no other component. Everything else may depend on it. Summoner already does; the planned components will:

- [Summoner](https://github.com/shiehn/summoner-plugin-host) uses the contracts, the realtime helpers and the whole
  process-isolation part to run plugins in a helper process.
- [Leyline](https://github.com/shiehn/leyline-audio-graph) will use the arena and the handoffs to publish new graphs to
  the audio thread without locks.
- [Aethergate](https://github.com/shiehn/aethergate-audio-platform) will use the floating-point scopes and thread calls in
  its device callbacks.
- [Grimoire](https://github.com/shiehn/grimoire-daw-engine) will install the log and wire every component's records to
  it.

What Runecraft deliberately doesn't do:

- **No audio processing.** There is no DSP here, not even a gain.
- **No devices, files or projects.** Those live in the components above.
- **No async runtime.** Threads, rings and waits are explicit.
- **No competing with good crates.** Where an existing crate does the job (rtrb, basedrop, assert_no_alloc), a user
  can pick it instead; Runecraft's parts exist because the other components need them to fit together and to share one
  set of rules.

## The Signals & Sorcery components

Signals & Sorcery is an ecosystem of twelve Rust audio components ([signalsandsorcery.com](https://signalsandsorcery.com)). Each one is useful on its own, and together they
make a complete engine for audio applications and DAWs. Components meet at small published interfaces (traits, plain
data types, a wire protocol and documented file formats), never at each other's internals, so any one of them can be
replaced by another crate or by your own code.

| Component | Repository | Role | Status |
|---|---|---|---|
| [Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/) | [runecraft-audio-core](https://github.com/shiehn/runecraft-audio-core) | Shared contracts, realtime safety, process isolation and realtime-safe logging: the floor every other component stands on | In preparation |
| [Orrery](https://signalsandsorcery.com/components/orrery-musical-time/) | [orrery-musical-time](https://github.com/shiehn/orrery-musical-time) | Tempo and meter, transports, bar, beat and sample maths, timed MIDI | In preparation |
| [Summoner](https://signalsandsorcery.com/components/summoner-plugin-host/) | [summoner-plugin-host](https://github.com/shiehn/summoner-plugin-host) | Out-of-process VST3 and Audio Unit plugin hosting with crash isolation | In preparation |
| [Aethergate](https://signalsandsorcery.com/components/aethergate-audio-platform/) | [aethergate-audio-platform](https://github.com/shiehn/aethergate-audio-platform) | Audio devices (cpal, CoreAudio, a fake device for tests) and shared-memory meters | Planned |
| [Leyline](https://signalsandsorcery.com/components/leyline-audio-graph/) | [leyline-audio-graph](https://github.com/shiehn/leyline-audio-graph) | A realtime audio graph with delay compensation, and a compiler from an edit model to a graph | Planned |
| [Cantrips](https://signalsandsorcery.com/components/cantrips-audio-dsp/) | [cantrips-audio-dsp](https://github.com/shiehn/cantrips-audio-dsp) | Built-in mixer DSP: sampler, fader, pan, meters, compressor | Planned |
| [Scriptorium](https://signalsandsorcery.com/components/scriptorium-audio-media/) | [scriptorium-audio-media](https://github.com/shiehn/scriptorium-audio-media) | Decode and encode, a sample store, streaming voices, crash-safe recording | Planned |
| [Tapestry](https://signalsandsorcery.com/components/tapestry-session-model/) | [tapestry-session-model](https://github.com/shiehn/tapestry-session-model) | Tracks, clips, lanes and scenes; edits with undo; a crash-safe project store | Planned |
| [Procession](https://signalsandsorcery.com/components/procession-timeline-engine/) | [procession-timeline-engine](https://github.com/shiehn/procession-timeline-engine) | What plays in each block: regions, notes, automation, launches | Planned |
| [Grimoire](https://signalsandsorcery.com/components/grimoire-daw-engine/) | [grimoire-daw-engine](https://github.com/shiehn/grimoire-daw-engine) | The assembled engine and its headless JSON-RPC protocol | Planned |
| [Familiar](https://signalsandsorcery.com/components/familiar-plugin-sdk/) | [familiar-plugin-sdk](https://github.com/shiehn/familiar-plugin-sdk) | An SDK for plugins and panels that extend a Signals & Sorcery engine | Planned |
| [Glyphwork](https://signalsandsorcery.com/components/glyphwork-audio-ui/) | [glyphwork-audio-ui](https://github.com/shiehn/glyphwork-audio-ui) | Audio UI widgets: meters, knobs, faders, waveforms | Planned |

Dependencies point down, never up. A component may depend on components in the rows below it, never on one above
it, and most need far less than everything below them.

```text
Extend and display   Familiar, Glyphwork
The engine           Grimoire
Musical structure    Tapestry, Procession
Signal flow          Leyline
Sound and devices    Cantrips, Scriptorium, Aethergate, Summoner
The floor            Runecraft, Orrery
```

## Licence

MIT. See [LICENSE](LICENSE).

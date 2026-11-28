# The realtime rules, N1 to N12

The comments and messages in the Runecraft, Orrery and Summoner crates cite these rules by number ("N1", "the N3
owner"). Each rule is an invariant the code keeps, with a budget and a check that enforces it. A change that cannot
keep one is refused rather than negotiated.

| Rule | The invariant | How it is checked |
|---|---|---|
| **N1** | The audio callback never allocates, locks, blocks or makes a system call (a shared-memory doorbell excepted). | A counting allocator in debug and test builds aborts on an allocation inside a `RealtimeScope`; each realtime crate's `clippy.toml` bans the calls that allocate or lock; sanitizer runs. |
| **N2** | No third-party code, GUI or message thread in the realtime process. | Plugins run only in a separate child process (Summoner); the host links no UI framework; a link-map check. |
| **N3** | One owner per piece of state, and no shared mutable state across threads. | Each piece of state has one owning thread and is handed over, never shared; `#![forbid(unsafe_code)]` everywhere except the few FFI modules, each with a written SAFETY contract. |
| **N4** | Glitch-free playback. | Zero buffer underruns in a 30-minute stress run with bridged instruments and effects; the underrun count is part of the telemetry. |
| **N5** | Control-plane latency. | Control operations are answered in under 1 ms at p99 when idle, and under 20 ms at p99 while a child applies a large plugin state; a latency histogram in the telemetry. |
| **N6** | File and project operations are fast and never run on the audio or control thread. | Benchmarks with a regression gate. |
| **N7** | Durability: a `kill -9` at any instant leaves the previous saved state loadable. | Crash-injection tests at every commit step. |
| **N8** | Determinism: replaying the same input reproduces the same state and, with built-in processing only, the same audio. | Replay and double-render tests. |
| **N9** | Robustness at the boundaries: malformed wire input, corrupt files and hostile plugin states never crash the host. | Fuzz targets for the framers and decoders; panics caught at thread boundaries; the child process isolates plugin crashes. |
| **N10** | Dependency discipline: no async runtime, every dependency justified. | `cargo deny check` (licences, advisories, bans, sources) and a committed lockfile. |
| **N11** | Long-run stability: no leak, no underrun and no control stall over a 24-hour soak. | Soak runs with memory and latency curves. |
| **N12** | Design before code for the one-way doors (the realtime graph, the wire framing, the file formats, the shared-memory layouts, the child bridge). | A short written design, reviewed independently, before the first commit of each. |

Runecraft carries the tools for the first three: `runecraft-rt`'s allocation guard, wired arena, wait-free handoff and
one-word lock (N1), the process primitives Summoner isolates plugins with (N2), and the single-owner shapes of the
handoff (N3).

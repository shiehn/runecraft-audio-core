# runecraft-core

The part of Runecraft's realtime floor that needs no operating system: lock-free handovers between a control thread and the audio
callback, a lock of one atomic word, the marker of a thread running realtime code, and the scope that flushes denormals to zero.

It has no dependencies. On a desktop, use [`runecraft-rt`](../runecraft-rt/README.md), which re-exports all of it under the same
names and adds threads, locked memory, the clock and the allocation guard. Use this crate directly where those do not exist,
such as a browser's audio worklet.

# Changelog

Runecraft is pre-1.0: a minor release may change the public API. Each such change is listed here.

## 0.3.0

### Added

- Linux bodies (no public API change): `runecraft_rt::os::process_memory_of`, `available_memory` and
  `memory_pressure_level` read `/proc/<pid>/statm`, `/proc/meminfo` and the pressure-stall information
  (`/proc/pressure/memory`), each file read bounded and parsed strictly (they were None on Linux); the x86_64 FTZ/DAZ
  scope (`runecraft_rt::fpu`) covers x86_64 Linux as it does Windows; `runecraft-ipc`'s process queries and the
  entry-parent adoption rule have Linux bodies; `runecraft_rt::os::stack_bounds` reads a thread's stack on Linux
  (a checked `pthread_getattr_np`), so `wire_stack_top` and `stack_high_water` work there.
- Windows bodies of the floor (`runecraft-ipc`: the shared region, the doorbells, the control channel, the child in
  its job and the sandboxed child, the folder-relative file calls; `runecraft-rt`: the process error mode;
  `runecraft-log`: a log in an explicit folder). Windows-only items appear on Windows only.
- `runecraft_log::resolve_current` and `resolve_previous`: the file a log folder's `current` / `previous` names (a
  link on unix, a pointer file on Windows), read the same way on every OS.

### Fixed

- `runecraft-ipc`: the wired-range test expected a mapping of 5 OS pages; a mapping is rounded up to the bridge's
  16 KiB page, which differs on Linux (4 KiB pages). It now runs whole on Linux too (the wired read-back from
  `/proc/self/smaps`); on Windows the wired read-back is skipped (no body yet: a test asserts the gap) and the
  stack size allows the 64 KiB Windows keeps above the reservation's bottom. Test only.

## 0.2.0

### Changed (breaking)

- `runecraft_ipc::bridge::sync::Waited` is `#[non_exhaustive]` and gains `Failed(WaitError)`: a doorbell wait the OS
  refuses (an errno that is neither an interruption nor the timeout) says so, where it used to read as a wake.
  `WaitError` is `Copy` and allocation-free, as `WakeError`; the wake path (the callback's ring) is unchanged.

### Added

- `runecraft_ipc::bridge::HubSet` (`create`, `from_transferables`, `groups`, `doorbell`) and
  `Doorbell::receive_endpoint`: a child page's ring groups' FanOut doorbells as one set, for the Windows port
  (one section of registration masks). On unix it is no object: `create` returns none, each group's doorbell is
  today's FanOut doorbell and `receive_endpoint` is `FanOutEndpoint::from_transferables`, so behaviour and bytes are
  unchanged.
- `docs/realtime-rules.md`: the realtime rules N1 to N12 that the comments of Runecraft, Orrery and Summoner cite.
- A public-API drift test (`runecraft-contracts`' `tests/public_api.rs`): the crates' surfaces must equal their
  `api/` snapshots.

### Changed

- Documentation and test messages explain the design in words instead of citing internal design labels and
  documents. No public API change.

## 0.1.1

### Fixed

- `runecraft-ipc`: a test opened the default temp folder through a symbolic link (macOS's `/var`), which
  `open_dir_path_nofollow_any` refuses by contract; it now opens the folder's real path. Test only.

## 0.1.0

The first public release.

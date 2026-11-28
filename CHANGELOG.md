# Changelog

Runecraft is pre-1.0: a minor release may change the public API. Each such change is listed here.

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

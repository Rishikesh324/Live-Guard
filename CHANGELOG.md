# Changelog

## [2.0.0](docs/releases/2.0.0.md)

### Added

- Cross-function and cross-file traces for selected Python request flows, including callable objects, inherited methods and callbacks.
- Tracking of mutable aliases, container updates, closures, exception values and context-manager cleanup.
- Recognition of selected command-line, upload, retrieval, HTTP and database inputs.
- Per-observation checks for issue placement, source-to-sink evidence and previously matched endpoints.

### Changed

- Separate trusted instructions from ordinary model input. Use validation evidence only on the relevant path.
- Account for breaks, returns and cleanup before reporting repeated requests inside loops.
- Report partial analysis when bounded control-flow or object tracking runs out of capacity.

## 1.6.0

- Unified the editor and project scanning paths. Added project reports in SARIF alongside HTML and JSON.
- Added credential and token-limit fix previews, report privacy checks and desktop verification.

See the [benchmark history](docs/benchmarks.md) for individual development checkpoints and measured limitations.

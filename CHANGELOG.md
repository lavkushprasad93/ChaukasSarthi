# Changelog

## Unreleased

### Added
- M3: Sigma-subset evaluator, rule loader, detection engine, the first five rules and `make detect`.
- M2: pinned dataset manifest, full dataset download (`make data`), labels CSV and evaluation
  protocol.
- Readers for rendered event XML (Splunk attack_data) and the nested Winlogbeat JSON layout.
- M1: Event, Alert and Incident schemas, EVTX and JSON-lines readers, normalisation, and a
  checksum-verified sample downloader (`make samples`).
- M0: repository scaffold, Makefile, CI workflow, documentation skeleton and smoke tests.

### Changed
- EVTX files are parsed with `evtx` instead of `python-evtx`.
- `raw_ref` can carry the path relative to the dataset folder, because datasets reuse file names.

### Fixed
- EVTX logs copied from a running system lost events, because their header undercounts the chunks.

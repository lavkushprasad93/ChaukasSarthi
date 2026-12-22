# Changelog

## Unreleased

### Added
- M11: a demo video of the dashboard and the lab (`docs/demo.mp4`), and the lab in the README.
- M10: a live lab with Windows, Sysmon, a Wazuh manager and Atomic Red Team tests ([docs/LAB.md](docs/LAB.md)),
  a reader for Windows events stored by Wazuh, its events in `data/lab` and `make lab`.
- M9: an API (`make api`) and a dashboard (`make ui`) with the incident queue, a chart of each incident by
  tactic and time, the alert list and an ATT&CK heatmap.
- M8: incident summaries by a local language model, a verifier that checks them against the incident, a
  template as fallback, `make summaries` and `reports/summaries.md`.
- The threat model, mainly about log text that tries to steer the language model.
- M7: incidents with a timeline, the APT29 campaign recordings, and `reports/incidents.md`.
- M6: gradient boosting model (`make train`), explanations for single alerts, and the comparison with
  the baselines in `make eval`, including one that only knows how often each rule was right.
- M5: alert features, severity and heuristic baselines, ranking metrics and `make eval`.
- Ten broad, low-severity rules, so that the benign logs raise alerts to prioritise.
- `make detect` also stores the events that alerts cite and the programs started in each log.
- M4: 27 more detection rules, Sigma correlation rules for brute force, the ATT&CK coverage matrix
  (`make coverage`) and a full rules catalog.
- Development and test splits in `labels.csv`, and the labelling rule as code.
- M3: Sigma-subset evaluator, rule loader, detection engine, the first five rules and `make detect`.
- M2: pinned dataset manifest, full dataset download (`make data`), labels CSV and evaluation
  protocol.
- Readers for rendered event XML (Splunk attack_data) and the nested Winlogbeat JSON layout.
- M1: Event, Alert and Incident schemas, EVTX and JSON-lines readers, normalisation, and a
  checksum-verified sample downloader (`make samples`).
- M0: repository scaffold, Makefile, CI workflow, documentation skeleton and smoke tests.

### Changed
- "User Account Created With Net.exe" also matches `/add` before the account name, as found in the
  lab. All results were measured again, and three summaries of the manual review were read again.
- The project is called Chaukas Sarthi (चौकस सारथी) instead of SOC Copilot. The package is
  `chaukas_sarthi`, and the settings start with `CHAUKAS_`.
- Alerts are ranked by severity first, and the model no longer sees how busy a computer is. The earlier
  model had learned that from recordings of single techniques, and it misjudged the APT29 campaign.
- `make train` runs its repeats in parallel.
- Repeated matches of a rule by the same program on one computer are merged for an hour.
- `make detect` prints counts for the development split only.
- The LSASS access rule excludes the Malicious Software Removal Tool and Sysmon.
- EVTX files are parsed with `evtx` instead of `python-evtx`.
- `raw_ref` can carry the path relative to the dataset folder, because datasets reuse file names.

### Fixed
- Events stored by Wazuh: doubled backslashes, escaped quotes and XML entities are undone.
- Times of JSON logs whose local time is marked as UTC, or only has the time of collection. All
  results were measured again.
- JSON logs are no longer read into memory as a whole.
- EVTX logs copied from a running system lost events, because their header undercounts the chunks.

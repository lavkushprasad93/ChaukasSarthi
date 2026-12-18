# Architecture

Data flow. Each stage is filled in as its milestone lands; M1 and M2 are done.

| Stage | Package | Milestone |
|---|---|---|
| Ingest and normalise | `soc_copilot.ingest` | M1 |
| Detection engine | `soc_copilot.detect`, `soc_copilot/rules/sigma` | M3-M4 |
| Features | `soc_copilot.features` | M5 |
| Evaluation harness | `soc_copilot.eval` | M5 |
| ML triage | `soc_copilot.triage` | M5-M6 |
| Correlation | `soc_copilot.correlate` | M7 |
| LLM summary and verifier | `soc_copilot.llm` | M8 |
| API and dashboard | `soc_copilot.api`, `ui/` | M9 |

## Ingest

`ingest_file(path)` returns the normalised events and a list of errors. Every source record ends up
in one of the two, so a damaged record is visible instead of silently missing.

1. A reader (`evtx.py`, `json_logs.py` or `xml_logs.py`) yields raw records with their original field names.
2. `normalise.py` maps them to `Event`, including fields whose meaning depends on the event ID.

Each event keeps its original data in `fields` and a unique `raw_ref` (`file#record`) that later
stages cite as evidence. `timestamp_source` says whether the UTC time was recorded, inferred or
only assumed.

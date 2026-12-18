# Architecture

Planned data flow. Each stage is filled in as its milestone lands.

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

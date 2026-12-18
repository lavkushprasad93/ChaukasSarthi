# SOC Copilot

An offline-first pipeline that triages Windows security alerts. It detects attack behaviour in
recorded logs with Sigma-style rules, maps it to MITRE ATT&CK, ranks the alerts with a trained
model, groups them into incidents, and explains each incident with a summary checked against the
evidence.

**Status:** M1 (log ingestion). EVTX and JSON logs are parsed into one event schema. No detection,
model or API code exists yet.

## Setup

Requires [uv](https://docs.astral.sh/uv/) and GNU Make.

```
make setup
make samples   # downloads three small public logs used by the tests
make lint
make test
```

On Windows: `winget install astral-sh.uv ezwinports.make`, then open a new terminal.

## Data sources

Logs are downloaded at pinned commits and checked against SHA-256 sums. They are not redistributed
here.

- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0)
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT)

## Results

TODO. Every number here will come from `make eval` output saved in `reports/`.

## Limitations

- Labels come from lab and simulated datasets, so results will not equal production performance.
- Benign data is limited, which makes false-positive figures approximate.
- Detection rules produce false positives in real environments. Each rule will document its own.
- The model may not beat a strong heuristic. The comparison will be reported either way.
- LLM summaries can be wrong, so each one is verified and falls back to a template if it fails.

## Documentation

- [Project spec](docs/SPEC.md)
- [Decisions](docs/DECISIONS.md)
- [Architecture](docs/ARCHITECTURE.md)

## License

[MIT](LICENSE)

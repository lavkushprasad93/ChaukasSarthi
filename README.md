# SOC Copilot

An offline-first pipeline that triages Windows security alerts. It detects attack behaviour in
recorded logs with Sigma-style rules, maps it to MITRE ATT&CK, ranks the alerts with a trained
model, groups them into incidents, and explains each incident with a summary checked against the
evidence.

**Status:** M0 (repository scaffold). No detection, model or API code exists yet.

## Setup

Requires [uv](https://docs.astral.sh/uv/) and GNU Make.

```
make setup
make lint
make test
```

On Windows: `winget install astral-sh.uv ezwinports.make`, then open a new terminal.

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

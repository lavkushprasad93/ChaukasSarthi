# SOC Copilot

An offline-first pipeline that triages Windows security alerts. It detects attack behaviour in
recorded logs with Sigma-style rules, maps it to MITRE ATT&CK, ranks the alerts with a trained
model, groups them into incidents, and explains each incident with a summary checked against the
evidence.

**Status:** M4 (detection rules). Labelled attack and benign logs are downloaded by script, parsed
into one event schema and checked against 32 Sigma rules for 20 ATT&CK techniques. No model, summary
or API code exists yet.

![ATT&CK coverage matrix](docs/coverage_matrix.svg)

## Setup

Requires [uv](https://docs.astral.sh/uv/) and GNU Make.

```
make setup
make samples   # downloads three small public logs used by the tests
make lint
make test
```

`make data` downloads the full datasets (about 300 MB, about 4 GB unpacked). `make detect` then runs
every rule over them and writes `data/processed/alerts.jsonl`. `make coverage` redraws the matrix above.

On Windows: `winget install astral-sh.uv ezwinports.make`, then open a new terminal.

## Data sources

Logs are downloaded at pinned commits and checked against SHA-256 sums. They are not redistributed
here.

- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0)
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT)
- [Splunk attack_data](https://github.com/splunk/attack_data) (Apache-2.0)
- [Nextron evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (Apache-2.0), benign logs

The logs contain the text of real attack commands, so antivirus software may flag some of them.

## Results

TODO. Every number here will come from `make eval` output saved in `reports/`.

## Limitations

- Labels come from lab and simulated datasets, so results will not equal production performance.
- Benign data is limited, which makes false-positive figures approximate.
- Detection rules produce false positives in real environments. The
  [rules catalog](docs/RULES_CATALOG.md) lists the expected ones for each rule.
- The model may not beat a strong heuristic. The comparison will be reported either way.
- LLM summaries can be wrong, so each one is verified and falls back to a template if it fails.

## Documentation

- [Project spec](docs/SPEC.md)
- [Decisions](docs/DECISIONS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Rules catalog](docs/RULES_CATALOG.md)
- [Evaluation protocol](docs/EVAL_PROTOCOL.md)

## License

[MIT](LICENSE)

# SOC Copilot

An offline-first pipeline that triages Windows security alerts. It detects attack behaviour in
recorded logs with Sigma-style rules, maps it to MITRE ATT&CK, ranks the alerts with a trained
model, groups them into incidents, and explains each incident with a summary checked against the
evidence.

**Status:** M6 (ranking model). Labelled attack and benign logs are downloaded by script, parsed into
one event schema and checked against 42 Sigma rules for 23 ATT&CK techniques. A trained model ranks
the alerts and is compared with simple baselines. Incidents, summaries and the API do not exist yet.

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
every rule over them and writes `data/processed/alerts.jsonl`. `make train` fits the model on those
alerts. `make coverage` redraws the matrix above.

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

Measured on the held-out test split: 594 alerts, of which 121 are true positives. Each threshold is
set on the development split to keep 95% of the true positives.

| Ranking | PR-AUC | Recall | Alerts hidden |
|---|---|---|---|
| No ranking | 0.20 | 100% | 0% |
| Severity | 0.35 | 100% | 0% |
| Heuristic | 0.21 | 83% | 8% |
| Rule history | 0.42 | 99% | 43% |
| Model | 0.62 | 97% | 53% |

The model ranks alerts better than severity: the PR-AUC gain is 0.27, with a 95% interval from 0.10
to 0.42. It hides 313 of 473 false positives and 4 of 121 true positives.

Read the 53% with care:

- **A lookup table gets most of the way.** "Rule history" only uses how often each rule was right on
  the development split, and it hides 43%. The model's advantage is mostly in ordering the alerts. This
  baseline was added after the model's test result was known.
- **Much of it is easy noise.** Ten broad, low-severity rules were added on purpose to create a
  realistic queue. Without them the model hides 35% and keeps 86% of the true positives, which misses
  the 95% target.
- **The intervals are wide.** The 53% has an interval from 19% to 74%, and the test split has benign
  logs from only two machines.

[reports/evaluation.md](reports/evaluation.md) has all intervals, other views and breakdowns.
`make eval` runs detection and training again and regenerates it in about three minutes. The
[evaluation protocol](docs/EVAL_PROTOCOL.md) explains the labels and their limits.

## Limitations

- Labels come from lab and simulated datasets, so results will not equal production performance.
- Benign data is limited, which makes false-positive figures approximate.
- Detection rules produce false positives in real environments. The
  [rules catalog](docs/RULES_CATALOG.md) lists the expected ones for each rule.
- The model relies most on which rule fired, so a new rule needs labelled alerts and retraining.
- LLM summaries can be wrong, so each one is verified and falls back to a template if it fails.

## Documentation

- [Project spec](docs/SPEC.md)
- [Decisions](docs/DECISIONS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Rules catalog](docs/RULES_CATALOG.md)
- [Evaluation protocol](docs/EVAL_PROTOCOL.md)

## License

[MIT](LICENSE)

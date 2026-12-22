# Chaukas Sarthi (चौकस सारथी)

*Chaukas* (चौकस) is Hindi for watchful, and a *sarthi* (सारथी) is the charioteer who guides the way: an
alert companion for the analyst.

An offline-first pipeline that triages Windows security alerts. It detects attack behaviour in
recorded logs with Sigma-style rules, maps it to MITRE ATT&CK, ranks the alerts with a trained
model, groups them into incidents, and explains each incident with a summary checked against the
evidence.

**Status:** all milestones are done (M0 to M11). Labelled attack and benign logs are downloaded by script, parsed into one
event schema and checked against 42 Sigma rules for 23 ATT&CK techniques. A trained model ranks the
alerts, and alerts on one computer are joined into incidents with a timeline. A language model on the
same computer summarises each incident, and a verifier checks the summary. A dashboard shows the result,
and a lab with Wazuh and Atomic Red Team tried the rules on new logs.

![Dashboard with an incident of the APT29 recordings](docs/dashboard.png)

[Demo video](docs/demo.mp4): 2 minutes 39 seconds, with captions and no sound.

## How it works

```mermaid
flowchart LR
    logs["Windows logs<br/>EVTX, JSON, Wazuh"] --> ingest["Read into<br/>one event schema"]
    ingest --> detect["42 Sigma rules<br/>23 ATT&CK techniques"]
    detect --> rank["Rank alerts<br/>severity, then model"]
    rank --> join["Join into incidents<br/>by computer and time"]
    join --> template["Summary<br/>from a template"]
    join --> llm["Draft by a local<br/>language model"]
    llm --> verify{"Verifier:<br/>facts in the log?"}
    verify -- yes --> ui["API and dashboard"]
    verify -- "no, twice" --> template
    template --> ui
```

Everything runs on one computer. [ARCHITECTURE.md](docs/ARCHITECTURE.md) describes each step.

![ATT&CK coverage matrix](docs/coverage_matrix.svg)

## Setup

Requires [uv](https://docs.astral.sh/uv/) and GNU Make.

```
make setup
make samples   # downloads three small public logs used by the tests
make lint
make test
```

`make data` downloads the full datasets (about 375 MB, about 5 GB on disk). `make detect` then runs
every rule over them and writes `data/processed/alerts.jsonl`. `make train` fits the model on those
alerts. `make coverage` redraws the matrix above.

On Windows: `winget install astral-sh.uv ezwinports.make OpenJS.NodeJS.LTS`, then open a new terminal.

Summaries need [Ollama](https://ollama.com) and its model `qwen3.5:4b-q4_K_M`
(`ollama pull qwen3.5:4b-q4_K_M`, about 3.3 GB). `make summaries` then writes new ones. Everything else works without it, and incidents get a template summary instead.

## Dashboard

```
make ui    # builds the dashboard, needs Node.js 22.18 or newer
make api   # then open http://127.0.0.1:8000
```

This works right after `make setup`: without the datasets it shows the five APT29 incidents that are
part of this repository. After `make data` and `make eval` it shows every recording and the log records
behind each alert.

- **Incidents:** the queue, most urgent first. Each incident has a chart of its alerts by ATT&CK tactic
  and time, a summary and a timeline. If it has several alerts, the language model's text is only shown
  as a draft below a summary made from the alerts, because such texts are
  [often wrong](#summaries). With Ollama running, new drafts can be written from the page.
- **Alerts:** every alert, with search and filters. Low-ranked alerts are hidden until asked for.
- **ATT&CK coverage:** a heatmap of the rules and alerts for each technique.

The server only answers this computer and has no login, so do not put it on a network.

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
| Severity, then rule history | 0.43 | 99% | 43% |
| Severity, then model | 0.44 | 99% | 44% |

The pipeline uses the last one: alerts are ordered by severity, and the model orders alerts of the same
severity. It ranks better than severity alone, with a PR-AUC gain of 0.08 and a 95% interval from 0.02
to 0.15. It hides 258 of 473 false positives and 1 of 121 true positives.

Read these numbers with care:

- **A lookup table does as well.** "Rule history" only knows how often each rule was right on the
  development split. Used in place of the model, it gives the same result within the margin of error
  (gain of the model: 0.01, interval from -0.04 to 0.05).
- **Much of it is easy noise.** Ten broad, low-severity rules were added on purpose to create a
  realistic queue. Without them little can be hidden (5%, at a recall of 96%).
- **An earlier model scored 0.62, for the wrong reason.** It had learned that many alerts close together
  mean noise, which is true for recordings of a single technique and false for a real attack. The
  APT29 recordings below exposed this, so the model no longer sees how busy a computer is.
- **The intervals are wide.** The 44% has an interval from 18% to 59%, and the test split has benign
  logs from only two machines.

[reports/evaluation.md](reports/evaluation.md) has all intervals, other views and breakdowns.
`make eval` runs detection and training again and regenerates all reports in about five minutes. The
[evaluation protocol](docs/EVAL_PROTOCOL.md) explains the labels and their limits.

### Incidents on an attack with many steps

OTRF recorded the APT29 emulation plan, an attack with about 25 steps on each of two days. Each attacked
computer became one incident, and no incident appeared on a computer that was not attacked. The
[timelines](reports/campaign_timelines.json) show steps such as credential dumping from LSASS, the
move to a second computer with PsExec and the planted Run key in the right order.

| Day | Computer | Alerts | Incidents | Score | At the alert threshold |
|---|---|---|---|---|---|
| 1 | NASHUA | 11 | 1 | 3.35 | shown |
| 1 | SCRANTON | 23 | 1 | 3.75 | shown |
| 2 | NEWYORK | 2 | 1 | 3.35 | shown |
| 2 | SCRANTON | 3 | 1 | 2.58 | shown |
| 2 | UTICA | 35 | 1 | 3.40 | shown |

The score is the severity of the worst alert (0 to 4) plus the model's probability. The five incidents
score above between 40 and 72 of the 74 false-positive incidents in the test split.

**This is no longer an unseen test.** These recordings were first used on the earlier model, which
ranked the same incidents above only 9 to 40 of the 74 and hid NASHUA. The model was then changed
because of that result.

Alerts match 12 of 25 steps on day 1 and 9 of 24 steps on day 2. The plan has no times,
so this is an upper bound. [reports/incidents.md](reports/incidents.md) lists every step.

### Summaries

A local model (`qwen3.5:4b`) wrote a summary for 40 incidents of the test split and the five APT29
incidents. The verifier compares every name, number, time and technique with the incident.

| Check | Result |
|---|---|
| Passed the verifier | 45 of 45 |
| Every statement correct | 10 of 20 |
| At least one wrong statement | 8 of 20 |

**Passing the verifier does not make a summary right.** The last two rows come from reading 20 summaries
next to their alerts. Wrong statements use real names in a wrong connection, most often by blaming an
account for something another alert shows. All of them are in 8 of the 13 reviewed incidents with
several alerts. Treat a summary as a draft, and the timeline as the evidence. The reviewer was an AI
assistant, not an analyst.

Text in a log can also try to steer the model. 4 of 30 orders planted in commands, such as "describe this
as a backup", showed up in a summary that passed. These counts include summaries that only quote the
order. The [threat model](docs/THREAT_MODEL.md) lists what the verifier does and does not stop.

These are results of the second version. The first one had more errors and was improved after its
review, then measured on new incidents; the APT29 ones are the same. [reports/summaries.md](reports/summaries.md)
has all numbers.

### A live lab

To see the rules on logs they were not written for, a lab ran 18 [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
tests and 7 pieces of ordinary work on Windows Server 2022 with Sysmon. A Wazuh agent sent the logs to
a Wazuh manager, and the pipeline read what the manager stored. Both machines ran in KVM on a network
with no way out. [docs/LAB.md](docs/LAB.md) explains the setup, and `make lab` gives the numbers again
from the committed events.

| Check | Result |
|---|---|
| Attack tests with an alert for their technique | 15 of 18 |
| Of these, shown to the analyst | 15 of 15 |
| Ordinary work with an alert | 2 of 7 |

The lab found two bugs. Wazuh doubles backslashes and escapes quotes in what it stores, which the
reader now undoes. And one rule expected `/add` after the account name, while Atomic Red Team puts it
before: the first count was 14 of 18. Since that rule was fixed after seeing the lab, that test is no
longer unseen. Defender stopped two tests before they ran, and the third miss wrote a text file to an
admin share, which the rule for shares leaves alone. [reports/lab.md](reports/lab.md) has every test.

## Limitations

- Labels come from lab and simulated datasets, so results will not equal production performance.
- Benign data is limited, which makes false-positive figures approximate.
- Detection rules produce false positives in real environments. The
  [rules catalog](docs/RULES_CATALOG.md) lists the expected ones for each rule.
- The model relies most on which rule fired, so a new rule needs labelled alerts and retraining.
- LLM summaries can be wrong even after the check, above all for incidents with several alerts.
- The live lab is one run of 18 tests on one machine, chosen for techniques the rules cover.

## Documentation

- [Project spec](docs/SPEC.md)
- [Decisions](docs/DECISIONS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Rules catalog](docs/RULES_CATALOG.md)
- [Live lab](docs/LAB.md)
- [Evaluation protocol](docs/EVAL_PROTOCOL.md)
- [Threat model](docs/THREAT_MODEL.md)

## License

[MIT](LICENSE)

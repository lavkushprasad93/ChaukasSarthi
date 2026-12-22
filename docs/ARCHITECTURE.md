# Architecture

Data flow. Each stage is filled in as its milestone lands; all are done.

| Stage | Package | Milestone |
|---|---|---|
| Ingest and normalise | `chaukas_sarthi.ingest` | M1 |
| Detection engine | `chaukas_sarthi.detect`, `chaukas_sarthi/rules/sigma` | M3-M4 |
| Features | `chaukas_sarthi.features` | M5 |
| Evaluation harness | `chaukas_sarthi.eval` | M5 |
| Baselines and ML triage | `chaukas_sarthi.triage` | M5-M6 |
| Correlation | `chaukas_sarthi.correlate` | M7 |
| LLM summary and verifier | `chaukas_sarthi.llm` | M8 |
| API and dashboard | `chaukas_sarthi.api`, `ui/` | M9 |
| Live lab | `lab/`, `chaukas_sarthi.eval.run_lab` | M10 |

## Ingest

`ingest_file(path)` returns the normalised events and a list of errors. Every source record ends up
in one of the two, so a damaged record is visible instead of silently missing.

1. A reader (`evtx.py`, `json_logs.py` or `xml_logs.py`) yields raw records with their original field names.
2. `normalise.py` maps them to `Event`, including fields whose meaning depends on the event ID.

Each event keeps its original data in `fields` and a unique `raw_ref` (`file#record`) that later
stages cite as evidence. `timestamp_source` says whether the UTC time was recorded, inferred or
only assumed.

Use `read_events` to stream large files.

## Detect

1. `sigma_loader.py` validates each rule file, including its ATT&CK tags.
2. `sigma_eval.py` compiles the rule's log source and detection sections into functions. Its module
   docstring lists the supported Sigma subset. Anything else is rejected at load time.
3. `engine.py` runs the compiled rules over the events of one log and emits an `Alert` for each match.
   Repeats by the same program on the same computer are merged for an hour. Alert IDs are derived
   from the rule and evidence, so repeated runs give identical output.
4. `sigma_correlation.py` finds bursts of events, and a burst followed by another event. A
   correlation rule shares a file with the base rules it counts; base rules raise no alerts. The
   engine keeps only matching events, sorts them by time and evaluates correlations at the end of
   the log.

Rules use Sigma field names. `sigma_eval.py` maps those whose names differ between log sources, so one
process rule covers both Sysmon 1 and Security 4688.

## Evaluate

`make detect` stores the alerts, the events they cite and the programs started in each log under
`data/processed`. `make eval` runs it and then:

1. `eval/dataset.py` joins alerts with their labels and builds features (`features/build.py`).
2. `triage/train.py` (`make train`) fits the model on the `dev` split and saves it to
   `data/processed/model.joblib`. `triage/predict.py` loads it and scores alerts.
3. `triage/baseline.py` scores alerts without a model.
4. `eval/run_eval.py` picks thresholds on the `dev` split, measures on the `test` split and writes
   `reports/metrics.json` and `reports/evaluation.md`.

Use `python -m chaukas_sarthi.eval.run_eval --dev` while developing. It never touches the `test` split.

`triage/explain.py` lists the features that moved one alert's score the most.

## Correlate

`correlate/incidents.py` turns scored alerts into `Incident` objects: one host, no gap over an hour,
with a timeline that cites the evidence of every alert. `eval/run_incidents.py` (part of `make eval`)
builds them for every recording, writes `data/processed/incidents.jsonl` and measures them.

## Summarise

`summarise(incident, provider)` in `llm/summarise.py` always returns a summary:

1. `prepare` picks the most urgent alerts (at most 12), removes invisible characters and gives each
   alert a short ID such as `E1`.
2. `llm/provider.py` sends them to a model on this computer through Ollama. The answer has to fit a JSON
   schema that lists the allowed IDs, times, techniques and actions.
3. `llm/verify.py` compares every name, number, path and address in the text with the incident.
4. A rejected answer goes back once with the reasons. After that, or without a model, the summary is a
   template filled with the incident's own fields.

`CHAUKAS_LLM=off` turns the model off, and `CHAUKAS_LLM_MODEL` picks another one. [THREAT_MODEL.md](THREAT_MODEL.md)
covers log text that tries to steer the model.

## Serve

`api/main.py` builds one FastAPI application that serves the API under `/api` and the built dashboard
from `ui/dist`. It only reads files that `make eval` wrote.

1. `api/store.py` loads `data/processed/incidents.jsonl` into memory. If it is missing, it loads the
   campaign incidents in `reports/` instead.
2. `api/routes.py` answers with the models in `api/models.py`. `/openapi.json` describes every route.
3. `POST /api/incidents/{id}/draft` runs `summarise` for one incident. The result is kept until the
   server stops and never written to disk.

The dashboard (`ui/src`) is React with Tailwind. `api.ts` repeats the models in TypeScript, and a test
compares the field names. Logic without a browser is in `logic.ts`, tested by Node's own test runner. For
work on the dashboard, run `make api` and, in `ui/`, `npm run dev`.

# Chaukas Sarthi: Project Spec and Claude Code Handoff

> Put this file in the repo root. Copy section 0 into `CLAUDE.md`. Then give Claude Code the kickoff prompt from section 13.

---

## 0. CLAUDE.md block (copy this into the repo as CLAUDE.md)

```
# Chaukas Sarthi
An offline-first SOC alert triage pipeline: log ingestion -> Sigma-style detection ->
MITRE ATT&CK tagging -> ML alert prioritisation -> incident correlation -> grounded
LLM incident summaries -> FastAPI + dashboard. Built as a portfolio project by a student
targeting SOC Analyst / security+AI internships. Every claim must be measurable.

## Rules for Claude Code
- Python 3.11+, type hints everywhere, pydantic v2 models, ruff + pytest. No notebooks in core code.
- Work milestone by milestone (see docs/SPEC.md section 10). Do not start the next milestone
  until the current one's acceptance criteria pass. Commit small, with clear messages.
- Write tests first for detection rules and the evaluator. Every Sigma rule needs >=1 positive
  and >=1 negative test event.
- Ask before adding any new dependency. Prefer the standard library / already-listed deps.
- Never fabricate results. All numbers in README must come from `make eval` output saved in
  `reports/`. If a metric is unknown, leave it as TODO.
- Defensive-security only. Never write or run real malware. Use only public datasets and
  sample logs. Do not scrape or ingest any personal data.
- Never commit secrets, API keys or large datasets (datasets are downloaded by script into
  data/raw, which is gitignored).
- LLM output must be grounded: JSON schema, evidence IDs, and a verifier step (section 8).
- After each milestone, update README, CHANGELOG and docs/DECISIONS.md.

## Commands (keep these working)
make setup | make data | make test | make lint | make detect | make train | make eval | make api | make ui
```

---

## 1. Goal and positioning

**One-line pitch:** an alert-triage copilot that reduces analyst workload by detecting attack behaviour in Windows logs, mapping it to MITRE ATT&CK, ranking alerts with a trained model, grouping them into incidents, and explaining each incident with a grounded, verifiable summary.

**What this proves to a recruiter:**
- Detection engineering: custom Sigma-style rules with ATT&CK mapping and tests.
- Log analysis: Windows Security and Sysmon event understanding.
- ML applied to security: measurable false-positive reduction.
- Incident response thinking: correlation, timeline, kill-chain.
- Responsible LLM use: grounding and verification, not a hallucinating chatbot.

**Non-goals (do not build):** a full SIEM, real-time agent/endpoint software, malware, exploit code, a general chatbot.

## 2. Key design decision: offline-first, Wazuh optional

The core runs on **recorded logs** (EVTX/JSON), not a live SIEM. Reasons: it is reproducible, runs on a low-RAM laptop, is testable in CI, and Claude Code cannot run VMs. A live Wazuh/ELK lab is an **optional Milestone 9** that feeds the same pipeline.

## 3. Architecture

```
 raw logs (EVTX / JSON / Sysmon)
        |
 [1 Ingest + Normalise]  -> common event schema (ECS-like), parquet/SQLite
        |
 [2 Detection engine]    -> Sigma-subset evaluator + own rules -> Alerts (+ATT&CK tags)
        |
 [3 Enrichment/Features] -> per-alert features (rarity, lineage, host context, counts)
        |
 [4 ML triage]           -> priority score + true-positive probability
        |
 [5 Correlation]         -> incidents (host/user/time window, kill-chain order)
        |
 [6 LLM summariser]      -> grounded incident summary (JSON) + verifier
        |
 [7 API (FastAPI)] -> [8 Dashboard] ; [9 Eval harness writes reports/]
```

## 4. Tech stack

| Layer | Choice | Notes |
|---|---|---|
| Language | Python 3.11+ | uv or poetry for env |
| Models/validation | pydantic v2 | all schemas |
| EVTX parsing | `python-evtx` (or convert with Chainsaw/Hayabusa to JSON) | verify install works on Windows |
| Storage | SQLite + parquet (DuckDB optional) | no server needed |
| Rules | Sigma YAML subset, own evaluator | cross-check with Chainsaw if available |
| ML | scikit-learn + LightGBM (or sklearn GradientBoosting) | plus a heuristic baseline |
| LLM | pluggable provider interface: local Ollama or a cloud API | must work with LLM disabled |
| API | FastAPI + uvicorn | |
| UI | React + Vite + Tailwind (he knows React) **or** Streamlit for speed | pick in M7 |
| Tests/quality | pytest, ruff, mypy (optional), pre-commit | |
| Packaging | Docker Compose for api+ui (optional) | |

Claude Code must check current package versions and that tools actually install on the user's OS before relying on them.

## 5. Repository layout

```
chaukas-sarthi/
  CLAUDE.md  README.md  CHANGELOG.md  Makefile  pyproject.toml  .gitignore
  docs/ SPEC.md  DECISIONS.md  ARCHITECTURE.md  RULES_CATALOG.md  EVAL_PROTOCOL.md  THREAT_MODEL.md
  data/ raw/ (gitignored)  processed/ (gitignored)  samples/ (tiny, committed)
  scripts/ download_datasets.py  build_labels.py
  src/chaukas_sarthi/
    schema.py            # Event, Alert, Incident pydantic models
    ingest/ evtx.py json_logs.py normalise.py
    detect/ sigma_loader.py sigma_eval.py engine.py
    rules/ sigma/*.yml   # our own rules
    features/ build.py
    triage/ baseline.py train.py predict.py explain.py
    correlate/ incidents.py killchain.py
    llm/ provider.py summarise.py verify.py prompts/
    api/ main.py routes.py
    eval/ metrics.py run_eval.py
  ui/                    # dashboard
  tests/ test_rules/ test_ingest/ test_triage/ test_verify/
  reports/               # eval outputs committed (small), referenced by README
  notebooks/             # exploration only, not required to run
```

## 6. Data

Use only public, labelled-by-source data. Claude Code writes `scripts/download_datasets.py` with pinned URLs/commits and a checksum manifest.

| Dataset | Use |
|---|---|
| EVTX-ATTACK-SAMPLES (sbousseaden, GitHub) | Windows EVTX samples named by ATT&CK technique. Primary positive set and ground-truth source |
| OTRF Security-Datasets (Mordor) | Sysmon/Security logs of simulated attacks, with technique metadata |
| Splunk attack_data (GitHub) | Attack logs mapped to ATT&CK, more variety |
| Benign baseline | Benign segments from the above datasets, plus logs the user generates from a clean Windows/Linux VM doing normal activity (browsing, Office, updates). Document the limitation |
| CIC-IDS2017 (optional) | Network-flow side-track. Only if time permits |

**Labelling rule:** an alert is "true positive" if it fires on an event/file whose source label says that technique was executed; otherwise "false positive". Document this protocol in `docs/EVAL_PROTOCOL.md` and be honest about its limits (synthetic labels, lab data, not production).

**Leakage rule:** split train/test **by campaign/source file group**, never randomly by event.

## 7. Detection engine

**7.1 Event schema.** Normalise to fields such as: `timestamp, host, user, event_id, channel, provider, process_image, process_commandline, parent_image, parent_commandline, target_filename, registry_key, src_ip, dst_ip, dst_port, logon_type, hashes, raw_ref`. Keep a pointer (`raw_ref`) to the original record for evidence.

**7.2 Sigma subset evaluator.** Support: `logsource` filtering, `selection`/`filter` blocks, modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `base64offset` (optional), list-of-values OR, and `condition` with `and/or/not/1 of/all of`. Write it from scratch with tests (it is itself a resume point). Add a field-mapping layer from Sigma field names (e.g. `Image`, `CommandLine`) to the normalised schema. Optionally cross-validate against Chainsaw output on the same EVTX and report agreement.

**7.3 Own rules: target 15, each with ATT&CK ID, severity, false-positive notes, test events.**

| # | Behaviour | ATT&CK |
|---|---|---|
| 1 | Encoded/obfuscated PowerShell (`-enc`, `FromBase64String`) | T1059.001 |
| 2 | LSASS memory access / credential dumping tools | T1003.001 |
| 3 | Scheduled task creation for persistence | T1053.005 |
| 4 | Run/RunOnce registry key persistence | T1547.001 |
| 5 | Security log cleared (event 1102 / 104) | T1070.001 |
| 6 | New local user / added to Administrators | T1136.001 / T1098 |
| 7 | rundll32 / regsvr32 / mshta proxy execution | T1218.x |
| 8 | Shadow copy deletion (vssadmin/wmic) | T1490 |
| 9 | certutil / bitsadmin download cradle | T1105 |
| 10 | Windows Defender disabled / tampered | T1562.001 |
| 11 | Brute force: burst of 4625 then 4624 | T1110 |
| 12 | WMI remote process creation | T1047 |
| 13 | SMB admin share / PsExec-style service install | T1021.002 / T1569.002 |
| 14 | Office app spawning shell (Word -> cmd/powershell) | T1204.002 / T1059 |
| 15 | Suspicious parent-child (e.g. wmiprvse, services -> cmd) | T1055 / T1059 |

Document every rule in `docs/RULES_CATALOG.md` with logic, ATT&CK link, expected false positives and coverage. Produce an **ATT&CK coverage matrix** (tactics x techniques) as an output image or table.

## 8. ML triage

**Problem:** given an alert, predict P(true attack activity) and produce a priority score.

**Features (examples):** rule severity, ATT&CK tactic, rule ID, process image rarity (frequency across hosts), parent-child pair rarity, command-line length/entropy, count of alerts on same host in +-N minutes, distinct tactics on that host, time-of-day, user type (system vs interactive), whether the same technique fired many times (noise indicator).

**Models:**
1. Baseline A: severity-only ordering.
2. Baseline B: simple heuristic score.
3. Main: gradient boosting classifier with calibrated probabilities.

**Evaluation (all saved in `reports/`):** PR-AUC, precision/recall/F1 at the chosen threshold, false-positive rate, **alert volume reduction at fixed recall (e.g. 95%)**, top-k precision (how many true incidents in the top 10 alerts), confusion matrix, per-technique breakdown, feature importance/SHAP (optional). Compare against both baselines. Report honestly if ML does not beat the heuristic.

**Headline metric for the resume:** "reduced analyst-facing alerts by X% at Y% recall on held-out campaigns".

## 9. Correlation and LLM summariser

**Incidents:** group alerts by host (and user) in sliding time windows; order by timestamp; map to kill-chain/ATT&CK tactic order; compute an incident score. Output a timeline.

**LLM summary (grounded):**
- Input: the incident's alerts, key normalised events (with IDs), ATT&CK tags. Never raw unbounded logs.
- Output must validate against a JSON schema: `title, severity, summary, timeline[{time, event_id, description}], attack_techniques[], recommended_actions[], confidence, evidence_ids[]`.
- **Verifier (`llm/verify.py`):** reject or flag the summary if any `evidence_id` does not exist, any technique is not in the incident's alert tags, any timestamp/host/user is not present in the inputs, or the schema is invalid. Retry once, then fall back to a deterministic template summary.
- Measure and report: groundedness rate (% summaries passing the verifier), and a small manual-review sample (e.g. 20 incidents) scored for correctness.
- Provider interface so it runs with a local model, a cloud API, or **disabled** (template only). Treat log text as untrusted data; guard against prompt injection from log content (strip/escape, never let log text act as instructions).

## 10. Milestones with acceptance criteria

| M | Deliverable | Acceptance criteria | Est. time |
|---|---|---|---|
| M0 | Repo scaffold, Makefile, CI, `CLAUDE.md`, docs skeleton | `make setup test lint` pass on a clean clone | 1 day |
| M1 | Schemas + ingest (EVTX/JSON -> normalised) | Parses 3 sample files; tests; event counts match source | 3-4 days |
| M2 | Data download script + label builder | `make data` reproducible; labels CSV; checksum manifest | 2-3 days |
| M3 | Sigma-subset evaluator + 5 rules | Each rule has pos/neg tests; evaluator unit tests >90% on module | 1 week |
| M4 | Remaining 10 rules + coverage matrix + catalog doc | 15 rules passing; coverage image generated | 1 week |
| M5 | Feature builder + baselines + eval harness | `make eval` outputs baseline metrics to `reports/` | 4-5 days |
| M6 | ML model + comparison + explainability | Beats or honestly reports vs baselines; group-split verified | 1 week |
| M7 | Correlation + incident timeline | Incidents built on test campaigns; timeline JSON | 4-5 days |
| M8 | LLM summariser + verifier + eval | Groundedness rate reported; fallback works with LLM off | 1 week |
| M9 | FastAPI + dashboard | Alert list, incident view, timeline, ATT&CK heatmap | 1 week |
| M10 | Optional live lab (Wazuh) | Wazuh alerts/logs flow into same pipeline; Atomic Red Team run documented | 1 week, optional |
| M11 | Docs, demo video, write-up | README with real metrics, architecture diagram, 3-minute demo, LinkedIn post | 3-4 days |

**Total:** about 6-8 weeks full (MVP = M0-M6 + a basic API in about 4 weeks).

## 11. Testing and quality

- Unit tests: evaluator, each rule, normaliser, feature builder, verifier.
- Golden-file tests: fixed sample log -> expected alerts JSON.
- Property check: evaluator output stable across runs (determinism, seeds fixed).
- CI (GitHub Actions): lint + tests on every push.
- Reproducibility: pinned dependency versions, seeded training, `make eval` regenerates all reported numbers.
- Performance note: report events/second for ingest and detection.

## 12. Optional live lab (M10)

- Wazuh single-node (Docker) or Elastic. Needs about 8 GB RAM free for comfortable use; skip if the laptop cannot handle it.
- Windows VM with Sysmon (SwiftOnSecurity or Olaf Hartong config), Atomic Red Team to simulate a few techniques.
- Export logs to JSON and run them through the same pipeline. Document the setup with screenshots. This is the "I also ran it in a real SIEM" proof.
- Keep the VM network isolated (host-only). Never run real malware.

## 13. Kickoff prompt for Claude Code (paste this first)

```
Read CLAUDE.md and docs/SPEC.md fully. We are building Chaukas Sarthi milestone by milestone.
Start with M0 only: scaffold the repo exactly as in section 5, create pyproject.toml (Python 3.11+,
pydantic v2, pytest, ruff), a Makefile with the targets listed in CLAUDE.md, a GitHub Actions workflow
for lint+tests, and placeholder docs. Do not implement features yet. When done, show me the tree,
run `make setup test lint`, and wait for my approval before M1. Ask me if anything is ambiguous,
especially: my OS, RAM, and whether I want React or Streamlit for the UI.
```

Then for each next milestone: *"Proceed to M{n}. Show a short plan first, write tests first, and stop when the acceptance criteria pass."*

## 14. Decisions the user must make (Claude Code should ask)

1. OS and available RAM (decides whether M10 is feasible).
2. LLM provider: local Ollama model, or a cloud API with a key kept in `.env`.
3. UI: React+Vite (more impressive) or Streamlit (faster).
4. Whether to include the optional CIC-IDS network side-track.
5. Repo visibility and license (MIT recommended).

## 15. Risks and honest limitations (put these in the README too)

- Labels derive from lab/simulated datasets, so results will not equal production performance. State this clearly.
- Benign data is limited. Mitigate with self-generated benign VM logs and by reporting per-source results.
- Rule false positives exist in real environments. Document them per rule.
- ML may not beat a strong heuristic. Report the truth. A fair negative result is still valuable.
- LLM summaries can be wrong, which is why the verifier and the groundedness metric exist.

## 16. Resume bullet templates (fill with real numbers only)

- Built an offline SOC alert-triage pipeline with 15 custom Sigma-style detection rules mapped to **N** MITRE ATT&CK techniques across **M** tactics, validated on **X** public attack-log samples.
- Trained a gradient-boosting alert prioritiser that cut analyst-facing alerts by **A%** at **R%** recall on held-out attack campaigns (PR-AUC **P**).
- Implemented incident correlation and a schema-constrained LLM summariser with an evidence verifier, achieving a **G%** groundedness rate on **K** incidents.
- Delivered a FastAPI + dashboard with ATT&CK coverage heatmap, CI-tested, reproducible with a single `make eval`.

## 17. Definition of done

- [ ] 15 rules with tests, catalog and coverage matrix
- [ ] Reproducible `make data && make eval` producing all README numbers
- [ ] ML compared against two baselines on group-split data
- [ ] Verified LLM summaries with fallback and groundedness metric
- [ ] API + dashboard demo, 3-minute video
- [ ] README with architecture diagram, limitations section, and real metrics
- [ ] LinkedIn write-up and GitHub repo pinned

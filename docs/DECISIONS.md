# Decisions

This file overrides [SPEC.md](SPEC.md) where the two differ.

## Agreed

| Date | Decision | Reason |
|---|---|---|
| 2026-12-18 | Repo lives outside OneDrive | Avoids syncing large datasets and attack samples to the cloud |
| 2026-12-18 | UI is React + Vite + Tailwind | Stronger portfolio piece than Streamlit |
| 2026-12-18 | `evtx` parses EVTX, replacing `python-evtx` | `python-evtx` read about 137 events/s, stopped early on dirty logs and returned damaged records as valid |
| 2026-12-18 | `PyYAML` loads Sigma rules | Sigma rules are YAML, which the standard library cannot read |
| 2026-12-18 | `scikit-learn` trains the ranking model | Gradient boosting, calibration and group-based folds. One minor version is pinned, so that Python 3.11 and 3.12 give the same results |
| 2026-12-19 | Summaries use a local model through Ollama, not a cloud API | Free, offline, and log data stays on the computer |
| 2026-12-19 | With several alerts, an incident shows a summary made from a template, and the language model's text below it as a draft | 8 of 13 reviewed texts of such incidents held a wrong statement, and 0 of 7 with a single alert |
| 2026-12-19 | `fastapi` and `uvicorn` serve the API, `httpx` tests it | Named in the spec; `httpx` is what FastAPI's test client uses |
| 2026-12-19 | The project is called Chaukas Sarthi, before that SOC Copilot | *Chaukas* is watchful and a *sarthi* guides the way, which says what a co-pilot for alerts does |
| 2026-12-19 | M10, the live lab, is built after all | With the Wazuh manager alone, without its indexer and dashboard, it fits into 3 GB of memory |
| 2026-12-18 | Benign data comes from public datasets, not the developer's own machine | Personal logs must not be used |

## Defaults, open to change

| Decision | Reason |
|---|---|
| MIT license | Recommended in SPEC section 14 |
| No CIC-IDS2017 network track | Optional, and outside the Windows-log focus |
| uv for environments, Python 3.12 locally, 3.11 and 3.12 in CI | Lockfile gives reproducible installs |
| Public samples are downloaded, not committed | EVTX-ATTACK-SAMPLES is GPL-3.0 and this repository is MIT |
| Benign logs come from Nextron evtx-baseline | Clean captures from several Windows versions, used by the Sigma project for false-positive tests |
| Splunk attack_data is limited to rule techniques and files up to 5 MB | The full set is about 4 GB |
| Files that Microsoft Defender blocks are excluded | Results must not depend on local antivirus settings |
| Of the OTRF compound datasets, only the APT29 host logs are used | The only ones with a published plan for every step |
| Alerts and the events they cite are stored as JSON lines; other events are not stored | Re-reading the logs is fast enough, so a database adds nothing yet |
| Rules that use an unsupported Sigma feature fail to load | A rule that silently never matches is worse than an error |
| Rules may be tuned on the `dev` split only | Keeps the `test` split honest. See EVAL_PROTOCOL.md |
| ATT&CK IDs follow v18 | v19 (April 2026) splits the Defense Evasion tactic and moves techniques such as T1562, but the spec and the dataset labels use the earlier IDs |
| More rule files than the 15 planned behaviours | One technique per rule keeps alerts and coverage clear, and one behaviour can show up in different logs |
| Ten broad, low-severity rules | The other rules raised only 3 alerts on the benign `dev` logs, so there was nothing to prioritise. Real alert queues contain such rules |
| Repeated matches are merged for an hour | One program caused 981 identical alerts. Hiding such floods would inflate the volume reduction |
| A rule history baseline next to the model | The model relies most on the rule, so the fair question is what it adds to a lookup table |
| The model does not see how busy a computer is | Single-technique recordings teach it that many alerts mean noise, which is wrong for attacks with many steps |
| Severity comes first, the model orders alerts of one severity | Without the features above, no model beat severity alone on the `dev` split. This also means that a high alert is never hidden behind a low one |
| Incidents are split by host and time, not by user | An attacker who gains higher rights continues as another user |
| An incident's score is its highest alert score | On the `dev` split, combining several techniques ranked incidents slightly worse |
| The APT29 campaigns have their own split | Nothing is trained on them. They led to the model change in M8, so they are no longer an unseen check |
| The heuristic baseline is never tuned | The model is compared with a fixed rule of thumb |
| Metrics use the standard library | They are short and easy to check by hand |
| Explanations replace one feature at a time instead of using SHAP | Needs no further dependency and works for any model |
| The model file is not committed | It is rebuilt by `make train`, and loading a model file from someone else can run code |
| Brute force uses Sigma correlation rules | The Sigma standard replaced the older `timeframe` syntax with them |
| `qwen3.5:4b-q4_K_M` writes the summaries | Fits into 4 GB of video memory and is Apache-2.0. On 20 `dev` incidents it passed the verifier more often than `ministral-3:3b` (20 against 17) |
| Only a model server on this computer is accepted | Incidents hold host names, accounts and commands |
| Ollama is called with the standard library | One HTTP request does not need a client package |
| A summary is a draft next to the timeline, never a replacement for it | Summaries that pass the verifier still hold wrong statements, mostly in incidents with several alerts |
| The language model picks actions from a fixed list | Advice written freely could repeat an order planted in a log |
| The language model sees short evidence IDs | Real IDs hold file names, which give away the attack in the public datasets |
| Model answers are committed and replayed by `make eval` | The results can be checked without a GPU or Ollama |
| The server only listens on this computer and has no login | It serves one analyst and shows raw log data. Other host names and origins are refused |
| A clone without the datasets shows the APT29 incidents | Anyone can try the dashboard without a 375 MB download |
| The API reads files into memory instead of a database | 321 incidents load in under a second |
| The dashboard is written in TypeScript and has no chart, routing or state library | Three pages and one chart do not need them |
| No font is downloaded | The dashboard has to work offline |
| The lab runs in two virtual machines without internet, not in Docker | Attack tests need a Windows that can be thrown away, and Docker Desktop alone took 2.4 GB of memory |
| The lab machines run on QEMU/KVM in WSL 2, not VirtualBox | With Memory Integrity on, VirtualBox was so slow that Windows took over an hour to install and hung at restarts |
| Events of the commands that ran the lab are left out of its results, and counted | They are not part of the tests. WinRM runs them as encoded PowerShell, which a rule of this project flags |
| Lab events start with the first run | The task that starts the runs is the lab's own and would otherwise be an alert |
| The pipeline reads Wazuh's archive, not its alerts | The archive holds every event, so this project's rules decide, not Wazuh's |
| Lab events are committed, unlike the public datasets | They were made for this project, are small and hold no personal data |
| The lab is measured apart from the test split | A few tests chosen by the project itself are a demonstration, not a benchmark |
| The account rule was fixed after the lab, and LAB.md and the README give the count before the fix | It was a real bug: `/add` may come before the name. Reporting only the count after the fix would hide that the lab was no longer unseen for this rule |
| The rule for admin shares still ignores text files | Widening it because of one lab test would tune the rules to the lab |
| Three review verdicts were replaced, not kept | The fix changed three sampled incidents. A review counts only for the text that was read, so their replacements were read in the same way |
| CI actions pinned to commit SHAs | Tags can be moved |
| The demo video is in the repository, with captions and no voice | It is 2 MB. Captions can be checked against the reports like any other text, and most viewers watch without sound |

## Open

- An account that is really called "attacker" cannot be named in a summary, because the verifier rejects
  that word. Seen once in the test sample and not changed afterwards.
- Who reviews the summaries. So far an AI assistant has; an analyst's review would count for more.

## Corrections to the spec

1. **EVTX-ATTACK-SAMPLES labels.** Section 6 says files are named by technique. They are only sorted
   by tactic, so techniques are inferred from file names. See EVAL_PROTOCOL.md.
2. **Milestone numbers.** Section 10 is authoritative: the live lab is M10 (section 2 says M9) and
   the UI is built in M9 (section 4 says M7). The LLM verifier is in section 9 (section 0 says 8).
3. **Benign data moves into M2.** The public datasets are mostly attack logs, and false-positive
   reduction cannot be measured without benign events.
4. **Source leakage.** If benign logs come from one machine, a model can learn the machine instead
   of the attack. Features must not expose hostname or absolute time, rarity statistics are fitted
   on training data only, and results are reported per source.
5. **Threshold rules.** Rule 11 (brute force) counts events in a time window, which the section 7.2
   subset cannot express. M4 added Sigma correlation rules for it.
6. **Extra schema fields.** The section 7.1 list lacks fields that the planned rules need, such as
   `target_image`, `granted_access`, `service_name`, `task_name` and `target_user`. M1 adds them.

## Data quirks

- OTRF JSON writes local time without a zone or wrongly marked as UTC, sometimes on a 12-hour clock
  without AM/PM. `@timestamp` repeats it or holds the time of collection. UTC comes from Sysmon's
  `UtcTime`; other events use the file's offset if at least 90% of the Sysmon events agree on it. In
  one log that crosses 12 o'clock, a few events are therefore 12 hours off.
- In event 4688 `ProcessId` is the parent process; in other events it is the process itself.
- EVTX files copied from a running system are marked dirty and their header undercounts the chunks.
  The parser must read to the end of the file; a test covers this.
- Some Splunk attack_data files mix in text from other log sources. That text is reported as an
  ingest error.

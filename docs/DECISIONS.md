# Decisions

This file overrides [SPEC.md](SPEC.md) where the two differ.

## Agreed

| Date | Decision | Reason |
|---|---|---|
| 2026-12-18 | Repo lives outside OneDrive | Avoids syncing large datasets and attack samples to the cloud |
| 2026-12-18 | UI is React + Vite + Tailwind | Stronger portfolio piece than Streamlit |
| 2026-12-18 | `python-evtx` parses EVTX | Listed in the spec, and it installs and reads the samples on Windows |
| 2026-12-18 | Benign data comes from public datasets, not the developer's own machine | Personal logs must not be used |

## Defaults, open to change

| Decision | Reason |
|---|---|
| MIT license | Recommended in SPEC section 14 |
| No CIC-IDS2017 network track | Optional, and outside the Windows-log focus |
| Skip M10 (live Wazuh lab) | The development laptop has 12 GB RAM, which is tight for the lab |
| uv for environments, Python 3.12 locally, 3.11 and 3.12 in CI | Lockfile gives reproducible installs |
| Public samples are downloaded, not committed | EVTX-ATTACK-SAMPLES is GPL-3.0 and this repository is MIT |
| Benign logs come from Nextron evtx-baseline | Clean captures from several Windows versions, used by the Sigma project for false-positive tests |
| Splunk attack_data is limited to rule techniques and files up to 5 MB | The full set is about 4 GB |
| Files that Microsoft Defender blocks are excluded | Results must not depend on local antivirus settings |
| OTRF compound datasets (APT29) wait until M7 | They matter for correlation, and label many techniques at once |
| Parquet/SQLite storage waits until M3 | The detection engine will show what it needs to store |
| CI actions pinned to commit SHAs | Tags can be moved |

## Open

- LLM provider, local Ollama or cloud API. Decide before M8.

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
   subset cannot express. M3 adds count-over-window support.
6. **Extra schema fields.** The section 7.1 list lacks fields that the planned rules need, such as
   `target_image`, `granted_access`, `service_name`, `task_name` and `target_user`. M1 adds them.

## Data quirks

- `python-evtx` zero-pads hex values (`0x001fffff`), which would break rules that match Windows'
  own form (`0x1fffff`). The reader removes the padding.
- `python-evtx` returns damaged records without complaint. The reader checks each record header and
  compares the number of records read with the chunk header.
- OTRF JSON writes local time on a 12-hour clock without AM/PM or a zone. UTC comes from Sysmon's
  `UtcTime`; other events use the file's offset when every Sysmon event agrees on it, and are
  marked `assumed_utc` otherwise.
- In event 4688 `ProcessId` is the parent process; in other events it is the process itself.
- EVTX files copied from a running system are marked dirty and their header undercounts the chunks.
  The reader continues to the end of such files.
- Some Splunk attack_data files mix in text from other log sources. That text is reported as an
  ingest error.

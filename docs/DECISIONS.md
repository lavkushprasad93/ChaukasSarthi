# Decisions

This file overrides [SPEC.md](SPEC.md) where the two differ.

## Agreed

| Date | Decision | Reason |
|---|---|---|
| 2026-12-18 | Repo lives outside OneDrive | Avoids syncing large datasets and attack samples to the cloud |
| 2026-12-18 | UI is React + Vite + Tailwind | Stronger portfolio piece than Streamlit |

## Defaults, open to change

| Decision | Reason |
|---|---|
| MIT license | Recommended in SPEC section 14 |
| No CIC-IDS2017 network track | Optional, and outside the Windows-log focus |
| Skip M10 (live Wazuh lab) | The development laptop has 12 GB RAM, which is tight for the lab |
| uv for environments, Python 3.12 locally, 3.11 and 3.12 in CI | Lockfile gives reproducible installs |
| CI actions pinned to commit SHAs | Tags can be moved |

## Open

- LLM provider, local Ollama or cloud API. Decide before M8.

## Corrections to the spec

1. **Milestone numbers.** Section 10 is authoritative: the live lab is M10 (section 2 says M9) and
   the UI is built in M9 (section 4 says M7). The LLM verifier is in section 9 (section 0 says 8).
2. **Benign data moves into M2.** The public datasets are mostly attack logs, and false-positive
   reduction cannot be measured without benign events.
3. **Source leakage.** If benign logs come from one machine, a model can learn the machine instead
   of the attack. Features must not expose hostname or absolute time, rarity statistics are fitted
   on training data only, and results are reported per source.
4. **Threshold rules.** Rule 11 (brute force) counts events in a time window, which the section 7.2
   subset cannot express. M3 adds count-over-window support.
5. **Extra schema fields.** The section 7.1 list lacks fields that the planned rules need, such as
   `target_image`, `granted_access`, `service_name`, `task_name` and `target_user`. M1 adds them.

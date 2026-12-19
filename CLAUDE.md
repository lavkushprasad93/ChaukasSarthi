# SOC Copilot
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
- LLM output must be grounded: JSON schema, evidence IDs, and a verifier step (SPEC section 9).
- After each milestone, update README, CHANGELOG and docs/DECISIONS.md.

## Commands (keep these working)
make setup | make samples | make data | make test | make lint | make detect | make train | make eval | make summaries | make api | make ui

Targets for milestones that are not built yet exit with an error naming the milestone.

## Project decisions
docs/DECISIONS.md overrides docs/SPEC.md where they differ. Read it before starting a milestone.

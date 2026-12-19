.PHONY: setup samples data test lint detect coverage train eval summaries api ui

setup:
	uv sync --locked

samples:
	uv run --locked python scripts/download_datasets.py --samples

test:
	uv run --locked pytest

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .

# Replaced by real commands as each milestone lands.
data:
	uv run --locked python scripts/download_datasets.py
	uv run --locked python scripts/build_labels.py

detect:
	uv run --locked python scripts/run_detection.py

coverage:
	uv run --locked python scripts/coverage_matrix.py

train: detect
	uv run --locked python -m soc_copilot.triage.train

eval: train
	uv run --locked python -m soc_copilot.eval.run_eval
	uv run --locked python -m soc_copilot.eval.run_incidents
	uv run --locked python -m soc_copilot.eval.run_summaries

# Needs Ollama with the model of src/soc_copilot/llm/provider.py. `make eval` replays the answers.
summaries:
	uv run --locked python -m soc_copilot.eval.run_summaries --live

api:
	@uv run --locked python scripts/not_implemented.py api M9

ui:
	@uv run --locked python scripts/not_implemented.py ui M9

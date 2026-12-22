.PHONY: setup samples data test lint detect coverage train eval summaries api ui lab

setup:
	uv sync --locked

samples:
	uv run --locked python scripts/download_datasets.py --samples

test:
	uv run --locked pytest

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .

data:
	uv run --locked python scripts/download_datasets.py
	uv run --locked python scripts/build_labels.py

detect:
	uv run --locked python scripts/run_detection.py

coverage:
	uv run --locked python scripts/coverage_matrix.py

train: detect
	uv run --locked python -m chaukas_sarthi.triage.train

eval: train
	uv run --locked python -m chaukas_sarthi.eval.run_eval
	uv run --locked python -m chaukas_sarthi.eval.run_incidents
	uv run --locked python -m chaukas_sarthi.eval.run_summaries

# Needs Ollama with the model of src/chaukas_sarthi/llm/provider.py. `make eval` replays the answers.
summaries:
	uv run --locked python -m chaukas_sarthi.eval.run_summaries --live

# The logs of the live lab, see docs/LAB.md. Run `make eval` first.
lab:
	uv run --locked python -m chaukas_sarthi.eval.run_lab

# Serves the API and the dashboard, if it is built, on http://127.0.0.1:8000.
api:
	uv run --locked uvicorn --factory chaukas_sarthi.api.main:create_app --host 127.0.0.1 --port 8000

# Installs, tests and builds the dashboard.
ui:
	npm --prefix ui ci
	npm --prefix ui test
	npm --prefix ui run build

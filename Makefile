.PHONY: setup samples data test lint detect train eval api ui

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
	@uv run --locked python scripts/not_implemented.py detect M3

train:
	@uv run --locked python scripts/not_implemented.py train M6

eval:
	@uv run --locked python scripts/not_implemented.py eval M5

api:
	@uv run --locked python scripts/not_implemented.py api M9

ui:
	@uv run --locked python scripts/not_implemented.py ui M9

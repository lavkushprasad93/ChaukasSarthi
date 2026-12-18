"""Scaffold checks: the package is installed and every module imports."""

import importlib
import pkgutil
import subprocess
import sys
from pathlib import Path

import soc_copilot

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_PACKAGES = {"api", "correlate", "detect", "eval", "features", "ingest", "llm", "triage"}


def test_all_modules_import() -> None:
    names = [m.name for m in pkgutil.walk_packages(soc_copilot.__path__, "soc_copilot.")]
    for name in names:
        importlib.import_module(name)
    packages = {name.split(".")[1] for name in names if name.count(".") == 2}
    assert packages == EXPECTED_PACKAGES


def test_unbuilt_targets_fail_loudly() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "not_implemented.py"), "train", "M6"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "M6" in result.stderr

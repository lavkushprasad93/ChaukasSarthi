"""Scaffold checks: the package is installed and every module imports."""

import importlib
import pkgutil

import soc_copilot

EXPECTED_PACKAGES = {"api", "correlate", "detect", "eval", "features", "ingest", "llm", "triage"}


def test_all_modules_import() -> None:
    names = [m.name for m in pkgutil.walk_packages(soc_copilot.__path__, "soc_copilot.")]
    for name in names:
        importlib.import_module(name)
    packages = {name.split(".")[1] for name in names if name.count(".") == 2}
    assert packages == EXPECTED_PACKAGES

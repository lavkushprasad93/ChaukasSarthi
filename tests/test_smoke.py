"""Scaffold checks: the package is installed and every module imports."""

import importlib
import pkgutil

import chaukas_sarthi

EXPECTED_PACKAGES = {"api", "correlate", "detect", "eval", "features", "ingest", "llm", "triage"}


def test_all_modules_import() -> None:
    names = [m.name for m in pkgutil.walk_packages(chaukas_sarthi.__path__, "chaukas_sarthi.")]
    for name in names:
        importlib.import_module(name)
    packages = {name.split(".")[1] for name in names if name.count(".") == 2}
    assert packages == EXPECTED_PACKAGES

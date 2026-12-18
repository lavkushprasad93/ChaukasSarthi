"""The committed coverage matrix matches the rules."""

from coverage_matrix import OUTPUT, coverage, render


def test_matrix_is_up_to_date() -> None:
    assert OUTPUT.read_text(encoding="utf-8") == render(coverage()), "run `make coverage`"

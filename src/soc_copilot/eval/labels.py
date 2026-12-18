"""Judges an alert against the label of the file it fired on. See docs/EVAL_PROTOCOL.md."""

from collections.abc import Collection
from enum import StrEnum

LOG_CLEARED = "T1070.001"


class Verdict(StrEnum):
    TRUE_POSITIVE = "true positive"
    FALSE_POSITIVE = "false positive"
    NOT_JUDGED = "not judged"


def same_technique(first: str, second: str) -> bool:
    """Whether two ATT&CK IDs are equal, or one is the parent of the other."""
    return first == second or first == second.split(".")[0] or second == first.split(".")[0]


def judge(technique: str, label: str, file_techniques: Collection[str]) -> Verdict:
    """Judge an alert for `technique` on a file labelled "attack" or "benign"."""
    if label == "benign":
        return Verdict.FALSE_POSITIVE
    if any(same_technique(technique, other) for other in file_techniques):
        return Verdict.TRUE_POSITIVE
    if not file_techniques or technique == LOG_CLEARED:
        return Verdict.NOT_JUDGED
    return Verdict.FALSE_POSITIVE

"""The labelling rule of docs/EVAL_PROTOCOL.md."""

import pytest

from chaukas_sarthi.eval.labels import Verdict, judge


@pytest.mark.parametrize(
    ("technique", "label", "file_techniques", "verdict"),
    [
        ("T1047", "attack", ["T1021.002", "T1047"], Verdict.TRUE_POSITIVE),
        ("T1110", "attack", ["T1110.003"], Verdict.TRUE_POSITIVE),
        ("T1218.011", "attack", ["T1218"], Verdict.TRUE_POSITIVE),
        ("T1218.011", "attack", ["T1218.005"], Verdict.FALSE_POSITIVE),
        ("T1047", "attack", ["T1003.001"], Verdict.FALSE_POSITIVE),
        ("T1047", "attack", [], Verdict.NOT_JUDGED),
        ("T1070.001", "attack", ["T1003.001"], Verdict.NOT_JUDGED),
        ("T1070.001", "attack", ["T1070.001"], Verdict.TRUE_POSITIVE),
        ("T1070.001", "benign", [], Verdict.FALSE_POSITIVE),
        ("T1047", "benign", [], Verdict.FALSE_POSITIVE),
    ],
)
def test_judge(technique: str, label: str, file_techniques: list[str], verdict: Verdict) -> None:
    assert judge(technique, label, file_techniques) is verdict

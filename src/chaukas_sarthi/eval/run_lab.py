"""Run the pipeline on the logs of the live lab and compare it with what was really run there.

Run it with `make lab`, after `make eval`. docs/LAB.md explains how the logs were made. Reads
data/lab, writes reports/lab.json and reports/lab.md.
"""

import base64
import csv
import gzip
import json
import shutil
import sys
import tempfile
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

from chaukas_sarthi.correlate.incidents import ScoredAlert, correlate
from chaukas_sarthi.detect.engine import Detection, Detector
from chaukas_sarthi.detect.sigma_loader import load_rules
from chaukas_sarthi.eval.dataset import load_rarity
from chaukas_sarthi.eval.labels import same_technique
from chaukas_sarthi.eval.run_eval import PROCESSED, REPORTS, ROOT, _table
from chaukas_sarthi.features.build import AlertRecord, build_features
from chaukas_sarthi.ingest import ingest_file
from chaukas_sarthi.schema import Event
from chaukas_sarthi.triage.predict import load_model

LAB = ROOT / "data" / "lab"
GROUP = "lab:atomic-red-team"
# The lowest level that Wazuh itself stores as an alert, and the first that it calls important.
WAZUH_ALERT, WAZUH_IMPORTANT = 3, 7
LAST_RUN = timedelta(minutes=2)
# lab/windows.py runs commands as "powershell -encodedcommand" with this script, so every command
# that set the lab up or looked at it while the tests ran can be told apart from the tests.
CONTROL_SCRIPT = "$ProgressPreference = 'SilentlyContinue'"
CONTROL_COMMAND = base64.b64encode(CONTROL_SCRIPT.encode("utf-16-le")).decode()[:40]


class Run(NamedTuple):
    """Something that was started in the lab. Its effects are looked for until the next one."""

    kind: str  # "attack" or "ordinary"
    technique: str
    test: str
    name: str
    start: datetime
    end: datetime

    def covers(self, time: datetime) -> bool:
        return self.start <= time < self.end


class WazuhAlert(NamedTuple):
    """An alert that one of Wazuh's own rules raised."""

    time: datetime
    rule: str
    level: int
    title: str


def is_control(event: Event) -> bool:
    """Whether an event comes from the commands that ran the lab, not from what was tested."""
    commands = (event.process_commandline or "", event.parent_commandline or "")
    return any(CONTROL_COMMAND in command for command in commands) or (
        event.script_block or ""
    ).startswith(CONTROL_SCRIPT)


def load_runs(path: Path) -> list[Run]:
    with path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    starts = [datetime.fromisoformat(row["start"]) for row in rows]
    ends = [*starts[1:], datetime.fromisoformat(rows[-1]["end"]) + LAST_RUN]
    return [
        Run(row["kind"], row["technique"], row["test"], row["name"], start, end)
        for row, start, end in zip(rows, starts, ends, strict=True)
    ]


def wazuh_alerts(lines: Iterable[str]) -> list[WazuhAlert]:
    found = []
    for line in lines:
        record = json.loads(line)
        rule = record.get("rule", {})
        win = record.get("data", {}).get("win")
        if win and int(rule.get("level", 0)) >= WAZUH_ALERT:
            time = datetime.fromisoformat(win["system"]["systemTime"])
            found.append(WazuhAlert(time, rule["id"], int(rule["level"]), rule["description"]))
    return found


def compare(
    runs: Sequence[Run], detections: Sequence[Detection], shown: set[str], wazuh: list[WazuhAlert]
) -> list[dict[str, Any]]:
    """What each run raised. A test is found if an alert for its own technique is among it."""
    rows = []
    for run in runs:
        raised = [d for d in detections if any(run.covers(e.timestamp) for e in d.events)]
        right = [
            d for d in raised if any(same_technique(run.technique, t) for t in d.alert.techniques)
        ]
        theirs = [alert for alert in wazuh if run.covers(alert.time)]
        rows.append(
            {
                "kind": run.kind,
                "technique": run.technique,
                "test": run.test,
                "name": run.name,
                "found": bool(right),
                "shown": any(d.alert.alert_id in shown for d in right),
                "alerts": sorted({d.alert.rule_title for d in right}),
                "other_alerts": sorted({d.alert.rule_title for d in raised if d not in right}),
                "wazuh_level": max((alert.level for alert in theirs), default=0),
                "wazuh_alerts": [
                    {"rule": rule, "level": level, "title": title}
                    for level, rule, title in sorted(
                        {(a.level, a.rule, a.title) for a in theirs}, reverse=True
                    )
                ],
            }
        )
    return rows


def render(report: dict[str, Any]) -> str:
    attacks = [row for row in report["runs"] if row["kind"] == "attack"]
    ordinary = [row for row in report["runs"] if row["kind"] == "ordinary"]
    lines = [
        "# Live lab",
        "",
        "Written by `make lab`. Do not edit. [LAB.md](../docs/LAB.md) explains the setup.",
        "",
        f"{report['events']:,} Windows events from the Wazuh manager, from which the rules of this"
        f" project raised {report['alerts']} alerts in {len(report['incidents'])}"
        f" {'incident' if len(report['incidents']) == 1 else 'incidents'}."
        f" {report['control_events']:,} events of the commands that ran the lab are left out.",
        "",
        f"- Tests with an alert for their technique: {sum(r['found'] for r in attacks)}"
        f" of {len(attacks)}.",
        f"- Of these, shown to the analyst: {sum(r['shown'] for r in attacks)}.",
        f"- Tests during which Wazuh's own rules raised an alert of level {WAZUH_IMPORTANT} or"
        f" higher: {sum(r['wazuh_level'] >= WAZUH_IMPORTANT for r in attacks)} of {len(attacks)}.",
        "",
        "The two counts are not a contest. Wazuh's alerts are counted whatever they are about, and"
        " alerts of this project only if they name the right technique.",
        "",
        "## Attack tests",
        "",
    ]
    lines += _table(
        ["Technique", "Atomic test", "Found by", "Shown", "Also raised", "Wazuh's highest alert"],
        [
            [
                row["technique"],
                row["name"],
                "; ".join(row["alerts"]) or "**missed**",
                ("yes" if row["shown"] else "no") if row["found"] else "",
                "; ".join(row["other_alerts"]) or "none",
                _highest(row),
            ]
            for row in attacks
        ],
    )
    lines += ["", "## Ordinary work", "", "Every alert here is a false positive.", ""]
    lines += _table(
        ["Work", "Alerts", "Wazuh's highest alert"],
        [
            [row["name"], "; ".join(row["other_alerts"]) or "none", _highest(row)]
            for row in ordinary
        ],
    )
    return "\n".join([*lines, ""])


def _highest(row: dict[str, Any]) -> str:
    if not row["wazuh_alerts"]:
        return "none"
    first = row["wazuh_alerts"][0]
    return f"level {first['level']}: {first['title']}".replace("|", "\\|")


def main() -> int:
    packed, runs_path = LAB / "archives.json.gz", LAB / "runs.csv"
    for path in (packed, runs_path, PROCESSED / "model.joblib"):
        if not path.exists():
            print(f"{path} is missing; see docs/LAB.md and run `make eval`", file=sys.stderr)
            return 1
    with tempfile.TemporaryDirectory() as folder:
        archives = Path(folder) / "archives.json"
        with gzip.open(packed) as source, archives.open("wb") as target:
            shutil.copyfileobj(source, target)
        result = ingest_file(archives, "lab/archives.json")
        with archives.open(encoding="utf-8") as lines:
            wazuh = wazuh_alerts(lines)

    events = [event for event in result.events if not is_control(event)]
    detections = Detector(load_rules()).detections(events)
    records = [AlertRecord(d.alert, d.events[0], GROUP) for d in detections]
    scores = load_model(PROCESSED / "model.joblib").score(
        build_features(records, load_rarity(PROCESSED))
    )
    threshold = json.loads((REPORTS / "incidents.json").read_text(encoding="utf-8"))["threshold"]
    scored = [ScoredAlert(d.alert, d.events[0], s) for d, s in zip(detections, scores, strict=True)]
    shown = {item.alert.alert_id for item in scored if round(item.score, 6) >= threshold}
    report = {
        "events": len(events),
        "control_events": len(result.events) - len(events),
        "unreadable": len(result.errors),
        "alerts": len(detections),
        "hidden_alerts": len(detections) - len(shown),
        "runs": compare(load_runs(runs_path), detections, shown, wazuh),
        "incidents": [incident.model_dump(mode="json") for incident in correlate(scored)],
    }
    for path, text in (
        (REPORTS / "lab.json", json.dumps(report, indent=2) + "\n"),
        (REPORTS / "lab.md", render(report)),
    ):
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

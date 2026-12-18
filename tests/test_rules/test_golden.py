"""All rules over one real recording, compared with a reviewed result."""

import json

from test_ingest.test_samples import OTRF_JSON, ROOT, sample

from soc_copilot.detect.engine import Detector
from soc_copilot.detect.sigma_loader import load_rules
from soc_copilot.ingest import ingest_file

GOLDEN = ROOT / "tests" / "golden" / "otrf_lsass_comsvcs_alerts.json"


def test_alerts_match_the_golden_file() -> None:
    detector = Detector(load_rules())
    events = ingest_file(sample(OTRF_JSON), OTRF_JSON).events
    alerts = [alert.model_dump(mode="json") for event in events for alert in detector.detect(event)]
    assert alerts == json.loads(GOLDEN.read_text(encoding="utf-8"))

"""All rules over one real recording, compared with a reviewed result."""

import json

from test_ingest.test_samples import OTRF_JSON, ROOT, sample

from chaukas_sarthi.detect.engine import Detector
from chaukas_sarthi.detect.sigma_loader import load_rules
from chaukas_sarthi.ingest import ingest_file

GOLDEN = ROOT / "tests" / "golden" / "otrf_lsass_comsvcs_alerts.json"


def test_alerts_match_the_golden_file() -> None:
    detector = Detector(load_rules())
    events = ingest_file(sample(OTRF_JSON), OTRF_JSON).events
    alerts = [alert.model_dump(mode="json") for alert in detector.run(events)]
    assert alerts == json.loads(GOLDEN.read_text(encoding="utf-8"))

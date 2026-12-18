from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import RaceConditionDetector


def _make_response(text, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_race_condition_detector_inconsistent():
    detector = RaceConditionDetector(timeout=5)

    call_count = [0]
    def fake_get(url, params=None, timeout=None):
        call_count[0] += 1
        if call_count[0] <= 2:
            return _make_response("ok", status_code=200)
        return _make_response("error", status_code=500)

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/page?id=1")
    rc = [f for f in findings if f.category == "race_condition"]
    assert len(rc) >= 1


def test_race_condition_detector_consistent():
    detector = RaceConditionDetector(timeout=5)

    def fake_get(url, params=None, timeout=None):
        return _make_response("ok", status_code=200)

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/page?id=1")
    rc = [f for f in findings if f.category == "race_condition"]
    assert rc == []


def test_race_condition_no_params():
    detector = RaceConditionDetector(timeout=5)
    findings = detector.scan("https://example.com/page")
    assert findings == []

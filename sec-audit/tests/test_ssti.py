from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import SSTIDetector


def _make_response(text, headers=None, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_ssti_detector_flags_jinja2():
    detector = SSTIDetector(timeout=5)
    resp = _make_response("Hello 49 world")

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page?name=test")
    ssti = [f for f in findings if f.category == "ssti"]
    assert len(ssti) >= 1
    assert ssti[0].severity.value == "critical"
    assert "jinja2" in ssti[0].title.lower()


def test_ssti_detector_no_params_returns_empty():
    detector = SSTIDetector(timeout=5)
    resp = _make_response("49")

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    assert findings == []

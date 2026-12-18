from unittest.mock import MagicMock, patch
from sec_audit.detectors.sqli import SQLiDetector


def _make_response(text, elapsed=0.1):
    resp = MagicMock()
    resp.text = text
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = elapsed
    return resp


def test_sqli_detector_flags_error_based():
    detector = SQLiDetector(timeout=5, time_threshold=4.0)
    error_resp = _make_response("You have an error in your SQL syntax near '1 OR 1=1--'")
    error_resp.elapsed.total_seconds.return_value = 0.2

    with patch("requests.Session.get", return_value=error_resp):
        findings = detector.scan("https://example.com/item?id=1")
    sqli = [f for f in findings if f.category == "sqli_error"]
    assert len(sqli) >= 1
    assert sqli[0].severity.value == "high"


def test_sqli_detector_flags_time_based():
    detector = SQLiDetector(timeout=5, time_threshold=4.0)

    def fake_get(url, timeout):
        resp = MagicMock()
        resp.text = "OK"
        resp.elapsed = MagicMock()
        # Simulate slow response for SLEEP payload
        if "SLEEP" in url:
            resp.elapsed.total_seconds.return_value = 6.0
        else:
            resp.elapsed.total_seconds.return_value = 0.2
        return resp

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/item?id=1")
    sqli = [f for f in findings if f.category == "sqli_time"]
    assert len(sqli) >= 1
    assert sqli[0].severity.value == "high"


def test_sqli_detector_no_params_returns_empty():
    detector = SQLiDetector()
    findings = detector.scan("https://example.com/page")
    assert findings == []

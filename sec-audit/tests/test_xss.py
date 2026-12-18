from unittest.mock import MagicMock, patch
from sec_audit.detectors.xss import XSSDetector


def _make_response(text, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_xss_detector_flags_reflected_payload():
    detector = XSSDetector()
    body = "<html><body><script>alert(1)</script></body></html>"
    resp = _make_response(body)

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/search?q=test")
    xss = [f for f in findings if f.category == "xss" and "reflected" in f.title.lower()]
    assert len(xss) >= 1
    assert xss[0].severity.value == "high"


def test_xss_detector_flags_missing_csp():
    detector = XSSDetector()
    from types import SimpleNamespace
    resp = SimpleNamespace(text="<html></html>", headers={}, elapsed=SimpleNamespace(total_seconds=lambda: 0.1))

    with patch("requests.sessions.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    csp = [f for f in findings if f.category == "xss" and "content-security-policy" in f.title.lower()]
    assert len(csp) >= 1
    assert csp[0].severity.value == "medium"


def test_xss_detector_no_params_returns_empty():
    detector = XSSDetector()
    resp = _make_response("<html></html>", headers={"Content-Security-Policy": "default-src 'self'"})
    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    assert findings == []

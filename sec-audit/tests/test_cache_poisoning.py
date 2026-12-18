from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import CachePoisoningDetector


def _make_response(text, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_cache_poisoning_detector_flags_missing_cache_control():
    detector = CachePoisoningDetector(timeout=5)
    resp = _make_response("<html></html>", headers={})  # no cache-control

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    cc = [f for f in findings if f.category == "cache_poisoning"]
    assert len(cc) >= 1
    assert cc[0].severity.value == "medium"


def test_cache_poisoning_detector_flags_public_cache():
    detector = CachePoisoningDetector(timeout=5)
    resp = _make_response("<html></html>", headers={"Cache-Control": "public, max-age=3600"})

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    cc = [f for f in findings if f.category == "cache_poisoning"]
    assert len(cc) >= 1


def test_cache_poisoning_detector_no_issues():
    detector = CachePoisoningDetector(timeout=5)
    resp = _make_response("<html></html>", headers={"Cache-Control": "private, no-store"})

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    cc = [f for f in findings if f.category == "cache_poisoning"]
    assert cc == []

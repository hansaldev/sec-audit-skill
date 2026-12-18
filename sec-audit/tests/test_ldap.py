from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import LDAPInjectionDetector


def _make_response(text, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_ldap_detector_flags_error():
    detector = LDAPInjectionDetector(timeout=5)
    resp = _make_response("LDAP error: invalid DN")

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page?name=test")
    ldap = [f for f in findings if f.category == "ldap_injection"]
    assert len(ldap) >= 1
    assert ldap[0].severity.value == "high"


def test_ldap_detector_no_params_returns_empty():
    detector = LDAPInjectionDetector(timeout=5)
    resp = _make_response("ok")

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    assert findings == []

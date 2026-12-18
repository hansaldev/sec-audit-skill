from unittest.mock import patch
from sec_audit.detectors.headers import HeaderDetector


def test_header_detector_flags_missing_csp():
    detector = HeaderDetector()
    resp = type("Resp", (), {"headers": {}})()
    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com")
    csp = [f for f in findings if "content-security-policy" in f.title.lower()]
    assert len(csp) >= 1
    assert csp[0].severity.value == "high"


def test_header_detector_flags_missing_hsts():
    detector = HeaderDetector()
    resp = type("Resp", (), {"headers": {}})()
    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com")
    hsts = [f for f in findings if "strict-transport" in f.title.lower()]
    assert len(hsts) >= 1
    assert hsts[0].severity.value == "high"


def test_header_detector_no_flags_when_all_present():
    detector = HeaderDetector()
    resp = type("Resp", (), {"headers": {
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Set-Cookie": "session=abc; Secure; HttpOnly",
    }})()
    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com")
    assert findings == []

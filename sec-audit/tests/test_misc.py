from unittest.mock import patch
from sec_audit.detectors.misc import MiscDetector


def test_misc_detector_flags_exposed_git():
    detector = MiscDetector()

    def fake_get(url, timeout):
        resp = type("Resp", (), {"status_code": 200})()
        if "/.git/" in url:
            return resp
        resp.status_code = 404
        return resp

    with patch("requests.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    git = [f for f in findings if "git" in f.title.lower()]
    assert len(git) >= 1
    assert git[0].severity.value == "high"


def test_misc_detector_flags_exposed_env():
    detector = MiscDetector()

    def fake_get(url, timeout):
        resp = type("Resp", (), {"status_code": 200})()
        if "/.env" in url:
            return resp
        resp.status_code = 404
        return resp

    with patch("requests.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    env = [f for f in findings if "env" in f.title.lower()]
    assert len(env) >= 1


def test_misc_detector_no_exposed_files():
    detector = MiscDetector()

    def fake_get(url, timeout):
        resp = type("Resp", (), {"status_code": 404})()
        return resp

    with patch("requests.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    assert findings == []

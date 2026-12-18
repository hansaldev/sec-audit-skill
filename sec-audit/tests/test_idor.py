from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import IDORDetector


def _make_response(text, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_idor_detector_flags_idor():
    detector = IDORDetector(timeout=5)

    baseline_body = '{"user": "admin", "email": "admin@example.com"}'

    def fake_get(url, timeout=None):
        resp = MagicMock()
        resp.headers = {}
        resp.elapsed = MagicMock()
        resp.elapsed.total_seconds.return_value = 0.1
        if "/user/1" in url or "/users/1" in url:
            resp.text = baseline_body
            resp.status_code = 200
        elif "/user/2" in url or "/users/2" in url:
            resp.text = baseline_body  # Same content = IDOR
            resp.status_code = 200
        else:
            resp.text = '{"error": "not found"}'
            resp.status_code = 404
        return resp

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/api/user/1")
    idor = [f for f in findings if f.category == "idor"]
    assert len(idor) >= 1
    assert idor[0].severity.value == "high"


def test_idor_detector_different_content_no_idor():
    detector = IDORDetector(timeout=5)

    def fake_get(url, timeout=None):
        resp = MagicMock()
        resp.headers = {}
        resp.elapsed = MagicMock()
        resp.elapsed.total_seconds.return_value = 0.1
        if url.endswith("/user/1") or url.endswith("/users/1"):
            resp.text = '{"user": "admin"}'
            resp.status_code = 200
        elif url.endswith("/user/2") or url.endswith("/users/2"):
            resp.text = '{"user": "user2"}'  # Different content = no IDOR
            resp.status_code = 200
        else:
            resp.text = '{"error": "not found"}'
            resp.status_code = 404
        return resp

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/api/user/1")
    idor = [f for f in findings if f.category == "idor"]
    assert idor == []

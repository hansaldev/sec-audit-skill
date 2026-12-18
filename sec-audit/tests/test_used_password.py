from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import UsedPasswordDetector


def _make_response(text, status_code=200, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_used_password_detector_flags_common_password():
    detector = UsedPasswordDetector(timeout=5)

    login_html = '<html><form><input type="password" /></form></html>'
    dashboard_html = '<html><body>Welcome to admin dashboard</body></html>'

    call_count = [0]
    def fake_get(url, timeout=None):
        call_count[0] += 1
        if "/admin" in url and call_count[0] == 1:
            return _make_response(login_html)
        return _make_response("<html></html>")

    def fake_post(url, data=None, timeout=None):
        if data and data.get("password") == "password":
            return _make_response(dashboard_html)
        return _make_response("Invalid", status_code=401)

    with patch("requests.Session.get", side_effect=fake_get), \
         patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com/admin")
    up = [f for f in findings if f.category == "used_password"]
    assert len(up) >= 1
    assert up[0].severity.value == "critical"


def test_used_password_detector_no_used_password():
    detector = UsedPasswordDetector(timeout=5)

    def fake_get(url, timeout=None):
        return _make_response("<html><body>Home page</body></html>")

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    up = [f for f in findings if f.category == "used_password"]
    assert up == []

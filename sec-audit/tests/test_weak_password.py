from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import WeakPasswordDetector


def _make_response(text, status_code=200, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_weak_password_detector_flags_weak_admin_password():
    detector = WeakPasswordDetector(timeout=5)

    login_html = '<html><form><input type="password" /><input type="submit" value="Login" /></form></html>'
    dashboard_html = '<html><body>Welcome to admin dashboard</body></html>'

    def fake_get(url, timeout=None):
        if "/admin" in url:
            return _make_response(login_html)
        return _make_response("<html></html>")

    def fake_post(url, data=None, timeout=None):
        if data and data.get("password") == "admin":
            return _make_response(dashboard_html)
        return _make_response("Invalid credentials", status_code=401)

    with patch("requests.Session.get", side_effect=fake_get), \
         patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com/admin")
    weak = [f for f in findings if f.category == "weak_password"]
    assert len(weak) >= 1
    assert weak[0].severity.value == "critical"


def test_weak_password_detector_no_weak_password():
    detector = WeakPasswordDetector(timeout=5)

    login_html = '<html><form><input type="password" /></form></html>'
    invalid_html = '<html><body>Invalid credentials</body></html>'

    def fake_get(url, timeout=None):
        return _make_response(login_html)

    def fake_post(url, data=None, timeout=None):
        return _make_response(invalid_html, status_code=401)

    with patch("requests.Session.get", side_effect=fake_get), \
         patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com/admin")
    weak = [f for f in findings if f.category == "weak_password"]
    assert weak == []

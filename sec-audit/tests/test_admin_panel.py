from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import AdminPanelDetector


def _make_response(text, status_code=200, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_admin_panel_detector_flags_reachable():
    detector = AdminPanelDetector(timeout=5)

    admin_html = '<html><body>Admin Panel - Dashboard</body></html>'

    def fake_get(url, timeout=None, allow_redirects=None):
        if "/admin" in url:
            return _make_response(admin_html)
        return _make_response("<html></html>", status_code=404)

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    ap = [f for f in findings if f.category == "admin_panel_reachable"]
    assert len(ap) >= 1
    assert ap[0].severity.value == "high"


def test_admin_panel_detector_redirects_to_login():
    detector = AdminPanelDetector(timeout=5)

    def fake_get(url, timeout=None, allow_redirects=None):
        resp = _make_response("<html></html>", status_code=302, headers={"Location": "/login"})
        return resp

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    ap = [f for f in findings if f.category == "admin_panel_reachable"]
    assert ap == []

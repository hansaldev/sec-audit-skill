from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import AuthenticationDetector


def _make_response(text, headers=None, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_auth_detector_flags_login_page():
    detector = AuthenticationDetector(timeout=5)
    html = '<html><form><input type="password" /><input type="submit" value="Login" /></form></html>'
    resp = _make_response(html)

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/login")
    login = [f for f in findings if f.category == "auth_login_page"]
    assert len(login) >= 1


def test_auth_detector_flags_weak_credentials():
    detector = AuthenticationDetector(timeout=5)
    html = '<html><body>Welcome to dashboard</body></html>'

    def fake_post(url, data=None, timeout=None):
        if data and data.get("username") == "admin" and data.get("password") == "admin":
            return _make_response(html)
        return _make_response("Invalid credentials", status_code=401)

    with patch("requests.Session.get", return_value=_make_response("<html></html>")), \
         patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com/login")
    weak = [f for f in findings if f.category == "weak_credentials"]
    assert len(weak) >= 1
    assert weak[0].severity.value == "critical"


def test_auth_detector_session_no_httponly():
    detector = AuthenticationDetector(timeout=5)
    resp = _make_response("<html></html>", headers={"set-cookie": "session=abc123"})

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com")
    httponly = [f for f in findings if f.category == "session_management" and "httponly" in f.title.lower()]
    assert len(httponly) >= 1


def test_auth_detector_no_login_page():
    detector = AuthenticationDetector(timeout=5)
    resp = _make_response("<html><body>Home page</body></html>")

    with patch("requests.Session.get", return_value=resp), \
         patch("requests.Session.post", return_value=_make_response("Invalid", status_code=401)):
        findings = detector.scan("https://example.com")
    login = [f for f in findings if f.category == "auth_login_page"]
    assert login == []

from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import FileUploadDetector


def _make_response(text, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_file_upload_detector_flags_endpoint():
    detector = FileUploadDetector(timeout=5)

    def fake_get(url, timeout=None):
        resp = _make_response("<html><form action='/upload' method='post' enctype='multipart/form-data'></form></html>", status_code=200)
        return resp

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    fu = [f for f in findings if f.category == "file_upload"]
    assert len(fu) >= 1


def test_file_upload_detector_double_extension():
    detector = FileUploadDetector(timeout=5)

    resp = _make_response("<html>Allowed: .php.jpg files</html>", status_code=200)

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com")
    dext = [f for f in findings if f.category == "file_upload" and "double" in f.title.lower()]
    assert len(dext) >= 1


def test_file_upload_no_endpoint_returns_empty():
    detector = FileUploadDetector(timeout=5)

    def fake_get(url, timeout=None):
        resp = _make_response("<html></html>", status_code=404)
        return resp

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com")
    fu = [f for f in findings if f.category == "file_upload"]
    assert fu == []

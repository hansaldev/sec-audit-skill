from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import DOSDetector


def _make_response(text, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_dos_xml_endpoint():
    detector = DOSDetector(timeout=5)
    resp = _make_response("<?xml version='1.0'?><root>data</root>", headers={"Content-Type": "application/xml"})

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/data.xml")
    dos = [f for f in findings if f.category == "dos_xml"]
    assert len(dos) >= 1


def test_dos_upload_endpoint():
    detector = DOSDetector(timeout=5)
    resp = _make_response('<html><form><input type="file" name="upload" /></form></html>', headers={"Content-Type": "text/html"})

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/upload")
    dos = [f for f in findings if f.category == "dos_upload"]
    assert len(dos) >= 1


def test_dos_normal_page():
    detector = DOSDetector(timeout=5)
    resp = _make_response("<html><body>Hello world</body></html>", headers={"Content-Type": "text/html"})

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    dos_xml = [f for f in findings if f.category == "dos_xml"]
    dos_upload = [f for f in findings if f.category == "dos_upload"]
    assert dos_xml == []
    assert dos_upload == []

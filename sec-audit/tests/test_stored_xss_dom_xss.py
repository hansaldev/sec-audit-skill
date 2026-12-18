from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import StoredXSSAndDOMXSSDetector


def _make_response(text, headers=None, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_stored_xss_detector_flags_stored_payload():
    detector = StoredXSSAndDOMXSSDetector(timeout=5)

    html = "<html><body><div><script>alert(1)</script></div></body></html>"
    resp = _make_response(html)

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    stored = [f for f in findings if f.category == "stored_xss"]
    assert len(stored) >= 1
    assert stored[0].severity.value == "high"


def test_dom_xss_detector_flags_innerhtml_sink():
    detector = StoredXSSAndDOMXSSDetector(timeout=5)

    main_html = '<html><body><script src="/app.js"></script></body></html>'
    js_content = 'element.innerHTML = userInput;'

    def fake_get(url, timeout=None):
        if url == "https://example.com/page":
            resp = _make_response(main_html)
            return resp
        if "app.js" in url:
            resp = _make_response(js_content)
            return resp
        resp = _make_response("<html></html>")
        return resp

    def fake_session_get(url, timeout=None):
        if "app.js" in url:
            resp = _make_response(js_content)
            return resp
        resp = _make_response("<html></html>")
        return resp

    with patch("requests.get", side_effect=fake_get), \
         patch("requests.Session.get", side_effect=fake_session_get):
        findings = detector.scan("https://example.com/page")
    dom = [f for f in findings if f.category == "dom_xss"]
    assert len(dom) >= 1
    assert dom[0].severity.value == "medium"


def test_stored_xss_no_payload_returns_no_stored_findings():
    detector = StoredXSSAndDOMXSSDetector(timeout=5)
    resp = _make_response("<html><body>Hello world</body></html>")

    with patch("requests.Session.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    stored = [f for f in findings if f.category == "stored_xss"]
    assert stored == []

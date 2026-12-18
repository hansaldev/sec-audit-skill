from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import BusinessLogicDetector


def _make_response(text, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_business_logic_price_manipulation():
    detector = BusinessLogicDetector(timeout=5)

    def fake_get(url, params=None, timeout=None):
        if params and params.get("price") == ["0"]:
            resp = _make_response("Price set to 0", status_code=200)
            return resp
        return _make_response("Price: 100", status_code=200)

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/product?price=100")
    bl = [f for f in findings if f.category == "business_logic_price"]
    assert len(bl) >= 1


def test_business_logic_id_enum():
    detector = BusinessLogicDetector(timeout=5)

    def fake_get(url, params=None, timeout=None):
        if params and params.get("id") == ["999999"]:
            return _make_response("Order 999999 details", status_code=200)
        return _make_response("Order 1 details", status_code=200)

    with patch("requests.Session.get", side_effect=fake_get):
        findings = detector.scan("https://example.com/order?id=1")
    bl = [f for f in findings if f.category == "business_logic_id_enum"]
    assert len(bl) >= 1


def test_business_logic_no_params():
    detector = BusinessLogicDetector(timeout=5)
    findings = detector.scan("https://example.com/page")
    assert findings == []

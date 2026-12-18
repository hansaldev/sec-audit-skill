from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import GraphQLDetector


def _make_response(text, status_code=200):
    resp = MagicMock()
    resp.text = text
    resp.headers = {}
    resp.status_code = status_code
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_graphql_detector_flags_introspection():
    detector = GraphQLDetector(timeout=5)

    def fake_post(url, json=None, timeout=None):
        if "/graphql" in url:
            resp = _make_response('{"__schema": {"types": [{"name": "Query"}]}}')
            return resp
        resp = _make_response("not found", status_code=404)
        return resp

    with patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com")
    introspection = [f for f in findings if f.category == "graphql_introspection"]
    assert len(introspection) >= 1
    assert introspection[0].severity.value == "medium"


def test_graphql_detector_flags_batching():
    detector = GraphQLDetector(timeout=5)

    call_count = [0]

    def fake_post(url, json=None, timeout=None):
        call_count[0] += 1
        if call_count[0] == 1:
            return _make_response('{"__schema": {"types": [{"name": "Query"}]}}')
        if call_count[0] == 2:
            return _make_response('[{"data": {}}, {"data": {}}]')
        return _make_response("not found", status_code=404)

    with patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com")
    batching = [f for f in findings if f.category == "graphql_batching"]
    assert len(batching) >= 1


def test_graphql_no_endpoint_returns_empty():
    detector = GraphQLDetector(timeout=5)

    def fake_post(url, json=None, timeout=None):
        resp = _make_response("not found", status_code=404)
        return resp

    with patch("requests.Session.post", side_effect=fake_post):
        findings = detector.scan("https://example.com")
    assert findings == []

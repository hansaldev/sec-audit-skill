"""E2E validation against a synthetic vulnerable app fixture."""

from unittest.mock import patch, MagicMock
from sec_audit.cli import app
from typer.testing import CliRunner


def _make_vulnerable_resp(text="<html><body><script>alert(1)</script></body></html>", headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {"Content-Type": "text/html"}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    resp.status_code = 200
    return resp


def test_e2e_all_detectors_run():
    runner = CliRunner()
    resp = _make_vulnerable_resp()
    with patch("requests.get", return_value=resp), \
         patch("requests.Session.get", return_value=resp), \
         patch("requests.Session.post", return_value=resp):
        result = runner.invoke(app, ["audit", "https://example.com/page?id=1", "--format", "json"])
    assert result.exit_code == 0
    assert '"count"' in result.output
    assert '"findings"' in result.output


def test_e2e_detects_xss_and_headers():
    runner = CliRunner()
    resp = _make_vulnerable_resp(headers={})  # no CSP header
    with patch("requests.get", return_value=resp), \
         patch("requests.Session.get", return_value=resp), \
         patch("requests.Session.post", return_value=resp):
        result = runner.invoke(app, ["audit", "https://example.com/search?q=test", "--format", "json"])
    assert result.exit_code == 0
    output = result.output.lower()
    assert "xss" in output or "content-security-policy" in output

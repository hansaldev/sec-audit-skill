from typer.testing import CliRunner
from unittest.mock import patch, MagicMock
from sec_audit.cli import app


def _mock_resp(text="<html></html>", headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    resp.status_code = 200
    return resp


def test_cli_audit_text():
    runner = CliRunner()
    with patch("requests.get", return_value=_mock_resp()), \
         patch("requests.Session.get", return_value=_mock_resp()):
        result = runner.invoke(app, ["audit", "https://example.com", "--format", "text"])
    assert result.exit_code == 0
    assert "Security Audit Findings" in result.output or "No findings" in result.output

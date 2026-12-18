from unittest.mock import patch, MagicMock
from sec_audit.detectors.expanded import SensitiveDataExposureDetector


def _make_response(text, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.headers = headers or {}
    resp.elapsed = MagicMock()
    resp.elapsed.total_seconds.return_value = 0.1
    return resp


def test_sensitive_data_exposure_detector_flags_ssn():
    detector = SensitiveDataExposureDetector(timeout=5)
    resp = _make_response("User SSN: 123-45-6789")

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    sde = [f for f in findings if f.category == "sensitive_data_exposure"]
    assert len(sde) >= 1
    assert sde[0].severity.value == "high"


def test_sensitive_data_exposure_detector_flags_credit_card():
    detector = SensitiveDataExposureDetector(timeout=5)
    resp = _make_response("Card: 4532-1234-5678-9012")

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    sde = [f for f in findings if f.category == "sensitive_data_exposure"]
    assert len(sde) >= 1


def test_sensitive_data_exposure_detector_flags_api_key():
    detector = SensitiveDataExposureDetector(timeout=5)
    resp = _make_response("apiKey = 'sk-1234567890abcdef1234567890'")

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    secret = [f for f in findings if f.category == "exposed_secret"]
    assert len(secret) >= 1
    assert secret[0].severity.value == "critical"


def test_sensitive_data_exposure_detector_no_sensitive_data():
    detector = SensitiveDataExposureDetector(timeout=5)
    resp = _make_response("<html><body>Hello world</body></html>")

    with patch("requests.get", return_value=resp):
        findings = detector.scan("https://example.com/page")
    sde = [f for f in findings if f.category == "sensitive_data_exposure"]
    secret = [f for f in findings if f.category == "exposed_secret"]
    assert sde == []
    assert secret == []

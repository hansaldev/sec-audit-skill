from unittest.mock import patch, MagicMock
from sec_audit.detectors.extra_detectors import SubdomainTakeoverDetector


def test_subdomain_takeover_no_dns_module():
    detector = SubdomainTakeoverDetector(timeout=5)
    # When dns.resolver is not available, should handle gracefully
    findings = detector.scan("https://example.com")
    assert isinstance(findings, list)
    assert findings == []  # dnspython not installed, no CNAME check possible

from sec_audit.types import Finding, Severity


def test_finding_creation():
    f = Finding(
        id="XSS-001",
        title="Reflected XSS in search parameter",
        severity=Severity.HIGH,
        category="xss",
        evidence={"url": "...", "payload": "..."},
        remediation="Encode user input",
        target_url="https://example.com/search",
    )
    assert f.severity == Severity.HIGH
    assert f.category == "xss"
    assert f.confidence == 0.8


def test_severity_ordering():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.LOW.value == "low"

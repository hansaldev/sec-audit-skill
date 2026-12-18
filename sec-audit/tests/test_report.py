from sec_audit.store import FindingStore
from sec_audit.report import ReportGenerator
from sec_audit.types import Finding, Severity


def test_report_text_no_findings():
    store = FindingStore()
    report = ReportGenerator(store)
    assert report.generate() == "No findings."


def test_report_json():
    store = FindingStore()
    f = Finding(
        id="T-1", title="t", severity=Severity.HIGH, category="xss",
        evidence={}, remediation="r", target_url="https://example.com",
    )
    store.add(f)
    report = ReportGenerator(store)
    out = report.generate(format="json")
    assert '"count": 1' in out
    assert '"category": "xss"' in out

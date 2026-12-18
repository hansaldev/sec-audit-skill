from sec_audit.store import FindingStore
from sec_audit.types import Finding, Severity


def test_store_add_and_all():
    store = FindingStore()
    f = Finding(
        id="T-1", title="t", severity=Severity.HIGH, category="xss",
        evidence={}, remediation="r", target_url="https://example.com",
    )
    store.add(f)
    assert store.count() == 1
    assert len(store.all()) == 1


def test_store_by_category():
    store = FindingStore()
    f = Finding(
        id="T-1", title="t", severity=Severity.HIGH, category="xss",
        evidence={}, remediation="r", target_url="https://example.com",
    )
    store.add(f)
    assert len(store.by_category("xss")) == 1
    assert len(store.by_category("sqli")) == 0

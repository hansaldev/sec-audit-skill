# Sub-plan 1: Scaffold

**Files:**
- Create: `sec_audit/__init__.py`
- Create: `sec_audit/types.py` — `Finding`, `Severity`, `Detector` protocol
- Create: `sec_audit/store.py` — `FindingStore`
- Create: `sec_audit/report.py` — `ReportGenerator`
- Create: `sec_audit/cli.py` — typer app
- Create: `tests/test_types.py`
- Create: `tests/test_store.py`
- Create: `tests/test_report.py`
- Modify: `pyproject.toml`

**Interfaces:**
- `Severity` enum: LOW, MEDIUM, HIGH, CRITICAL
- `Finding` pydantic model: id, title, severity, category, evidence (dict), remediation, target_url, confidence (float)
- `Detector` protocol: `scan(target: str) -> List[Finding]`
- `FindingStore.add(finding)`, `FindingStore.all()`, `FindingStore.by_category()`
- `ReportGenerator.generate(store, format) -> str`
- CLI: `sec-audit audit --target URL --include cats --exclude cats --format json|text --output FILE --loop N`

**Tasks:**
1. Write failing tests for types/store/report/cli
2. Implement types.py, store.py, report.py, cli.py skeleton
3. Run tests, verify pass
4. Commit

Confirm to proceed with sub-plan 1 implementation.
"""Finding store for aggregating detector results."""

from typing import Dict, List
from .types import Finding


class FindingStore:
    def __init__(self) -> None:
        self._findings: List[Finding] = []

    def add(self, finding: Finding) -> None:
        self._findings.append(finding)

    def all(self) -> List[Finding]:
        return list(self._findings)

    def by_category(self, category: str) -> List[Finding]:
        return [f for f in self._findings if f.category == category]

    def by_severity(self, severity) -> List[Finding]:
        return [f for f in self._findings if f.severity == severity]

    def count(self) -> int:
        return len(self._findings)

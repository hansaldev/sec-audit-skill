"""Report generator for security audit findings."""

import json
from typing import List
from rich.console import Console
from rich.table import Table
from .store import FindingStore
from .types import Finding, Severity


class ReportGenerator:
    def __init__(self, store: FindingStore) -> None:
        self.store = store

    def generate(self, format: str = "text") -> str:
        if format == "json":
            return self._json()
        return self._text()

    def _json(self) -> str:
        findings = [f.model_dump() for f in self.store.all()]
        return json.dumps({"findings": findings, "count": len(findings)}, indent=2)

    def _text(self) -> str:
        console = Console()
        findings = self.store.all()
        if not findings:
            return "No findings."
        table = Table(title="Security Audit Findings")
        table.add_column("Severity", style="bold")
        table.add_column("Category")
        table.add_column("Title")
        table.add_column("Target")
        sev_style = {
            Severity.CRITICAL: "red",
            Severity.HIGH: "orange3",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "green",
        }
        for f in findings:
            table.add_row(
                f.severity.value,
                f.category,
                f.title,
                f.target_url,
                style=sev_style.get(f.severity, "white"),
            )
        with console.capture() as capture:
            console.print(table)
        return capture.get()

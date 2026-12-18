"""CLI entry point for sec-audit."""

import typer
from .store import FindingStore
from .report import ReportGenerator
from .detectors.browser_logs import BrowserLogDetector
from .detectors.sqli import SQLiDetector
from .detectors.xss import XSSDetector
from .detectors.headers import HeaderDetector
from .detectors.misc import MiscDetector
from .detectors.expanded import (
    CommandInjectionDetector,
    PathTraversalDetector,
    NoSQLInjectionDetector,
    XXEDetector,
    SSRFDetector,
    CSRFDetector,
    OpenRedirectDetector,
    ClickjackingDetector,
    CORSDetector,
    StoredXSSAndDOMXSSDetector,
    SSTIDetector,
    IDORDetector,
    JWTDetector,
    GraphQLDetector,
    HTTPRequestSmugglingDetector,
    FileUploadDetector,
    CachePoisoningDetector,
    SensitiveDataExposureDetector,
    LDAPInjectionDetector,
)
from .detectors.extra_detectors import (
    AuthenticationDetector,
    SSLLDetector,
    SubdomainTakeoverDetector,
    RaceConditionDetector,
    BusinessLogicDetector,
    DOSDetector,
    WeakPasswordDetector,
    AdminPanelDetector,
    UsedPasswordDetector,
)

app = typer.Typer(help="Comprehensive security audit CLI")

DETECTOR_REGISTRY = {
    "browser_logs": BrowserLogDetector,
    "sqli": SQLiDetector,
    "xss": XSSDetector,
    "headers": HeaderDetector,
    "misc": MiscDetector,
    "cmd_injection": CommandInjectionDetector,
    "path_traversal": PathTraversalDetector,
    "nosql_injection": NoSQLInjectionDetector,
    "xxe": XXEDetector,
    "ssrf": SSRFDetector,
    "csrf": CSRFDetector,
    "open_redirect": OpenRedirectDetector,
    "clickjacking": ClickjackingDetector,
    "cors": CORSDetector,
    "stored_xss_dom_xss": StoredXSSAndDOMXSSDetector,
    "ssti": SSTIDetector,
    "idor": IDORDetector,
    "jwt": JWTDetector,
    "graphql": GraphQLDetector,
    "http_request_smuggling": HTTPRequestSmugglingDetector,
    "file_upload": FileUploadDetector,
    "cache_poisoning": CachePoisoningDetector,
    "sensitive_data_exposure": SensitiveDataExposureDetector,
    "ldap_injection": LDAPInjectionDetector,
    "authentication": AuthenticationDetector,
    "ssl_tls": SSLLDetector,
    "subdomain_takeover": SubdomainTakeoverDetector,
    "race_condition": RaceConditionDetector,
    "business_logic": BusinessLogicDetector,
    "dos": DOSDetector,
    "weak_password": WeakPasswordDetector,
    "admin_panel_reachable": AdminPanelDetector,
    "used_password": UsedPasswordDetector,
}


@app.command()
def version() -> None:
    """Show version."""
    from . import __version__
    typer.echo(f"sec-audit {__version__}")


@app.command()
def audit(
    target: str = typer.Argument(..., help="Target URL to audit"),
    include: str = typer.Option("", help="Comma-separated detector categories to include"),
    exclude: str = typer.Option("", help="Comma-separated detector categories to exclude"),
    format: str = typer.Option("text", help="Output format: json, text, or md"),
    output: str = typer.Option("", help="Write report to file instead of stdout"),
    loop: int = typer.Option(1, help="Number of audit iterations (1 or more)"),
) -> None:
    include_set = {c.strip() for c in include.split(",") if c.strip()} if include else set(DETECTOR_REGISTRY.keys())
    exclude_set = {c.strip() for c in exclude.split(",") if c.strip()} if exclude else set()
    enabled = {cat: cls for cat, cls in DETECTOR_REGISTRY.items()
               if cat in include_set and cat not in exclude_set}

    store = FindingStore()
    for iteration in range(max(1, loop)):
        for cat, cls in enabled.items():
            try:
                detector = cls()
                findings = detector.scan(target)
                for f in findings:
                    store.add(f)
            except Exception:
                continue

    report = ReportGenerator(store)
    result = report.generate(format=format)
    if output:
        with open(output, "w") as f:
            f.write(result)
    else:
        typer.echo(result)


if __name__ == "__main__":
    app()

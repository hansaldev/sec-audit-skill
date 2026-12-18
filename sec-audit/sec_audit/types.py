"""Shared types for sec_audit detectors."""

from enum import Enum
from typing import List, Protocol, runtime_checkable
from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    evidence: dict = Field(default_factory=dict)
    remediation: str
    target_url: str
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


@runtime_checkable
class Detector(Protocol):
    def scan(self, target: str) -> List[Finding]:
        ...

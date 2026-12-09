from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 18,
    Severity.MEDIUM: 9,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line: int
    category: str
    evidence: str
    remediation: str
    framework_ref: str = "OWASP-MCP-01"


@dataclass
class ScanReport:
    target: str
    files_scanned: int
    findings: List[Finding] = field(default_factory=list)
    trust_score: int = 100
    grade: str = "A+"
    gate_status: str = "PASS"
    duration_ms: float = 0.0

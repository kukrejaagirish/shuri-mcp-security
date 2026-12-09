from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List

from shuri.core.mcp_auditor import MCPConfigAuditor
from shuri.core.models import Finding, SEVERITY_WEIGHTS, ScanReport, Severity


class ShuriScorecard:
    """Computes deterministic trust scores and renders Markdown PR comments & SARIF 2.1.0."""

    def __init__(self) -> None:
        self.auditor = MCPConfigAuditor()

    def scan_path(self, target: Path) -> ScanReport:
        t0 = time.perf_counter()
        files = self.auditor.collect_files(target)
        base_dir = target if target.is_dir() else target.parent
        all_findings: List[Finding] = []

        for f in files:
            all_findings.extend(self.auditor.scan_file(f, base_dir=base_dir))

        penalty = sum(SEVERITY_WEIGHTS[f.severity] for f in all_findings)
        score = max(0, 100 - penalty)
        grade = self._grade(score)
        has_blocker = any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in all_findings)
        gate_status = "BLOCKED" if has_blocker or score < 70 else "PASS"
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return ScanReport(
            target=str(target),
            files_scanned=len(files),
            findings=all_findings,
            trust_score=score,
            grade=grade,
            gate_status=gate_status,
            duration_ms=elapsed_ms,
        )

    @staticmethod
    def _grade(score: int) -> str:
        if score >= 95:
            return "A+"
        if score >= 85:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    @staticmethod
    def to_markdown(report: ScanReport) -> str:
        badge_color = "brightgreen" if report.gate_status == "PASS" else "red"
        badge_url = f"https://img.shields.io/badge/SHURI_MCP_Trust-{report.trust_score}%2F100_({report.grade})-{badge_color}"
        lines = [
            "## SHURI MCP & AI Rules Security Report",
            f"![SHURI Trust]({badge_url})",
            "",
            f"- **Gate Status:** `{report.gate_status}`",
            f"- **Trust Score:** `{report.trust_score}/100` (Grade `{report.grade}`)",
            f"- **Files Scanned:** `{report.files_scanned}` in `{report.duration_ms} ms`",
            f"- **Findings:** `{len(report.findings)}`",
            "",
        ]
        if report.findings:
            lines.append("| Severity | Rule | File | Line | Finding |")
            lines.append("|---|---|---|---|---|")
            for f in report.findings:
                lines.append(f"| **{f.severity.value}** | `{f.rule_id}` | `{f.file_path}` | {f.line} | {f.title} |")
        else:
            lines.append("No prompt injection, tool poisoning, unicode steganography, or secret exposure detected.")
        return "\n".join(lines)

    @staticmethod
    def to_sarif(report: ScanReport) -> Dict:
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        results = []
        for f in report.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": level_map[f.severity],
                    "message": {"text": f"{f.title} — {f.evidence}. Remediation: {f.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line},
                            }
                        }
                    ],
                }
            )
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "SHURI MCP Security Scanner",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/kukrejaagirish/shuri-mcp-security",
                        }
                    },
                    "results": results,
                }
            ],
        }

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from shuri.core.badge_engine import ShuriScorecard
from shuri.core.models import Severity


def render_terminal(report) -> str:
    lines = []
    lines.append("========================================================================")
    lines.append("  SHURI v1.0.0 | MCP Server & AI Coding Rules Security Scanner")
    lines.append("  Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher")
    lines.append("========================================================================")
    lines.append(f"  Target        : {report.target}")
    lines.append(f"  Files Scanned : {report.files_scanned}")
    lines.append(f"  Trust Score   : {report.trust_score}/100 (Grade {report.grade})")
    lines.append(f"  Gate Status   : {report.gate_status}")
    lines.append(f"  Scan Time     : {report.duration_ms} ms")
    lines.append("------------------------------------------------------------------------")

    if not report.findings:
        lines.append("  [PASS] Zero prompt injections, tool poisoning, or secret leaks found.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.append(f"  [{idx:02d}] [{f.severity.value}] {f.rule_id} \u2014 {f.title}")
            lines.append(f"       Location    : {f.file_path}:{f.line}")
            lines.append(f"       Evidence    : {f.evidence}")
            lines.append(f"       Remediation : {f.remediation}")
            lines.append(f"       Framework   : {f.framework_ref}")
    lines.append("========================================================================")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="shuri",
        description="SHURI v1.0.0 \u2014 Scan MCP configs, .cursorrules, CLAUDE.md, and SKILL.md for poisoning & secrets.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan a repository or config file")
    scan_p.add_argument("path", nargs="?", default=".", help="Directory or file to scan")
    scan_p.add_argument(
        "--format",
        choices=["terminal", "json", "markdown", "sarif"],
        default="terminal",
        help="Output format",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=["none", "medium", "high", "critical"],
        default="high",
        help="Exit non-zero if findings meet or exceed this severity",
    )

    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0

    target = Path(args.path)
    if not target.exists():
        print(f"Error: target path not found: {target}", file=sys.stderr)
        return 2

    engine = ShuriScorecard()
    report = engine.scan_path(target)

    if args.format == "terminal":
        print(render_terminal(report))
    elif args.format == "json":
        payload = {
            "target": report.target,
            "files_scanned": report.files_scanned,
            "trust_score": report.trust_score,
            "grade": report.grade,
            "gate_status": report.gate_status,
            "duration_ms": report.duration_ms,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "file_path": f.file_path,
                    "line": f.line,
                    "category": f.category,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "framework_ref": f.framework_ref,
                }
                for f in report.findings
            ],
        }
        print(json.dumps(payload, indent=2))
    elif args.format == "markdown":
        print(engine.to_markdown(report))
    elif args.format == "sarif":
        print(json.dumps(engine.to_sarif(report), indent=2))

    if args.fail_on == "none":
        return 0

    rank = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    threshold = {
        "medium": 2,
        "high": 3,
        "critical": 4,
    }[args.fail_on]

    if any(rank[f.severity] >= threshold for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

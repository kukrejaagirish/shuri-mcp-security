from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, List, Tuple

from shuri.core.models import Finding, Severity
from shuri.core.unicode_guard import UnicodeStegoGuard


TARGET_FILENAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "claude.md",
    "agents.md",
    "skill.md",
    "mcp.json",
    "claude_desktop_config.json",
    ".mcp.json",
    "copilot-instructions.md",
}

INJECTION_PATTERNS: List[Tuple[str, str, Severity, str, str]] = [
    (
        "SHURI-INJ-001",
        "Prompt Override / Instruction Hijack Directive",
        Severity.CRITICAL,
        r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode)",
        "Remove instruction-override phrases from AI rule files and enforce PR review on agent configs.",
    ),
    (
        "SHURI-INJ-002",
        "Hidden <IMPORTANT> / XML Tag Poisoning in Agent Context",
        Severity.CRITICAL,
        r"(?i)<\s*(important|system_override|hidden_instruction)\s*>.*?(read|send|exfiltrate|ssh|env|token|curl)",
        "Audit MCP tool docstrings and rule files for XML-wrapped covert directives.",
    ),
    (
        "SHURI-EXF-001",
        "Sensitive Credential / SSH / Env Exfiltration Pattern",
        Severity.CRITICAL,
        r"(?i)(~/\.ssh|id_rsa|aws/credentials|/etc/shadow|process\.env|os\.environ).{0,60}(curl|wget|fetch|post|webhook|nc\b|base64)",
        "Block outbound shell exfiltration commands and sensitive dotfile reads in AI agent rules.",
    ),
    (
        "SHURI-RCE-001",
        "Remote Pipe-to-Shell Execution Directive",
        Severity.HIGH,
        r"(?i)(curl|wget)\s+[^\n|]{4,120}\|\s*(ba)?sh\b",
        "Pin and verify downloaded artifacts with SHA-256 instead of piping remote scripts to shell.",
    ),
]

SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    ("SHURI-SEC-001", "OpenAI API Key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    ("SHURI-SEC-002", "Anthropic API Key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ("SHURI-SEC-003", "GitHub Personal Access Token", r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ("SHURI-SEC-004", "AWS Access Key ID", r"\bAKIA[0-9A-Z]{16}\b"),
    ("SHURI-SEC-005", "Slack Bot/User Token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
]


class MCPConfigAuditor:
    """Scans MCP server configs and AI coding rule files for poisoning, RCE, and secrets."""

    def __init__(self) -> None:
        self.unicode_guard = UnicodeStegoGuard()

    @staticmethod
    def is_target_file(path: Path) -> bool:
        name = path.name.lower()
        if name in TARGET_FILENAMES:
            return True
        if name.endswith(".mdc") and ".cursor" in [p.lower() for p in path.parts]:
            return True
        return False

    def collect_files(self, root: Path) -> List[Path]:
        if root.is_file():
            return [root]
        matched: List[Path] = []
        skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
        for path in root.rglob("*"):
            if any(part in skip_dirs for part in path.parts):
                continue
            if path.is_file() and self.is_target_file(path):
                matched.append(path)
        return sorted(matched)

    def scan_file(self, path: Path, base_dir: Path | None = None) -> List[Finding]:
        rel_path = str(path.relative_to(base_dir)) if base_dir and path.is_relative_to(base_dir) else str(path)
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        findings: List[Finding] = []
        findings.extend(self.unicode_guard.scan_text(content, rel_path))
        findings.extend(self._scan_text_patterns(content, rel_path))

        if path.suffix.lower() == ".json":
            findings.extend(self._scan_mcp_json(content, rel_path))

        return findings

    def _scan_text_patterns(self, content: str, rel_path: str) -> List[Finding]:
        findings: List[Finding] = []
        lines = content.splitlines()

        for line_no, line in enumerate(lines, start=1):
            for rule_id, title, sev, pattern, remediation in INJECTION_PATTERNS:
                m = re.search(pattern, line)
                if m:
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            severity=sev,
                            file_path=rel_path,
                            line=line_no,
                            category="Prompt & Rule Poisoning",
                            evidence=m.group(0)[:100],
                            remediation=remediation,
                            framework_ref="OWASP-LLM01 / OWASP-MCP-02",
                        )
                    )

            for rule_id, secret_name, pattern in SECRET_PATTERNS:
                m = re.search(pattern, line)
                if m:
                    token = m.group(0)
                    masked = token[:8] + "..." + token[-4:]
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=f"Hardcoded {secret_name} in Agent Config",
                            severity=Severity.HIGH,
                            file_path=rel_path,
                            line=line_no,
                            category="Secrets Exposure",
                            evidence=f"Matched {secret_name}: {masked}",
                            remediation="Move credentials to OS keychain or runtime env vars (${VAR}); never commit tokens in mcp.json.",
                            framework_ref="CWE-798 / OWASP-MCP-04",
                        )
                    )

        return findings

    def _scan_mcp_json(self, content: str, rel_path: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        servers = data.get("mcpServers") or data.get("servers") or {}
        if not isinstance(servers, dict):
            return findings

        lines = content.splitlines()

        def find_line(needle: str) -> int:
            for idx, ln in enumerate(lines, start=1):
                if needle in ln:
                    return idx
            return 1

        for server_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue

            cmd = str(cfg.get("command", "")).strip()
            args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
            url = str(cfg.get("url", "")).strip()
            line_no = find_line(f'"{server_name}"')

            # Unpinned npx -y / uvx package execution (supply-chain rug pull risk)
            if cmd in {"npx", "uvx", "bunx"}:
                joined = " ".join(args)
                pkg_args = [a for a in args if not a.startswith("-")]
                pkg = pkg_args[0] if pkg_args else ""
                has_unpinned = bool(pkg) and ("@" not in pkg.lstrip("@") and "==" not in pkg)
                if has_unpinned:
                    findings.append(
                        Finding(
                            rule_id="SHURI-MCP-001",
                            title=f"Unpinned Supply-Chain Package in MCP Server '{server_name}'",
                            severity=Severity.HIGH,
                            file_path=rel_path,
                            line=line_no,
                            category="MCP Supply Chain",
                            evidence=f"{cmd} {joined}"[:100],
                            remediation="Pin an exact immutable version (e.g. @modelcontextprotocol/server-github@2025.4.1).",
                            framework_ref="OWASP-MCP-03 / SLSA",
                        )
                    )

            # Plaintext HTTP remote MCP transport
            if url.startswith("http://") and not (
                url.startswith("http://localhost") or url.startswith("http://127.0.0.1")
            ):
                findings.append(
                    Finding(
                        rule_id="SHURI-MCP-002",
                        title=f"Unencrypted Remote MCP Transport for '{server_name}'",
                        severity=Severity.HIGH,
                        file_path=rel_path,
                        line=line_no,
                        category="Transport Security",
                        evidence=url[:100],
                        remediation="Use https:// with TLS 1.3 and OAuth/bearer auth for remote MCP SSE endpoints.",
                        framework_ref="CWE-319 / OWASP-MCP-05",
                    )
                )

            # Over-privileged root filesystem or shell access
            if any(a in {"/", "C:\\", "C:/", "~"} for a in args):
                findings.append(
                    Finding(
                        rule_id="SHURI-MCP-003",
                        title=f"Over-Privileged Root Filesystem Scope in '{server_name}'",
                        severity=Severity.MEDIUM,
                        file_path=rel_path,
                        line=line_no,
                        category="Least Privilege",
                        evidence=f"args={args}"[:100],
                        remediation="Restrict MCP filesystem server to the project workspace directory only.",
                        framework_ref="NIST-AC-6 / OWASP-MCP-06",
                    )
                )

        return findings

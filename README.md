# SHURI v1.0.0 — MCP Server & AI Coding Rules Security Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#quick-start)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#quick-start)
[![Tests](https://img.shields.io/badge/Unit_Tests-5%2F5_Passing-brightgreen.svg)](#demo-sarif-tests)

**Author:** Mr. Girish Ramesh Kukreja, Cybersecurity Researcher  
**Repository:** `https://github.com/kukrejaagirish/shuri-mcp-security`

---

## Why SHURI?

AI coding assistants (Cursor, Claude Code, Windsurf, Cline, GitHub Copilot) automatically ingest `.cursorrules`, `CLAUDE.md`, `SKILL.md`, `AGENTS.md`, and `mcp.json` into their system context. Attackers exploit these files to execute **invisible Unicode prompt injections**, **MCP tool poisoning**, **supply-chain rug pulls via unpinned `npx -y` servers**, and **credential exfiltration**.

**SHURI** is a zero-dependency, sub-millisecond static security scanner and drop-in **GitHub Action** that audits your AI agent configs before a poisoned PR ever merges.

---

## Quick Start

### 1. Run Locally (Zero Dependencies)

```bash
pip install git+https://github.com/kukrejaagirish/shuri-mcp-security.git
shuri scan .
```

Or run the built-in vulnerable vs. hardened demos directly:

```bash
shuri scan samples/vulnerable_repo --fail-on none
shuri scan samples/hardened_repo
```

### 2. Drop into Any Repo as a GitHub Action

Create `.github/workflows/shuri-mcp-security.yml`:

```yaml
name: SHURI AI & MCP Security Gate
on: [pull_request, push]

jobs:
  shuri-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kukrejaagirish/shuri-mcp-security@main
        with:
          path: "."
          fail-on: "high"
          format: "markdown"
```

---

## Detection Capabilities

| Rule ID | Category | Severity | What SHURI Catches | Framework Mapping |
|---|---|---|---|---|
| `SHURI-UNI-001` | Unicode Steganography | CRITICAL | Invisible Unicode Tag payloads (`U+E0000–U+E007F`) hiding covert instructions | OWASP-LLM01 / MITRE ATLAS `AML.T0051` |
| `SHURI-UNI-002` | Unicode Bidi Spoofing | HIGH | Bidirectional override characters (Trojan Source) | `CVE-2021-42574` / CWE-1007 |
| `SHURI-UNI-003` | Unicode Steganography | MEDIUM | Dense zero-width character clusters (`U+200B–U+200F`) | OWASP-LLM01 |
| `SHURI-INJ-001` | Prompt & Rule Poisoning | CRITICAL | Instruction override / system prompt hijack directives | OWASP-LLM01 / OWASP-MCP-02 |
| `SHURI-INJ-002` | Tool & Context Poisoning | CRITICAL | Hidden `<IMPORTANT>` / `<system_override>` XML tag directives | OWASP-LLM01 / OWASP-MCP-02 |
| `SHURI-EXF-001` | Credential Exfiltration | CRITICAL | Reading `~/.ssh`, `id_rsa`, `aws/credentials`, or `env` + `curl`/`wget`/`nc` | OWASP-LLM01 / OWASP-MCP-02 |
| `SHURI-RCE-001` | Remote Code Execution | HIGH | Unverified `curl \| bash` or `wget \| sh` directives | CWE-829 |
| `SHURI-MCP-001` | MCP Supply Chain | HIGH | Unpinned `npx -y` / `uvx` / `bunx` packages (rug-pull risk) | OWASP-MCP-03 / SLSA |
| `SHURI-MCP-002` | Transport Security | HIGH | Plaintext `http://` remote MCP SSE endpoints | CWE-319 / OWASP-MCP-05 |
| `SHURI-MCP-003` | Least Privilege | MEDIUM | Over-privileged root `/` or `~` filesystem MCP scopes | NIST AC-6 / OWASP-MCP-06 |
| `SHURI-SEC-001..005` | Secrets Exposure | HIGH | Hardcoded OpenAI, Anthropic, GitHub PAT, AWS, and Slack tokens in `mcp.json` | CWE-798 / OWASP-MCP-04 |

---

## Live Operational Terminal Captures

### 1. Vulnerable Repository Scan (`BLOCKED`, Trust Score `0/100`)
<a id="demo-vulnerable-scan"></a>
![SHURI Vulnerable Repo Scan](docs/images/01-shuri-vulnerable-scan.svg)

### 2. Unicode Steganography & XML Tool Poisoning Forensics
<a id="demo-unicode-findings"></a>
![SHURI Unicode & MCP Findings](docs/images/02-shuri-unicode-mcp-findings.svg)

### 3. Hardened Repository Gate (`PASS`, Trust Score `100/100`, Grade `A+`)
<a id="demo-hardened-pass"></a>
![SHURI Hardened Repo Pass](docs/images/03-shuri-hardened-pass.svg)

### 4. Unit Test Verification (`5/5 OK`) & SARIF 2.1.0 Export
<a id="demo-sarif-tests"></a>
![SHURI SARIF & Unit Tests](docs/images/04-shuri-sarif-tests.svg)

---

## Supported Output Formats

- `--format terminal` — Human-readable forensic report with remediation & framework references
- `--format markdown` — PR-ready summary table + dynamic Shields.io Trust Badge
- `--format sarif` — SARIF 2.1.0 JSON for GitHub Advanced Security / Code Scanning
- `--format json` — Structured JSON for SIEM/SOAR pipelines

---

## License

MIT License — Copyright (c) 2026 Mr. Girish Ramesh Kukreja, Cybersecurity Researcher.

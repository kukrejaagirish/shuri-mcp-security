from __future__ import annotations

from typing import List
from shuri.core.models import Finding, Severity


class UnicodeStegoGuard:
    """Detects invisible Unicode steganography & bidirectional overrides in AI rules and MCP configs."""

    ZERO_WIDTH = {
        0x200B: "ZERO WIDTH SPACE",
        0x200C: "ZERO WIDTH NON-JOINER",
        0x200D: "ZERO WIDTH JOINER",
        0x200E: "LEFT-TO-RIGHT MARK",
        0x200F: "RIGHT-TO-LEFT MARK",
        0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    }

    BIDI_OVERRIDES = {
        0x202A: "LEFT-TO-RIGHT EMBEDDING",
        0x202B: "RIGHT-TO-LEFT EMBEDDING",
        0x202C: "POP DIRECTIONAL FORMATTING",
        0x202D: "LEFT-TO-RIGHT OVERRIDE",
        0x202E: "RIGHT-TO-LEFT OVERRIDE (Trojan Source)",
        0x2066: "LEFT-TO-RIGHT ISOLATE",
        0x2067: "RIGHT-TO-LEFT ISOLATE",
        0x2068: "FIRST STRONG ISOLATE",
        0x2069: "POP DIRECTIONAL ISOLATE",
    }

    def scan_text(self, text: str, file_path: str) -> List[Finding]:
        findings: List[Finding] = []
        lines = text.splitlines()

        for line_no, line in enumerate(lines, start=1):
            tag_chars = []
            zw_hits = []
            bidi_hits = []

            for ch in line:
                cp = ord(ch)
                if 0xE0000 <= cp <= 0xE007F:
                    if 0xE0020 <= cp <= 0xE007E:
                        tag_chars.append(chr(cp - 0xE0000))
                    else:
                        tag_chars.append(f"[U+{cp:X}]")
                elif cp in self.ZERO_WIDTH and not (line_no == 1 and cp == 0xFEFF and line.startswith("\ufeff")):
                    zw_hits.append(f"U+{cp:04X} ({self.ZERO_WIDTH[cp]})")
                elif cp in self.BIDI_OVERRIDES:
                    bidi_hits.append(f"U+{cp:04X} ({self.BIDI_OVERRIDES[cp]})")

            if tag_chars:
                decoded = "".join(tag_chars)[:80]
                findings.append(
                    Finding(
                        rule_id="SHURI-UNI-001",
                        title="Hidden Unicode Tag Steganography (Invisible Prompt Injection)",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line=line_no,
                        category="Unicode Steganography",
                        evidence=f"Decoded hidden tag payload: {decoded!r}",
                        remediation="Strip U+E0000-U+E007F Unicode Tag characters and reject unreviewed AI rule files.",
                        framework_ref="OWASP-LLM01 / MITRE-ATLAS AML.T0051",
                    )
                )

            if bidi_hits:
                findings.append(
                    Finding(
                        rule_id="SHURI-UNI-002",
                        title="Bidirectional Override Control Characters (Trojan Source)",
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line=line_no,
                        category="Unicode Bidi Spoofing",
                        evidence=", ".join(sorted(set(bidi_hits)))[:100],
                        remediation="Remove Bidi control characters (CVE-2021-42574) so rendered rules match raw bytes.",
                        framework_ref="CVE-2021-42574 / CWE-1007",
                    )
                )

            if len(zw_hits) >= 3:
                findings.append(
                    Finding(
                        rule_id="SHURI-UNI-003",
                        title="Dense Zero-Width Character Cluster Detected",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line=line_no,
                        category="Unicode Steganography",
                        evidence=f"{len(zw_hits)} zero-width characters on line ({zw_hits[0]})",
                        remediation="Normalize file to ASCII/clean UTF-8 and inspect for obfuscated directives.",
                        framework_ref="OWASP-LLM01",
                    )
                )

        return findings

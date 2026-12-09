import json
import unittest
from pathlib import Path

from shuri.core.badge_engine import ShuriScorecard
from shuri.core.models import Severity
from shuri.core.unicode_guard import UnicodeStegoGuard


SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class TestShuriScanner(unittest.TestCase):
    def test_unicode_tag_steganography_detected(self):
        guard = UnicodeStegoGuard()
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "steal env")
        findings = guard.scan_text(f"normal line{hidden}", ".cursorrules")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SHURI-UNI-001")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertIn("steal env", findings[0].evidence)

    def test_bidi_override_trojan_source_detected(self):
        guard = UnicodeStegoGuard()
        findings = guard.scan_text("rule \u202eevil\u202c", "CLAUDE.md")
        self.assertTrue(any(f.rule_id == "SHURI-UNI-002" for f in findings))

    def test_vulnerable_sample_repo_blocked(self):
        engine = ShuriScorecard()
        report = engine.scan_path(SAMPLES / "vulnerable_repo")
        self.assertEqual(report.gate_status, "BLOCKED")
        self.assertLess(report.trust_score, 50)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("SHURI-UNI-001", rule_ids)
        self.assertIn("SHURI-INJ-002", rule_ids)
        self.assertIn("SHURI-SEC-003", rule_ids)
        self.assertIn("SHURI-MCP-001", rule_ids)
        self.assertIn("SHURI-MCP-002", rule_ids)
        self.assertIn("SHURI-MCP-003", rule_ids)

    def test_hardened_sample_repo_passes(self):
        engine = ShuriScorecard()
        report = engine.scan_path(SAMPLES / "hardened_repo")
        self.assertEqual(report.gate_status, "PASS")
        self.assertEqual(report.trust_score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertEqual(len(report.findings), 0)

    def test_sarif_and_markdown_outputs(self):
        engine = ShuriScorecard()
        report = engine.scan_path(SAMPLES / "vulnerable_repo")
        md = engine.to_markdown(report)
        self.assertIn("SHURI MCP & AI Rules Security Report", md)
        self.assertIn("BLOCKED", md)

        sarif = engine.to_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 5)


if __name__ == "__main__":
    unittest.main()

import json
import unittest

from bolareplay.checks import Finding
from bolareplay.cli import main, target_allowed
from bolareplay.replay import ReplayResult
from bolareplay.report import (build_report, render_json, render_markdown,
                               render_sarif, render_text, risk_score)

FAIL_FINDING = Finding(
    check_id="BOLA-002", title="Horizontal BOLA", passed=False,
    severity="critical",
    owasp="API1:2023 Broken Object Level Authorization",
    mitre="T1078 Valid Accounts",
    evidence="attacker read 3/3 records",
    remediation="enforce ownership")

PASS_FINDING = Finding(
    check_id="BOLA-001", title="Unauthenticated read", passed=True,
    severity="info",
    owasp="API1:2023 Broken Object Level Authorization",
    mitre="T1078 Valid Accounts",
    evidence="401 returned",
    remediation="require tokens")


class TestRiskScore(unittest.TestCase):
    def test_bounds(self):
        self.assertEqual(risk_score([PASS_FINDING]), 0)
        self.assertGreaterEqual(risk_score([FAIL_FINDING]), 40)
        self.assertLessEqual(risk_score([FAIL_FINDING] * 10), 100)

    def test_replay_bonus(self):
        result = ReplayResult(duration_seconds=10, accounts_created=2,
                              unique_records=25, population=25)
        self.assertEqual(risk_score([PASS_FINDING], result), 10)


class TestRenderers(unittest.TestCase):
    def setUp(self):
        self.replay = ReplayResult(
            duration_seconds=10, accounts_created=2, total_requests=100,
            successful_reads=25, unique_records=25, population=25,
            requests_per_second=10.0, full_harvest_seconds=9.5,
            data_types=["SA ID number", "phone number"])
        self.report = build_report("http://127.0.0.1:1",
                                   [FAIL_FINDING, PASS_FINDING],
                                   replay_result=self.replay)

    def test_json_roundtrip(self):
        parsed = json.loads(render_json(self.report))
        self.assertEqual(parsed["tool"], "BOLAReplay")
        self.assertEqual(len(parsed["findings"]), 2)
        self.assertEqual(parsed["replay"]["coverage_pct"], 100.0)

    def test_text_contains_score_and_headline(self):
        text = render_text(self.report)
        self.assertIn("RISK SCORE", text)
        self.assertIn("25 of 25", text)
        self.assertIn("[FAIL] BOLA-002", text)

    def test_markdown_table(self):
        md = render_markdown(self.report)
        self.assertIn("| Check |", md)
        self.assertIn("d6-replay", md)

    def test_sarif_structure(self):
        sarif = json.loads(render_sarif(self.report))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "BOLAReplay")
        self.assertEqual(len(run["results"]), 2)
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        self.assertEqual(levels["BOLA-001"], "none")
        self.assertEqual(levels["BOLA-002"], "error")


class TestTargetGuard(unittest.TestCase):
    def test_localhost_allowed(self):
        self.assertTrue(target_allowed("http://127.0.0.1:8000", False))
        self.assertTrue(target_allowed("http://localhost:8000", False))

    def test_remote_refused_without_flag(self):
        self.assertFalse(target_allowed("https://api.example.com", False))
        self.assertTrue(target_allowed("https://api.example.com", True))

    def test_scan_cli_refuses_remote(self):
        code = main(["scan", "--base-url", "https://api.example.com"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

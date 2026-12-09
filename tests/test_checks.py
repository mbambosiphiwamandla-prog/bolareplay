import unittest

from bolareplay.checks import (check_horizontal_bola, check_rate_limit,
                               check_sensitive_exposure,
                               check_unauthenticated, mask,
                               register_attacker, run_scan)
from bolareplay.client import ApiClient
from mockportal.server import serve_in_thread


class TestMask(unittest.TestCase):
    def test_masks_all_but_last_two(self):
        self.assertEqual(mask("6203154800085"), "***********85")
        self.assertEqual(mask("ab"), "***")
        self.assertEqual(mask(None), "none")


class ChecksBase(unittest.TestCase):
    portal_kwargs = {"parent_count": 10, "seed": 9}

    @classmethod
    def setUpClass(cls):
        cls.server, cls.portal, cls.url = serve_in_thread(**cls.portal_kwargs)
        cls.client = ApiClient(cls.url)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()


class TestChecksOnVulnerablePortal(ChecksBase):
    def test_unauthenticated_check_fails_target(self):
        finding = check_unauthenticated(self.client)
        self.assertTrue(finding.passed)  # 401 = target resisted
        self.assertEqual(finding.check_id, "BOLA-001")

    def test_horizontal_bola_detected(self):
        attacker = register_attacker(self.client, "chk-bola")
        finding = check_horizontal_bola(
            self.client, attacker, ["parent-0001", "parent-0002"])
        self.assertFalse(finding.passed)
        self.assertEqual(finding.severity, "critical")
        self.assertIn("2/2", finding.evidence)

    def test_sensitive_exposure_flagged_and_masked(self):
        attacker = register_attacker(self.client, "chk-sens")
        _, record = self.client.get("/api/v1/parents/parent-0001",
                                    token=attacker["token"])
        finding = check_sensitive_exposure(record)
        self.assertFalse(finding.passed)
        self.assertIn("SA ID number", finding.evidence)
        # the raw ID number must not appear in the report evidence
        self.assertNotIn(record["sa_id_number"], finding.evidence)

    def test_rate_limit_absent_detected(self):
        attacker = register_attacker(self.client, "chk-rate")
        finding = check_rate_limit(self.client, attacker, burst=60)
        self.assertFalse(finding.passed)

    def test_run_scan_returns_findings(self):
        findings, _ = run_scan(self.client)
        ids = {f.check_id for f in findings}
        self.assertIn("BOLA-002", ids)
        self.assertTrue(all(f.evidence for f in findings))


class TestChecksOnSecurePortal(ChecksBase):
    portal_kwargs = {"parent_count": 10, "seed": 9, "secure": True,
                     "rate_limit_per_minute": 10}

    def test_horizontal_bola_blocked(self):
        attacker = register_attacker(self.client, "chk-sec")
        finding = check_horizontal_bola(
            self.client, attacker, ["parent-0001", "parent-0002"])
        self.assertTrue(finding.passed)

    def test_rate_limit_present(self):
        attacker = register_attacker(self.client, "chk-sec-rate")
        finding = check_rate_limit(self.client, attacker,
                                   path="/api/v1/parents/"
                                        + attacker["parent_id"],
                                   burst=30)
        self.assertTrue(finding.passed)


if __name__ == "__main__":
    unittest.main()

import unittest

from bolareplay.replay import run_replay
from mockportal.server import serve_in_thread


class TestReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.portal, cls.url = serve_in_thread(
            parent_count=30, seed=11)
        cls.secure_server, cls.secure_portal, cls.secure_url = \
            serve_in_thread(parent_count=30, seed=11, secure=True)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.secure_server.shutdown()

    def test_full_harvest_on_vulnerable_portal(self):
        result = run_replay(self.url, account_count=3, duration=20,
                            population=30)
        self.assertEqual(result.unique_records, 30)
        self.assertEqual(result.accounts_created, 3)
        self.assertGreater(result.total_requests, 0)
        self.assertGreater(result.requests_per_second, 0)
        self.assertIsNotNone(result.full_harvest_seconds)
        self.assertEqual(result.coverage_pct, 100.0)
        self.assertIn("SA ID number", result.data_types)

    def test_headline_mentions_no_rate_limit(self):
        result = run_replay(self.url, account_count=2, duration=20,
                            population=30)
        self.assertIn("no rate limiting", result.headline())
        self.assertIn("30 of 30", result.headline())

    def test_secure_portal_blocks_harvest(self):
        result = run_replay(self.secure_url, account_count=2, duration=5,
                            population=30)
        self.assertEqual(result.unique_records, 0)
        self.assertGreater(result.blocked_responses, 0)
        self.assertEqual(result.coverage_pct, 0.0)


if __name__ == "__main__":
    unittest.main()

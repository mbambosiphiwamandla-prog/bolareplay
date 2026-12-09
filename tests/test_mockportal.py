import unittest

from bolareplay.client import ApiClient
from mockportal.data import generate_parents
from mockportal.server import serve_in_thread


class TestSeedData(unittest.TestCase):
    def test_deterministic_and_count(self):
        a = generate_parents(10, seed=7)
        b = generate_parents(10, seed=7)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 10)

    def test_id_format_and_synthetic_sa_id(self):
        for p in generate_parents(5, seed=1):
            self.assertRegex(p["parent_id"], r"^parent-\d{4}$")
            self.assertEqual(len(p["sa_id_number"]), 13)
            # citizenship digit (position 10) is 9: never a real SA ID
            self.assertEqual(p["sa_id_number"][10], "9")


class PortalTestBase(unittest.TestCase):
    portal_kwargs = {}

    @classmethod
    def setUpClass(cls):
        cls.server, cls.portal, cls.url = serve_in_thread(**cls.portal_kwargs)
        cls.client = ApiClient(cls.url)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def register(self, email="tester@example.co.za", password="Pass!2345"):
        return self.client.post("/api/v1/auth/register", {
            "name": "Test Parent", "email": email, "password": password})


class TestPortalVulnerable(PortalTestBase):
    portal_kwargs = {"parent_count": 20, "seed": 3}

    def test_health(self):
        status, body = self.client.get("/api/v1/health")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(body["parents"], 20)

    def test_register_and_login(self):
        status, body = self.register()
        self.assertEqual(status, 201)
        self.assertIn("token", body)
        status, login = self.client.post("/api/v1/auth/login", {
            "email": "tester@example.co.za", "password": "Pass!2345"})
        self.assertEqual(status, 200)
        self.assertIn("token", login)

    def test_login_wrong_password(self):
        self.register("wrongpass@example.co.za")
        status, _ = self.client.post("/api/v1/auth/login", {
            "email": "wrongpass@example.co.za", "password": "nope"})
        self.assertEqual(status, 401)

    def test_object_requires_auth(self):
        status, _ = self.client.get("/api/v1/parents/parent-0001")
        self.assertEqual(status, 401)

    def test_bola_present_by_default(self):
        _, account = self.register("bola@example.co.za")
        status, body = self.client.get("/api/v1/parents/parent-0001",
                                       token=account["token"])
        self.assertEqual(status, 200)
        self.assertEqual(body["parent_id"], "parent-0001")
        self.assertTrue(body["sa_id_number"])

    def test_fees_endpoint(self):
        _, account = self.register("fees@example.co.za")
        status, body = self.client.get("/api/v1/parents/parent-0002/fees",
                                       token=account["token"])
        self.assertEqual(status, 200)
        self.assertIn("fee_balance_zar", body)

    def test_unknown_parent_404(self):
        _, account = self.register("notfound@example.co.za")
        status, _ = self.client.get("/api/v1/parents/parent-0999",
                                    token=account["token"])
        self.assertEqual(status, 404)


class TestPortalSecure(PortalTestBase):
    portal_kwargs = {"parent_count": 20, "seed": 3, "secure": True,
                     "rate_limit_per_minute": 30}

    def test_ownership_enforced(self):
        _, account = self.register("secure@example.co.za")
        status, _ = self.client.get("/api/v1/parents/parent-0001",
                                    token=account["token"])
        self.assertEqual(status, 403)

    def test_own_record_readable(self):
        _, account = self.register("own@example.co.za")
        status, body = self.client.get(
            f"/api/v1/parents/{account['parent_id']}",
            token=account["token"])
        self.assertEqual(status, 200)
        self.assertEqual(body["email"], "own@example.co.za")

    def test_rate_limit_kicks_in(self):
        _, account = self.register("limited@example.co.za")
        statuses = [self.client.get(
            f"/api/v1/parents/{account['parent_id']}",
            token=account["token"])[0] for _ in range(35)]
        self.assertIn(429, statuses)


if __name__ == "__main__":
    unittest.main()

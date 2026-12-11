import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.config import load_config
from tool.limiter import Limiter

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK = os.path.join(HERE, "fixtures", "config_mock.json")
T0 = 1_700_000_000  # fixed epoch for deterministic TTL math


class TestLimiter(unittest.TestCase):
    def setUp(self):
        self.limiter = Limiter(load_config(MOCK))

    def test_allow_first_ip(self):
        allowed, reason = self.limiter.check_and_record("bob", "203.0.113.10", T0)
        self.assertTrue(allowed)
        self.assertEqual(reason, "ok")

    def test_same_ip_refresh_always_allowed(self):
        self.limiter.check_and_record("alice", "203.0.113.10", T0)
        allowed, _ = self.limiter.check_and_record("alice", "203.0.113.10", T0 + 10)
        self.assertTrue(allowed)

    def test_second_ip_denied_when_max_ips_1(self):
        self.limiter.check_and_record("alice", "203.0.113.10", T0)
        allowed, reason = self.limiter.check_and_record("alice", "203.0.113.11", T0 + 10)
        self.assertFalse(allowed)
        self.assertEqual(reason, "ip_limit")

    def test_global_limit_applies_to_bob(self):
        self.limiter.check_and_record("bob", "203.0.113.10", T0)
        self.limiter.check_and_record("bob", "203.0.113.11", T0)
        allowed, reason = self.limiter.check_and_record("bob", "203.0.113.12", T0)
        self.assertFalse(allowed)
        self.assertEqual(reason, "ip_limit")

    def test_unknown_user_denied_by_default(self):
        allowed, reason = self.limiter.check_and_record("mallory", "203.0.113.10", T0)
        self.assertFalse(allowed)
        self.assertEqual(reason, "unknown_user")

    def test_ttl_expiry_frees_slot(self):
        self.limiter.check_and_record("alice", "203.0.113.10", T0)
        # 601s later: TTL is 600, the first IP is pruned, a new IP fits.
        allowed, _ = self.limiter.check_and_record("alice", "203.0.113.11", T0 + 601)
        self.assertTrue(allowed)

    def test_denylist(self):
        self.limiter.denylist.add("bob")
        allowed, reason = self.limiter.check_and_record("bob", "203.0.113.10", T0)
        self.assertFalse(allowed)
        self.assertEqual(reason, "denylisted")

    def test_reconcile_online_over_limit(self):
        # bob's global max_connections is 5; 6 devices is over.
        over = self.limiter.reconcile_online({"bob": 6, "alice": 1}, T0)
        self.assertEqual(over, [("bob", 6, 5)])

    def test_reconcile_online_under_limit(self):
        over = self.limiter.reconcile_online({"bob": 3}, T0)
        self.assertEqual(over, [])

    def test_prune_all(self):
        self.limiter.check_and_record("bob", "203.0.113.10", T0)
        pruned = self.limiter.prune_all(T0 + 601)
        self.assertEqual(pruned, 1)
        allowed, _ = self.limiter.check_and_record("bob", "203.0.113.11", T0 + 601)
        self.assertTrue(allowed)


if __name__ == "__main__":
    unittest.main()

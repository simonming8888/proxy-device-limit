import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.config import load_config
from tool.xray_log import (
    aggregate,
    excess_ips_for_block,
    over_limit_users,
    parse_line,
    parse_lines,
)

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK_LOG = os.path.join(HERE, "fixtures", "xray_access_mock.log")
MOCK_CFG = os.path.join(HERE, "fixtures", "config_mock.json")

# "now" for window math: 2026/10/30 12:05:00 parsed the same way the
# parser does, so the test is timezone-independent.
NOW = datetime.strptime("2026/10/30 12:05:00", "%Y/%m/%d %H:%M:%S").timestamp()


class TestParseLine(unittest.TestCase):
    def test_classic(self):
        line = (
            "2026/10/30 12:00:00 203.0.113.10:51234 accepted tcp198.51.100.20:443 "
            "[VLESS_INBOUND -> proxy] email: alice@example.com"
        )
        ts, ip, email, skipped = parse_line(line)
        self.assertFalse(skipped)
        self.assertEqual(ip, "203.0.113.10")
        self.assertEqual(email, "alice@example.com")
        self.assertIsNotNone(ts)

    def test_bracketed_ipv6(self):
        line = (
            "2026/10/30 12:01:30 [2001:db8::5]:51238 accepted tcp198.51.100.20:443 "
            "[VLESS_INBOUND -> proxy] email: bob@example.com"
        )
        _, ip, email, skipped = parse_line(line)
        self.assertFalse(skipped)
        self.assertEqual(ip, "2001:db8::5")
        self.assertEqual(email, "bob@example.com")

    def test_from_style(self):
        line = (
            "2026/10/30 12:03:00 worker from tcp:203.0.113.99:45678 accepted "
            "tcp10.0.0.1:443 [IN -> OUT] email: carol@example.com"
        )
        _, ip, email, skipped = parse_line(line)
        self.assertFalse(skipped)
        self.assertEqual(ip, "203.0.113.99")
        self.assertEqual(email, "carol@example.com")

    def test_rejected_skipped(self):
        line = (
            "2026/10/30 12:04:00 203.0.113.60:51240 rejected tcp198.51.100.20:443 "
            "[VLESS_INBOUND -> proxy] email: alice@example.com"
        )
        self.assertTrue(parse_line(line)[3])

    def test_no_email_skipped(self):
        line = (
            "2026/10/30 12:04:00 203.0.113.61:51241 accepted tcp198.51.100.20:443 "
            "[VLESS_INBOUND -> proxy]"
        )
        self.assertTrue(parse_line(line)[3])

    def test_garbage_skipped(self):
        self.assertTrue(parse_line("some internal error without useful fields")[3])


class TestFixtureEndToEnd(unittest.TestCase):
    def test_fixture(self):
        with open(MOCK_LOG, "r", encoding="utf-8") as f:
            entries, skipped_lines = parse_lines(f)
        # 7 attributable lines (3 alice in-window + 1 alice old + 2 bob
        # + 1 carol); 3 skipped (rejected, no-email, garbage).
        self.assertEqual(len(entries), 7)
        self.assertEqual(skipped_lines, 3)
        per_email, skipped_undated = aggregate(entries, 600, NOW)
        self.assertEqual(skipped_undated, 0)
        # The 11:00 alice line is outside the 600s window.
        self.assertEqual(len(per_email["alice@example.com"]["ips"]), 3)
        self.assertEqual(per_email["alice@example.com"]["connections"], 3)
        self.assertEqual(len(per_email["bob@example.com"]["ips"]), 2)
        self.assertEqual(per_email["bob@example.com"]["connections"], 2)
        self.assertEqual(len(per_email["carol@example.com"]["ips"]), 1)

    def test_over_limit_and_excess(self):
        cfg = load_config(MOCK_CFG)
        with open(MOCK_LOG, "r", encoding="utf-8") as f:
            entries, _ = parse_lines(f)
        per_email, _ = aggregate(entries, 600, NOW)
        # Map log emails to limiter usernames for this test.
        mapping = {
            "alice@example.com": "alice",  # alice max_ips=1
            "bob@example.com": "bob",  # bob max_ips=2 (global)
            "carol@example.com": "carol",  # unknown -> global 2
        }
        over = over_limit_users(per_email, cfg, mapping)
        self.assertEqual(len(over), 1)
        item = over[0]
        self.assertEqual(item["user"], "alice")
        self.assertEqual(item["ip_count"], 3)
        self.assertEqual(item["violated"], "ips")
        # Policy: keep the newest 1 IP, block the 2 older ones.
        excess = excess_ips_for_block(item, 1)
        self.assertEqual(sorted(excess), ["203.0.113.10", "203.0.113.11"])


if __name__ == "__main__":
    unittest.main()

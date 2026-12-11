import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.nft import build_add_commands, build_ruleset, validate_ruleset


class TestNft(unittest.TestCase):
    def test_ruleset_v4_and_v6(self):
        text = build_ruleset(["203.0.113.10", "2001:db8::1"])
        self.assertIn("table inet proxy_limit {", text)
        self.assertIn("ip saddr 203.0.113.10 drop", text)
        self.assertIn("ip6 saddr 2001:db8::1 drop", text)
        self.assertIn("type filter hook input priority filter; policy accept;", text)

    def test_ruleset_dedup_and_sort(self):
        text = build_ruleset(["203.0.113.11", "203.0.113.10", "203.0.113.10"])
        self.assertEqual(text.count("203.0.113.10 drop"), 1)
        self.assertLess(text.index("203.0.113.10"), text.index("203.0.113.11"))

    def test_add_commands(self):
        commands = build_add_commands(["203.0.113.10"])
        self.assertEqual(
            commands,
            ["nft add rule inet proxy_limit block ip saddr 203.0.113.10 drop"],
        )

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            build_ruleset(["not-an-ip"])

    def test_validate_good_ruleset(self):
        text = build_ruleset(["203.0.113.10", "2001:db8::1"])
        status, detail = validate_ruleset(text)
        # In environments without nft, validation is skipped (None);
        # where nft exists it must pass. Both are non-failure here, but
        # the test asserts the positive path when nft is present.
        if status is not None:
            self.assertTrue(status, detail)

    def test_validate_bad_ruleset(self):
        status, detail = validate_ruleset("this is not a valid ruleset\n")
        if status is not None:
            self.assertFalse(status)
            self.assertTrue(detail)


if __name__ == "__main__":
    unittest.main()

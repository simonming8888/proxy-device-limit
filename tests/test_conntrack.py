import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.conntrack import count_by_ip, over_limit_ips, parse_conntrack

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK = os.path.join(HERE, "fixtures", "conntrack_mock.txt")


class TestConntrack(unittest.TestCase):
    def setUp(self):
        with open(MOCK, "r", encoding="utf-8") as f:
            self.entries, self.skipped = parse_conntrack(f.read())

    def test_parsed_counts(self):
        # 8 counted: 3x tcp .10:443 + 1x udp .10:8443 + 2x tcp .11:443
        # + 2x tcp .12:80. TIME_WAIT and garbage are skipped (2).
        self.assertEqual(len(self.entries), 8)
        self.assertEqual(self.skipped, 2)

    def test_port_filter(self):
        counts = count_by_ip(self.entries, ports=[443, 8443])
        self.assertEqual(counts["203.0.113.10"], 4)
        self.assertEqual(counts["203.0.113.11"], 2)
        self.assertNotIn("203.0.113.12", counts)  # dport 80 filtered out
        self.assertNotIn("203.0.113.13", counts)  # TIME_WAIT never parsed

    def test_no_filter(self):
        counts = count_by_ip(self.entries)
        self.assertEqual(counts["203.0.113.12"], 2)

    def test_over_limit(self):
        counts = count_by_ip(self.entries, ports=[443, 8443])
        self.assertEqual(over_limit_ips(counts, 3), {"203.0.113.10": 4})
        self.assertEqual(over_limit_ips(counts, 0), {})


if __name__ == "__main__":
    unittest.main()

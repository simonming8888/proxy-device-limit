import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.hy2_stats import StatsError, build_kick_list, get_online, get_traffic, kick


class MockStatsHandler(BaseHTTPRequestHandler):
    """Canned Traffic Stats API: /online, /traffic, captures /kick."""

    kicked = []
    auth_headers = []

    def log_message(self, *args):
        pass

    def _send(self, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        MockStatsHandler.auth_headers.append(self.headers.get("Authorization"))
        if self.path == "/online":
            self._send({"alice": 3, "bob": 1})
        elif self.path == "/traffic":
            self._send({"alice": {"tx": 100, "rx": 200}})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        MockStatsHandler.auth_headers.append(self.headers.get("Authorization"))
        if self.path == "/kick":
            MockStatsHandler.kicked.extend(json.loads(raw.decode("utf-8")))
            self._send({"ok": True})
        else:
            self.send_response(404)
            self.end_headers()


class TestStatsClient(unittest.TestCase):
    def setUp(self):
        MockStatsHandler.kicked = []
        MockStatsHandler.auth_headers = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockStatsHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_get_online(self):
        self.assertEqual(get_online(self.base, "mock-secret"), {"alice": 3, "bob": 1})
        self.assertIn("mock-secret", MockStatsHandler.auth_headers)

    def test_get_traffic(self):
        self.assertEqual(get_traffic(self.base, "mock-secret"), {"alice": {"tx": 100, "rx": 200}})

    def test_build_kick_list(self):
        self.assertEqual(build_kick_list([("alice", 3, 1), ("bob", 6, 5)]), ["alice", "bob"])
        self.assertEqual(build_kick_list([]), [])

    def test_kick_posts_ids(self):
        self.assertTrue(kick(self.base, "mock-secret", ["alice"]))
        self.assertEqual(MockStatsHandler.kicked, ["alice"])

    def test_unreachable_raises(self):
        with self.assertRaises(StatsError):
            get_online("http://127.0.0.1:1", "x", timeout=2)


if __name__ == "__main__":
    unittest.main()

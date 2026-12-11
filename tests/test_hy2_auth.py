import http.client
import json
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.config import load_config
from tool.hy2_auth import make_handler, split_host_port
from tool.limiter import Limiter

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK = os.path.join(HERE, "fixtures", "config_mock.json")


class TestSplitHostPort(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(split_host_port("203.0.113.10:51234"), ("203.0.113.10", "51234"))

    def test_bracketed_ipv6(self):
        self.assertEqual(split_host_port("[2001:db8::5]:51234"), ("2001:db8::5", "51234"))

    def test_bare_ipv6(self):
        self.assertEqual(split_host_port("2001:db8::5"), ("2001:db8::5", None))

    def test_empty(self):
        self.assertEqual(split_host_port(""), ("", None))


class TestLiveEndpoint(unittest.TestCase):
    """Spins up the real HTTP handler on localhost (ephemeral port) and
    drives it with real HTTP requests: allow + deny + unknown + bad JSON."""

    def setUp(self):
        cfg = load_config(MOCK)
        self.limiter = Limiter(cfg)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.limiter, cfg)
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _post(self, path, body, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = body if raw else json.dumps(body)
        conn.request("POST", path, body=payload, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        conn.close()
        return resp.status, json.loads(data) if data else {}

    def test_allow_first_device(self):
        status, body = self._post(
            "/", {"addr": "203.0.113.10:51234", "auth": "alice-auth", "tx": 1000}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True, "id": "alice"})

    def test_deny_second_ip_over_limit(self):
        self._post("/", {"addr": "203.0.113.10:51234", "auth": "alice-auth", "tx": 1000})
        # alice max_ips_per_user is 1 in the mock config.
        status, body = self._post(
            "/", {"addr": "203.0.113.11:51235", "auth": "alice-auth", "tx": 1000}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": False, "id": "alice"})

    def test_deny_unknown_auth(self):
        status, body = self._post(
            "/", {"addr": "203.0.113.10:51234", "auth": "no-such-password", "tx": 1000}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": False, "id": ""})

    def test_deny_expired_user(self):
        # Expiry is checked before limit math: denial records nothing.
        cfg_users = self.limiter.cfg["users"]
        cfg_users["temp-exp"] = {
            "auth": "temp-exp-auth",
            "max_ips_per_user": 1,
            "expires_at": 1000000000,  # 2001, firmly in the past
        }
        status, body = self._post(
            "/", {"addr": "203.0.113.30:51234", "auth": "temp-exp-auth", "tx": 1000}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": False, "id": "temp-exp"})
        self.assertNotIn("temp-exp", self.limiter.snapshot())

    def test_allow_unexpired_user(self):
        cfg_users = self.limiter.cfg["users"]
        cfg_users["temp-ok"] = {
            "auth": "temp-ok-auth",
            "max_ips_per_user": 1,
            "expires_at": 9999999999,  # year 2286
        }
        status, body = self._post(
            "/", {"addr": "203.0.113.31:51234", "auth": "temp-ok-auth", "tx": 1000}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True, "id": "temp-ok"})

    def test_userpass_mode(self):
        status, body = self._post(
            "/", {"addr": "203.0.113.20:51234", "auth": "bob:bob-auth", "tx": 1000}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True, "id": "bob"})

    def test_malformed_json(self):
        status, _ = self._post("/", "{not json", raw=True)
        self.assertEqual(status, 400)

    def test_health(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(body, {"status": "ok"})


if __name__ == "__main__":
    unittest.main()

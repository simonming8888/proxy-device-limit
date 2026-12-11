import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tool.config import ConfigError, limits_for, load_config, resolve_hy2_user

HERE = os.path.dirname(os.path.abspath(__file__))
MOCK = os.path.join(HERE, "fixtures", "config_mock.json")
EXAMPLE = os.path.join(
    os.path.dirname(HERE), "tool", "config.example.json"
)


class TestLoad(unittest.TestCase):
    def test_load_mock(self):
        cfg = load_config(MOCK)
        self.assertEqual(cfg["global"]["max_ips_per_user"], 2)
        self.assertEqual(cfg["users"]["alice"]["max_ips_per_user"], 1)

    def test_load_example(self):
        cfg = load_config(EXAMPLE)
        self.assertIn("alice", cfg["users"])
        self.assertIn("bob", cfg["users"])

    def test_missing_file(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/config.json")

    def test_invalid_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{not json")
            path = f.name
        try:
            with self.assertRaises(ConfigError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_invalid_unknown_user(self):
        cfg = load_config(MOCK)
        cfg["global"]["unknown_user"] = "maybe"
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            import json

            json.dump(cfg, f)
            path = f.name
        try:
            with self.assertRaises(ConfigError):
                load_config(path)
        finally:
            os.unlink(path)


class TestLimits(unittest.TestCase):
    def test_per_user_overrides_global(self):
        cfg = load_config(MOCK)
        self.assertEqual(limits_for(cfg, "alice"), (1, 5))
        self.assertEqual(limits_for(cfg, "bob"), (2, 5))

    def test_unknown_user_gets_global(self):
        cfg = load_config(MOCK)
        self.assertEqual(limits_for(cfg, "nobody"), (2, 5))


class TestResolve(unittest.TestCase):
    def test_userpass_mode(self):
        cfg = load_config(MOCK)
        # alice's configured auth is the password part of "alice:alice-auth"
        cfg["users"]["alice"]["auth"] = "alice-auth"
        self.assertEqual(resolve_hy2_user(cfg, "alice:alice-auth"), "alice")
        self.assertIsNone(resolve_hy2_user(cfg, "alice:wrong"))
        self.assertIsNone(resolve_hy2_user(cfg, "mallory:alice-auth"))

    def test_password_mode(self):
        cfg = load_config(MOCK)
        self.assertEqual(resolve_hy2_user(cfg, "bob-auth"), "bob")
        self.assertIsNone(resolve_hy2_user(cfg, "nope"))
        self.assertIsNone(resolve_hy2_user(cfg, None))


if __name__ == "__main__":
    unittest.main()

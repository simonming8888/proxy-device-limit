"""Configuration loading and validation for proxy-device-limit.

Config format is JSON (stdlib only, no PyYAML dependency). All values in
example configs are placeholders; never put real UUIDs, passwords, or node
links in a config file that is shared or committed.
"""

import json
import os

DEFAULT_GLOBAL = {
    "max_ips_per_user": 2,
    "max_connections_per_user": 0,  # 0 = no limit
    "ttl_seconds": 600,
    "unknown_user": "deny",  # "deny" (fail closed) or "allow"
}

DEFAULT_CONFIG = {
    "global": dict(DEFAULT_GLOBAL),
    "users": {},
    # Optional: map an Xray log email to a limiter username. Without an
    # entry, the email itself is treated as the username (global limits).
    "email_to_user": {},
    "hy2": {
        "listen": "127.0.0.1:18080",
        "traffic_stats_url": "",
        "traffic_stats_secret": "",
    },
    "xray": {
        "window_seconds": 600,
    },
    "conntrack": {
        "ports": [],
    },
    "nft": {
        "table": "inet proxy_limit",
        "chain": "limit",
        "dry_run": True,
    },
}


class ConfigError(ValueError):
    pass


def _merge_limits(global_limits, user_limits):
    merged = dict(global_limits)
    for key, value in (user_limits or {}).items():
        if key in ("max_ips_per_user", "max_connections_per_user") and value is not None:
            merged[key] = value
    return merged


def load_config(path):
    """Load a JSON config file, merge defaults, validate, return dict."""
    if not os.path.exists(path):
        raise ConfigError("config file not found: %s" % path)
    with open(path, "r", encoding="utf-8") as f:
        try:
            raw = json.load(f)
        except json.JSONDecodeError as exc:
            raise ConfigError("invalid JSON in %s: %s" % (path, exc))
    if not isinstance(raw, dict):
        raise ConfigError("config top level must be a JSON object")

    cfg = json.loads(json.dumps(DEFAULT_CONFIG))  # deep copy of defaults
    for section in ("global", "hy2", "xray", "conntrack", "nft"):
        if isinstance(raw.get(section), dict):
            cfg[section].update(raw[section])
    if isinstance(raw.get("users"), dict):
        cfg["users"] = raw["users"]
    if isinstance(raw.get("email_to_user"), dict):
        cfg["email_to_user"] = raw["email_to_user"]

    g = cfg["global"]
    if g.get("unknown_user") not in ("deny", "allow"):
        raise ConfigError("global.unknown_user must be 'deny' or 'allow'")
    for key in ("max_ips_per_user", "max_connections_per_user"):
        value = g.get(key, 0)
        if not isinstance(value, int) or value < 0:
            raise ConfigError("global.%s must be a non-negative integer" % key)
    ttl = g.get("ttl_seconds", 600)
    if not isinstance(ttl, int) or ttl <= 0:
        raise ConfigError("global.ttl_seconds must be a positive integer")
    for username, limits in cfg["users"].items():
        if not isinstance(limits, dict):
            raise ConfigError("users.%s must be an object" % username)
        for key in ("max_ips_per_user", "max_connections_per_user"):
            value = limits.get(key)
            if value is not None and (not isinstance(value, int) or value < 0):
                raise ConfigError(
                    "users.%s.%s must be a non-negative integer or null" % (username, key)
                )
        expires_at = limits.get("expires_at")
        if expires_at is not None and (
            not isinstance(expires_at, int) or expires_at < 0
        ):
            raise ConfigError(
                "users.%s.expires_at must be a non-negative integer (epoch seconds) or null"
                % username
            )
    return cfg


def limits_for(cfg, username):
    """Return effective (max_ips, max_conns) for a user (per-user over global)."""
    merged = _merge_limits(cfg["global"], cfg["users"].get(username, {}))
    return merged["max_ips_per_user"], merged["max_connections_per_user"]


def resolve_hy2_user(cfg, auth_payload):
    """Map a Hysteria2 auth payload to a username, or None if unknown.

    Two modes, matching Hysteria2's own auth types:
    - userpass mode: payload is "username:password". The username part must
      exist in users and its configured "auth" must equal the password part.
    - password mode: payload is a bare password. It maps to the (single)
      user whose configured "auth" equals the payload. If several users
      share one password, the first match wins; for per-user tracking,
      prefer userpass mode (documented limitation).
    """
    if auth_payload is None:
        return None
    payload = str(auth_payload)
    if ":" in payload:
        username, password = payload.split(":", 1)
        entry = cfg["users"].get(username)
        if entry is not None and entry.get("auth") == password:
            return username
        return None
    for username, entry in cfg["users"].items():
        if isinstance(entry, dict) and entry.get("auth") == payload:
            return username
    return None

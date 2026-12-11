"""Core per-user limit state machine.

This module is pure logic (no network, no file I/O) so it can be unit
tested deterministically. Time is always passed in explicitly (`now` as a
Unix timestamp) for the same reason.

Two independent signals are tracked per user:

- distinct source IPs seen within the TTL window (``max_ips_per_user``).
  Enforced at auth time for Hysteria2 and at scan time for Xray logs.
- device/connection counts reported by an authoritative source
  (Hysteria2 ``GET /online``). Enforced at reconcile time only, because
  Hysteria2's HTTP auth is a one-time check at connect and never reports
  disconnects, so auth-time counting alone cannot know the true live
  device count. See SKILL.md "Known limitations" for the full story.

IP count is NOT device count: several devices behind one NAT share one
IP, and one device switching networks shows several IPs. The two limits
are therefore separate knobs, not two names for the same thing.
"""

import time

from .config import limits_for


class Limiter:
    def __init__(self, cfg):
        self.cfg = cfg
        # username -> {"ips": {ip: last_seen_ts}, "devices": int|None,
        #              "devices_updated": ts|None}
        self.state = {}
        # usernames blocked by the operator (checked by the auth endpoint
        # before any limit math). Managed out of band, e.g. after a
        # reconcile report lists an over-limit user.
        self.denylist = set(cfg.get("denylist", []) or [])

    # -- internal helpers -------------------------------------------------
    def _entry(self, username):
        return self.state.setdefault(
            username, {"ips": {}, "devices": None, "devices_updated": None}
        )

    def _prune(self, entry, now):
        ttl = self.cfg["global"]["ttl_seconds"]
        stale = [ip for ip, ts in entry["ips"].items() if now - ts > ttl]
        for ip in stale:
            del entry["ips"][ip]
        return len(stale)

    # -- auth-time enforcement (Hysteria2) --------------------------------
    def check_and_record(self, username, ip, now=None):
        """Decide whether a new connection from (username, ip) is allowed.

        Returns (allowed, reason) where reason is one of:
        "ok", "denylisted", "unknown_user", "ip_limit".
        A repeated auth from an already-known IP refreshes its timestamp
        and is always allowed (it is not a new device/IP).
        """
        now = time.time() if now is None else now
        if username in self.denylist:
            return False, "denylisted"
        if username not in self.cfg["users"]:
            if self.cfg["global"]["unknown_user"] == "deny":
                return False, "unknown_user"
            # "allow" mode still tracks the user so later reconciles see it.
        entry = self._entry(username)
        self._prune(entry, now)
        if ip in entry["ips"]:
            entry["ips"][ip] = now
            return True, "ok"
        max_ips, _ = limits_for(self.cfg, username)
        if max_ips and len(entry["ips"]) >= max_ips:
            return False, "ip_limit"
        entry["ips"][ip] = now
        return True, "ok"

    # -- reconcile-time enforcement (Traffic Stats /online) --------------
    def reconcile_online(self, online_map, now=None):
        """Merge authoritative live device counts into state.

        ``online_map`` is {username: device_count} as returned by
        Hysteria2 ``GET /online`` (counts client instances = devices).
        Returns a list of (username, devices, max_connections) for users
        over their connection limit. Callers decide what to do with that
        list (dry-run report, /kick, denylist); this function never acts
        on its own.
        """
        now = time.time() if now is None else now
        over = []
        for username, count in online_map.items():
            entry = self._entry(username)
            entry["devices"] = count
            entry["devices_updated"] = now
            _, max_conns = limits_for(self.cfg, username)
            if max_conns and count > max_conns:
                over.append((username, count, max_conns))
        return over

    def prune_all(self, now=None):
        """Expire stale IPs for every user. Returns total pruned."""
        now = time.time() if now is None else now
        total = 0
        for entry in self.state.values():
            total += self._prune(entry, now)
        return total

    def snapshot(self):
        """Return a JSON-serialisable copy of current state (for logs)."""
        out = {}
        for username, entry in self.state.items():
            out[username] = {
                "ips": sorted(entry["ips"].keys()),
                "devices": entry["devices"],
            }
        return out

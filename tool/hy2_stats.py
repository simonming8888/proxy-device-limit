"""Hysteria2 Traffic Stats API client (read + kick).

Official endpoints (https://hysteria.network/docs/advanced/Traffic-Stats-API/):

- ``GET /traffic`` -> {client_id: {"tx": N, "rx": N}}
- ``GET /online``  -> {client_id: device_count}. The count is Hysteria
  client instances ("devices"), NOT proxy connections. This is the
  authoritative signal for device limits, and the reason this tool can
  reconcile accurately when the API is configured.
- ``POST /kick`` with a JSON array of client IDs. Kicked clients
  reconnect automatically, so a kick alone is not a ban: the docs say to
  also block the user in the authentication backend (here: the denylist
  that the auth endpoint checks).

Stdlib only (urllib). All functions are read-only except ``kick``,
which is deliberately kept separate so callers must opt in explicitly.
"""

import json
import urllib.error
import urllib.request


class StatsError(RuntimeError):
    pass


def _request(base_url, secret, path, data=None, timeout=10):
    url = base_url.rstrip("/") + path
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method="POST" if data is not None else "GET")
    if secret:
        req.add_header("Authorization", secret)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        raise StatsError("HTTP %s from %s" % (exc.code, url))
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        raise StatsError("request to %s failed: %s" % (url, exc))


def get_online(base_url, secret, timeout=10):
    """Return {username: device_count} from GET /online."""
    data = _request(base_url, secret, "/online", timeout=timeout)
    if not isinstance(data, dict):
        raise StatsError("/online returned a non-object")
    return {str(k): int(v) for k, v in data.items()}


def get_traffic(base_url, secret, timeout=10):
    """Return {username: {"tx": N, "rx": N}} from GET /traffic."""
    data = _request(base_url, secret, "/traffic", timeout=timeout)
    if not isinstance(data, dict):
        raise StatsError("/traffic returned a non-object")
    return data


def build_kick_list(over_limit):
    """Pure helper: turn reconcile output [(user, devices, limit), ...]
    into the ID list a POST /kick call would send. No I/O here."""
    return [username for username, _, _ in over_limit]


def kick(base_url, secret, ids, timeout=10):
    """POST /kick for the given client IDs. Returns True on HTTP 200.

    Callers must have decided this is wanted: kicked clients reconnect,
    so pair every kick with a denylist entry (see hy2_auth / Limiter)
    or the same client will be back within seconds.
    """
    if not ids:
        return True
    _request(base_url, secret, "/kick", data=list(ids), timeout=timeout)
    return True

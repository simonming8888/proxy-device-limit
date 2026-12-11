"""Hysteria2 HTTP authentication endpoint.

Implements the official Hysteria2 HTTP auth contract
(https://hysteria.network/docs/advanced/Full-Server-Config/):

- Hysteria2 POSTs JSON ``{"addr": "IP:port", "auth": "payload", "tx": N}``
  to the configured URL whenever a client attempts to connect.
- The endpoint MUST respond with HTTP 200 and JSON
  ``{"ok": true|false, "id": "username"}``. ``ok`` decides admission;
  ``id`` becomes the client's identifier in Hysteria2 logs and in the
  Traffic Stats API (which is why we return the username here: it makes
  ``GET /online`` attribution work).

Stdlib only. Run it behind localhost or a private interface; never
expose this endpoint to the internet without an additional guard, since
anyone who can reach it can probe usernames.
"""

import json
import logging
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import resolve_hy2_user
from .limiter import Limiter

log = logging.getLogger("hy2_auth")


def split_host_port(addr):
    """Split 'IP:port' or '[IPv6]:port' into (host, port). Bare hosts and
    bare IPv6 addresses are returned with port None."""
    if not addr:
        return "", None
    addr = addr.strip()
    if addr.startswith("["):
        end = addr.find("]")
        if end == -1:
            return addr, None
        host = addr[1:end]
        rest = addr[end + 1:]
        if rest.startswith(":"):
            return host, rest[1:]
        return host, None
    if addr.count(":") == 1:
        host, port = addr.rsplit(":", 1)
        return host, port
    return addr, None  # bare IPv6 without port


def make_handler(limiter, cfg):
    class AuthHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep stdout clean; use logging
            log.info("%s - %s", self.address_string(), fmt % args)

        def _send_json(self, status, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"error": "invalid JSON"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return
            src_ip, _ = split_host_port(payload.get("addr", ""))
            username = resolve_hy2_user(cfg, payload.get("auth"))
            if username is None:
                log.info("deny unknown auth from %s", src_ip)
                # Still HTTP 200: per the docs, the ok flag decides.
                self._send_json(200, {"ok": False, "id": ""})
                return
            # Expiry is enforced here, before any limit math or IP
            # recording: an expired user is denied on every new
            # connection, and the denial does not refresh any state.
            # Already-connected clients are NOT dropped by this check
            # (Hysteria2 never reports disconnects); pair expiry with
            # a Traffic Stats /kick to drop live sessions.
            expires_at = cfg["users"].get(username, {}).get("expires_at")
            if isinstance(expires_at, int) and time.time() > expires_at:
                log.info("deny expired user=%s ip=%s", username, src_ip)
                self._send_json(200, {"ok": False, "id": username})
                return
            allowed, reason = limiter.check_and_record(username, src_ip)
            log.info(
                "auth user=%s ip=%s allowed=%s reason=%s",
                username,
                src_ip,
                allowed,
                reason,
            )
            self._send_json(200, {"ok": allowed, "id": username})

        def do_GET(self):
            # Health/read-only endpoint for operators (not used by Hysteria2).
            if self.path == "/health":
                self._send_json(200, {"status": "ok"})
            else:
                self._send_json(404, {"error": "not found"})

    return AuthHandler


def serve(cfg, limiter=None, host="127.0.0.1", port=18080):
    """Start the auth server in the foreground (blocking)."""
    limiter = limiter or Limiter(cfg)
    server = ThreadingHTTPServer((host, port), make_handler(limiter, cfg))
    log.info("hy2 auth endpoint listening on %s:%d", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return server

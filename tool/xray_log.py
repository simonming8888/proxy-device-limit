"""Xray access-log parsing and per-user attribution.

Supported formats (both seen in the wild; classic first):

Classic Xray access log (verified real example):
    2023/11/22 17:01:32 192.168.1.33:11421 accepted tcp192.168.1.36:443
    [VLESS_INBOUND -> proxy] email: 1.Test
  -> timestamp, source IP:port (before "accepted"), destination, inbound
     tag in brackets, client email after "email:".

"from" style (used by x-ui's IP-limit job, regex
``from (?:tcp:|udp:)?\\[?([0-9a-fA-F\\.:]+)\\]?:\\d+ accepted`` plus
``email: (.+)$``):
    ... from tcp:192.168.1.100:54321 accepted ... email: user@example.com

Only "accepted" lines are counted. Rejected/failed-auth lines carry no
valid user identity and are skipped. Lines that match neither format are
counted as skipped, never misattributed.

Attribution boundaries (documented, not hidden):
- VLESS / VMess / Trojan: per-client email is in the log, attribution
  works.
- Shadowsocks: the protocol carries no per-user identity. If the
  inbound is configured with distinct per-password emails, those appear
  and attribution works; with a single shared password, all Shadowsocks
  traffic aggregates under one identity and per-user limits cannot be
  enforced from the log. Use the generic conntrack fallback for that
  case, or split the inbound per password.

Aggregation is windowed, not live: the log records connection starts,
not ends, so "IPs seen in the last N seconds" is an approximation of
"currently online IPs" (the same approximation panels like 3x-ui/x-ui
use). A user switching networks (mobile/WiFi) briefly shows two IPs;
that is inherent to log-based counting, not a bug in this parser.
"""

import re
from datetime import datetime

_TS = re.compile(r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})")
_CLASSIC = re.compile(
    r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+accepted\b.*\bemail:\s*(\S+)"
)
_FROM = re.compile(
    r"from\s+(?:tcp:|udp:)?\[?([0-9a-fA-F\.:]+)\]?:\d+.*\bemail:\s*(\S+)"
)


def split_host_port(token):
    """Split an IP:port token, tolerating bracketed IPv6."""
    token = token.strip().strip(",")
    if token.startswith("["):
        end = token.find("]")
        if end == -1:
            return token, None
        return token[1:end], token[end + 1:].lstrip(":") or None
    if token.count(":") == 1:
        host, port = token.rsplit(":", 1)
        return host, port
    return token, None


def parse_line(line):
    """Parse one access-log line.

    Returns (timestamp_epoch|None, src_ip|None, email|None, skipped_bool).
    A line is only attributed when BOTH a source IP and an email are
    found on an "accepted" line.
    """
    line = line.strip()
    if not line or "accepted" not in line:
        return None, None, None, True
    match = _CLASSIC.match(line)
    if match:
        ts_raw, src_token, email = match.groups()
        src_ip, _ = split_host_port(src_token)
        try:
            ts = datetime.strptime(ts_raw, "%Y/%m/%d %H:%M:%S").timestamp()
        except ValueError:
            ts = None
        return ts, src_ip, email, False
    match = _FROM.search(line)
    if match:
        src_ip, email = match.groups()
        ts_match = _TS.match(line)
        ts = None
        if ts_match:
            try:
                ts = datetime.strptime(ts_match.group(1), "%Y/%m/%d %H:%M:%S").timestamp()
            except ValueError:
                ts = None
        return ts, src_ip, email, False
    return None, None, None, True


def aggregate(entries, window_seconds, now):
    """Aggregate parsed entries into per-email stats within the window.

    ``entries`` is a list of (ts, src_ip, email) tuples (ts may be None,
    in which case the entry is counted as undated and skipped for
    windowed math but reported in ``skipped``). Returns
    (per_email, skipped) where per_email maps email ->
    {"ips": {ip: last_seen}, "connections": int}.
    """
    per_email = {}
    skipped = 0
    for ts, src_ip, email in entries:
        if ts is None or src_ip is None or email is None:
            skipped += 1
            continue
        if now - ts > window_seconds:
            continue
        bucket = per_email.setdefault(email, {"ips": {}, "connections": 0})
        bucket["ips"][src_ip] = max(bucket["ips"].get(src_ip, 0), ts)
        bucket["connections"] += 1
    return per_email, skipped


def parse_lines(lines):
    """Parse an iterable of log lines. Returns (entries, skipped_count)."""
    entries = []
    skipped = 0
    for line in lines:
        ts, src_ip, email, was_skipped = parse_line(line)
        if was_skipped:
            skipped += 1
        else:
            entries.append((ts, src_ip, email))
    return entries, skipped


def over_limit_users(per_email, cfg, email_to_user=None):
    """Find users over their limits from aggregated log stats.

    ``email_to_user`` optionally maps a log email to a limiter username
    (Xray emails are often arbitrary strings; the mapping lets one
    config serve both worlds). Without it, the email itself is treated
    as the username. Returns a list of dicts with keys: user, email,
    ips, ip_count, connections, violated ("ips"|"connections"|"both").
    """
    from .config import limits_for

    over = []
    for email, stats in per_email.items():
        username = (email_to_user or {}).get(email, email)
        max_ips, max_conns = limits_for(cfg, username)
        ip_count = len(stats["ips"])
        conns = stats["connections"]
        violated = []
        if max_ips and ip_count > max_ips:
            violated.append("ips")
        if max_conns and conns > max_conns:
            violated.append("connections")
        if violated:
            over.append(
                {
                    "user": username,
                    "email": email,
                    "ips": dict(stats["ips"]),
                    "ip_count": ip_count,
                    "connections": conns,
                    "violated": "both" if len(violated) == 2 else violated[0],
                }
            )
    return over


def excess_ips_for_block(over_entry, max_ips):
    """Choose which IPs to block for an over-limit user.

    Policy (matches the panel convention of keeping the newest IPs so a
    user switching networks keeps working): keep the ``max_ips`` most
    recently seen IPs, block the older excess ones. If max_ips is 0
    (unlimited) this returns [] and the caller should not block.
    """
    if not max_ips:
        return []
    ordered = sorted(over_entry["ips"].items(), key=lambda kv: kv[1], reverse=True)
    return [ip for ip, _ in ordered[max_ips:]]

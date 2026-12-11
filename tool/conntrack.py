"""Generic fallback: per-source-IP connection counting.

Protocol-agnostic. Counts live connections per source IP from
conntrack-style output (``conntrack -L``) and, when the operator
configures destination ports, restricts the count to those ports so
unrelated traffic on a shared host is not counted.

conntrack line shapes handled:
    tcp  6 431999 ESTABLISHED src=203.0.113.10 dst=198.51.100.20
         sport=52344 dport=443 [UNREPLIED] ...
    udp  17 28 src=203.0.113.11 dst=198.51.100.20 sport=1234 dport=8443 ...

Rules of the count (documented approximations):
- TCP: only ESTABLISHED entries count (TIME_WAIT / closing states do
  not represent live proxy sessions).
- UDP: conntrack entries are pseudo-connections with timeouts; a UDP
  entry may linger after the peer went away, so UDP counts can
  over-count. Treat UDP-derived blocks as weaker evidence than TCP.
- The result is a per-IP live count, not a per-user count: without a
  protocol identity (UUID/email) there is no way to know which user an
  IP belongs to. That is exactly why this is the fallback, not the
  primary, for protocol-aware setups.
"""

import re

_LINE = re.compile(
    r"^(tcp|udp)\s+\d+\s+\S+\s+(?:(\S+)\s+)?src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)"
)


def parse_conntrack(text):
    """Parse conntrack -L style text.

    Returns (entries, skipped) where entries are dicts with keys:
    proto, src, dst, sport, dport, state ("ESTABLISHED" for counted TCP,
    "UDP" for UDP entries, otherwise the raw state token).
    """
    entries = []
    skipped = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = _LINE.match(line)
        if not match:
            skipped += 1
            continue
        proto, state, src, dst, sport, dport = match.groups()
        if proto == "tcp":
            state = state or ""
            if state != "ESTABLISHED":
                skipped += 1
                continue
        else:
            state = "UDP"
        entries.append(
            {
                "proto": proto,
                "src": src,
                "dst": dst,
                "sport": int(sport),
                "dport": int(dport),
                "state": state,
            }
        )
    return entries, skipped


def count_by_ip(entries, ports=None):
    """Count connections per source IP, optionally filtered to dports."""
    ports = set(ports or [])
    counts = {}
    for entry in entries:
        if ports and entry["dport"] not in ports:
            continue
        counts[entry["src"]] = counts.get(entry["src"], 0) + 1
    return counts


def over_limit_ips(counts, max_per_ip):
    """Return {ip: count} for IPs strictly over the per-IP limit."""
    if not max_per_ip:
        return {}
    return {ip: n for ip, n in counts.items() if n > max_per_ip}

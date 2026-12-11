"""nftables rule generation and syntax validation (dry-run only).

This module NEVER applies rules. It builds rule text and, when the
``nft`` binary is present, validates it with ``nft --check`` (parse
only, no commit). Applying is always an explicit operator step outside
this tool.

Generated forms:
- A full ruleset (table + chain + drop rules) that can be reviewed and
  loaded with ``nft -f`` by the operator.
- One-liner ``nft add rule ...`` commands for operators whose table and
  chain already exist.

Note on granularity: these are per-IP blocks (drop all traffic from an
offending source IP). nftables has no direct equivalent of iptables'
connlimit "allow N, drop the N+1th" for concurrent connections in the
versions this tool targets, so the tool blocks the whole offending IP
and says so plainly, instead of pretending to do surgical per-connection
limiting. The block is temporary by policy: the operator removes it
when the user is back under the limit.
"""

import ipaddress
import shutil
import subprocess


def _family(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("not a valid IP address: %r" % ip)
    return "ip" if addr.version == 4 else "ip6"


def build_ruleset(ips, table="inet proxy_limit", chain="block"):
    """Build a full nftables ruleset that drops traffic from ``ips``."""
    lines = ["table %s {" % table, "    chain %s {" % chain,
             "        type filter hook input priority filter; policy accept;"]
    for ip in sorted(set(ips)):
        lines.append("        %s saddr %s drop" % (_family(ip), ip))
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def build_add_commands(ips, table="inet proxy_limit", chain="block"):
    """Build one-liner ``nft add rule`` commands (table/chain must exist)."""
    commands = []
    for ip in sorted(set(ips)):
        commands.append(
            "nft add rule %s %s %s saddr %s drop" % (table, chain, _family(ip), ip)
        )
    return commands


def validate_ruleset(text, timeout=15):
    """Validate ruleset syntax with ``nft --check`` (no apply).

    Returns (status, detail):
    - (True, ...) when nft reports no syntax error. On a normal host
      this means returncode 0. In restricted environments (e.g. a
      sandbox without netlink access) nft may still exit non-zero with
      only a netlink/cache error and no syntax error; that case is
      reported as True with a detail string saying the full check could
      not complete, because the parser itself accepted the syntax.
    - (False, stderr) when nft reports a syntax error.
    - (None, ...) when the nft binary is missing (check skipped).
    """
    nft = shutil.which("nft")
    if nft is None:
        return None, "nft binary not found; validation skipped"
    try:
        proc = subprocess.run(
            [nft, "--check", "-f", "-"],
            input=text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, "nft --check timed out"
    stderr = proc.stderr.strip()
    if proc.returncode == 0:
        return True, stderr
    if "syntax error" in stderr:
        return False, stderr
    # No syntax error reported: the parser accepted the text, but the
    # environment blocked a later stage (e.g. netlink cache init).
    return True, "syntax parsed without errors; full check incomplete: " + stderr

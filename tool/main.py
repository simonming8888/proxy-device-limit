"""Command-line entry for proxy-device-limit.

Modes (all local, all dry-run unless the operator explicitly acts):

- ``--serve``: run the Hysteria2 HTTP auth endpoint (foreground).
  Point Hysteria2 ``auth.http.url`` at it. Never expose it publicly.
- ``--check-xray PATH``: parse an Xray access log, print per-email
  stats, over-limit users, and the nftables rules that WOULD block
  their excess IPs (printed, never applied).
- ``--check-conntrack PATH``: same, from conntrack -L style output,
  per source IP.
- ``--validate-nft``: generate a sample ruleset from the config's
  example IPs (or --ips) and validate it with ``nft --check``.

No mode touches a live server, restarts a service, or applies a
firewall rule. That is by design: this tool reports and drafts; the
operator applies.
"""

import argparse
import json
import logging
import sys
import time

from . import conntrack as conntrack_mod
from . import nft as nft_mod
from . import xray_log as xray_mod
from .config import limits_for, load_config
from .hy2_auth import serve
from .limiter import Limiter

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def _parse_listen(value):
    host, _, port = value.rpartition(":")
    return host or "127.0.0.1", int(port)


def cmd_serve(cfg, args):
    host, port = _parse_listen(cfg["hy2"]["listen"])
    serve(cfg, host=host, port=port)
    return 0


def cmd_check_xray(cfg, args):
    with open(args.check_xray, "r", encoding="utf-8", errors="replace") as f:
        entries, skipped = xray_mod.parse_lines(f)
    now = args.now if args.now else time.time()
    per_email, skipped_window = xray_mod.aggregate(
        entries, cfg["xray"]["window_seconds"], now
    )
    over = xray_mod.over_limit_users(per_email, cfg, cfg.get("email_to_user", {}))
    print("parsed=%d skipped_lines=%d skipped_undated=%d" % (len(entries), skipped, skipped_window))
    for email, stats in sorted(per_email.items()):
        print(
            "email=%s ips=%d connections=%d"
            % (email, len(stats["ips"]), stats["connections"])
        )
    block_ips = []
    for item in over:
        max_ips, _ = limits_for(cfg, item["user"])
        excess = xray_mod.excess_ips_for_block(item, max_ips)
        print(
            "OVER_LIMIT user=%s email=%s ips=%d connections=%d violated=%s block=%s"
            % (
                item["user"],
                item["email"],
                item["ip_count"],
                item["connections"],
                item["violated"],
                ",".join(excess) if excess else "-",
            )
        )
        block_ips.extend(excess)
    if block_ips:
        table = cfg["nft"]["table"]
        chain = cfg["nft"]["chain"]
        print("--- nft ruleset (DRY-RUN, not applied) ---")
        print(nft_mod.build_ruleset(block_ips, table, chain))
        print("--- nft add commands (DRY-RUN, not applied) ---")
        for command in nft_mod.build_add_commands(block_ips, table, chain):
            print(command)
    else:
        print("no over-limit users; no rules generated")
    return 0


def cmd_check_conntrack(cfg, args):
    with open(args.check_conntrack, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    entries, skipped = conntrack_mod.parse_conntrack(text)
    counts = conntrack_mod.count_by_ip(entries, cfg["conntrack"]["ports"])
    max_per_ip = args.max_per_ip or cfg["global"]["max_connections_per_user"]
    over = conntrack_mod.over_limit_ips(counts, max_per_ip)
    print("parsed=%d skipped=%d" % (len(entries), skipped))
    for ip, count in sorted(counts.items()):
        print("ip=%s connections=%d" % (ip, count))
    if over:
        table = cfg["nft"]["table"]
        chain = cfg["nft"]["chain"]
        print("OVER_LIMIT: %s" % json.dumps(over, sort_keys=True))
        print("--- nft ruleset (DRY-RUN, not applied) ---")
        print(nft_mod.build_ruleset(list(over.keys()), table, chain))
    else:
        print("no over-limit IPs; no rules generated")
    return 0


def cmd_validate_nft(cfg, args):
    ips = args.ips or ["203.0.113.10", "2001:db8::1"]
    ruleset = nft_mod.build_ruleset(ips, cfg["nft"]["table"], cfg["nft"]["chain"])
    print(ruleset)
    status, detail = nft_mod.validate_ruleset(ruleset)
    if status is True:
        print("nft --check: VALID")
    elif status is False:
        print("nft --check: INVALID: %s" % detail)
        return 1
    else:
        print("nft --check: SKIPPED (%s)" % detail)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="proxy-device-limit (dry-run tool)")
    parser.add_argument("--config", required=True, help="path to JSON config")
    parser.add_argument("--serve", action="store_true", help="run HY2 HTTP auth endpoint")
    parser.add_argument("--check-xray", metavar="PATH", help="parse an Xray access log")
    parser.add_argument("--check-conntrack", metavar="PATH", help="parse conntrack -L output")
    parser.add_argument("--validate-nft", action="store_true", help="validate sample nft ruleset")
    parser.add_argument("--ips", nargs="*", default=[], help="IPs for --validate-nft")
    parser.add_argument(
        "--max-per-ip", type=int, default=0, help="per-IP conn limit for --check-conntrack"
    )
    parser.add_argument(
        "--now",
        type=float,
        default=0,
        help="explicit epoch seconds for --check-xray window math (testing aid)",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    if args.serve:
        return cmd_serve(cfg, args)
    if args.check_xray:
        return cmd_check_xray(cfg, args)
    if args.check_conntrack:
        return cmd_check_conntrack(cfg, args)
    if args.validate_nft:
        return cmd_validate_nft(cfg, args)
    build_parser().print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

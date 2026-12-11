# proxy-device-limit

A small, dependency-free Python tool that enforces per-user device/IP
limits across proxy protocols — and drafts (never applies) nftables
blocks for offenders.

## What it covers

- **Hysteria2** (official server): an HTTP auth endpoint matching the
  official contract (`POST {addr, auth, tx}` -> `200 {"ok", "id"}`),
  plus reconcile via the Traffic Stats API (`GET /online` = true live
  device counts per user).
- **Xray family** (VLESS / VMess / Trojan / Shadowsocks): access-log
  parsing that attributes connections to users by email, then drafts
  nftables blocks for the excess IPs of over-limit users.
- **Generic fallback** (any protocol): per-source-IP live connection
  counts from conntrack-style output, with optional destination-port
  filtering.

## Quickstart

```sh
cd ~/workspace/custom-skills/proxy-device-limit
cp tool/config.example.json my-config.json
# edit my-config.json: replace every CHANGE-ME, set your limits
./run_tests.sh
python3 -m tool.main --config my-config.json --serve            # HY2 auth endpoint
python3 -m tool.main --config my-config.json --check-xray /path/to/access.log
python3 -m tool.main --config my-config.json --check-conntrack /path/to/conntrack.txt --max-per-ip 5
python3 -m tool.main --config my-config.json --validate-nft
```

Requirements: Python 3.8+ (stdlib only, no pip packages).

## Safety model

- **Dry-run only.** The tool prints nftables rules; it never runs
  `nft` without `--check` and never applies a rule, restarts a service,
  or changes a live node's auth. Applying is always your manual step.
- **No real credentials.** Example configs, tests, and docs use
  placeholders (`alice`, `example.com`, documentation IPs) only.
- **Auth endpoint stays private.** Bind it to localhost or a private
  interface; it must not be reachable from the internet.

## The one limitation to understand first

Hysteria2's HTTP auth is asked exactly once per connection and never
reports disconnects, so auth-time counting alone cannot know the true
live device count. This tool approximates with TTL expiry and
reconciles accurately when you configure the Traffic Stats API
(`GET /online`). If that API is not configured, only the TTL
approximation exists — see `SKILL.md` "Known limitations" for the full
list, including the Xray windowed-counting caveat and the blunt
per-IP block policy.

Full agent-facing contract (config schema, run modes, test evidence,
per-protocol boundaries): see `SKILL.md`.

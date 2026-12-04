#!/usr/bin/env python3
"""Print the request distribution per client address and minute of a Caddy JSON access log.

Reads the log on stdin. Used by the pre-apply go/no-go check in
hetzner/RUNBOOK-edge.md. It prints counts and percentiles only, never a client
address, so client IPs stay on the host.
"""

from __future__ import annotations

import collections
import ipaddress
import json
import sys
from typing import Any

BRIDGE = ipaddress.ip_network("172.16.0.0/12")


def in_bridge(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in BRIDGE
    except ValueError:
        return False


def main() -> int:
    buckets: collections.Counter[tuple[str, int]] = collections.Counter()
    for line in sys.stdin:
        try:
            entry: Any = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        request = entry.get("request", {})
        ip = request.get("remote_ip") if isinstance(request, dict) else None
        ts = entry.get("ts")
        if ip and ts:
            buckets[(str(ip), int(ts // 60))] += 1
    counts = sorted(buckets.values())
    n = len(counts)
    bridged = sum(1 for (ip, _minute) in buckets if in_bridge(ip))
    print("IP-minutes observed:", n)
    share = f" ({100 * bridged / n:.1f}%)" if n else ""
    print("IP-minutes keyed on 172.16.0.0/12:", bridged, share)
    for pct in (50, 90, 99, 99.9):
        print(f"p{pct}:", counts[min(n - 1, int(n * pct / 100))] if n else 0)
    print("max:", counts[-1] if counts else 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Read mx1's deferral, bounce and rejection counts from Prometheus on edge1.

mx1 has one mail lane today, and Stalwart's counters carry no lane label, so the
counts are for mx1 as a whole, not per lane. Per-lane series need the label
tracked in branchLeft/workspace#4858. See branchLeft/workspace#4249.

The metric names are the ones the existing Prometheus rules read in
hetzner/monitoring/stack/prometheus/alerts.yml.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any, cast

LANE = "mx1"
DEFAULT_WINDOW = "6h"
TIMEOUT_SECONDS = 10.0

METRICS: Mapping[str, str] = {
    "deferral": "queue_rescheduled",
    "bounce": "delivery_dsn_perm_fail",
    "rejection": "delivery_rcpt_to_rejected",
}

WINDOW_PATTERN = re.compile(r"^[1-9][0-9]*[smhdw]$")

JsonGet = Callable[[str], Mapping[str, Any]]


@dataclasses.dataclass(frozen=True)
class LaneCounts:
    """Counts over one window. None means the series is absent, not zero."""

    lane: str
    window: str
    deferral: float | None
    bounce: float | None
    rejection: float | None


def query_expression(metric: str, window: str) -> str:
    """The PromQL for one counter's increase over the window, summed to one series."""
    if not WINDOW_PATTERN.fullmatch(window):
        raise ValueError(f"window {window!r} is not a Prometheus duration such as 6h")
    return f"sum(increase({metric}[{window}]))"


def parse_instant_value(payload: Mapping[str, Any]) -> float | None:
    """The single value of an instant query, or None when the series is absent."""
    if payload.get("status") != "success":
        raise ValueError("Prometheus query did not succeed")
    data = payload.get("data")
    if not isinstance(data, Mapping):
        raise ValueError("Prometheus response has no data object")
    result = cast(list[Any], data.get("result", []))
    if not result:
        return None
    if len(result) != 1:
        raise ValueError(f"expected one series from sum(), got {len(result)}")
    sample = cast(Mapping[str, Any], result[0])
    value = cast(list[Any], sample["value"])
    return float(str(value[1]))


def validate_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("the Prometheus URL must be an http or https origin")
    return base_url.rstrip("/")


def fetch_counts(
    base_url: str,
    window: str = DEFAULT_WINDOW,
    get_json: JsonGet | None = None,
) -> LaneCounts:
    """Query each counter once and return mx1's counts for the window."""
    origin = validate_base_url(base_url)
    fetch = get_json if get_json is not None else _http_get_json
    values: dict[str, float | None] = {}
    for kind, metric in METRICS.items():
        query = urllib.parse.urlencode({"query": query_expression(metric, window)})
        values[kind] = parse_instant_value(fetch(f"{origin}/api/v1/query?{query}"))
    return LaneCounts(
        lane=LANE,
        window=window,
        deferral=values["deferral"],
        bounce=values["bounce"],
        rejection=values["rejection"],
    )


def _http_get_json(url: str) -> Mapping[str, Any]:
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:
        body: Any = json.loads(response.read().decode("utf-8"))
    if not isinstance(body, dict):
        raise ValueError("Prometheus returned a non-object JSON body")
    return cast(Mapping[str, Any], body)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--prometheus-url", required=True, help="origin of Prometheus on edge1")
    parser.add_argument("--window", default=DEFAULT_WINDOW, help="Prometheus duration, e.g. 6h")
    args = parser.parse_args(argv)
    counts = fetch_counts(args.prometheus_url, args.window)
    json.dump(dataclasses.asdict(counts), sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

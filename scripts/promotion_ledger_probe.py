#!/usr/bin/env python3
"""Anonymous probes of the promotion-ledger bucket's public folder, run by its apply after the read-back.

The bucket is public for reads under `promotion-ledger/v1/` and never listable (hetzner/promotionLedgerBucket.ts).
These probes send no credential at all, so they test what the whole internet can do. Two rules:

- A get of the read-check object must answer 200. The stack puts that small fixed object under the public folder,
  so it exists before any ledger does. A missing object is not a valid answer: Ceph answers 403 for a missing key
  when the bucket denies listing to anonymous, so a 404 or 403 here means the public read grant does not apply.
- A listing, of the folder or of the bucket, must be refused with 403.

Exit 0 when every probe holds, 1 when one does not. The output names each probe and its status, never a body.
"""

from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass

DEFAULT_ENDPOINT = "https://nbg1.your-objectstorage.com"
DEFAULT_BUCKET = "branchleft-promotion-ledger"
FOLDER = "promotion-ledger/v1/"
READ_CHECK = "read-check.txt"
TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class Probe:
    name: str
    url: str
    holds: Callable[[int], bool]
    expected: str


def probes(endpoint: str, bucket: str) -> list[Probe]:
    base = f"{endpoint}/{bucket}"
    return [
        Probe(
            name="anonymous get of the read-check object",
            url=f"{base}/{FOLDER}{READ_CHECK}",
            holds=lambda code: code == 200,
            expected="200",
        ),
        Probe(
            name="anonymous list of the folder",
            url=f"{base}/?list-type=2&prefix={FOLDER}",
            holds=lambda code: code == 403,
            expected="403",
        ),
        Probe(
            name="anonymous list of the bucket",
            url=f"{base}/?list-type=2",
            holds=lambda code: code == 403,
            expected="403",
        ),
    ]


def status_of(url: str) -> int:
    """The HTTP status of an anonymous GET. A refusal is an answer, so it is returned, not raised."""
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return int(response.status)
    except urllib.error.HTTPError as error:
        return int(error.code)


def run(
    probe_list: Sequence[Probe], fetch: Callable[[str], int], out: Callable[[str], None]
) -> int:
    failed = 0
    for probe in probe_list:
        code = fetch(probe.url)
        if probe.holds(code):
            out(f"PASS {probe.name}: {code}")
        else:
            failed += 1
            out(f"FAIL {probe.name}: {code}, expected {probe.expected}")
    return 1 if failed else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--bucket", default=DEFAULT_BUCKET)
    args = parser.parse_args(argv)
    if not args.endpoint.startswith("https://"):
        print("the endpoint must be https", file=sys.stderr)
        return 2
    return run(probes(args.endpoint, args.bucket), status_of, print)


if __name__ == "__main__":
    sys.exit(main())

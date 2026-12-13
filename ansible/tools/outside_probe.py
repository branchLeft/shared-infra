"""Judge the public names from outside: run on the CI runner, never on a host.

`baseline` probes every public name before a release and writes the names already red to a JSON
file. `judge` answers for the names given, or for all of them, leaving out the baseline-red names
(counted as known-red). A name is good when a secure connection succeeds with a valid certificate
and the status is under 300; redirects are not followed. Each name gets three reads, 5 s apart,
and good needs all three. Response bodies and headers are never printed.

Standard output is one line: `outside=green|red|known-red count=N`. Exit status is 0 only for
green and known-red.
"""

# ruff: noqa: TRY003, DOC501

from __future__ import annotations

import argparse
import http.client
import json
import ssl
import sys
import time
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ruamel.yaml import YAML

DEFAULT_CONFIG = (
    Path(__file__).resolve().parents[2] / "hetzner" / "status" / "stack" / "config.yaml"
)
READS = 3
READ_GAP_SECONDS = 5.0
READ_TIMEOUT_SECONDS = 10.0
DEFAULT_DEADLINE_SECONDS = 900.0
BASELINE_VERSION = 1
USER_AGENT = "outside-probe"
TEST_ENDPOINT = "TEST"


class ProbeError(Exception):
    """A config, baseline or argument problem; the run cannot give a verdict."""


class DeadlineError(Exception):
    """The whole run ran out of time before every read was made."""


@dataclass(frozen=True)
class Endpoint:
    name: str
    host: str
    port: int
    path: str


@dataclass(frozen=True)
class Deadline:
    clock: Callable[[], float]
    end: float

    def remaining(self) -> float:
        return self.end - self.clock()

    def check(self) -> None:
        if self.remaining() <= 0:
            raise DeadlineError


def load_endpoints(path: Path) -> list[Endpoint]:
    """Return the public names from the generated status config, without the TEST endpoint."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ProbeError(f"cannot read config {path}: {error}") from error
    data: object = YAML(typ="safe").load(text)
    if not isinstance(data, dict):
        raise ProbeError(f"config {path} is not a mapping")
    raw = data.get("endpoints")
    if not isinstance(raw, list):
        raise ProbeError(f"config {path} has no endpoints list")
    endpoints: list[Endpoint] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ProbeError("an endpoint is not a mapping")
        name = item.get("name")
        url = item.get("url")
        if not isinstance(name, str) or not isinstance(url, str):
            raise ProbeError("an endpoint has no name or url")
        if name == TEST_ENDPOINT or item.get("group") == TEST_ENDPOINT:
            continue
        endpoints.append(_parse_endpoint(name, url))
    if not endpoints:
        raise ProbeError(f"config {path} has no public names to probe")
    names = [endpoint.name for endpoint in endpoints]
    if len(set(names)) != len(names):
        raise ProbeError("config has a duplicate public name")
    return endpoints


def _parse_endpoint(name: str, url: str) -> Endpoint:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname is None:
        raise ProbeError(f"endpoint {name} is not an https url")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Endpoint(name=name, host=parts.hostname, port=parts.port or 443, path=path)


def load_baseline(path: Path) -> frozenset[str]:
    """Return the baseline-red names; a missing or malformed file is an error."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ProbeError(f"cannot read baseline {path}: {error}") from error
    try:
        data: object = json.loads(text)
    except json.JSONDecodeError as error:
        raise ProbeError(f"baseline {path} is not JSON") from error
    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise ProbeError(f"baseline {path} has the wrong shape or version")
    red = data.get("red")
    if not isinstance(red, list) or not all(isinstance(name, str) for name in red):
        raise ProbeError(f"baseline {path} has no red name list")
    return frozenset(red)


def read_once(endpoint: Endpoint, context: ssl.SSLContext, timeout: float) -> bool:
    """One read: a valid certificate, status under 300, and no redirect followed."""
    connection = http.client.HTTPSConnection(
        endpoint.host, endpoint.port, timeout=timeout, context=context
    )
    try:
        connection.request(
            "GET",
            endpoint.path,
            headers={"User-Agent": USER_AGENT, "Connection": "close"},
        )
        response = connection.getresponse()
        status = response.status
        response.close()
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()
    return status < 300


def name_is_good(
    endpoint: Endpoint,
    *,
    context: ssl.SSLContext,
    deadline: Deadline,
    sleep: Callable[[float], None],
) -> bool:
    """All three reads must be good; the deadline running out raises DeadlineError."""
    results: list[bool] = []
    for index in range(READS):
        deadline.check()
        timeout = min(READ_TIMEOUT_SECONDS, deadline.remaining())
        results.append(read_once(endpoint, context, timeout))
        if index < READS - 1:
            sleep(READ_GAP_SECONDS)
    return all(results)


def _write_baseline(path: Path, red: list[str]) -> None:
    payload = {"version": BASELINE_VERSION, "red": sorted(red)}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(
    argv: Sequence[str] | None = None,
    *,
    context: ssl.SSLContext | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    common.add_argument("--deadline", type=float, default=DEFAULT_DEADLINE_SECONDS)
    base = sub.add_parser("baseline", parents=[common])
    base.add_argument("--out", type=Path, required=True)
    judge = sub.add_parser("judge", parents=[common])
    judge.add_argument("--baseline", type=Path, required=True)
    judge.add_argument("--name", action="append", default=[])
    args = parser.parse_args(argv)
    tls = context if context is not None else ssl.create_default_context()
    deadline = Deadline(clock=clock, end=clock() + float(args.deadline))

    if args.mode == "baseline":
        return _run_baseline(args.config, args.out, tls, deadline, sleep)
    return _run_judge(args.config, args.baseline, args.name, tls, deadline, sleep)


def _run_baseline(
    config: Path,
    out: Path,
    tls: ssl.SSLContext,
    deadline: Deadline,
    sleep: Callable[[float], None],
) -> int:
    try:
        endpoints = load_endpoints(config)
        red = [
            endpoint.name
            for endpoint in endpoints
            if not name_is_good(endpoint, context=tls, deadline=deadline, sleep=sleep)
        ]
        _write_baseline(out, red)
    except (ProbeError, DeadlineError, OSError) as error:
        print(f"baseline failed: {error}", file=sys.stderr)
        print("baseline=failed")
        return 1
    for name in red:
        print(f"baseline red: {name}", file=sys.stderr)
    print(f"baseline=written red={len(red)} count={len(endpoints)}")
    return 0


def _scope(endpoints: list[Endpoint], names: list[str]) -> list[Endpoint]:
    """Return every endpoint when no name is given; otherwise only the named ones."""
    if not names:
        return endpoints
    known_names = {endpoint.name for endpoint in endpoints}
    missing = sorted(set(names) - known_names)
    if missing:
        raise ProbeError(f"unknown public name: {', '.join(missing)}")
    return [endpoint for endpoint in endpoints if endpoint.name in set(names)]


def _run_judge(
    config: Path,
    baseline_path: Path,
    names: list[str],
    tls: ssl.SSLContext,
    deadline: Deadline,
    sleep: Callable[[float], None],
) -> int:
    count = 0
    try:
        endpoints = load_endpoints(config)
        count = len(endpoints)
        known = load_baseline(baseline_path)
        scope = _scope(endpoints, names)
        count = len(scope)
        new_red: list[str] = []
        known_red: list[str] = []
        for endpoint in scope:
            if endpoint.name in known:
                known_red.append(endpoint.name)
                continue
            if not name_is_good(endpoint, context=tls, deadline=deadline, sleep=sleep):
                new_red.append(endpoint.name)
    except (ProbeError, DeadlineError, OSError) as error:
        print(f"judge failed: {error}", file=sys.stderr)
        print(f"outside=red count={count}")
        return 1
    for name in new_red:
        print(f"red: {name}", file=sys.stderr)
    if new_red:
        verdict = "red"
    elif known_red:
        verdict = "known-red"
    else:
        verdict = "green"
    print(f"outside={verdict} count={count}")
    return 0 if verdict in ("green", "known-red") else 1


if __name__ == "__main__":
    raise SystemExit(main())

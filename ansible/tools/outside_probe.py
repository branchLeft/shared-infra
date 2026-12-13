# ruff: noqa: TRY003, DOC501
"""Judge, from outside on the CI runner, whether the public names are up. Never run on a host.

`baseline` probes every public name before a release, writes the names already red and the commit
they were probed for to a JSON file, and refuses (writes nothing) when every name is red.
`judge` answers for all the names, or the named ones, and leaves out the baseline-red names,
which are counted as known-red. It answers red when the baseline is for another commit.

A name is good when each of three reads, 5 s apart, returns a status from 200 to 299 over a
secure connection with a valid certificate for the name. Each read runs in its own child process,
killed at the read limit or at the overall deadline, whichever comes first; a killed read is bad.
Names are probed at the same time. Redirects are not followed. Response bodies and headers are
never printed.

Standard output is one line: `outside=green|red|known-red count=N`, where count is 0 for green and
the number of red names for red and known-red. Exit statuses match ansible/tools/health_gate.py:
green 0, known-red 10, red 30. Bad input gives `outside=red count=0`, a short reason on standard
error and exit 30.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import re
import ssl
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

DEFAULT_CONFIG: Final = (
    Path(__file__).resolve().parents[2] / "hetzner" / "status" / "stack" / "config.yaml"
)
READS: Final = 3
READ_GAP_SECONDS: Final = 5.0
READ_LIMIT_SECONDS: Final = 10.0
DEFAULT_DEADLINE_SECONDS: Final = 120.0
BASELINE_VERSION: Final = 1
TEST_ENDPOINT: Final = "TEST"
CHILD_MARKER: Final = "_read"
USER_AGENT: Final = "outside-probe"
COMMIT_PATTERN: Final = re.compile(r"[0-9a-f]{40}")

EXIT_GREEN: Final = 0
EXIT_KNOWN_RED: Final = 10
EXIT_RED: Final = 30

GOOD: Final = "good"
BAD: Final = "bad"
CUT: Final = "cut"

Sleep = Callable[[float], None]


class ProbeError(Exception):
    """Bad input or a run that cannot give a verdict. `count` is what the line reports."""

    def __init__(self, message: str, count: int = 0) -> None:
        super().__init__(message)
        self.count = count


class UsageError(ProbeError):
    """A wrong argument on the command line."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise UsageError(f"wrong arguments: {message}")


@dataclass(frozen=True)
class Endpoint:
    name: str
    host: str
    port: int
    path: str


@dataclass
class Deadline:
    end: float

    def remaining(self) -> float:
        return self.end - time.monotonic()


def _parse_endpoint(name: str, url: str) -> Endpoint:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise ProbeError(f"endpoint {name} has a bad url or port") from error
    if parts.scheme != "https" or parts.hostname is None:
        raise ProbeError(f"endpoint {name} is not an https url")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Endpoint(name=name, host=parts.hostname, port=port or 443, path=path)


def load_endpoints(path: Path) -> list[Endpoint]:
    """Return the public names from the generated status config, without the TEST endpoint."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ProbeError(f"cannot read config: {type(error).__name__}") from error
    try:
        data: object = YAML(typ="safe").load(text)
    except (YAMLError, ValueError) as error:
        raise ProbeError("config is not readable YAML") from error
    if not isinstance(data, dict):
        raise ProbeError("config is not a mapping")
    raw = data.get("endpoints")
    if not isinstance(raw, list):
        raise ProbeError("config has no endpoints list")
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
        raise ProbeError("config has no public names to probe")
    names = [endpoint.name for endpoint in endpoints]
    if len(set(names)) != len(names):
        raise ProbeError("config has a duplicate public name")
    return endpoints


def check_names(endpoints: list[Endpoint], expected: int) -> None:
    """The config must hold exactly the number of public names the caller expects."""
    if len(endpoints) != expected:
        raise ProbeError(f"config holds {len(endpoints)} public names, expected {expected}")


def load_baseline(path: Path) -> tuple[str, frozenset[str]]:
    """Return the commit and the baseline-red names; a missing or malformed file is an error."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ProbeError(f"cannot read baseline: {type(error).__name__}") from error
    try:
        data: object = json.loads(text)
    except ValueError as error:
        raise ProbeError("baseline is not JSON") from error
    if not isinstance(data, dict):
        raise ProbeError("baseline is not an object")
    version = data.get("version")
    if type(version) is not int or version != BASELINE_VERSION:
        raise ProbeError("baseline version is not the integer 1")
    commit = data.get("commit")
    if not isinstance(commit, str) or COMMIT_PATTERN.fullmatch(commit) is None:
        raise ProbeError("baseline has no 40-character commit")
    red = data.get("red")
    if not isinstance(red, list) or not all(isinstance(name, str) for name in red):
        raise ProbeError("baseline has no red name list")
    return commit, frozenset(red)


def read_once(endpoint: Endpoint, *, cafile: str | None, limit: float, deadline: Deadline) -> str:
    """One read in its own child process, killed at the limit or the deadline, whichever first."""
    remaining = deadline.remaining()
    if remaining <= 0:
        return CUT
    seconds = min(limit, remaining)
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        CHILD_MARKER,
        endpoint.host,
        str(endpoint.port),
        endpoint.path,
        cafile or "",
    ]
    try:
        # A list with no shell: the values are the committed config's names, paths and hosts.
        done = subprocess.run(  # noqa: S603
            command,
            capture_output=True,
            timeout=seconds,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return CUT if seconds < limit else BAD
    except OSError:
        return BAD
    if done.returncode != 0:
        return BAD
    text = done.stdout.decode("ascii", "replace").strip()
    if not text.isdigit():
        return BAD
    return GOOD if 200 <= int(text) <= 299 else BAD


def probe_name(
    endpoint: Endpoint,
    *,
    cafile: str | None,
    limit: float,
    deadline: Deadline,
    sleep: Sleep,
) -> str:
    """GOOD only if all three reads are good; CUT if the deadline cut the run short."""
    outcomes: list[str] = []
    for index in range(READS):
        if index:
            sleep(min(READ_GAP_SECONDS, max(0.0, deadline.remaining())))
        outcome = read_once(endpoint, cafile=cafile, limit=limit, deadline=deadline)
        if outcome == CUT:
            return CUT
        outcomes.append(outcome)
    return GOOD if all(outcome == GOOD for outcome in outcomes) else BAD


def probe_all(
    endpoints: list[Endpoint],
    *,
    cafile: str | None,
    limit: float,
    deadline: Deadline,
    sleep: Sleep,
) -> dict[str, str]:
    """Probe every name at the same time; the result maps each name to GOOD, BAD or CUT."""
    if not endpoints:
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(endpoints)) as pool:
        futures = {
            endpoint.name: pool.submit(
                probe_name,
                endpoint,
                cafile=cafile,
                limit=limit,
                deadline=deadline,
                sleep=sleep,
            )
            for endpoint in endpoints
        }
        return {name: future.result() for name, future in futures.items()}


def _scope(endpoints: list[Endpoint], names: list[str]) -> list[Endpoint]:
    """Every endpoint when no name is given; otherwise only the named ones."""
    if not names:
        return endpoints
    known_names = {endpoint.name for endpoint in endpoints}
    missing = sorted(set(names) - known_names)
    if missing:
        raise ProbeError(f"unknown public name: {', '.join(missing)}")
    wanted = set(names)
    return [endpoint for endpoint in endpoints if endpoint.name in wanted]


def _commit(text: str) -> str:
    lowered = text.lower()
    if COMMIT_PATTERN.fullmatch(lowered) is None:
        raise argparse.ArgumentTypeError("the commit must be 40 hexadecimal characters")
    return lowered


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="outside_probe.py", add_help=False)
    sub = parser.add_subparsers(dest="mode", required=True, parser_class=_Parser)
    baseline = sub.add_parser("baseline", add_help=False)
    baseline.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    baseline.add_argument("--expect-names", type=int, required=True)
    baseline.add_argument("--out", type=Path, required=True)
    baseline.add_argument("--commit", type=_commit, required=True)
    baseline.add_argument("--deadline", type=float, default=DEFAULT_DEADLINE_SECONDS)
    judge = sub.add_parser("judge", add_help=False)
    judge.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    judge.add_argument("--expect-names", type=int, required=True)
    judge.add_argument("--baseline", type=Path, required=True)
    judge.add_argument("--baseline-commit", type=_commit, required=True)
    judge.add_argument("--name", action="append", default=[])
    judge.add_argument("--deadline", type=float, default=DEFAULT_DEADLINE_SECONDS)
    return parser


def _run_baseline(args: argparse.Namespace, cafile: str | None, limit: float, sleep: Sleep) -> int:
    endpoints = load_endpoints(args.config)
    check_names(endpoints, args.expect_names)
    deadline = Deadline(time.monotonic() + args.deadline)
    results = probe_all(endpoints, cafile=cafile, limit=limit, deadline=deadline, sleep=sleep)
    if any(outcome == CUT for outcome in results.values()):
        raise ProbeError("the deadline ran out before every name was read; no baseline written")
    red = sorted(name for name, outcome in results.items() if outcome != GOOD)
    if len(red) == len(endpoints):
        raise ProbeError(
            "every public name is red: the runner may have no network; no baseline written",
            count=len(red),
        )
    payload = {"version": BASELINE_VERSION, "commit": args.commit, "red": red}
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    for name in red:
        print(f"baseline red: {name}", file=sys.stderr)
    print(f"baseline=written red={len(red)} count={len(endpoints)}")
    return EXIT_GREEN


def _run_judge(args: argparse.Namespace, cafile: str | None, limit: float, sleep: Sleep) -> int:
    endpoints = load_endpoints(args.config)
    check_names(endpoints, args.expect_names)
    commit, known = load_baseline(args.baseline)
    if commit != args.baseline_commit:
        raise ProbeError("the baseline is for another commit")
    scope = _scope(endpoints, args.name)
    known_in = [endpoint for endpoint in scope if endpoint.name in known]
    to_probe = [endpoint for endpoint in scope if endpoint.name not in known]
    deadline = Deadline(time.monotonic() + args.deadline)
    results = probe_all(to_probe, cafile=cafile, limit=limit, deadline=deadline, sleep=sleep)
    new_red = sorted(name for name, outcome in results.items() if outcome != GOOD)
    for name in new_red:
        print(f"red: {name}", file=sys.stderr)
    red_count = len(new_red) + len(known_in)
    if new_red:
        return _verdict("red", red_count, EXIT_RED)
    if known_in:
        return _verdict("known-red", red_count, EXIT_KNOWN_RED)
    return _verdict("green", 0, EXIT_GREEN)


def _verdict(name: str, count: int, code: int) -> int:
    print(f"outside={name} count={count}")
    return code


def main(
    argv: Sequence[str] | None = None,
    *,
    cafile: str | None = None,
    sleep: Sleep = time.sleep,
    read_limit: float = READ_LIMIT_SECONDS,
) -> int:
    """Run one mode. Standard output is the one line; bad input gives the red line and a reason."""
    words = list(sys.argv[1:] if argv is None else argv)
    if "-h" in words or "--help" in words:
        print("usage: outside_probe.py {baseline,judge} [options]", file=sys.stderr)
        return EXIT_RED
    try:
        args = _parser().parse_args(words)
        if args.mode == "baseline":
            return _run_baseline(args, cafile, read_limit, sleep)
        return _run_judge(args, cafile, read_limit, sleep)
    except ProbeError as error:
        print(f"refused: {error}", file=sys.stderr)
        print(f"outside=red count={error.count}")
        return EXIT_RED
    except (OSError, ValueError) as error:
        print(f"refused: {type(error).__name__}", file=sys.stderr)
        print("outside=red count=0")
        return EXIT_RED


def child_read(args: Sequence[str]) -> int:
    """The child process: one read, the status code on standard output and nothing else."""
    if len(args) != 4:
        return 3
    host, port_text, path, cafile = args
    try:
        context = ssl.create_default_context(cafile=cafile or None)
        connection = http.client.HTTPSConnection(
            host, int(port_text), timeout=READ_LIMIT_SECONDS, context=context
        )
        connection.request("GET", path, headers={"User-Agent": USER_AGENT, "Connection": "close"})
        response = connection.getresponse()
        status = response.status
        response.close()
        connection.close()
    except (OSError, http.client.HTTPException, ValueError):
        return 3
    sys.stdout.write(f"{status}\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == CHILD_MARKER:
        raise SystemExit(child_read(sys.argv[2:]))
    raise SystemExit(main())

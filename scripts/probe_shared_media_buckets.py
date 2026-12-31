#!/usr/bin/env python3
"""Probe the three shared media buckets after an apply: each key is limited to its role.

Run by the `hetzner-media-probe` CI job after `hetzner-media-apply`. For each
bucket it checks, against the live endpoint:

- an anonymous list is refused (AccessDenied);
- the gateway's real key writes a probe object, and its delete is refused;
- the reader's key reads the probe object and lists the bucket, and its write is refused;
- the erasure key deletes the probe object (the only key that may).

Every write goes under one probe prefix, `ci-probe/<run id>/`, and the erasure
key removes it at the end. No other object is read or written.

A check passes only when the outcome matches its expectation. A call that fails
for any reason other than AccessDenied (no network, a bad endpoint) is a failure
for an expected refusal too, so a broken probe cannot pass for a refused key.

Credentials arrive as environment variables. The access key ids are the part of
the `PROJECT:ACCESS_KEY` variables after the colon; the secrets are named
MEDIA_<ROLE>_SECRET_ACCESS_KEY. Only names and error codes are printed.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from typing import Final

ROLES: Final[tuple[str, ...]] = ("gateway", "reader", "erasure")
SHARED_BUCKET_COUNT: Final[int] = 3
PROBE_PREFIX: Final[str] = "ci-probe"
ERROR_CODE = re.compile(r"\((\w+)\)")
AWS_CREDENTIAL_VARS: Final[tuple[str, ...]] = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
)


@dataclasses.dataclass(frozen=True)
class Creds:
    access_key_id: str
    secret_access_key: str


@dataclasses.dataclass(frozen=True)
class Outcome:
    ok: bool
    error_code: str  # "" when the call succeeded; otherwise the AWS error code, or "UNKNOWN"


# role None means anonymous. Returns the outcome of `aws s3api <args>`.
Runner = Callable[[str | None, Sequence[str]], Outcome]


@dataclasses.dataclass(frozen=True)
class Check:
    name: str
    role: str | None
    expect_allowed: bool
    args: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Result:
    check: Check
    outcome: Outcome
    failure: str  # "" when the check passed


def judge(check: Check, outcome: Outcome) -> str:
    """Return a failure message, or "" when the outcome matches the expectation."""
    if check.expect_allowed:
        if outcome.ok:
            return ""
        return f"expected allowed, got {outcome.error_code or 'a failed call'}"
    if outcome.ok:
        return "expected refused, but the call succeeded"
    if outcome.error_code == "AccessDenied":
        return ""
    return f"expected refused (AccessDenied), got {outcome.error_code or 'a failed call'}"


def checks_for_bucket(bucket: str, probe_key: str, denied_key: str) -> list[Check]:
    """The checks for one bucket, in the order they run. The gateway writes before the reader reads."""
    return [
        Check("anonymous list refused", None, False, ("list-objects-v2", "--bucket", bucket, "--max-keys", "1")),
        Check(
            "gateway writes probe object",
            "gateway",
            True,
            ("put-object", "--bucket", bucket, "--key", probe_key, "--body", "{body}"),
        ),
        Check(
            "reader reads probe object",
            "reader",
            True,
            ("get-object", "--bucket", bucket, "--key", probe_key, "{out}"),
        ),
        Check("reader lists bucket", "reader", True, ("list-objects-v2", "--bucket", bucket, "--prefix", PROBE_PREFIX)),
        Check(
            "reader write refused",
            "reader",
            False,
            ("put-object", "--bucket", bucket, "--key", denied_key, "--body", "{body}"),
        ),
        Check("gateway delete refused", "gateway", False, ("delete-object", "--bucket", bucket, "--key", probe_key)),
        Check("erasure deletes probe object", "erasure", True, ("delete-object", "--bucket", bucket, "--key", probe_key)),
    ]


def run_checks(bucket: str, run_id: str, runner: Runner, body_path: str, out_path: str) -> list[Result]:
    probe_key = f"{PROBE_PREFIX}/{run_id}/probe.txt"
    denied_key = f"{PROBE_PREFIX}/{run_id}/reader-denied.txt"
    results: list[Result] = []
    for check in checks_for_bucket(bucket, probe_key, denied_key):
        args = [a.replace("{body}", body_path).replace("{out}", out_path) for a in check.args]
        outcome = runner(check.role, args)
        results.append(Result(check, outcome, judge(check, outcome)))
    return results


def aws_runner(endpoint: str, creds: Mapping[str, Creds]) -> Runner:
    """A runner that calls the AWS CLI against the Hetzner endpoint, one key per role."""

    def run(role: str | None, args: Sequence[str]) -> Outcome:
        env = {k: v for k, v in os.environ.items() if k not in AWS_CREDENTIAL_VARS}
        cmd = ["aws", "s3api", "--endpoint-url", endpoint, *args]
        if role is None:
            cmd.append("--no-sign-request")
        else:
            key = creds[role]
            env["AWS_ACCESS_KEY_ID"] = key.access_key_id
            env["AWS_SECRET_ACCESS_KEY"] = key.secret_access_key
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=120)
        if proc.returncode == 0:
            return Outcome(ok=True, error_code="")
        match = ERROR_CODE.search(proc.stderr)
        # Only the code is kept: the rest of stderr can echo request detail.
        return Outcome(ok=False, error_code=match.group(1) if match else "UNKNOWN")

    return run


def load_creds(environ: Mapping[str, str]) -> dict[str, Creds]:
    """Read each role's key id (from its PROJECT:ACCESS_KEY variable) and secret, by name only."""
    creds: dict[str, Creds] = {}
    missing: list[str] = []
    for role in ROLES:
        var = f"MEDIA_{role.upper()}_KEY"
        secret = f"MEDIA_{role.upper()}_SECRET_ACCESS_KEY"
        value = environ.get(var, "")
        if ":" not in value:
            missing.append(var)
            continue
        secret_value = environ.get(secret, "")
        if not secret_value:
            missing.append(secret)
            continue
        creds[role] = Creds(access_key_id=value.split(":", 1)[1], secret_access_key=secret_value)
    if missing:
        raise SystemExit(f"missing or malformed values (names only): {', '.join(missing)}")
    return creds


def render_table(results: Sequence[Result], bucket: str) -> str:
    lines = [f"### {bucket}", "", "| check | outcome |", "| --- | --- |"]
    for result in results:
        status = "pass" if not result.failure else f"FAIL: {result.failure}"
        lines.append(f"| {result.check.name} | {status} |")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--endpoint", required=True, help="the Hetzner S3 endpoint, such as https://nbg1.your-objectstorage.com")
    parser.add_argument("--bucket", action="append", required=True, help="a shared bucket name; give three")
    parser.add_argument("--run-id", required=True, help="unique per run, names the probe prefix")
    args = parser.parse_args(argv)
    if len(args.bucket) != SHARED_BUCKET_COUNT or len(set(args.bucket)) != SHARED_BUCKET_COUNT:
        raise SystemExit(f"give exactly {SHARED_BUCKET_COUNT} distinct --bucket names")

    creds = load_creds(os.environ)
    runner = aws_runner(args.endpoint, creds)
    failures = 0
    sections: list[str] = []
    with tempfile.TemporaryDirectory() as scratch:
        body_path = os.path.join(scratch, "body.txt")
        out_path = os.path.join(scratch, "out.txt")
        with open(body_path, "w", encoding="utf-8") as handle:
            handle.write(f"probe {args.run_id}\n")
        for bucket in args.bucket:
            results = run_checks(bucket, args.run_id, runner, body_path, out_path)
            failures += sum(1 for r in results if r.failure)
            sections.append(render_table(results, bucket))

    report = "\n\n".join(sections)
    print(report)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write("## Shared media buckets: probe\n\n" + report + "\n")
    if failures:
        print(f"::error::{failures} probe check(s) failed; see the table above", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

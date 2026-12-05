#!/usr/bin/env python3
"""Detect when the pinned CrowdSec image is no longer upstream's newest release.

Narrative, usage notes and rationale: see `check-crowdsec-hub-pin.md` next to this file.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

COMPOSE_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "edge" / "stack" / "compose.yml"
)
LATEST_URL = "https://version.crowdsec.net/latest"

_IMAGE_PATTERN = re.compile(
    r"image:\s*docker\.io/crowdsecurity/crowdsec:(v[0-9][^\s@]*)@"
)


class CheckError(Exception):
    """The check could not be completed -- distinct from a positive stale finding."""


def pinned_version(compose_text: str) -> str:
    """The crowdsec image tag pinned in a compose.yml's text. Raises rather than falling back: a pin not found, or found
    with more than one value, is a reason to stop. Comment lines are skipped first, so a commented-out previous pin
    above the live line can never silently win an unanchored search.
    """
    matches = {
        found.group(1)
        for line in compose_text.splitlines()
        if not line.strip().startswith("#")
        for found in [_IMAGE_PATTERN.search(line)]
        if found
    }
    if not matches:
        raise CheckError(
            "no crowdsec image pin found matching "
            f"{_IMAGE_PATTERN.pattern!r} in the compose file"
        )
    if len(matches) > 1:
        raise CheckError(
            f"more than one crowdsec image pin found: {sorted(matches)} -- "
            "ambiguous, refusing to guess which one is live"
        )
    return next(iter(matches))


def _parse_release(version: str) -> tuple[tuple[int, ...], str]:
    """(numeric release tuple, prerelease suffix) from a 'vX.Y.Z[-rcN]' tag."""
    body = version[1:] if version.startswith("v") else version
    release, _, prerelease = body.partition("-")
    try:
        parts = tuple(int(part) for part in release.split("."))
    except ValueError as exc:
        raise CheckError(f"cannot parse version {version!r} as semver") from exc
    if not parts:
        raise CheckError(f"cannot parse version {version!r} as semver")
    return parts, prerelease


_PRERELEASE_RUN = re.compile(r"\d+|\D+")


def _prerelease_key(prerelease: str) -> tuple:
    """A natural-sort key for a prerelease suffix: digit runs compared by value, not byte, so rc10 sorts after rc2.
    Without it the suffix sorts as a plain string, the same trap the release-triple comparison below avoids.
    """
    return tuple(
        (0, int(run)) if run.isdigit() else (1, run)
        for run in _PRERELEASE_RUN.findall(prerelease)
    )


def compare(a: str, b: str) -> int:
    """-1/0/1 for the release triple exactly as `chooseBranch`'s own

    See check-crowdsec-hub-pin.comments.md, block 1.
    """
    a_release, a_pre = _parse_release(a)
    b_release, b_pre = _parse_release(b)
    if a_release != b_release:
        return -1 if a_release < b_release else 1
    if a_pre == b_pre:
        return 0
    if a_pre == "":
        return 1
    if b_pre == "":
        return -1
    a_key, b_key = _prerelease_key(a_pre), _prerelease_key(b_pre)
    return -1 if a_key < b_key else 1


def is_pin_stale(pinned: str, latest: str) -> bool:
    """True exactly when an unpinned cscli at `pinned` would no longer choose
    `master` -- i.e. upstream's `latest` is newer than the pinned version."""
    return compare(pinned, latest) < 0


def _parse_latest_payload(raw: bytes) -> str:
    """The release name from `version.crowdsec.net/latest`'s JSON body, e.g. `{"name":"v1.7.8", ...}`.
    Cross-checked against `tag_name` when present: a response where they differ reads as a schema change, so it is unparsable.
    """
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CheckError(f"latest-release endpoint did not return JSON: {exc}") from exc
    name = data.get("name") if isinstance(data, dict) else None
    if not isinstance(name, str) or not name:
        raise CheckError(f"latest-release response has no usable 'name' field: {data!r}")
    tag_name = data.get("tag_name") if isinstance(data, dict) else None
    if isinstance(tag_name, str) and tag_name and tag_name != name:
        raise CheckError(
            f"latest-release response disagrees with itself: name={name!r} "
            f"tag_name={tag_name!r}"
        )
    return name


def _fetch_latest_release(url: str = LATEST_URL) -> str:
    """Thin, mechanical wrapper around urllib; the parsing is `_parse_latest_payload`, tested without a network call.
    The endpoint 403s urllib's default User-Agent outright, indistinguishable from an outage; any other string clears it.
    """
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "branchleft-shared-infra-crowdsec-hub-pin-check",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        raise CheckError(f"could not reach {url}: {exc}") from exc
    return _parse_latest_payload(raw)


def report(pinned: str, latest: str) -> int:
    """Print the finding and return the exit status for it. Pure given its
    two version strings, so the message and the exit code are tested
    together rather than the code alone."""
    if is_pin_stale(pinned, latest):
        print(
            "::error::hetzner/edge/stack/compose.yml pins crowdsec "
            f"{pinned}, but upstream's newest release is {latest}. "
            "config.yaml.local's `cscli.hub_branch: master` pin is now "
            "wrong -- an unpinned cscli at this version would no longer "
            "choose master, so the pinned agent is pulling hub content "
            "built for a newer release. Bump the crowdsec image digest in "
            "compose.yml to the new release; that is also what makes the "
            "master pin correct again."
        )
        return 1
    print(
        f"OK: crowdsec {pinned} is still upstream's newest ({latest}); "
        "the master pin holds."
    )
    return 0


def _read_compose_text() -> str:
    """compose.yml's text, with a missing or unreadable file reported the
    same way as any other check failure -- exit 2, not an uncaught
    `OSError` that a caller could mistake for exit 1's positive finding."""
    try:
        return COMPOSE_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise CheckError(f"cannot read {COMPOSE_PATH}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pinned-version",
        help="Check this version instead of reading it from compose.yml.",
    )
    args = parser.parse_args(argv)

    # report() stays inside this try: is_pin_stale() can raise CheckError on a --pinned-version override this script did
    # not validate, or on a latest name that parses as semver only later. Both must land on exit 2, never exit 1's
    # 'the pin is stale' claim about a version nothing has understood.
    try:
        pinned = args.pinned_version or pinned_version(_read_compose_text())
        latest = _fetch_latest_release()
        return report(pinned, latest)
    except CheckError as exc:
        print(f"::error::{exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())

"""Check the vendored files of every role that carries ghost-platform files are the bytes
ghost-platform has at the pinned commit.

See check_vendored_ghost_platform.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import NoReturn

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
ROLES_DIR = Path("ansible/roles")
VENDORED = Path("files/ghost-platform")
# A role is checked when it has a VENDORED folder. Its pin is `<role>_source_sha`, in defaults
# or vars. A role named here is found but not compared; each reason says why. A name that is not
# a role with the folder makes the check refuse, so this map cannot outlive the copy it excuses.
EXEMPT_ROLES: dict[str, str] = {
    "export_bundler": (
        "its copy is a built artefact, not source files, so it cannot be compared with the "
        "source tree byte for byte"
    ),
}
UPSTREAM_URL = "https://github.com/branchLeft/ghost-platform.git"
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
GIT_TIMEOUT_SECONDS = 120


class VendoredCheckError(Exception):
    """The check cannot read what it compares, so it cannot say the files agree."""


def refuse(message: str) -> NoReturn:
    """Stop the check with a message. See check_vendored_ghost_platform.comments.md, block 2.

    Raises:
        VendoredCheckError: always, carrying the message."""
    raise VendoredCheckError(message)


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    """Run git in ``repo`` and return the completed process, whatever its status.

    See check_vendored_ghost_platform.comments.md, block 3.

    Raises:
        VendoredCheckError: git cannot be run or does not finish.
    """
    try:
        return subprocess.run(  # noqa: S603 - fixed program, arguments are not shell-parsed
            ["git", "-C", str(repo), *args],  # noqa: S607 - git on PATH is the runner's
            capture_output=True,
            check=False,
            timeout=GIT_TIMEOUT_SECONDS,
            env={
                "GIT_TERMINAL_PROMPT": "0",
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(repo),
            },
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        refuse(f"git {args[0]} did not run: {type(error).__name__}")


def read_pin(role_dir: Path, role: str) -> str:
    """Return the commit ``<role>_source_sha`` names in the role's defaults or vars.

    A role whose defaults must hold only empty host inputs keeps its pin in vars. A file that is
    absent is not read; at least one of the two must exist, and the pin must be in exactly one
    place across both. See check_vendored_ghost_platform.comments.md, block 4.

    Raises:
        VendoredCheckError: neither file exists, one cannot be read, or the pin is not exactly one
            40-hex commit across both.
    """
    found: list[str] = []
    present = 0
    for name in ("defaults", "vars"):
        path = role_dir / name / "main.yml"
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except OSError as error:
            refuse(f"{path} cannot be read: {type(error).__name__}")
        present += 1
        found += re.findall(
            rf"^{role}_source_sha:\s*['\"]?([^'\"\s#]+)['\"]?\s*(?:#.*)?$", text, re.M
        )
    if present == 0:
        refuse(f"{role_dir} has neither defaults/main.yml nor vars/main.yml")
    if len(found) != 1 or not SHA_PATTERN.fullmatch(found[0]):
        refuse(f"{role_dir} does not set {role}_source_sha to one 40-hex commit")
    return found[0]


def vendored_files(role_dir: Path) -> list[str]:
    """Return every file under the role's files/ghost-platform, as paths from the upstream root."""
    base = role_dir / VENDORED
    return sorted(item.relative_to(base).as_posix() for item in base.rglob("*") if item.is_file())


def upstream_blob(repo: Path, sha: str, path: str) -> bytes | None:
    """Return the bytes of ``path`` at ``sha`` in ``repo``, or None when there is no such file."""
    result = run_git(repo, "cat-file", "blob", f"{sha}:{path}")
    return result.stdout if result.returncode == 0 else None


def compare_role(role_dir: Path, role: str, repo: Path) -> list[str]:
    """Return one finding for each vendored file of ``role`` that is not upstream's at its pin."""
    sha = read_pin(role_dir, role)
    files = vendored_files(role_dir)
    if not files:
        return [f"{role}: no file under {VENDORED}, so nothing was compared"]
    if run_git(repo, "cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:
        return [f"{role}: commit {sha} is not in the upstream repository"]
    findings: list[str] = []
    for path in files:
        upstream = upstream_blob(repo, sha, path)
        local = (role_dir / VENDORED / path).read_bytes()
        if upstream is None:
            findings.append(f"{role}: {path} is not in ghost-platform at {sha}")
        elif upstream != local:
            findings.append(f"{role}: {path} differs from ghost-platform at {sha}")
    return findings


def fetch_commit(sha: str, url: str, into: Path) -> Path:
    """Fetch the one commit ``sha`` from ``url`` into a new repository in ``into`` and return it.

    See check_vendored_ghost_platform.comments.md, block 5.

    Raises:
        VendoredCheckError: the commit cannot be fetched.
    """
    into.mkdir(parents=True, exist_ok=True)
    for args in (("init", "--quiet"), ("fetch", "--quiet", "--depth", "1", url, sha)):
        result = run_git(into, *args)
        if result.returncode != 0:
            detail = result.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
            refuse(f"git {args[0]} of {sha} from {url} failed: {detail}")
    return into


def discover_roles(root: Path) -> tuple[str, ...]:
    """Return every role under ``root``'s roles directory that has a VENDORED folder, sorted."""
    roles_dir = root / ROLES_DIR
    if not roles_dir.is_dir():
        return ()
    return tuple(sorted(item.name for item in roles_dir.iterdir() if (item / VENDORED).is_dir()))


def checked_roles(root: Path, exempt: Mapping[str, str] = EXEMPT_ROLES) -> tuple[str, ...]:
    """Return the discovered roles that are compared, that is, not named in ``exempt``.

    Raises:
        VendoredCheckError: an exempt name is not a discovered role, so the exemption is stale.
    """
    discovered = discover_roles(root)
    for name in sorted(exempt):
        if name not in discovered:
            refuse(f"exemption {name} names no role with a {VENDORED} folder; remove it")
    return tuple(role for role in discovered if role not in exempt)


def run_checks(
    root: Path, roles: Sequence[str], upstream: dict[str, Path], url: str
) -> list[str]:
    """Return every finding for ``roles``, fetching a commit unless ``upstream`` has a clone."""
    findings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="vendored-ghost-platform-") as scratch:
        for role in roles:
            role_dir = root / ROLES_DIR / role
            try:
                repo = upstream.get(role) or fetch_commit(
                    read_pin(role_dir, role), url, Path(scratch) / role
                )
                findings.extend(compare_role(role_dir, role, repo))
            except VendoredCheckError as error:
                findings.append(f"{role}: {error}")
    return findings


def parse_upstream(values: Sequence[str], roles: Sequence[str]) -> dict[str, Path]:
    """Parse ``ROLE=DIR`` arguments. See check_vendored_ghost_platform.comments.md, block 6.

    Raises:
        VendoredCheckError: an argument is not ROLE=DIR for one of the checked roles."""
    parsed: dict[str, Path] = {}
    for value in values:
        role, _, directory = value.partition("=")
        if role not in roles or not directory:
            refuse(f"--upstream wants ROLE=DIR with ROLE one of {tuple(roles)}")
        parsed[role] = Path(directory)
    return parsed


def main(argv: Sequence[str]) -> int:
    """Print every finding and return 1 if there is one."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root to check")
    parser.add_argument("--url", default=UPSTREAM_URL, help="where to fetch ghost-platform from")
    parser.add_argument(
        "--upstream", action="append", default=[], metavar="ROLE=DIR", help="a local clone to read"
    )
    args = parser.parse_args(argv)
    try:
        roles = checked_roles(args.root)
        findings = run_checks(args.root, roles, parse_upstream(args.upstream, roles), args.url)
    except VendoredCheckError as error:
        findings = [str(error)]
    for finding in findings:
        print(f"FAIL {finding}")
    print(f"check_vendored_ghost_platform: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

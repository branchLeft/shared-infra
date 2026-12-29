#!/usr/bin/python3
"""Publish the host secrets the pipeline's environments read, checking every host first.

One command makes the lists from a facts file (the shape host_secret_values.py reads), checks
every known-hosts line against its live host with `StrictHostKeyChecking=yes`, and writes the
environment secrets with `gh secret set` only when every host passes. A failed check stops the
run before anything is written, so the secrets already held, and any release that reads them,
stay as they are.

Run with `python3 -I`, from any folder:

    python3 -I publish_host_secrets.py --facts FACTS.json --login USER \
        [--push NAME] [--jump NAME] [--jump2 NAME]

Each value reaches `gh` on standard input, never on its command line. Nothing is printed but host
names and secret names, and every line of ssh or gh output is discarded. The known-hosts check
writes one line per host into a folder made for the run (mode 0600, removed when the run ends).

Exit codes: 0 every secret written; 2 the facts or the lists are refused, nothing checked or
written; 3 a host failed its check, nothing written; 4 a write failed, and the secrets written
before it stay as they were set.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

# Run with `python -I`, which leaves the script's own folder off the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_secret_values as hsv  # noqa: E402

REPOSITORY: Final = "branchLeft/shared-infra"
SSH_CONNECT_SECONDS: Final = 15
SSH_RUN_SECONDS: Final = 60
GH_RUN_SECONDS: Final = 120
# ssh's own words for a refused host key. Either one is a failed check, whatever else ssh printed.
HOST_KEY_REFUSED: Final = (
    "Host key verification failed",
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
)
# ssh prints this only after it has accepted the host key and then refused the login. No key is
# offered here, so reaching it proves the key on the line matched the host.
LOGIN_REFUSED: Final = "Permission denied"

EXIT_WRITTEN: Final = 0
EXIT_LISTS_REFUSED: Final = 2
EXIT_HOST_CHECK: Final = 3
EXIT_WRITE: Final = 4


@dataclass(frozen=True)
class Placement:
    """One value made by host_secret_values, the repository secret it is written to, and where."""

    source: str
    target: str
    environments: tuple[str, ...]


PLAN_AND_APPLY: Final = ("ansible-plan", "ansible-hosts")
CONTROL_PLANE_STEP: Final = ("control-plane-step",)
PLACEMENTS: Final[tuple[Placement, ...]] = (
    Placement("ANSIBLE_HOSTS", "SSH_HOSTS", PLAN_AND_APPLY),
    Placement("ANSIBLE_KNOWN_HOSTS", "SSH_KNOWN_HOSTS", PLAN_AND_APPLY + CONTROL_PLANE_STEP),
    Placement("ANSIBLE_PUSH_HOSTS", "SSH_PUSH_HOSTS", PLAN_AND_APPLY),
    Placement("SSH_JUMP_HOST", "SSH_JUMP_HOST", PLAN_AND_APPLY + CONTROL_PLANE_STEP),
    Placement("SSH_JUMP2_HOST", "SSH_JUMP2_HOST", PLAN_AND_APPLY),
    Placement("ANSIBLE_JUMP2_HOSTS", "SSH_JUMP2_HOSTS", PLAN_AND_APPLY),
)


@dataclass(frozen=True)
class Probe:
    """What one ssh run ended with: its exit code and its error text, read only by the check."""

    returncode: int
    stderr: str


@dataclass(frozen=True)
class WriteStep:
    """One `gh secret set`: the secret, the environment it goes to, and its value."""

    environment: str
    target: str
    value: str


SshRunner = Callable[[Sequence[str]], Probe]
GhRunner = Callable[[Sequence[str], bytes], int]


def run_ssh(argv: Sequence[str]) -> Probe:
    """Run one ssh check and keep its exit code and error text. A run that cannot start fails."""
    try:
        done = subprocess.run(  # noqa: S603 - argv is built here, never from a shell string
            list(argv),
            capture_output=True,
            timeout=SSH_RUN_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return Probe(returncode=255, stderr="")
    return Probe(returncode=done.returncode, stderr=done.stderr.decode(errors="replace"))


def run_gh(argv: Sequence[str], body: bytes) -> int:
    """Run `gh` with the value on standard input. Returns its exit code; its output is dropped."""
    try:
        done = subprocess.run(  # noqa: S603 - argv is built here, never from a shell string
            list(argv),
            input=body,
            capture_output=True,
            timeout=GH_RUN_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 255
    return done.returncode


def build_lists(
    facts: Sequence[hsv.HostFact],
    login: str,
    push_names: Sequence[str],
    jump_name: str | None,
    jump2_name: str | None,
) -> dict[str, str]:
    """Every list the environments read, keyed by the source names of host_secret_values.

    The jump2 values are left out unless a jump2 host is named; they are made from the same facts
    as the rest, so a jump2 host the facts do not hold is refused like any other.
    """
    checked = hsv.checked_facts(facts)
    values = dict(hsv.build_values(checked, login, push_names, jump_name))
    if jump2_name is not None:
        values["SSH_JUMP2_HOST"] = hsv.jump_host(checked, login, jump2_name)
        values["ANSIBLE_JUMP2_HOSTS"] = hsv.push_hosts(checked, login, [jump2_name])
    return values


def write_steps(values: dict[str, str]) -> list[WriteStep]:
    """The `gh secret set` calls the made values need, in placement order, one per environment."""
    steps: list[WriteStep] = []
    for placement in PLACEMENTS:
        value = values.get(placement.source)
        if value is None:
            continue
        for environment in placement.environments:
            steps.append(WriteStep(environment, placement.target, value))
    return steps


def write_known_hosts_line(folder: Path, index: int, line: str) -> Path:
    """Write one known-hosts line to its own file, created 0600 and never overwritten."""
    path = folder / f"known_hosts_{index}"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(line)
    return path


def ssh_check_argv(known_hosts: Path, login: str, address: str) -> list[str]:
    """The ssh call that proves one known-hosts line matches its live host.

    `-F` on the null device keeps the operator's ssh config out of the check, and
    GlobalKnownHostsFile keeps every other known-hosts file out of it, so the only key the check
    can accept is the line's.
    """
    return [
        "ssh",
        "-F",
        os.devnull,
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        f"GlobalKnownHostsFile={os.devnull}",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        f"ConnectTimeout={SSH_CONNECT_SECONDS}",
        f"{login}@{address}",
        "true",
    ]


def host_key_matched(probe: Probe) -> bool:
    """True when ssh got past the host key. A refused key fails, and so does an unreachable host."""
    if any(refusal in probe.stderr for refusal in HOST_KEY_REFUSED):
        return False
    return probe.returncode == 0 or LOGIN_REFUSED in probe.stderr


def check_hosts(
    facts: Sequence[hsv.HostFact], login: str, folder: Path, ssh: SshRunner
) -> list[str]:
    """Check every fact's known-hosts line against its live host. Returns the names that failed.

    Every host is checked, not the first failure only, so one run names every bad line.
    """
    failed: list[str] = []
    for index, fact in enumerate(facts):
        line = f"{fact.address} {fact.host_key}\n"
        known_hosts = write_known_hosts_line(folder, index, line)
        probe = ssh(ssh_check_argv(known_hosts, login, fact.address))
        if host_key_matched(probe):
            print(f"host key verified: {fact.name}")
        else:
            print(f"host key NOT verified: {fact.name}")
            failed.append(fact.name)
    return failed


def write_all(steps: Sequence[WriteStep], gh: GhRunner) -> int:
    """Write each secret to its environment with `gh secret set`, value on standard input."""
    for step in steps:
        argv = [
            "gh",
            "secret",
            "set",
            step.target,
            "--env",
            step.environment,
            "--repo",
            REPOSITORY,
        ]
        if gh(argv, step.value.encode()) != 0:
            print(f"write failed: {step.target} in {step.environment}; the rest were not written")
            return EXIT_WRITE
        print(f"set {step.target} in {step.environment}")
    return EXIT_WRITTEN


def main(
    argv: Sequence[str],
    ssh: SshRunner = run_ssh,
    gh: GhRunner = run_gh,
) -> int:
    parser = argparse.ArgumentParser(description="Check the host keys, then publish the secrets.")
    parser.add_argument("--facts", type=Path, required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--push", action="append", default=[])
    parser.add_argument("--jump", default=None)
    parser.add_argument("--jump2", default=None)
    args = parser.parse_args(argv)

    try:
        facts = hsv.load_facts(args.facts.read_text())
        values = build_lists(facts, args.login, args.push, args.jump, args.jump2)
    except OSError:
        print("refused: the facts file cannot be read", file=sys.stderr)
        return EXIT_LISTS_REFUSED
    except hsv.HostSecretError as error:
        print(f"refused: {error}", file=sys.stderr)
        return EXIT_LISTS_REFUSED

    folder = Path(tempfile.mkdtemp(prefix="publish-host-secrets-"))
    try:
        failed = check_hosts(hsv.checked_facts(facts), args.login, folder, ssh)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if failed:
        print(
            f"refused: host key not verified for {', '.join(failed)}; nothing was written",
            file=sys.stderr,
        )
        return EXIT_HOST_CHECK

    return write_all(write_steps(values), gh)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

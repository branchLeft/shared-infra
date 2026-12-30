#!/usr/bin/python3
"""Publish the host secrets the environments read, after every host passes its check.

Checks each host through the release chain, then writes SSH_KNOWN_HOSTS, SSH_HOSTS and
SSH_JUMP2_HOSTS with `gh secret set`, only when every check passes. Usage, exit codes and the
write order are in ansible/tools/README.md.

One address source is required: --addresses, a saved known-hosts file, or --facts, a facts file.
The addresses checked are the addresses written. Each host's key is its line in the committed
look_known_hosts (the file the plan checks against every host): --addresses finds each address by
that key, and a --facts key that differs from it is refused.

--first-key NAME=ADDRESS adds one host that has no committed key yet (NOT_YET_ENROLLED, with
--addresses only). Its key is the saved line at that address; the lists then name it too, and a
line to commit to look_known_hosts is printed after a successful write.

--via is the operator's login on the two hops; its keys must be in ssh-agent (ssh-add first).
The checked host is offered no key. A hop that refuses the --via login shows as NOT verified.
SSH_PUSH_HOSTS, SSH_JUMP_HOST and SSH_JUMP2_HOST are not touched by this script.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

# Run with `python -I`, which leaves the script's own folder off the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_look as look  # noqa: E402
import host_secret_values as hsv  # noqa: E402

REPOSITORY: Final = "branchLeft/shared-infra"
SSH_CONNECT_SECONDS: Final = 15
SSH_RUN_SECONDS: Final = 60
GH_RUN_SECONDS: Final = 120
FIRST_HOP: Final = "edge1"
SECOND_HOP: Final = "edget"
HOP_FIRST_ALIAS: Final = "hop-edge1"
HOP_SECOND_ALIAS: Final = "hop-edget"
TARGET_ALIAS: Final = "target"
# The hosts the release workflows use: exactly these, no more and no fewer. Every name is a host
# of look.HOSTS. micros1 is left out: the release lists do not name it and it has no host key.
RELEASE_HOSTS: Final[tuple[str, ...]] = (
    "app1",
    "appt1",
    "db1",
    "dbt1",
    "demo1",
    "edge1",
    "edget",
    "ops1",
)
# Hosts that have no committed key yet and may join the lists only through --first-key. Closed: a
# name not here is refused, and so is one that already has a committed key. Remove a name from
# here once its line is committed.
NOT_YET_ENROLLED: Final[tuple[str, ...]] = ("micros1",)


def second_hop_names(required: Sequence[str]) -> frozenset[str]:
    """The hosts of `required` behind the second hop: look's permit-open names, minus edget."""
    behind = frozenset(target.partition(":")[0] for target in look.PERMITOPEN_TARGETS.values())
    return (behind - frozenset({SECOND_HOP})) & frozenset(required)


# The release hosts behind the second hop: the names look's permit-open targets give, minus edget.
SECOND_HOP_NAMES: Final[frozenset[str]] = second_hop_names(RELEASE_HOSTS)
# ssh's own words for a refused host key. Either one is a failed check, whatever else ssh printed.
HOST_KEY_REFUSED: Final = (
    "Host key verification failed",
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
)
# ssh prints this only after it has accepted the host key and then refused the login, and only
# for the checked host's own login line. A hop that refuses the operator's login prints a
# different user and address, so it cannot pass here.
LOGIN_REFUSED: Final = "Permission denied ("

EXIT_WRITTEN: Final = 0
EXIT_LISTS_REFUSED: Final = 2
EXIT_HOST_CHECK: Final = 3
EXIT_WRITE: Final = 4

PLAN_AND_APPLY: Final = ("ansible-plan", "ansible-hosts")
KNOWN_HOSTS_PATH: Path = Path(__file__).resolve().parent / "look_known_hosts"
KEY_TYPE: Final = "ssh-ed25519"


@dataclass(frozen=True)
class Placement:
    """One repository secret, and the environments it is written to, in order."""

    target: str
    environments: tuple[str, ...]


PLACEMENTS: Final[tuple[Placement, ...]] = (
    Placement("SSH_KNOWN_HOSTS", (*PLAN_AND_APPLY, "control-plane-step")),
    Placement("SSH_HOSTS", PLAN_AND_APPLY),
    Placement("SSH_JUMP2_HOSTS", PLAN_AND_APPLY),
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
    checked: Sequence[hsv.HostFact],
    login: str,
    second_hop: frozenset[str] = SECOND_HOP_NAMES,
) -> dict[str, str]:
    """The three lists the environments read, keyed by repository secret name.

    `checked` must be the output of hsv.checked_facts(facts, required), so every list holds
    exactly the required hosts; `second_hop` is second_hop_names(required).
    """
    return {
        "SSH_KNOWN_HOSTS": hsv.known_hosts(checked),
        "SSH_HOSTS": hsv.ssh_hosts(checked, login),
        "SSH_JUMP2_HOSTS": hsv.push_hosts(checked, login, sorted(second_hop)),
    }


def write_steps(values: Mapping[str, str]) -> list[WriteStep]:
    """The `gh secret set` calls the lists need, in placement order, one per environment."""
    steps: list[WriteStep] = []
    for placement in PLACEMENTS:
        for environment in placement.environments:
            steps.append(WriteStep(environment, placement.target, values[placement.target]))
    return steps


def write_private_file(folder: Path, name: str, text: str) -> Path:
    """Write one file into the run's folder, created 0600 and never overwritten."""
    path = folder / name
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)
    return path


def _hop_aliases(name: str, second_hop: frozenset[str] = SECOND_HOP_NAMES) -> tuple[str, ...]:
    """The hop aliases a host is reached through, in order. Empty for edge1, which is direct."""
    if name == FIRST_HOP:
        return ()
    if name in second_hop:
        return (HOP_FIRST_ALIAS, HOP_SECOND_ALIAS)
    return (HOP_FIRST_ALIAS,)


def _stanza(
    alias: str,
    user: str,
    fact: hsv.HostFact,
    known_hosts: Path,
    extra: Sequence[str] = (),
) -> list[str]:
    """One Host block: where to connect, as whom, and the one known-hosts file it may trust."""
    return [
        f"Host {alias}",
        f"  HostName {fact.address}",
        f"  User {user}",
        f"  HostKeyAlias {fact.address}",
        f"  UserKnownHostsFile {known_hosts}",
        "  PreferredAuthentications publickey",
        *extra,
    ]


def render_config(
    target: hsv.HostFact,
    login: str,
    via: str,
    hops: Mapping[str, hsv.HostFact],
    known: Mapping[str, Path],
    second_hop: frozenset[str] = SECOND_HOP_NAMES,
) -> str:
    """The ssh config for one check. Every option is here, because -o options do not reach the hops.

    `hops` and `known` hold edge1 and edget by name; `known` also holds the checked host.
    """
    lines: list[str] = []
    lines += _stanza(HOP_FIRST_ALIAS, via, hops[FIRST_HOP], known[FIRST_HOP])
    lines += _stanza(
        HOP_SECOND_ALIAS,
        via,
        hops[SECOND_HOP],
        known[SECOND_HOP],
        extra=(f"  ProxyJump {HOP_FIRST_ALIAS}",),
    )
    chain = _hop_aliases(target.name, second_hop)
    target_extra = [
        "  IdentityFile none",
        "  IdentityAgent none",
        "  IdentitiesOnly yes",
    ]
    if chain:
        target_extra.append(f"  ProxyJump {','.join(chain)}")
    lines += _stanza(TARGET_ALIAS, login, target, known[target.name], extra=target_extra)
    lines += [
        "Host *",
        "  StrictHostKeyChecking yes",
        f"  GlobalKnownHostsFile {os.devnull}",
        "  BatchMode yes",
        f"  ConnectTimeout {SSH_CONNECT_SECONDS}",
        "  ForwardAgent no",
        "  ClearAllForwardings yes",
        "  UpdateHostKeys no",
    ]
    return "\n".join(lines) + "\n"


def ssh_check_argv(config: Path) -> list[str]:
    """The ssh call that proves the checked host's known-hosts line matches its live host.

    `-F` names the config written for this check, so the operator's own config is not read. The
    checked host is reached as the TARGET_ALIAS stanza; the hops use the operator's agent keys.
    """
    return ["ssh", "-F", str(config), TARGET_ALIAS, "true"]


def host_key_matched(probe: Probe, login: str, address: str) -> bool:
    """True only when ssh got past the checked host's key and the login line is the checked one.

    A refused key fails. So does an unreachable host, and so does a hop that refuses the
    operator's login: its line names the hop's own address and user, not `login@address`.
    """
    if any(refusal in probe.stderr for refusal in HOST_KEY_REFUSED):
        return False
    if probe.returncode == 0:
        return True
    prefix = f"{login}@{address}: {LOGIN_REFUSED}"
    return any(line.startswith(prefix) for line in probe.stderr.splitlines())


def check_hosts(
    checked: Sequence[hsv.HostFact],
    login: str,
    via: str,
    folder: Path,
    ssh: SshRunner,
    second_hop: frozenset[str] = SECOND_HOP_NAMES,
) -> list[str]:
    """Check every host through its hops. Returns the names that failed, every host being tried.

    The checks use the --via account's keys from ssh-agent; the checked host is offered no key.
    """
    print(
        "checking through the --via account's hops; its keys must be in ssh-agent (ssh-add first);"
        " the checked host is offered no key"
    )
    by_name = {fact.name: fact for fact in checked}
    known: dict[str, Path] = {}
    for index, fact in enumerate(checked):
        line = f"{fact.address} {fact.host_key}\n"
        known[fact.name] = write_private_file(folder, f"known_hosts_{index}", line)
    hops = {name: by_name[name] for name in (FIRST_HOP, SECOND_HOP)}
    failed: list[str] = []
    for index, fact in enumerate(checked):
        text = render_config(fact, login, via, hops, known, second_hop)
        config = write_private_file(folder, f"config_{index}", text)
        probe = ssh(ssh_check_argv(config))
        if host_key_matched(probe, login, fact.address):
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
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--addresses",
        type=Path,
        help="a saved known-hosts file; each host's address is the one showing its committed key",
    )
    source.add_argument(
        "--facts",
        type=Path,
        help="a facts file: a JSON list of name, address and host_key",
    )
    parser.add_argument("--login", required=True, help="the pipeline account on each host")
    parser.add_argument(
        "--via", required=True, help="the operator's own login on the hops, keys in ssh-agent"
    )
    parser.add_argument(
        "--first-key",
        metavar="NAME=ADDRESS",
        help="add a host with no committed key yet (one of: "
        + ", ".join(NOT_YET_ENROLLED)
        + "); its key is the saved line at ADDRESS; needs --addresses",
    )
    args = parser.parse_args(argv)
    if args.first_key is not None and args.addresses is None:
        parser.error("--first-key is used with --addresses only")

    try:
        hsv.check_login(args.login)
        hsv.check_login(args.via)
        committed = KNOWN_HOSTS_PATH.read_text()
        saved: str | None = None
        if args.addresses is not None:
            saved = args.addresses.read_text(errors="replace")
            facts = hsv.facts_from_known_hosts(saved, committed, RELEASE_HOSTS)
        else:
            facts = hsv.load_facts(args.facts.read_text())
        drift = hsv.look_trust_drift(facts, committed)
        if drift:
            hsv.refuse("the facts' host keys differ from look_known_hosts for: " + ", ".join(drift))
        required: tuple[str, ...] = RELEASE_HOSTS
        extra: list[hsv.HostFact] = []
        if args.first_key is not None and saved is not None:
            first_name, first_address = parse_first_key(args.first_key)
            extra.append(hsv.first_key_fact(saved, committed, first_name, first_address, facts))
            required = (*RELEASE_HOSTS, first_name)
        checked = hsv.checked_facts([*facts, *extra], required)
        second_hop = second_hop_names(required)
        values = build_lists(checked, args.login, second_hop)
    except OSError:
        print("refused: the address source or the committed keys cannot be read", file=sys.stderr)
        return EXIT_LISTS_REFUSED
    except hsv.HostSecretError as error:
        print(f"refused: {error}", file=sys.stderr)
        return EXIT_LISTS_REFUSED

    folder = Path(tempfile.mkdtemp(prefix="publish-host-secrets-"))
    try:
        failed = check_hosts(checked, args.login, args.via, folder, ssh, second_hop)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if failed:
        print(
            f"refused: host key not verified for {', '.join(failed)}; nothing was written",
            file=sys.stderr,
        )
        print(
            "a hop that refuses the --via login shows as NOT verified, not as a pass",
            file=sys.stderr,
        )
        return EXIT_HOST_CHECK

    code = write_all(write_steps(values), gh)
    if code == EXIT_WRITTEN and extra:
        added = extra[0]
        print(f"{added.name} {added.host_key}  (public: add to ansible/tools/look_known_hosts)")
    return code


def parse_first_key(text: str) -> tuple[str, str]:
    """Split --first-key NAME=ADDRESS. The name must be in NOT_YET_ENROLLED; refusals name none."""
    name, separator, address = text.partition("=")
    if not separator or name not in NOT_YET_ENROLLED:
        hsv.refuse("--first-key names no host that may be added this way")
    return name, address


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

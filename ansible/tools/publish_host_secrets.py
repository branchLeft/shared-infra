#!/usr/bin/python3
"""Publish the host secrets the environments read, after every host passes its check.

Checks each host through the release chain, then writes SSH_KNOWN_HOSTS, SSH_HOSTS and
SSH_JUMP2_HOSTS with `gh secret set`, only when every check passes. Usage, exit codes and the
write order are in ansible/tools/README.md.

Without --facts, the facts are built here: each host's key comes from the committed
look_known_hosts (the file the plan checks against every host), and each host's address comes
from the operator's own ssh config (`ssh -G NAME`). No facts file is needed.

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
# The hosts behind the second hop: every host look's permit-open targets name, but not the hop.
SECOND_HOP_NAMES: Final[frozenset[str]] = frozenset(
    target.partition(":")[0] for target in look.PERMITOPEN_TARGETS.values()
) - frozenset({SECOND_HOP})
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


def resolve_address(name: str) -> str:
    """The address the operator's ssh config gives for NAME, read with `ssh -G`, which connects to
    nothing. With no config entry, ssh returns NAME itself, and the check then fails."""
    try:
        done = subprocess.run(  # noqa: S603 - argv is built here, never from a shell string
            ["ssh", "-G", name],  # noqa: S607 - ssh is found on the operator's PATH
            capture_output=True,
            timeout=SSH_RUN_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return name
    for line in done.stdout.decode(errors="replace").splitlines():
        if line.startswith("hostname "):
            return line.split(" ", 1)[1].strip()
    return name


def facts_from_committed(
    known_hosts_text: str,
    resolve: Callable[[str], str],
) -> list[hsv.HostFact]:
    """One fact per host of look.HOSTS: the key from the committed known-hosts lines, the address
    from `resolve`. A host with no committed line is refused by name; no key is ever invented.

    Raises:
        HostSecretError: a line is malformed, or a host has no committed key.
    """
    keys: dict[str, str] = {}
    for raw in known_hosts_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3 or parts[1] != KEY_TYPE:
            hsv.refuse("a committed known-hosts line is not NAME ssh-ed25519 KEY")
        keys.setdefault(parts[0], f"{KEY_TYPE} {parts[2]}")
    missing = sorted(set(look.HOSTS) - set(keys))
    if missing:
        hsv.refuse(
            f"no committed host key for: {', '.join(missing)}; add their lines to look_known_hosts"
        )
    return [hsv.HostFact(name, resolve(name), keys[name]) for name in look.HOSTS]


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


def build_lists(checked: Sequence[hsv.HostFact], login: str) -> dict[str, str]:
    """The three lists the environments read, keyed by repository secret name.

    `checked` must be the output of hsv.checked_facts, so every list holds all nine hosts.
    """
    return {
        "SSH_KNOWN_HOSTS": hsv.known_hosts(checked),
        "SSH_HOSTS": hsv.ssh_hosts(checked, login),
        "SSH_JUMP2_HOSTS": hsv.push_hosts(checked, login, sorted(SECOND_HOP_NAMES)),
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


def _hop_aliases(name: str) -> tuple[str, ...]:
    """The hop aliases a host is reached through, in order. Empty for edge1, which is direct."""
    if name == FIRST_HOP:
        return ()
    if name in SECOND_HOP_NAMES:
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
    chain = _hop_aliases(target.name)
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
        text = render_config(fact, login, via, hops, known)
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
    resolve: Callable[[str], str] = resolve_address,
) -> int:
    parser = argparse.ArgumentParser(description="Check the host keys, then publish the secrets.")
    parser.add_argument(
        "--facts",
        type=Path,
        default=None,
        help="optional facts file; without it, the facts are built from look_known_hosts",
    )
    parser.add_argument("--login", required=True, help="the pipeline account on each host")
    parser.add_argument(
        "--via", required=True, help="the operator's own login on the hops, keys in ssh-agent"
    )
    args = parser.parse_args(argv)

    try:
        hsv.check_login(args.login)
        hsv.check_login(args.via)
        if args.facts is None:
            facts = facts_from_committed(KNOWN_HOSTS_PATH.read_text(), resolve)
        else:
            facts = hsv.load_facts(args.facts.read_text())
        checked = hsv.checked_facts(facts)
        values = build_lists(checked, args.login)
    except OSError:
        print("refused: the facts cannot be read", file=sys.stderr)
        return EXIT_LISTS_REFUSED
    except hsv.HostSecretError as error:
        print(f"refused: {error}", file=sys.stderr)
        return EXIT_LISTS_REFUSED

    folder = Path(tempfile.mkdtemp(prefix="publish-host-secrets-"))
    try:
        failed = check_hosts(checked, args.login, args.via, folder, ssh)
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

    return write_all(write_steps(values), gh)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

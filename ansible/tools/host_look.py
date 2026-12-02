#!/usr/bin/python3
"""The read-only look at one host: the closed list of checks, and the program that runs one.

An agent never opens a connection to a host. It dispatches the workflow `host-look.yml`, which
sends one word, the name of a check, as the forced command of a look key. This file is the one
home of what a check is, and it is both ends of the route:

- on a host it is the forced command (`sudo /usr/local/sbin/host-look`, request in
  `SSH_ORIGINAL_COMMAND`): it runs the fixed steps of the named check and prints their output,
  redacted;
- in the workflow, `host_look_client.py` imports `HOSTS`, `CHECKS` and `redact` from here, so the
  choices a person sees and the checks a host will run cannot differ.

What a check is: a fixed tuple of steps. A step is one of five typed kinds and nothing the caller
sends is ever part of one: the request is a check name, looked up in a closed table, and nothing
else. No shell is used; a command is an argument list started with `shell=False`. Before a check
runs, every step is held to the read-only rules below, so a table entry that wrote would stop the
program, not run.

What it never does: write, restart, stop, start, remove, execute inside a container, follow a
log, read a file whose content could be a secret (only a digest of a delivered program or a
listing of names), print a container's environment, or look at `mx1`.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess  # noqa: S404 (the one place a command is started, argument list only)
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

# The hosts a look may be asked of. mx1 (live mail) and edge1 (transit only) are never here, and a
# test holds both out; edget is the second hop and is not looked at either.
HOSTS: Final[tuple[str, ...]] = ("app1", "appt1", "db1", "dbt1", "demo1", "ops1")
NEVER_HOSTS: Final[tuple[str, ...]] = ("mx1", "edge1", "edget")

PROGRAM_PATH: Final = "/usr/local/sbin/host-look"
PATH_ENV: Final = "/usr/sbin:/usr/bin:/sbin:/bin"
# What the host holds for this route, written by the `host_look` role: its own account, never the
# pipeline account, the one grant (this program and no argument: the empty `""` allows no argument)
# and the look key's options. A test holds the role's copies of them to these.
LOOK_USER: Final = "ansible-look"
SUDOERS_LINES: Final[tuple[str, ...]] = (
    f'Defaults!{PROGRAM_PATH} env_keep += "SSH_ORIGINAL_COMMAND"',
    f'{LOOK_USER} ALL=(root) NOPASSWD: {PROGRAM_PATH} ""',
)
KEY_OPTIONS: Final = f'restrict,command="sudo {PROGRAM_PATH}"'

# One step, one second budget; the whole look has its own.
STEP_SECONDS: Final = 20
TOTAL_SECONDS: Final = 90
OUTPUT_LIMIT: Final = 65536
FILE_LIMIT: Final = 8 * 1024 * 1024

CHECK_NAME: Final = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
UNIT_NAME: Final = re.compile(r"[a-z][a-z0-9_.-]{0,62}\.(service|timer|path|socket)\Z")
IDENT_NAME: Final = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
CONTAINER_NAME: Final = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")

# The units a look may name. A unit a host does not have prints "inactive" or "no entries".
UNITS: Final[tuple[str, ...]] = (
    "docker.service",
    "ssh.service",
    "branchleft-broker.service",
    "branchleft-firewall.service",
    "node-exporter.service",
    "ring-controller.service",
    "ring-controller.timer",
    "provisioning-controller.service",
    "provisioning-controller.timer",
    "provisioning-controller.path",
    "provisioning-controller-relay.service",
    "provisioning-controller-relay.path",
)
# Syslog identifiers the two tenant entry points write under (not lines of any unit).
IDENTS: Final[tuple[str, ...]] = ("branchleft-tenant-entry", "branchleft-tenant-db-entry")

# Delivered files whose digest may be read: programs and unit files, never anything that holds a
# secret (a digest of a short secret can be guessed).
DIGEST_PATHS: Final[tuple[str, ...]] = (
    "/usr/local/sbin/pull-trigger",
    "/usr/local/sbin/host-look",
    "/etc/pull-trigger/config.json",
    "/etc/sudoers.d/ansible-ci",
    "/etc/sudoers.d/ansible-look",
    "/etc/systemd/system/branchleft-broker.service",
    "/etc/systemd/system/provisioning-controller.service",
    "/etc/systemd/system/ring-controller.service",
)
# Directories whose names (not content) may be listed. Never `break-glass`, which is not here and
# which a listing of the top level shows only as a name.
LIST_DIRECTORIES: Final[tuple[str, ...]] = (
    "/etc/branchleft",
    "/etc/branchleft/secrets",
    "/etc/branchleft/control-plane",
)
# The only files whose lines may be read, and how many of the last lines. Their content is fixed
# fields written by the pull program, never a secret.
TAIL_PATHS: Final[Mapping[str, int]] = {
    "/var/lib/pull-trigger/last-applied": 1,
    "/var/log/pull-trigger/pull-trigger.log": 5,
}

# The only `docker inspect --format` texts. None reads `.Config.Env`, a mount or a label.
INSPECT_FORMAT: Final = (
    "{{.Name}} image={{.Config.Image}} id={{.Image}} state={{.State.Status}} "
    "health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} "
    "restarts={{.RestartCount}} started={{.State.StartedAt}}"
)
INSPECT_FORMATS: Final[frozenset[str]] = frozenset({INSPECT_FORMAT})
PS_FORMAT: Final = "{{.Names}}\t{{.Image}}\t{{.Status}}"
IMAGE_FORMAT: Final = "{{.Repository}}:{{.Tag}}\t{{.Digest}}\t{{.ID}}"
FORMATS: Final[frozenset[str]] = frozenset({INSPECT_FORMAT, PS_FORMAT, IMAGE_FORMAT})


@dataclass(frozen=True)
class Run:
    """One command, an argument list. The first word is an absolute path."""

    argv: tuple[str, ...]


@dataclass(frozen=True)
class EachContainer:
    """`docker inspect --format F NAME` for each running container name that `docker ps` lists."""

    format: str


@dataclass(frozen=True)
class Tail:
    """The last lines of one named file, read by this program and not by a command."""

    path: str


@dataclass(frozen=True)
class Digest:
    """The SHA-256 of one named file, or the word `absent`."""

    path: str


@dataclass(frozen=True)
class Names:
    """The names, types and modes of the entries of one named directory, never their content."""

    directory: str


Step = Run | EachContainer | Tail | Digest | Names

SYSTEMCTL: Final = "/usr/bin/systemctl"
DOCKER: Final = "/usr/bin/docker"
JOURNALCTL: Final = "/usr/bin/journalctl"
SS: Final = "/usr/bin/ss"


def _journal_unit(unit: str, lines: int) -> Run:
    return Run((JOURNALCTL, "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"))


def _journal_ident(ident: str, lines: int) -> Run:
    return Run((JOURNALCTL, "-t", ident, "-n", str(lines), "--no-pager", "-o", "short-iso"))


CHECKS: Final[Mapping[str, tuple[Step, ...]]] = {
    # The delivery look: the floor (the commit last applied), the last runs, and the digests that
    # say which files the delivery put there.
    "delivery": (
        Tail("/var/lib/pull-trigger/last-applied"),
        Tail("/var/log/pull-trigger/pull-trigger.log"),
        *(Digest(path) for path in DIGEST_PATHS),
    ),
    # `systemctl is-active` of every named unit, the failed units, and the timers.
    "units": (
        Run((SYSTEMCTL, "is-active", *UNITS)),
        Run((SYSTEMCTL, "list-units", "--failed", "--no-legend", "--no-pager", "--plain")),
        Run((SYSTEMCTL, "list-timers", "--all", "--no-legend", "--no-pager")),
    ),
    # `systemctl status` of every named unit, with no log lines (the journal checks show those).
    "unit-status": tuple(
        Run((SYSTEMCTL, "status", "--no-pager", "-n", "0", unit)) for unit in UNITS
    ),
    "containers": (Run((DOCKER, "ps", "--format", PS_FORMAT)),),
    # Image, image id, state and health of each running container.
    "container-health": (EachContainer(INSPECT_FORMAT),),
    "image-digests": (
        Run((DOCKER, "image", "ls", "--digests", "--no-trunc", "--format", IMAGE_FORMAT)),
    ),
    "files-sha256": tuple(Digest(path) for path in DIGEST_PATHS),
    "etc-branchleft": tuple(Names(directory) for directory in LIST_DIRECTORIES),
    "listeners": (Run((SS, "-H", "-l", "-t", "-n")),),
    # `journalctl -u UNIT -n N` of the units whose lines the Town 1 evidence is read from.
    "journal-docker": (_journal_unit("docker.service", 200),),
    "journal-ssh": (_journal_unit("ssh.service", 200),),
    "journal-broker": (_journal_unit("branchleft-broker.service", 200),),
    "journal-ring": (_journal_unit("ring-controller.service", 200),),
    # The provisioning controller's first pass, as each host shows it: on ops1 the controller's own
    # unit and its relay; on app-t1 and db-t1 the two entry points' lines and sshd's. Bounded; a
    # host without a part prints no entries for it.
    "controller-pass": (
        _journal_unit("provisioning-controller.service", 200),
        _journal_unit("provisioning-controller-relay.service", 100),
        _journal_ident("branchleft-tenant-entry", 200),
        _journal_ident("branchleft-tenant-db-entry", 200),
        _journal_unit("ssh.service", 100),
    ),
}

# --- the read-only rules, held against every step before it runs -----------------------------

_FORBIDDEN_WORDS: Final[frozenset[str]] = frozenset(
    {
        "restart", "stop", "start", "reload", "enable", "disable", "mask", "unmask",
        "edit", "daemon-reload", "daemon-reexec", "isolate", "reboot", "poweroff", "halt",
        "exec", "run", "rm", "rmi", "cp", "create", "build", "pull", "push", "prune", "load",
        "save", "tag", "commit", "update", "rename", "pause", "unpause", "kill", "attach",
        "login", "logout", "up", "down", "compose", "swarm", "volume", "network", "system",
        "set-property", "set-environment", "import-environment", "reset-failed",
    }
)  # fmt: skip
_FORBIDDEN_FLAG_PREFIXES: Final[tuple[str, ...]] = (
    "--vacuum", "--rotate", "--flush", "--sync", "--setup-keys", "--follow", "--user-unit",
    "--output-fields", "--force", "--now", "--reload", "--root", "--file", "--directory", "-f",
)  # fmt: skip
_SYSTEMCTL_VERBS: Final[frozenset[str]] = frozenset(
    {"is-active", "status", "list-units", "list-timers"}
)
_SYSTEMCTL_FLAGS: Final[frozenset[str]] = frozenset(
    {"--failed", "--no-legend", "--no-pager", "--plain", "--all", "-n", "0"}
)
_JOURNAL_FLAGS: Final[frozenset[str]] = frozenset({"--no-pager", "-o", "short-iso"})
JOURNAL_MAX_LINES: Final = 500


class NotReadOnly(Exception):  # noqa: N818 (a refusal, named for what it says)
    """A step is not one of the read-only shapes. The program stops and runs nothing."""


def _word_ok(word: str) -> bool:
    return word not in _FORBIDDEN_WORDS and not word.startswith(_FORBIDDEN_FLAG_PREFIXES)


def assert_read_only(step: Step) -> None:
    """Refuse a step that is not exactly one of the read-only shapes.

    Raises:
        NotReadOnly: for any command that could write, any unlisted file or directory, any format
            that could print a secret, and any unit or name outside the closed lists.
    """
    if isinstance(step, Tail):
        if step.path not in TAIL_PATHS:
            raise NotReadOnly("tail-path-not-allowed")
    elif isinstance(step, Digest):
        if step.path not in DIGEST_PATHS:
            raise NotReadOnly("digest-path-not-allowed")
    elif isinstance(step, Names):
        if step.directory not in LIST_DIRECTORIES:
            raise NotReadOnly("directory-not-allowed")
    elif isinstance(step, EachContainer):
        if step.format not in INSPECT_FORMATS:
            raise NotReadOnly("inspect-format-not-allowed")
    else:
        _assert_command(step.argv)


def _assert_command(argv: Sequence[str]) -> None:
    if not argv or not argv[0].startswith("/"):
        raise NotReadOnly("a-command-starts-with-an-absolute-path")
    for word in argv[1:]:
        if not _word_ok(word):
            raise NotReadOnly("word-not-allowed")
    program, args = argv[0], argv[1:]
    if program == SYSTEMCTL:
        _assert_systemctl(args)
    elif program == DOCKER:
        _assert_docker(args)
    elif program == JOURNALCTL:
        _assert_journalctl(args)
    elif program == SS:
        if tuple(args) != ("-H", "-l", "-t", "-n"):
            raise NotReadOnly("ss-takes-its-one-fixed-argument-list")
    else:
        raise NotReadOnly("program-not-allowed")


def _assert_systemctl(args: Sequence[str]) -> None:
    if not args or args[0] not in _SYSTEMCTL_VERBS:
        raise NotReadOnly("systemctl-verb-not-allowed")
    for word in args[1:]:
        if word not in _SYSTEMCTL_FLAGS and not UNIT_NAME.fullmatch(word):
            raise NotReadOnly("systemctl-argument-not-allowed")
        if UNIT_NAME.fullmatch(word) and word not in UNITS:
            raise NotReadOnly("unit-not-on-the-list")


def _assert_docker(args: Sequence[str]) -> None:
    if tuple(args[:1]) == ("ps",):
        if tuple(args) != ("ps", "--format", PS_FORMAT):
            raise NotReadOnly("docker-ps-takes-its-one-fixed-argument-list")
    elif tuple(args[:2]) == ("image", "ls"):
        if tuple(args) != ("image", "ls", "--digests", "--no-trunc", "--format", IMAGE_FORMAT):
            raise NotReadOnly("docker-image-ls-takes-its-one-fixed-argument-list")
    else:
        raise NotReadOnly("docker-verb-not-allowed")


def _assert_journalctl(args: Sequence[str]) -> None:
    if len(args) < 4 or args[0] not in ("-u", "-t") or args[2] != "-n":
        raise NotReadOnly("journalctl-takes-u-unit-or-t-ident-then-n-n")
    selector, name, count = args[0], args[1], args[3]
    if selector == "-u" and (not UNIT_NAME.fullmatch(name) or name not in UNITS):
        raise NotReadOnly("unit-not-on-the-list")
    if selector == "-t" and (not IDENT_NAME.fullmatch(name) or name not in IDENTS):
        raise NotReadOnly("identifier-not-on-the-list")
    if not count.isdigit() or not 1 <= int(count) <= JOURNAL_MAX_LINES:
        raise NotReadOnly("the-line-count-is-a-number-from-1-to-500")
    for word in args[4:]:
        if word not in _JOURNAL_FLAGS:
            raise NotReadOnly("journalctl-flag-not-allowed")


def validate_table() -> None:
    """Hold every step of every check to the read-only rules (a test and the program call it).

    Raises:
        NotReadOnly: for the first step that is not read-only.
    """
    for name, steps in CHECKS.items():
        if not CHECK_NAME.fullmatch(name):
            raise NotReadOnly("check-name-not-allowed")
        for step in steps:
            assert_read_only(step)


# --- the request -------------------------------------------------------------------------------


def parse_request(text: str | None) -> str | None:
    """Return the check name a request names, or None when it is not exactly one known check."""
    if text is None or not CHECK_NAME.fullmatch(text) or text not in CHECKS:
        return None
    return text


# --- redaction ---------------------------------------------------------------------------------

REDACTED: Final = "[redacted]"
_PRIVATE_BLOCK: Final = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
)
_ASSIGNMENT: Final = re.compile(
    r"(?i)((?:passw(?:or)?d|passphrase|secret|token|api[_ -]?key|private[_ -]?key|credential"
    r"|access[_-]?key|auth(?:orization)?)[A-Za-z0-9_.-]*\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)"
)
_BEARER: Final = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_URL_CREDENTIAL: Final = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_JWT: Final = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_LONG_TOKEN: Final = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{40,}(?![A-Za-z0-9+/_=-])")
_HEX_DIGEST: Final = re.compile(r"(?:[0-9a-f]{64}|[0-9a-f]{40})\Z")
_KNOWN_PREFIXED: Final = re.compile(
    r"\b(?:gh[pousr]_|github_pat_|xox[abprs]-|sk-|AKIA)[A-Za-z0-9_-]{8,}"
)


def _long_token(match: re.Match[str]) -> str:
    token = match.group(0)
    # A SHA-256 or commit digest is what the look is for; so is a path-like or word-like long run.
    if _HEX_DIGEST.fullmatch(token):
        return token
    if token.count("/") > 1 or token.count("-") > 6 or not re.search(r"\d", token):
        return token
    return REDACTED


def redact(text: str) -> str:
    """Remove what looks like a secret from a block of output. A digest is kept."""
    text = _PRIVATE_BLOCK.sub(REDACTED, text)
    text = _URL_CREDENTIAL.sub(lambda m: f"{m.group(1)}{REDACTED}@", text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    text = _JWT.sub(REDACTED, text)
    text = _KNOWN_PREFIXED.sub(REDACTED, text)
    return _LONG_TOKEN.sub(_long_token, text)


# --- running a check ---------------------------------------------------------------------------

Runner = Callable[[Sequence[str], int], tuple[int, str]]


def run_command(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    """Start one argument list, no shell, no input, a fixed environment, and return its output."""
    try:
        done = subprocess.run(  # noqa: S603 (argv is a checked, fixed list)
            list(argv),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={"PATH": PATH_ENV, "LANG": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"},
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, "timed out\n"
    except OSError as error:
        return 127, f"could not start: {error.__class__.__name__}\n"
    return done.returncode, done.stdout.decode("utf-8", errors="replace")


def _label(step: Step) -> str:
    if isinstance(step, Run):
        return " ".join(Path(step.argv[0]).name if i == 0 else w for i, w in enumerate(step.argv))
    if isinstance(step, EachContainer):
        return "docker inspect (each running container)"
    if isinstance(step, Tail):
        return f"tail {step.path}"
    if isinstance(step, Digest):
        return f"sha256 {step.path}"
    return f"names {step.directory}"


def _tail(path: str) -> str:
    lines = TAIL_PATHS[path]
    try:
        with open(path, "rb") as handle:  # noqa: PTH123
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 16384))
            data = handle.read().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return "absent\n"
    except OSError:
        return "unreadable\n"
    return "\n".join(data.splitlines()[-lines:]) + "\n"


def _digest(path: str) -> str:
    target = Path(path)
    try:
        if target.is_symlink() or not target.is_file():
            return f"{path} absent\n" if not target.exists() else f"{path} not-regular\n"
        if target.stat().st_size > FILE_LIMIT:
            return f"{path} too-large\n"
        return f"{path} {hashlib.sha256(target.read_bytes()).hexdigest()}\n"
    except OSError:
        return f"{path} unreadable\n"


def _names(directory: str) -> str:
    try:
        entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
    except FileNotFoundError:
        return "absent\n"
    except OSError:
        return "unreadable\n"
    out = []
    for entry in entries:
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        kind = (
            "link"
            if entry.is_symlink()
            else "dir"
            if entry.is_dir(follow_symlinks=False)
            else "file"
        )
        out.append(f"{kind} {info.st_mode & 0o7777:04o} {info.st_uid}:{info.st_gid} {entry.name}")
    return "\n".join(out) + "\n"


def _each_container(fmt: str, runner: Runner) -> str:
    code, listing = runner((DOCKER, "ps", "--format", "{{.Names}}"), STEP_SECONDS)
    if code != 0:
        return listing
    out: list[str] = []
    for name in (line.strip() for line in listing.splitlines() if line.strip()):
        if not CONTAINER_NAME.fullmatch(name):
            out.append("a container name is not a plain name; skipped")
            continue
        _, text = runner((DOCKER, "inspect", "--format", fmt, name), STEP_SECONDS)
        out.append(text.strip())
    return "\n".join(out) + "\n"


def run_step(step: Step, runner: Runner) -> str:
    """Run one step that has passed `assert_read_only`, and return its text."""
    assert_read_only(step)
    if isinstance(step, Run):
        code, text = runner(step.argv, STEP_SECONDS)
        return text if code == 0 else f"{text}exit={code}\n"
    if isinstance(step, EachContainer):
        return _each_container(step.format, runner)
    if isinstance(step, Tail):
        return _tail(step.path)
    if isinstance(step, Digest):
        return _digest(step.path)
    return _names(step.directory)


def run_check(name: str, runner: Runner = run_command) -> str:
    """Run the named check and return its redacted output, bounded.

    Raises:
        NotReadOnly: when a step of the check is not read-only, before anything runs.
        KeyError: when the name is not a check.
    """
    steps = CHECKS[name]
    for step in steps:
        assert_read_only(step)
    parts = []
    for step in steps:
        parts.append(f"== {_label(step)}\n{run_step(step, runner)}")
    return redact("".join(parts))[:OUTPUT_LIMIT]


def serve(
    environment: Mapping[str, str], argv: Sequence[str], runner: Runner = run_command
) -> tuple[int, str]:
    """The forced command: the request is `SSH_ORIGINAL_COMMAND`, a check name, and no argument."""
    if len(argv) != 0:
        return 20, "host-look refused reason=arguments\n"
    if os.geteuid() != 0 and runner is run_command:
        return 20, "host-look refused reason=not-root\n"
    name = parse_request(environment.get("SSH_ORIGINAL_COMMAND"))
    if name is None:
        return 20, "host-look refused reason=bad-request\n"
    try:
        validate_table()
        text = run_check(name, runner)
    except NotReadOnly:
        return 40, "host-look error reason=not-read-only\n"
    return 0, f"host-look check={name}\n{text}"


def main() -> int:
    """Entry point of the forced command."""
    code, text = serve(os.environ, sys.argv[1:])
    sys.stdout.write(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())

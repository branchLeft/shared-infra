#!/usr/bin/python3 -I
"""Remove one departing tenant's slot from the app host, and read back whether it is gone.

Run through sudo as the one forced command of the departure key. The request is two words in
SSH_ORIGINAL_COMMAND, a verb and a slug, and nothing else: no verb reads standard input. Only two
verbs exist, `depart` and `status`. The README ("What the program accepts") holds the steps, the
refusals and the exit codes.

`depart` undoes what the onboarding entry point (branchleft-tenant-entry) did, in the one order
that leaves nothing running against what is being removed: the unit is stopped and disabled, the
tenant's containers and networks are removed, the deploy key is revoked, the volumes are removed,
and the secrets file, the image pin and the stack directory are deleted. It never frees the uid:
the claim and the marker stay, so the name and the uid are not handed to another tenant by this
program. Every step looks first and acts only on what is there, so a second request changes
nothing and says so.

A slug is served only if the onboarding entry point claimed it (its marker is in the register).
A tenant set up by hand, and every stack that is not a tenant's, has no marker and is refused.
"""

import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import syslog
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Final, NoReturn

SERVE_FLAG: Final = "--from-ssh"
STEP_TIMEOUT_SECONDS: Final = 300
DETAIL_LIMIT: Final = 1000

# The slug rule is the onboarding entry point's own (a lower-case letter first, then letters,
# digits and hyphens, 26 characters at most). Held equal to it by tests/unit.
REQUEST_PATTERN: Final = re.compile(r"\A([a-z]{1,16}) ([a-z0-9-]{1,26})\Z")
SLUG_PATTERN: Final = re.compile(r"\A[a-z]([a-z0-9-]{0,24}[a-z0-9])?\Z")
CONTAINER_ID_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
NETWORK_LINE_PATTERN: Final = re.compile(r"\A([0-9a-f]{64}) ([a-z0-9][a-z0-9_.-]{0,127})\Z")

# The volume names the volume program makes and the stack names (ghost-platform's
# provision_tenant_volume.py), copied: held equal by a test that reads the program at the commit
# tenant_onboarding pins.
VOLUME_NAME_PREFIX: Final = "ghost-"
VOLUME_SUFFIXES: Final = ("-content", "-adapters", "-metrics")

COMPOSE_PROJECT_LABEL: Final = "com.docker.compose.project"
COMPOSE_WORKDIR_LABEL: Final = "com.docker.compose.project.working_dir"

CHILD_ENVIRONMENT: Final = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}

EXIT_DONE: Final = 0
EXIT_REFUSED: Final = 1
EXIT_USAGE: Final = 2
EXIT_BUSY: Final = 3
EXIT_FAILED: Final = 4


class RefusedError(Exception):
    """The request is not allowed. The reason is a fixed word and never echoes the request."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class FailedError(Exception):
    """A step the request was allowed to run did not finish."""

    def __init__(self, step: str, detail: str = "") -> None:
        super().__init__(step)
        self.step = step
        self.detail = detail


def refuse(reason: str) -> NoReturn:
    """Stop the request with a refusal.

    Raises:
        RefusedError: always.
    """
    raise RefusedError(reason)


def fail(step: str, detail: str = "") -> NoReturn:
    """Stop the request with a failed step.

    Raises:
        FailedError: always.
    """
    raise FailedError(step, detail)


@dataclass(frozen=True)
class Paths:
    """Every path the program touches. The defaults are the host's; tests give their own.

    The first three are the onboarding entry point's (held equal by tests): its register of
    claimed tenants, the directory of secrets and pins, and the directory of stacks.
    """

    etc_dir: str = "/etc/branchleft"
    opt_dir: str = "/opt/branchleft"
    entry_dir: str = "/etc/branchleft/tenant-entry"
    claim_dir: str = "/etc/branchleft/tenant-uids"
    slot_program: str = "/usr/local/sbin/branchleft-provision-deploy-slot"
    systemctl: str = "/usr/bin/systemctl"
    docker: str = "/usr/bin/docker"
    root_uid: int = 0


@dataclass(frozen=True)
class Outcome:
    """What a program returned."""

    returncode: int
    stdout: str
    stderr: str


Runner = Callable[[Sequence[str]], Outcome]
Logger = Callable[[str], None]


def run_command(argv: Sequence[str]) -> Outcome:
    """Run one fixed argument list with a clean environment, a timeout and no shell."""
    try:
        done = subprocess.run(  # noqa: S603  # argv holds fixed program paths and checked words.
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=CHILD_ENVIRONMENT,
            timeout=STEP_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        fail("timeout")
    except OSError:
        fail("program-missing")
    return Outcome(done.returncode, done.stdout, done.stderr)


@dataclass
class Host:
    """What a step works with: the paths and the runner."""

    paths: Paths
    runner: Runner


# ----- The request -----


def parse_request(text: str | None) -> tuple[str, str]:
    """Return the verb and the slug, or refuse. The text is never repeated in a refusal."""
    if text is None or len(text) > 64:
        refuse("request-shape")
    match = REQUEST_PATTERN.match(text)
    if match is None:
        refuse("request-shape")
    verb, slug = match.group(1), match.group(2)
    if verb not in VERBS:
        refuse("unknown-verb")
    if SLUG_PATTERN.match(slug) is None:
        refuse("slug-shape")
    return verb, slug


# ----- Where a tenant's things are -----


def marker_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.entry_dir, f"{slug}.json")


def env_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.etc_dir, f"{slug}.env")


def image_env_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.etc_dir, f"{slug}.image.env")


def slot_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.etc_dir, "deploy-slots", f"{slug}.pub")


def claim_path(host: Host, slug: str) -> str:
    return os.path.join(host.paths.claim_dir, slug)


def stack_dir(host: Host, slug: str) -> str:
    return os.path.join(host.paths.opt_dir, slug)


def unit_name(slug: str) -> str:
    return f"branchleft-compose@{slug}.service"


def volume_names(slug: str) -> list[str]:
    return [f"{VOLUME_NAME_PREFIX}{slug}{suffix}" for suffix in VOLUME_SUFFIXES]


# ----- Who may be served -----


def check_register_dir(host: Host) -> None:
    """The register directory is a real directory, root's, mode 0700. Anything else stops."""
    try:
        info = os.lstat(host.paths.entry_dir)
    except OSError:
        refuse("register-unsafe")
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != host.paths.root_uid
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        refuse("register-unsafe")


def read_marker(host: Host, path: str) -> None:
    """Check one marker: a regular file, root's, mode 0600, holding a uid and a port."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        refuse("register-unsafe")
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != host.paths.root_uid
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            refuse("register-unsafe")
        try:
            parsed: object = json.loads(handle.read(4096).decode("utf-8"))
        except ValueError:
            refuse("register-unsafe")
    if (
        not isinstance(parsed, dict)
        or not isinstance(parsed.get("uid"), int)
        or not isinstance(parsed.get("port"), int)
    ):
        refuse("register-unsafe")


def is_claimed_here(host: Host, slug: str) -> bool:
    """True when the onboarding entry point claimed the slug. An unreadable marker stops."""
    check_register_dir(host)
    if not os.path.lexists(marker_path(host, slug)):
        return False
    read_marker(host, marker_path(host, slug))
    return True


def require_claimed_here(host: Host, slug: str) -> None:
    if not is_claimed_here(host, slug):
        refuse("not-claimed-here")


def check_base_directories(host: Host) -> None:
    """The directories a tenant's files sit in are real directories, not links.

    A file removed through a link would be some other file. The slug is a name, never a path, so
    only the two base directories (and the slot register) need the check.
    """
    for path in (host.paths.etc_dir, host.paths.opt_dir):
        try:
            info = os.lstat(path)
        except OSError:
            fail("path-missing")
        if not stat.S_ISDIR(info.st_mode):
            refuse("path-outside-slot")
    slots = os.path.dirname(slot_path(host, "x"))
    if os.path.lexists(slots) and not stat.S_ISDIR(os.lstat(slots).st_mode):
        refuse("path-outside-slot")


# ----- Looking -----


def detail_of(outcome: Outcome) -> str:
    """A program's own message, cut short. No request value or secret is ever in one."""
    return (outcome.stderr or outcome.stdout).strip()[:DETAIL_LIMIT]


# A unit in any of these states has something running or about to: a start that is still under
# way (a oneshot's health wait takes up to ten minutes) is stopped as well.
RUNNING_STATES: Final = frozenset({"active", "activating", "reloading", "deactivating"})


def unit_is_active(host: Host, slug: str) -> bool:
    outcome = host.runner([host.paths.systemctl, "is-active", unit_name(slug)])
    return outcome.stdout.strip() in RUNNING_STATES


def unit_is_enabled(host: Host, slug: str) -> bool:
    outcome = host.runner([host.paths.systemctl, "is-enabled", unit_name(slug)])
    return outcome.stdout.strip() in {"enabled", "enabled-runtime"}


def compose_filters(host: Host, slug: str, *, working_dir: bool) -> list[str]:
    """The labels that tie a container or a network to this slug's compose project."""
    filters = ["--filter", f"label={COMPOSE_PROJECT_LABEL}={slug}"]
    if working_dir:
        filters += ["--filter", f"label={COMPOSE_WORKDIR_LABEL}={stack_dir(host, slug)}"]
    return filters


def list_containers(host: Host, slug: str) -> list[str]:
    """Every container, running or not, that compose started for this slug's stack."""
    argv = [
        host.paths.docker,
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        *compose_filters(host, slug, working_dir=True),
    ]
    outcome = host.runner(argv)
    lines = outcome.stdout.splitlines()
    if outcome.returncode != 0 or any(CONTAINER_ID_PATTERN.match(line) is None for line in lines):
        fail("containers", detail_of(outcome) if outcome.returncode != 0 else "")
    return lines


def list_networks(host: Host, slug: str) -> list[str]:
    """Every network compose made for this slug's project: labelled for it and named for it.

    A network the stack only joins (the mail spool's) is external, so compose never labels it
    and it is not here.
    """
    argv = [
        host.paths.docker,
        "network",
        "ls",
        "--no-trunc",
        "--format",
        "{{.ID}} {{.Name}}",
        *compose_filters(host, slug, working_dir=False),
    ]
    outcome = host.runner(argv)
    if outcome.returncode != 0:
        fail("networks", detail_of(outcome))
    identifiers: list[str] = []
    for line in outcome.stdout.splitlines():
        match = NETWORK_LINE_PATTERN.match(line)
        if match is None or not match.group(2).startswith(f"{slug}_"):
            fail("networks", "a network the listing named does not belong to the slug")
        identifiers.append(match.group(1))
    return identifiers


def list_volumes(host: Host, slug: str) -> list[str]:
    """Which of the slug's three volumes exist, by exact name."""
    present: list[str] = []
    for name in volume_names(slug):
        argv = [host.paths.docker, "volume", "ls", "--quiet", "--filter", f"name=^{name}$"]
        outcome = host.runner(argv)
        if outcome.returncode != 0:
            fail("volumes", detail_of(outcome))
        if name in outcome.stdout.splitlines():
            present.append(name)
    return present


def is_path_there(path: str) -> bool:
    return os.path.lexists(path)


# ----- Acting -----


def stop_and_disable_unit(host: Host, slug: str) -> str:
    """Stop the unit if it is running and disable it if it is enabled. Report what was done."""
    done: list[str] = []
    if unit_is_active(host, slug):
        outcome = host.runner([host.paths.systemctl, "stop", unit_name(slug)])
        if outcome.returncode != 0:
            fail("unit", detail_of(outcome))
        done.append("stopped")
    if unit_is_enabled(host, slug):
        outcome = host.runner([host.paths.systemctl, "disable", unit_name(slug)])
        if outcome.returncode != 0:
            fail("unit", detail_of(outcome))
        done.append("disabled")
    if unit_is_active(host, slug) or unit_is_enabled(host, slug):
        fail("unit", "the unit is still running or enabled")
    return "+".join(done) if done else "absent"


def remove_containers(host: Host, slug: str) -> int:
    identifiers = list_containers(host, slug)
    if identifiers:
        outcome = host.runner([host.paths.docker, "rm", "--force", *identifiers])
        if outcome.returncode != 0:
            fail("containers", detail_of(outcome))
        if list_containers(host, slug):
            fail("containers", "a container is still there")
    return len(identifiers)


def remove_networks(host: Host, slug: str) -> int:
    identifiers = list_networks(host, slug)
    if identifiers:
        outcome = host.runner([host.paths.docker, "network", "rm", *identifiers])
        if outcome.returncode != 0:
            fail("networks", detail_of(outcome))
        if list_networks(host, slug):
            fail("networks", "a network is still there")
    return len(identifiers)


def revoke_slot(host: Host, slug: str) -> bool:
    """Revoke the slug's deploy key through the slot program, when the slot exists."""
    if not is_path_there(slot_path(host, slug)):
        return False
    outcome = host.runner([host.paths.slot_program, "--revoke", slug])
    if outcome.returncode != 0:
        fail("slot", detail_of(outcome))
    if is_path_there(slot_path(host, slug)):
        fail("slot", "the slot is still there")
    return True


def remove_volumes(host: Host, slug: str) -> int:
    present = list_volumes(host, slug)
    for name in present:
        outcome = host.runner([host.paths.docker, "volume", "rm", name])
        if outcome.returncode != 0:
            fail("volumes", detail_of(outcome))
    if present and list_volumes(host, slug):
        fail("volumes", "a volume is still there")
    return len(present)


def remove_file(path: str) -> bool:
    """Delete one file or link of the slug's. A directory in its place is not touched."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        fail("files")
    if stat.S_ISDIR(info.st_mode):
        refuse("path-unexpected")
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    except OSError:
        fail("files")
    return True


def remove_stack_directory(host: Host, slug: str) -> bool:
    """Delete the slug's stack directory, which the onboarding entry point wrote as root's."""
    path = stack_dir(host, slug)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        fail("files")
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != host.paths.root_uid:
        refuse("path-outside-slot")
    try:
        shutil.rmtree(path)
    except OSError:
        fail("files")
    return True


def word(removed: bool) -> str:
    return "removed" if removed else "absent"


def step_depart(host: Host, slug: str) -> list[str]:
    """Remove the slot, in order, and report each step. The claim and the marker stay."""
    require_claimed_here(host, slug)
    check_base_directories(host)
    unit = stop_and_disable_unit(host, slug)
    containers = remove_containers(host, slug)
    networks = remove_networks(host, slug)
    slot = revoke_slot(host, slug)
    volumes = remove_volumes(host, slug)
    secrets = remove_file(env_path(host, slug))
    pin = remove_file(image_env_path(host, slug))
    stack = remove_stack_directory(host, slug)
    changed = unit != "absent" or any([containers, networks, slot, volumes, secrets, pin, stack])
    return [
        f"unit={unit}",
        f"containers-removed={containers}",
        f"networks-removed={networks}",
        f"slot={word(slot)}",
        f"volumes-removed={volumes}",
        f"secrets={word(secrets)}",
        f"pin={word(pin)}",
        f"stack={word(stack)}",
        f"uid-claim={'kept' if is_path_there(claim_path(host, slug)) else 'none'}",
        "marker=kept",
        f"result={'removed' if changed else 'nothing-to-remove'}",
    ]


def step_status(host: Host, slug: str) -> list[str]:
    """Report what of the slot is left. Changes nothing. An unclaimed slug reports only that."""
    if not is_claimed_here(host, slug):
        return ["claimed-here=no"]
    check_base_directories(host)
    unit_active = unit_is_active(host, slug)
    unit_enabled = unit_is_enabled(host, slug)
    containers = len(list_containers(host, slug))
    networks = len(list_networks(host, slug))
    slot = is_path_there(slot_path(host, slug))
    volumes = len(list_volumes(host, slug))
    secrets = is_path_there(env_path(host, slug))
    pin = is_path_there(image_env_path(host, slug))
    stack = is_path_there(stack_dir(host, slug))
    gone = (
        not (
            unit_active
            or unit_enabled
            or containers
            or networks
            or slot
            or volumes
            or secrets
            or pin
        )
        and not stack
    )
    yes = {True: "yes", False: "no"}
    return [
        "claimed-here=yes",
        f"unit-active={yes[unit_active]}",
        f"unit-enabled={yes[unit_enabled]}",
        f"containers={containers}",
        f"networks={networks}",
        f"slot={yes[slot]}",
        f"volumes={volumes}",
        f"secrets={yes[secrets]}",
        f"pin={yes[pin]}",
        f"stack={yes[stack]}",
        f"uid-claim={yes[is_path_there(claim_path(host, slug))]}",
        f"departed={yes[gone]}",
    ]


Step = Callable[[Host, str], list[str]]
STEPS: Final[dict[str, Step]] = {"status": step_status, "depart": step_depart}
VERBS: Final = frozenset(STEPS)


def serve(
    environ: Mapping[str, str],
    out: IO[str],
    err: IO[str],
    *,
    paths: Paths,
    runner: Runner,
    log: Logger,
) -> int:
    """Run one request under the register's lock and return the exit code."""
    verb = slug = "-"
    try:
        verb, slug = parse_request(environ.get("SSH_ORIGINAL_COMMAND"))
        host = Host(paths, runner)
        check_register_dir(host)
        # The onboarding entry point's own lock, so a claim and a departure never interleave.
        lock_fd = os.open(
            os.path.join(paths.entry_dir, ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
        try:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                log(f"verb={verb} slug={slug} result=busy")
                err.write("busy\n")
                return EXIT_BUSY
            lines = STEPS[verb](host, slug)
        finally:
            os.close(lock_fd)
    except RefusedError as refusal:
        log(f"verb={verb} slug={slug} result=refused reason={refusal.reason}")
        err.write(f"refused: {refusal.reason}\n")
        return EXIT_REFUSED
    except FailedError as failure:
        log(f"verb={verb} slug={slug} result=failed step={failure.step}")
        err.write(f"failed: {failure.step}\n")
        if failure.detail:
            err.write(failure.detail + "\n")
        return EXIT_FAILED
    log(f"verb={verb} slug={slug} result=done")
    out.write("\n".join(lines) + "\n")
    return EXIT_DONE


def syslog_line(line: str) -> None:
    syslog.syslog(syslog.LOG_AUTH | syslog.LOG_INFO, line)


def main(
    argv: Sequence[str],
    environ: Mapping[str, str],
    out: IO[str],
    err: IO[str],
    *,
    paths: Paths | None = None,
    runner: Runner = run_command,
    log: Logger = syslog_line,
    geteuid: Callable[[], int] = os.geteuid,
) -> int:
    """The program's one entry. Only `--from-ssh` is accepted, and only as root."""
    chosen = paths if paths is not None else Paths()
    if list(argv) != [SERVE_FLAG]:
        err.write(f"usage: branchleft-tenant-depart-entry {SERVE_FLAG}\n")
        return EXIT_USAGE
    if geteuid() != chosen.root_uid:
        err.write("refused: not-root\n")
        return EXIT_REFUSED
    os.umask(0o077)
    return serve(environ, out, err, paths=chosen, runner=runner, log=log)


if __name__ == "__main__":
    syslog.openlog("branchleft-tenant-depart-entry")
    sys.exit(main(sys.argv[1:], os.environ, sys.stdout, sys.stderr))

"""Registers a tenant site's mail key with the mail spool, and the root program for all sites.

Two callers load this one file, which is installed beside the compose judge and is root's and
closed. The stack step of branchleft_tenant_entry.py registers the site it is writing. The root
program `register-all` registers every site that has mail on, after the tenant_mail_spool role has
the spool up, so a spool that lost its queue gets each key back at the next apply.

The key goes on standard input and nowhere else. Nothing here prints it or puts it in an argument,
a message or an exception text, and program output that repeats it is withheld. `register-all`
prints counts of reasons only: a site's name goes to this host's own log. It never passes the
spool's rotate option.
"""

import contextlib
import fcntl
import json
import os
import re
import subprocess
import sys
import syslog
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Final, Protocol

SPOOL_CONTAINER: Final = "mail-spool-for-all-tenant-sites-mail-spool-1"
DOCKER: Final = "/usr/bin/docker"
SPOOL_PROGRAM: Final = ("node", "dist/cli.js")
KEY_NAME: Final = "GHOST_BULK_EMAIL_API_KEY"
# The shape the spool's own check and the controller make: 32 random bytes in URL-safe base64.
KEY_PATTERN: Final = re.compile(r"\A[A-Za-z0-9_-]{43}\Z")
# A site's address: https, then exactly one label under the public sites domain.
SITE_URL_PATTERN: Final = re.compile(
    r"\Ahttps://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.sites\.publicpress\.co\.uk\Z"
)
SITES_SUFFIX: Final = ".sites.publicpress.co.uk"
# The spool's exit codes for `register --key-stdin`: see services/mailgun-shim/src/cli.ts.
EXIT_WRITTEN_OR_UNCHANGED: Final = 0
EXIT_FAILED_TRY_AGAIN: Final = 1
EXIT_WRONG_CALL: Final = 2
EXIT_REFUSED: Final = 3
# The spool's usage line on exit 1 is how an image that does not know --key-stdin answers the probe.
OLD_IMAGE_USAGE: Final = "Usage: register"
DETAIL_LIMIT: Final = 1000
SECRETS_LIMIT: Final = 64 * 1024
# The size branchleft_tenant_entry.py allows for a stack file (STACK_FILE_LIMIT).
STACK_LIMIT: Final = 256 * 1024
LOCK_NAME: Final = ".lock"
# A healthy spool answers in well under a second. `register-all` holds up a delivery, so it waits
# no longer than this for one call and asks nothing more of a spool that does not answer.
CALL_TIMEOUT_SECONDS: Final = 30
METRICS_FILE: Final = "site_mail_keys.prom"
METRIC: Final = "branchleft_site_mail_keys_not_registered"
# Every reason a register can end with. `register-all` prints one count for each, in this order.
REASONS: Final = (
    "written",
    "unchanged",
    "skipped-no-stack",
    "skipped-no-mail",
    "skipped-no-secrets",
    "refused-settings",
    "refused-address-taken",
    "refused-key",
    "refused-spool",
    "failed-stack-unreadable",
    "failed-secrets-unreadable",
    "failed-spool-unreachable",
    "failed-probe-failed",
    "failed-image-lacks-key-stdin",
    "failed-spool-failed",
    "not-tried",
)
# These say that the spool itself does not work, whichever site is asked for.
SPOOL_DOWN: Final = (
    "failed-spool-unreachable",
    "failed-probe-failed",
    "failed-image-lacks-key-stdin",
)
WITHHELD: Final = "withheld: the message held a secret value"


Logger = Callable[[str], None]


class Completed(Protocol):
    """What a program returned: its exit code and its two text streams."""

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str: ...

    @property
    def stderr(self) -> str: ...


class Runner(Protocol):
    """Runs one fixed argument list with the given standard input."""

    def __call__(self, argv: Sequence[str], stdin: bytes | None) -> Completed: ...


@dataclass(frozen=True)
class Settled:
    """How one register ended: a reason from REASONS, and a detail that never holds the key."""

    reason: str
    detail: str = ""


@dataclass(frozen=True)
class Layout:
    """The host's directories. The defaults are the host's; `register-all` takes no caller's."""

    entry_dir: str = "/etc/branchleft/tenant-entry"
    etc_dir: str = "/etc/branchleft"
    opt_dir: str = "/opt/branchleft"
    metrics_dir: str = "/var/lib/branchleft/backup-worker-exporter"


def address_of(environment: Mapping[str, str]) -> str | None:
    """The host name of the site's address: one label of the public sites domain, or None."""
    match = SITE_URL_PATTERN.match(environment.get("url", ""))
    return None if match is None else match.group(1) + SITES_SUFFIX


def domain_of(environment: Mapping[str, str]) -> str | None:
    """The site's mail domain when the address, the login and the sender all name one site.

    Refused (None) when the address is not https under one label of the public sites domain, or
    when the login or the sender differs from that host name.
    """
    domain = address_of(environment)
    if domain is None:
        return None
    if environment.get("mail__options__auth__user") != domain:
        return None
    if environment.get("bulkEmail__mailgun__domain") != domain:
        return None
    return domain


def key_of(secrets_text: str) -> str | None:
    """The one key line's value, when there is exactly one line and its value has the key shape."""
    lines = [line for line in secrets_text.split("\n") if line.startswith(KEY_NAME + "=")]
    if len(lines) != 1:
        return None
    value = lines[0][len(KEY_NAME) + 1 :]
    return value if KEY_PATTERN.match(value) is not None else None


def withheld(text: str, key: str) -> str:
    """The program's own message, cut short, or the withheld sentence if it repeats the key."""
    if key and key in text:
        return WITHHELD
    return text.strip()[:DETAIL_LIMIT]


def _call(run: Runner, argv: Sequence[str], stdin: bytes | None) -> Completed | None:
    """Run one program. A timeout, a missing program or any other error is None, never a message."""
    try:
        return run(argv, stdin)
    except Exception:  # noqa: BLE001  # the caller answers with one fixed word, never the message.
        return None


def _spool_argv(docker: str, *words: str) -> list[str]:
    return [docker, "exec", "-i", SPOOL_CONTAINER, *SPOOL_PROGRAM, *words]


def register_key(run: Runner, domain: str, key: str, docker: str = DOCKER) -> Settled:
    """Register the site's key with the spool, after a probe that the spool's image knows the form.

    The probe is a call with no name: the form that knows --key-stdin answers exit 2 and changes
    nothing. An older image answers exit 1 with its usage line, and it is never asked to register,
    because it would make and print a key of its own. Never --rotate: the call holds no such word.
    """
    probed = _call(run, _spool_argv(docker, "register", "--key-stdin"), b"")
    if probed is None:
        return Settled("failed-spool-unreachable")
    if probed.returncode == EXIT_FAILED_TRY_AGAIN and OLD_IMAGE_USAGE in probed.stderr:
        return Settled("failed-image-lacks-key-stdin")
    if probed.returncode != EXIT_WRONG_CALL:
        return Settled("failed-probe-failed")
    registered = _call(
        run,
        _spool_argv(docker, "register", domain, "--sender-domain", domain, "--key-stdin"),
        (key + "\n").encode("utf-8"),
    )
    if registered is None:
        return Settled("failed-spool-unreachable")
    if registered.returncode == EXIT_WRITTEN_OR_UNCHANGED:
        if registered.stdout.startswith("Registered "):
            return Settled("written")
        return Settled("unchanged")
    if registered.returncode == EXIT_REFUSED:
        return Settled("refused-spool")
    return Settled("failed-spool-failed", withheld(registered.stderr or registered.stdout, key))


def _read_file(path: str, limit: int) -> str | None:
    """A file's text, read without following a link, or None when there is no file.

    A site whose file is damaged is a failure to report, never a site that is not there.

    Raises:
        ValueError: when something is there that is a link, too long, not text or not readable.
    """
    if not os.path.lexists(path):
        return None
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as error:
        raise ValueError("unreadable") from error
    if len(raw) > limit:
        raise ValueError("too-long")
    return raw.decode("utf-8")


def _stack_environment(layout: Layout, slug: str) -> tuple[dict[str, str], bool] | None:
    """The environment and mail flag of the site's one Ghost service, or None without a stack.

    Raises:
        ValueError: when the stack file is there and is not one the entry point wrote.
    """
    text = _read_file(os.path.join(layout.opt_dir, slug, "compose.yml"), STACK_LIMIT)
    if text is None:
        return None
    parsed: object = json.loads(text)
    services = parsed.get("services") if isinstance(parsed, dict) else None
    ghost = services.get("ghost-a") if isinstance(services, dict) else None
    environment = ghost.get("environment") if isinstance(ghost, dict) else None
    if not isinstance(ghost, dict) or not isinstance(environment, dict):
        raise ValueError("no-ghost-service")  # noqa: TRY004  # one error for every damaged file.
    if not all(isinstance(n, str) and isinstance(v, str) for n, v in environment.items()):
        raise ValueError("environment-not-text")
    return dict(environment), "networks" in ghost


def taken_by_another(layout: Layout, slug: str, domain: str) -> bool:
    """True when another claimed site's stack already has this address, with mail on or off.

    A stack that cannot be read names no address here: `register-all` reports it, and one damaged
    site must not stop every other. The spool still refuses a name that another key holds.
    """
    for other in claimed_sites(layout):
        if other == slug:
            continue
        try:
            stack = _stack_environment(layout, other)
        except ValueError:
            continue
        if stack is not None and address_of(stack[0]) == domain:
            return True
    return False


def register_site(layout: Layout, slug: str, run: Runner) -> Settled:
    """Register one claimed site's key when its stack has mail on. Used by `register-all` only.

    A site with no compose file, no mail or no secrets file is skipped; one whose file is there and
    cannot be read is a failure. Its name is never returned.
    """
    try:
        stack = _stack_environment(layout, slug)
    except ValueError:
        return Settled("failed-stack-unreadable")
    if stack is None:
        return Settled("skipped-no-stack")
    environment, mail_on = stack
    if not mail_on:
        return Settled("skipped-no-mail")
    try:
        secrets = _read_file(os.path.join(layout.etc_dir, f"{slug}.env"), SECRETS_LIMIT)
    except ValueError:
        return Settled("failed-secrets-unreadable")
    if secrets is None:
        return Settled("skipped-no-secrets")
    domain = domain_of(environment)
    if domain is None:
        return Settled("refused-settings")
    if taken_by_another(layout, slug, domain):
        return Settled("refused-address-taken")
    key = key_of(secrets)
    if key is None:
        return Settled("refused-key")
    return register_key(run, domain, key)


@contextlib.contextmanager
def site_lock(layout: Layout) -> Iterator[None]:
    """The register's lock, the one branchleft_tenant_entry.py takes, held for one site alone."""
    fd = os.open(
        os.path.join(layout.entry_dir, LOCK_NAME), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def claimed_sites(layout: Layout) -> list[str]:
    """The slugs that hold a marker, which is how a claimed site is known on the host."""
    names = sorted(os.listdir(layout.entry_dir))
    return [
        name.removesuffix(".json")
        for name in names
        if not name.startswith(".") and name.endswith(".json")
    ]


def write_gauge(layout: Layout, count: int) -> bool:
    """Tell the host's metrics exporter how many sites have no key. False when it cannot be told."""
    path = os.path.join(layout.metrics_dir, METRICS_FILE)
    staged = path + ".new"
    text = (
        f"# HELP {METRIC} Sites with mail on whose key the spool did not take.\n"
        f"# TYPE {METRIC} gauge\n{METRIC} {count}\n"
    )
    try:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(staged)
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(text)
        os.replace(staged, path)
    except OSError:
        return False
    return True


def register_all(layout: Layout, run: Runner, out: IO[str], log: Logger) -> int:
    """Register every claimed site, each under the lock alone.

    One site that is refused or fails does not stop the others or the delivery this runs in: its
    name and reason go to the host's own log, and the gauge raises an alarm. Prints one count for
    each reason and never a name. Returns 1 when the spool itself does not work, and asks nothing
    more of it then; also when a site has no key and the exporter could not be told.
    """
    counts = dict.fromkeys(REASONS, 0)
    down = False
    for slug in claimed_sites(layout):
        if down:
            counts["not-tried"] += 1
            continue
        with site_lock(layout):
            reason = register_site(layout, slug, run).reason
        counts[reason] += 1
        down = reason in SPOOL_DOWN
        if reason.startswith(("refused-", "failed-")):
            log(f"verb=register-all slug={slug} result={reason}")
    out.write(" ".join(f"{reason}={counts[reason]}" for reason in REASONS) + "\n")
    without_key = sum(
        count
        for reason, count in counts.items()
        if reason.startswith(("refused-", "failed-", "not-tried"))
    )
    told = write_gauge(layout, without_key)
    if without_key and not told:
        out.write("the metrics exporter could not be told\n")
    return 1 if down or (without_key and not told) else 0


def syslog_line(line: str) -> None:
    syslog.syslog(syslog.LOG_AUTH | syslog.LOG_INFO, line)


def run_command(argv: Sequence[str], stdin: bytes | None) -> Completed:
    """Run one fixed argument list with a clean environment, a timeout and no shell."""
    done = subprocess.run(  # noqa: S603  # argv holds fixed program paths and checked words.
        list(argv),
        input=stdin if stdin is not None else b"",
        capture_output=True,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
        timeout=CALL_TIMEOUT_SECONDS,
        check=False,
    )
    return _Done(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )


@dataclass(frozen=True)
class _Done:
    returncode: int
    stdout: str
    stderr: str


def main(
    argv: Sequence[str],
    *,
    geteuid: Callable[[], int] = os.geteuid,
    layout: Layout = Layout(),
    run: Runner = run_command,
    out: IO[str] = sys.stdout,
    err: IO[str] = sys.stderr,
    log: Logger = syslog_line,
) -> int:
    """The root program's one entry: `register-all`, as root, and nothing else."""
    if list(argv) != ["register-all"]:
        err.write("usage: branchleft_mail_key.py register-all\n")
        return 2
    if geteuid() != 0:
        err.write("refused: not-root\n")
        return 3
    return register_all(layout, run, out, log)


if __name__ == "__main__":
    syslog.openlog("branchleft-tenant-entry")
    sys.exit(main(sys.argv[1:]))

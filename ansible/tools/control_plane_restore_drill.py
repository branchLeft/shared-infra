# ruff: noqa: TRY003, DOC501
"""Restore drill for the control plane's stored copy, run by the owner on the owner's Mac.

It fetches the newest control-plane backup from backup copy 1, checks its sha256 against the
digest the ops1 backup run printed, decrypts it with the estate identity, checks the dumps against
their manifest, restores both databases into a throwaway PostgreSQL 17 and compares the row counts
with the manifest. Three controls must each fail the comparison (a wrong file, a truncated file, an
empty database); otherwise the drill is not proof. It always removes its container and its temporary
folder.

Nothing secret is an argument or is printed. Every secret is typed at a hidden prompt. Only result
lines are printed: a stage name when the drill stops, never a command's output (an error can quote a
row). It is run with `python3 -I` and needs `aws`, `age` and `docker` on the Mac.

Copy 1's bucket, endpoint and region are not secret but are not in this public repository either:
they are passed as arguments, from ops-docs (`backup-worker-ops1-install-runbook.md`).

The estate identity must be a classic X25519 key. age 1.4.0 makes post-quantum keys by default
(`AGE-SECRET-KEY-PQ-1...`), and the backup program refuses their recipients, so any step that makes
a key must run `age-keygen -pq=false`.

The backup itself is the nightly timer's job (`control_plane_backup_timer_enabled` in ops1's owner
variables); this drill never starts or changes anything on ops1.
"""

from __future__ import annotations

import argparse
import getpass
import gzip
import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Final, Protocol

DATABASES: Final = ("portal", "zitadel")
OBJECT_NAME: Final = "control-plane.tar.age"
OFFSITE_PREFIX: Final = "state/ops1-control-plane/generations/"
MANIFEST_NAME: Final = "manifest.json"
MANIFEST_VERSION: Final = 1
DUMP_NAMES: Final = frozenset({MANIFEST_NAME, "portal.sql.gz", "zitadel.sql.gz"})
# The image the live stack pins (shared-infra hetzner/control-plane/stack/compose.yml), by digest.
IMAGE: Final = (
    "docker.io/library/postgres:17-alpine"
    "@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24"
)
CONTAINER: Final = "pwb-restore-drill"
READY_LINE: Final = "ready to accept connections"
READY_TRIES: Final = 60
READY_WAIT_SECONDS: Final = 2.0
COUNT_SQL: Final = (
    "SELECT n.nspname || '.' || c.relname || '|' || "
    "(xpath('/row/c/text()', query_to_xml(format("
    "'SELECT count(*) AS c FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text "
    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition "
    "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%' ORDER BY 1;"
)
STAMP_PATTERN: Final = re.compile(r"\A\d{8}T\d{6}Z\Z")
TABLE_LINE: Final = re.compile(r"\A([^|]+)\|([0-9]+)\Z")
DIGEST_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
REQUIRED_TOOLS: Final = ("aws", "age", "docker")
CONTROL_NAMES: Final = {
    "A": "control A wrong file",
    "B": "control B truncated file",
    "C": "control C empty database",
}


class Stop(Exception):  # noqa: N818 -- the stage that stopped the drill, named for the owner
    """A stage failed: the drill stops, names the stage and cleans up."""


@dataclass(frozen=True)
class Result:
    code: int
    out: str


class Host(Protocol):
    """Every program the drill runs.

    A test puts a stand-in here; the owner's Mac gets `RealHost`.
    """

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: Path | None = None,
        stdout: Path | None = None,
        merge_stderr: bool = False,
    ) -> Result: ...


class RealHost:
    """Runs the program without a shell. Output that is not returned is discarded."""

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: Path | None = None,
        stdout: Path | None = None,
        merge_stderr: bool = False,
    ) -> Result:
        stderr = subprocess.STDOUT if merge_stderr else subprocess.DEVNULL
        with stdin.open("rb") if stdin else _Nothing() as source:
            if stdout is not None:
                with stdout.open("wb") as sink:
                    done = subprocess.run(  # noqa: S603 -- argv is a list, no shell
                        list(argv), env=env, stdin=source, stdout=sink, stderr=stderr, check=False
                    )
                return Result(done.returncode, "")
            captured = subprocess.run(  # noqa: S603 -- argv is a list, no shell
                list(argv),
                env=env,
                stdin=source,
                stdout=subprocess.PIPE,
                stderr=stderr,
                check=False,
            )
            return Result(captured.returncode, captured.stdout.decode(errors="replace"))


class _Nothing:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_: object) -> None:
        return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def newest_key(listing: str) -> str:
    """The newest object key in a listing of keys: the stamp sorts by time."""
    keys = sorted(
        key
        for key in listing.split()
        if key.endswith("/" + OBJECT_NAME) and key.startswith(OFFSITE_PREFIX)
    )
    if not keys:
        raise Stop("newest object")
    return keys[-1]


POLICY_ROLES: Final = re.compile(
    # pg_dump quotes a policy name only when it needs quotes, so the name may be bare.
    r'CREATE POLICY\s+(?:"[^"]*"|\w+)\s+ON\s+[^;]*?\bTO\s+([^;]*?)\s*(?:USING|WITH CHECK|;)'
)
ROLE_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}\Z")


def roles_named(sql: str) -> set[str]:
    """The roles a dump's row-level policies name in `TO`, taken from the dump itself.

    `--no-acl` drops grants, but a policy keeps its `TO <role>`, so the server must have those
    roles before the dump loads. Only the names are read; PUBLIC is a keyword, not a role.
    """
    names: set[str] = set()
    for match in POLICY_ROLES.finditer(sql):
        for raw in match.group(1).split(","):
            token = raw.strip()
            if not token:
                continue
            if token.startswith('"') and token.endswith('"') and len(token) >= 2:
                name = token[1:-1]  # a quoted name keeps its case
            else:
                name = token.lower()  # an unquoted name is folded to lower case, as PostgreSQL does
            if name.upper() == "PUBLIC" and name == token.lower():
                continue  # the keyword, not a role
            if not ROLE_NAME.match(name):
                raise Stop("role name in dump")
            names.add(name)
    return names


def parse_counts(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in text.splitlines():
        match = TABLE_LINE.match(line)
        if match is None:
            raise Stop("count query")
        counts[match.group(1)] = int(match.group(2))
    return counts


def compare(database: str, recorded: Mapping[str, int], restored: Mapping[str, int]) -> None:
    """The manifest's counts against the restore: the same tables, the same count in each.

    Raises Stop with the reason's name only. A database with no tables on either side is refused,
    because equal emptiness proves nothing.
    """
    if not recorded:
        raise Stop(f"{database}: manifest has no tables")
    if not restored:
        raise Stop(f"{database}: restore has no tables")
    if set(recorded) != set(restored):
        raise Stop(f"{database}: table set differs")
    if any(recorded[table] != restored[table] for table in recorded):
        raise Stop(f"{database}: row count differs")


def check_archive_layout(names: Sequence[str], stamp: str) -> None:
    expected = {f"{stamp}/{name}" for name in DUMP_NAMES}
    if set(names) != expected:
        raise Stop("archive layout")


def load_manifest(path: Path) -> dict[str, dict[str, object]]:
    try:
        manifest = json.loads(path.read_text())
    except (OSError, ValueError):
        raise Stop("manifest") from None
    if not isinstance(manifest, dict) or manifest.get("version") != MANIFEST_VERSION:
        raise Stop("manifest")
    databases = manifest.get("databases")
    if not isinstance(databases, dict) or set(databases) != set(DATABASES):
        raise Stop("manifest")
    return {name: dict(databases[name]) for name in DATABASES}


@dataclass(frozen=True)
class Settings:
    bucket: str
    endpoint: str
    region: str
    read_key_id: str
    read_key_secret: str
    identity: str
    expected_sha256: str


class Drill:
    """One drill. Its stages print result lines through `say`.

    `run` returns True only on a full pass.
    """

    def __init__(
        self, host: Host, settings: Settings, work: Path, say: Callable[[str], None]
    ) -> None:
        self.host = host
        self.settings = settings
        self.work = work
        self.say = say
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": os.environ.get("HOME", ""),
            "AWS_ACCESS_KEY_ID": settings.read_key_id,
            "AWS_SECRET_ACCESS_KEY": settings.read_key_secret,
            "AWS_DEFAULT_REGION": settings.region,
            "AWS_REQUEST_CHECKSUM_CALCULATION": "when_required",
            "AWS_RESPONSE_CHECKSUM_VALIDATION": "when_required",
        }
        self.stamp = ""
        self.manifest: dict[str, dict[str, object]] = {}

    def _docker(self, *args: str, stdin: Path | None = None, merge: bool = False) -> Result:
        return self.host.run(["docker", *args], stdin=stdin, merge_stderr=merge)

    def _psql_counts(self, database: str) -> dict[str, int]:
        result = self._docker(
            "exec",
            CONTAINER,
            "psql",
            "-X",
            "-q",
            "-tA",
            "-U",
            "postgres",
            "-d",
            database,
            "-c",
            COUNT_SQL,
        )
        if result.code != 0:
            raise Stop("count query")
        return parse_counts(result.out)

    def _load(self, database: str, dump: Path) -> bool:
        created = self._docker("exec", CONTAINER, "createdb", "-U", "postgres", database)
        if created.code != 0:
            raise Stop(f"create {database}")
        loaded = self._docker(
            "exec",
            "-i",
            CONTAINER,
            "psql",
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            database,
            stdin=dump,
        )
        return loaded.code == 0

    def fetch_and_check(self, workdir: Path) -> Path:
        expected = self.settings.expected_sha256.strip().lower()
        if not DIGEST_PATTERN.match(expected):
            raise Stop("expected digest is not a sha256")
        listing = self.host.run(
            [
                "aws",
                "s3api",
                "list-objects-v2",
                "--bucket",
                self.settings.bucket,
                "--endpoint-url",
                self.settings.endpoint,
                "--prefix",
                OFFSITE_PREFIX,
                "--query",
                "Contents[].Key",
                "--output",
                "text",
            ],
            env=self.env,
        )
        if listing.code != 0:
            raise Stop("list")
        key = newest_key(listing.out)
        stamp = key.split("/")[-2]
        if not STAMP_PATTERN.match(stamp):
            raise Stop("newest object")
        self.stamp = stamp
        self.say(f"newest object: {stamp}")
        blob = workdir / OBJECT_NAME
        fetched = self.host.run(
            [
                "aws",
                "s3api",
                "get-object",
                "--bucket",
                self.settings.bucket,
                "--endpoint-url",
                self.settings.endpoint,
                "--key",
                key,
                str(blob),
            ],
            env=self.env,
        )
        if fetched.code != 0:
            raise Stop("fetch")
        matches = hmac.compare_digest(sha256_file(blob), expected)
        self.say(f"digest: {'PASS' if matches else 'FAIL'}")
        if not matches:
            raise Stop("digest")
        return blob

    def decrypt_and_unpack(self, blob: Path, workdir: Path) -> None:
        identity = workdir / "identity.txt"
        plain_tar = workdir / "copy.tar"
        fd = os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(self.settings.identity.strip() + "\n")
        try:
            decrypted = self.host.run(
                ["age", "-d", "-i", str(identity), "-o", str(plain_tar), str(blob)]
            )
        finally:
            identity.unlink(missing_ok=True)
        if decrypted.code != 0:
            raise Stop("decrypt")
        with tarfile.open(plain_tar) as archive:
            members = archive.getmembers()
            regular = [m for m in members if m.isfile()]
            check_archive_layout([m.name for m in regular], self.stamp)
            if any(not (m.isfile() or m.isdir()) for m in members):
                raise Stop("archive layout")
            folder = workdir / self.stamp
            folder.mkdir(mode=0o700)
            for member in regular:
                source = archive.extractfile(member)
                if source is None:
                    raise Stop("archive layout")
                target = workdir / member.name
                with source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink)
        plain_tar.unlink()

    def check_dumps(self, workdir: Path) -> dict[str, Path]:
        folder = workdir / self.stamp
        self.manifest = load_manifest(folder / MANIFEST_NAME)
        plain: dict[str, Path] = {}
        for database in DATABASES:
            dump = folder / f"{database}.sql.gz"
            entry = self.manifest[database]
            if sha256_file(dump) != entry.get("sha256"):
                raise Stop(f"{database} dump digest")
            sql = folder / f"{database}.sql"
            with gzip.open(dump, "rb") as source, sql.open("wb") as sink:
                shutil.copyfileobj(source, sink)
            plain[database] = sql
        return plain

    def start_server(self) -> None:
        started = self._docker(
            "run",
            "-d",
            "--name",
            CONTAINER,
            "--network",
            "none",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            IMAGE,
        )
        if started.code != 0:
            raise Stop("container start")
        for _ in range(READY_TRIES):
            logs = self._docker("logs", CONTAINER, merge=True)
            if logs.out.count(READY_LINE) >= 2:
                break
            time.sleep(READY_WAIT_SECONDS)
        version = self._docker(
            "exec",
            CONTAINER,
            "psql",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-tAc",
            "show server_version",
        )
        first = version.out.split()[0] if version.out.split() else ""
        if version.code != 0 or not first.startswith("17."):
            raise Stop("server version")
        self.say(f"server: {first}")

    def create_roles(self, plain: Mapping[str, Path]) -> None:
        """Create, without login or password, each role the dumps name in a policy.

        The names come from the dumps, not from a list here. A role that already exists is an error:
        the container is new for each drill, so it holds none yet.
        """
        names: set[str] = set()
        for path in plain.values():
            names |= roles_named(path.read_text(encoding="utf-8", errors="strict"))
        for name in sorted(names):
            made = self._docker(
                "exec",
                CONTAINER,
                "psql",
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "postgres",
                "-d",
                "postgres",
                "-c",
                f'CREATE ROLE "{name}" NOLOGIN NOINHERIT',
            )
            if made.code != 0:
                raise Stop("create role")

    def restore_and_compare(self, plain: Mapping[str, Path]) -> None:
        self.create_roles(plain)
        for database in DATABASES:
            loaded = self._load(database, plain[database])
            self.say(f"load {database}: {'PASS' if loaded else 'FAIL'}")
            if not loaded:
                raise Stop(f"load {database}")
        for database in DATABASES:
            recorded = _recorded_counts(self.manifest[database])
            restored = self._psql_counts(database)
            try:
                compare(database, recorded, restored)
            except Stop:
                self.say(f"{database}: FAIL")
                raise
            self.say(
                f"{database}: PASS {len(recorded)} tables, "
                f"{sum(recorded.values())} rows, equal to manifest"
            )
        self.say("compare: exit 0")

    def controls(self, plain: Mapping[str, Path]) -> bool:
        """Each control must fail the comparison. Returns True only when all three do."""
        recorded = _recorded_counts(self.manifest["portal"])
        outcomes: dict[str, int] = {}
        for key, database, dump in (
            ("A", "control_wrong", plain["zitadel"]),
            ("B", "control_trunc", _truncated(plain["portal"])),
            ("C", "control_empty", None),
        ):
            if dump is not None:
                self._load(database, dump)
            else:
                created = self._docker("exec", CONTAINER, "createdb", "-U", "postgres", database)
                if created.code != 0:
                    raise Stop(f"create {database}")
            restored = self._psql_counts(database)
            try:
                compare("portal", recorded, restored)
                outcomes[key] = 0
            except Stop:
                outcomes[key] = 1
            self.say(f"{CONTROL_NAMES[key]}: exit {outcomes[key]} (must be 1)")
        return all(code == 1 for code in outcomes.values())

    def run(self) -> bool:
        blob = self.fetch_and_check(self.work)
        self.decrypt_and_unpack(blob, self.work)
        blob.unlink()
        plain = self.check_dumps(self.work)
        self.start_server()
        self.restore_and_compare(plain)
        return self.controls(plain)


def _recorded_counts(entry: Mapping[str, object]) -> dict[str, int]:
    tables = entry.get("tables")
    if not isinstance(tables, dict) or not all(
        isinstance(name, str) and isinstance(rows, int) for name, rows in tables.items()
    ):
        raise Stop("manifest")
    return dict(tables)


def _truncated(source: Path) -> Path:
    target = source.with_name(source.stem + "-cut.sql")
    size = source.stat().st_size
    with source.open("rb") as handle, target.open("wb") as sink:
        sink.write(handle.read(size // 2))
    return target


def prompt_settings(args: argparse.Namespace, ask: Callable[[str], str]) -> Settings:
    return Settings(
        bucket=args.bucket,
        endpoint=args.endpoint,
        region=args.region,
        read_key_id=ask("Paste the copy 1 READ key id, then Return: "),
        read_key_secret=ask("Paste the copy 1 READ key secret, then Return: "),
        identity=ask("Paste the estate age identity line (AGE-SECRET-KEY-1...), then Return: "),
        expected_sha256=ask("Paste the sha256 digest from the backup run, then Return: "),
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    host: Host | None = None,
    ask: Callable[[str], str] = getpass.getpass,
    say: Callable[[str], None] = print,
    tools_present: Callable[[str], bool] = lambda name: shutil.which(name) is not None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0] if __doc__ else "")
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--region", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    for tool in REQUIRED_TOOLS:
        if not tools_present(tool):
            say(f"stopped at: tool {tool} is missing")
            say("drill result: FAIL")
            return 1
    settings = prompt_settings(args, ask)
    work = Path(tempfile.mkdtemp(prefix="pwb-restore-drill."))
    os.chmod(work, 0o700)
    host = host or RealHost()
    # A termination or a closed window becomes a Stop, so the drill cleans up instead of dying.
    previous_term = signal.getsignal(signal.SIGTERM)
    previous_hup = signal.getsignal(signal.SIGHUP)
    signal.signal(signal.SIGTERM, _stop_on_signal)
    signal.signal(signal.SIGHUP, _stop_on_signal)
    passed = False
    try:
        passed = Drill(host, settings, work, say).run()
    except Stop as stop:
        say(f"stopped at: {stop}")
    except KeyboardInterrupt:
        say("stopped at: interrupted")
    except Exception:  # noqa: BLE001 - the cause is not printed: it can quote a row or a path
        say("stopped at: internal error")
    finally:
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(number, signal.SIG_IGN)  # clean-up runs to the end, whatever arrives
        cleaned = clean_up(host, work, say)
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGHUP, previous_hup)
    passed = passed and cleaned
    say(f"drill result: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


def _stop_on_signal(_signum: int, _frame: FrameType | None) -> None:
    raise Stop("signal received")


def clean_up(host: Host, work: Path, say: Callable[[str], None]) -> bool:
    """Remove the decrypted folder, then the container. Both are attempted; the container is
    confirmed gone by listing it, not by the exit code of `docker rm`. Says `clean up done` only
    when both are gone."""
    try:
        shutil.rmtree(work)
    except OSError:
        pass
    host.run(["docker", "rm", "-f", "-v", CONTAINER])
    listed = host.run(["docker", "ps", "-aq", "--filter", f"name=^{CONTAINER}$"])
    container_gone = listed.code == 0 and listed.out.strip() == ""
    done = container_gone and not work.exists()
    say("clean up done" if done else "clean up: FAIL")
    return done


if __name__ == "__main__":
    sys.exit(main())

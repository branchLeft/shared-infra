# ruff: noqa: TRY003, DOC501

"""Restore drill for the control plane's stored copy, run by the owner on the owner's Mac.

It fetches the newest backup from copy 1, checks its sha256 against the digest the ops1 backup run
printed, decrypts it with the estate identity, checks the dumps against their manifest, restores
both databases into a throwaway PostgreSQL 17 and compares row counts with the manifest. Three
controls must each fail the comparison, otherwise the drill is not proof. It always removes its
server and its temporary folder.

The server is a container (Docker) or, with `--pg-bin`, a local cluster from the PostgreSQL 17
binaries. Both run the same stages. Nothing secret is an argument or is printed; secrets are typed
at hidden prompts. `--preflight` checks every assumption, prints one line per item, changes nothing.

Copy 1's bucket, endpoint and region are passed as arguments, from the operator's private records.
Keys must be classic X25519 (`age-keygen -pq=false`).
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
COPY_START: Final = b"COPY "
COPY_OPEN_END: Final = b" FROM stdin;\n"
COPY_END_LINE: Final = b"\\.\n"
DUMP_END_MARK: Final = b"-- PostgreSQL database dump complete"
DUMP_TAIL_BYTES: Final = 4096
# The image the live stack pins (shared-infra hetzner/control-plane/stack/compose.yml), by digest.
IMAGE: Final = (
    "docker.io/library/postgres:17-alpine"
    "@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24"
)
CONTAINER: Final = "pwb-restore-drill"
READY_LINE: Final = "ready to accept connections"
READY_TRIES: Final = 60
READY_WAIT_SECONDS: Final = 2.0
PG_MAJOR: Final = "17"
PG_TOOLS: Final = ("initdb", "pg_ctl", "postgres", "psql", "createdb")
# A unix socket path must stay under 104 bytes, so the socket folder is short and fixed under /tmp.
SOCKET_ROOT: Final = "/tmp"  # noqa: S108 -- short on purpose, see SOCKET_PATH_LIMIT
SOCKET_NAME: Final = ".s.PGSQL.5432"
SOCKET_PATH_LIMIT: Final = 104
SOCKET_RANDOM_CHARS: Final = 8  # tempfile.mkdtemp adds this many random characters
# The one local rule: unix socket only, and the socket folder is owner-only (0700).
LOCAL_HBA: Final = "local all all trust\n"
FREE_BYTES_NEEDED: Final = 1_000_000_000
MIN_PYTHON: Final = (3, 9)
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
LOCAL_TOOLS: Final = ("aws", "age")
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


def pg_env() -> dict[str, str]:
    """The environment for the PostgreSQL tools: no PG* setting of the user's can redirect them."""
    return {key: value for key, value in os.environ.items() if not key.startswith("PG")}


def socket_path_length(sock_dir: str) -> int:
    return len(os.path.join(sock_dir, SOCKET_NAME).encode())


def pg_version_ok(version_line: str, major: str = PG_MAJOR) -> bool:
    """True for a line such as 'postgres (PostgreSQL) 17.6 (Homebrew)' when major is 17."""
    pattern = r"postgres \(PostgreSQL\) " + re.escape(major) + r"\.\d+"
    return re.match(pattern, version_line.strip()) is not None


def local_conf_lines(sock_dir: str) -> str:
    """Settings appended to the throwaway cluster's config: a unix socket only, no TCP listener.

    Raises:
        Stop: the socket folder path holds a quote, which the config cannot carry.
    """
    if "'" in sock_dir:
        raise Stop("socket folder")
    return f"\nlisten_addresses = ''\nunix_socket_directories = '{sock_dir}'\nfsync = off\n"


class Server(Protocol):
    """The throwaway PostgreSQL 17. The stages call only these; the backend differs, not the stages.

    `psql` runs as the superuser against one database; `options` are psql's own flags only.
    """

    def start(self) -> None: ...

    def version(self) -> str: ...

    def psql(
        self, database: str, options: Sequence[str], *, stdin: Path | None = None
    ) -> Result: ...

    def createdb(self, database: str) -> Result: ...

    def stop(self) -> bool:
        """Stop and remove the server. True only when it is gone."""
        ...


class DockerServer:
    """The pinned PostgreSQL 17 image in a container with no network. The default backend."""

    def __init__(self, host: Host) -> None:
        self.host = host

    def _docker(self, *args: str, stdin: Path | None = None, merge: bool = False) -> Result:
        return self.host.run(["docker", *args], stdin=stdin, merge_stderr=merge)

    def start(self) -> None:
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
                return
            time.sleep(READY_WAIT_SECONDS)

    def version(self) -> str:
        shown = self.psql("postgres", ["-tAc", "show server_version"])
        words = shown.out.split() if shown.code == 0 else []
        return words[0] if words else ""

    def psql(self, database: str, options: Sequence[str], *, stdin: Path | None = None) -> Result:
        exec_flags = ["-i"] if stdin is not None else []
        return self._docker(
            "exec",
            *exec_flags,
            CONTAINER,
            "psql",
            "-U",
            "postgres",
            "-d",
            database,
            *options,
            stdin=stdin,
        )

    def createdb(self, database: str) -> Result:
        return self._docker("exec", CONTAINER, "createdb", "-U", "postgres", database)

    def stop(self) -> bool:
        self._docker("rm", "-f", "-v", CONTAINER)
        listed = self._docker("ps", "-aq", "--filter", f"name=^{CONTAINER}$")
        return listed.code == 0 and listed.out.strip() == ""


@dataclass
class LocalServer:
    """A throwaway cluster started from the binaries in `bin_dir` (--pg-bin).

    Its data folder is in the drill's temp folder; its socket folder is short and owner-only. It
    listens on the unix socket only, and its one pg_hba rule is `LOCAL_HBA`.
    """

    host: Host
    bin_dir: Path
    data: Path
    sock: Path
    log: Path
    started: bool = False

    def tool(self, name: str) -> str:
        return str(self.bin_dir / name)

    def start(self) -> None:
        if socket_path_length(str(self.sock)) >= SOCKET_PATH_LIMIT:
            raise Stop("socket path")
        self.data.mkdir(mode=0o700)
        init = self.host.run(
            [
                self.tool("initdb"),
                "-D",
                str(self.data),
                "-U",
                "postgres",
                "-A",
                "trust",
                "-E",
                "UTF8",
                "--no-sync",
            ],
            env=pg_env(),
        )
        if init.code != 0:
            raise Stop("server init")
        (self.data / "pg_hba.conf").write_text(LOCAL_HBA)
        with (self.data / "postgresql.conf").open("a") as conf:
            conf.write(local_conf_lines(str(self.sock)))
        self.started = True  # set before the start, so a stop after a failed start still stops it
        up = self.host.run(
            [
                self.tool("pg_ctl"),
                "-D",
                str(self.data),
                "-l",
                str(self.log),
                "-w",
                "-t",
                "60",
                "start",
            ],
            env=pg_env(),
        )
        if up.code != 0:
            raise Stop("server start")

    def version(self) -> str:
        shown = self.psql("postgres", ["-tAc", "show server_version"])
        words = shown.out.split() if shown.code == 0 else []
        return words[0] if words else ""

    def psql(self, database: str, options: Sequence[str], *, stdin: Path | None = None) -> Result:
        return self.host.run(
            [
                self.tool("psql"),
                "-h",
                str(self.sock),
                "-U",
                "postgres",
                "-d",
                database,
                *options,
            ],
            env=pg_env(),
            stdin=stdin,
        )

    def createdb(self, database: str) -> Result:
        return self.host.run(
            [self.tool("createdb"), "-h", str(self.sock), "-U", "postgres", database],
            env=pg_env(),
        )

    def stop(self) -> bool:
        server_ok = True
        if self.started:
            down = self.host.run(
                [self.tool("pg_ctl"), "-D", str(self.data), "-m", "immediate", "-w", "stop"],
                env=pg_env(),
            )
            if down.code != 0:
                status = self.host.run(
                    [self.tool("pg_ctl"), "-D", str(self.data), "status"], env=pg_env()
                )
                server_ok = status.code == 3  # 3: no server is running
        try:
            shutil.rmtree(self.sock)
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return server_ok and not self.sock.exists()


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

    `run` returns True only on a full pass. The server is a `DockerServer` unless one is given.
    """

    def __init__(
        self,
        host: Host,
        settings: Settings,
        work: Path,
        say: Callable[[str], None],
        server: Server | None = None,
        pg_major: str = PG_MAJOR,
    ) -> None:
        self.host = host
        self.settings = settings
        self.work = work
        self.say = say
        self.server: Server = server if server is not None else DockerServer(host)
        self.pg_major = pg_major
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

    def _psql_counts(self, database: str) -> dict[str, int]:
        result = self.server.psql(database, ["-X", "-q", "-tA", "-c", COUNT_SQL])
        if result.code != 0:
            raise Stop("count query")
        return parse_counts(result.out)

    def _load(self, database: str, dump: Path) -> bool:
        created = self.server.createdb(database)
        if created.code != 0:
            raise Stop(f"create {database}")
        loaded = self.server.psql(database, ["-X", "-q", "-v", "ON_ERROR_STOP=1"], stdin=dump)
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
            if not _ends_as_pg_dump(sql):
                raise Stop(f"{database} dump incomplete")
            plain[database] = sql
        return plain

    def start_server(self) -> None:
        self.server.start()
        first = self.server.version()
        if not first.startswith(f"{self.pg_major}."):
            raise Stop("server version")
        self.say(f"server: {first}")

    def create_roles(self, plain: Mapping[str, Path]) -> None:
        """Create, without login or password, each role the dumps name in a policy.

        The names come from the dumps, not from a list here. A role that already exists is an error:
        the server is new for each drill, so it holds none yet.
        """
        names: set[str] = set()
        for path in plain.values():
            names |= roles_named(path.read_text(encoding="utf-8", errors="strict"))
        for name in sorted(names):
            made = self.server.psql(
                "postgres",
                [
                    "-X",
                    "-q",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    f'CREATE ROLE "{name}" NOLOGIN NOINHERIT',
                ],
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
                # A cut dump may not load cleanly; the comparison below is what must fail.
                if not self._load(database, dump):
                    self.say(f"{CONTROL_NAMES[key]}: load FAIL (the comparison decides)")
            else:
                created = self.server.createdb(database)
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


def _ends_as_pg_dump(path: Path) -> bool:
    """A plain pg_dump ends with its completion line; the backup program writes it unchanged."""
    size = path.stat().st_size
    with path.open("rb") as handle:
        handle.seek(max(0, size - DUMP_TAIL_BYTES))
        return DUMP_END_MARK in handle.read()


def _truncated(source: Path) -> Path:
    """A copy of a plain dump cut just before its last data row, so that one row is lost.

    pg_dump writes each table's rows as a COPY block: `COPY ... FROM stdin;`, the rows, then a line
    `\\.`. The last data row in the file belongs to the last non-empty block, so cutting before it
    drops that row and everything after it. Stops when no block holds a row: such a dump cannot
    show that the comparison notices a loss.
    """
    target = source.with_name(source.stem + "-cut.sql")
    last_row_at: int | None = None
    in_copy = False
    offset = 0
    with source.open("rb") as handle:
        for line in handle:
            if in_copy:
                if line == COPY_END_LINE:
                    in_copy = False
                else:
                    last_row_at = offset
            elif line.startswith(COPY_START) and line.endswith(COPY_OPEN_END):
                in_copy = True
            offset += len(line)
        if last_row_at is None:
            raise Stop("portal dump has no rows to cut")
        handle.seek(0)
        remaining = last_row_at
        with target.open("wb") as sink:
            while remaining > 0:
                chunk = handle.read(min(1 << 20, remaining))
                if not chunk:
                    break
                sink.write(chunk)
                remaining -= len(chunk)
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


def _probe(argv: Sequence[str]) -> tuple[int, str]:
    """Runs one program for the preflight. A program that does not exist is code 127. The output is
    returned to the caller and never printed."""
    try:
        done = subprocess.run(  # noqa: S603 -- argv is a list, no shell
            list(argv), capture_output=True, check=False
        )
    except OSError:
        return 127, ""
    return done.returncode, done.stdout.decode(errors="replace")


def _free_bytes(path: str) -> int:
    return shutil.disk_usage(path).free


def _readable_file(path: str) -> bool:
    key = Path(path)
    return os.access(key, os.R_OK) and key.is_file()


def preflight_checks(
    args: argparse.Namespace,
    *,
    which: Callable[[str], str | None] = shutil.which,
    probe: Callable[[Sequence[str]], tuple[int, str]] = _probe,
    user: Callable[[], str] = getpass.getuser,
    free_bytes: Callable[[str], int] = _free_bytes,
    python: tuple[int, ...] = tuple(sys.version_info[:3]),
    pg_major: str = PG_MAJOR,
) -> list[str]:
    """One line per item: `ok <item>: <detail>` or `MISSING <item>: <the fix>`. Changes nothing.

    No item raises: a check that hits an OSError becomes that item's MISSING line.
    """
    lines: list[str] = []

    def ok(item: str, detail: str) -> None:
        lines.append(f"ok {item}: {detail}")

    def missing(item: str, fix: str) -> None:
        lines.append(f"MISSING {item}: {fix}")

    def guarded(item: str, check: Callable[[], None]) -> None:
        try:
            check()
        except OSError as exc:
            missing(
                item,
                f"could not be checked ({type(exc).__name__}): make it readable by this "
                "account, then run again",
            )

    def check_python() -> None:
        version = ".".join(str(part) for part in python)
        if tuple(python[:2]) >= MIN_PYTHON:
            ok("python", version)
        else:
            missing(
                "python",
                f"{version} is older than 3.9; "
                "run the drill with python3 -I from a newer Python: brew install python@3.12",
            )

    def check_account() -> None:
        if args.expect_account is None:
            return
        name = user()
        if name == args.expect_account:
            ok("account", f"running as {args.expect_account}")
        else:
            missing(
                "account",
                f"this run is in account {name}, not {args.expect_account}: sign in to macOS "
                f"as {args.expect_account} and run the command there",
            )

    def check_login_key() -> None:
        if args.login_key is None:
            return
        if _readable_file(args.login_key):
            ok("login key", "file present and readable")
        else:
            missing(
                "login key",
                "no readable file at the --login-key path: copy the key there from its "
                "password manager",
            )

    def check_postgres() -> None:
        if args.pg_bin:
            bin_dir = Path(args.pg_bin)
            absent = [tool for tool in PG_TOOLS if not (bin_dir / tool).is_file()]
            if absent:
                missing(
                    "PostgreSQL",
                    f"not in the --pg-bin folder: {', '.join(absent)}; "
                    f"run: brew install postgresql@{pg_major}",
                )
                return
            code, out = probe([str(bin_dir / "postgres"), "--version"])
            if code == 0 and pg_version_ok(out, pg_major):
                ok("PostgreSQL", f"major {pg_major} binaries in the --pg-bin folder")
            else:
                missing(
                    "PostgreSQL",
                    f"the --pg-bin folder is not PostgreSQL {pg_major}; "
                    f"run: brew install postgresql@{pg_major}",
                )
        else:
            code, _ = probe(["docker", "info"])
            if code == 0:
                ok("docker", "docker info works")
            else:
                missing(
                    "docker",
                    "docker info fails from this account; use --pg-bin instead: "
                    f"brew install postgresql@{pg_major}",
                )

    def check_tools() -> None:
        for tool, fix in (("age", "brew install age"), ("aws", "brew install awscli")):
            if which(tool) is not None and probe([tool, "--version"])[0] == 0:
                ok(tool, "runs")
            else:
                missing(tool, f"not runnable from this account; run: {fix}")

    def check_disk() -> None:
        free = free_bytes(tempfile.gettempdir())
        if free > FREE_BYTES_NEEDED:
            ok("temp folder space", f"{free // 1_000_000_000} GB free")
        else:
            missing(
                "temp folder space",
                f"{free // 1_000_000} MB free, need 1 GB: empty the Trash, then run again",
            )

    def check_socket() -> None:
        sample = os.path.join(SOCKET_ROOT, "pwbs-" + "x" * SOCKET_RANDOM_CHARS)
        length = socket_path_length(sample)
        if length < SOCKET_PATH_LIMIT:
            ok("socket path", f"{length} bytes, under {SOCKET_PATH_LIMIT}")
        else:
            missing(
                "socket path",
                f"{length} bytes, not under {SOCKET_PATH_LIMIT}: tell the lead",
            )

    guarded("python", check_python)
    guarded("account", check_account)
    guarded("login key", check_login_key)
    guarded("PostgreSQL", check_postgres)
    guarded("tools", check_tools)
    guarded("temp folder space", check_disk)
    guarded("socket path", check_socket)
    return lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n", 1)[0] if __doc__ else "",
    )
    parser.add_argument("--bucket", help="copy 1 bucket name, from the card")
    parser.add_argument("--endpoint", help="copy 1 endpoint URL, from the card")
    parser.add_argument("--region", help="copy 1 region, from the card")
    parser.add_argument(
        "--pg-bin",
        help="folder with the PostgreSQL 17 binaries (initdb, pg_ctl, postgres, psql, createdb); "
        "without it the drill uses Docker",
    )
    parser.add_argument("--login-key", help="path of the login key, checked by --preflight")
    parser.add_argument("--expect-account", help="the macOS account the run must be in")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="check every assumption, print one line each, change nothing and stop",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    host: Host | None = None,
    ask: Callable[[str], str] = getpass.getpass,
    say: Callable[[str], None] = print,
    tools_present: Callable[[str], bool] = lambda name: shutil.which(name) is not None,
    pg_major: str = PG_MAJOR,
) -> int:
    """`pg_major` is for the tests only: the command line has no way to set it, so a real drill
    passes only against PostgreSQL 17."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.preflight:
        lines = preflight_checks(args, pg_major=pg_major)
        for line in lines:
            say(line)
        return 0 if all(line.startswith("ok ") for line in lines) else 1
    if not (args.bucket and args.region and args.endpoint):
        parser.error("--bucket, --endpoint and --region are required")
    for tool in LOCAL_TOOLS if args.pg_bin else REQUIRED_TOOLS:
        if not tools_present(tool):
            say(f"stopped at: tool {tool} is missing")
            say("drill result: FAIL")
            return 1
    settings = prompt_settings(args, ask)
    work = Path(tempfile.mkdtemp(prefix="pwb-restore-drill."))
    os.chmod(work, 0o700)
    host = host or RealHost()
    server: Server
    if args.pg_bin:
        sock = Path(tempfile.mkdtemp(prefix="pwbs-", dir=SOCKET_ROOT))
        server = LocalServer(host, Path(args.pg_bin), work / "pgdata", sock, work / "postgres.log")
    else:
        server = DockerServer(host)
    # A termination or a closed window becomes a Stop, so the drill cleans up instead of dying.
    previous_term = signal.getsignal(signal.SIGTERM)
    previous_hup = signal.getsignal(signal.SIGHUP)
    signal.signal(signal.SIGTERM, _stop_on_signal)
    signal.signal(signal.SIGHUP, _stop_on_signal)
    passed = False
    try:
        passed = Drill(host, settings, work, say, server=server, pg_major=pg_major).run()
    except Stop as stop:
        say(f"stopped at: {stop}")
    except KeyboardInterrupt:
        say("stopped at: interrupted")
    except Exception:  # noqa: BLE001 - the cause is not printed: it can quote a row or a path
        say("stopped at: internal error")
    finally:
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(number, signal.SIG_IGN)  # clean-up runs to the end, whatever arrives
        cleaned = clean_up(server, work, say)
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGHUP, previous_hup)
    passed = passed and cleaned
    say(f"drill result: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


def _stop_on_signal(_signum: int, _frame: FrameType | None) -> None:
    raise Stop("signal received")


def clean_up(server: Server, work: Path, say: Callable[[str], None]) -> bool:
    """Stop and remove the server, then remove the temp folder, whatever the stop does. The server
    is confirmed gone by its own check, not by an exit code alone. Says `clean up done` only when
    the server is gone and the folder is removed; a stop that raises is a failed stop."""
    server_gone = False
    try:
        server_gone = server.stop()
    except Exception:  # noqa: BLE001 - a stop that raises is a stop that failed; the cause is not printed
        server_gone = False
    finally:
        shutil.rmtree(work, ignore_errors=True)
    done = server_gone and not work.exists()
    say("clean up done" if done else "clean up: FAIL")
    return done


if __name__ == "__main__":
    sys.exit(main())

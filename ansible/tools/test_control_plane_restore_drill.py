# ruff: noqa: TRY003, DOC501
"""Tests for control_plane_restore_drill.py.

Two kinds. The stand-in tests fake aws, age and docker, and write real dump files, a real manifest
and
a real archive, so the drill's digest, archive, decompression and comparison run on real bytes. The
real-Docker tests run the same drill against the pinned PostgreSQL 17 image, with a made-up portal
database whose row-level policy names a role (the fault a bare server hits). They are skipped when
Docker is not running. Only `aws` and `age` are stood in, even there.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

import control_plane_restore_drill as drill

LOCAL_PROGRAMS: Final = frozenset({"initdb", "pg_ctl", "postgres", "psql", "createdb", "pg_dump"})
PG_BIN_ENV: Final = "PWB_TEST_PG_BIN"
PG_MAJOR_ENV: Final = "PWB_TEST_PG_MAJOR"
STAMP: Final = "20261219T024000Z"
OLDER: Final = "20261218T024000Z"
SECRET_KEY_ID: Final = "KEYID-SECRET-TEST"  # noqa: S105 -- test fixture
SECRET_VALUE: Final = "secret-value-for-test"  # noqa: S105 -- test fixture
IDENTITY: Final = "AGE-SECRET-KEY-1TESTONLYNOTREAL"
READY: Final = "database system is ready to accept connections\n" * 2
COMPLETE_HEAD: Final = b"SET statement_timeout = 0;\n"
COMPLETE_TAIL: Final = b"\n--\n-- PostgreSQL database dump complete\n--\n\n"


def make_archive(
    root: Path,
    portal_gz: bytes,
    zitadel_gz: bytes,
    tables: Mapping[str, Mapping[str, int]],
    *,
    extra_file: bool = False,
) -> Path:
    """Write a plain archive of the stamp folder: the two dumps and their manifest."""
    folder = root / "src" / STAMP
    folder.mkdir(parents=True)
    (folder / "portal.sql.gz").write_bytes(portal_gz)
    (folder / "zitadel.sql.gz").write_bytes(zitadel_gz)
    manifest = {
        "version": 1,
        "databases": {
            "portal": {
                "file": "portal.sql.gz",
                "sha256": hashlib.sha256(portal_gz).hexdigest(),
                "tables": dict(tables["portal"]),
            },
            "zitadel": {
                "file": "zitadel.sql.gz",
                "sha256": hashlib.sha256(zitadel_gz).hexdigest(),
                "tables": dict(tables["zitadel"]),
            },
        },
    }
    (folder / "manifest.json").write_text(json.dumps(manifest))
    if extra_file:
        (folder / "evil.txt").write_text("unexpected")
    archive = root / "plain.tar"
    with tarfile.open(archive, "w") as tar:
        for name in sorted(p.name for p in folder.iterdir()):
            tar.add(folder / name, arcname=f"{STAMP}/{name}")
    return archive


class StandIn:
    """Answers aws and age for the drill, and docker with canned answers, recording every call."""

    def __init__(
        self,
        root: Path,
        *,
        counts: Mapping[str, str],
        extra_in_archive: bool = False,
        plain_tar: Path | None = None,
        fail_on: Callable[[Sequence[str]], bool] | None = None,
    ) -> None:
        self.calls: list[list[str]] = []
        self.fail_on = fail_on
        self.counts = dict(counts)
        self.blob = b"not-really-age-but-fixed-bytes" * 10
        if plain_tar is None:
            portal = gzip.compress(
                COMPLETE_HEAD
                + b"CREATE TABLE a (id int);\nCOPY public.a (id) FROM stdin;\n1\n2\n\\.\n"
                + COMPLETE_TAIL
            )
            zitadel = gzip.compress(
                COMPLETE_HEAD
                + b"CREATE TABLE z (id int);\nCOPY public.z (id) FROM stdin;\n1\n2\n3\n\\.\n"
                + COMPLETE_TAIL
            )
            plain_tar = make_archive(
                root,
                portal,
                zitadel,
                {"portal": {"public.a": 2}, "zitadel": {"public.z": 3}},
                extra_file=extra_in_archive,
            )
        self.plain_tar = plain_tar

    def digest(self) -> str:
        return hashlib.sha256(self.blob).hexdigest()

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: Path | None = None,
        stdout: Path | None = None,
        merge_stderr: bool = False,
    ) -> drill.Result:
        self.calls.append(list(argv))
        if argv[0] not in ("aws", "age") and self.fail_on is not None and self.fail_on(argv):
            return drill.Result(1, "")
        if Path(argv[0]).name in LOCAL_PROGRAMS:
            return self._local(argv)
        if argv[0] == "aws":
            if "list-objects-v2" in argv:
                return drill.Result(
                    0,
                    f"state/ops1-control-plane/generations/{OLDER}/control-plane.tar.age "
                    f"state/ops1-control-plane/generations/{STAMP}/control-plane.tar.age",
                )
            Path(argv[-1]).write_bytes(self.blob)
            return drill.Result(0, "{}")
        if argv[0] == "age":
            shutil.copyfile(self.plain_tar, Path(argv[argv.index("-o") + 1]))
            return drill.Result(0, "")
        return self._docker(argv, merge_stderr)

    def _local(self, argv: Sequence[str]) -> drill.Result:
        """The local PostgreSQL programs, with canned answers, as the container's are."""
        if Path(argv[0]).name != "psql":
            return drill.Result(0, "")
        if "server_version" in " ".join(argv):
            return drill.Result(0, "17.5\n")
        if "-c" in argv and "-d" in argv:
            return drill.Result(0, self.counts.get(argv[argv.index("-d") + 1], ""))
        return drill.Result(0, "")

    def _docker(self, argv: Sequence[str], merge_stderr: bool) -> drill.Result:
        verb = argv[1]
        if verb in ("rm", "run", "ps"):
            return drill.Result(0, "")
        if verb == "logs":
            return drill.Result(0, READY if merge_stderr else "")
        if "createdb" in argv:
            return drill.Result(0, "")
        if "server_version" in " ".join(argv):
            return drill.Result(0, "17.5\n")
        if "-c" in argv and "-d" in argv:
            return drill.Result(0, self.counts.get(argv[argv.index("-d") + 1], ""))
        return drill.Result(0, "")


GOOD_COUNTS: Final = {
    "portal": "public.a|2\n",
    "zitadel": "public.z|3\n",
    "control_wrong": "public.z|3\n",
    "control_trunc": "public.a|1\n",
    "control_empty": "",
}


class StandInTests(unittest.TestCase):
    def setUp(self) -> None:
        self._root = tempfile.TemporaryDirectory()
        self.root = Path(self._root.name)

    def tearDown(self) -> None:
        self._root.cleanup()

    def run_main(self, host: StandIn, *, expected: str | None = None) -> tuple[int, list[str]]:
        said: list[str] = []
        answers = iter([SECRET_KEY_ID, SECRET_VALUE, IDENTITY, expected or host.digest()])
        code = drill.main(
            ["--bucket", "bucket-x", "--endpoint", "endpoint-x", "--region", "region-x"],
            host=host,
            ask=lambda _prompt: next(answers),
            say=said.append,
            tools_present=lambda _name: True,
        )
        return code, said

    def test_full_pass_prints_result_lines_and_cleans_up(self) -> None:
        code, said = self.run_main(StandIn(self.root, counts=GOOD_COUNTS))
        self.assertEqual(code, 0)
        for line in (
            "newest object: " + STAMP,
            "digest: PASS",
            "server: 17.5",
            "load portal: PASS",
            "compare: exit 0",
            "control A wrong file: exit 1 (must be 1)",
            "control B truncated file: exit 1 (must be 1)",
            "control C empty database: exit 1 (must be 1)",
            "clean up done",
        ):
            self.assertIn(line, said)
        self.assertEqual(said[-1], "drill result: PASS")

    def test_wrong_digest_stops_before_restore(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        code, said = self.run_main(host, expected="0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("digest: FAIL", said)
        self.assertIn("stopped at: digest", said)
        self.assertFalse(any(c[0] == "age" for c in host.calls))
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_a_control_that_still_matches_fails_the_drill(self) -> None:
        code, said = self.run_main(
            StandIn(self.root, counts=dict(GOOD_COUNTS, control_empty="public.a|2\n"))
        )
        self.assertEqual(code, 1)
        self.assertIn("control C empty database: exit 0 (must be 1)", said)
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_extra_file_in_archive_stops_at_layout(self) -> None:
        code, said = self.run_main(StandIn(self.root, counts=GOOD_COUNTS, extra_in_archive=True))
        self.assertEqual(code, 1)
        self.assertIn("stopped at: archive layout", said)

    def test_secrets_are_never_printed(self) -> None:
        _code, said = self.run_main(StandIn(self.root, counts=GOOD_COUNTS))
        text = "\n".join(said)
        for secret in (SECRET_KEY_ID, SECRET_VALUE, IDENTITY):
            self.assertNotIn(secret, text)

    def test_bad_expected_digest_format_is_refused_before_download(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        settings = drill.Settings("b", "e", "r", "id", "s", IDENTITY, "not-a-digest")
        with self.assertRaises(drill.Stop) as ctx:
            drill.Drill(host, settings, self.root, lambda _line: None).fetch_and_check(self.root)
        self.assertIn("not a sha256", str(ctx.exception))
        self.assertFalse(any(c[0] == "aws" and "get-object" in c for c in host.calls))


class FunctionTests(unittest.TestCase):
    def test_roles_are_read_from_policy_clauses(self) -> None:
        sql = (
            'CREATE POLICY "tenant_isolation" ON "portal"."tenant_register" AS PERMISSIVE FOR ALL '
            'TO "portal_tenant" USING ("tenant_id" = public.bound_tenant()) '
            'WITH CHECK ("tenant_id" = public.bound_tenant());\n'
            'CREATE POLICY "read" ON "portal"."x" AS PERMISSIVE FOR SELECT '
            'TO "portal_controller", portal_prospect USING (true);\n'
            "CREATE POLICY bare_name ON portal.y AS PERMISSIVE FOR SELECT "
            "TO portal_documents_reader USING (true);\n"
            'CREATE POLICY "open" ON "portal"."z" AS PERMISSIVE FOR SELECT '
            "TO PUBLIC USING (true);\n"
            'CREATE POLICY "mixed" ON "portal"."w" AS PERMISSIVE FOR SELECT '
            "TO Portal_Mixed USING (true);\n"
        )
        self.assertEqual(
            drill.roles_named(sql),
            {
                "portal_tenant",
                "portal_controller",
                "portal_prospect",
                "portal_documents_reader",
                "portal_mixed",
            },
        )

    def test_a_role_name_that_is_not_an_identifier_is_refused(self) -> None:
        with self.assertRaises(drill.Stop):
            drill.roles_named(
                'CREATE POLICY "p" ON t AS PERMISSIVE FOR ALL TO "bad-name" USING (true);'
            )

    def test_newest_key_takes_the_latest_stamp(self) -> None:
        listing = (
            f"state/ops1-control-plane/generations/{OLDER}/control-plane.tar.age "
            f"state/ops1-control-plane/generations/{STAMP}/control-plane.tar.age"
        )
        self.assertTrue(drill.newest_key(listing).endswith(f"{STAMP}/control-plane.tar.age"))

    def test_newest_key_with_no_object_stops(self) -> None:
        with self.assertRaises(drill.Stop):
            drill.newest_key("")

    def test_compare_refuses_two_empty_sides(self) -> None:
        with self.assertRaises(drill.Stop):
            drill.compare("portal", {}, {})

    def test_compare_passes_equal_counts_and_fails_a_row_difference(self) -> None:
        drill.compare("portal", {"public.a": 2}, {"public.a": 2})
        with self.assertRaises(drill.Stop):
            drill.compare("portal", {"public.a": 2}, {"public.a": 1})

    def test_truncated_loses_exactly_one_row_on_a_dump_shaped_like_pg_dump(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        source = root / "portal.sql"
        source.write_bytes(shaped_dump())
        cut = drill._truncated(source)
        self.assertEqual(data_rows(cut.read_bytes()), data_rows(source.read_bytes()) - 1)

    def test_truncated_with_no_rows_stops(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        source = root / "portal.sql"
        source.write_bytes(
            COMPLETE_HEAD
            + b"CREATE TABLE a (id int);\nCOPY public.a (id) FROM stdin;\n\\.\n"
            + COMPLETE_TAIL
        )
        with self.assertRaisesRegex(drill.Stop, "no rows to cut"):
            drill._truncated(source)

    def test_a_dump_without_its_completion_line_is_refused(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        folder = root / STAMP
        folder.mkdir()
        complete = shaped_dump()
        cut_short = complete[: complete.rindex(b"-- PostgreSQL")]
        zitadel = gzip.compress(complete)
        portal = gzip.compress(cut_short)
        (folder / "portal.sql.gz").write_bytes(portal)
        (folder / "zitadel.sql.gz").write_bytes(zitadel)
        manifest = {
            "version": 1,
            "databases": {
                "portal": {"file": "portal.sql.gz", "sha256": hashlib.sha256(portal).hexdigest()},
                "zitadel": {
                    "file": "zitadel.sql.gz",
                    "sha256": hashlib.sha256(zitadel).hexdigest(),
                },
            },
        }
        (folder / "manifest.json").write_text(json.dumps(manifest))
        host = StandIn(root, counts=GOOD_COUNTS)
        settings = drill.Settings("b", "e", "r", "id", "s", IDENTITY, "0" * 64)
        work = drill.Drill(host, settings, root, lambda _line: None)
        work.stamp = STAMP
        with self.assertRaisesRegex(drill.Stop, "portal dump incomplete"):
            work.check_dumps(root)


def data_rows(dump: bytes) -> int:
    """Rows of the COPY blocks in a plain dump."""
    rows = 0
    in_copy = False
    for line in dump.splitlines(keepends=True):
        if in_copy:
            if line == b"\\.\n":
                in_copy = False
            else:
                rows += 1
        elif line.startswith(b"COPY ") and line.endswith(b" FROM stdin;\n"):
            in_copy = True
    return rows


def shaped_dump() -> bytes:
    """A made-up dump shaped like pg_dump's: a few tables with rows, then a longer tail."""
    parts = [COMPLETE_HEAD]
    for table in ("a", "b", "c"):
        parts.append(f"CREATE TABLE public.{table} (id integer);\n".encode())
        parts.append(f"COPY public.{table} (id) FROM stdin;\n1\n2\n\\.\n\n".encode())
    for index in range(200):
        parts.append(f"CREATE INDEX idx_made_up_{index} ON public.a USING btree (id);\n".encode())
    parts.append(COMPLETE_TAIL)
    return b"".join(parts)


# ---- real Docker: the pinned PostgreSQL 17 image, a made-up portal, real pg_dump output ----


def _docker_up() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0  # noqa: S607 -- test fixture


class Hybrid:
    """The drill's host: real docker, and aws and age stood in with a fixed archive."""

    def __init__(
        self,
        stand_in: StandIn,
        real: drill.RealHost,
        hook: Callable[[Sequence[str]], drill.Result | None] | None = None,
    ) -> None:
        self.stand_in = stand_in
        self.real = real
        self.hook = hook

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: Path | None = None,
        stdout: Path | None = None,
        merge_stderr: bool = False,
    ) -> drill.Result:
        if self.hook is not None:
            early = self.hook(argv)
            if early is not None:
                return early
        if argv[0] in ("aws", "age"):
            return self.stand_in.run(argv, env=env, stdin=stdin, stdout=stdout)
        return self.real.run(argv, env=env, stdin=stdin, stdout=stdout, merge_stderr=merge_stderr)


@unittest.skipUnless(_docker_up(), "Docker is not running")
class RealDockerTests(unittest.TestCase):
    SOURCE: Final = "pwb-restore-drill-test-source"

    def setUp(self) -> None:
        self._root = tempfile.TemporaryDirectory()
        self.root = Path(self._root.name)
        self.real = drill.RealHost()
        subprocess.run(["docker", "rm", "-f", "-v", self.SOURCE], capture_output=True, check=False)  # noqa: S603, S607 -- test fixture
        self.portal_gz, self.zitadel_gz, self.tables = self.build_source()

    def tearDown(self) -> None:
        subprocess.run(["docker", "rm", "-f", "-v", self.SOURCE], capture_output=True, check=False)  # noqa: S603, S607 -- test fixture
        subprocess.run(  # noqa: S603 -- test fixture
            ["docker", "rm", "-f", "-v", drill.CONTAINER],  # noqa: S607 -- test fixture
            capture_output=True,
            check=False,
        )
        self._root.cleanup()

    def sql(self, container: str, database: str, statement: str) -> str:
        out = subprocess.run(  # noqa: S603 -- test fixture
            [  # noqa: S607 -- test fixture
                "docker",
                "exec",
                container,
                "psql",
                "-X",
                "-q",
                "-tA",
                "-U",
                "postgres",
                "-d",
                database,
                "-c",
                statement,
            ],
            capture_output=True,
            check=True,
        )
        return out.stdout.decode()

    def build_source(self) -> tuple[bytes, bytes, dict[str, dict[str, int]]]:
        """A made-up portal with one row-level policy for a role, and a made-up sign-in database."""
        subprocess.run(  # noqa: S603 -- test fixture
            [  # noqa: S607 -- test fixture
                "docker",
                "run",
                "-d",
                "--name",
                self.SOURCE,
                "--network",
                "none",
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                drill.IMAGE,
            ],
            check=True,
            capture_output=True,
        )
        for _ in range(60):
            if (
                subprocess.run(  # noqa: S603 -- test fixture
                    [  # noqa: S607 -- test fixture
                        "docker",
                        "exec",
                        self.SOURCE,
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                    ],
                    capture_output=True,
                    check=False,
                ).returncode
                == 0
            ):
                break
            time.sleep(1)
        self.sql(self.SOURCE, "postgres", 'CREATE ROLE "portal_tenant" NOLOGIN')
        self.sql(self.SOURCE, "postgres", "CREATE DATABASE portal")
        self.sql(
            self.SOURCE,
            "portal",
            "CREATE SCHEMA portal; CREATE TABLE portal.tenant_register "
            "(tenant_id text PRIMARY KEY); ALTER TABLE portal.tenant_register "
            "ENABLE ROW LEVEL SECURITY; "
            'CREATE POLICY tenant_isolation ON portal.tenant_register FOR ALL TO "portal_tenant" '
            "USING (tenant_id = 'made-up-1'); "
            "INSERT INTO portal.tenant_register VALUES ('made-up-1'),"
            "('made-up-2');",
        )
        self.sql(self.SOURCE, "postgres", "CREATE DATABASE zitadel")
        self.sql(
            self.SOURCE,
            "zitadel",
            "CREATE TABLE users (id int); INSERT INTO users VALUES (1),(2),(3);",
        )
        portal = self.dump(self.SOURCE, "portal")
        zitadel = self.dump(self.SOURCE, "zitadel")
        tables = {
            "portal": self.counts(self.SOURCE, "portal"),
            "zitadel": self.counts(self.SOURCE, "zitadel"),
        }
        return portal, zitadel, tables

    def dump(self, container: str, database: str) -> bytes:
        out = subprocess.run(  # noqa: S603 -- test fixture
            [  # noqa: S607 -- test fixture
                "docker",
                "exec",
                container,
                "pg_dump",
                "-U",
                "postgres",
                "-d",
                database,
                "--no-owner",
                "--no-acl",
            ],
            capture_output=True,
            check=True,
        )
        return gzip.compress(out.stdout)

    def counts(self, container: str, database: str) -> dict[str, int]:
        return drill.parse_counts(self.sql(container, database, drill.COUNT_SQL))

    def hybrid(self, hook: Callable[[Sequence[str]], drill.Result | None] | None = None) -> Hybrid:
        archive_root = self.root / "archive"
        archive_root.mkdir()
        plain = make_archive(archive_root, self.portal_gz, self.zitadel_gz, self.tables)
        return Hybrid(StandIn(archive_root, counts={}, plain_tar=plain), self.real, hook)

    def run_drill(self, host: Hybrid) -> tuple[int, list[str]]:
        said: list[str] = []
        digest = hashlib.sha256(host.stand_in.blob).hexdigest()
        answers = iter([SECRET_KEY_ID, SECRET_VALUE, IDENTITY, digest])
        code = drill.main(
            ["--bucket", "b", "--endpoint", "e", "--region", "r"],
            host=host,
            ask=lambda _p: next(answers),
            say=said.append,
            tools_present=lambda _n: True,
        )
        return code, said

    def container_listed(self) -> str:
        return subprocess.run(  # noqa: S603 -- test fixture
            ["docker", "ps", "-aq", "--filter", f"name=^{drill.CONTAINER}$"],  # noqa: S607 -- test fixture
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()

    def test_policy_dump_loads_on_a_bare_server_and_passes(self) -> None:
        code, said = self.run_drill(self.hybrid())
        self.assertIn("load portal: PASS", said, said)
        self.assertIn("portal: PASS 1 tables, 2 rows, equal to manifest", said, said)
        self.assertIn("control A wrong file: exit 1 (must be 1)", said, said)
        self.assertIn("control B truncated file: exit 1 (must be 1)", said, said)
        self.assertIn("control C empty database: exit 1 (must be 1)", said, said)
        self.assertEqual(said[-1], "drill result: PASS", said)
        self.assertEqual(code, 0)
        self.assertEqual(self.container_listed(), "")

    def test_sigterm_mid_run_leaves_no_container_and_no_decrypted_folder(self) -> None:
        fired: list[bool] = []

        def hook(argv: Sequence[str]) -> drill.Result | None:
            if "logs" in argv and not fired:
                fired.append(True)
                os.kill(os.getpid(), signal.SIGTERM)
            return None

        code, said = self.run_drill(self.hybrid(hook))
        self.assertEqual(code, 1, said)
        self.assertIn("stopped at: signal received", said)
        self.assertIn("clean up done", said)
        self.assertEqual(said[-1], "drill result: FAIL")
        self.assertEqual(self.container_listed(), "")
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    def test_second_interrupt_during_clean_up_does_not_stop_it(self) -> None:
        def hook(argv: Sequence[str]) -> drill.Result | None:
            if argv[:2] == ["docker", "rm"]:
                os.kill(os.getpid(), signal.SIGINT)
            return None

        try:
            code, said = self.run_drill(self.hybrid(hook))
        except KeyboardInterrupt:
            self.fail("a second interrupt during clean-up stopped the drill before it cleaned up")
        self.assertIn("clean up done", said, said)
        self.assertEqual(said[-1], "drill result: PASS", said)
        self.assertEqual(code, 0)
        self.assertEqual(self.container_listed(), "")

    def test_a_failed_container_removal_is_never_reported_as_clean(self) -> None:
        def hook(argv: Sequence[str]) -> drill.Result | None:
            if argv[:2] == ["docker", "ps"]:
                return drill.Result(0, "leftover-container-id\n")  # the container is still listed
            return None

        code, said = self.run_drill(self.hybrid(hook))
        self.assertEqual(code, 1)
        self.assertNotIn("clean up done", said)
        self.assertIn("clean up: FAIL", said)
        self.assertEqual(said[-1], "drill result: FAIL")


class RoleTests(unittest.TestCase):
    def test_a_real_policy_line_names_its_role(self) -> None:
        line = (
            'CREATE POLICY "tenant_isolation" ON "portal"."health_reading" AS PERMISSIVE FOR ALL '
            'TO "portal_tenant" '
            'USING ("portal"."health_reading"."tenant_id" = public.bound_tenant());'
        )
        self.assertEqual(drill.roles_named(line), {"portal_tenant"})


POLICY_DUMP: Final = (
    b'CREATE POLICY tenant_isolation ON portal.tenant_register FOR ALL TO "portal_tenant" '
    b"USING (tenant_id = 'made-up-1');\n"
)


def _policy_archive(root: Path) -> Path:
    """An archive whose portal dump has a row-level policy naming a role."""
    return make_archive(
        root,
        gzip.compress(
            POLICY_DUMP
            + b"COPY portal.tenant_register (tenant_id) FROM stdin;\nmade-up-1\n\\.\n"
            + COMPLETE_TAIL
        ),
        gzip.compress(b"CREATE TABLE z (id int);\n" + COMPLETE_TAIL),
        {"portal": {"public.a": 2}, "zitadel": {"public.z": 3}},
    )


def _is_create_role(argv: Sequence[str]) -> bool:
    return any("CREATE ROLE" in part for part in argv)


def _is_load(argv: Sequence[str]) -> bool:
    return "ON_ERROR_STOP=1" in argv and not _is_create_role(argv)


class LocalBackendTests(unittest.TestCase):
    """--pg-bin: the same stages on a local cluster, with aws, age and the programs stood in."""

    def setUp(self) -> None:
        self._root = tempfile.TemporaryDirectory()
        self.root = Path(self._root.name)

    def tearDown(self) -> None:
        self._root.cleanup()

    def run_local(
        self,
        host: StandIn,
        *,
        hook: Callable[[Sequence[str]], drill.Result | None] | None = None,
        expected: str | None = None,
        pg_major: str = drill.PG_MAJOR,
    ) -> tuple[int, list[str]]:
        said: list[str] = []
        answers = iter([SECRET_KEY_ID, SECRET_VALUE, IDENTITY, expected or host.digest()])
        code = drill.main(
            [
                "--bucket",
                "bucket-x",
                "--endpoint",
                "https://endpoint-x",
                "--region",
                "region-x",
                "--pg-bin",
                "/fake/pg/bin",
            ],
            host=Hooked(host, hook),
            ask=lambda _prompt: next(answers),
            say=said.append,
            tools_present=lambda _name: True,
            pg_major=pg_major,
        )
        return code, said

    def test_local_pass_runs_every_stage_without_docker(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        code, said = self.run_local(host)
        self.assertEqual(code, 0, said)
        for line in (
            "newest object: " + STAMP,
            "digest: PASS",
            "server: 17.5",
            "load portal: PASS",
            "compare: exit 0",
            "control A wrong file: exit 1 (must be 1)",
            "control B truncated file: exit 1 (must be 1)",
            "control C empty database: exit 1 (must be 1)",
            "clean up done",
        ):
            self.assertIn(line, said)
        self.assertEqual(said[-1], "drill result: PASS")
        self.assertFalse(any(call[0] == "docker" for call in host.calls))

    def test_local_server_listens_on_a_socket_only(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        self.run_local(host)
        started = [c for c in host.calls if Path(c[0]).name == "pg_ctl" and "start" in c]
        self.assertEqual(len(started), 1)
        psql_calls = [c for c in host.calls if Path(c[0]).name == "psql"]
        self.assertTrue(psql_calls)
        for call in psql_calls:
            self.assertEqual(call[call.index("-h") + 1].startswith("/"), True, call)
        conf_hosts = [c for c in host.calls if "listen_addresses" in " ".join(c)]
        self.assertEqual(conf_hosts, [])  # the config is written to the file, not passed on argv

    def test_a_missing_policy_role_fails_the_drill(self) -> None:
        host = StandIn(
            self.root,
            counts=GOOD_COUNTS,
            plain_tar=_policy_archive(self.root / "archive"),
            fail_on=_is_create_role,
        )
        code, said = self.run_local(host)
        self.assertEqual(code, 1, said)
        self.assertIn("stopped at: create role", said)
        self.assertNotIn("load portal: PASS", said)
        self.assertIn("clean up done", said)
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_the_policy_role_is_created_before_the_load_and_the_drill_passes(self) -> None:
        host = StandIn(
            self.root, counts=GOOD_COUNTS, plain_tar=_policy_archive(self.root / "archive")
        )
        code, said = self.run_local(host)
        self.assertEqual(code, 0, said)
        role_calls = [c for c in host.calls if _is_create_role(c)]
        self.assertEqual(
            [c[c.index("-c") + 1] for c in role_calls],
            ['CREATE ROLE "portal_tenant" NOLOGIN NOINHERIT'],
        )

    def test_a_failed_load_fails_the_drill(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS, fail_on=_is_load)
        code, said = self.run_local(host)
        self.assertEqual(code, 1, said)
        self.assertIn("load portal: FAIL", said)
        self.assertIn("stopped at: load portal", said)
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_a_server_of_another_major_stops_before_the_restore(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        code, said = self.run_local(host, pg_major="14")
        self.assertEqual(code, 1, said)
        self.assertIn("stopped at: server version", said)
        self.assertFalse(any(_is_load(c) for c in host.calls))

    def test_a_server_that_will_not_stop_is_never_reported_clean(self) -> None:
        def fail_stop(argv: Sequence[str]) -> bool:
            return Path(argv[0]).name == "pg_ctl" and "stop" in argv

        host = StandIn(self.root, counts=GOOD_COUNTS, fail_on=fail_stop)
        code, said = self.run_local(host)
        self.assertEqual(code, 1, said)
        self.assertNotIn("clean up done", said)
        self.assertIn("clean up: FAIL", said)
        self.assertEqual(said[-1], "drill result: FAIL")


class Hooked:
    """Routes every program through the stand-in for aws and age, and calls `hook` first."""

    def __init__(
        self, stand_in: StandIn, hook: Callable[[Sequence[str]], drill.Result | None] | None
    ) -> None:
        self.stand_in = stand_in
        self.hook = hook

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: Path | None = None,
        stdout: Path | None = None,
        merge_stderr: bool = False,
    ) -> drill.Result:
        if self.hook is not None:
            early = self.hook(argv)
            if early is not None:
                return early
        return self.stand_in.run(
            argv, env=env, stdin=stdin, stdout=stdout, merge_stderr=merge_stderr
        )


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self._root = tempfile.TemporaryDirectory()
        self.root = Path(self._root.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for tool in drill.PG_TOOLS:
            (self.bin / tool).write_text("")
        self.key = self.root / "key"
        self.key.write_text("")

    def tearDown(self) -> None:
        self._root.cleanup()

    def checks(self, argv: Sequence[str], **fakes: object) -> list[str]:
        args = drill.build_parser().parse_args(argv)
        defaults: dict[str, object] = {
            "which": lambda _name: "/usr/local/bin/tool",
            "probe": lambda _argv: (0, "postgres (PostgreSQL) 17.6 (Homebrew)\n"),
            "user": lambda: "administrator",
            "free_bytes": lambda _path: 5_000_000_000,
            "python": (3, 9, 6),
        }
        defaults.update(fakes)
        return drill.preflight_checks(args, **defaults)  # type: ignore[arg-type]

    def everything(self) -> list[str]:
        return [
            "--pg-bin",
            str(self.bin),
            "--login-key",
            str(self.key),
            "--expect-account",
            "administrator",
        ]

    def test_every_item_ok_when_everything_is_there(self) -> None:
        lines = self.checks(self.everything())
        self.assertTrue(all(line.startswith("ok ") for line in lines), lines)
        for item in (
            "python",
            "account",
            "login key",
            "PostgreSQL",
            "age",
            "aws",
            "temp folder space",
            "socket path",
        ):
            self.assertTrue(any(line.startswith(f"ok {item}") for line in lines), (item, lines))

    def test_missing_binaries_are_named_with_the_brew_fix(self) -> None:
        (self.bin / "initdb").unlink()
        lines = self.checks(self.everything())
        missing = [line for line in lines if line.startswith("MISSING PostgreSQL")]
        self.assertEqual(len(missing), 1)
        self.assertIn("initdb", missing[0])
        self.assertIn("brew install postgresql@17", missing[0])

    def test_a_server_that_is_not_major_17_is_missing(self) -> None:
        lines = self.checks(
            self.everything(),
            probe=lambda _argv: (0, "postgres (PostgreSQL) 14.17 (Homebrew)\n"),
        )
        self.assertTrue(any(line.startswith("MISSING PostgreSQL") for line in lines), lines)

    def test_the_homebrew_suffix_is_accepted(self) -> None:
        self.assertTrue(drill.pg_version_ok("postgres (PostgreSQL) 17.6 (Homebrew)"))
        self.assertTrue(drill.pg_version_ok("postgres (PostgreSQL) 17.2"))
        self.assertFalse(drill.pg_version_ok("postgres (PostgreSQL) 170.1"))

    def test_account_mismatch_is_missing(self) -> None:
        lines = self.checks(self.everything(), user=lambda: "agent")
        self.assertTrue(any(line.startswith("MISSING account") for line in lines), lines)

    def test_missing_login_key_and_age_are_missing(self) -> None:
        argv = self.everything()
        argv[argv.index("--login-key") + 1] = str(self.root / "absent")
        lines = self.checks(argv, which=lambda name: None if name == "age" else "/x")
        self.assertTrue(any(line.startswith("MISSING login key") for line in lines), lines)
        self.assertTrue(
            any(line.startswith("MISSING age") and "brew install age" in line for line in lines),
            lines,
        )

    def test_low_disk_is_missing(self) -> None:
        lines = self.checks(self.everything(), free_bytes=lambda _path: 500_000_000)
        self.assertTrue(any(line.startswith("MISSING temp folder space") for line in lines), lines)

    def test_python_older_than_3_9_is_missing(self) -> None:
        lines = self.checks(self.everything(), python=(3, 8, 18))
        self.assertTrue(any(line.startswith("MISSING python") for line in lines), lines)

    def test_without_pg_bin_docker_info_is_checked(self) -> None:
        lines = self.checks([], probe=lambda argv: (1, "") if argv[0] == "docker" else (0, ""))
        self.assertTrue(any(line.startswith("MISSING docker") for line in lines), lines)

    def test_no_login_key_line_without_the_flag(self) -> None:
        lines = self.checks(["--pg-bin", str(self.bin)])
        self.assertFalse(any("login key" in line for line in lines), lines)

    def test_preflight_exit_code_is_nonzero_and_asks_for_no_secret(self) -> None:
        said: list[str] = []

        def no_prompt(_text: str) -> str:
            raise AssertionError("preflight must not prompt")

        code = drill.main(
            ["--preflight", "--pg-bin", str(self.bin), "--expect-account", "nobody-here-expect"],
            ask=no_prompt,
            say=said.append,
        )
        self.assertEqual(code, 1)
        self.assertTrue(any(line.startswith("MISSING account") for line in said), said)

    def test_the_socket_path_for_the_drill_is_under_the_limit(self) -> None:
        sample = os.path.join(drill.SOCKET_ROOT, "pwbs-" + "x" * 8)
        self.assertLess(drill.socket_path_length(sample), drill.SOCKET_PATH_LIMIT)


@unittest.skipUnless(os.environ.get(PG_BIN_ENV), "set PWB_TEST_PG_BIN to a PostgreSQL bin folder")
class LocalPgTests(unittest.TestCase):
    """The drill on a real local cluster from the bin folder in PWB_TEST_PG_BIN. Only aws and age
    are stood in. PWB_TEST_PG_MAJOR names the major the rehearsal runs on (default 17)."""

    def setUp(self) -> None:
        self._root = tempfile.TemporaryDirectory()
        self.root = Path(self._root.name)
        self.bin = Path(os.environ[PG_BIN_ENV])
        self.major = os.environ.get(PG_MAJOR_ENV, drill.PG_MAJOR)
        self.real = drill.RealHost()
        self.servers: list[drill.LocalServer] = []
        self.source_portal, self.source_zitadel, self.tables = self.build_source()

    def tearDown(self) -> None:
        for server in self.servers:
            server.stop()
        self._root.cleanup()

    def make_server(self, name: str) -> drill.LocalServer:
        sock = Path(tempfile.mkdtemp(prefix="pwbs-", dir=drill.SOCKET_ROOT))
        server = drill.LocalServer(
            self.real, self.bin, self.root / f"{name}-data", sock, self.root / f"{name}.log"
        )
        self.servers.append(server)
        return server

    def build_source(self) -> tuple[bytes, bytes, dict[str, dict[str, int]]]:
        """A made-up portal with one row-level policy for a role, and a made-up sign-in database."""
        server = self.make_server("source")
        server.start()
        server.psql("postgres", ["-X", "-q", "-c", 'CREATE ROLE "portal_tenant" NOLOGIN'])
        server.createdb("portal")
        server.psql(
            "portal",
            [
                "-X",
                "-q",
                "-c",
                "CREATE SCHEMA portal; CREATE TABLE portal.tenant_register "
                "(tenant_id text PRIMARY KEY); ALTER TABLE portal.tenant_register "
                "ENABLE ROW LEVEL SECURITY; "
                "CREATE POLICY tenant_isolation ON portal.tenant_register FOR ALL "
                'TO "portal_tenant" '
                "USING (tenant_id = 'made-up-1'); "
                "INSERT INTO portal.tenant_register VALUES ('made-up-1'),('made-up-2');",
            ],
        )
        server.createdb("zitadel")
        server.psql(
            "zitadel",
            [
                "-X",
                "-q",
                "-c",
                "CREATE TABLE users (id int); INSERT INTO users VALUES (1),(2),(3);",
            ],
        )
        portal = self.dump(server, "portal")
        zitadel = self.dump(server, "zitadel")
        tables = {
            "portal": drill.parse_counts(
                server.psql("portal", ["-X", "-q", "-tA", "-c", drill.COUNT_SQL]).out
            ),
            "zitadel": drill.parse_counts(
                server.psql("zitadel", ["-X", "-q", "-tA", "-c", drill.COUNT_SQL]).out
            ),
        }
        server.stop()
        return portal, zitadel, tables

    def dump(self, server: drill.LocalServer, database: str) -> bytes:
        target = self.root / f"{database}.dump"
        self.real.run(
            [
                str(self.bin / "pg_dump"),
                "-h",
                str(server.sock),
                "-U",
                "postgres",
                "-d",
                database,
                "--no-owner",
                "--no-acl",
            ],
            env=drill.pg_env(),
            stdout=target,
        )
        return gzip.compress(target.read_bytes())

    def run_local(
        self, hook: Callable[[Sequence[str]], drill.Result | None] | None = None
    ) -> tuple[int, list[str]]:
        archive_root = self.root / "archive"
        archive_root.mkdir()
        plain = make_archive(archive_root, self.source_portal, self.source_zitadel, self.tables)
        stand = StandIn(archive_root, counts={}, plain_tar=plain)
        said: list[str] = []
        digest = hashlib.sha256(stand.blob).hexdigest()
        answers = iter([SECRET_KEY_ID, SECRET_VALUE, IDENTITY, digest])
        code = drill.main(
            [
                "--bucket",
                "b",
                "--endpoint",
                "https://e",
                "--region",
                "r",
                "--pg-bin",
                str(self.bin),
            ],
            host=Hybrid(stand, self.real, hook),
            ask=lambda _p: next(answers),
            say=said.append,
            tools_present=lambda _n: True,
            pg_major=self.major,
        )
        return code, said

    def test_full_pass_on_a_local_cluster_with_a_policy_role(self) -> None:
        code, said = self.run_local()
        self.assertEqual(code, 0, said)
        self.assertIn("load portal: PASS", said)
        self.assertIn("portal: PASS 1 tables, 2 rows, equal to manifest", said)
        self.assertIn("control C empty database: exit 1 (must be 1)", said)
        self.assertEqual(said[-1], "drill result: PASS", said)

    def test_a_policy_role_that_is_not_created_fails_the_load(self) -> None:
        def skip_role(argv: Sequence[str]) -> drill.Result | None:
            return drill.Result(0, "") if _is_create_role(argv) else None  # pretend it was made

        code, said = self.run_local(skip_role)
        self.assertEqual(code, 1, said)
        self.assertIn("load portal: FAIL", said)
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_sigterm_mid_run_removes_the_server_and_the_folder(self) -> None:
        seen: dict[str, str] = {}

        def hook(argv: Sequence[str]) -> drill.Result | None:
            if Path(argv[0]).name == "pg_ctl" and "start" in argv:
                seen["data"] = argv[argv.index("-D") + 1]
            if Path(argv[0]).name == "psql" and "-h" in argv:
                seen["sock"] = argv[argv.index("-h") + 1]
            if _is_load(argv) and "fired" not in seen:
                seen["fired"] = "yes"
                os.kill(os.getpid(), signal.SIGTERM)
            return None

        code, said = self.run_local(hook)
        self.assertEqual(code, 1, said)
        self.assertIn("stopped at: signal received", said)
        self.assertIn("clean up done", said)
        self.assertEqual(said[-1], "drill result: FAIL")
        self.assertFalse(os.path.exists(seen["data"]))
        self.assertFalse(os.path.exists(seen["sock"]))
        running = subprocess.run(["pgrep", "-f", seen["data"]], capture_output=True, check=False)  # noqa: S603, S607 -- test fixture
        self.assertNotEqual(
            running.returncode, 0, "a postgres still runs on the drill's data folder"
        )
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)


class StopFails(drill.DockerServer):
    """A server whose stop raises: the clean-up must still remove the folder."""

    def stop(self) -> bool:
        raise RuntimeError("stop failed")


class CleanUpTests(unittest.TestCase):
    def test_a_stop_that_raises_still_removes_the_work_folder(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        work = root / "work"
        work.mkdir()
        (work / "portal.sql").write_text("decrypted SQL")
        said: list[str] = []
        done = drill.clean_up(StopFails(drill.RealHost()), work, said.append)
        self.assertFalse(done)
        self.assertFalse(work.exists())
        self.assertIn("clean up: FAIL", said)
        self.assertNotIn("clean up done", said)


class PreflightGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._root = tempfile.TemporaryDirectory()
        self.root = Path(self._root.name)

    def tearDown(self) -> None:
        for path in self.root.rglob("*"):
            path.chmod(0o700)
        self._root.cleanup()

    def lines(self, argv: Sequence[str], **fakes: object) -> list[str]:
        return PreflightTests.checks(self, argv, **fakes)  # type: ignore[arg-type]

    def test_a_login_key_in_an_unreadable_folder_is_missing_not_raised(self) -> None:
        locked = self.root / "locked"
        locked.mkdir()
        key = locked / "key"
        key.write_text("")
        locked.chmod(0o000)
        lines = self.lines(["--login-key", str(key)])
        self.assertTrue(any(line.startswith("MISSING login key") for line in lines), lines)

    def test_a_login_key_without_read_permission_is_missing(self) -> None:
        key = self.root / "key"
        key.write_text("")
        key.chmod(0o000)
        lines = self.lines(["--login-key", str(key)])
        self.assertTrue(any(line.startswith("MISSING login key") for line in lines), lines)

    def test_a_probe_that_raises_becomes_missing_lines_not_an_exception(self) -> None:
        def raising(_argv: Sequence[str]) -> tuple[int, str]:
            raise PermissionError("denied")

        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        for tool in drill.PG_TOOLS:
            (bin_dir / tool).write_text("")
        argv = ["--pg-bin", str(bin_dir)]
        lines = self.lines(argv, probe=raising)
        self.assertTrue(lines, lines)
        self.assertTrue(all(line.startswith(("ok ", "MISSING ")) for line in lines), lines)
        self.assertTrue(any(line.startswith("MISSING PostgreSQL") for line in lines), lines)

    def test_the_cli_has_no_pg_major_option(self) -> None:
        with self.assertRaises(SystemExit):
            drill.build_parser().parse_args(["--pg-major", "14"])


if __name__ == "__main__":
    unittest.main()

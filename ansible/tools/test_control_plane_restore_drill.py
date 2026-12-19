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

STAMP: Final = "20261219T024000Z"
OLDER: Final = "20261218T024000Z"
SECRET_KEY_ID: Final = "KEYID-SECRET-TEST"  # noqa: S105 -- test fixture
SECRET_VALUE: Final = "secret-value-for-test"  # noqa: S105 -- test fixture
IDENTITY: Final = "AGE-SECRET-KEY-1TESTONLYNOTREAL"
READY: Final = "database system is ready to accept connections\n" * 2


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
    ) -> None:
        self.calls: list[list[str]] = []
        self.counts = dict(counts)
        self.blob = b"not-really-age-but-fixed-bytes" * 10
        if plain_tar is None:
            portal = gzip.compress(b"CREATE TABLE a (id int);\n")
            zitadel = gzip.compress(b"CREATE TABLE z (id int);\n")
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


if __name__ == "__main__":
    unittest.main()

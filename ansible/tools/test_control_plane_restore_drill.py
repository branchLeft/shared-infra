"""Tests for control_plane_restore_drill.py, against a local stand-in for aws, age and docker.

The stand-in writes real dump files, a real manifest and a real archive, so the drill's own digest,
archive, decompression and comparison code runs on real bytes. Only the three programs are faked.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import shutil
import tarfile
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import control_plane_restore_drill as drill

STAMP: Final = "20261219T024000Z"
OLDER: Final = "20261218T024000Z"
SECRET_KEY_ID: Final = "KEYID-SECRET-TEST"
SECRET_VALUE: Final = "secret-value-for-test"
IDENTITY: Final = "AGE-SECRET-KEY-1TESTONLYNOTREAL"
READY: Final = "database system is ready to accept connections\n" * 2


class StandIn:
    """Answers the drill's aws, age and docker calls. Records every call it is asked."""

    def __init__(self, root: Path, *, counts: Mapping[str, str], extra_in_archive: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.counts = dict(counts)
        self.blob = b"not-really-age-but-fixed-bytes" * 10
        self.plain_tar = root / "plain.tar"
        self._build_archive(root, extra_in_archive)

    def _build_archive(self, root: Path, extra: bool) -> None:
        folder = root / "src" / STAMP
        folder.mkdir(parents=True)
        portal = gzip.compress(b"CREATE TABLE a (id int);\n")
        zitadel = gzip.compress(b"CREATE TABLE z (id int);\n")
        (folder / "portal.sql.gz").write_bytes(portal)
        (folder / "zitadel.sql.gz").write_bytes(zitadel)
        manifest = {
            "version": 1,
            "databases": {
                "portal": {
                    "file": "portal.sql.gz",
                    "sha256": hashlib.sha256(portal).hexdigest(),
                    "tables": {"public.a": 2},
                },
                "zitadel": {
                    "file": "zitadel.sql.gz",
                    "sha256": hashlib.sha256(zitadel).hexdigest(),
                    "tables": {"public.z": 3},
                },
            },
        }
        (folder / "manifest.json").write_text(json.dumps(manifest))
        if extra:
            (folder / "evil.txt").write_text("unexpected")
        with tarfile.open(self.plain_tar, "w") as archive:
            for name in sorted(p.name for p in folder.iterdir()):
                archive.add(folder / name, arcname=f"{STAMP}/{name}")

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
            return self._aws(argv)
        if argv[0] == "age":
            out = Path(argv[argv.index("-o") + 1])
            shutil.copyfile(self.plain_tar, out)
            return drill.Result(0, "")
        if argv[0] == "docker":
            return self._docker(argv, merge_stderr)
        raise AssertionError(f"unexpected program {argv[0]}")

    def _aws(self, argv: Sequence[str]) -> drill.Result:
        if "list-objects-v2" in argv:
            listing = (
                f"state/ops1-control-plane/generations/{STAMP}/control-plane.tar.age "
                f"state/ops1-control-plane/generations/{OLDER}/control-plane.tar.age"
            )
            return drill.Result(0, listing)
        if "get-object" in argv:
            Path(argv[-1]).write_bytes(self.blob)
            return drill.Result(0, "{}")
        raise AssertionError(argv)

    def _docker(self, argv: Sequence[str], merge_stderr: bool) -> drill.Result:
        verb = argv[1]
        if verb in ("rm", "run"):
            return drill.Result(0, "")
        if verb == "logs":
            return drill.Result(0, READY if merge_stderr else "")
        if verb == "exec":
            if "createdb" in argv:
                return drill.Result(0, "")
            if "show" in argv or "server_version" in " ".join(argv):
                return drill.Result(0, "17.5\n")
            db = argv[argv.index("-d") + 1]
            if "-c" in argv:
                return drill.Result(0, self.counts.get(db, ""))
            return drill.Result(0, "")
        raise AssertionError(argv)


GOOD_COUNTS: Final = {
    "portal": "public.a|2\n",
    "zitadel": "public.z|3\n",
    "control_wrong": "public.z|3\n",
    "control_trunc": "public.a|1\n",
    "control_empty": "",
}


class DrillTests(unittest.TestCase):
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
        host = StandIn(self.root, counts=GOOD_COUNTS)
        code, said = self.run_main(host)
        self.assertEqual(code, 0)
        self.assertIn("newest object: " + STAMP, said)
        self.assertIn("digest: PASS", said)
        self.assertIn("server: 17.5", said)
        self.assertIn("load portal: PASS", said)
        self.assertIn("compare: exit 0", said)
        self.assertIn("control A wrong file: exit 1 (must be 1)", said)
        self.assertIn("control B truncated file: exit 1 (must be 1)", said)
        self.assertIn("control C empty database: exit 1 (must be 1)", said)
        self.assertIn("clean up done", said)
        self.assertEqual(said[-1], "drill result: PASS")

    def test_wrong_digest_stops_before_restore(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        code, said = self.run_main(host, expected="0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("digest: FAIL", said)
        self.assertIn("stopped at: digest", said)
        self.assertFalse(any(c[0] == "age" for c in host.calls[2:]))
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_a_control_that_still_matches_fails_the_drill(self) -> None:
        counts = dict(GOOD_COUNTS, control_empty="public.a|2\n")
        code, said = self.run_main(StandIn(self.root, counts=counts))
        self.assertEqual(code, 1)
        self.assertIn("control C empty database: exit 0 (must be 1)", said)
        self.assertEqual(said[-1], "drill result: FAIL")

    def test_extra_file_in_archive_stops_at_layout(self) -> None:
        code, said = self.run_main(StandIn(self.root, counts=GOOD_COUNTS, extra_in_archive=True))
        self.assertEqual(code, 1)
        self.assertIn("stopped at: archive layout", said)

    def test_secrets_are_never_printed(self) -> None:
        code, said = self.run_main(StandIn(self.root, counts=GOOD_COUNTS))
        text = "\n".join(said)
        for secret in (SECRET_KEY_ID, SECRET_VALUE, IDENTITY):
            self.assertNotIn(secret, text)

    def test_cleanup_removes_container_when_drill_stops(self) -> None:
        host = StandIn(self.root, counts=GOOD_COUNTS)
        code, said = self.run_main(host, expected="0" * 64)
        self.assertIn(["docker", "rm", "-f", "-v", drill.CONTAINER], host.calls)
        self.assertIn("clean up done", said)
        self.assertEqual(code, 1)


class FunctionTests(unittest.TestCase):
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

    def test_bad_expected_digest_is_refused_before_download(self) -> None:
        root = Path(tempfile.mkdtemp())
        try:
            host = StandIn(root, counts=GOOD_COUNTS)
            settings = drill.Settings("b", "e", "r", "id", "s", IDENTITY, "not-a-digest")
            d = drill.Drill(host, settings, root, lambda _line: None)
            with self.assertRaises(drill.Stop) as ctx:
                d.fetch_and_check(root)
            self.assertIn("not a sha256", str(ctx.exception))
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

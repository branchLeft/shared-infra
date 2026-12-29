"""Tests for the read-only `tls-certificates` check: the subject, issuer and expiry of each public
certificate the host_tls_identity role made, read by `openssl x509` and nothing else.

A generated test certificate stands in for the role's file: the runner maps the check's fixed
argument list onto the test file, and runs the real `openssl`. The sabotage pair shows the guard:
without the allowlist line the step is refused; with it the step runs.
"""

from __future__ import annotations

import datetime
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import host_look as look

OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"


def make_cert(directory: Path, name: str, common_name: str) -> Path:
    """A self-signed test certificate and its key, in `directory`; the key is never checked."""
    cert = directory / f"{name}.crt"
    key = directory / f"{name}.key"
    subprocess.run(  # noqa: S603 (fixed argument list, test only)
        [
            OPENSSL,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "730",
            "-subj",
            f"/CN={common_name}",
        ],
        check=True,
        capture_output=True,
    )
    return cert


def run_on(paths: dict[str, Path]) -> look.Runner:
    """A runner that answers each certificate argv with the real openssl on the test file."""

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        argv = tuple(argv)
        for prefix in look.TLS_CERT_FILES:
            if argv == look.TLS_CERT_ARGVS[prefix]:
                mapped = [OPENSSL, *argv[1:-1], str(paths[prefix])]
                done = subprocess.run(  # noqa: S603 (fixed argument list, test only)
                    mapped, capture_output=True, text=True, check=False
                )
                return done.returncode, done.stdout + done.stderr
        msg = f"unexpected argv {argv!r}"
        raise AssertionError(msg)

    return runner


class TlsCertificatesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.demo = make_cert(self.dir, "server", "demo1")
        self.edge = make_cert(self.dir, "client", "edge1")
        self.paths = {"demo1_exporter": self.demo, "edge1_client": self.edge}

    def tearDown(self) -> None:
        self._dir.cleanup()

    def fields(self, runner: look.Runner) -> dict[str, str]:
        text = look.run_check("tls-certificates", runner)
        return dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)

    def test_each_certificate_prints_state_digests_self_signed_and_expiry(self) -> None:
        got = self.fields(run_on(self.paths))
        self.assertEqual(got["demo1_exporter_state"], "readable")
        self.assertEqual(got["edge1_client_state"], "readable")
        self.assertEqual(got["demo1_exporter_self_signed"], "true")
        self.assertNotEqual(
            got["demo1_exporter_subject_sha256"], got["edge1_client_subject_sha256"]
        )
        expires = datetime.datetime.strptime(
            got["demo1_exporter_expires_utc"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=datetime.UTC)
        self.assertGreater(
            expires, datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=700)
        )

    def test_no_subject_text_key_or_certificate_text_is_printed(self) -> None:
        text = look.run_check("tls-certificates", run_on(self.paths))
        self.assertNotIn("CN", text)
        self.assertNotIn("BEGIN", text)
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn("CN =", text)

    def test_an_unreadable_certificate_prints_only_its_state(self) -> None:
        def failing(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 1, "unable to load certificate\n"

        got = self.fields(failing)
        self.assertEqual(got["demo1_exporter_state"], "unreadable")
        self.assertNotIn("demo1_exporter_subject_sha256", got)
        self.assertNotIn("unable", " ".join(got))

    def test_the_argv_is_the_read_only_shape_and_nothing_else_openssl_is(self) -> None:
        for argv in look.TLS_CERT_ARGVS.values():
            look.assert_read_only(look.Run(argv))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(
                look.Run((OPENSSL, "x509", "-in", "/etc/branchleft/node-exporter-tls/server.key"))
            )

    def test_sabotage_without_the_allowlist_line_the_step_is_refused(self) -> None:
        # The red: with the exact-match return removed, the same openssl argv is refused by the
        # generic word rules, so the check cannot run.
        argv = look.TLS_CERT_ARGVS["demo1_exporter"]
        with mock.patch.object(look, "TLS_CERT_ARGV_SET", frozenset()):
            with self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Run(argv))


if __name__ == "__main__":
    unittest.main()

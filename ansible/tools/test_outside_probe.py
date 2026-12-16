"""Tests for the outside probe, which judges the public names from outside on the CI runner.

Every network test runs against local HTTPS servers with certificates made at test time, so no host
and no real site is contacted. Waits and the sleep between reads are injected, so the suite takes
seconds. SabotageTests holds the seven cases CI runs to prove each guard bites.
"""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import cast

import outside_probe as tool

REPO_ROOT = Path(tool.__file__).resolve().parents[2]
NO_OPENSSL = "openssl is needed to make the test certificates"
COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40


class FakeClock:
    """Records the sleeps the probe asks for, without waiting."""

    def __init__(self) -> None:
        self.sleeps: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


class PlanHandler(http.server.BaseHTTPRequestHandler):
    """Answers each path with the next status in its plan; the last status repeats.

    /hang never answers; /drip sends one header line every 0.2 s for 15 s.
    """

    protocol_version = "HTTP/1.0"

    def do_GET(self) -> None:
        server = cast(PlanServer, self.server)
        server.hits.append(self.path)
        if self.path.startswith("/hang"):
            server.stopping.wait(15)
            return
        if self.path.startswith("/bodyhang"):
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"x" * 10)
            self.wfile.flush()
            server.stopping.wait(15)
            return
        if self.path.startswith("/bigbody"):
            size = 2 * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.end_headers()
            try:
                self.wfile.write(b"x" * size)
            except OSError:
                return
            return
        if self.path.startswith("/drip"):
            self.drip(server)
            return
        queue = server.plan.get(self.path, [200])
        status = queue.pop(0) if len(queue) > 1 else queue[0]
        self.send_response(status)
        if status in (301, 302):
            self.send_header("Location", "/ok")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def drip(self, server: PlanServer) -> None:
        try:
            self.wfile.write(b"HTTP/1.0 200 OK\r\n")
            end = time.monotonic() + 15
            while time.monotonic() < end and not server.stopping.is_set():
                self.wfile.write(b"X-Drip: a\r\n")
                self.wfile.flush()
                time.sleep(0.2)
        except OSError:
            return

    def log_message(self, format: str, *args: object) -> None:
        return


class PlanServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cert: Path, key: Path) -> None:
        super().__init__(("127.0.0.1", 0), PlanHandler)
        self.plan: dict[str, list[int]] = {}
        self.hits: list[str] = []
        self.stopping = threading.Event()
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(str(cert), str(key))
        self.socket = context.wrap_socket(self.socket, server_side=True)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


def make_certificate(directory: Path, name: str, san: str) -> tuple[Path, Path]:
    cert = directory / f"{name}.pem"
    key = directory / f"{name}.key"
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError(NO_OPENSSL)
    subprocess.run(  # noqa: S603
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            f"/CN={name}",
            "-addext",
            f"subjectAltName={san}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class LocalTlsTestCase(unittest.TestCase):
    """Two local HTTPS servers for the class: one with a certificate for 127.0.0.1 and one
    whose certificate names another host. Each test gets a clean plan."""

    cert_dir: tempfile.TemporaryDirectory[str]
    server: PlanServer
    wrong_server: PlanServer
    cafile: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.cert_dir = tempfile.TemporaryDirectory()
        directory = Path(cls.cert_dir.name)
        good_cert, good_key = make_certificate(directory, "good", "IP:127.0.0.1")
        wrong_cert, wrong_key = make_certificate(directory, "wrong", "DNS:wrong.invalid")
        bundle = directory / "bundle.pem"
        bundle.write_text(good_cert.read_text() + wrong_cert.read_text(), encoding="utf-8")
        cls.cafile = str(bundle)
        cls.server = PlanServer(good_cert, good_key)
        cls.wrong_server = PlanServer(wrong_cert, wrong_key)
        for server in (cls.server, cls.wrong_server):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        for server in (cls.server, cls.wrong_server):
            server.stopping.set()
            server.shutdown()
            server.server_close()
        cls.cert_dir.cleanup()

    def setUp(self) -> None:
        for server in (self.server, self.wrong_server):
            server.plan = {}
            server.hits = []
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.counts: dict[Path, int] = {}

    def config(self, paths: list[str], server: PlanServer | None = None) -> Path:
        target_server = server if server is not None else self.server
        lines = ["endpoints:"]
        for index, path in enumerate(paths):
            lines += [
                f"  - name: site{index}",
                "    group: sites",
                f"    url: https://127.0.0.1:{target_server.port}{path}",
            ]
        target = self.work / f"config{len(self.counts)}.yaml"
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.counts[target] = len(paths)
        return target

    def baseline(
        self,
        red: list[str],
        commit: str = COMMIT,
        name: str = "baseline.json",
    ) -> Path:
        target = self.work / name
        target.write_text(
            json.dumps({"version": 1, "commit": commit, "red": red}), encoding="utf-8"
        )
        return target

    def judge_argv(self, config: Path, baseline: Path, *extra: str) -> list[str]:
        return [
            "judge",
            "--config",
            str(config),
            "--expect-names",
            str(self.counts[config]),
            "--baseline",
            str(baseline),
            "--baseline-commit",
            COMMIT,
            *extra,
        ]

    def run_main(
        self,
        argv: list[str],
        *,
        trusted: bool = True,
        read_limit: float = tool.READ_LIMIT_SECONDS,
        sleep: object | None = None,
    ) -> tuple[int, str, str]:
        clock = FakeClock()
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(
                argv,
                cafile=self.cafile if trusted else None,
                sleep=clock.sleep if sleep is None else cast(tool.Sleep, sleep),
                read_limit=read_limit,
            )
        return code, out.getvalue(), err.getvalue()


# The public names in the registry (sites.ts), before any hetzner_only filter.
REGISTRY_PUBLIC_NAMES = 12


def expected_status_names() -> int:
    """The names the generated status config holds: the registry less its Hetzner-only A records.

    A hetzner_only A record has no answer from the registrar until the DNS cutover, so the
    renderer leaves its probe out (hetzner/dns/hetznerOnly.ts). Counting the same records here
    means the expected count follows the marker: removing it at cutover needs no edit to this test.
    """
    unserved = 0
    for file in ("zone.json", "publicpress.co.uk.json", "trypublicpress.co.uk.json"):
        doc = json.loads((REPO_ROOT / "hetzner" / "dns" / file).read_text(encoding="utf-8"))
        unserved += sum(1 for entry in doc.get("hetzner_only", []) if entry.get("type") == "A")
    return REGISTRY_PUBLIC_NAMES - unserved


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def write(self, text: str) -> Path:
        target = self.work / "config.yaml"
        target.write_text(text, encoding="utf-8")
        return target

    def test_reads_the_real_config_and_leaves_out_test(self) -> None:
        endpoints = tool.load_endpoints(tool.DEFAULT_CONFIG)
        names = [endpoint.name for endpoint in endpoints]
        self.assertNotIn("TEST", names)
        self.assertEqual(len(names), expected_status_names())

    def test_the_real_config_holds_the_expected_names(self) -> None:
        endpoints = tool.load_endpoints(tool.DEFAULT_CONFIG)
        tool.check_names(endpoints, expected_status_names())

    def test_default_config_is_the_generated_file_on_main(self) -> None:
        self.assertEqual(tool.DEFAULT_CONFIG, REPO_ROOT / "hetzner/status/stack/config.yaml")
        self.assertTrue(tool.DEFAULT_CONFIG.is_file())

    def test_missing_file_is_an_error(self) -> None:
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.work / "absent.yaml")

    def test_empty_endpoint_list_is_an_error(self) -> None:
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write("endpoints: []\n"))

    def test_only_the_test_endpoint_is_an_error(self) -> None:
        text = "endpoints:\n  - name: TEST\n    group: TEST\n    url: https://127.0.0.1:9/health\n"
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write(text))

    def test_plain_http_url_is_an_error(self) -> None:
        text = "endpoints:\n  - name: site\n    group: sites\n    url: http://example.invalid/\n"
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write(text))

    def test_missing_endpoints_key_is_an_error(self) -> None:
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write("web:\n  port: 8080\n"))

    def test_wrong_name_count_is_an_error(self) -> None:
        endpoints = tool.load_endpoints(tool.DEFAULT_CONFIG)
        with self.assertRaises(tool.ProbeError):
            tool.check_names(endpoints, 5)

    def test_invalid_utf8_config_is_an_error(self) -> None:
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write_bytes(b"endpoints: \xff\n"))

    def test_broken_yaml_is_an_error(self) -> None:
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write("endpoints: [\n"))

    def test_bad_port_is_an_error(self) -> None:
        text = "endpoints:\n  - name: s\n    group: sites\n    url: https://127.0.0.1:99999/\n"
        with self.assertRaises(tool.ProbeError):
            tool.load_endpoints(self.write(text))

    def write_bytes(self, data: bytes) -> Path:
        target = self.work / "config.yaml"
        target.write_bytes(data)
        return target


class ArgumentAndBadInputTests(unittest.TestCase):
    """Bad input gives the one red line, a short reason and no traceback; no network."""

    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def run_line(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(argv, cafile=None, sleep=FakeClock().sleep)
        return code, out.getvalue(), err.getvalue()

    def assert_red_line(self, argv: list[str]) -> None:
        code, out, err = self.run_line(argv)
        self.assertEqual(out, "outside=red count=0\n")
        self.assertNotEqual(code, 0)
        self.assertNotIn("Traceback", err)
        self.assertTrue(err.strip())

    def test_invalid_utf8_config_gives_the_red_line(self) -> None:
        config = self.work / "config.yaml"
        config.write_bytes(b"endpoints: \xff\n")
        baseline = self.work / "baseline.json"
        baseline.write_text("{}", encoding="utf-8")
        self.assert_red_line(
            [
                "judge",
                "--config",
                str(config),
                "--expect-names",
                "1",
                "--baseline",
                str(baseline),
                "--baseline-commit",
                COMMIT,
            ]
        )

    def test_invalid_utf8_baseline_gives_the_red_line(self) -> None:
        config = self.work / "config.yaml"
        config.write_text(
            "endpoints:\n  - name: s\n    group: sites\n    url: https://127.0.0.1:9/\n"
        )
        baseline = self.work / "baseline.json"
        baseline.write_bytes(b"\xff\xfe")
        self.assert_red_line(
            [
                "judge",
                "--config",
                str(config),
                "--expect-names",
                "1",
                "--baseline",
                str(baseline),
                "--baseline-commit",
                COMMIT,
            ]
        )

    def test_non_ascii_missing_path_gives_the_red_line(self) -> None:
        self.assert_red_line(
            [
                "judge",
                "--config",
                str(self.work / "ü-missing.yaml"),
                "--expect-names",
                "1",
                "--baseline",
                str(self.work / "b.json"),
                "--baseline-commit",
                COMMIT,
            ]
        )

    def test_wrong_arguments_give_the_red_line(self) -> None:
        self.assert_red_line(["judge"])

    def test_bad_expect_number_gives_the_red_line(self) -> None:
        self.assert_red_line(["judge", "--expect-names", "many"])

    def test_bad_baseline_commit_gives_the_red_line(self) -> None:
        self.assert_red_line(
            ["baseline", "--config", "x", "--out", "y", "--commit", "short", "--expect-names", "1"]
        )

    def test_help_prints_nothing_on_standard_output_and_fails(self) -> None:
        code, out, _ = self.run_line(["--help"])
        self.assertEqual(out, "")
        self.assertNotEqual(code, 0)

    def test_expect_mismatch_gives_the_red_line_with_no_network(self) -> None:
        config = self.work / "config.yaml"
        config.write_text(
            "endpoints:\n  - name: s\n    group: sites\n    url: https://127.0.0.1:9/\n",
            encoding="utf-8",
        )
        baseline = self.work / "baseline.json"
        baseline.write_text(
            json.dumps({"version": 1, "commit": COMMIT, "red": []}), encoding="utf-8"
        )
        self.assert_red_line(
            [
                "judge",
                "--config",
                str(config),
                "--expect-names",
                "5",
                "--baseline",
                str(baseline),
                "--baseline-commit",
                COMMIT,
            ]
        )

    def test_baseline_version_must_be_the_integer_one(self) -> None:
        config = self.work / "config.yaml"
        config.write_text(
            "endpoints:\n  - name: s\n    group: sites\n    url: https://127.0.0.1:9/\n",
            encoding="utf-8",
        )
        for version in ("true", "1.0", '"1"'):
            with self.subTest(version=version):
                baseline = self.work / "baseline.json"
                baseline.write_text(
                    '{"version": ' + version + ', "commit": "' + COMMIT + '", "red": []}',
                    encoding="utf-8",
                )
                self.assert_red_line(
                    [
                        "judge",
                        "--config",
                        str(config),
                        "--expect-names",
                        "1",
                        "--baseline",
                        str(baseline),
                        "--baseline-commit",
                        COMMIT,
                    ]
                )

    def test_baseline_commit_must_be_forty_hex_characters(self) -> None:
        baseline = self.work / "baseline.json"
        baseline.write_text(
            json.dumps({"version": 1, "commit": "xyz", "red": []}), encoding="utf-8"
        )
        config = self.work / "config.yaml"
        config.write_text(
            "endpoints:\n  - name: s\n    group: sites\n    url: https://127.0.0.1:9/\n",
            encoding="utf-8",
        )
        self.assert_red_line(
            [
                "judge",
                "--config",
                str(config),
                "--expect-names",
                "1",
                "--baseline",
                str(baseline),
                "--baseline-commit",
                COMMIT,
            ]
        )


class ProbeTests(LocalTlsTestCase):
    def test_200_is_good(self) -> None:
        config = self.config(["/ok"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([])))
        self.assertEqual((code, out), (0, "outside=green count=0\n"))

    def test_299_is_good_and_300_is_red(self) -> None:
        self.server.plan = {"/a": [299], "/b": [300]}
        code, out, _ = self.run_main(self.judge_argv(self.config(["/a"]), self.baseline([])))
        self.assertEqual((code, out), (0, "outside=green count=0\n"))
        code, out, _ = self.run_main(self.judge_argv(self.config(["/b"]), self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_503_is_red(self) -> None:
        self.server.plan["/ok"] = [503]
        code, out, _ = self.run_main(self.judge_argv(self.config(["/ok"]), self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_404_is_red(self) -> None:
        self.server.plan["/ok"] = [404]
        code, out, _ = self.run_main(self.judge_argv(self.config(["/ok"]), self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_redirect_is_red_and_is_not_followed(self) -> None:
        self.server.plan["/moved"] = [301]
        code, out, _ = self.run_main(self.judge_argv(self.config(["/moved"]), self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))
        self.assertEqual(self.server.hits, ["/moved", "/moved", "/moved"])

    def test_untrusted_certificate_is_red(self) -> None:
        code, out, _ = self.run_main(
            self.judge_argv(self.config(["/ok"]), self.baseline([])), trusted=False
        )
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_certificate_for_another_name_is_red(self) -> None:
        config = self.config(["/ok"], server=self.wrong_server)
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_refused_connection_is_red(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = int(probe.getsockname()[1])
        target = self.work / "closed.yaml"
        target.write_text(
            "endpoints:\n  - name: site0\n    group: sites\n"
            f"    url: https://127.0.0.1:{closed_port}/\n",
            encoding="utf-8",
        )
        self.counts[target] = 1
        code, out, _ = self.run_main(self.judge_argv(target, self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_hang_is_red_within_the_read_limit(self) -> None:
        config = self.config(["/hang"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "60"), read_limit=1.0
        )
        self.assertLess(time.monotonic() - started, 6)
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_drip_that_never_ends_is_red_within_the_read_limit(self) -> None:
        config = self.config(["/drip"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "60"), read_limit=1.0
        )
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_whole_run_ends_within_the_deadline_plus_two_seconds(self) -> None:
        config = self.config(["/hang", "/hang"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "2"), read_limit=10.0
        )
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, out), (30, "outside=red count=2\n"))

    def test_names_are_probed_at_the_same_time(self) -> None:
        config = self.config(["/hang", "/hang", "/hang"])
        started = time.monotonic()
        self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "60"), read_limit=1.0
        )
        self.assertLess(time.monotonic() - started, 6)

    def test_three_reads_five_seconds_apart(self) -> None:
        clock = FakeClock()
        self.run_main(self.judge_argv(self.config(["/ok"]), self.baseline([])), sleep=clock.sleep)
        self.assertEqual(self.server.hits, ["/ok", "/ok", "/ok"])
        self.assertEqual(clock.sleeps, [5.0, 5.0])

    def test_one_good_read_of_three_is_red(self) -> None:
        for plan in ([200, 503, 503], [503, 503, 200], [503, 200, 503]):
            with self.subTest(plan=plan):
                self.server.plan = {"/flaky": list(plan)}
                code, out, _ = self.run_main(
                    self.judge_argv(self.config(["/flaky"]), self.baseline([]))
                )
                self.assertEqual((code, out), (30, "outside=red count=1\n"))


class BaselineAndJudgeTests(LocalTlsTestCase):
    def run_baseline(self, config: Path, out: Path, *extra: str) -> tuple[int, str, str]:
        argv = [
            "baseline",
            "--config",
            str(config),
            "--expect-names",
            str(self.counts[config]),
            "--out",
            str(out),
            "--commit",
            COMMIT,
            *extra,
        ]
        return self.run_main(argv)

    def test_baseline_writes_the_red_names_and_the_commit(self) -> None:
        self.server.plan["/down"] = [503]
        target = self.work / "baseline.json"
        code, out, _ = self.run_baseline(self.config(["/ok", "/down"]), target)
        self.assertEqual((code, out), (0, "baseline=written red=1 count=2\n"))
        written = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(written, {"version": 1, "commit": COMMIT, "red": ["site1"]})

    def test_all_red_baseline_fails_and_writes_nothing(self) -> None:
        self.server.plan = {"/a": [503], "/b": [503]}
        target = self.work / "baseline.json"
        code, out, _ = self.run_baseline(self.config(["/a", "/b"]), target)
        self.assertEqual((code, out), (30, "outside=red count=2\n"))
        self.assertFalse(target.exists())

    def test_baseline_out_of_time_writes_nothing(self) -> None:
        target = self.work / "baseline.json"
        code, _, _ = self.run_baseline(self.config(["/ok"]), target, "--deadline", "0")
        self.assertNotEqual(code, 0)
        self.assertFalse(target.exists())

    def test_known_red_name_is_left_out_of_the_verdict(self) -> None:
        self.server.plan["/down"] = [503]
        config = self.config(["/ok", "/down"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline(["site1"])))
        self.assertEqual((code, out), (10, "outside=known-red count=1\n"))
        self.assertNotIn("/down", self.server.hits)

    def test_new_red_beside_a_known_red_is_red(self) -> None:
        self.server.plan = {"/new": [503]}
        config = self.config(["/down", "/down2", "/new"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline(["site0", "site1"])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_judge_by_name_checks_only_that_name(self) -> None:
        config = self.config(["/ok", "/other"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([]), "--name", "site1"))
        self.assertEqual((code, out), (0, "outside=green count=0\n"))
        self.assertEqual(self.server.hits, ["/other", "/other", "/other"])

    def test_unknown_name_is_red(self) -> None:
        config = self.config(["/ok"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([]), "--name", "nope"))
        self.assertEqual((code, out), (30, "outside=red count=0\n"))

    def test_missing_baseline_is_red(self) -> None:
        config = self.config(["/ok"])
        code, out, _ = self.run_main(self.judge_argv(config, self.work / "none.json"))
        self.assertEqual((code, out), (30, "outside=red count=0\n"))

    def test_baseline_for_another_commit_is_red(self) -> None:
        config = self.config(["/ok"])
        baseline = self.baseline([], commit=OTHER_COMMIT)
        code, out, _ = self.run_main(self.judge_argv(config, baseline))
        self.assertEqual((code, out), (30, "outside=red count=0\n"))

    def test_malformed_baseline_is_red(self) -> None:
        bad = [
            "not json",
            json.dumps({"version": 2, "commit": COMMIT, "red": []}),
            json.dumps({"commit": COMMIT, "red": []}),
            json.dumps({"version": 1, "commit": COMMIT, "red": "site0"}),
            json.dumps({"version": 1, "commit": COMMIT, "red": [3]}),
            json.dumps({"version": 1, "red": []}),
            json.dumps({"version": 1, "commit": "xyz", "red": []}),
        ]
        config = self.config(["/ok"])
        for text in bad:
            with self.subTest(text=text):
                baseline = self.work / "bad.json"
                baseline.write_text(text, encoding="utf-8")
                code, out, _ = self.run_main(self.judge_argv(config, baseline))
                self.assertEqual((code, out), (30, "outside=red count=0\n"))

    def test_judge_out_of_time_is_red(self) -> None:
        config = self.config(["/ok", "/ok"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([]), "--deadline", "0"))
        self.assertEqual((code, out), (30, "outside=red count=2\n"))


TOOLS_DIR = Path(tool.__file__).resolve().parent
LAUNCHER = """import sys
sys.path.insert(0, {tools!r})
import outside_probe as tool
raise SystemExit(tool.main(sys.argv[1:], cafile={cafile!r}, read_limit=1.0))
"""


def ignore_alarm() -> None:
    """Runs in the launcher before it execs: SIGALRM ignored, which children inherit."""
    signal.signal(signal.SIGALRM, signal.SIG_IGN)


def block_alarm() -> None:
    """Runs in the launcher before it execs: SIGALRM blocked, which children inherit."""
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})


def start_launcher(
    test: LocalTlsTestCase,
    prefix: str,
    names: int,
    preexec: Callable[[], None] | None = None,
) -> tuple[subprocess.Popen[bytes], str]:
    """Run the probe as its own process, the way CI does, against the drip server."""
    token = uuid.uuid4().hex
    config = test.config([f"{prefix}-{token}"] * names)
    launcher = test.work / "launch.py"
    launcher.write_text(LAUNCHER.format(tools=str(TOOLS_DIR), cafile=test.cafile), encoding="utf-8")
    # A fixed argument list with no shell; the only variable values are this test's own paths.
    proc = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            str(launcher),
            "judge",
            "--config",
            str(config),
            "--expect-names",
            str(names),
            "--baseline",
            str(test.baseline([])),
            "--baseline-commit",
            COMMIT,
            "--deadline",
            "60",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        preexec_fn=preexec,  # noqa: PLW1509
    )
    test.addCleanup(reap, proc)
    return proc, token


def reap(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.kill()
    proc.communicate()


def live_children(token: str) -> list[str]:
    """The probe's read processes for this test, found by the unique path in their command line."""
    # pgrep is looked up on PATH by design; the argument list has no shell.
    done = subprocess.run(  # noqa: S603
        ["pgrep", "-f", f"_read .*/drip-{token}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.split()


def wait_for_children(token: str, want: int) -> int:
    end = time.monotonic() + 8
    count = len(live_children(token))
    while count < want and time.monotonic() < end:
        time.sleep(0.1)
        count = len(live_children(token))
    return count


def stop_during_drip(
    test: LocalTlsTestCase,
    sig: int,
    preexec: Callable[[], None] | None = None,
) -> tuple[int | None, str, str, float]:
    """Stop the probe during a drip; return its status, output and how long it took to exit."""
    proc, token = start_launcher(test, "/drip", 3, preexec)
    test.assertEqual(wait_for_children(token, 3), 3)
    started = time.monotonic()
    proc.send_signal(sig)
    out, err = proc.communicate(timeout=5)
    elapsed = time.monotonic() - started
    time.sleep(2.0)
    test.assertEqual(live_children(token), [])
    return proc.returncode, out.decode(), err.decode(), elapsed


class InheritedAlarmTests(LocalTlsTestCase):
    """A parent that ignores or blocks SIGALRM must not stop the children's own timer."""

    def test_child_timer_fires_when_the_parent_ignored_sigalrm(self) -> None:
        stop_during_drip(self, signal.SIGKILL, preexec=ignore_alarm)

    def test_child_timer_fires_when_the_parent_blocked_sigalrm(self) -> None:
        stop_during_drip(self, signal.SIGKILL, preexec=block_alarm)


class ParentSignalTests(LocalTlsTestCase):
    def test_sigkill_leaves_no_child_after_the_limit(self) -> None:
        stop_during_drip(self, signal.SIGKILL)

    def test_sigterm_gives_the_red_line_and_leaves_no_child(self) -> None:
        code, out, err, elapsed = stop_during_drip(self, signal.SIGTERM)
        self.assertEqual((code, out), (30, "outside=red count=0\n"))
        self.assertNotIn("Traceback", err)
        self.assertLess(elapsed, 2.0)

    def test_sigint_gives_the_red_line_and_leaves_no_child(self) -> None:
        code, out, err, elapsed = stop_during_drip(self, signal.SIGINT)
        self.assertEqual((code, out), (30, "outside=red count=0\n"))
        self.assertNotIn("Traceback", err)
        self.assertLess(elapsed, 2.0)


class BodyAndStatusTests(LocalTlsTestCase):
    def test_body_that_hangs_after_good_headers_is_red(self) -> None:
        config = self.config(["/bodyhang"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "60"), read_limit=1.0
        )
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_body_over_one_mebibyte_is_good(self) -> None:
        config = self.config(["/bigbody"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([])))
        self.assertEqual((code, out), (0, "outside=green count=0\n"))

    def test_101_is_a_bad_read(self) -> None:
        self.server.plan = {"/switch": [101]}
        code, out, _ = self.run_main(self.judge_argv(self.config(["/switch"]), self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))


class DeepYamlTests(unittest.TestCase):
    def test_deeply_nested_yaml_gives_the_red_line(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        config = Path(work.name) / "config.yaml"
        config.write_text("a: " + "[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(
                [
                    "judge",
                    "--config",
                    str(config),
                    "--expect-names",
                    "1",
                    "--baseline",
                    str(config),
                    "--baseline-commit",
                    COMMIT,
                ],
                cafile=None,
                sleep=FakeClock().sleep,
            )
        self.assertEqual((code, out.getvalue()), (30, "outside=red count=0\n"))
        self.assertNotIn("Traceback", err.getvalue())


class SabotageTests(LocalTlsTestCase):
    """Each test names one guard. Remove that guard and its test goes red; restore it, green."""

    def test_sabotage_read_limit_is_enforced_per_read(self) -> None:
        config = self.config(["/drip"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "60"), read_limit=1.0
        )
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_sabotage_overall_deadline_is_enforced(self) -> None:
        config = self.config(["/hang"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "2"), read_limit=10.0
        )
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_sabotage_hostname_is_checked(self) -> None:
        config = self.config(["/ok"], server=self.wrong_server)
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_sabotage_404_is_not_good(self) -> None:
        self.server.plan["/ok"] = [404]
        code, out, _ = self.run_main(self.judge_argv(self.config(["/ok"]), self.baseline([])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_sabotage_name_count_is_checked(self) -> None:
        config = self.config(["/ok", "/ok"])
        argv = self.judge_argv(config, self.baseline([]))
        argv[argv.index("--expect-names") + 1] = "5"
        code, out, _ = self.run_main(argv)
        self.assertEqual((code, out), (30, "outside=red count=0\n"))

    def test_sabotage_commit_is_checked(self) -> None:
        config = self.config(["/ok"])
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([], commit=OTHER_COMMIT))
        )
        self.assertEqual((code, out), (30, "outside=red count=0\n"))

    def test_sabotage_all_red_baseline_is_refused(self) -> None:
        self.server.plan = {"/a": [503], "/b": [503]}
        target = self.work / "baseline.json"
        config = self.config(["/a", "/b"])
        code, _, _ = self.run_main(
            [
                "baseline",
                "--config",
                str(config),
                "--expect-names",
                "2",
                "--out",
                str(target),
                "--commit",
                COMMIT,
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertFalse(target.exists())


class ParentAndCountSabotageTests(LocalTlsTestCase):
    """Three more guards, each named by its own test: the child's own timer, the new-red count
    and the body read. Remove a guard and its test goes red; restore it, green."""

    def test_sabotage_child_kills_itself_at_the_limit(self) -> None:
        stop_during_drip(self, signal.SIGKILL)

    def test_sabotage_red_count_is_new_reds_only(self) -> None:
        self.server.plan = {"/new": [503]}
        config = self.config(["/down", "/down2", "/new"])
        code, out, _ = self.run_main(self.judge_argv(config, self.baseline(["site0", "site1"])))
        self.assertEqual((code, out), (30, "outside=red count=1\n"))

    def test_sabotage_body_is_read_within_the_limit(self) -> None:
        config = self.config(["/bodyhang"])
        started = time.monotonic()
        code, out, _ = self.run_main(
            self.judge_argv(config, self.baseline([]), "--deadline", "60"), read_limit=1.0
        )
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, out), (30, "outside=red count=1\n"))


class InheritedAlarmSabotageTests(LocalTlsTestCase):
    """The two lines that reset SIGALRM in the child. Remove either and its test goes red."""

    def test_sabotage_child_resets_the_sigalrm_action(self) -> None:
        stop_during_drip(self, signal.SIGKILL, preexec=ignore_alarm)

    def test_sabotage_child_unblocks_sigalrm(self) -> None:
        stop_during_drip(self, signal.SIGKILL, preexec=block_alarm)


if __name__ == "__main__":
    unittest.main()

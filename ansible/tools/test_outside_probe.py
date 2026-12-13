"""Tests for the outside probe, which judges the public names from outside on the CI runner.

Every test runs against a local HTTPS server with a self-signed certificate made at test time, so
no host and no real site is contacted. Waits and the clock are injected, so the suite takes
seconds. SabotageTests holds the five cases CI runs to prove each guard bites.
"""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import cast

import outside_probe as tool

REPO_ROOT = Path(tool.__file__).resolve().parents[2]
NO_OPENSSL = "openssl is needed to make the test certificate"


class FakeClock:
    """A clock that moves only when the injected sleep is called."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class PlanHandler(http.server.BaseHTTPRequestHandler):
    """Answers each path with the next status in its plan; the last status repeats."""

    def do_GET(self) -> None:
        server = cast(PlanServer, self.server)
        server.hits.append(self.path)
        queue = server.plan.get(self.path, [200])
        status = queue.pop(0) if len(queue) > 1 else queue[0]
        self.send_response(status)
        if status in (301, 302):
            self.send_header("Location", "/ok")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


class PlanServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cert: Path, key: Path) -> None:
        super().__init__(("127.0.0.1", 0), PlanHandler)
        self.plan: dict[str, list[int]] = {}
        self.hits: list[str] = []
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(str(cert), str(key))
        self.socket = context.wrap_socket(self.socket, server_side=True)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


class LocalTlsTestCase(unittest.TestCase):
    """Starts one local HTTPS server for the class; each test gets a clean plan."""

    cert_dir: tempfile.TemporaryDirectory[str]
    server: PlanServer
    context: ssl.SSLContext
    thread: threading.Thread

    @classmethod
    def setUpClass(cls) -> None:
        openssl = shutil.which("openssl")
        if openssl is None:
            raise RuntimeError(NO_OPENSSL)
        cls.cert_dir = tempfile.TemporaryDirectory()
        directory = Path(cls.cert_dir.name)
        cert = directory / "cert.pem"
        key = directory / "key.pem"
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
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
            ],
            check=True,
            capture_output=True,
        )
        cls.server = PlanServer(cert, key)
        cls.context = ssl.create_default_context(cafile=str(cert))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.cert_dir.cleanup()

    def setUp(self) -> None:
        self.server.plan = {}
        self.server.hits = []
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def url(self, path: str) -> str:
        return f"https://127.0.0.1:{self.server.port}{path}"

    def config(self, paths: list[str]) -> Path:
        lines = ["endpoints:"]
        for index, path in enumerate(paths):
            lines += [
                f"  - name: site{index}",
                "    group: sites",
                f"    url: {self.url(path)}",
            ]
        target = self.work / "config.yaml"
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return target

    def run_main(
        self, argv: list[str], *, trusted: bool = True, clock: FakeClock | None = None
    ) -> tuple[int, str, str]:
        fake = clock if clock is not None else FakeClock()
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(
                argv,
                context=self.context if trusted else None,
                sleep=fake.sleep,
                clock=fake.clock,
            )
        return code, out.getvalue(), err.getvalue()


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
        self.assertEqual(len(names), 11)
        self.assertNotIn("TEST", names)
        self.assertTrue(all(endpoint.port == 443 for endpoint in endpoints))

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


class ProbeTests(LocalTlsTestCase):
    def test_200_is_good(self) -> None:
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", self.baseline([])]
        )
        self.assertEqual((code, out), (0, "outside=green count=1\n"))

    def test_503_is_red(self) -> None:
        self.server.plan["/ok"] = [503]
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", self.baseline([])]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_redirect_is_red_and_is_not_followed(self) -> None:
        self.server.plan["/moved"] = [301]
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/moved"])), "--baseline", self.baseline([])]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))
        self.assertEqual(self.server.hits, ["/moved", "/moved", "/moved"])

    def test_untrusted_certificate_is_red(self) -> None:
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", self.baseline([])],
            trusted=False,
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_refused_connection_is_red(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = int(probe.getsockname()[1])
        text = (
            "endpoints:\n"
            "  - name: site0\n"
            "    group: sites\n"
            f"    url: https://127.0.0.1:{closed_port}/\n"
        )
        config = self.work / "closed.yaml"
        config.write_text(text, encoding="utf-8")
        code, out, _ = self.run_main(
            ["judge", "--config", str(config), "--baseline", self.baseline([])]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_three_reads_five_seconds_apart(self) -> None:
        clock = FakeClock()
        self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", self.baseline([])],
            clock=clock,
        )
        self.assertEqual(self.server.hits, ["/ok", "/ok", "/ok"])
        self.assertEqual(clock.sleeps, [5.0, 5.0])

    def test_all_three_reads_good_is_good(self) -> None:
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", self.baseline([])]
        )
        self.assertEqual((code, out), (0, "outside=green count=1\n"))

    def baseline(self, red: list[str]) -> str:
        target = self.work / "baseline.json"
        target.write_text(json.dumps({"version": 1, "red": red}), encoding="utf-8")
        return str(target)


class BaselineAndJudgeTests(LocalTlsTestCase):
    def test_baseline_writes_the_red_names(self) -> None:
        self.server.plan["/down"] = [503]
        config = self.config(["/ok", "/down"])
        target = self.work / "baseline.json"
        code, out, _ = self.run_main(["baseline", "--config", str(config), "--out", str(target)])
        self.assertEqual(code, 0)
        self.assertEqual(out, "baseline=written red=1 count=2\n")
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["red"], ["site1"])

    def test_known_red_name_is_left_out_of_the_verdict(self) -> None:
        self.server.plan["/down"] = [503]
        config = self.config(["/ok", "/down"])
        baseline = self.work / "baseline.json"
        baseline.write_text(json.dumps({"version": 1, "red": ["site1"]}), encoding="utf-8")
        code, out, _ = self.run_main(
            ["judge", "--config", str(config), "--baseline", str(baseline)]
        )
        self.assertEqual((code, out), (0, "outside=known-red count=2\n"))
        self.assertNotIn("/down", self.server.hits)

    def test_new_red_beside_a_known_red_is_red(self) -> None:
        self.server.plan["/down"] = [503]
        self.server.plan["/new"] = [503]
        config = self.config(["/down", "/new"])
        baseline = self.work / "baseline.json"
        baseline.write_text(json.dumps({"version": 1, "red": ["site0"]}), encoding="utf-8")
        code, out, _ = self.run_main(
            ["judge", "--config", str(config), "--baseline", str(baseline)]
        )
        self.assertEqual((code, out), (1, "outside=red count=2\n"))

    def test_judge_by_name_checks_only_that_name(self) -> None:
        config = self.config(["/ok", "/other"])
        baseline = self.work / "baseline.json"
        baseline.write_text(json.dumps({"version": 1, "red": []}), encoding="utf-8")
        code, out, _ = self.run_main(
            ["judge", "--config", str(config), "--baseline", str(baseline), "--name", "site1"]
        )
        self.assertEqual((code, out), (0, "outside=green count=1\n"))
        self.assertEqual(self.server.hits, ["/other", "/other", "/other"])

    def test_unknown_name_is_red(self) -> None:
        config = self.config(["/ok"])
        baseline = self.work / "baseline.json"
        baseline.write_text(json.dumps({"version": 1, "red": []}), encoding="utf-8")
        code, out, _ = self.run_main(
            ["judge", "--config", str(config), "--baseline", str(baseline), "--name", "nope"]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_missing_baseline_is_red(self) -> None:
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", str(self.work / "none")]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_malformed_baseline_is_red(self) -> None:
        bad_texts = [
            "not json",
            json.dumps({"version": 2, "red": []}),
            json.dumps({"version": 1}),
            json.dumps({"version": 1, "red": "site0"}),
            json.dumps({"version": 1, "red": [3]}),
        ]
        for text in bad_texts:
            with self.subTest(text=text):
                baseline = self.work / "bad.json"
                baseline.write_text(text, encoding="utf-8")
                code, out, _ = self.run_main(
                    ["judge", "--config", str(self.config(["/ok"])), "--baseline", str(baseline)]
                )
                self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_deadline_running_out_is_red(self) -> None:
        clock = FakeClock()
        code, out, _ = self.run_main(
            [
                "judge",
                "--config",
                str(self.config(["/ok", "/ok"])),
                "--baseline",
                self.baseline_file(),
                "--deadline",
                "12",
            ],
            clock=clock,
        )
        self.assertEqual((code, out), (1, "outside=red count=2\n"))

    def test_baseline_out_of_time_writes_nothing(self) -> None:
        clock = FakeClock()
        target = self.work / "baseline.json"
        code, out, _ = self.run_main(
            [
                "baseline",
                "--config",
                str(self.config(["/ok", "/ok"])),
                "--out",
                str(target),
                "--deadline",
                "12",
            ],
            clock=clock,
        )
        self.assertEqual(code, 1)
        self.assertFalse(target.exists())
        self.assertNotIn("written", out)

    def baseline_file(self) -> str:
        target = self.work / "baseline.json"
        target.write_text(json.dumps({"version": 1, "red": []}), encoding="utf-8")
        return str(target)


class SabotageTests(LocalTlsTestCase):
    """Each test names one guard. Break that guard and its test goes red; restore it, green."""

    def test_sabotage_503_is_not_good(self) -> None:
        self.server.plan["/ok"] = [503]
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/ok"])), "--baseline", self.baseline()]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_sabotage_baseline_red_is_not_a_new_red(self) -> None:
        self.server.plan["/down"] = [503]
        baseline = self.baseline(["site0"])
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/down"])), "--baseline", baseline]
        )
        self.assertEqual((code, out), (0, "outside=known-red count=1\n"))

    def test_sabotage_one_good_read_of_three_is_not_good(self) -> None:
        for plan in ([200, 503, 503], [503, 503, 200], [503, 200, 503]):
            with self.subTest(plan=plan):
                self.server.plan = {"/flaky": list(plan)}
                code, out, _ = self.run_main(
                    [
                        "judge",
                        "--config",
                        str(self.config(["/flaky"])),
                        "--baseline",
                        self.baseline(),
                    ]
                )
                self.assertEqual((code, out), (1, "outside=red count=1\n"))

    def test_sabotage_empty_name_list_is_not_a_pass(self) -> None:
        text = "endpoints: []\n"
        config = self.work / "empty.yaml"
        config.write_text(text, encoding="utf-8")
        code, out, _ = self.run_main(
            ["judge", "--config", str(config), "--baseline", self.baseline()]
        )
        self.assertEqual((code, out), (1, "outside=red count=0\n"))

    def test_sabotage_redirect_is_not_followed(self) -> None:
        self.server.plan["/moved"] = [302]
        code, out, _ = self.run_main(
            ["judge", "--config", str(self.config(["/moved"])), "--baseline", self.baseline()]
        )
        self.assertEqual((code, out), (1, "outside=red count=1\n"))
        self.assertNotIn("/ok", self.server.hits)

    def baseline(self, red: list[str] | None = None) -> str:
        target = self.work / "baseline.json"
        target.write_text(json.dumps({"version": 1, "red": red or []}), encoding="utf-8")
        return str(target)


if __name__ == "__main__":
    unittest.main()

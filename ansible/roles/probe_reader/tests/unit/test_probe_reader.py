"""Unit tests for the probe reader: what it asks Docker, what it answers, and what it refuses.

The program is read from files/ and run against a fake Docker daemon on a unix socket and a fake
Ghost on loopback, so these tests need no host and no Docker. They prove the read-only socket
rule, the snapshot freshness rule, the exact-200 health rule, the private listen address, and
that no answer ever says "no errors". The Molecule scenario proves the installed result.
"""

import http.client
import http.server
import importlib.util
import json
import re
import socket
import socketserver
import sys
import tempfile
import threading
import unittest
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Protocol, cast
from unittest import mock

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "branchleft_probe_reader.py"
FILES = ROLE / "files"
ROLE_VARS = ROLE / "vars" / "main.yml"
ROLE_DEFAULTS = ROLE / "defaults" / "main.yml"
ROLE_TASKS = ROLE / "tasks" / "main.yml"

DIGEST = "sha256:" + "a" * 64
IMAGE = "registry.example/ghost@" + DIGEST
ID_A = "1" * 64
ID_B = "2" * 64
VERSION = "6.55.0"
NOW = 1_800_000_000.0


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_probe_reader", PROGRAM)
    if spec is None or spec.loader is None:
        raise ImportError(str(PROGRAM))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PROG = load_program()


def inspect_doc(
    *,
    service: str = "ghost-a",
    user: str = "30001:30001",
    image: str = IMAGE,
    host_ip: str = "127.0.0.1",
    host_port: str = "40001",
    bindings: int = 1,
    running: bool = True,
    env: list[str] | None = None,
    created: str | None = None,
    log_config: dict[str, object] | None = None,
) -> dict[str, object]:
    config: dict[str, object] = {
        "User": user,
        "Image": image,
        "Labels": {PROG.SERVICE_LABEL: service},
    }
    if env is not None:
        config["Env"] = env
    host_config: dict[str, object] = {
        "PortBindings": {
            PROG.GHOST_CONTAINER_PORT: [{"HostIp": host_ip, "HostPort": host_port}] * bindings
        }
    }
    if log_config is not None:
        host_config["LogConfig"] = log_config
    document: dict[str, object] = {
        "Config": config,
        "HostConfig": host_config,
        "State": {"Running": running, "Restarting": False},
    }
    if created is not None:
        document["Created"] = created
    return document


def json_file(max_size: str = "10m") -> dict[str, object]:
    """The log config the render writes: json-file with a size cap."""
    return {"Type": "json-file", "Config": {"max-size": max_size, "max-file": "3"}}


def iso(when: int) -> str:
    """A Docker RFC 3339 timestamp with nanoseconds, as inspect's Created gives it."""
    return datetime.fromtimestamp(when, UTC).strftime("%Y-%m-%dT%H:%M:%S") + ".000000001Z"


def frame(*lines: str, kind: int = 1) -> bytes:
    """One Docker stdout (kind 1) or stderr (kind 2) frame holding the given log lines."""
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    return bytes([kind, 0, 0, 0]) + len(payload).to_bytes(4, "big") + payload


def log_line(when: int, level: int | None, text: str | None = None) -> str:
    """One log line as Docker's timestamps option writes it: RFC 3339 with nanoseconds, a space,
    then Ghost's JSON line."""
    stamp = datetime.fromtimestamp(when, UTC).strftime("%Y-%m-%dT%H:%M:%S") + ".000000001Z"
    if text is None:
        text = json.dumps({"level": level, "msg": "a line"})
    return f"{stamp} {text}"


class FakeDocker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """A Docker daemon that answers the two allowed GETs and records every request."""

    daemon_threads = True

    def __init__(
        self,
        path: str,
        listing: list[dict[str, object]],
        docs: dict[str, object],
        logs: dict[str, bytes] | None = None,
    ) -> None:
        self.requests: list[tuple[str, str]] = []
        self.listing = listing
        self.docs = docs
        self.logs = logs or {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                outer.requests.append((self.command, self.path))
                body: object = None
                raw: bytes | None = None
                if self.path == PROG.LIST_PATH:
                    body = outer.listing
                else:
                    match = re.fullmatch(r"/containers/([0-9a-f]{64})/json", self.path)
                    if match:
                        body = outer.docs.get(match.group(1))
                    logs = re.fullmatch(r"/containers/([0-9a-f]{64})/logs\?.*", self.path)
                    if logs:
                        raw = outer.logs.get(logs.group(1))
                if raw is not None:
                    payload = raw
                elif body is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                else:
                    payload = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = _answer  # noqa: N815
            do_POST = _answer  # noqa: N815

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        super().__init__(path, Handler)


class DockerFixture:
    def __init__(
        self,
        listing: list[dict[str, object]],
        docs: dict[str, object],
        logs: dict[str, bytes] | None = None,
    ) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.path = str(Path(self.directory.name) / "d.sock")
        self.server = FakeDocker(self.path, listing, docs, logs)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "DockerFixture":
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.directory.cleanup()


class FakeGhost:
    """A Ghost on loopback: `/` is 200 only with the forwarded header, as the real one is."""

    def __init__(
        self,
        *,
        front: int = 200,
        site_body: bytes | None = None,
    ) -> None:
        self.front = front
        self.site_body = (
            json.dumps({"site": {"version": VERSION}}).encode() if site_body is None else site_body
        )
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                forwarded = self.headers.get("X-Forwarded-Proto") == "https"
                if self.path == "/":
                    status = outer.front if forwarded else 301
                    self.send_response(status)
                    if status in (301, 302):
                        self.send_header("Location", "http://127.0.0.1:1/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/ghost/api/admin/site/":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(outer.site_body)))
                    self.end_headers()
                    self.wfile.write(outer.site_body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "FakeGhost":
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def site(uid: int = 30001, port: int = 1, colour: str = "a", digest: str | None = DIGEST) -> object:
    return PROG.Site(
        uid=uid,
        colour=colour,
        running=True,
        image=IMAGE,
        digest=digest,
        host_ip="127.0.0.1",
        host_port=port,
    )


def fetch_none(host: str, port: int, path: str) -> tuple[int, bytes] | None:
    return None


class AskingDocker(unittest.TestCase):
    def test_only_the_three_allowed_paths_are_asked_and_all_by_get(self) -> None:
        listing: list[dict[str, object]] = [{"Id": ID_A}]
        with DockerFixture(listing, {ID_A: inspect_doc()}, {ID_A: frame()}) as docker:
            PROG.collect_sites(docker.path, int(NOW))
            requests = docker.server.requests
        self.assertEqual(
            requests,
            [
                ("GET", PROG.LIST_PATH),
                ("GET", f"/containers/{ID_A}/json"),
                ("GET", f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true"),
            ],
        )

    def test_the_log_path_is_exactly_one_text_and_every_other_log_path_is_refused(self) -> None:
        exact = f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true"
        self.assertTrue(PROG.allowed_path(exact))
        with DockerFixture([], {}, {ID_A: frame()}) as docker:
            self.assertEqual(PROG.docker_request(docker.path, exact, 1024), frame())
            for path in (
                f"/containers/{ID_A}/logs",
                f"/containers/{ID_A}/logs?stdout=1&stderr=1&timestamps=1",
                f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true&follow=true",
                f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true&tail=all",
                f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true&since=1",
                f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true&x=1",
                f"/containers/{ID_A}/logs/../json",
                f"/containers/{ID_A}/json?logs=1",
            ):
                with self.subTest(path=path), self.assertRaises(PROG.RefusedError):
                    PROG.docker_request(docker.path, path, 1024)
            self.assertEqual(docker.server.requests, [("GET", exact)])

    def test_a_path_that_changes_a_container_is_refused_before_it_is_sent(self) -> None:
        with DockerFixture([], {}) as docker:
            for path in (
                f"/containers/{ID_A}/kill",
                f"/containers/{ID_A}/json/../kill",
                "/containers/json",
                "/images/json",
                "/version",
            ):
                with self.subTest(path=path), self.assertRaises(PROG.RefusedError):
                    PROG.docker_get(docker.path, path)
            self.assertEqual(docker.server.requests, [])

    def test_a_missing_socket_is_a_refusal_not_an_empty_list(self) -> None:
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(PROG.RefusedError):
            PROG.collect_sites(str(Path(directory) / "none.sock"), int(NOW))


class ReadingContainers(unittest.TestCase):
    def test_a_running_ghost_is_a_site_with_its_uid_digest_and_published_port(self) -> None:
        found = PROG.site_from_inspect(inspect_doc(service="ghost-b", host_port="40002"))
        self.assertEqual(found.uid, 30001)
        self.assertEqual(found.colour, "b")
        self.assertEqual(found.digest, DIGEST)
        self.assertEqual((found.host_ip, found.host_port), ("127.0.0.1", 40002))
        self.assertTrue(found.running)

    def test_a_container_that_is_not_a_ghost_service_is_not_a_site(self) -> None:
        self.assertIsNone(PROG.site_from_inspect(inspect_doc(service="verdict-host")))

    def test_a_tag_pinned_image_reports_no_digest_rather_than_a_guess(self) -> None:
        found = PROG.site_from_inspect(inspect_doc(image="registry.example/ghost:latest"))
        self.assertIsNone(found.digest)

    def test_a_restarting_container_is_not_running(self) -> None:
        doc = inspect_doc()
        cast("dict[str, object]", doc["State"])["Restarting"] = True
        self.assertFalse(PROG.site_from_inspect(doc).running)

    def test_each_refusal_rule_refuses(self) -> None:
        cases = {
            "user not one uid twice": inspect_doc(user="30001:30002"),
            "root": inspect_doc(user="0:0"),
            "uid below the range": inspect_doc(user="29999:29999"),
            "uid above the range": inspect_doc(user="31000:31000"),
            "no published port": inspect_doc(bindings=0),
            "two published ports": inspect_doc(bindings=2),
            "public address": inspect_doc(host_ip="203.0.113.7"),
            "wildcard address": inspect_doc(host_ip="0.0.0.0"),  # noqa: S104 (a refusal under test)
            "port not a number": inspect_doc(host_port="http"),
            "port zero": inspect_doc(host_port="0"),
        }
        for name, doc in cases.items():
            with self.subTest(name), self.assertRaises(PROG.RefusedError):
                PROG.site_from_inspect(doc)

    def test_a_refused_container_is_named_by_rule_only_and_the_rest_are_still_read(self) -> None:
        listing: list[dict[str, object]] = [{"Id": ID_A}, {"Id": ID_B}]
        docs: dict[str, object] = {
            ID_A: inspect_doc(user="0:0"),
            ID_B: inspect_doc(user="30002:30002"),
        }
        with DockerFixture(listing, docs) as docker:
            sites, refusals = PROG.collect_sites(docker.path, int(NOW))
        self.assertEqual([item.uid for item in sites], [30002])
        self.assertEqual(len(refusals), 1)
        self.assertNotIn(ID_A, refusals[0])
        self.assertNotIn("30001", refusals[0])


class Snapshot(unittest.TestCase):
    def write(self, directory: str, **override: object) -> Path:
        document: dict[str, object] = {
            "schema": PROG.SNAPSHOT_SCHEMA,
            "collected_at": int(NOW) - 5,
            "sites": [PROG.Site.as_json(site())],
        }
        document.update(override)
        path = Path(directory) / "snapshot.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_a_fresh_snapshot_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sites = PROG.load_snapshot(self.write(directory), NOW, 60)
        self.assertEqual([item.uid for item in sites], [30001])

    def test_every_unusable_snapshot_is_unavailable_and_never_an_empty_list(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cases: dict[str, Path] = {
                "stale": self.write(directory, collected_at=int(NOW) - 61),
                "future": self.write(directory, collected_at=int(NOW) + 60),
                "schema": self.write(directory, schema=1),
                "no time": self.write(directory, collected_at="now"),
                "bad entry": self.write(directory, sites=[{"uid": 1}]),
                "public address": self.write(
                    directory,
                    sites=[{**PROG.Site.as_json(site()), "host_ip": "203.0.113.7"}],
                ),
            }
            for name, path in cases.items():
                with self.subTest(name), self.assertRaises(PROG.SnapshotUnavailableError):
                    PROG.load_snapshot(path, NOW, 60)
            with self.subTest("missing"), self.assertRaises(PROG.SnapshotUnavailableError):
                PROG.load_snapshot(Path(directory) / "none.json", NOW, 60)
            broken = Path(directory) / "broken.json"
            broken.write_text("{", encoding="utf-8")
            with self.subTest("not JSON"), self.assertRaises(PROG.SnapshotUnavailableError):
                PROG.load_snapshot(broken, NOW, 60)

    def test_the_collector_writes_a_snapshot_the_reader_accepts(self) -> None:
        listing: list[dict[str, object]] = [{"Id": ID_A}]
        with (
            DockerFixture(listing, {ID_A: inspect_doc()}) as docker,
            tempfile.TemporaryDirectory() as out,
        ):
            target = Path(out) / "snapshot.json"
            self.assertEqual(PROG.run_collect(docker.path, target, int(NOW)), 0)
            sites = PROG.load_snapshot(target, NOW, 60)
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
        self.assertEqual([item.digest for item in sites], [DIGEST])

    def test_a_failed_socket_writes_nothing_so_the_old_snapshot_ages_out(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "snapshot.json"
            self.assertEqual(PROG.run_collect(str(Path(out) / "none.sock"), target, int(NOW)), 1)
            self.assertFalse(target.exists())


class ReadingASite(unittest.TestCase):
    def read(self, ghost: FakeGhost, uid: int = 30001) -> tuple[int, dict[str, object]]:
        status, body = PROG.read_site(uid, [site(port=ghost.port)], PROG.http_get, NOW)
        return int(status), cast("dict[str, object]", body)

    def test_a_healthy_site_reports_health_version_digest_and_its_own_uid(self) -> None:
        with FakeGhost() as ghost:
            status, body = self.read(ghost)
        self.assertEqual(status, 200)
        self.assertEqual(body["uid"], 30001)
        self.assertIs(body["healthy"], True)
        self.assertEqual(body["version"], VERSION)
        self.assertEqual(body["digest"], DIGEST)

    def test_only_exactly_200_is_healthy_and_a_redirect_is_not_followed(self) -> None:
        for front in (301, 302, 204, 404, 500, 503):
            with self.subTest(front), FakeGhost(front=front) as ghost:
                _, body = self.read(ghost)
                self.assertIs(body["healthy"], False)
                self.assertIsNone(body["version"])

    def test_a_site_that_does_not_answer_is_unhealthy(self) -> None:
        _, body = PROG.read_site(30001, [site()], fetch_none, NOW)
        self.assertIs(body["healthy"], False)

    def test_a_version_that_is_not_a_version_is_none_and_never_passed_on(self) -> None:
        for raw in (b"{", b"[]", b'{"site": {"version": 6}}', b'{"site": {"version": "x; rm"}}'):
            with self.subTest(raw), FakeGhost(site_body=raw) as ghost:
                _, body = self.read(ghost)
                self.assertIs(body["healthy"], True)
                self.assertIsNone(body["version"])

    def test_a_stopped_container_is_unhealthy_even_if_something_answers_its_port(self) -> None:
        with FakeGhost() as ghost:
            stopped = PROG.Site(**{**site(port=ghost.port).__dict__, "running": False})
            _, body = PROG.read_site(30001, [stopped], PROG.http_get, NOW)
        self.assertIs(body["healthy"], False)

    def test_an_unknown_uid_is_404_and_two_running_colours_are_409(self) -> None:
        self.assertEqual(PROG.read_site(30009, [site()], fetch_none, NOW)[0], 404)
        both = [site(colour="a", port=1), site(colour="b", port=2)]
        self.assertEqual(PROG.read_site(30001, both, fetch_none, NOW)[0], 409)

    def test_an_answer_never_says_there_are_no_errors(self) -> None:
        with FakeGhost() as ghost:
            _, body = self.read(ghost)
        errors = body["errors"]
        self.assertIsInstance(errors, dict)
        errors = cast("dict[str, object]", errors)
        self.assertIs(errors["available"], False)
        for forbidden in ("count", "lines", "since", "items", "errors"):
            self.assertNotIn(forbidden, errors)
        for key in ("count", "error_count", "errors_since"):
            self.assertNotIn(key, body)

    def test_a_tag_pinned_site_reports_a_null_digest(self) -> None:
        with FakeGhost() as ghost:
            _, body = PROG.read_site(
                30001, [site(port=ghost.port, digest=None)], PROG.http_get, NOW
            )
        self.assertIsNone(body["digest"])


class Serving(unittest.TestCase):
    def serve(
        self, snapshot: Path, clock: Callable[[], float] = lambda: NOW
    ) -> tuple[http.server.HTTPServer, int]:
        config = PROG.ReaderConfig(snapshot=snapshot, max_age=60, fetch=PROG.http_get, clock=clock)
        server = PROG.PrivateServer(("127.0.0.1", 0), PROG.make_handler(config))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, server.server_address[1]

    def get(self, port: int, path: str, method: str = "GET") -> tuple[int, dict[str, object]]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request(method, path)
            response = connection.getresponse()
            raw = response.read()
            document = json.loads(raw) if raw.startswith(b"{") else {}
            return response.status, cast("dict[str, object]", document)
        finally:
            connection.close()

    def test_end_to_end_a_site_is_read_over_http_from_snapshot_and_live_probe(self) -> None:
        with FakeGhost() as ghost, tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            document = {
                "schema": PROG.SNAPSHOT_SCHEMA,
                "collected_at": int(NOW),
                "sites": [PROG.Site.as_json(site(port=ghost.port))],
            }
            path.write_text(json.dumps(document), encoding="utf-8")
            server, port = self.serve(path)
            try:
                status, body = self.get(port, "/v1/sites/30001?since=1799990000")
                self.assertEqual(status, 200)
                self.assertEqual(body["uid"], 30001)
                self.assertIs(body["healthy"], True)
                self.assertEqual(body["version"], VERSION)
                self.assertEqual(body["digest"], DIGEST)
                self.assertEqual(body["errors"], {"available": False, "reason": "not-collected"})
                self.assertIsNone(body["databaseClient"])
                self.assertEqual(self.get(port, "/v1/sites/30002")[0], 404)
                self.assertEqual(self.get(port, "/v1/status")[1], {"contract": 1, "sites": 1})
            finally:
                server.shutdown()
                server.server_close()

    def test_no_snapshot_is_503_never_an_empty_success(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            server, port = self.serve(Path(directory) / "none.json")
            try:
                for path in ("/v1/sites/30001", "/v1/status"):
                    status, body = self.get(port, path)
                    self.assertEqual(status, 503)
                    self.assertEqual(body["error"], "snapshot-unavailable")
                    self.assertNotIn("sites", body)
            finally:
                server.shutdown()
                server.server_close()

    def test_a_snapshot_that_ages_while_the_reader_runs_turns_into_503(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            path.write_text(
                json.dumps({"schema": PROG.SNAPSHOT_SCHEMA, "collected_at": int(NOW), "sites": []}),
                encoding="utf-8",
            )
            clock = [NOW]
            server, port = self.serve(path, lambda: clock[0])
            try:
                self.assertEqual(self.get(port, "/v1/status")[0], 200)
                clock[0] = NOW + 61
                self.assertEqual(self.get(port, "/v1/status")[0], 503)
            finally:
                server.shutdown()
                server.server_close()

    def test_bad_paths_queries_and_methods_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            server, port = self.serve(Path(directory) / "none.json")
            try:
                for path in (
                    "/",
                    "/v1/sites",
                    "/v1/sites/3000",
                    "/v1/sites/30001/x",
                    "/v1/sites/abcde",
                ):
                    with self.subTest(path):
                        self.assertEqual(self.get(port, path)[0], 404)
                for path in (
                    "/v1/sites/30001?since=-1",
                    "/v1/sites/30001?since=1&x=2",
                    "/v1/status?x=1",
                ):
                    with self.subTest(path):
                        self.assertEqual(self.get(port, path)[0], 400)
                for method in ("POST", "PUT", "DELETE"):
                    with self.subTest(method):
                        self.assertGreaterEqual(self.get(port, "/v1/status", method)[0], 400)
            finally:
                server.shutdown()
                server.server_close()


T0 = 1_799_999_000
LOGS_GET = f"/containers/{ID_A}/logs?stdout=true&stderr=true&timestamps=true"


class ReadingTheLog(unittest.TestCase):
    def test_error_lines_are_counted_from_the_window_and_other_levels_are_not(self) -> None:
        body = frame(
            log_line(T0, 30),
            log_line(T0 + 10, 50),
            log_line(T0 + 20, 40),
            log_line(T0 + 30, 60),
        )
        reading = PROG.log_reading(body, int(NOW))
        self.assertTrue(reading.ok)
        self.assertEqual(reading.oldest, T0)
        self.assertEqual(reading.errors, (T0 + 10, T0 + 30))
        self.assertEqual(
            PROG.errors_answer(reading, T0 + 15, NOW),
            {"available": True, "count": 1, "since": T0 + 15},
        )
        self.assertEqual(PROG.errors_answer(reading, T0, NOW)["count"], 2)
        self.assertEqual(PROG.errors_answer(reading, T0 + 31, NOW)["count"], 0)

    def test_a_window_the_log_does_not_cover_is_unavailable_and_never_zero(self) -> None:
        reading = PROG.log_reading(frame(log_line(T0 + 100, 50)), int(NOW))
        answer = PROG.errors_answer(reading, T0 + 50, NOW)
        self.assertEqual(answer, {"available": False, "reason": "window-before-log"})

    def test_a_log_that_has_rotated_out_the_start_of_the_window_is_unavailable(self) -> None:
        body = frame(log_line(T0 + 500, 50), log_line(T0 + 600, 30))
        answer = PROG.errors_answer(PROG.log_reading(body, int(NOW)), T0, NOW)
        self.assertEqual(answer, {"available": False, "reason": "window-before-log"})

    def test_an_empty_log_is_unavailable_and_never_zero(self) -> None:
        reading = PROG.log_reading(b"", int(NOW))
        self.assertEqual(
            PROG.errors_answer(reading, T0, NOW), {"available": False, "reason": "no-log-lines"}
        )

    def test_every_unknown_format_is_unparsable_and_never_zero(self) -> None:
        cut = bytearray(frame(log_line(T0, 50)))
        cut[7] = 200  # the declared size no longer matches the payload
        cases = {
            "plain text": frame(f"{log_line(T0, None, 'plain words')}"),
            "no timestamp": frame(json.dumps({"level": 50})),
            "JSON array": frame(log_line(T0, None, "[1]")),
            "no level": frame(log_line(T0, None, json.dumps({"msg": "x"}))),
            "boolean level": frame(log_line(T0, None, json.dumps({"level": True}))),
            "string level": frame(log_line(T0, None, json.dumps({"level": "error"}))),
            "not UTF-8": bytes([1, 0, 0, 0, 0, 0, 0, 2, 0xFF, 0xFE]) + b"\n",
            "bad frame kind": bytes([3, 0, 0, 0, 0, 0, 0, 0]),
            "bad frame zeros": bytes([1, 9, 0, 0, 0, 0, 0, 0]),
            "cut frame": bytes(cut),
            "short header": bytes([1, 0, 0]),
        }
        for name, body in cases.items():
            with self.subTest(name):
                reading = PROG.log_reading(body, int(NOW))
                self.assertFalse(reading.ok)
                self.assertEqual(reading.reason, "unparsable-format")
                self.assertEqual(
                    PROG.errors_answer(reading, T0, NOW),
                    {"available": False, "reason": "unparsable-format"},
                )

    def test_stdout_and_stderr_frames_are_both_read(self) -> None:
        body = frame(log_line(T0, 50), kind=1) + frame(log_line(T0 + 1, 50), kind=2)
        self.assertEqual(PROG.log_reading(body, int(NOW)).errors, (T0, T0 + 1))

    def test_a_window_with_no_since_or_a_window_ahead_of_the_clock_is_unavailable(self) -> None:
        reading = PROG.log_reading(frame(log_line(T0, 50)), int(NOW))
        self.assertEqual(
            PROG.errors_answer(reading, None, NOW), {"available": False, "reason": "no-window"}
        )
        self.assertEqual(
            PROG.errors_answer(reading, int(NOW) + 1, NOW),
            {"available": False, "reason": "window-ahead-of-clock"},
        )

    def test_errors_older_than_the_retention_are_dropped_and_windows_before_it_refused(
        self,
    ) -> None:
        now = int(NOW)
        old = now - PROG.LOG_RETENTION_SECONDS - 100
        reading = PROG.log_reading(frame(log_line(old, 50), log_line(T0, 50)), now)
        self.assertEqual(reading.errors, (T0,))
        self.assertEqual(
            PROG.errors_answer(reading, old + 50, NOW),
            {"available": False, "reason": "window-beyond-retention"},
        )
        self.assertEqual(PROG.errors_answer(reading, T0, NOW)["count"], 1)

    def test_the_cap_on_kept_errors_moves_the_retained_start_past_what_it_drops(self) -> None:
        with mock.patch.object(PROG, "MAX_ERROR_STAMPS", 2):
            reading = PROG.log_reading(
                frame(log_line(T0, 50), log_line(T0 + 1, 50), log_line(T0 + 2, 50)), int(NOW)
            )
        self.assertEqual(reading.errors, (T0 + 1, T0 + 2))
        self.assertEqual(reading.retained_from, T0 + 1)
        self.assertEqual(
            PROG.errors_answer(reading, T0, NOW),
            {"available": False, "reason": "window-beyond-retention"},
        )
        self.assertEqual(PROG.errors_answer(reading, T0 + 1, NOW)["count"], 2)

    def test_a_log_over_the_size_cap_is_unavailable_and_a_missing_log_is_unreadable(self) -> None:
        big = frame(log_line(T0, 50), log_line(T0 + 1, 50))
        with (
            mock.patch.object(PROG, "MAX_DOCKER_LOG_BODY", 10),
            DockerFixture([{"Id": ID_A}], {ID_A: inspect_doc()}, {ID_A: big}) as docker,
        ):
            too_large = PROG.read_log(docker.path, ID_A, int(NOW))
        self.assertEqual(too_large.reason, "log-too-large")
        with DockerFixture([{"Id": ID_A}], {ID_A: inspect_doc()}, {}) as docker:
            missing = PROG.read_log(docker.path, ID_A, int(NOW))
            sites, refusals = PROG.collect_sites(docker.path, int(NOW))
        self.assertEqual(missing.reason, "source-unreadable")
        self.assertEqual(refusals, [])
        self.assertEqual(sites[0].log.reason, "source-unreadable")

    def test_a_snapshot_never_copies_a_log_line_or_an_environment_value(self) -> None:
        env = ["DATABASE_PASSWORD=SECRET-ENV-VALUE", "database__client=mysql2"]
        body = frame(log_line(T0, 50, json.dumps({"level": 50, "msg": "SECRET-LOG-TEXT"})))
        with (
            DockerFixture([{"Id": ID_A}], {ID_A: inspect_doc(env=env)}, {ID_A: body}) as docker,
            tempfile.TemporaryDirectory() as out,
        ):
            target = Path(out) / "snapshot.json"
            self.assertEqual(PROG.run_collect(docker.path, target, int(NOW)), 0)
            text = target.read_text(encoding="utf-8")
            sites = PROG.load_snapshot(target, NOW, 60)
        self.assertNotIn("SECRET", text)
        self.assertNotIn("mysql2", text.replace('"database_client":"mysql2"', ""))
        self.assertEqual(sites[0].database_client, "mysql2")
        self.assertEqual(sites[0].log.errors, (T0,))
        answer = PROG.errors_answer(sites[0].log, T0, NOW)
        self.assertEqual(answer, {"available": True, "count": 1, "since": T0})
        self.assertNotIn("SECRET", json.dumps(answer))


class DatabaseClient(unittest.TestCase):
    def test_only_the_three_known_clients_are_reported(self) -> None:
        cases = {
            "database__client=sqlite3": "sqlite3",
            "database__client=mysql": "mysql",
            "database__client=mysql2": "mysql2",
            "database__client=postgres": None,
            "database__client=": None,
            "database__client=MYSQL": None,
        }
        for entry, expected in cases.items():
            with self.subTest(entry):
                self.assertEqual(PROG.database_client_of({"Env": [entry]}), expected)
        self.assertIsNone(PROG.database_client_of({}))
        self.assertIsNone(PROG.database_client_of({"Env": "database__client=mysql"}))
        self.assertIsNone(PROG.database_client_of({"Env": ["x=database__client=mysql"]}))

    def test_a_site_carries_its_running_containers_database_client(self) -> None:
        found = PROG.site_from_inspect(inspect_doc(env=["database__client=sqlite3"]))
        self.assertEqual(found.database_client, "sqlite3")

    def test_the_answer_carries_the_database_client_and_nothing_else_from_the_environment(
        self,
    ) -> None:
        with FakeGhost() as ghost:
            status, body = PROG.read_site(
                30001,
                [PROG.Site(**{**site(port=ghost.port).__dict__, "database_client": "sqlite3"})],
                PROG.http_get,
                NOW,
            )
        self.assertEqual(status, 200)
        self.assertEqual(body["databaseClient"], "sqlite3")
        self.assertNotIn("env", json.dumps(body).lower())


class ReadingSnapshotRefusals(unittest.TestCase):
    def test_a_snapshot_entry_with_an_unknown_client_or_log_shape_is_unavailable(self) -> None:
        good = PROG.Site.as_json(site())
        bad_log = {
            "ok": False,
            "reason": "made-up",
            "oldest": None,
            "errors": [],
            "retained_from": 0,
        }
        cases = {
            "unknown client": {**good, "database_client": "postgres"},
            "client not text": {**good, "database_client": ["mysql"]},
            "ok not a bool": {**good, "log": {**good["log"], "ok": "yes"}},
            "unknown reason": {**good, "log": bad_log},
            "ok with a reason": {**good, "log": {**good["log"], "ok": True, "reason": "x"}},
            "not ok without a reason": {
                **good,
                "log": {**good["log"], "ok": False, "reason": None},
            },
            "error time not a number": {**good, "log": {**good["log"], "errors": ["x"]}},
            "reason not text": {**good, "log": {**good["log"], "reason": ["x"]}},
        }
        with tempfile.TemporaryDirectory() as directory:
            for name, entry in cases.items():
                document = {
                    "schema": PROG.SNAPSHOT_SCHEMA,
                    "collected_at": int(NOW) - 5,
                    "sites": [entry],
                }
                path = Path(directory) / "snapshot.json"
                path.write_text(json.dumps(document), encoding="utf-8")
                with self.subTest(name), self.assertRaises(PROG.SnapshotUnavailableError):
                    PROG.load_snapshot(path, NOW, 60)

    def test_an_answer_is_unavailable_when_the_window_reading_is_refused_by_the_reader(
        self,
    ) -> None:
        good = PROG.Site.as_json(site())
        document = {
            "schema": PROG.SNAPSHOT_SCHEMA,
            "collected_at": int(NOW) - 5,
            "sites": [
                {
                    **good,
                    "log": {**good["log"], "ok": True, "reason": None, "oldest": None},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            sites = PROG.load_snapshot(path, NOW, 60)
        self.assertEqual(
            PROG.errors_answer(sites[0].log, T0, NOW),
            {"available": False, "reason": "no-log-lines"},
        )


class Reading(Protocol):
    rotation_free: bool


class CoverageFromCreation(unittest.TestCase):
    """A moved site's new container: its log begins later, but nothing was rotated away."""

    def collect(self, doc: dict[str, object], body: bytes) -> Reading:
        with DockerFixture([{"Id": ID_A}], {ID_A: doc}, {ID_A: body}) as docker:
            sites, refusals = PROG.collect_sites(docker.path, int(NOW))
        self.assertEqual(refusals, [])
        return cast("Reading", sites[0].log)

    def test_a_window_before_a_moved_container_is_counted_from_its_creation(self) -> None:
        created = T0 - 100
        doc = inspect_doc(created=iso(created), log_config=json_file("10m"))
        body = frame(log_line(T0 + 5, 50), log_line(T0 + 20, 30), log_line(T0 + 50, 50))
        reading = self.collect(doc, body)
        self.assertTrue(reading.rotation_free)
        self.assertEqual(
            PROG.errors_answer(reading, T0 - 50, NOW),
            {"available": True, "count": 2, "since": T0 - 50},
        )
        self.assertEqual(PROG.errors_answer(reading, T0 + 10, NOW)["count"], 1)

    def test_a_rotated_log_still_answers_unavailable_before_its_start(self) -> None:
        # The cap is 100 bytes, so any real log is far past the one-eighth bound and may have
        # rotated: the window before its first line is unavailable, never counted.
        doc = inspect_doc(created=iso(T0 - 100), log_config=json_file("100"))
        body = frame(log_line(T0 + 5, 50), log_line(T0 + 20, 30))
        reading = self.collect(doc, body)
        self.assertFalse(reading.rotation_free)
        self.assertEqual(
            PROG.errors_answer(reading, T0 - 50, NOW),
            {"available": False, "reason": "window-before-log"},
        )

    def test_without_a_known_creation_or_size_cap_the_window_before_the_log_is_held(self) -> None:
        body = frame(log_line(T0 + 5, 50))
        cases = {
            "no Created": inspect_doc(log_config=json_file("10m")),
            "no log config": inspect_doc(created=iso(T0 - 100)),
            "another driver": inspect_doc(
                created=iso(T0 - 100), log_config={"Type": "journald", "Config": {}}
            ),
            "no size cap": inspect_doc(
                created=iso(T0 - 100),
                log_config={"Type": "json-file", "Config": {"max-file": "3"}},
            ),
            "size not a number": inspect_doc(created=iso(T0 - 100), log_config=json_file("lots")),
        }
        for name, doc in cases.items():
            with self.subTest(name):
                reading = self.collect(doc, body)
                self.assertFalse(reading.rotation_free)
                self.assertEqual(
                    PROG.errors_answer(reading, T0 - 50, NOW),
                    {"available": False, "reason": "window-before-log"},
                )

    def test_the_size_and_time_readers_take_only_their_forms(self) -> None:
        self.assertEqual(PROG.size_bytes("10m"), 10 * 1024 * 1024)
        self.assertEqual(PROG.size_bytes("2k"), 2048)
        self.assertEqual(PROG.size_bytes("1g"), 1024**3)
        self.assertEqual(PROG.size_bytes("512"), 512)
        for bad in ("10x", "", "-1m", 10, None, "1e3"):
            with self.subTest(bad):
                self.assertIsNone(PROG.size_bytes(bad))
        self.assertEqual(PROG.stamp_epoch(iso(T0)), T0)
        self.assertIsNone(PROG.stamp_epoch("yesterday"))
        self.assertIsNone(PROG.stamp_epoch(None))

    def test_a_snapshot_whose_rotation_flag_is_not_a_boolean_is_unavailable(self) -> None:
        good = PROG.Site.as_json(site())
        entry = {**good, "log": {**good["log"], "rotation_free": "yes"}}
        document = {"schema": PROG.SNAPSHOT_SCHEMA, "collected_at": int(NOW) - 5, "sites": [entry]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaises(PROG.SnapshotUnavailableError):
                PROG.load_snapshot(path, NOW, 60)


class ListenAddress(unittest.TestCase):
    def test_only_private_and_loopback_ipv4_literals_are_allowed(self) -> None:
        for good in ("10.20.1.5", "172.16.0.1", "172.31.255.254", "192.168.1.1", "127.0.0.1"):
            with self.subTest(good):
                self.assertTrue(PROG.listen_address_ok(good))
        for bad in (
            "0.0.0.0",  # noqa: S104 (a refusal under test)
            "::",
            "::1",
            "",
            "localhost",
            "8.8.8.8",
            "172.32.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "10.20.1.5/8",
            " 10.20.1.5",
        ):
            with self.subTest(bad):
                self.assertFalse(PROG.listen_address_ok(bad))

    def test_serve_refuses_a_wildcard_before_it_opens_a_socket(self) -> None:
        config = PROG.ReaderConfig(
            snapshot=Path("/nonexistent"), max_age=60, fetch=fetch_none, clock=lambda: NOW
        )
        self.assertEqual(PROG.run_serve("0.0.0.0", 1, config), 2)  # noqa: S104 (the refusal under test)

    def test_an_access_log_line_is_never_written(self) -> None:
        config = PROG.ReaderConfig(
            snapshot=Path("/nonexistent"), max_age=60, fetch=fetch_none, clock=lambda: NOW
        )
        handler = PROG.make_handler(config)
        self.assertIs(handler.log_message(None, "%s", "/v1/sites/30001"), None)


def unit(name: str) -> str:
    return (FILES / name).read_text(encoding="utf-8")


def variable(path: Path, name: str) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    raise KeyError(name)


class TheUnitsAndTheRole(unittest.TestCase):
    def test_the_role_is_off_unless_it_is_turned_on_and_every_task_waits_on_that(self) -> None:
        self.assertEqual(variable(ROLE_DEFAULTS, "probe_reader_enabled"), "false")
        tasks = ROLE_TASKS.read_text(encoding="utf-8")
        self.assertIn("when: probe_reader_enabled | bool", tasks)
        inner = (ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8")
        self.assertNotIn("probe_reader_enabled", inner)

    def test_the_network_facing_unit_has_no_docker_and_the_docker_unit_has_no_network(self) -> None:
        serve = unit("branchleft-probe-reader.service")
        collect = unit("branchleft-probe-collect.service")
        for forbidden in (
            "SupplementaryGroups",
            "Group=docker",
            "ReadWritePaths",
            "--docker-socket",
        ):
            self.assertNotIn(forbidden, serve)
        self.assertIn("InaccessiblePaths=-/run/docker.sock", serve)
        self.assertIn("User=branchleft-probe\n", serve)
        self.assertIn("NoNewPrivileges=true\n", serve)
        self.assertNotIn("AmbientCapabilities", serve)
        self.assertIsNotNone(re.search(r"(?m)^CapabilityBoundingSet=$", serve))
        self.assertIn("IPAddressDeny=any\n", serve)
        self.assertIn("RestrictAddressFamilies=AF_INET\n", serve)
        self.assertIn("ProtectSystem=strict\n", serve)
        for need in (
            "PrivateNetwork=true\n",
            "IPAddressDeny=any\n",
            "RestrictAddressFamilies=AF_UNIX\n",
            "CapabilityBoundingSet=\n",
            "NoNewPrivileges=true\n",
            "ProtectSystem=strict\n",
        ):
            self.assertIn(need, collect)
        self.assertIsNone(re.search(r"(?<![0-9.])0[.]0[.]0[.]0", serve))

    def test_the_production_units_empty_the_capability_set_and_only_the_test_scenario_may_not(
        self,
    ) -> None:
        for name in ("branchleft-probe-reader.service", "branchleft-probe-collect.service"):
            self.assertIsNotNone(re.search(r"(?m)^CapabilityBoundingSet=$", unit(name)), name)
        install = (ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8")
        self.assertNotIn(".service.d", install)
        self.assertNotIn("CapabilityBoundingSet", install)
        self.assertNotIn("templates", install)
        shipped = [
            path for path in ROLE.rglob("*") if path.is_file() and "molecule" not in path.parts
        ]
        for path in shipped:
            if path.suffix == ".yml" or path.name == "branchleft-probe-reader.service":
                self.assertNotIn(
                    "CAP_SYS_ADMIN",
                    path.read_text(encoding="utf-8"),
                    path.name,
                )
        scenario = (ROLE / "molecule" / "default" / "molecule.yml").read_text(encoding="utf-8")
        self.assertNotIn("SYS_ADMIN", scenario)
        self.assertIsNone(re.search(r"(?m)^\s*privileged:", scenario))
        self.assertFalse(list((ROLE / "molecule").rglob("*.service.d")))

    def test_the_units_and_the_roles_vars_name_the_same_places_and_port(self) -> None:
        program = variable(ROLE_VARS, "probe_reader_program")
        directory = variable(ROLE_VARS, "probe_reader_state_dir")
        port = variable(ROLE_VARS, "probe_reader_port")
        env_file = variable(ROLE_VARS, "probe_reader_env_file")
        serve = unit("branchleft-probe-reader.service")
        collect = unit("branchleft-probe-collect.service")
        self.assertIn(f"ExecStart={program} serve ", serve)
        self.assertIn(f"--port {port}", serve)
        self.assertIn(f"EnvironmentFile={env_file}", serve)
        self.assertIn(f"--snapshot {directory}/snapshot.json", serve)
        self.assertIn(f"ExecStart={program} collect ", collect)
        self.assertIn(f"--output {directory}/snapshot.json", collect)
        self.assertIn(f"ReadWritePaths={directory}\n", collect)
        self.assertEqual(PROG.DEFAULT_SNAPSHOT, f"{directory}/snapshot.json")
        self.assertIn(f"--listen-address ${{{variable_name()}}}", serve)

    def test_the_program_holds_no_tenant_name_and_no_work_item_reference(self) -> None:
        text = PROGRAM.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\bworkspace#|\b#[0-9]{3,5}\b", text))
        self.assertNotIn("ghost-tenant", text)

    def test_the_program_can_only_open_a_unix_socket_to_docker_and_binds_one_address(self) -> None:
        text = PROGRAM.read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r'\.request\(\s*"GET"', text)), 2)
        self.assertNotIn('"POST"', text)
        self.assertNotIn('"DELETE"', text)
        self.assertEqual(len(re.findall(r"socket\.AF_UNIX", text)), 1)
        self.assertIsNotNone(socket)


def variable_name() -> str:
    return "PROBE_READER_LISTEN_ADDRESS"


if __name__ == "__main__":
    unittest.main()

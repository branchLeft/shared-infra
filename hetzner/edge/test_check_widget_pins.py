"""Tests for check_widget_pins.py. The live check runs in CI as a separate step."""

from __future__ import annotations

import io
import json
import socket
import unittest
import urllib.error

from check_widget_pins import (
    DEFAULT_DOCKERFILE,
    RETRY_DELAYS,
    check,
    fetch_bytes_with_retry,
    parse_dockerfile,
    sha256_hex,
    sha384_sri,
)

COMMIT = "7863b17996a9e59bf74b157339487c2a2a71faf2"
FILES = {
    "admin-toolbar.min.js": b"admin toolbar bytes",
    "announcement-bar.min.js": b"announcement bar bytes",
    "comments-ui.min.js": b"comments bytes",
    "portal.min.js": b"portal bytes",
    "signup-form.min.js": b"signup bytes",
    "sodo-search.min.css": b"sodo css bytes",
    "sodo-search.min.js": b"sodo js bytes",
}


def dockerfile_for(files: dict[str, bytes], commit: str = COMMIT) -> str:
    lines = [
        f"ARG WIDGET_SOURCE_COMMIT={commit}",
        "ARG WIDGET_BASE_URL=https://raw.githubusercontent.com/branchLeft/ghost-platform/${WIDGET_SOURCE_COMMIT}/widgets/dist",
    ]
    for name, data in sorted(files.items()):
        lines.append(
            f"ADD --checksum=sha256:{sha256_hex(data)} --chmod=0644 "
            f"${{WIDGET_BASE_URL}}/{name} /srv/bl-assets/{name}"
        )
    return "\n".join(lines) + "\n"


def pins_for(files: dict[str, bytes]) -> str:
    bundles = [
        {
            "servedPath": f"/bl-assets/{name}",
            "sha384": sha384_sri(data),
            "bytes": len(data),
        }
        for name, data in sorted(files.items())
    ]
    return json.dumps({"bundles": bundles})


def serve(files: dict[str, bytes]):
    def fetch(_commit: str, name: str) -> bytes:
        return files[name]

    return fetch


class WidgetPinsTest(unittest.TestCase):
    def test_matching_edge_and_pins_pass(self) -> None:
        problems = check(dockerfile_for(FILES), pins_for(FILES), serve(FILES))
        self.assertEqual(problems, [])

    def test_real_dockerfile_names_seven_files_and_one_commit(self) -> None:
        parsed = parse_dockerfile(DEFAULT_DOCKERFILE.read_text(encoding="utf-8"))
        self.assertEqual(len(parsed.sha256_by_name), 7)
        self.assertRegex(parsed.commit, r"^[0-9a-f]{40}$")

    def test_sabotaged_sha256_in_edge_is_red(self) -> None:
        tampered = dict(FILES)
        tampered["portal.min.js"] = b"a different portal"
        problems = check(dockerfile_for(FILES), pins_for(FILES), serve(tampered))
        self.assertTrue(any("portal.min.js: edge Dockerfile sha256" in p for p in problems), problems)

    def test_sha384_drift_in_pins_is_red(self) -> None:
        pins = json.loads(pins_for(FILES))
        pins["bundles"][0]["sha384"] = "sha384-" + "A" * 64
        problems = check(dockerfile_for(FILES), json.dumps(pins), serve(FILES))
        self.assertTrue(any("pins.json sha384" in p for p in problems), problems)

    def test_size_drift_in_pins_is_red(self) -> None:
        pins = json.loads(pins_for(FILES))
        pins["bundles"][1]["bytes"] = 1
        problems = check(dockerfile_for(FILES), json.dumps(pins), serve(FILES))
        self.assertTrue(any("pins.json bytes" in p for p in problems), problems)

    def test_file_added_to_edge_only_is_red(self) -> None:
        extra = dict(FILES)
        extra["extra.min.js"] = b"extra"
        problems = check(dockerfile_for(extra), pins_for(FILES), serve(FILES))
        self.assertTrue(any("file list differs" in p for p in problems), problems)

    def test_unrecognised_add_line_is_refused(self) -> None:
        text = dockerfile_for(FILES) + "ADD https://example.test/x.js /srv/bl-assets/x.js\n"
        with self.assertRaises(ValueError):
            parse_dockerfile(text)

    def test_missing_commit_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_dockerfile(dockerfile_for(FILES).replace("ARG WIDGET_SOURCE_COMMIT", "ARG OTHER"))


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://raw.githubusercontent.com/x", code, "msg", None, None)


class ScriptedOpener:
    """Replays a list: exceptions are raised, anything else is returned as a response body.

    Like urllib.request.urlopen, the timeout is keyword-only here: a positional second
    argument would be taken as the request body (urlopen's `data`), which is a POST.
    """

    def __init__(self, script: list[object]) -> None:
        self.script = list(script)
        self.calls = 0
        self.timeouts: list[float] = []

    def __call__(self, url: str, *, timeout: float, data: bytes | None = None) -> io.BytesIO:
        self.calls += 1
        self.timeouts.append(timeout)
        if data is not None:
            raise AssertionError("fetch must be a GET: no request body")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return io.BytesIO(item)  # type: ignore[arg-type]


class FetchRetryTest(unittest.TestCase):
    def run_fetch(self, script: list[object]) -> tuple[bytes | None, BaseException | None, ScriptedOpener, list[float]]:
        opener = ScriptedOpener(script)
        sleeps: list[float] = []
        try:
            data = fetch_bytes_with_retry("https://example.test/f", opener=opener, sleep=sleeps.append)
            return data, None, opener, sleeps
        except BaseException as exc:  # noqa: BLE001 - the test inspects what escaped
            return None, exc, opener, sleeps

    def test_503_then_success_returns_bytes(self) -> None:
        data, error, opener, sleeps = self.run_fetch([http_error(503), b"ok"])
        self.assertEqual(data, b"ok")
        self.assertIsNone(error)
        self.assertEqual(opener.calls, 2)
        self.assertEqual(sleeps, [RETRY_DELAYS[0]])

    def test_timeouts_and_connection_errors_are_retried(self) -> None:
        script: list[object] = [
            urllib.error.URLError(socket.timeout("timed out")),
            ConnectionResetError("reset"),
            TimeoutError("read timed out"),
            b"ok",
        ]
        data, error, opener, sleeps = self.run_fetch(script)
        self.assertEqual(data, b"ok")
        self.assertIsNone(error)
        self.assertEqual(opener.calls, 4)
        self.assertEqual(sleeps, list(RETRY_DELAYS[:3]))

    def test_persistent_503_raises_after_every_attempt(self) -> None:
        script: list[object] = [http_error(503)] * (len(RETRY_DELAYS) + 1)
        data, error, opener, sleeps = self.run_fetch(script)
        self.assertIsNone(data)
        self.assertIsInstance(error, urllib.error.HTTPError)
        self.assertEqual(error.code, 503)
        self.assertEqual(opener.calls, len(RETRY_DELAYS) + 1)
        self.assertEqual(sleeps, list(RETRY_DELAYS))

    def test_fetch_passes_timeout_as_keyword_not_request_body(self) -> None:
        data, error, opener, _sleeps = self.run_fetch([b"ok"])
        self.assertEqual(data, b"ok")
        self.assertIsNone(error)
        self.assertEqual(opener.timeouts, [60])

    def test_404_fails_at_once_without_retry(self) -> None:
        data, error, opener, sleeps = self.run_fetch([http_error(404), b"never read"])
        self.assertIsNone(data)
        self.assertIsInstance(error, urllib.error.HTTPError)
        self.assertEqual(error.code, 404)
        self.assertEqual(opener.calls, 1)
        self.assertEqual(sleeps, [])

    def test_other_4xx_fails_at_once_without_retry(self) -> None:
        data, error, opener, sleeps = self.run_fetch([http_error(403), b"never read"])
        self.assertIsNone(data)
        self.assertEqual(getattr(error, "code", None), 403)
        self.assertEqual(opener.calls, 1)
        self.assertEqual(sleeps, [])

    def test_digest_mismatch_is_not_retried(self) -> None:
        calls: list[str] = []

        def fetch(_commit: str, name: str) -> bytes:
            calls.append(name)
            return b"tampered bytes"

        problems = check(dockerfile_for(FILES), pins_for(FILES), fetch)
        self.assertTrue(problems)
        self.assertEqual(len(calls), len(FILES))
        self.assertEqual(len(set(calls)), len(FILES))


if __name__ == "__main__":
    unittest.main()

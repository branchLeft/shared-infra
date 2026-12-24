"""Unit tests that hold the picture reader's unit, folder, limits and switches to the role.

The reader is a container that opens pictures and can reach nothing. These tests read the real
template and the real task files, never a copy, and every control named here was run red on a
sabotaged copy and green on the file as shipped. The reader's health is checked over a real unix
socket served by this file, not a stand-in.
"""

import copy
import http.server
import json
import shutil
import socket
import socketserver
import tempfile
import threading
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import cast

import storage_gateway_probe as probe
from test_storage_gateway import (
    CONTAINER_ENV_TEMPLATE,
    ROLE,
    env_names,
    exec_start,
    gateway_unit,
    inputs,
    render,
    role_defaults,
    role_vars,
    tasks,
    unit_findings,
)

READER_TEMPLATE = ROLE / "templates" / "picture-reader.service.j2"
TMPFILES = ROLE / "files" / "branchleft-picture-reader.conf"
READER_TASKS = ROLE / "tasks" / "_picture_reader.yml"
# The gateway's own account numeric id, as the role derives it (test_storage_gateway.inputs).
GATEWAY_UID = str(inputs()["storage_gateway_uid"])
READER_UID = "998"
READER_GID = "995"
# One child's measured memory (the Opus review), the two children the pool runs at once, and the
# parent process's allowance; the host is 4 GB and runs the gateway too.
CHILD_MIB = 705
PARENT_ALLOWANCE_MIB = 50
HOST_MIB = 4096
CLAUSE = (
    "storage_gateway_picture_reader_enabled | bool or not (storage_gateway_picture_check | bool)"
)


def reader_unit(text: str | None = None) -> str:
    """Return the reader unit, rendered with the test's ids (or the given text, the same way)."""
    source = READER_TEMPLATE.read_text(encoding="utf-8") if text is None else text
    rendered = render(
        source,
        {"storage_gateway_reader_uid": READER_UID, "storage_gateway_reader_gid": READER_GID},
    )
    # Comments are not directives: a sabotage must change a directive, not the header's prose.
    return "\n".join(line for line in rendered.splitlines() if not line.startswith("#")) + "\n"


def _values(words: list[str], flag: str) -> list[str]:
    """Return the word after each occurrence of a flag."""
    return [words[i + 1] for i, w in enumerate(words[:-1]) if w == flag]


def reader_findings(text: str) -> list[str]:
    """Return what is wrong with the reader's unit, one finding each; empty when sound."""
    found: list[str] = []
    command = exec_start(text)
    words = command.split()
    if _values(words, "--network") != ["none"]:
        found.append("the reader is not run on exactly the none network")
    for flag in (
        "--publish", "-p", "--publish-all", "-P", "--privileged", "--cap-add", "--device",
        "--net", "--pid", "--ipc", "--env", "-e", "--env-file", "--mount", "--volumes-from",
        "--network-alias", "--add-host", "--link",
    ):  # fmt: skip
        if flag in words or any(w.startswith(f"{flag}=") for w in words):
            found.append(f"the reader is run with {flag}")
    for flag in ("--read-only", "--cap-drop", "--no-healthcheck"):
        if flag not in words:
            found.append(f"the reader is run without {flag}")
    if _values(words, "--cap-drop") != ["ALL"]:
        found.append("the reader does not drop every capability")
    if "no-new-privileges" not in command:
        found.append("the reader does not set no-new-privileges")
    users = _values(words, "--user")
    if users != [f"{READER_UID}:{READER_GID}"]:
        found.append("the reader does not run as its own account")
    if users and users[0].split(":")[0] in {"0", GATEWAY_UID}:
        found.append("the reader runs as root or as the gateway's account")
    limits = _values(words, "--memory")
    swap = _values(words, "--memory-swap")
    if not limits or swap != limits:
        found.append("the reader has no memory limit, or swap is not held to it")
    if not any(w.startswith("--pids-limit") for w in words) or not any(
        w.startswith("--cpus") for w in words
    ):
        found.append("the reader has no process or CPU limit")
    socket_dir = str(role_vars()["storage_gateway_reader_socket_dir"])
    if _values(words, "--volume") != [f"{socket_dir}:{socket_dir}:rw"]:
        found.append("the reader mounts more than its socket's folder")
    if "docker.sock" in text:
        found.append("the Docker socket is named")
    for line in text.splitlines():
        key = line.split("=", 1)[0]
        if key in {"Requires", "Wants", "After", "Before", "BindsTo", "PartOf", "Requisite"}:
            if "storage-gateway" in line:
                found.append("the reader's unit names the gateway's unit")
    payload = command.rsplit("sh -c ", 1)
    if len(payload) != 2 or "exec /usr/bin/env -i PICTURE_READER_SOCKET=" not in payload[1]:
        found.append("the reader does not clear its environment beyond its socket path")
    return found


class ReaderUnitTest(unittest.TestCase):
    """The reader runs on no network, reads only its folder and holds no secret."""

    def test_the_shipped_reader_unit_has_no_finding(self) -> None:
        self.assertEqual(reader_findings(reader_unit()), [])

    def test_the_reader_runs_the_gateways_image_by_digest(self) -> None:
        image = role_defaults()["storage_gateway_image"]
        self.assertIn(f" {image} sh -c ", reader_unit())

    def test_the_check_finds_each_way_the_reader_could_reach_out(self) -> None:
        text = reader_unit()
        sabotage = {
            "the host network": text.replace("--network none", "--network host", 1),
            "a bridge network": text.replace("--network none", "--network bridge", 1),
            "a published port": text.replace("--network none", "-p 8443:8443 --network none", 1),
            "an added capability": text.replace(
                "--cap-drop ALL", "--cap-drop ALL --cap-add NET_RAW", 1
            ),
            "privilege": text.replace("--read-only", "--privileged --read-only", 1),
            "a writable root": text.replace("--read-only ", "", 1),
            "a secret through an environment file": text.replace(
                "--read-only",
                "--env-file /etc/branchleft/storage-gateway/gateway.env --read-only",
                1,
            ),
            "the gateway's keys mounted": text.replace(
                "--read-only",
                "--volume /etc/branchleft/storage-gateway-keys:/keys:ro --read-only",
                1,
            ),
            "the root user": text.replace(f"--user {READER_UID}:", "--user 0:", 1),
            "the gateway's user": text.replace(
                f"--user {READER_UID}:", f"--user {GATEWAY_UID}:", 1
            ),
            "swap beyond the limit": text.replace("--memory-swap 1536m", "--memory-swap -1", 1),
            "a bind to the gateway": text.replace(
                "After=docker.service", "After=docker.service storage-gateway.service", 1
            ),
            "the environment not cleared": text.replace("/usr/bin/env -i ", "/usr/bin/env ", 1),
        }
        for name, changed in sabotage.items():
            with self.subTest(name):
                self.assertNotEqual(changed, text, f"{name}: the sabotage changed nothing")
                self.assertTrue(reader_findings(changed), f"{name} was not found")

    def test_the_memory_limit_holds_two_children_and_the_parent(self) -> None:
        limit = role_vars()["storage_gateway_reader_memory_mib"]
        self.assertIsInstance(limit, int)
        limit_mib = cast("int", limit)
        self.assertGreaterEqual(limit_mib, 2 * CHILD_MIB + PARENT_ALLOWANCE_MIB)
        self.assertLessEqual(limit_mib, HOST_MIB // 2)

    def test_the_memory_limit_in_the_unit_is_the_one_in_the_vars(self) -> None:
        limit = role_vars()["storage_gateway_reader_memory_mib"]
        self.assertIn(f"--memory {limit}m --memory-swap {limit}m", reader_unit())

    def test_the_reader_is_not_made_to_wait_for_or_stop_with_the_gateway(self) -> None:
        for line in reader_unit().splitlines():
            if line.startswith(("Requires=", "Wants=", "After=", "BindsTo=", "PartOf=")):
                self.assertNotIn("storage-gateway", line)
                self.assertNotIn("picture-reader", line)


class GatewayUnitTest(unittest.TestCase):
    """The gateway's unit gains the reader's lines only with the picture check on."""

    def test_the_gateway_unit_with_the_check_off_has_no_reader_line(self) -> None:
        text = "\n".join(line for line in gateway_unit().splitlines() if not line.startswith("#"))
        self.assertEqual(unit_findings(text), [])
        self.assertNotIn("picture", text)
        self.assertNotIn("--group-add", text)
        self.assertNotIn("oom-score-adj", text)

    def test_the_gateway_unit_with_the_check_on_mounts_the_socket_read_only(self) -> None:
        text = gateway_unit(picture=True)
        self.assertEqual(unit_findings(text), [])
        self.assertIn("--volume /run/picture-reader:/run/picture-reader:ro", text)
        self.assertIn(f"--group-add {READER_GID}", text)
        self.assertIn("--oom-score-adj=-500", text)

    def test_the_gateway_unit_never_waits_for_the_reader(self) -> None:
        for picture in (False, True):
            for line in gateway_unit(picture=picture).splitlines():
                if line.startswith(("Requires=", "Wants=", "After=", "BindsTo=", "PartOf=")):
                    self.assertNotIn("picture", line)

    def test_the_check_line_is_in_the_environment_file_only_with_the_check_on(self) -> None:
        source = CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8")
        off = render(source, inputs())
        on = render(source, {**inputs(), "storage_gateway_picture_check": True})
        self.assertNotIn("STORAGE_GATEWAY_PICTURE_CHECK", env_names(off))
        self.assertIn("STORAGE_GATEWAY_PICTURE_CHECK", env_names(on))
        self.assertIn("STORAGE_GATEWAY_PICTURE_READER_SOCKET=/run/picture-reader/reader.sock", on)


class FolderTest(unittest.TestCase):
    """The boot file makes the socket folder with the reader's owner and group, mode 0750."""

    def test_the_boot_file_makes_the_folder_for_the_reader_and_the_gateway_only(self) -> None:
        lines = [
            line
            for line in TMPFILES.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
        self.assertEqual(lines, ["d /run/picture-reader 0750 picture-reader picture-reader -"])

    def test_the_folder_the_boot_file_names_holds_the_socket(self) -> None:
        folder = role_vars()["storage_gateway_reader_socket_dir"]
        self.assertEqual(folder, "/run/picture-reader")
        self.assertTrue(str(role_vars()["storage_gateway_reader_socket"]).startswith(f"{folder}/"))


def coherence_findings(task_list: list[dict[str, object]]) -> list[str]:
    """Return one finding when no assertion refuses the check with the reader off."""
    for task in task_list:
        body = task.get("ansible.builtin.assert")
        if not isinstance(body, dict):
            continue
        that = body.get("that")
        if (
            isinstance(that, list)
            and CLAUSE in that
            and "cannot be on" in str(body.get("fail_msg"))
        ):
            return []
    return ["no assertion refuses the picture check with the picture reader off"]


class SwitchTest(unittest.TestCase):
    """Both switches default off, and the plan refuses the check on with the reader off."""

    def test_both_switches_default_to_off(self) -> None:
        defaults = role_defaults()
        self.assertIs(defaults["storage_gateway_picture_reader_enabled"], False)
        self.assertIs(defaults["storage_gateway_picture_check"], False)

    def test_the_plan_refuses_the_check_on_with_the_reader_off(self) -> None:
        self.assertEqual(coherence_findings(tasks()), [])

    def test_a_plan_that_drops_the_refusal_is_found(self) -> None:
        loaded = copy.deepcopy(tasks())
        for task in loaded:
            body = task.get("ansible.builtin.assert")
            if isinstance(body, dict) and "cannot be on" in str(body.get("fail_msg")):
                body["that"] = ["storage_gateway_picture_check is boolean"]
        self.assertTrue(coherence_findings(loaded), "a dropped refusal was not found")

    def test_every_reader_task_is_gated_by_its_switch(self) -> None:
        for task in tasks("_picture_reader.yml"):
            if "ansible.builtin.meta" in task:
                continue  # a flush of the handlers, which changes nothing on the host
            with self.subTest(str(task.get("name"))):
                when = json.dumps(task.get("when", ""))
                self.assertIn("storage_gateway_picture_reader_enabled", when)


class ProbeTest(unittest.TestCase):
    """The probe reports the reader only while its socket is named, read over that socket."""

    def test_no_reader_line_while_the_reader_is_off(self) -> None:
        text = probe.render_metrics(
            now=0, up=True, counts=probe.LogCounts(0, 0, 0), exposure=probe.Exposure(0, 0, 0)
        )
        self.assertNotIn("picture_reader_up", text)

    def test_a_reader_that_is_down_is_a_zero_line(self) -> None:
        text = probe.render_metrics(
            now=0,
            up=True,
            counts=probe.LogCounts(0, 0, 0),
            exposure=probe.Exposure(0, 0, 0),
            reader_up=False,
        )
        self.assertIn("branchleft_storage_gateway_picture_reader_up 0", text)

    def test_the_reader_health_is_read_over_its_socket(self) -> None:
        with serving(200) as path:
            self.assertTrue(probe.reader_healthy(path))
        with serving(503) as path:
            self.assertFalse(probe.reader_healthy(path))

    def test_no_listener_is_a_reader_that_is_down(self) -> None:
        folder = Path(tempfile.mkdtemp())
        try:
            self.assertFalse(probe.reader_healthy(str(folder / "reader.sock")))
        finally:
            shutil.rmtree(folder, ignore_errors=True)


@contextmanager
def serving(status: int) -> Iterator[str]:
    """Serve the health route with one status on a unix socket in a temporary folder."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(status if self.path == "/healthz" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    class UnixServer(socketserver.UnixStreamServer):
        def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
            request, _ = super().get_request()
            return request, ("local", 0)

    folder = Path(tempfile.mkdtemp())
    path = str(folder / "reader.sock")
    server = UnixServer(path, Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield path
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(folder, ignore_errors=True)


class ReaderTaskFileTest(unittest.TestCase):
    """The reader's task file touches none of the gateway's keys or state."""

    def test_the_task_file_leaves_the_gateway_keys_and_state_alone(self) -> None:
        text = READER_TASKS.read_text(encoding="utf-8")
        self.assertNotIn("storage-gateway-keys", text)
        self.assertNotIn("/var/lib/storage-gateway", text)

    def test_the_reader_unit_is_loaded_before_it_is_held(self) -> None:
        names = [str(task.get("name")) for task in tasks("_picture_reader.yml")]
        self.assertLess(
            names.index("Load the picture reader's unit before it is held"),
            names.index("Hold the picture reader enabled and started"),
        )


if __name__ == "__main__":
    unittest.main()

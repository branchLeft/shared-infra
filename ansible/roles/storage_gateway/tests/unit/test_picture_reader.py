"""Unit tests that hold the picture reader's unit, folder, limits and switches to the role.

The reader is a container that opens pictures and can reach nothing. These tests read the real
template and the real task files, never a copy, and every control named here was run red on a
sabotaged copy and green on the file as shipped. The reader's health is checked over a real unix
socket served by this file, not a stand-in.
"""

import copy
import http.server
import json
import re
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
SOCKET_MOUNT_TEMPLATE = ROLE / "templates" / "picture-reader-socket.mount.j2"
READER_TASKS = ROLE / "tasks" / "_picture_reader.yml"
ROLE_README = ROLE / "README.md"
# The gateway's own account numeric id, as the role derives it (test_storage_gateway.inputs).
GATEWAY_UID = str(inputs()["storage_gateway_uid"])
READER_GID = "995"
# The two child users the parent starts, one per place (contract: "Two users inside the reader").
CHILD_UIDS = "60201,60202"
# systemd gives DynamicUser the range from this number up; the children must sit below it.
DYNAMIC_USER_FLOOR = 61184
# The gateway's picture names, recorded from its own reader: services/storage-gateway/src/config.ts,
# ENV.pictureCheck, ENV.localAnswerSocket and ENV.pictureReaderSocket. The timeout and the deadline
# are optional and are not required with the check on.
GATEWAY_PICTURE_NAMES_REQUIRED_WITH_CHECK = {
    "STORAGE_GATEWAY_PICTURE_CHECK",
    "STORAGE_GATEWAY_PICTURE_READER_SOCKET",
    "STORAGE_GATEWAY_LOCAL_ANSWER_SOCKET",
}
# Memory, in MiB, as the reader can reach it on this host (the contract, and the Opus review).
CHILD_MIB = 705  # one child that reads a picture, measured
PARENT_ALLOWANCE_MIB = 50  # the reader's own Node process, estimated
FILE_CAP_MIB = 64  # one file's body, held by the parent while it is read or waits
READING_FILES = 2  # files read at once, each a body held by the parent
QUEUED_FILES = 4  # files waiting, each a body held by the parent
PICTURE_CHILDREN = 2  # children at once
HOST_MIB = 4096
GATEWAY_MIB = 768  # the gateway unit's own limit
SAFETY_MIB = 256  # the safety service's limit, as the coordinator gave it
CLAUSE = (
    "storage_gateway_picture_reader_enabled | bool or not (storage_gateway_picture_check | bool)"
)


def reader_unit(text: str | None = None) -> str:
    """Return the reader unit, rendered with the test's ids (or the given text, the same way)."""
    source = READER_TEMPLATE.read_text(encoding="utf-8") if text is None else text
    rendered = render(source, {"storage_gateway_reader_gid": READER_GID})
    # Comments are not directives: a sabotage must change a directive, not the header's prose.
    return "\n".join(line for line in rendered.splitlines() if not line.startswith("#")) + "\n"


def mount_unit(text: str | None = None) -> str:
    """Return the socket folder's mount unit, rendered, with its comments removed."""
    source = SOCKET_MOUNT_TEMPLATE.read_text(encoding="utf-8") if text is None else text
    rendered = render(source, {"storage_gateway_reader_gid": READER_GID})
    return "\n".join(line for line in rendered.splitlines() if not line.startswith("#")) + "\n"


def unit_section(text: str, name: str) -> list[str]:
    """Return the lines of one section of a unit file, without the header."""
    lines: list[str] = []
    inside = False
    for line in text.splitlines():
        if line.startswith("["):
            inside = line == f"[{name}]"
            continue
        if inside:
            lines.append(line)
    return lines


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
        "--publish", "-p", "--publish-all", "-P", "--privileged", "--device",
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
    # The parent is root inside its container, with exactly three capabilities back (contract).
    if _values(words, "--cap-add") != ["SETUID", "SETGID", "KILL"]:
        found.append("the parent does not hold exactly SETUID, SETGID and KILL")
    if "no-new-privileges" not in command:
        found.append("the reader does not set no-new-privileges")
    if _values(words, "--user") != [f"0:{READER_GID}"]:
        found.append("the parent is not root inside, in the reader's group")
    if _values(words, "--log-driver") != ["none"]:
        found.append("the reader's log is not off (--log-driver none)")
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
    unit = unit_section(text, "Unit")
    service = unit_section(text, "Service")
    if "StartLimitIntervalSec=0" not in unit:
        found.append("a start limit can stop the reader for good")
    if "Restart=always" not in service or "RestartSec=15" not in service:
        found.append("the reader is not always restarted, 15 seconds apart")
    if f"RequiresMountsFor={socket_dir}" not in unit:
        found.append("the reader does not require the mount of its socket's folder")
    if f"ExecStartPre=-/usr/bin/find {socket_dir} -mindepth 1 -delete" not in text:
        found.append("the reader does not empty its folder at each start")
    payload = command.rsplit("sh -c ", 1)
    if len(payload) != 2 or "exec /usr/bin/env -i PICTURE_READER_SOCKET=" not in payload[1]:
        found.append("the reader does not clear its environment beyond its settings")
    if f"PICTURE_READER_CHILD_UIDS={CHILD_UIDS} " not in payload[-1] + " ":
        found.append("the reader is not given its two child users")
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
                "--cap-add KILL", "--cap-add KILL --cap-add NET_RAW", 1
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
            "the parent in the root group": text.replace("--user 0:995", "--user 0:0", 1),
            "the gateway's user": text.replace(
                "--user 0:995", f"--user {GATEWAY_UID}:{READER_GID}", 1
            ),
            "a logged reader": text.replace("--log-driver none ", "", 1),
            "swap beyond the limit": text.replace("--memory-swap 1920m", "--memory-swap -1", 1),
            "a bind to the gateway": text.replace(
                "After=docker.service", "After=docker.service storage-gateway.service", 1
            ),
            "the environment not cleared": text.replace("/usr/bin/env -i ", "/usr/bin/env ", 1),
            "no child users": text.replace(f"PICTURE_READER_CHILD_UIDS={CHILD_UIDS} ", "", 1),
            "a start limit": text.replace(
                "StartLimitIntervalSec=0", "StartLimitIntervalSec=600", 1
            ),
            "restart only on failure": text.replace("Restart=always", "Restart=on-failure", 1),
            "no folder mount": text.replace("RequiresMountsFor=/run/picture-reader\n", "", 1),
            "no emptying at start": text.replace(
                "ExecStartPre=-/usr/bin/find /run/picture-reader -mindepth 1 -delete\n", "", 1
            ),
        }
        for name, changed in sabotage.items():
            with self.subTest(name):
                self.assertNotEqual(changed, text, f"{name}: the sabotage changed nothing")
                self.assertTrue(reader_findings(changed), f"{name} was not found")

    def test_the_parent_holds_only_three_capabilities_and_is_root_inside(self) -> None:
        words = exec_start(reader_unit()).split()
        self.assertEqual(_values(words, "--user"), ["0:995"])
        self.assertEqual(_values(words, "--cap-add"), ["SETUID", "SETGID", "KILL"])

    def test_the_child_users_are_two_numbers_that_the_reader_is_given(self) -> None:
        uids = role_vars()["storage_gateway_reader_child_uids"]
        self.assertIsInstance(uids, list)
        values = cast("list[int]", uids)
        self.assertEqual(len(values), PICTURE_CHILDREN)
        self.assertEqual(len(set(values)), PICTURE_CHILDREN)
        self.assertTrue(all(60000 <= v < DYNAMIC_USER_FLOOR for v in values), values)
        self.assertEqual(",".join(str(v) for v in values), CHILD_UIDS)

    def test_the_child_numbers_are_reserved_by_the_role_before_anything_changes(self) -> None:
        task_list = tasks("_picture_reader.yml")
        looked_up = [
            t
            for t in task_list
            if "ansible.builtin.getent" in t
            and t.get("loop") == "{{ storage_gateway_reader_child_uids }}"
        ]
        self.assertTrue(looked_up, "no task looks for the child numbers")
        asserted = [
            t
            for t in task_list
            if "storage_gateway_reader_child_uids" in json.dumps(t.get("ansible.builtin.assert"))
        ]
        self.assertTrue(asserted, "no assertion holds the child numbers")
        for task in looked_up + asserted:
            self.assertIn("storage_gateway_picture_reader_enabled", json.dumps(task.get("when")))

    def test_the_memory_limit_holds_every_byte_the_reader_can_reach(self) -> None:
        limit = role_vars()["storage_gateway_reader_memory_mib"]
        self.assertIsInstance(limit, int)
        limit_mib = cast("int", limit)
        total = (
            PICTURE_CHILDREN * CHILD_MIB
            + PARENT_ALLOWANCE_MIB
            + (READING_FILES + QUEUED_FILES) * FILE_CAP_MIB
        )
        self.assertEqual(total, 1844)
        everything = limit_mib + GATEWAY_MIB + SAFETY_MIB
        self.assertEqual(everything, 2944)
        self.assertLessEqual(everything, HOST_MIB)
        self.assertGreaterEqual(limit_mib, total)
        self.assertLessEqual(limit_mib, HOST_MIB // 2)

    def test_the_written_sum_in_vars_is_the_sum_the_test_computes(self) -> None:
        text = (ROLE / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("sum: about 1844 MiB", text)
        self.assertIn("together 2944 of 4096 MiB", text)
        self.assertIn("calculated, not measured", text)
        self.assertIn(f"limit is {role_vars()['storage_gateway_reader_memory_mib']} MiB", text)

    def test_the_memory_limit_in_the_unit_is_the_one_in_the_vars(self) -> None:
        limit = role_vars()["storage_gateway_reader_memory_mib"]
        self.assertIn(f"--memory {limit}m --memory-swap {limit}m", reader_unit())

    def test_the_reader_is_not_made_to_wait_for_or_stop_with_the_gateway(self) -> None:
        for line in reader_unit().splitlines():
            if line.startswith(("Requires=", "Wants=", "After=", "BindsTo=", "PartOf=")):
                self.assertNotIn("storage-gateway", line)
                self.assertNotIn("picture-reader", line)


def socket_access_findings(reader: str, gateway: str, mount: str) -> list[str]:
    """Return what keeps the gateway from entering the folder or opening the socket; [] when sound.

    The parent makes the socket, so it takes the parent's group (its --user gid) and the umask in
    the reader's own command. The gateway reaches the socket through the groups it is given.
    """
    found: list[str] = []
    user = _values(exec_start(reader).split(), "--user")
    if len(user) != 1 or ":" not in user[0]:
        return ["the parent has no single user and group"]
    parent_gid = user[0].split(":")[1]
    if parent_gid not in _values(exec_start(gateway).split(), "--group-add"):
        found.append("the gateway is not in the group the socket is made with")
    options = (
        next(line for line in unit_section(mount, "Mount") if line.startswith("Options="))
        .removeprefix("Options=")
        .split(",")
    )
    folder_gid = next(o.split("=", 1)[1] for o in options if o.startswith("gid="))
    folder_mode = int(next(o.split("=", 1)[1] for o in options if o.startswith("mode=")), 8)
    if folder_gid != parent_gid:
        found.append("the folder's group is not the parent's group, so the socket's group is wrong")
    if folder_mode & 0o050 != 0o050:
        found.append("the gateway cannot enter the folder")
    umask_match = re.search(r"umask (\d{3})", exec_start(reader))
    if umask_match is None:
        return [*found, "the reader sets no umask"]
    socket_mode = 0o777 & ~int(umask_match.group(1), 8)
    if not socket_mode & 0o020:
        found.append("the socket is not writable by its group, so the gateway cannot connect")
    return found


class SocketAccessTest(unittest.TestCase):
    """The gateway reaches the socket through its group: folder, socket and unit agree."""

    def test_the_shipped_units_let_the_gateway_connect(self) -> None:
        findings = socket_access_findings(reader_unit(), gateway_unit(picture=True), mount_unit())
        self.assertEqual(findings, [])

    def test_a_parent_in_the_root_group_is_found(self) -> None:
        sabotaged = reader_unit().replace("--user 0:995", "--user 0:0", 1)
        self.assertTrue(socket_access_findings(sabotaged, gateway_unit(picture=True), mount_unit()))


class GatewayMemoryTest(unittest.TestCase):
    """The gateway has a memory limit of its own, so its share of the sum is a bound."""

    def test_the_gateway_unit_has_its_own_memory_limit(self) -> None:
        for picture in (False, True):
            with self.subTest(picture=picture):
                self.assertIn("--memory 768m --memory-swap 768m", gateway_unit(picture=picture))


class SocketFolderTest(unittest.TestCase):
    """The socket's folder is a small tmpfs of its own, which the reader empties at each start."""

    def test_the_folder_is_a_tmpfs_of_one_mebibyte_with_few_inodes_and_no_exec(self) -> None:
        text = mount_unit()
        mount = unit_section(text, "Mount")
        self.assertIn("What=tmpfs", mount)
        self.assertIn(f"Where={role_vars()['storage_gateway_reader_socket_dir']}", mount)
        self.assertIn("Type=tmpfs", mount)
        options = next(line for line in mount if line.startswith("Options=")).split("=", 1)[1]
        required = {
            "size=1m",
            "nr_inodes=16",
            "noexec",
            "nosuid",
            "nodev",
            "mode=0750",
            "uid=0",
            f"gid={READER_GID}",
        }
        self.assertTrue(required <= set(options.split(",")), options)

    def test_the_mount_is_the_folders_mount_name_in_systemd_escape(self) -> None:
        name = role_vars()["storage_gateway_reader_mount_unit"]
        self.assertEqual(name, "run-picture\\x2dreader.mount")

    def test_the_mount_is_held_at_boot_by_local_filesystems(self) -> None:
        self.assertIn("WantedBy=local-fs.target", unit_section(mount_unit(), "Install"))

    def test_the_gateway_waits_for_the_folder_only_with_the_check_on(self) -> None:
        self.assertNotIn("RequiresMountsFor", gateway_unit(picture=False))
        self.assertIn("RequiresMountsFor=/run/picture-reader", gateway_unit(picture=True))

    def test_the_task_file_makes_the_folder_by_the_mount_and_removes_it_when_off(self) -> None:
        text = READER_TASKS.read_text(encoding="utf-8")
        self.assertNotIn("Make the picture reader's socket folder", text)
        self.assertNotIn("tmpfiles", text)
        self.assertIn("storage_gateway_reader_mount_unit", text)
        off = [
            t
            for t in tasks("_picture_reader.yml")
            if "not (storage_gateway_picture_reader_enabled | bool)" in json.dumps(t.get("when"))
        ]
        self.assertTrue(
            any("storage_gateway_reader_mount_unit" in json.dumps(t) for t in off),
            "the off path does not remove the mount unit",
        )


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

    def test_the_gateway_unit_mounts_the_safety_folder_only_with_the_check_on(self) -> None:
        off = gateway_unit(picture=False)
        on = gateway_unit(picture=True)
        self.assertNotIn("/run/safety-answer", off)
        self.assertNotIn("--group-add 994", off)
        self.assertIn("--volume /run/safety-answer:/run/safety-answer:ro", on)
        self.assertIn("--group-add 994", on)
        self.assertIn("RequiresMountsFor=/run/picture-reader /run/safety-answer", on)

    def test_the_gateway_unit_never_waits_for_the_reader(self) -> None:
        for picture in (False, True):
            for line in gateway_unit(picture=picture).splitlines():
                if line.startswith(("Requires=", "Wants=", "After=", "BindsTo=", "PartOf=")):
                    self.assertNotIn("picture", line)

    def test_the_check_line_is_in_the_environment_file_only_with_the_check_on(self) -> None:
        source = CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8")
        off = render(source, inputs())
        on = render(source, {**inputs(), **CHECK_ON})
        self.assertNotIn("STORAGE_GATEWAY_PICTURE_CHECK", env_names(off))
        self.assertIn("STORAGE_GATEWAY_PICTURE_CHECK", env_names(on))
        self.assertIn("STORAGE_GATEWAY_PICTURE_READER_SOCKET=/run/picture-reader/reader.sock", on)

    def test_the_check_on_names_are_the_ones_the_gateway_requires(self) -> None:
        text = render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), {**inputs(), **CHECK_ON})
        names = {
            name
            for name in env_names(text)
            if name.startswith(("STORAGE_GATEWAY_PICTURE", "STORAGE_GATEWAY_LOCAL_ANSWER"))
        }
        self.assertEqual(names, GATEWAY_PICTURE_NAMES_REQUIRED_WITH_CHECK)


# A test-only safety socket path: the estate names no safety socket in this repository.
CHECK_ON = {
    "storage_gateway_picture_check": True,
    "storage_gateway_safety_socket": "/run/safety-answer/answer.sock",
}


class FolderTest(unittest.TestCase):
    """The reader's folder and its one-file limit are held in the reader's unit and vars."""

    def test_the_folder_the_reader_uses_holds_the_socket(self) -> None:
        folder = role_vars()["storage_gateway_reader_socket_dir"]
        self.assertEqual(folder, "/run/picture-reader")
        self.assertTrue(str(role_vars()["storage_gateway_reader_socket"]).startswith(f"{folder}/"))


def coherence_findings(task_list: list[dict[str, object]]) -> list[str]:
    """Return one finding when the first assertion does not refuse the check with the reader off."""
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
        return ["the first assertion of the role does not refuse the check with the reader off"]
    return ["the role has no assertion"]


def safety_findings(task_list: list[dict[str, object]]) -> list[str]:
    """Return one finding when no assertion refuses the check with no safety socket named."""
    for task in task_list:
        body = task.get("ansible.builtin.assert")
        if isinstance(body, dict) and "storage_gateway_safety_socket" in json.dumps(body):
            return []
    return ["no assertion refuses the check without the safety socket's path"]


class SwitchTest(unittest.TestCase):
    """Both switches default off, and the plan refuses the check on with the reader off."""

    def test_both_switches_default_to_off(self) -> None:
        defaults = role_defaults()
        self.assertIs(defaults["storage_gateway_picture_reader_enabled"], False)
        self.assertIs(defaults["storage_gateway_picture_check"], False)

    def test_the_plan_refuses_the_check_on_with_the_reader_off_in_its_first_assertion(self) -> None:
        self.assertEqual(coherence_findings(tasks()), [])

    def test_the_plan_refuses_the_check_on_without_its_safety_socket(self) -> None:
        self.assertEqual(safety_findings(tasks()), [])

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


class ReadmeTest(unittest.TestCase):
    """The README says how to see the reader is ill, since its log is off."""

    def test_the_readme_names_the_counter_that_shows_a_reader_that_is_ill(self) -> None:
        text = ROLE_README.read_text(encoding="utf-8")
        self.assertIn("reader_no_answer", text)
        self.assertIn("--log-driver none", text)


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

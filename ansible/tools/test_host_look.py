"""Tests for the read-only host look: the check table, the program and the workflow's end.

The controls: an input outside the lists is refused, a command that writes is refused, and nothing
but an allowed field reaches the output (the job log is world-readable). Each is shown to fail by
sabotage: `SabotageTests` and `FieldSabotageTests` run the same cases against a stand-in whose guard
is removed, and the case then goes through (the red), and against the real guard, where it is
refused (the green). `FieldTests` plants a tenant id, addresses, a secret path and a login in the
input of every check and holds that none reaches its output.
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import re
import ssl
import tempfile
import threading
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import host_look as look
import host_look_client as client
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "host-look.yml"

# Planted in the input of every check. None may ever reach an output.
TENANT = "tnt-9f3a2c71e5"
IP = "198.51.100.77"
IP6 = "2001:db8::77"
SECRET_FILE = "stripe-live-key"  # noqa: S105 (a planted stand-in, not a secret)
SECRET_PATH = f"/etc/branchleft/secrets/{SECRET_FILE}"
LOGIN = "alice"
BLOB = "QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbg"
IMAGE = f"registry.example/{TENANT}/ghost:1.2"
CONTAINER = f"ghost-{TENANT}"
PLANTS = (TENANT, IP, IP6, SECRET_PATH, SECRET_FILE, LOGIN, BLOB, IMAGE, CONTAINER, "stripe")


class Recorder:
    """A runner that records every call and answers with fixed text; nothing is started."""

    def __init__(self, answer: str = "ok\n") -> None:
        self.calls: list[tuple[str, ...]] = []
        self.answer = answer

    def __call__(self, argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if isinstance(argv, str):  # an argument list, never one string
            raise TypeError
        self.calls.append(tuple(argv))
        if tuple(argv[:3]) == (look.DOCKER, "ps", "--format") and argv[3] == "{{.Names}}":
            return 0, "web\nbad name;rm\n"
        return 0, self.answer


class TableTests(unittest.TestCase):
    def test_every_step_of_every_check_is_read_only(self) -> None:
        look.validate_table()

    def test_mx1_edge1_and_the_second_hop_are_never_a_host(self) -> None:
        for host in look.NEVER_HOSTS:
            self.assertNotIn(host, look.HOSTS)

    def test_no_word_of_any_command_is_a_write_word(self) -> None:
        for steps in look.CHECKS.values():
            for step in steps:
                # The one exception: the exact volume listing, allowed by exact match.
                if isinstance(step, look.Run) and step.argv != look.VOLUME_LS_ARGV:
                    for word in step.argv[1:]:
                        self.assertNotIn(word, look._FORBIDDEN_WORDS)

    def test_only_four_programs_are_ever_started(self) -> None:
        programs = {
            step.argv[0]
            for steps in look.CHECKS.values()
            for step in steps
            if isinstance(step, look.Run)
        }
        self.assertEqual(programs, {look.SYSTEMCTL, look.DOCKER, look.JOURNALCTL, look.SS})

    def test_a_journal_read_is_bounded_and_not_a_follow(self) -> None:
        for steps in look.CHECKS.values():
            for step in steps:
                if isinstance(step, look.Run) and step.argv[0] == look.JOURNALCTL:
                    self.assertLessEqual(int(step.argv[step.argv.index("-n") + 1]), 500)
                    self.assertNotIn("-f", step.argv)

    def test_the_inspect_format_never_reads_the_environment_or_a_label(self) -> None:
        for forbidden in (".Config.Env", ".Config.Labels", ".HostConfig"):
            self.assertNotIn(forbidden, look.INSPECT_FORMAT)

    def test_the_inspect_format_reads_only_the_name_and_destination_of_volume_mounts(self) -> None:
        self.assertIn('{{if eq .Type "volume"}}', look.INSPECT_FORMAT)
        self.assertIn("{{.Name}}", look.INSPECT_FORMAT)
        self.assertIn("{{.Destination}}", look.INSPECT_FORMAT)
        for forbidden in (".Source", ".Driver", ".Options", ".Labels", ".Env", ".Config"):
            self.assertNotIn(forbidden, look.INSPECT_FORMAT)

    def test_the_sudoers_grant_is_the_one_program_with_no_argument(self) -> None:
        self.assertIn(f'NOPASSWD: {look.PROGRAM_PATH} ""', look.SUDOERS_LINES[1])
        self.assertEqual(len(look.SUDOERS_LINES), 2)
        self.assertNotIn("ALL, ", look.SUDOERS_LINES[1])
        self.assertEqual(look.KEY_OPTIONS, f'restrict,command="sudo {look.PROGRAM_PATH}"')

    def test_no_work_item_reference_in_the_shipped_source(self) -> None:
        for name in ("host_look.py", "host_look_client.py"):
            text = (Path(__file__).parent / name).read_text()
            self.assertIsNone(re.search(r"#\d{3,}|workspace/\d", text), name)


class RequestTests(unittest.TestCase):
    def test_a_known_check_name_alone_is_accepted(self) -> None:
        for name in look.CHECKS:
            self.assertEqual(look.parse_request(name), name)

    def test_everything_else_is_refused(self) -> None:
        for text in (
            None, "", " ", "UNITS", "units ", " units", "units\n", "units extra", "units;id",
            "units && reboot", "$(id)", "`id`", "../units", "/bin/sh", "-n", "restart",
            "restart docker.service", "units\x00", "a" * 40, "mx1", "look units",
        ):  # fmt: skip
            self.assertIsNone(look.parse_request(text), repr(text))

    def test_serve_refuses_an_argument_and_a_bad_request_and_starts_nothing(self) -> None:
        recorder = Recorder()
        for env, argv, code in (
            ({"SSH_ORIGINAL_COMMAND": "units"}, ["units"], 20),
            ({"SSH_ORIGINAL_COMMAND": "units;id"}, [], 20),
            ({"SSH_ORIGINAL_COMMAND": "restart-docker"}, [], 20),
            ({}, [], 20),
        ):
            self.assertEqual(look.serve(env, argv, recorder)[0], code)
        self.assertEqual(recorder.calls, [])

    def test_serve_runs_a_named_check_as_argument_lists_only(self) -> None:
        recorder = Recorder()
        code, text = look.serve({"SSH_ORIGINAL_COMMAND": "units"}, [], recorder)
        self.assertEqual(code, 0)
        self.assertTrue(text.startswith("host-look check=units\n"))
        self.assertEqual(len(recorder.calls), 3)
        for call in recorder.calls:
            self.assertTrue(call[0].startswith("/"))

    def test_a_container_name_that_is_not_plain_is_never_passed_on(self) -> None:
        recorder = Recorder()
        look.serve({"SSH_ORIGINAL_COMMAND": "container-health"}, [], recorder)
        inspected = [call for call in recorder.calls if call[1] == "inspect"]
        self.assertEqual([call[-1] for call in inspected], ["web"])
        self.assertEqual(inspected[0][2], "--format")
        self.assertEqual(inspected[0][3], look.INSPECT_FORMAT)


REFUSED_STEPS: tuple[tuple[str, look.Step], ...] = (
    ("systemctl restart", look.Run((look.SYSTEMCTL, "restart", "docker.service"))),
    ("systemctl stop", look.Run((look.SYSTEMCTL, "stop", "ssh.service"))),
    ("systemctl enable --now", look.Run((look.SYSTEMCTL, "enable", "--now", "docker.service"))),
    ("systemctl show of an unlisted unit", look.Run(look._show("cron.service"))),
    ("systemctl status", look.Run((look.SYSTEMCTL, "status", "--no-pager", "docker.service"))),
    (
        "systemctl show of another property",
        look.Run((look.SYSTEMCTL, "show", "--property=Environment", "docker.service")),
    ),
    ("docker rm", look.Run((look.DOCKER, "rm", "-f", "web"))),
    ("docker exec", look.Run((look.DOCKER, "exec", "web", "sh"))),
    ("docker run", look.Run((look.DOCKER, "run", "alpine"))),
    ("docker ps with another format", look.Run((look.DOCKER, "ps", "--format", "{{json .}}"))),
    ("docker inspect with the environment", look.EachContainer("{{.Config.Env}}")),
    (
        "journalctl vacuum",
        look.Run((look.JOURNALCTL, "-u", "docker.service", "-n", "5", "--vacuum-size=1M")),
    ),
    ("journalctl follow", look.Run((look.JOURNALCTL, "-u", "docker.service", "-n", "5", "-f"))),
    (
        "journalctl of an unlisted unit",
        look.Run((look.JOURNALCTL, "-u", "cron.service", "-n", "5")),
    ),
    (
        "journalctl over the bound",
        look.Run((look.JOURNALCTL, "-u", "docker.service", "-n", "100000")),
    ),
    ("a shell", look.Run(("/bin/sh", "-c", "id"))),
    ("a relative program", look.Run(("systemctl", "is-active", "docker.service"))),
    ("rm", look.Run(("/bin/rm", "-rf", "/etc/branchleft"))),
    ("tee", look.Run(("/usr/bin/tee", "/etc/passwd"))),
    (
        "a secret file digest",
        look.Digest("/etc/branchleft/secrets/restore-drill-primary-secret-access-key"),
    ),
    ("a secret file tail", look.Tail("/etc/branchleft/control-plane.env")),
    ("break-glass names", look.Names("/etc/branchleft/break-glass")),
    ("a path walk", look.Names("/etc/branchleft/../shadow")),
    ("a named read that is not on the list", look.Fact("shadow")),
    (
        "systemctl show of the sandbox of an unlisted unit",
        look.Run(look._show_sandbox("cron.service")),
    ),
    (
        "systemctl show of the sandbox with another property",
        look.Run((look.SYSTEMCTL, "show", "--property=Environment", look.BROKER_UNIT)),
    ),
    (
        "docker version with another format",
        look.Run((look.DOCKER, "version", "--format", "{{json .}}")),
    ),
    ("docker version with no format", look.Run((look.DOCKER, "version"))),
    ("an image inspect of the environment", look.EachImage("{{.Config.Env}}")),
    (
        "an image inspect of every label",
        look.EachImage("{{json .Config.Labels}}"),
    ),
    (
        "docker image inspect with another format",
        look.Run(
            (look.DOCKER, "image", "inspect", "--format", "{{.Config.Env}}", f"sha256:{'c' * 64}")
        ),
    ),
    (
        "docker image inspect of a name, not an id",
        look.Run((look.DOCKER, "image", "inspect", "--format", look.IMAGE_REVISION_FORMAT, "web")),
    ),
    (
        "docker image inspect of two images",
        look.Run(
            (
                look.DOCKER,
                "image",
                "inspect",
                "--format",
                look.IMAGE_REVISION_FORMAT,
                f"sha256:{'c' * 64}",
                f"sha256:{'d' * 64}",
            )
        ),
    ),
)


class RefusalTests(unittest.TestCase):
    def test_each_write_or_unlisted_step_is_refused(self) -> None:
        for label, step in REFUSED_STEPS:
            with self.subTest(label), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(step)

    def test_a_table_with_a_write_in_it_runs_nothing(self) -> None:
        recorder = Recorder()
        poisoned = {
            "units": (
                look.Run((look.SYSTEMCTL, "is-active", "docker.service")),
                look.Run((look.SYSTEMCTL, "restart", "docker.service")),
            )
        }
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("units", recorder)
        self.assertEqual(recorder.calls, [], "the read before the write must not have run")
        with mock.patch.object(look, "CHECKS", poisoned):
            code, text = look.serve({"SSH_ORIGINAL_COMMAND": "units"}, [], recorder)
        self.assertEqual(code, 40)
        self.assertIn("not-read-only", text)
        self.assertEqual(recorder.calls, [])


class SabotageTests(unittest.TestCase):
    """Red then green: the guard removed lets a write through, the guard in place refuses it."""

    def test_without_the_guard_a_write_reaches_the_runner_with_it_the_runner_never_does(
        self,
    ) -> None:
        poisoned = {"units": (look.Run((look.SYSTEMCTL, "restart", "docker.service")),)}
        # Red: the guard removed. The write is run.
        red = Recorder()
        with (
            mock.patch.object(look, "CHECKS", poisoned),
            mock.patch.object(look, "assert_read_only", lambda step: None),
        ):
            look.run_check("units", red)
        self.assertEqual(red.calls, [(look.SYSTEMCTL, "restart", "docker.service")])
        # Green: the guard in place. Nothing is run.
        green = Recorder()
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("units", green)
        self.assertEqual(green.calls, [])

    def test_without_the_list_an_outside_check_is_accepted_with_it_it_is_not(self) -> None:
        # Red: a parse that only checks the shape accepts a well-formed name outside the table.

        def shape_only(text: str) -> str | None:
            return text if look.CHECK_NAME.fullmatch(text) else None

        self.assertEqual(shape_only("restart-docker"), "restart-docker")
        # Green: the real parse also needs the name to be in the table.
        self.assertIsNone(look.parse_request("restart-docker"))

    def test_without_the_enum_an_outside_host_is_accepted_with_it_it_is_not(self) -> None:
        env = {
            "HOST": "mx1",
            "CHECK": "units",
            "TARGETS": json.dumps({"mx1": "ansible-look@192.0.2.9"}),
        }
        # Red: the enum removed from the module lets the host through to a target.
        with mock.patch.object(look, "HOSTS", ("mx1", *look.HOSTS)):
            self.assertEqual(client.read_inputs(env)[0], "mx1")
        # Green: the real list refuses it.
        with self.assertRaises(client.Refused):
            client.read_inputs(env)


DELIVERED_FILES = {
    "/opt/branchleft/db/provision/bounded_snapshot.py": "sha256_db_bounded_snapshot",
    "/opt/branchleft/db/provision/rewrite_media_links.py": "sha256_db_rewrite_media_links",
    "/opt/branchleft/website/compose.yml": "sha256_website_compose",
}
# Paths a digest could be guessed back from, or that no delivery put there. Each must be refused.
SECRET_DIGEST_PATHS = (
    "/etc/branchleft/db.env",
    "/etc/branchleft/secrets/restore-drill-primary-secret-access-key",
    "/etc/branchleft/website.env",
    "/opt/branchleft/db/provision/db.env",
    "/opt/branchleft/db/provision/../../../etc/shadow",
    "/opt/branchleft/db/provision/backup-token.py",
    "/opt/branchleft/website/compose.yml/",
    "/root/.ssh/id_ed25519",
    "/root/export-bundler/dist/operatorToken.js",
    "/root/export-bundler/.env",
    "/root/export-bundler-state/out/anything",
    "/root/export-bundler/dist/../../.ssh/id_ed25519",
    "/opt/branchleft/demo-host/current/demo-host/provision/operator_token.py",
    "/opt/branchleft/demo-host/current/demo-host/provision/../../../../../etc/shadow",
    "/opt/branchleft/demo-host/current/demo-host/.env",
    "/opt/branchleft/demo-host/current/broker.env",
)


class DeliveredFileDigestTests(unittest.TestCase):
    """The digest of a delivered file lets an agent compare it with the file on `main`."""

    def test_each_delivered_file_has_its_named_digest_field_in_both_checks(self) -> None:
        for check in ("files-sha256", "delivery"):
            with self.subTest(check):
                text = look.run_check(check, hostile_runner, HostileFiles())
                got = dict(allowed_lines(check, text))
                for path, field in DELIVERED_FILES.items():
                    self.assertIn(path, look.DIGEST_PATHS)
                    self.assertEqual(got[field], DIGEST_A)

    def test_a_delivered_file_that_is_absent_says_absent_and_a_path_is_never_printed(self) -> None:
        class Files(look.Files):
            def digest(self, path: str) -> look.Raw:
                if path in DELIVERED_FILES:
                    return look.Raw(0, ("absent",))
                return look.Raw(0, (path,))

        got = dict(
            allowed_lines("files-sha256", look.run_check("files-sha256", hostile_runner, Files()))
        )
        for field in DELIVERED_FILES.values():
            self.assertEqual(got[field], "absent")
        self.assertEqual(got["sha256_pull_trigger"], "unreadable", "a path is not a digest")
        self.assertNotIn("/", "".join(got.values()))

    def test_every_digest_path_is_a_delivered_program_or_config_never_a_secret(self) -> None:
        look.validate_table()
        for path in look.DIGEST_PATHS:
            with self.subTest(path):
                look.assert_digest_path(path)

    def test_without_the_guard_a_secret_path_is_digested_with_it_the_table_is_refused(self) -> None:
        for path in SECRET_DIGEST_PATHS:
            with self.subTest(path):
                poisoned = {**look.DIGEST_FIELDS, path: "planted"}
                recorder = Recorder()

                class Files(look.Files):
                    def __init__(self) -> None:
                        self.read: list[str] = []

                    def digest(self, step_path: str) -> look.Raw:
                        self.read.append(step_path)
                        return look.Raw(0, (DIGEST_A,))

                red = Files()
                with (
                    mock.patch.object(look, "DIGEST_FIELDS", poisoned),
                    mock.patch.object(look, "DIGEST_PATHS", tuple(poisoned)),
                    mock.patch.object(look, "CHECKS", {"files-sha256": (look.Digest(path),)}),
                    mock.patch.object(look, "assert_digest_path", lambda candidate: None),
                ):
                    # Red: the guard removed, the secret file is opened.
                    look.run_check("files-sha256", recorder, red)
                self.assertEqual(red.read, [path])
                green = Files()
                with (
                    mock.patch.object(look, "DIGEST_FIELDS", poisoned),
                    mock.patch.object(look, "DIGEST_PATHS", tuple(poisoned)),
                    mock.patch.object(look, "CHECKS", {"files-sha256": (look.Digest(path),)}),
                    self.assertRaises(look.NotReadOnly),
                ):
                    look.run_check("files-sha256", recorder, green)
                self.assertEqual(green.read, [], "the secret file was never opened")


def _journal_line(minute: int, ident: str, message: str) -> str:
    return f"2026-12-02T10:{minute:02d}:00+0000 ops1 {ident}[12]: {message}"


def _journal_text(ident: str, messages: Sequence[str]) -> str:
    return "\n".join(_journal_line(i, ident, m) for i, m in enumerate(messages)) + "\n"


GENERIC_MESSAGES = (
    f"error: connect to {IP}:443 failed for {TENANT}: {SECRET_PATH} {BLOB}",
    f"timed out talking to [{IP6}]:443 as {LOGIN}",
    f"permission denied reading {SECRET_PATH}",
    "started normally",
)
SSH_MESSAGES = (
    f"Accepted publickey for {LOGIN} from {IP} port 5 ssh2: ED25519 SHA256:{BLOB}",
    f"Failed password for invalid user {LOGIN} from {IP6} port 9 ssh2",
    f"Invalid user {LOGIN} from {IP} port 10",
    f"Connection closed by {IP} port 11",
)
ENTRY_MESSAGES = (
    f"verb=claim slug={TENANT} result=done",
    f"verb=owner slug={TENANT} result=done",
    f"verb=owner slug={TENANT} result=failed step=owner",
    f"verb=secrets slug={TENANT} result=refused reason={SECRET_FILE}",
    f"verb=rm-rf slug={TENANT} result=done",
    f"verb=claim slug={TENANT} result=busy",
)
DB_ENTRY_MESSAGES = (
    f"created database={TENANT}",
    f"created database={TENANT}",
    f"created-undelivered database={TENANT}",
    f"refused reason={SECRET_FILE}",
    f"connection refused by {IP}",
)
RELAY_MESSAGES = (
    "relay: 2 new approval(s) added, 1 already held",
    "relay: 0 new approval(s) added, 3 already held",
    "relay: ledger up to date, 3 approval(s) held",
    f"relay refused: E-OWNER: {SECRET_PATH}",
)
RUN_COMPLETE = {
    "status": "complete",
    "approvalId": "a1",
    "tenantId": TENANT,
    "ran": [SECRET_PATH, "x"],
    "notApplicable": ["y"],
    "skipped": [],
    "reportFailures": 0,
}
RUN_STOPPED = {
    "status": "stopped",
    "approvalId": "a2",
    "tenantId": TENANT,
    "ran": [],
    "notApplicable": [],
    "skipped": ["z", "w"],
    "stoppedAt": {"key": f"{TENANT}/render-host-secrets", "reason": "step-failed"},
    "reportFailures": 2,
}
STEP_FAILED_OPEN = {
    "type": "step-failed",
    "key": f"{TENANT}/render-host-secrets",
    "attempt": 3,
    "reason": f"TrustedFileError: {SECRET_PATH} cannot be trusted: it cannot be opened.",
}
STEP_FAILED_OTHER = {
    "type": "step-failed",
    "key": SECRET_PATH,
    "attempt": 1,
    "reason": f"Error: {TENANT} {IP} {BLOB}",
}
STEP_RETRYING = {**STEP_FAILED_OPEN, "type": "step-retrying", "attempt": 1}
CONTROLLER_MESSAGES = (
    json.dumps(STEP_RETRYING),
    json.dumps(STEP_FAILED_OPEN),
    json.dumps(STEP_FAILED_OTHER),
    json.dumps(RUN_COMPLETE),
    json.dumps(RUN_STOPPED),
    json.dumps({"error": "RunConfigError", "message": f"{TENANT} {IP} {SECRET_PATH}"}),
    json.dumps({"error": TENANT, "message": f"{IP6} {BLOB}"}),
    f"not json {TENANT} {{broken",
)
DIGEST_A = "a" * 64
# A volume listing: two of the demo slots' fixed names, and volumes named for a tenant and a secret.
VOLUME_LIST = (
    f"ghost-slot-0-content\nghost-demo-30001-data\nghost-{TENANT}-content\n{SECRET_FILE}\n"
    f"{CONTAINER}-data\n"
)
IMAGE_ID = f"sha256:{'c' * 64}"
IMAGE_DIGEST = f"sha256:{'d' * 64}"
INSPECT_OUT = (
    f"id={IMAGE_ID} state=running health=healthy restarts=1 started=2026-12-02T10:11:12.123456789Z"
)
STATES = "\n".join(["active"] * (len(look.UNITS) - 1) + ["inactive"]) + "\n"
SHOW_OUT = (
    "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"
    f"Result=success\nNRestarts=2\nActiveEnterTimestamp=Wed 2026-12-02 10:11:12 UTC\n"
    f"Description={TENANT} {IP} {SECRET_PATH}\nExecStart={BLOB}\n"
)
SANDBOX_OUT = (
    "ProtectSystem=strict\n"
    "ReadWritePaths=/opt/branchleft /etc/branchleft /var/lib/branchleft/broker-slots "
    "/run/branchleft /var/lib/docker/volumes\n"
    "ReadOnlyPaths=/etc/branchleft/broker.env /etc/branchleft/broker-verify-key.bin "
    "/opt/branchleft/broker\n"
    f"NeedDaemonReload=no\nDescription={TENANT} {IP} {SECRET_PATH}\n"
)
REVISION = "b" * 40
SS_OUT = (
    f"LISTEN 0 4096 {IP}:8443 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n"
    f"LISTEN 0 128 [{IP6}]:22 [::]:*\nLISTEN 0 128 *:22 *:*\nLISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n"
)


PORTAL_OUT = (
    f"ERROR: password authentication failed for user {TENANT} at {IP}\n"
    "1 3 2026-12-04T10:00:00Z\n2 12 2026-12-05T01:30:07Z\n3 0 none\n4 7 2026-12-01T00:00:00Z\n"
    f"5 99 {TENANT}\n{TENANT} 4 none\n{SECRET_PATH}\n"
)
THEME_OUT = (
    f"mysql: [Warning] Using a password on {IP} for {LOGIN}\n"
    f"source\ncasper\nacme-{TENANT}\nNULL\n{SECRET_PATH}\n{IMAGE}\n{BLOB}\n"
)
DB_CLIENT_OUT = {look.PORTAL_DB_CONTAINER: PORTAL_OUT, look.TENANT_DB_CONTAINER: THEME_OUT}


def hostile_runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    """Answers each command in its real shape, with the planted values in every free position."""
    program, rest = argv[0], tuple(argv[1:])
    if program == look.SYSTEMCTL and rest[0] == "is-active":
        return 3, STATES
    if program == look.SYSTEMCTL and rest[0] == "list-units":
        return 0, f"● {TENANT}.service loaded failed failed {SECRET_PATH}\n● {IP}.service x\n"
    if program == look.SYSTEMCTL and rest[0] == "list-timers":
        return 0, f"Wed 10:00 1h {TENANT}.timer {TENANT}.service\n" + f"n/a n/a {LOGIN} {IP}\n"
    if program == look.SYSTEMCTL and look.SANDBOX_PROPERTY_FLAG in rest:
        return 0, SANDBOX_OUT
    if program == look.SYSTEMCTL:
        return 0, SHOW_OUT
    if program == look.DOCKER and rest[:1] == ("exec",):
        return 0, DB_CLIENT_OUT[rest[1]]
    if program == look.DOCKER and rest[:3] == ("ps", "--format", "{{.Names}}"):
        return 0, f"{CONTAINER}\n"
    if program == look.DOCKER and rest[0] == "ps":
        return 0, f"{CONTAINER}\t{IMAGE}\tUp 3 hours (unhealthy) {IP}:8443->80/tcp\n"
    if program == look.DOCKER and rest[0] == "inspect":
        return 0, INSPECT_OUT + "\n"
    if program == look.DOCKER and rest[0] == "version":
        return 0, f"27.5.1+{TENANT}\n"
    if program == look.DOCKER and rest[:2] == ("image", "inspect"):
        return 0, f"{REVISION}\n"
    if program == look.DOCKER and rest[:2] == ("volume", "ls"):
        return 0, VOLUME_LIST
    if program == look.DOCKER:
        return 0, f"{IMAGE}\t{IMAGE_DIGEST}\t{IMAGE_ID}\n<none>:<none>\t<none>\t{IMAGE_ID}\n"
    if program == look.SS:
        return 0, SS_OUT
    ident = rest[1]
    if rest[0] == "-t":
        by_ident = {
            "branchleft-tenant-entry": ENTRY_MESSAGES,
            "branchleft-tenant-db-entry": DB_ENTRY_MESSAGES,
        }
        return 0, _journal_text(ident, by_ident.get(ident, GENERIC_MESSAGES))
    if ident == "provisioning-controller-relay.service":
        return 0, _journal_text(ident, RELAY_MESSAGES)
    if ident == "provisioning-controller.service":
        return 0, _journal_text(ident, CONTROLLER_MESSAGES)
    if ident == "ssh.service":
        return 0, _journal_text(ident, SSH_MESSAGES)
    return 0, _journal_text(ident, GENERIC_MESSAGES)


FED = "/.ghost/activitypub* /.well-known/webfinger* /.well-known/nodeinfo*"
CONTROLLER_REGISTER = json.dumps(
    {"entries": [{"tenantId": TENANT, "appHostSlot": "demo-tenant", "hostnames": [IP]}]}
)
DEMO_REGISTER = json.dumps(
    {"demos": [{"tenantId": TENANT, "demoId": BLOB, "address": f"{LOGIN}@{IP}", "state": "LIVE"}]}
)
REQUEST_STATE = json.dumps(
    {
        "requests": [
            {"tier": "essentials", "state": "pending", "tenant_id": TENANT, "request_id": BLOB},
            {"tier": "essentials", "state": "approved", "tenant_id": TENANT},
            {"tier": "essentials", "state": "pending", "tenant_id": f"other-{LOGIN}"},
            {"tier": "professional-enquiry", "state": "pending", "tenant_id": TENANT},
        ]
    }
)
EDGE_FILE = (
    f"{{\n\temail {LOGIN}@{IP}\n}}\n(slot1-upstream) {{\n\treverse_proxy {IP}:8101\n}}\n"
    f"demo-{TENANT}.example.test {{\n"
    f"\t@federationPaths path {FED}\n\thandle @federationPaths {{\n\t\trespond 404\n\t}}\n"
    f"\theader {{\n\t\tX-Token {BLOB}\n\t}}\n}}\n"
    f"second-{LOGIN}.example.test {{\n"
    f"\t@federationPaths path {FED}\n\thandle @federationPaths {{\n\t\trespond 404\n\t}}\n}}\n"
)
ROUTE_V4 = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
)
ZERO = "0" * 32
ROUTE_V6 = (
    f"{ZERO} 00 {ZERO} 00 fe800000000000000000000000000001 00000400 1 0 00000003 eth0\n"
    f"{ZERO} 00 {ZERO} 00 {ZERO} 00000200 00000001 00000000 00200200 lo\n"
)
RESOLV_CONF = f"search {TENANT}.example\nnameserver 10.0.0.2\nnameserver 8.8.8.8\n"
OWNER_LINES = (
    "present dir 0755 1000 1000",
    "present file 0644 1000 1000",
    "present dir 0755 0 0",
)


class HostileFiles(look.Files):
    """The three file steps, answering with fixed rows; a digest and a floor are planted too."""

    def tail(self, path: str) -> look.Raw:
        if path.endswith("last-applied"):
            return look.Raw(0, (f"{'e' * 40}\n".strip(),))
        line = (
            "verdict={v} exit=0 reason={r} mode=check commit={c} playbook=ansible/playbooks/"
            f"{TENANT}.yml changed=0 started=2026-12-02T10:00:00Z finished=2026-12-02T10:01:00Z"
        )
        return look.Raw(
            0,
            (
                line.format(v="unchanged", r="ok", c="f" * 40),
                line.format(v=TENANT, r=SECRET_FILE, c="-"),
                f"{TENANT} {IP} {SECRET_PATH}",
            ),
        )

    def digest(self, path: str) -> look.Raw:
        if path == look.PROGRAM_PATH:
            return look.Raw(0, (TENANT,))
        return look.Raw(0, (DIGEST_A,))

    def fact(self, name: str) -> look.Raw:
        texts: dict[str, tuple[str, ...]] = {
            "tenant-ids": (
                "ok",
                CONTROLLER_REGISTER,
                "ok",
                DEMO_REGISTER,
                "ok",
                REQUEST_STATE,
            ),
            "demo-edge": ("ok", EDGE_FILE),
            "routes": ("ok", ROUTE_V4, "ok", ROUTE_V6),
            "resolver": ("ok", RESOLV_CONF),
            "owners": OWNER_LINES,
        }
        return look.Raw(0, texts[name])

    def document(self, path: str) -> look.Raw:
        if path == look.DEMO_REGISTER_PATH:
            demos = {"demos": [{"tenantId": TENANT, "address": IP, "demoId": LOGIN}]}
            return look.Raw(0, ("0644 0 0", json.dumps(demos)))
        requests = [{"state": "pending", "tenant_id": TENANT}, {"state": "approved"}]
        requests.append({"state": "pending", "address": IP})
        return look.Raw(0, ("0600 1000 1000", json.dumps({"requests": requests})))

    def pin(self, path: str) -> look.Raw:
        return look.Raw(0, (IMAGE_DIGEST,))

    def registry_config(self, path: str) -> look.Raw:
        return look.Raw(0, ("37",))

    def names(self, directory: str) -> look.Raw:
        if directory == "/run/branchleft":
            return look.Raw(0, ("file 0600 0 0", "file 0644 0 0", "file 0600 1000 1000"))
        if directory in look.SLOT_VOLUME_DIRECTORIES:
            return look.Raw(0, ("dir 0755 0 0", "file 0644 1000 1000", "file 0644 1000 1000"))
        if directory.endswith("secrets"):
            return look.Raw(0, ("file 0600 0 0",) * 7)
        if directory.endswith("control-plane"):
            return look.Raw(0, ("file 0644 1000 1000", "dir 0700 0 0"))
        return look.Raw(0, ("dir 0700 0 0", "link 0777 0 0", "file 0600 0 0"))

    def answer(self, slot: str, colour: str) -> look.Raw:
        return look.Raw(0, ("200" if (slot, colour) == ("0", "a") else "refused",))

    def media_trees(self) -> look.Raw:
        return look.Raw(0, ("7 0", "3 1"))

    def holder_scan(self) -> look.Raw:
        return look.Raw(0, ("5 3 2 1 0", " ".join(["1", "0"] * 7)))

    def edge_gate(self) -> look.Raw:
        rows = [f"{slot} {number} 401" for slot in "01" for number in range(1, 5)]
        return look.Raw(0, ("ok", *rows[:6], "1 3 200", "1 4 refused"))


def allowed_lines(check: str, text: str) -> list[tuple[str, str]]:
    schema = look.SCHEMAS[check]
    pairs = []
    for line in text.splitlines():
        name, separator, value = line.partition(": ")
        if not separator or not look.field_ok(schema, name, value):
            raise AssertionError(line)
        pairs.append((name, value))
    return pairs


class FieldTests(unittest.TestCase):
    """Every check prints named fields from its allowlist and nothing else."""

    def fields(self, check: str) -> dict[str, str]:
        text = look.run_check(check, hostile_runner, HostileFiles())
        return dict(allowed_lines(check, text))

    def test_every_check_has_a_formatter_and_a_schema(self) -> None:
        self.assertEqual(set(look.CHECKS), set(look.FORMATTERS))
        self.assertEqual(set(look.CHECKS), set(look.SCHEMAS))
        for check, schema in look.SCHEMAS.items():
            for name in schema:
                self.assertRegex(name, r"[a-z][a-z0-9_#]{0,63}\Z", (check, name))

    def test_no_planted_value_reaches_the_output_of_any_check(self) -> None:
        for check in look.CHECKS:
            with self.subTest(check):
                text = look.run_check(check, hostile_runner, HostileFiles())
                self.assertTrue(text, "an empty output proves nothing")
                for plant in PLANTS:
                    self.assertNotIn(plant, text)
                allowed_lines(check, text)
                self.assertNotIn("fields_rejected", text)
                self.assertNotIn("check_format_error", text)

    def test_serve_prints_the_same_fields_under_a_fixed_header(self) -> None:
        code, text = look.serve(
            {"SSH_ORIGINAL_COMMAND": "journal-ssh"}, [], hostile_runner, HostileFiles()
        )
        self.assertEqual(code, 0)
        header, _, body = text.partition("\n")
        self.assertEqual(header, "host-look check=journal-ssh")
        self.assertEqual(body, look.run_check("journal-ssh", hostile_runner, HostileFiles()))
        self.assertEqual(look.filter_output("journal-ssh", text), (text, 0))

    def test_garbage_in_every_command_and_file_prints_only_allowed_fields(self) -> None:
        blob = f"{TENANT} {IP} {IP6} {SECRET_PATH} {LOGIN} {BLOB} {{{{ \x00 \\ \"'\n" * 3

        class GarbageFiles(look.Files):
            def tail(self, path: str) -> look.Raw:
                return look.Raw(0, tuple(blob.splitlines()))

            def digest(self, path: str) -> look.Raw:
                return look.Raw(0, tuple(blob.splitlines()))

            def names(self, directory: str) -> look.Raw:
                return look.Raw(0, tuple(blob.splitlines()))

            def holder_scan(self) -> look.Raw:
                return look.Raw(0, tuple(blob.splitlines()))

            def edge_gate(self) -> look.Raw:
                return look.Raw(0, tuple(blob.splitlines()))

        for check in look.CHECKS:
            for runner in (
                lambda argv, timeout: (0, blob),
                lambda argv, timeout: (1, blob),
                lambda argv, timeout: (124, ""),
                lambda argv, timeout: (127, ""),
            ):
                with self.subTest(check):
                    text = look.run_check(check, runner, GarbageFiles())
                    for plant in PLANTS:
                        self.assertNotIn(plant, text)
                    allowed_lines(check, text)

    def test_an_error_is_an_exit_code_never_its_text(self) -> None:
        def failing(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 1, f"Error: cannot reach {IP} for {TENANT}: {SECRET_PATH}\n"

        for check in ("containers", "image-digests", "listeners", "container-health"):
            text = look.run_check(check, failing, HostileFiles())
            self.assertIn("_exit: 1\n", text)
            for plant in PLANTS:
                self.assertNotIn(plant, text)

    def test_delivery_names_the_floor_the_last_runs_and_the_digests(self) -> None:
        got = self.fields("delivery")
        self.assertEqual(got["last_applied_commit"], "e" * 40)
        self.assertEqual(got["runs_logged"], "3")
        self.assertEqual(got["run_1_verdict"], "unchanged")
        self.assertEqual(got["run_1_commit"], "f" * 40)
        self.assertEqual(got["run_2_verdict"], "other", "an id in a verdict is not printed")
        self.assertEqual(got["run_2_reason"], "other")
        self.assertEqual(got["run_2_commit"], "none")
        self.assertEqual(got["sha256_pull_trigger"], DIGEST_A)
        self.assertEqual(got["sha256_host_look"], "unreadable", "a non-digest is not printed")

    def test_units_gives_states_and_counts(self) -> None:
        got = self.fields("units")
        self.assertEqual(got["unit_docker_service_active"], "active")
        self.assertEqual(got["unit_provisioning_controller_relay_service_active"], "active")
        last = look._slug(look.UNITS[-1])
        self.assertEqual(got[f"unit_{last}_active"], "inactive")
        self.assertEqual(got["failed_units"], "2")
        self.assertEqual(got["timers_listed"], "1")

    def test_unit_status_gives_states_a_count_and_a_utc_time(self) -> None:
        got = self.fields("unit-status")
        self.assertEqual(got["unit_docker_service_load"], "loaded")
        self.assertEqual(got["unit_docker_service_sub"], "running")
        self.assertEqual(got["unit_docker_service_enabled"], "enabled")
        self.assertEqual(got["unit_docker_service_result"], "success")
        self.assertEqual(got["unit_docker_service_restarts"], "2")
        self.assertEqual(got["unit_docker_service_since"], "2026-12-02T10:11:12Z")

    def test_containers_are_counts(self) -> None:
        got = self.fields("containers")
        self.assertEqual(got["containers_listed"], "1")
        self.assertEqual(got["containers_up"], "1")
        self.assertEqual(got["containers_unhealthy"], "1")
        self.assertEqual(got["containers_restarting"], "0")

    def test_container_health_is_by_position_with_a_digest(self) -> None:
        got = self.fields("container-health")
        self.assertEqual(got["containers_inspected"], "1")
        self.assertEqual(got["container_1_image_id"], IMAGE_ID)
        self.assertEqual(got["container_1_state"], "running")
        self.assertEqual(got["container_1_health"], "healthy")
        self.assertEqual(got["container_1_restarts"], "1")
        self.assertEqual(got["container_1_started"], "2026-12-02T10:11:12Z")

    def test_a_container_line_in_any_other_shape_is_only_counted(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:3] == ("ps", "--format"):
                return 0, f"{CONTAINER}\n"
            return 0, f"/{CONTAINER} image={IMAGE} {INSPECT_OUT}\n"

        got = dict(allowed_lines("container-health", look.run_check("container-health", runner)))
        self.assertEqual(got["containers_inspected"], "0")
        self.assertEqual(got["containers_skipped"], "1")

    def test_container_volumes_print_the_name_and_destination_only(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:3] == ("ps", "--format"):
                return 0, f"{CONTAINER}\n"
            return 0, f"{INSPECT_OUT} volume=ghost-data dest=/var/lib/ghost\n"

        got = dict(allowed_lines("container-health", look.run_check("container-health", runner)))
        self.assertEqual(got["container_1_volumes"], "1")
        self.assertEqual(got["container_1_volume_1_name"], "ghost-data")
        self.assertEqual(got["container_1_volume_1_dest"], "/var/lib/ghost")
        self.assertEqual(got["containers_inspected"], "1")

    def test_a_bind_mount_or_a_source_path_is_never_printed(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:3] == ("ps", "--format"):
                return 0, f"{CONTAINER}\n"
            return 0, f"{INSPECT_OUT} bind source=/etc/secret dest=/mnt\n"

        text = look.run_check("container-health", runner)
        self.assertNotIn("/etc/secret", text)
        got = dict(allowed_lines("container-health", text))
        self.assertEqual(got["containers_inspected"], "0")
        self.assertEqual(got["containers_skipped"], "1")

    def test_image_digests_give_digests_never_a_repository(self) -> None:
        got = self.fields("image-digests")
        self.assertEqual(got["images_listed"], "2")
        self.assertEqual(got["image_1_digest"], IMAGE_DIGEST)
        self.assertEqual(got["image_2_digest"], "none")
        self.assertEqual(got["image_1_id"], IMAGE_ID)

    def test_files_sha256_has_one_named_field_per_delivered_file(self) -> None:
        got = self.fields("files-sha256")
        digests = {name: value for name, value in got.items() if name.startswith("sha256_")}
        self.assertEqual(len(digests), len(look.DIGEST_FIELDS) + len(look.EXPORT_DIGEST_FIELDS))
        self.assertEqual(got["sha256_sudoers_ansible_ci"], DIGEST_A)
        self.assertEqual(got["sha256_export_bundler_cli"], DIGEST_A)
        self.assertEqual(got["sha256_db_dump_nightly"], DIGEST_A)

    def test_the_demo_register_gives_mode_owner_and_a_digest_of_each_id_never_the_id(self) -> None:
        got = self.fields("files-sha256")
        self.assertEqual(got["demo_register_status"], "ok")
        self.assertEqual(got["demo_register_parse"], "ok")
        self.assertEqual(got["demo_register_mode"], "0644")
        self.assertEqual(got["demo_register_owner_uid"], "0")
        self.assertEqual(got["demo_register_owner_gid"], "0")
        self.assertEqual(got["demo_register_entries"], "1")
        digest = hashlib.sha256(TENANT.encode()).hexdigest()
        self.assertEqual(got["demo_register_1_tenant_sha256"], digest)

    def test_the_pending_store_is_counts_by_state_and_nothing_else(self) -> None:
        got = self.fields("files-sha256")
        self.assertEqual(got["pending_store_status"], "ok")
        self.assertEqual(got["pending_requests_total"], "3")
        self.assertEqual(got["pending_requests_pending"], "2")
        self.assertEqual(got["pending_requests_approved"], "1")
        self.assertEqual(got["pending_requests_other"], "0")

    def test_a_document_that_is_absent_or_unparsed_is_a_word_not_a_count(self) -> None:
        class Absent(HostileFiles):
            def document(self, path: str) -> look.Raw:
                if path == look.DEMO_REGISTER_PATH:
                    return look.Raw(1)
                return look.Raw(0, ("0600 0 0", "not json"))

        text = look.run_check("files-sha256", hostile_runner, Absent())
        got = dict(allowed_lines("files-sha256", text))
        self.assertEqual(got["demo_register_status"], "absent")
        self.assertNotIn("demo_register_mode", got)
        self.assertEqual(got["pending_store_parse"], "unreadable")
        self.assertNotIn("pending_requests_total", got)
        self.assertEqual(got["sha256_db_dump_nightly"], DIGEST_A)

    def test_a_document_path_outside_the_list_is_refused_before_any_read(self) -> None:
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Document("/etc/shadow"))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Document(look.DEMO_REGISTER_PATH + ".bak"))

    def test_no_tenant_id_or_address_of_a_document_reaches_the_output(self) -> None:
        text = look.run_check("files-sha256", hostile_runner, HostileFiles())
        for plant in PLANTS:
            self.assertNotIn(plant, text)

    def test_etc_branchleft_gives_counts_and_a_root_only_boolean(self) -> None:
        got = self.fields("etc-branchleft")
        self.assertEqual(got["secrets_dir_files"], "7")
        self.assertEqual(got["secrets_dir_root_only"], "true")
        self.assertEqual(got["control_plane_files"], "1")
        self.assertEqual(got["control_plane_dirs"], "1")
        self.assertEqual(got["control_plane_root_only"], "false")
        self.assertEqual(got["etc_branchleft_links"], "1")
        self.assertEqual(got["secrets_dir_state"], "present")

    def test_listeners_are_counts_by_kind_of_address(self) -> None:
        got = self.fields("listeners")
        sockets = {name: value for name, value in got.items() if name.startswith("tcp_")}
        self.assertEqual(
            sockets,
            {
                "tcp_listeners": "5",
                "tcp_listeners_loopback": "1",
                "tcp_listeners_wildcard": "2",
                "tcp_listeners_other": "2",
            },
        )

    def test_a_journal_is_counts_of_classes_and_two_times(self) -> None:
        got = self.fields("journal-docker")
        self.assertEqual(got["journal_docker_entries"], "4")
        self.assertEqual(got["journal_docker_entries_error"], "1")
        self.assertEqual(got["journal_docker_entries_timeout"], "1")
        self.assertEqual(got["journal_docker_entries_denied"], "1")
        self.assertEqual(got["journal_docker_first_entry"], "2026-12-02T10:00:00Z")
        self.assertEqual(got["journal_docker_last_entry"], "2026-12-02T10:03:00Z")

    def test_ssh_is_counts_of_logins_never_who_or_from_where(self) -> None:
        got = self.fields("journal-ssh")
        self.assertEqual(got["journal_ssh_accepted"], "1")
        self.assertEqual(got["journal_ssh_failed"], "2")

    def test_the_journal_time_is_utc(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 0, "2026-12-02T12:00:00+0200 h u[1]: x\n"

        got = dict(allowed_lines("journal-ring", look.run_check("journal-ring", runner)))
        self.assertEqual(got["journal_ring_first_entry"], "2026-12-02T10:00:00Z")

    def test_the_controller_pass_is_by_position_never_by_tenant(self) -> None:
        got = self.fields("controller-pass")
        self.assertEqual(got["controller_runs"], "2")
        self.assertEqual(got["controller_runs_complete"], "1")
        self.assertEqual(got["controller_runs_stopped"], "1")
        self.assertEqual(got["controller_run_1_status"], "complete")
        self.assertEqual(got["controller_run_1_ran"], "2")
        self.assertEqual(got["controller_run_1_not_applicable"], "1")
        self.assertEqual(got["controller_run_2_status"], "stopped")
        self.assertEqual(got["controller_run_2_skipped"], "2")
        self.assertEqual(got["controller_run_2_stop_reason"], "step-failed")
        self.assertEqual(got["controller_run_2_report_failures"], "2")
        self.assertEqual(got["controller_errors"], "2")
        self.assertEqual(got["controller_errors_run_config"], "1")
        self.assertEqual(got["controller_errors_other"], "1")
        self.assertEqual(got["journal_ssh_accepted"], "1")

    def test_a_stopped_run_names_its_step_from_the_closed_list_and_nothing_else(self) -> None:
        got = self.fields("controller-pass")
        self.assertEqual(got["controller_run_1_stopped_step"], "none")
        self.assertEqual(got["controller_run_2_stopped_step"], "render-host-secrets")

    def test_a_stopped_key_that_is_not_a_known_step_is_other(self) -> None:
        stopped = {**RUN_STOPPED, "stoppedAt": {"key": f"{TENANT}/{SECRET_FILE}", "reason": "x"}}
        text = _journal_text("provisioning-controller.service", (json.dumps(stopped),))

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 0, text

        got = dict(allowed_lines("controller-pass", look.run_check("controller-pass", runner)))
        self.assertEqual(got["controller_run_1_stopped_step"], "other")
        self.assertEqual(got["controller_run_1_stop_reason"], "none")

    def test_the_failed_steps_are_counted_by_step_and_by_why_never_by_text(self) -> None:
        got = self.fields("controller-pass")
        # Two `step-failed` events; the `step-retrying` one is not counted.
        self.assertEqual(got["controller_step_failed_render_host_secrets"], "1")
        self.assertEqual(got["controller_step_failed_other"], "1")
        self.assertEqual(got["controller_step_failed_create_database"], "0")
        self.assertEqual(got["controller_step_failed_why_input_file_unopenable"], "1")
        self.assertEqual(got["controller_step_failed_why_other"], "1")
        self.assertEqual(got["controller_step_failed_why_no_database_credential"], "0")

    def test_the_entry_points_results_are_counted_by_verb_and_never_name_a_tenant(self) -> None:
        got = self.fields("controller-pass")
        self.assertEqual(got["entry_verb_claim_done"], "1")
        self.assertEqual(got["entry_verb_owner_done"], "1")
        self.assertEqual(got["entry_verb_owner_failed"], "1")
        self.assertEqual(got["entry_verb_secrets_refused"], "1")
        # A verb outside the closed list and a result outside the three are counted nowhere.
        self.assertEqual(sum(int(v) for k, v in got.items() if k.startswith("entry_verb_")), 4)
        self.assertEqual(got["db_entry_created"], "2")
        self.assertEqual(got["db_entry_created_undelivered"], "1")
        # Only the entry point's own refusal line counts, not a line that merely says "refused".
        self.assertEqual(got["db_entry_refused"], "1")

    def test_the_relay_runs_are_counted_by_what_they_did(self) -> None:
        got = self.fields("controller-pass")
        self.assertEqual(got["relay_runs_added"], "1")
        self.assertEqual(got["relay_approvals_added"], "2")
        self.assertEqual(got["relay_runs_unchanged"], "1")
        self.assertEqual(got["relay_runs_refused"], "1")

    def test_a_long_list_is_cut_to_the_limit_and_the_rest_counted(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:3] == ("ps", "--format"):
                return 0, "\n".join(f"c{i}" for i in range(75)) + "\n"
            return 0, INSPECT_OUT + "\n"

        got = dict(allowed_lines("container-health", look.run_check("container-health", runner)))
        self.assertEqual(got["containers_inspected"], "75")
        self.assertEqual(got["containers_omitted"], str(75 - look.MAX_ITEMS))
        self.assertIn(f"container_{look.MAX_ITEMS}_state", got)
        self.assertNotIn(f"container_{look.MAX_ITEMS + 1}_state", got)

    def test_the_redaction_is_gone_the_fields_are_the_control(self) -> None:
        self.assertFalse(hasattr(look, "redact"))
        self.assertFalse(hasattr(client, "redact"))


class RealFilesTests(unittest.TestCase):
    """The real file readers, on a temporary directory: a name never leaves them."""

    def test_names_returns_kinds_modes_and_owners_and_no_name(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            for name in (SECRET_FILE, TENANT, f"{IP}.pem"):
                path = Path(scratch) / name
                path.write_text("x")
                path.chmod(0o640)
            (Path(scratch) / "sub").mkdir()
            raw = look.Files().names(scratch)
        self.assertEqual(raw.code, 0)
        self.assertEqual(len(raw.lines), 4)
        joined = "\n".join(raw.lines)
        for plant in (SECRET_FILE, TENANT, IP, "sub", "pem"):
            self.assertNotIn(plant, joined)
        for line in raw.lines:
            self.assertRegex(line, r"(file|dir|link) [0-7]{4} \d+ \d+\Z")

    def test_a_missing_directory_is_code_1_and_the_text_is_never_kept(self) -> None:
        self.assertEqual(look.Files().names("/nonexistent-look-dir"), look.Raw(1))

    def test_digest_is_a_digest_or_a_state_word(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "f"
            path.write_text("abc")
            link = Path(scratch) / "l"
            link.symlink_to(path)
            files = look.Files()
            self.assertRegex(files.digest(str(path)).lines[0], r"[0-9a-f]{64}\Z")
            self.assertEqual(files.digest(str(link)).lines, ("absent",)[:0] or ("not-regular",))
            self.assertEqual(files.digest(scratch + "/none").lines, ("absent",))

    def test_tail_returns_the_last_lines_only(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "log"
            path.write_text("\n".join(f"line{i}" for i in range(9)) + "\n")
            with mock.patch.dict(look.TAIL_PATHS, {str(path): 2}):
                raw = look.Files().tail(str(path))
        self.assertEqual(raw, look.Raw(0, ("line7", "line8")))

    def test_document_gives_mode_owner_and_text_and_a_link_is_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "doc.json"
            path.write_text('{"demos": []}')
            path.chmod(0o640)
            raw = look.Files().document(str(path))
            link = Path(scratch) / "link.json"
            link.symlink_to(path)
            linked = look.Files().document(str(link))
        self.assertEqual(raw.code, 0)
        self.assertEqual(raw.lines[0].split()[0], "0640")
        self.assertEqual(raw.lines[1], '{"demos": []}')
        self.assertEqual(linked, look.Raw(3))
        self.assertEqual(look.Files().document(scratch + "/none.json"), look.Raw(1))


class FieldSabotageTests(unittest.TestCase):
    """Red then green: the guard removed prints a planted value, the guard in place does not."""

    def test_without_the_schema_a_name_and_a_value_outside_it_are_printed(self) -> None:
        schema = look.SCHEMAS["units"]
        # Red: a guard that accepts everything prints a tenant id and an address.
        with mock.patch.object(look, "field_ok", lambda *args: True):
            red = look.Out(schema)
            red.put("tenant", TENANT)
            red.put("unit_docker_service_active", IP)
        self.assertIn(TENANT, red.text())
        self.assertIn(IP, red.text())
        # Green: the real guard prints neither and counts both.
        green = look.Out(schema)
        green.put("tenant", TENANT)
        green.put("unit_docker_service_active", IP)
        self.assertEqual(green.text(), "fields_rejected: 2\n")

    def test_a_formatter_that_prints_raw_text_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for raw in results:
                for index, line in enumerate(raw.lines):
                    out.put(f"unit_docker_service_active_{index}", line)
                    out.put("failed_units", line)

        with mock.patch.dict(look.FORMATTERS, {"units": leaky}):
            text = look.run_check("units", hostile_runner, HostileFiles())
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        self.assertIn("fields_rejected", text)

    def test_without_the_client_filter_host_text_reaches_the_log_with_it_it_does_not(self) -> None:
        hostile = (
            f"host-look check=units\nunit_docker_service_active: active\n"
            f"ssh: connect to host {IP} port 22: refused\nunit_docker_service_active: {TENANT}\n"
            f"tenant: {TENANT}\ntcp_listeners: 3\n{SECRET_PATH}\n"
        )
        # Red: a pass-through prints all of it.
        with mock.patch.object(look, "filter_output", lambda check, text: (text, 0)):
            code, red = client.look_at(ClientTests.ENV, lambda argv, timeout: (0, hostile))
        self.assertIn(TENANT, red)
        # Green: the real filter keeps the header and the one field, and counts the rest.
        code, green = client.look_at(ClientTests.ENV, lambda argv, timeout: (0, hostile))
        self.assertEqual(code, 0)
        for plant in PLANTS:
            self.assertNotIn(plant, green)
        self.assertIn("unit_docker_service_active: active\n", green)
        self.assertNotIn("tcp_listeners", green, "another check's field is not this check's")
        self.assertTrue(green.endswith("lines_dropped: 5\n"), green)

    def test_the_sabotaged_runner_fixtures_are_really_hostile(self) -> None:
        # The planted values are in the raw text each check reads, so a pass is not vacuous.
        for check, steps in look.CHECKS.items():
            raw_text = ""
            for step in steps:
                if isinstance(step, look.Run):
                    raw_text += hostile_runner(step.argv, 1)[1]
                elif isinstance(step, look.EachContainer):
                    raw_text += hostile_runner((look.DOCKER, "ps", "--format", "{{.Names}}"), 1)[1]
                elif isinstance(step, look.Query):
                    raw_text += hostile_runner(look.query_argv(step.name), 1)[1]
            if check not in (
                "delivery",
                "files-sha256",
                "etc-branchleft",
                "secret-holders",
                "edge-gate",
            ):
                self.assertTrue(any(plant in raw_text for plant in PLANTS), check)


class ClientTests(unittest.TestCase):
    ENV = {
        "HOST": "ops1",
        "CHECK": "units",
        "TARGETS": json.dumps(
            {"ops1": "ansible-look@198.51.100.7", "app1": "ansible-look@198.51.100.8"}
        ),
        "KEY": "KEYBODY",
        "KNOWN_HOSTS": "198.51.100.7 ssh-ed25519 AAAA",
        "JUMP_HOST": "jump@203.0.113.1",
        "JUMP_KEY": "JUMPKEYBODY",
    }

    def test_an_input_outside_the_lists_is_refused_before_any_connection(self) -> None:
        for host, check in (
            ("mx1", "units"),
            ("edge1", "units"),
            ("edget", "units"),
            ("ops1; id", "units"),
            ("ops1", "restart"),
            ("ops1", "units; id"),
            ("", ""),
        ):
            recorder = Recorder()
            code, text = client.look_at({**self.ENV, "HOST": host, "CHECK": check}, recorder)
            self.assertEqual(code, 2, (host, check))
            self.assertIn("refused", text)
            self.assertEqual(recorder.calls, [])

    def test_a_target_that_is_not_a_plain_user_at_address_is_refused(self) -> None:
        for target in ("-oProxyCommand=id", "a b@c", "ansible-look@h;id", "ansible-look@", ""):
            env = {**self.ENV, "TARGETS": json.dumps({"ops1": target})}
            code, _ = client.look_at(env, Recorder())
            self.assertEqual(code, 2, target)

    def test_the_one_remote_word_is_the_check_and_the_call_is_an_argument_list(self) -> None:
        recorder = Recorder("host-look check=units\nactive\n")
        code, text = client.look_at(self.ENV, recorder)
        self.assertEqual(code, 0)
        (argv,) = recorder.calls
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[-3:], ("--", "ansible-look@198.51.100.7", "units"))
        self.assertIn("ProxyJump=jump_hop", argv)
        self.assertTrue(text.startswith("host-look host=ops1 check=units exit=0\n"))

    def test_the_address_never_reaches_the_log(self) -> None:
        recorder = Recorder("ssh: connect to host 198.51.100.7 port 22: refused via 203.0.113.1\n")
        _, text = client.look_at(self.ENV, recorder)
        self.assertNotIn("198.51.100.7", text)
        self.assertNotIn("203.0.113.1", text)
        self.assertTrue(text.endswith("lines_dropped: 1\n"))

    def test_a_host_in_the_second_hop_list_goes_through_both_hops(self) -> None:
        env = {
            **self.ENV,
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-look@198.51.100.7\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        self.assertIn("ProxyJump=jump_hop,jump_hop2", recorder.calls[0])
        other = Recorder()
        client.look_at({**env, "HOST": "app1"}, other)
        self.assertIn("ProxyJump=jump_hop", other.calls[0])

    def test_the_second_hop_list_matches_the_address_not_the_user(self) -> None:
        env = {
            **self.ENV,
            "TARGETS": json.dumps({"ops1": "ansible-look@198.51.100.7"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-ci@198.51.100.7\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        (argv,) = recorder.calls
        self.assertIn("ProxyJump=jump_hop,jump_hop2", argv)
        self.assertEqual(argv[-2], "ansible-look@198.51.100.7")

    def test_a_different_address_in_the_second_hop_list_takes_one_hop(self) -> None:
        env = {
            **self.ENV,
            "TARGETS": json.dumps({"ops1": "ansible-look@198.51.100.8"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-ci@198.51.100.7\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        (argv,) = recorder.calls
        self.assertIn("ProxyJump=jump_hop", argv)
        self.assertNotIn("ProxyJump=jump_hop,jump_hop2", argv)

    def test_the_key_files_are_private_and_gone_after(self) -> None:
        seen: list[Path] = []

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            key = Path(argv[argv.index("-i") + 1])
            seen.append(key)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            return 0, ""

        client.look_at(self.ENV, runner)
        self.assertFalse(seen[0].exists())

    def test_main_masks_the_addresses_before_anything_else(self) -> None:
        out = io.StringIO()
        with (
            mock.patch.dict("os.environ", self.ENV, clear=True),
            mock.patch.object(client, "run_ssh", Recorder()),
            mock.patch("sys.stdout", out),
        ):
            client.main()
        self.assertTrue(out.getvalue().startswith("::add-mask::ansible-look@198.51.100.7\n"))


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text()
        self.doc = yaml.safe_load(self.text)
        self.inputs = self.doc[True]["workflow_dispatch"]["inputs"]

    def test_the_only_trigger_is_a_dispatch(self) -> None:
        self.assertEqual(set(self.doc[True]), {"workflow_dispatch"})

    def test_the_choices_are_exactly_the_hosts_and_the_checks(self) -> None:
        self.assertEqual(self.inputs["host"]["options"], sorted(look.HOSTS))
        self.assertEqual(self.inputs["check"]["options"], sorted(look.CHECKS))
        self.assertEqual({i["type"] for i in self.inputs.values()}, {"choice"})

    def test_mx1_and_edge1_are_named_nowhere_as_a_choice(self) -> None:
        for name in look.NEVER_HOSTS:
            self.assertNotIn(name, self.inputs["host"]["options"])

    def test_no_input_or_event_text_is_in_a_command(self) -> None:
        for job in self.doc["jobs"].values():
            for step in job["steps"]:
                run = step.get("run", "")
                self.assertNotRegex(run, r"\$\{\{")
                self.assertNotIn("inputs", run)

    def test_the_inputs_reach_the_program_by_environment_only(self) -> None:
        step = self.doc["jobs"]["look"]["steps"][1]
        self.assertEqual(step["env"]["HOST"], "${{ inputs.host }}")
        self.assertEqual(step["env"]["CHECK"], "${{ inputs.check }}")
        self.assertEqual(step["run"], "python3 ansible/tools/host_look_client.py")

    def test_the_job_is_main_only_read_only_and_in_its_own_environment(self) -> None:
        job = self.doc["jobs"]["look"]
        self.assertEqual(job["environment"], "host-look")
        self.assertEqual(job["if"], "github.ref == 'refs/heads/main'")
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertNotIn("write", self.text.replace("read-only", ""))

    def test_secrets_are_read_in_the_one_step_and_the_checkout_keeps_no_token(self) -> None:
        steps = self.doc["jobs"]["look"]["steps"]
        self.assertNotIn("secrets.", json.dumps(steps[0]))
        self.assertIs(steps[0]["with"]["persist-credentials"], False)
        names = set(re.findall(r"secrets\.([A-Z0-9_]+)", self.text))
        self.assertEqual(
            names,
            {
                "HOST_LOOK_TARGETS",
                "HOST_LOOK_KEY",
                "ANSIBLE_KNOWN_HOSTS",
                "SSH_JUMP_HOST",
                "SSH_JUMP_KEY",
                "SSH_JUMP2_HOST",
                "SSH_JUMP2_KEY",
                "ANSIBLE_JUMP2_HOSTS",
            },
        )
        self.assertNotIn("SSH_APPLY_KEY", self.text)
        self.assertNotIn("ANSIBLE_CHECK_KEY", self.text)
        self.assertNotIn("ANSIBLE_HOSTS", names)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        for uses in re.findall(r"uses:\s*(\S+)", self.text):
            self.assertRegex(uses, r"@[0-9a-f]{40}\Z")


class ExportDigestTests(unittest.TestCase):
    """The files-sha256 check prints the export bundler's files as the role ships them, only those.

    The table in host_look.py is the one place the program names them (it cannot read the role at
    run time), so a test holds it equal to the role's own lists. A file the role ships and the table
    lacks is a file no look can show; a table entry the role does not ship is a look of nothing.
    """

    @staticmethod
    def _yaml(path: str) -> dict[str, object]:
        document = yaml.safe_load((ROOT / "ansible/roles/export_bundler" / path).read_text("utf-8"))
        return document if isinstance(document, dict) else {}

    def test_table_is_the_role_release_list_plus_commit_and_entry_program(self) -> None:
        defaults = self._yaml("defaults/main.yml")
        vars_ = self._yaml("vars/main.yml")
        bundler = str(defaults["export_bundler_dir"])
        release = defaults["export_bundler_release_files"]
        if not isinstance(release, list):
            self.fail("the role's release files are not a list")
        expected = {f"{bundler}/{entry['path']}" for entry in release}
        expected.add(f"{bundler}/COMMIT")
        expected.add(str(vars_["export_bundler_entry_program_path"]))
        self.assertEqual(set(look.EXPORT_DIGEST_FIELDS), expected - look.EXPORT_NOT_DIGESTED)
        self.assertEqual(len(look.EXPORT_DIGEST_FIELDS), 30)

    def test_the_one_file_left_out_is_the_one_the_guard_refuses_by_name(self) -> None:
        for path in look.EXPORT_NOT_DIGESTED:
            with self.subTest(path):
                self.assertNotIn(path, look.EXPORT_DIGEST_FIELDS)
                self.assertTrue(look.SECRET_FILE_NAME.search(path.rpartition("/")[2]))
                with self.assertRaises(look.NotReadOnly):
                    look.assert_digest_path(path)
        for path in look.EXPORT_DIGEST_PATHS:
            with self.subTest(path):
                look.assert_digest_path(path)

    def test_field_names_are_unique_and_do_not_collide_with_the_delivery_fields(self) -> None:
        names = list(look.EXPORT_DIGEST_FIELDS.values())
        self.assertEqual(len(set(names)), len(names))
        self.assertFalse(set(names) & set(look.DIGEST_FIELDS.values()))

    def test_the_guard_allows_the_export_files_and_nothing_else(self) -> None:
        for path in look.EXPORT_DIGEST_PATHS:
            look.assert_read_only(look.Digest(path))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Digest("/root/export-bundler-state/out/anything"))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Digest("/root/export-bundler/dist/unlisted.js"))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Digest("/root/export-bundler/dist/operatorToken.js"))


NEW_DIGESTS = {
    "/opt/branchleft/db/provision/extract_tenant_binlog.py": "sha256_db_extract_tenant_binlog",
    "/usr/local/sbin/branchleft-slot": "sha256_demo_slot_wrapper",
    "/opt/branchleft/demo-host/current/demo-host/provision/demo_go_live.py": "sha256_demo_go_live",
    "/opt/branchleft/demo-host/current/demo-host/provision/render_demo_site.py": (
        "sha256_demo_render_site"
    ),
}
BATCH2_DIGESTS = {
    "/etc/sudoers.d/branchleft-slot": "sha256_sudoers_branchleft_slot",
    "/etc/systemd/system/branchleft-health-router@.service": "sha256_unit_file_health_router",
}
SLOT_FIELDS = tuple(
    f"slot_{slot}_colour_{colour}_{word}"
    for slot in look.SLOT_NAMES
    for colour in look.COLOURS
    for word in ("load", "active", "sub", "health")
) + tuple(
    f"slot_{slot}_router_{word}" for slot in look.SLOT_NAMES for word in ("load", "active", "sub")
)
# Every field the named reads and new steps add, by the check that prints it. A test requires each
# one in the output and a sabotage removes each in turn: the presence test then names it, red.
NEW_FIELDS: dict[str, tuple[str, ...]] = {
    "controller-pass": (
        "tenant_ids_controller_status",
        "tenant_ids_controller_parse",
        "tenant_ids_controller_entries",
        "tenant_ids_controller_demo_slot_entries",
        "tenant_ids_demo_status",
        "tenant_ids_demo_entries",
        "tenant_ids_both",
        "tenant_ids_controller_only",
        "tenant_ids_demo_only",
        "tenant_ids_match",
        "request_store_status",
        "essentials_requests_total",
        "essentials_requests_pending",
        "essentials_pending_demo_tenant",
        "essentials_pending_other_tenant",
        "journal_ssh_accepted_from_private",
        "entry_owner_first_result",
        "entry_owner_last_result",
        "entry_owner_last_reason",
    ),
    "delivery": (
        *NEW_DIGESTS.values(),
        *BATCH2_DIGESTS.values(),
        "demo_content_volumes",
        "demo_content_media_files",
        "demo_content_media_capped",
        "demo_edge_status",
        "demo_edge_site_blocks",
        "demo_edge_federation_matchers",
        "demo_edge_federation_matchers_complete",
        "demo_edge_federation_refusals",
        "demo_edge_federation_other_lines",
    ),
    "files-sha256": (*NEW_DIGESTS.values(), *BATCH2_DIGESTS.values()),
    "units": (
        "unit_branchleft_demo_egress_service_active",
        "unit_branchleft_demo_egress_revert_timer_active",
        "unit_branchleft_host_egress_service_active",
        "unit_branchleft_host_egress_timer_active",
    ),
    "unit-status": (
        "unit_branchleft_demo_egress_revert_timer_since",
        "unit_branchleft_host_egress_timer_enabled",
        "broker_sandbox_protect_system",
        "broker_sandbox_rw_paths",
        "broker_sandbox_ro_paths",
        "broker_sandbox_rw_docker_volumes",
        "broker_sandbox_rw_run_branchleft",
        "broker_sandbox_need_daemon_reload",
        *SLOT_FIELDS,
    ),
    "containers": ("docker_server_major",),
    "image-digests": ("image_1_revision", "image_2_revision"),
    "etc-branchleft": (
        "run_branchleft_state",
        "run_branchleft_files",
        "run_branchleft_root_only",
        "run_branchleft_files_not_private",
        "counter_volume_state",
        "counter_volume_owner_uid",
        "counter_volume_owner_gid",
        "counter_file_kind",
        "counter_file_mode",
        "counter_file_owner_uid",
        "run_branchleft_dir_mode",
    ),
    "listeners": (
        "default_route_v4_status",
        "default_route_v4_count",
        "default_route_v4_1_gateway",
        "default_route_v4_1_metric",
        "default_route_v6_status",
        "default_route_v6_count",
        "resolver_status",
        "resolver_nameservers",
        "resolver_nameservers_private",
        "resolver_nameservers_public",
    ),
}


def _look(check: str, files: look.Files | None = None, runner: look.Runner | None = None) -> str:
    return look.run_check(check, runner or hostile_runner, files or HostileFiles())


def _fields(
    check: str, files: look.Files | None = None, runner: look.Runner | None = None
) -> dict[str, str]:
    return dict(allowed_lines(check, _look(check, files, runner)))


def _missing(check: str) -> list[str]:
    printed = {line.partition(": ")[0] for line in _look(check).splitlines()}
    return sorted(set(NEW_FIELDS[check]) - printed)


class NewFieldTests(unittest.TestCase):
    """The fields the named reads and the new steps add, and the values they must show."""

    def test_every_new_field_is_in_its_checks_output_and_its_schema(self) -> None:
        for check, names in NEW_FIELDS.items():
            with self.subTest(check):
                self.assertEqual(_missing(check), [])
                for name in names:
                    self.assertIn(look._INDEX.sub("_#", name), look.SCHEMAS[check])

    def test_the_two_registers_are_compared_by_id_and_no_id_is_printed(self) -> None:
        got = _fields("controller-pass")
        self.assertEqual(got["tenant_ids_controller_status"], "ok")
        self.assertEqual(got["tenant_ids_controller_entries"], "1")
        self.assertEqual(got["tenant_ids_controller_demo_slot_entries"], "1")
        self.assertEqual(got["tenant_ids_demo_entries"], "1")
        self.assertEqual(got["tenant_ids_both"], "1")
        self.assertEqual(got["tenant_ids_controller_only"], "0")
        self.assertEqual(got["tenant_ids_demo_only"], "0")
        self.assertEqual(got["tenant_ids_match"], "true")
        text = _look("controller-pass")
        for plant in (TENANT, BLOB, IP, LOGIN):
            self.assertNotIn(plant, text)

    def test_registers_with_different_ids_do_not_match(self) -> None:
        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                raw = super().fact(name)
                if name != "tenant-ids":
                    return raw
                other = json.dumps({"demos": [{"tenantId": f"other-{TENANT}"}]})
                return look.Raw(0, (*raw.lines[:3], other, *raw.lines[4:]))

        got = _fields("controller-pass", Files())
        self.assertEqual(got["tenant_ids_match"], "false")
        self.assertEqual(got["tenant_ids_both"], "0")
        self.assertEqual(got["tenant_ids_controller_only"], "1")
        self.assertEqual(got["tenant_ids_demo_only"], "1")
        self.assertEqual(got["essentials_pending_demo_tenant"], "0")
        self.assertEqual(got["essentials_pending_other_tenant"], "2")

    def test_a_register_that_is_absent_or_not_json_is_a_word_and_never_a_match(self) -> None:
        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                if name != "tenant-ids":
                    return super().fact(name)
                return look.Raw(0, ("absent", "", "ok", f"not json {TENANT}", "unreadable", ""))

        got = _fields("controller-pass", Files())
        self.assertEqual(got["tenant_ids_controller_status"], "absent")
        self.assertNotIn("tenant_ids_controller_parse", got)
        self.assertEqual(got["tenant_ids_demo_status"], "ok")
        self.assertEqual(got["tenant_ids_demo_parse"], "unreadable")
        self.assertEqual(got["request_store_status"], "unreadable")
        self.assertEqual(got["tenant_ids_match"], "false")
        self.assertNotIn("essentials_requests_total", got)
        self.assertNotIn(TENANT, _look("controller-pass", Files()))

    def test_the_pending_essentials_requests_are_counted_for_the_demo_tenant(self) -> None:
        got = _fields("controller-pass")
        self.assertEqual(got["essentials_requests_total"], "3", "a professional enquiry is not one")
        self.assertEqual(got["essentials_requests_pending"], "2")
        self.assertEqual(got["essentials_pending_demo_tenant"], "1")
        self.assertEqual(got["essentials_pending_other_tenant"], "1")

    def test_the_new_digests_are_in_both_digest_checks_and_never_a_secret_path(self) -> None:
        for check in ("files-sha256", "delivery"):
            got = _fields(check)
            for path, field in NEW_DIGESTS.items():
                with self.subTest(check, path=path):
                    self.assertIn(path, look.DIGEST_PATHS)
                    self.assertEqual(got[field], DIGEST_A)
                    look.assert_digest_path(path)

    def test_the_demo_edge_counts_site_blocks_and_the_federation_refusal(self) -> None:
        got = _fields("delivery")
        self.assertEqual(got["demo_edge_status"], "ok")
        self.assertEqual(got["demo_edge_site_blocks"], "2", "a global block and a snippet are not")
        self.assertEqual(got["demo_edge_federation_matchers"], "2")
        self.assertEqual(got["demo_edge_federation_matchers_complete"], "2")
        self.assertEqual(got["demo_edge_federation_refusals"], "2")
        self.assertEqual(got["demo_edge_federation_other_lines"], "0")
        text = _look("delivery")
        for plant in (TENANT, BLOB, IP, LOGIN):
            self.assertNotIn(plant, text)

    def test_a_demo_edge_that_routes_a_federation_path_is_counted_not_hidden(self) -> None:
        route = "\thandle /.well-known/WebFinger* {\n\t\treverse_proxy x\n\t}\n"
        leaky = EDGE_FILE.replace("\theader {", route + "\theader {")
        leaky = leaky.replace(" /.well-known/nodeinfo*", "", 1)

        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                return look.Raw(0, ("ok", leaky)) if name == "demo-edge" else super().fact(name)

        got = _fields("delivery", Files())
        self.assertEqual(got["demo_edge_federation_matchers"], "2")
        self.assertEqual(got["demo_edge_federation_matchers_complete"], "1")
        self.assertEqual(got["demo_edge_federation_other_lines"], "1")
        self.assertNotIn("reverse_proxy", _look("delivery", Files()))

    def test_a_demo_edge_candidate_that_is_absent_is_only_a_word(self) -> None:
        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                return look.Raw(0, ("absent", "")) if name == "demo-edge" else super().fact(name)

        got = _fields("delivery", Files())
        self.assertEqual(got["demo_edge_status"], "absent")
        self.assertNotIn("demo_edge_site_blocks", got)

    def test_the_egress_units_are_in_the_unit_checks(self) -> None:
        for unit in (
            "branchleft-demo-egress.service",
            "branchleft-demo-egress-revert.timer",
            "branchleft-host-egress.service",
            "branchleft-host-egress.timer",
        ):
            self.assertIn(unit, look.UNITS)
            self.assertRegex(unit, look.UNIT_NAME)

    def test_the_broker_sandbox_is_counts_and_two_facts_never_a_path(self) -> None:
        got = _fields("unit-status")
        self.assertEqual(got["broker_sandbox_protect_system"], "strict")
        self.assertEqual(got["broker_sandbox_rw_paths"], "5")
        self.assertEqual(got["broker_sandbox_ro_paths"], "3")
        self.assertEqual(got["broker_sandbox_rw_docker_volumes"], "true")
        self.assertEqual(got["broker_sandbox_rw_run_branchleft"], "true")
        self.assertEqual(got["broker_sandbox_need_daemon_reload"], "false")
        for plant in PLANTS:
            self.assertNotIn(plant, _look("unit-status"))

    def test_a_sandbox_without_the_two_paths_says_false_and_a_marked_path_still_counts(
        self,
    ) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if look.SANDBOX_PROPERTY_FLAG in argv:
                return 0, (
                    "ProtectSystem=full\nReadWritePaths=-/run/branchleft /opt/branchleft\n"
                    "ReadOnlyPaths=\nNeedDaemonReload=yes\n"
                )
            return hostile_runner(argv, timeout)

        got = _fields("unit-status", runner=runner)
        self.assertEqual(got["broker_sandbox_protect_system"], "full")
        self.assertEqual(got["broker_sandbox_rw_docker_volumes"], "false")
        self.assertEqual(got["broker_sandbox_rw_run_branchleft"], "true")
        self.assertEqual(got["broker_sandbox_ro_paths"], "0")
        self.assertEqual(got["broker_sandbox_need_daemon_reload"], "true")

    def test_a_host_without_the_broker_unit_prints_zeros_and_falses_and_the_load_state(
        self,
    ) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if look.SANDBOX_PROPERTY_FLAG in argv:
                return 0, ""
            return hostile_runner(argv, timeout)

        got = _fields("unit-status", runner=runner)
        self.assertEqual(got["broker_sandbox_rw_paths"], "0")
        self.assertEqual(got["broker_sandbox_rw_docker_volumes"], "false")
        self.assertEqual(got["broker_sandbox_protect_system"], "other")

    def test_the_docker_server_major_is_a_number_and_the_rest_of_the_version_is_not_printed(
        self,
    ) -> None:
        got = _fields("containers")
        self.assertEqual(got["docker_server_major"], "27")
        self.assertNotIn(TENANT, _look("containers"))

    def test_a_docker_that_fails_or_prints_text_has_no_major(self) -> None:
        def failing(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1] == "version":
                return 1, f"Cannot connect to the Docker daemon at {IP}\n"
            return hostile_runner(argv, timeout)

        got = _fields("containers", runner=failing)
        self.assertNotIn("docker_server_major", got)
        self.assertEqual(got["docker_server_exit"], "1")

        def garbled(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1] == "version":
                return 0, f"{TENANT}\n"
            return hostile_runner(argv, timeout)

        self.assertNotIn("docker_server_major", _fields("containers", runner=garbled))

    def test_each_image_row_has_its_revision_label_or_none(self) -> None:
        got = _fields("image-digests")
        self.assertEqual(got["image_1_revision"], REVISION)
        self.assertEqual(got["image_2_revision"], REVISION, "same id, same label")

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:3] == ("image", "inspect"):
                return 0, f"<no value> {TENANT} {IP}\n"
            return hostile_runner(argv, timeout)

        got = _fields("image-digests", runner=runner)
        self.assertEqual(got["image_1_revision"], "none")
        for plant in PLANTS:
            self.assertNotIn(plant, _look("image-digests", runner=runner))

    def test_an_image_is_inspected_once_by_the_id_the_listing_gave_with_the_fixed_format(
        self,
    ) -> None:
        recorder = Recorder()

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            recorder(argv, timeout)
            return hostile_runner(argv, timeout)

        _look("image-digests", runner=runner)
        inspects = [call for call in recorder.calls if call[1:3] == ("image", "inspect")]
        self.assertEqual(
            inspects,
            [(look.DOCKER, "image", "inspect", "--format", look.IMAGE_REVISION_FORMAT, IMAGE_ID)],
        )
        self.assertNotIn("Env", look.IMAGE_REVISION_FORMAT)
        self.assertEqual(look.IMAGE_REVISION_FORMAT.count("index"), 1)

    def test_the_lock_directory_shows_whether_every_lock_file_is_private_to_root(self) -> None:
        got = _fields("etc-branchleft")
        self.assertEqual(got["run_branchleft_state"], "present")
        self.assertEqual(got["run_branchleft_files"], "3")
        self.assertEqual(got["run_branchleft_root_only"], "false")
        self.assertEqual(got["run_branchleft_files_not_private"], "2")

        class Private(HostileFiles):
            def names(self, directory: str) -> look.Raw:
                if directory == "/run/branchleft":
                    return look.Raw(0, ("file 0600 0 0", "file 0600 0 0"))
                return super().names(directory)

        got = _fields("etc-branchleft", Private())
        self.assertEqual(got["run_branchleft_root_only"], "true")
        self.assertEqual(got["run_branchleft_files_not_private"], "0")

    def test_the_counter_volume_and_file_owners_are_numbers_and_never_a_path(self) -> None:
        got = _fields("etc-branchleft")
        self.assertEqual(got["counter_volume_kind"], "dir")
        self.assertEqual(got["counter_volume_mode"], "0755")
        self.assertEqual(got["counter_volume_owner_uid"], "1000")
        self.assertEqual(got["counter_volume_owner_gid"], "1000")
        self.assertEqual(got["counter_file_kind"], "file")
        self.assertEqual(got["counter_file_owner_uid"], "1000")
        self.assertEqual(got["run_branchleft_dir_owner_uid"], "0")

    def test_a_missing_counter_file_is_absent_with_no_owner(self) -> None:
        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                if name != "owners":
                    return super().fact(name)
                return look.Raw(0, (OWNER_LINES[0], "absent none none none none", OWNER_LINES[2]))

        got = _fields("etc-branchleft", Files())
        self.assertEqual(got["counter_file_state"], "absent")
        self.assertEqual(got["counter_file_owner_uid"], "none")
        self.assertEqual(got["counter_file_mode"], "none")

    def test_the_default_route_and_the_resolver_are_counts_and_kinds_never_addresses(self) -> None:
        got = _fields("listeners")
        self.assertEqual(got["default_route_v4_status"], "ok")
        self.assertEqual(got["default_route_v4_count"], "1", "the subnet route is not a default")
        self.assertEqual(got["default_route_v4_1_gateway"], "private")
        self.assertEqual(got["default_route_v4_1_metric"], "100")
        self.assertEqual(got["default_route_v6_count"], "1", "a reject route is not one")
        self.assertEqual(got["resolver_nameservers"], "2")
        self.assertEqual(got["resolver_nameservers_private"], "1")
        self.assertEqual(got["resolver_nameservers_public"], "1")
        self.assertEqual(got["resolver_nameservers_loopback"], "0")
        text = _look("listeners")
        for needle in ("10.0.0", "8.8.8.8", TENANT, "0100000A"):
            self.assertNotIn(needle, text)

    def test_a_public_gateway_an_onlink_one_and_a_down_route_are_told_apart(self) -> None:
        public = "eth0\t00000000\t08080808\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
        onlink = "eth1\t00000000\t00000000\t0001\t0\t0\t200\t00000000\t0\t0\t0\n"
        down = "eth2\t00000000\t0100000A\t0002\t0\t0\t300\t00000000\t0\t0\t0\n"
        header = ROUTE_V4.splitlines()[0] + "\n"

        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                if name == "routes":
                    return look.Raw(0, ("ok", header + public + onlink + down, "absent", ""))
                if name == "resolver":
                    lines = "nameserver 127.0.0.53\nnameserver fe80::1%eth0\nnameserver ::1\n"
                    lines += "nameserver x\n"
                    return look.Raw(0, ("ok", lines))
                return super().fact(name)

        got = _fields("listeners", Files())
        self.assertEqual(got["default_route_v4_count"], "2")
        self.assertEqual(got["default_route_v4_1_gateway"], "public")
        self.assertEqual(got["default_route_v4_2_gateway"], "onlink")
        self.assertEqual(got["default_route_v6_status"], "absent")
        self.assertNotIn("default_route_v6_count", got)
        self.assertEqual(got["resolver_nameservers"], "4")
        self.assertEqual(got["resolver_nameservers_loopback"], "2")
        self.assertEqual(got["resolver_nameservers_other"], "2")

    def test_a_host_with_no_default_route_says_zero(self) -> None:
        class Files(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                if name == "routes":
                    return look.Raw(0, ("ok", ROUTE_V4.splitlines()[0] + "\n", "ok", ""))
                if name == "resolver":
                    return look.Raw(0, ("unreadable", ""))
                return super().fact(name)

        got = _fields("listeners", Files())
        self.assertEqual(got["default_route_v4_count"], "0")
        self.assertNotIn("default_route_v4_1_gateway", got)
        self.assertEqual(got["default_route_v6_count"], "0")
        self.assertEqual(got["resolver_status"], "unreadable")
        self.assertNotIn("resolver_nameservers", got)


class NamedReadGuardTests(unittest.TestCase):
    """The named reads read exactly these files, and a path named like a secret is refused."""

    EXPECTED: dict[str, tuple[str, ...]] = {
        "tenant-ids": (
            "/etc/branchleft/provisioning-controller/register.json",
            "/etc/branchleft/control-plane/provisioning/demos/demos.json",
            "/var/lib/branchleft/control-plane/provisioning/state.json",
        ),
        "demo-edge": ("/var/lib/branchleft/demo-candidates/Caddyfile",),
        "resolver": ("/etc/resolv.conf",),
        "routes": ("/proc/net/route", "/proc/net/ipv6_route"),
        "owners": (
            "/var/lib/docker/volumes/website_contact-metrics/_data",
            "/var/lib/docker/volumes/website_contact-metrics/_data/contact-send-failures.count",
            "/run/branchleft",
        ),
    }

    def test_the_files_the_program_may_read_are_exactly_these(self) -> None:
        self.assertEqual(dict(look.FACT_FILES), self.EXPECTED)
        for paths in look.FACT_FILES.values():
            for path in paths:
                with self.subTest(path):
                    look.assert_fact_path(path)

    def test_the_secret_rule_and_the_digest_directories_are_not_widened(self) -> None:
        self.assertNotIn("/var/lib/branchleft", look.DIGEST_DIRECTORIES)
        self.assertNotIn("/etc/branchleft/provisioning-controller", look.DIGEST_DIRECTORIES)
        self.assertNotIn("/opt/branchleft/demo-host/current", look.DIGEST_DIRECTORIES)
        self.assertNotIn("/opt/branchleft/demo-host/releases", look.DIGEST_DIRECTORIES)
        for name in (
            "secret",
            "passwd",
            "token",
            "credential",
            "private",
            "x.env",
            "x.pem",
            "x.key",
        ):
            self.assertTrue(look.SECRET_FILE_NAME.search(name), name)
        self.assertIsNone(look.SECRET_FILE_NAME.search("contact-send-failures.count"))

    def test_a_fact_path_that_is_not_clean_or_is_named_like_a_secret_is_refused(self) -> None:
        for path in (
            "etc/resolv.conf",
            "/etc/../etc/shadow",
            "/etc//resolv.conf",
            "/etc/resolv.conf/",
            "/etc/./resolv.conf",
            "/etc/branchleft/secrets/stripe-key",
            "/etc/branchleft/broker.env",
            "/root/.ssh/id_ed25519",
            "/etc/branchleft/token/register.json",
            "/etc/ssl/private/site.pem",
        ):
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_fact_path(path)

    def test_without_the_guard_a_secret_named_file_is_read_with_it_the_table_is_refused(
        self,
    ) -> None:
        path = "/etc/branchleft/secrets/stripe-live-key"
        poisoned = {**look.FACT_FILES, "resolver": (path,)}

        class Files(look.Files):
            def __init__(self) -> None:
                self.read: list[str] = []

            def fact(self, name: str) -> look.Raw:
                self.read += list(poisoned[name])
                return look.Raw(0, ("ok", ""))

        red = Files()
        with (
            mock.patch.object(look, "FACT_FILES", poisoned),
            mock.patch.object(look, "CHECKS", {"listeners": (look.Fact("resolver"),)}),
            mock.patch.object(look, "assert_fact_path", lambda candidate: None),
        ):
            look.run_check("listeners", Recorder(), red)
        self.assertEqual(red.read, [path], "red: with the guard removed the file is read")
        green = Files()
        with (
            mock.patch.object(look, "FACT_FILES", poisoned),
            mock.patch.object(look, "CHECKS", {"listeners": (look.Fact("resolver"),)}),
            self.assertRaises(look.NotReadOnly),
        ):
            look.run_check("listeners", Recorder(), green)
        self.assertEqual(green.read, [], "green: the file was never read")

    def test_a_check_that_names_a_read_outside_the_list_runs_nothing(self) -> None:
        recorder = Recorder()
        poisoned = {
            "listeners": (look.Run((look.SS, "-H", "-l", "-t", "-n")), look.Fact("shadow")),
        }
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("listeners", recorder)
        self.assertEqual(recorder.calls, [])


class RealFactTests(unittest.TestCase):
    """The real file reads of the named reads, on a temporary directory."""

    def test_a_fact_gives_a_state_word_then_the_text_and_a_link_is_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            plain = Path(scratch) / "a"
            plain.write_text("hello")
            link = Path(scratch) / "b"
            link.symlink_to(plain)
            folder = Path(scratch) / "c"
            folder.mkdir()
            table = {"tenant-ids": (str(plain), str(link), str(folder))}
            with mock.patch.dict(look.FACT_FILES, table):
                raw = look.Files().fact("tenant-ids")
            self.assertEqual(raw.lines, ("ok", "hello", "not-regular", "", "not-regular", ""))
            with mock.patch.dict(look.FACT_FILES, {"resolver": (str(link), scratch + "/none")}):
                followed = look.Files().fact("resolver")
        self.assertEqual(followed.lines, ("ok", "hello", "absent", ""), "only the resolver follows")

    def test_a_file_over_the_size_limit_is_a_word_and_is_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            big = Path(scratch) / "big"
            big.write_text("x" * 20)
            with (
                mock.patch.object(look, "FILE_LIMIT", 10),
                mock.patch.dict(look.FACT_FILES, {"demo-edge": (str(big),)}),
            ):
                raw = look.Files().fact("demo-edge")
        self.assertEqual(raw.lines, ("too-large", ""))

    def test_owners_is_kind_mode_and_numbers_by_lstat_and_never_opens_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch) / "d"
            folder.mkdir()
            folder.chmod(0o750)
            plain = Path(scratch) / "f"
            plain.write_text("x")
            plain.chmod(0o640)
            gone = str(Path(scratch) / "none")
            with mock.patch.dict(look.FACT_FILES, {"owners": (str(folder), str(plain), gone)}):
                raw = look.Files().fact("owners")
        owner = f"{os.getuid()} {os.getgid()}"
        self.assertEqual(raw.lines[0], f"present dir 0750 {owner}")
        self.assertEqual(raw.lines[1], f"present file 0640 {owner}")
        self.assertEqual(raw.lines[2], "absent none none none none")


class NewFieldSabotageTests(unittest.TestCase):
    """Red then green: a field removed from the output is named by the presence test."""

    def test_removing_any_new_field_makes_the_presence_test_red_and_restoring_it_green(
        self,
    ) -> None:
        real_put = look.Out.put
        for check, names in NEW_FIELDS.items():
            self.assertEqual(_missing(check), [], f"green: {check}")
            for name in names:

                def dropping(self: look.Out, field: str, value: object, drop: str = name) -> None:
                    if field != drop:
                        real_put(self, field, value)

                with (
                    self.subTest(check=check, field=name),
                    mock.patch.object(look.Out, "put", dropping),
                ):
                    self.assertEqual(_missing(check), [name], "red: the removed field is named")

    def test_a_new_formatter_that_prints_raw_text_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for raw in results:
                for line in raw.lines:
                    out.put("resolver_nameservers", line)
                    out.put("tenant_ids_match", line)
                    out.put("docker_server_major", line)
                    out.put("image_1_revision", line)

        for check in ("listeners", "controller-pass", "containers", "image-digests"):
            with self.subTest(check), mock.patch.dict(look.FORMATTERS, {check: leaky}):
                text = _look(check)
            for plant in (TENANT, IP, LOGIN, BLOB, "demo-tenant"):
                self.assertNotIn(plant, text)

    def test_garbage_in_every_named_read_prints_only_allowed_fields(self) -> None:
        class Garbage(HostileFiles):
            def fact(self, name: str) -> look.Raw:
                junk = f"{TENANT} {IP} {SECRET_PATH}\x00\n{{{{ ]["
                counts = {"tenant-ids": 6, "demo-edge": 2, "routes": 4, "resolver": 2, "owners": 3}
                return look.Raw(
                    0, ("ok", junk) * (counts[name] // 2) + (("ok",) * (counts[name] % 2))
                )

        for check in ("controller-pass", "delivery", "listeners", "etc-branchleft"):
            with self.subTest(check):
                text = _look(check, Garbage())
                for plant in PLANTS:
                    self.assertNotIn(plant, text)


class BatchThreeTests(unittest.TestCase):
    """The slot volumes, the demo image pins, the registry credentials, the pinned files' digests
    and the owner verb's dated lines: each a fixed field, with no name, credential or text."""

    def fields(self, check: str) -> dict[str, str]:
        text = look.run_check(check, hostile_runner, HostileFiles())
        return dict(allowed_lines(check, text))

    def test_the_volume_listing_is_the_one_docker_volume_command_in_the_one_shape(self) -> None:
        look.assert_read_only(look.Run(look.VOLUME_LS_ARGV))
        for argv in (
            (look.DOCKER, "volume", "ls", "--format", "{{json .}}"),
            (look.DOCKER, "volume", "ls"),
            (look.DOCKER, "volume", "ls", "--format", "{{.Name}}", "--quiet"),
            (look.DOCKER, "volume", "inspect", "ghost-slot-0-content"),
            (look.DOCKER, "volume", "rm", "ghost-slot-0-content"),
            (look.DOCKER, "volume", "prune", "--force"),
            (look.DOCKER, "volume", "create", "x"),
        ):
            with self.subTest(argv), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Run(argv))

    def test_without_the_exact_match_another_volume_command_is_allowed_with_it_it_is_not(
        self,
    ) -> None:
        sneaky = look.Run((look.DOCKER, "volume", "rm", "ghost-slot-0-content"))
        recorder = Recorder()
        poisoned = {"containers": (sneaky,)}
        # Red: a guard that lets any `docker volume` command through runs the removal.
        with (
            mock.patch.object(look, "CHECKS", poisoned),
            mock.patch.object(look, "assert_read_only", lambda step: None),
        ):
            look.run_check("containers", recorder)
        self.assertEqual(recorder.calls, [sneaky.argv])
        # Green: the real guard refuses it and nothing runs.
        green = Recorder()
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("containers", green)
        self.assertEqual(green.calls, [])

    def test_the_volume_names_are_the_fixed_ones_and_a_tenants_volume_is_only_counted(self) -> None:
        got = self.fields("container-health")
        self.assertEqual(got["volumes_listed"], "5")
        self.assertEqual(got["volumes_other"], "3")
        self.assertEqual(got["slot_0_content_present"], "true")
        self.assertEqual(got["slot_0_data_present"], "true")
        self.assertEqual(got["slot_1_content_present"], "false")
        self.assertEqual(got["slot_6_data_present"], "false")
        self.assertEqual(got["slot_0_content_state"], "present")
        self.assertEqual(got["slot_0_content_files"], "2")
        self.assertEqual(got["slot_0_content_dirs"], "1")
        text = look.run_check("container-health", hostile_runner, HostileFiles())
        for plant in (TENANT, SECRET_FILE, CONTAINER):
            self.assertNotIn(plant, text)

    def test_the_slot_volume_names_are_the_demo_hosts_formulas(self) -> None:
        self.assertEqual(SLOT_NAMES_EXPECTED, set(look.SLOT_VOLUME_NAMES.values()))
        self.assertEqual(look.SLOT_VOLUME_NAMES["slot_0_content"], "ghost-slot-0-content")
        self.assertEqual(look.SLOT_VOLUME_NAMES["slot_0_data"], "ghost-demo-30001-data")
        self.assertEqual(look.SLOT_VOLUME_NAMES["slot_6_data"], "ghost-demo-30007-data")

    def test_a_volume_listing_that_fails_is_an_exit_code_and_the_directories_still_answer(
        self,
    ) -> None:
        def failing(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:3] == ("volume", "ls"):
                return 1, f"Error {TENANT} {SECRET_PATH}"
            return hostile_runner(argv, timeout)

        text = look.run_check("container-health", failing, HostileFiles())
        got = dict(allowed_lines("container-health", text))
        self.assertEqual(got["volumes_exit"], "1")
        self.assertNotIn("volumes_listed", got)
        self.assertEqual(got["slot_3_data_state"], "present")
        self.assertNotIn(TENANT, text)

    def test_an_absent_slot_volume_directory_says_absent_and_counts_nothing(self) -> None:
        class Files(HostileFiles):
            def names(self, directory: str) -> look.Raw:
                return look.Raw(1)

        text = look.run_check("container-health", hostile_runner, Files())
        got = dict(allowed_lines("container-health", text))
        self.assertEqual(got["slot_0_content_state"], "absent")
        self.assertNotIn("slot_0_content_files", got)

    def test_a_directory_outside_the_slot_volumes_is_refused(self) -> None:
        for directory in (
            f"{look.VOLUME_ROOT_DIR}/ghost-{TENANT}-content/_data",
            f"{look.VOLUME_ROOT_DIR}/ghost-slot-0-content/_data/images",
            f"{look.VOLUME_ROOT_DIR}/ghost-slot-0-content/../x",
            f"{look.VOLUME_ROOT_DIR}/ghost-slot-7-content/_data",
        ):
            with self.subTest(directory), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Names(directory))

    def test_a_formatter_that_prints_a_volume_name_or_a_credential_is_stopped_by_the_schema(
        self,
    ) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for index, line in enumerate(results[0].lines):
                out.put(f"volume_{index}_name", line)
                out.put("volumes_listed", line)
                out.put("registry_config_bytes", line)
                out.put("registry_config_status", line)

        for check in ("container-health", "image-digests"):
            with self.subTest(check):
                schema = look.SCHEMAS[check]
                runner = Recorder(f"{TENANT}\n{SECRET_FILE}\n{BLOB}\n")
                raw = look.run_step(look.Run(look.VOLUME_LS_ARGV), runner, HostileFiles())
                # Red: with the field guard removed the planted values are printed.
                with mock.patch.object(look, "field_ok", lambda *args: True):
                    red = look.Out(schema)
                    leaky(red, [raw])
                self.assertIn(TENANT, red.text())
                self.assertIn(BLOB, red.text())
                # Green: the real schema prints none of them and counts every one.
                green = look.Out(schema)
                leaky(green, [raw])
                for plant in (TENANT, SECRET_FILE, BLOB):
                    self.assertNotIn(plant, green.text())
                self.assertIn("fields_rejected", green.text())

    def test_the_registry_config_is_never_opened_only_its_size_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "config.json"
            body = json.dumps({"auths": {f"registry.{TENANT}.example": {"auth": BLOB}}})
            path.write_text(body)

            def opened(*args: object, **kwargs: object) -> object:
                raise OSError

            with (
                mock.patch.object(Path, "read_bytes", opened),
                mock.patch.object(Path, "read_text", opened),
                mock.patch.object(Path, "open", opened),
                mock.patch("builtins.open", opened),
            ):
                raw = look.Files().registry_config(str(path))
            self.assertEqual(raw, look.Raw(0, (str(len(body)),)))
            self.assertEqual(look.Files().registry_config(scratch + "/none"), look.Raw(1))
            self.assertEqual(look.Files().registry_config(scratch), look.Raw(3))

    def test_a_stand_in_that_opens_the_config_is_the_red_the_real_read_turns_green(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "config.json"
            path.write_text(json.dumps({"auths": {"ghcr.io": {"auth": BLOB}}}))

            def reading(candidate: str) -> look.Raw:
                return look.Raw(0, (Path(candidate).read_text(),))

            # Red: a reader that opens the file puts its text in the raw answer.
            with mock.patch.object(look, "_registry_file", reading):
                red = look.Files().registry_config(str(path))
            self.assertIn(BLOB, red.lines[0])
            # Green: the real one returns a size and the text never leaves the file.
            green = look.Files().registry_config(str(path))
            self.assertNotIn(BLOB, "".join(green.lines))
            # And were a formatter to print the red answer, the schema would stop it.
            out = look.Out(look.SCHEMAS["image-digests"])
            out.put("registry_config_bytes", red.lines[0])
            self.assertEqual(out.text(), "fields_rejected: 1\n")

    def test_a_registry_config_that_is_a_link_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "real.json"
            target.write_text('{"auths": {}}')
            link = Path(scratch) / "config.json"
            link.symlink_to(target)
            self.assertEqual(look.Files().registry_config(str(link)), look.Raw(3))

    def test_the_registry_fields_are_a_word_and_a_size(self) -> None:
        got = self.fields("image-digests")
        self.assertEqual(got["registry_config_status"], "present")
        self.assertEqual(got["registry_config_bytes"], "37")
        for name in got:
            self.assertFalse(name.startswith("registry_auth"), name)

    def test_an_absent_registry_config_says_so(self) -> None:
        class Files(HostileFiles):
            def registry_config(self, path: str) -> look.Raw:
                return look.Raw(1)

        got = dict(
            allowed_lines("image-digests", look.run_check("image-digests", hostile_runner, Files()))
        )
        self.assertEqual(got["registry_config_status"], "absent")
        self.assertNotIn("registry_config_bytes", got)

    def test_a_registry_config_outside_the_list_is_refused_before_any_read(self) -> None:
        for path in ("/root/.docker/other.json", "/home/x/.docker/config.json", "/etc/shadow"):
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.RegistryConfig(path))

    def test_a_pin_file_gives_its_digest_and_never_the_image_name(self) -> None:
        digest = f"sha256:{'b' * 64}"
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "mail-spool.image.env"
            pins = {str(path): ("mail_spool", "IMAGE"), scratch + "/none": ("sidecar", "IMAGE")}
            with mock.patch.object(look, "PIN_FILES", pins):
                path.write_text(f"IMAGE=registry.example/{TENANT}/spool:1@{digest}\n")
                self.assertEqual(look.Files().pin(str(path)), look.Raw(0, (digest,)))
                for text in (
                    f"IMAGE=registry.example/x@{digest}\nTOKEN={BLOB}\n",
                    f"OTHER=registry.example/x@{digest}\n",
                    "IMAGE=registry.example/x:latest\n",
                    f"IMAGE=x@sha256:{'b' * 63}\n",
                    "",
                ):
                    path.write_text(text)
                    self.assertEqual(look.Files().pin(str(path)), look.Raw(0, ("malformed",)))
                self.assertEqual(look.Files().pin(scratch + "/none"), look.Raw(1))
                path.write_text("IMAGE=x@" + "y" * 5000)
                self.assertEqual(look.Files().pin(str(path)), look.Raw(4))

    def test_the_image_pins_say_whether_that_image_is_on_the_host(self) -> None:
        got = self.fields("image-digests")
        for name in ("mail_spool", "sidecar"):
            self.assertEqual(got[f"image_pin_{name}_digest"], IMAGE_DIGEST)
            self.assertEqual(got[f"image_pin_{name}_loaded"], "true")

        class Files(HostileFiles):
            def pin(self, path: str) -> look.Raw:
                return look.Raw(0, (f"sha256:{'9' * 64}",))

        text = look.run_check("image-digests", hostile_runner, Files())
        got = dict(allowed_lines("image-digests", text))
        self.assertEqual(got["image_pin_mail_spool_loaded"], "false")

    def test_a_pin_with_no_digest_is_a_word_and_is_never_loaded(self) -> None:
        class Files(HostileFiles):
            def pin(self, path: str) -> look.Raw:
                return look.Raw(1)

        got = dict(
            allowed_lines("image-digests", look.run_check("image-digests", hostile_runner, Files()))
        )
        self.assertEqual(got["image_pin_sidecar_digest"], "absent")
        self.assertEqual(got["image_pin_sidecar_loaded"], "false")

    def test_a_pin_file_outside_the_list_is_refused(self) -> None:
        for path in ("/etc/branchleft/mail-spool.env", "/etc/branchleft/secrets/x.image.env"):
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Pin(path))

    def test_the_pinned_files_have_their_digest_fields_in_both_checks(self) -> None:
        for check in ("delivery", "files-sha256"):
            got = self.fields(check)
            for path, field in PINNED_FILES.items():
                with self.subTest(check=check, path=path):
                    self.assertIn(path, look.DIGEST_PATHS)
                    self.assertEqual(got[f"sha256_{field}"], DIGEST_A)

    def test_only_the_one_release_directory_is_listed_never_current_or_its_siblings(self) -> None:
        self.assertIn(look.DEMO_RELEASE_DIRECTORY, look.DIGEST_DIRECTORIES)
        for directory in (
            "/opt/branchleft/demo-host",
            "/opt/branchleft/demo-host/current",
            "/opt/branchleft/demo-host/releases",
            "/opt/branchleft/demo-host/current/demo-host",
        ):
            self.assertNotIn(directory, look.DIGEST_DIRECTORIES)
        for path in (
            f"{look.DEMO_RELEASE_DIRECTORY}/operator_token.py",
            f"{look.DEMO_RELEASE_DIRECTORY}/../../.env",
            f"{look.DEMO_RELEASE_DIRECTORY}/x.pem",
            "/opt/branchleft/mail-spool/mail-spool.env",
            "/opt/branchleft/mail-spool/compose.override.yml.env",
            "/usr/local/lib/branchleft/demo_token.py",
        ):
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Digest(path))

    def test_the_pinned_files_are_the_ones_the_roles_pin_by_name(self) -> None:
        build = yaml.safe_load((ROOT / "ansible/roles/demo1_build/defaults/main.yml").read_text())
        pinned = {entry["path"].rpartition("/")[2] for entry in build["demo1_build_release_files"]}
        released = {
            path.rpartition("/")[2]
            for path in look.DIGEST_PATHS
            if path.startswith(look.DEMO_RELEASE_DIRECTORY)
        }
        self.assertTrue(released)
        self.assertLessEqual(released, pinned, "a released file the role does not pin")
        spool = yaml.safe_load(
            (ROOT / "ansible/roles/demo1_egress_spool/defaults/main.yml").read_text()
        )
        spool_names = {
            entry["path"].rpartition("/")[2] for entry in spool["demo1_egress_spool_files"]
        }
        self.assertIn("branchleft_demo_egress.py", spool_names)
        self.assertIn("branchleft-demo-egress.service", spool_names)
        self.assertIn("mail-spool-compose.demo1.yml", spool_names)

    def test_the_owner_verb_results_are_dated_lines_with_a_fixed_word(self) -> None:
        got = self.fields("controller-pass")
        self.assertEqual(got["entry_owner_lines"], "2")
        self.assertEqual(got["entry_owner_1_result"], "done")
        self.assertEqual(got["entry_owner_1_reason"], "none")
        self.assertEqual(got["entry_owner_2_result"], "failed")
        self.assertEqual(got["entry_owner_2_reason"], "owner")
        self.assertRegex(got["entry_owner_2_at"], r"2026-12-02T10:\d\d:00Z\Z")
        self.assertLess(got["entry_owner_1_at"], got["entry_owner_2_at"])
        self.assertNotIn("entry_owner_3_result", got)

    def test_a_missing_program_and_a_word_outside_the_list_are_told_apart(self) -> None:
        messages = (
            f"verb=owner slug={TENANT} result=failed step=program-missing",
            f"verb=owner slug={TENANT} result=refused reason=container-not-running",
            f"verb=owner slug={TENANT} result=failed step={SECRET_FILE}",
            f"verb=owner slug={TENANT} result=failed step={TENANT}.{IP}",
            f"verb=claim slug={TENANT} result=failed step=program-missing",
            f"verb=owner slug={TENANT} result=busy",
        )

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:2] == ("-t",) and argv[2] == "branchleft-tenant-entry":
                return 0, _journal_text(argv[2], messages)
            return hostile_runner(argv, timeout)

        text = look.run_check("controller-pass", runner, HostileFiles())
        got = dict(allowed_lines("controller-pass", text))
        self.assertEqual(got["entry_owner_lines"], "4")
        self.assertEqual(got["entry_owner_1_reason"], "program-missing")
        self.assertEqual(got["entry_owner_2_result"], "refused")
        self.assertEqual(got["entry_owner_2_reason"], "container-not-running")
        self.assertEqual(got["entry_owner_3_reason"], "other")
        self.assertEqual(got["entry_owner_4_reason"], "other")
        for plant in PLANTS:
            self.assertNotIn(plant, text)

    def test_the_failure_words_are_the_entry_programs_own(self) -> None:
        program = ROOT / "ansible/roles/tenant_entry/files/branchleft_tenant_entry.py"
        used = set(re.findall(r'\b(?:fail|refuse)\("([a-z0-9-]+)"', program.read_text()))
        self.assertEqual(used, set(look.ENTRY_REASON_WORDS))

    def test_a_long_run_of_owner_lines_is_cut_to_the_last_twenty(self) -> None:
        messages = tuple(f"verb=owner slug={TENANT} result=done" for _ in range(25))

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[1:2] == ("-t",) and argv[2] == "branchleft-tenant-entry":
                return 0, _journal_text(argv[2], messages)
            return hostile_runner(argv, timeout)

        got = dict(
            allowed_lines(
                "controller-pass", look.run_check("controller-pass", runner, HostileFiles())
            )
        )
        self.assertEqual(got["entry_owner_lines"], "25")
        self.assertIn("entry_owner_20_at", got)
        self.assertNotIn("entry_owner_21_at", got)


STACK_PIN = f"sha256:{'7' * 64}"
STACK_OTHER = f"sha256:{'8' * 64}"
ZITADEL_DIGEST = f"sha256:{'6' * 64}"


def stack_runner(
    running: Sequence[str], references: dict[str, str], calls: list[tuple[str, ...]] | None = None
) -> look.Runner:
    """A docker that lists `running` and answers the one fixed-name inspect from `references`."""

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if calls is not None:
            calls.append(tuple(argv))
        if tuple(argv[1:4]) == ("ps", "--format", "{{.Names}}"):
            return 0, "\n".join(running) + "\n"
        if argv[1] == "inspect" and argv[3] == look.CONFIG_IMAGE_FORMAT:
            return 0, references[argv[4]] + "\n"
        return hostile_runner(argv, timeout)

    return runner


STACK_NAMES = look.PORTAL_STACK_CONTAINERS
STACK_REFS = {
    STACK_NAMES["portal"]: f"ghcr.io/branchleft/portal-apps@{STACK_PIN}",
    STACK_NAMES["console"]: f"registry.example/{TENANT}/portal-apps@{STACK_PIN}",
    STACK_NAMES["provisioning"]: f"ghcr.io/branchleft/portal-apps@{STACK_PIN}",
    STACK_NAMES["zitadel"]: f"ghcr.io/zitadel/zitadel:v4.19.4@{ZITADEL_DIGEST}",
}


class PinnedPortalFiles(HostileFiles):
    def __init__(self, pin: look.Raw | None = None) -> None:
        self.pinned = pin or look.Raw(0, (STACK_PIN,))

    def pin(self, path: str) -> look.Raw:
        return self.pinned if path == look.CONTROL_PLANE_PIN_PATH else super().pin(path)


class PortalStackTests(unittest.TestCase):
    """The portal stack's fixed containers: the digest each runs, and whether it is the pin."""

    def look_at(
        self,
        running: Sequence[str],
        refs: dict[str, str] | None = None,
        files: look.Files | None = None,
        calls: list[tuple[str, ...]] | None = None,
    ) -> tuple[dict[str, str], str]:
        runner = stack_runner(running, refs or STACK_REFS, calls)
        text = look.run_check("container-health", runner, files or PinnedPortalFiles())
        return dict(allowed_lines("container-health", text)), text

    def test_the_names_are_the_stack_composes_own(self) -> None:
        compose = yaml.safe_load((ROOT / "hetzner/control-plane/stack/compose.yml").read_text())
        for service, name in look.PORTAL_STACK_CONTAINERS.items():
            self.assertIn(service, compose["services"])
            self.assertEqual(name, f"{compose['name']}-{service}-1")
        for service in look.PORTAL_STACK_PINNED:
            self.assertEqual(compose["services"][service]["image"], "${IMAGE}")
        self.assertEqual(
            set(look.PORTAL_STACK_CONTAINERS), {"portal", "console", "provisioning", "zitadel"}
        )

    def test_the_pin_file_is_the_one_the_deploy_wrapper_writes(self) -> None:
        role = yaml.safe_load((ROOT / "ansible/roles/control_plane/vars/main.yml").read_text())
        self.assertEqual(look.CONTROL_PLANE_PIN_PATH, role["control_plane_image_record"])
        self.assertEqual(look.PIN_FILES[look.CONTROL_PLANE_PIN_PATH], ("control_plane", "IMAGE"))

    def test_each_fixed_container_gives_its_digest_and_the_three_say_whether_it_is_the_pin(
        self,
    ) -> None:
        got, text = self.look_at(list(STACK_NAMES.values()))
        self.assertEqual(got["portal_stack_pin"], STACK_PIN)
        for service in ("portal", "console", "provisioning"):
            self.assertEqual(got[f"portal_stack_{service}_running"], "true")
            self.assertEqual(got[f"portal_stack_{service}_digest"], STACK_PIN)
            self.assertEqual(got[f"portal_stack_{service}_matches_pin"], "true")
        self.assertEqual(got["portal_stack_zitadel_digest"], ZITADEL_DIGEST)
        self.assertNotIn("portal_stack_zitadel_matches_pin", got, "zitadel is not on the owner pin")
        self.assertEqual(got["portal_stack_other_containers"], "0")
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        self.assertNotIn("ghcr.io", text)

    def test_another_container_is_counted_never_named_and_never_inspected(self) -> None:
        calls: list[tuple[str, ...]] = []
        others = (f"ghost-{TENANT}", "control-plane-db-1", f"{TENANT}-sidecar")
        got, text = self.look_at([*STACK_NAMES.values(), *others], calls=calls)
        self.assertEqual(got["portal_stack_other_containers"], "3")
        for other in others:
            self.assertNotIn(other, text)
        inspected = {
            call[-1]
            for call in calls
            if call[1] == "inspect" and call[3] == look.CONFIG_IMAGE_FORMAT
        }
        self.assertEqual(inspected, set(STACK_NAMES.values()))

    def test_a_digest_that_is_not_the_pin_a_tag_and_a_stopped_container_are_told_apart(
        self,
    ) -> None:
        refs = {
            **STACK_REFS,
            STACK_NAMES["portal"]: f"ghcr.io/branchleft/portal-apps@{STACK_OTHER}",
            STACK_NAMES["console"]: "ghcr.io/branchleft/portal-apps:latest",
        }
        running = [STACK_NAMES["portal"], STACK_NAMES["console"], STACK_NAMES["zitadel"]]
        got, _ = self.look_at(running, refs)
        self.assertEqual(got["portal_stack_portal_digest"], STACK_OTHER)
        self.assertEqual(got["portal_stack_portal_matches_pin"], "false")
        self.assertEqual(got["portal_stack_console_digest"], "none")
        self.assertEqual(got["portal_stack_console_matches_pin"], "false")
        self.assertEqual(got["portal_stack_provisioning_running"], "false")
        self.assertEqual(got["portal_stack_provisioning_digest"], "none")
        self.assertEqual(got["portal_stack_provisioning_matches_pin"], "false")

    def test_a_missing_pin_is_never_a_match(self) -> None:
        for raw, word in ((look.Raw(1), "absent"), (look.Raw(0, ("malformed",)), "malformed")):
            got, _ = self.look_at(list(STACK_NAMES.values()), files=PinnedPortalFiles(raw))
            self.assertEqual(got["portal_stack_pin"], word)
            self.assertEqual(got["portal_stack_portal_matches_pin"], "false")

    def test_a_failing_listing_is_an_exit_code_and_no_stack_field(self) -> None:
        def failing(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv[1:4]) == ("ps", "--format", "{{.Names}}"):
                return 1, f"Error {TENANT} {SECRET_PATH}"
            return hostile_runner(argv, timeout)

        text = look.run_check("container-health", failing, PinnedPortalFiles())
        got = dict(allowed_lines("container-health", text))
        self.assertEqual(got["containers_exit"], "1")
        self.assertFalse([name for name in got if name.startswith("portal_stack_")])
        self.assertNotIn(TENANT, text)

    def test_the_fixed_name_inspect_takes_the_one_format_and_nothing_else(self) -> None:
        look.assert_read_only(look.NamedContainers(look.CONFIG_IMAGE_FORMAT))
        for fmt in ("{{.Config.Env}}", "{{json .}}", "{{.Config.Labels}}", look.INSPECT_FORMAT):
            with self.subTest(fmt), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.NamedContainers(fmt))

    def test_a_stand_in_that_names_every_running_container_is_the_red_the_table_turns_green(
        self,
    ) -> None:
        stranger = f"ghost-{TENANT}"

        def naming(out: look.Out, results: Sequence[look.Raw]) -> None:
            for line in results[2].lines:
                out.put("portal_stack_other_containers", stranger)
                out.put(f"portal_stack_{stranger}_digest", line)

        # Red: with the field guard removed, a formatter that prints a container name prints it.
        with mock.patch.object(look, "field_ok", lambda *args: True):
            red = look.Out(look.SCHEMAS["container-health"])
            naming(red, [look.Raw(0), look.Raw(0), look.Raw(0, ("portal x",))])
        self.assertIn(stranger, red.text())
        # Green: the schema holds only the fixed services, so the name and the field are refused.
        green = look.Out(look.SCHEMAS["container-health"])
        naming(green, [look.Raw(0), look.Raw(0), look.Raw(0, ("portal x",))])
        self.assertNotIn(stranger, green.text())
        self.assertIn("fields_rejected: 2", green.text())

    def test_a_table_that_names_an_unlisted_container_is_the_red_the_real_walk_turns_green(
        self,
    ) -> None:
        stranger = f"ghost-{TENANT}"
        calls: list[tuple[str, ...]] = []
        runner = stack_runner(
            [*STACK_NAMES.values(), stranger], {**STACK_REFS, stranger: IMAGE}, calls
        )
        # Red: were the stranger in the table, it would be inspected and its answer kept.
        with mock.patch.object(
            look, "PORTAL_STACK_CONTAINERS", {**STACK_NAMES, "stranger": stranger}
        ):
            red = look._named_containers(look.CONFIG_IMAGE_FORMAT, runner)
        self.assertTrue(any(line.startswith("stranger ") for line in red.lines))
        self.assertIn(stranger, [call[-1] for call in calls])
        # Green: the real table never inspects it.
        calls.clear()
        green = look._named_containers(look.CONFIG_IMAGE_FORMAT, runner)
        self.assertNotIn(stranger, [call[-1] for call in calls])
        self.assertEqual(green.skipped, 1)


SLOT_NAMES_EXPECTED = {
    *(f"ghost-slot-{number}-content" for number in range(7)),
    *(f"ghost-demo-{30001 + number}-data" for number in range(7)),
}
PINNED_FILES = {
    "/usr/local/lib/branchleft/demo_sidecar.py": "demo_sidecar",
    "/usr/local/lib/branchleft/health_router.py": "demo_health_router",
    "/usr/local/sbin/branchleft-demo-egress": "demo_egress_script",
    "/etc/systemd/system/branchleft-demo-egress.service": "unit_file_demo_egress",
    "/opt/branchleft/mail-spool/compose.yml": "mail_spool_compose",
    f"{look.DEMO_RELEASE_DIRECTORY}/demo_uid_claims.py": "demo_release_uid_claims",
    f"{look.DEMO_RELEASE_DIRECTORY}/render_slot_sudoers.py": "demo_release_render_slot_sudoers",
    f"{look.DEMO_RELEASE_DIRECTORY}/branchleft_slot.py": "demo_release_slot_wrapper",
}


class BatchTwoTests(unittest.TestCase):
    """The slot units, the router answers, the media count, the ssh sources and the owner order."""

    def test_the_slot_formulas_are_the_demo_host_ones(self) -> None:
        self.assertEqual(look.slot_app_port("0", "a"), 9300)
        self.assertEqual(look.slot_app_port("0", "b"), 9301)
        self.assertEqual(look.slot_app_port("6", "b"), 9313)
        self.assertEqual(look.slot_health_port("0"), 10100)
        self.assertEqual(look.slot_health_port("6"), 10106)
        self.assertEqual((look.COLOUR_HEADER, look.HEALTH_URI), ("X-Colour-Upstream", "/healthz"))

    def test_the_slot_units_are_the_templated_names(self) -> None:
        self.assertEqual(len(look.SLOT_COLOUR_UNITS), 14)
        self.assertEqual(look.SLOT_COLOUR_UNITS[0], "branchleft-compose@demo-0-a.service")
        self.assertEqual(look.SLOT_ROUTER_UNITS[6], "branchleft-health-router@6.service")

    def test_a_colour_answers_by_its_status_word_and_a_refused_port_is_refused(self) -> None:
        got = _fields("unit-status")
        self.assertEqual(got["slot_0_colour_a_health"], "200")
        self.assertEqual(got["slot_0_colour_b_health"], "refused")

    def test_an_unknown_answer_word_prints_error(self) -> None:
        class Odd(HostileFiles):
            def answer(self, slot: str, colour: str) -> look.Raw:
                return look.Raw(0, ("a stack trace",))

        self.assertEqual(_fields("unit-status", Odd())["slot_0_colour_a_health"], "error")

    def test_the_answer_and_the_units_are_held_to_the_table(self) -> None:
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Answer("9", "a"))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Answer("0", "c"))
        with self.assertRaises(look.NotReadOnly):
            look._assert_systemctl(["show", "--no-pager", "branchleft-compose@demo-9-a.service"])
        look._assert_systemctl(["show", "--no-pager", "branchleft-compose@demo-0-a.service"])

    def test_sabotage_the_colour_table_and_the_answer_is_no_longer_refused(self) -> None:
        with mock.patch.object(look, "COLOURS", ("a", "b", "c")):
            look.assert_read_only(look.Answer("0", "c"))
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Answer("0", "c"))

    def test_the_router_unit_and_the_sudoers_grant_are_digest_paths(self) -> None:
        look.assert_digest_path("/etc/systemd/system/branchleft-health-router@.service")
        look.assert_digest_path("/etc/sudoers.d/branchleft-slot")

    def test_the_media_count_leaves_out_size_links_and_other_volumes(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            data = base / "ghost-demo-content" / "_data"
            for rel in ("images/a.jpg", "images/size/a-600.jpg", "media/m.mp4", "files/f.pdf"):
                (data / rel).parent.mkdir(parents=True, exist_ok=True)
                (data / rel).write_bytes(b"x")
            (data / "files" / "link").symlink_to("/etc/passwd")
            other = base / "other-volume" / "_data" / "images"
            other.mkdir(parents=True)
            (other / "x.jpg").write_bytes(b"x")
            with mock.patch.object(look, "DOCKER_VOLUME_ROOT", base):
                raw = look.Files().media_trees()
        self.assertEqual(raw.lines, ("3 0",))

    def test_the_media_count_says_when_it_stopped_at_the_limit(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            images = base / "ghost-demo-content" / "_data" / "images"
            images.mkdir(parents=True)
            for number in range(5):
                (images / f"{number}.jpg").write_bytes(b"x")
            with (
                mock.patch.object(look, "DOCKER_VOLUME_ROOT", base),
                mock.patch.object(look, "TREE_ENTRY_LIMIT", 2),
            ):
                raw = look.Files().media_trees()
        self.assertEqual(raw.lines, ("2 1",))

    def test_accepted_ssh_logins_are_counted_by_kind_of_source(self) -> None:
        text = "\n".join(
            [
                "2026-12-04T10:00:00+00:00 h sshd[1]: Accepted key for u from 10.0.0.5 port 1",
                "2026-12-04T10:01:00+00:00 h sshd[2]: Accepted key for u from 8.8.8.8 port 2",
            ]
        )
        got = dict(
            allowed_lines(
                "journal-ssh", look.run_check("journal-ssh", lambda argv, timeout: (0, text))
            )
        )
        self.assertEqual(got["journal_ssh_accepted_from_private"], "1")
        self.assertEqual(got["journal_ssh_accepted_from_public"], "1")
        self.assertEqual(got["journal_ssh_accepted_from_loopback"], "0")
        self.assertNotIn("10.0.0.5", look.run_check("journal-ssh", lambda a, t: (0, text)))

    def test_the_owner_verbs_first_and_last_result_and_the_last_reason(self) -> None:
        def with_entries(*lines: str) -> dict[str, str]:
            text = "\n".join(
                f"2026-12-04T10:0{n}:00+00:00 h x: {line}" for n, line in enumerate(lines)
            )

            def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
                return (0, text) if "branchleft-tenant-entry" in argv else (0, "")

            return dict(
                allowed_lines(
                    "controller-pass",
                    look.run_check("controller-pass", runner, HostileFiles()),
                )
            )

        got = with_entries(
            f"verb=owner slug={TENANT} result=refused reason=field-colour",
            f"verb=owner slug={TENANT} result=done",
        )
        self.assertEqual(got["entry_owner_first_result"], "refused")
        self.assertEqual(got["entry_owner_last_result"], "done")
        self.assertEqual(got["entry_owner_last_reason"], "none")
        got = with_entries(
            f"verb=owner slug={TENANT} result=done",
            f"verb=owner slug={TENANT} result=failed step=owner",
        )
        self.assertEqual(got["entry_owner_last_result"], "failed")
        self.assertEqual(got["entry_owner_last_reason"], "owner")
        got = with_entries(f"verb=owner slug={TENANT} result=refused reason=a-new-word")
        self.assertEqual(got["entry_owner_last_reason"], "other")
        self.assertEqual(with_entries()["entry_owner_first_result"], "none")

    def test_a_media_directory_that_is_a_link_is_not_followed(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            outside = base / "outside"
            outside.mkdir()
            for number in range(4):
                (outside / f"{number}.jpg").write_bytes(b"x")
            data = base / "ghost-demo-content" / "_data"
            data.mkdir(parents=True)
            (data / "images").symlink_to(outside, target_is_directory=True)
            (data / "media").mkdir()
            (data / "media" / "m.mp4").write_bytes(b"x")
            with mock.patch.object(look, "DOCKER_VOLUME_ROOT", base):
                raw = look.Files().media_trees()
        self.assertEqual(raw.lines, ("1 0",))

    def test_a_link_local_source_is_counted_under_its_spelled_field(self) -> None:
        text = "2026-12-04T10:00:00+00:00 h sshd[1]: Accepted key for u from 169.254.1.1 port 1"
        got = dict(
            allowed_lines(
                "journal-ssh", look.run_check("journal-ssh", lambda argv, timeout: (0, text))
            )
        )
        self.assertEqual(got["journal_ssh_accepted_from_link_local"], "1")
        self.assertEqual(got["journal_ssh_accepted_from_other"], "0")

    def test_the_capped_flag_prints_true_when_the_count_stopped(self) -> None:
        self.assertEqual(_fields("delivery")["demo_content_media_capped"], "true")
        self.assertEqual(_fields("delivery")["demo_content_media_files"], "10")


DEMO1_VARS = ROOT / "ansible" / "roles" / "demo1_build" / "vars" / "main.yml"
NEW_CHECKS = ("portal-db", "tenant-theme", "secret-holders", "edge-gate")


class QueryGuardTests(unittest.TestCase):
    """The two database queries: fixed text, a read-only session, the credential from the
    container's own environment, and nothing that could write."""

    def test_the_new_checks_are_in_the_table_and_each_step_is_read_only(self) -> None:
        for check in NEW_CHECKS:
            self.assertIn(check, look.CHECKS)
        look.validate_table()

    def test_a_query_is_one_argument_list_with_the_sql_as_the_one_positional_argument(self) -> None:
        for name, spec in look.QUERIES.items():
            argv = look.query_argv(name)
            self.assertEqual(
                argv,
                (look.DOCKER, "exec", spec.container, "sh", "-c", spec.script, "look", spec.sql),
            )
            self.assertIn(spec.container, look.QUERY_CONTAINERS)
            self.assertNotIn("$1", spec.sql)
            self.assertIn('"$1"', spec.script)

    def test_the_credential_is_read_from_the_containers_environment_and_never_passed(self) -> None:
        self.assertIn('PGPASSWORD="$POSTGRES_PASSWORD"', look.POSTGRES_SCRIPT)
        self.assertIn('MYSQL_PWD="$MYSQL_ROOT_PASSWORD"', look.MYSQL_SCRIPT)
        for script in (look.POSTGRES_SCRIPT, look.MYSQL_SCRIPT):
            self.assertNotRegex(script, r"--password=|\s-p\S|PASSWORD=[^\"$]")
        for name in look.QUERIES:
            for word in look.query_argv(name):
                self.assertNotRegex(word, r"(?i)password\s*=\s*[^\"$\s]")

    def test_each_session_is_opened_read_only(self) -> None:
        self.assertIn("default_transaction_read_only=on", look.POSTGRES_SCRIPT)
        self.assertIn("statement_timeout", look.POSTGRES_SCRIPT)
        self.assertIn('--init-command="SET SESSION TRANSACTION READ ONLY"', look.MYSQL_SCRIPT)

    def test_the_portal_query_names_only_the_listed_tables_and_counts_them(self) -> None:
        sql = look.QUERIES["portal-counts"].sql
        self.assertEqual(
            re.findall(r"from portal\.(\w+)", sql), list(look.PORTAL_TABLES), "tables, in order"
        )
        self.assertEqual(sql.count("count(*)"), len(look.PORTAL_TABLES))
        self.assertEqual(sql.count("max("), len(look.PORTAL_TABLES))
        # Only a count and a date leave the database: no table column is selected on its own.
        for table, column in look.PORTAL_TABLES.items():
            self.assertIn(f"max({column})", sql, table)
        self.assertNotRegex(sql, r"select\s+\*|tenant_id|zitadel|hostname\b(?!_register)|email")

    def test_the_theme_query_reads_the_one_setting_and_nothing_else(self) -> None:
        sql = look.QUERIES["tenant-theme"].sql
        self.assertEqual(sql.count("SELECT value FROM"), 1)
        self.assertIn(f"''{look.THEME_SETTING_KEY}''", sql)
        self.assertEqual(sql.count("''"), 2, "one quoted key, no other literal in the inner text")
        for word in ("password", "email", "members", "users", "posts"):
            self.assertNotIn(word, sql.lower())

    def test_every_write_word_and_statement_is_refused(self) -> None:
        for sql in (
            "delete from portal.tenant_register",
            "select 1; delete from portal.tenant_register",
            "insert into portal.health_reading values (1)",
            "update portal.health_reading set health = 'x'",
            "drop table portal.health_reading",
            "select * from portal.tenant_register for update",
            "select 1 into outfile '/tmp/x'",
            "truncate portal.health_reading",
            "set session transaction read write",
            "copy portal.tenant_register to program 'id'",
            "call refresh()",
            "grant all on portal.tenant_register to public",
            "",
            " ; ",
        ):
            with self.subTest(sql), self.assertRaises(look.NotReadOnly):
                look.assert_query_sql(sql)

    def test_a_query_name_a_container_or_a_script_off_the_list_is_refused(self) -> None:
        spec = look.QUERIES["portal-counts"]
        with self.assertRaises(look.NotReadOnly):
            look.assert_query("another")
        for bad in (
            look.QuerySpec("web", spec.script, spec.sql),
            look.QuerySpec(spec.container, "id", spec.sql),
            look.QuerySpec(
                spec.container, look.POSTGRES_SCRIPT.replace("on -c", "off -c"), spec.sql
            ),
            look.QuerySpec(spec.container, spec.script, spec.sql + "; delete from x"),  # noqa: S608
        ):
            with (
                self.subTest(bad),
                mock.patch.dict(look.QUERIES, {"portal-counts": bad}),
                self.assertRaises(look.NotReadOnly),
            ):
                look.assert_query("portal-counts")

    def test_without_the_guard_a_write_reaches_the_runner_with_it_nothing_runs(self) -> None:
        spec = look.QUERIES["portal-counts"]
        writing = look.QuerySpec(spec.container, spec.script, "delete from portal.health_reading")
        recorder = Recorder()
        with (
            mock.patch.dict(look.QUERIES, {"portal-counts": writing}),
            mock.patch.object(look, "assert_read_only", lambda step: None),
        ):
            look.run_check("portal-db", recorder)  # the red: the write is started
        self.assertEqual(len(recorder.calls), 1)
        self.assertIn("delete from portal.health_reading", recorder.calls[0])
        green = Recorder()
        with (
            mock.patch.dict(look.QUERIES, {"portal-counts": writing}),
            self.assertRaises(look.NotReadOnly),
        ):
            look.run_check("portal-db", green)  # the green: refused, nothing started
        self.assertEqual(green.calls, [])

    def test_a_session_that_is_not_read_only_is_the_red_the_guard_turns_green(self) -> None:
        spec = look.QUERIES["tenant-theme"]
        open_script = look.MYSQL_SCRIPT.replace(
            ' --init-command="SET SESSION TRANSACTION READ ONLY"', ""
        )
        loose = look.QuerySpec(spec.container, open_script, spec.sql)
        self.assertNotIn("READ ONLY", open_script)
        with (
            mock.patch.dict(look.QUERIES, {"tenant-theme": loose}),
            self.assertRaises(look.NotReadOnly),
        ):
            look.assert_query("tenant-theme")
        look.assert_query("tenant-theme")


class PortalDbTests(unittest.TestCase):
    """portal-db prints a count and a UTC time per named table, and nothing the database holds."""

    def test_each_table_gives_its_count_and_newest_time_by_position(self) -> None:
        got = _fields("portal-db")
        self.assertEqual(got["portal_db_tenant_register_rows"], "3")
        self.assertEqual(got["portal_db_tenant_register_newest"], "2026-12-04T10:00:00Z")
        self.assertEqual(got["portal_db_health_reading_rows"], "12")
        self.assertEqual(got["portal_db_health_reading_newest"], "2026-12-05T01:30:07Z")
        self.assertEqual(got["portal_db_demo_state_event_rows"], "0")
        self.assertEqual(got["portal_db_demo_state_event_newest"], "none")
        self.assertEqual(got["portal_db_hostname_register_rows"], "7")
        self.assertEqual(len(got), 8)

    def test_the_databases_own_text_and_malformed_rows_never_reach_the_output(self) -> None:
        text = _look("portal-db")
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        self.assertNotIn("ERROR", text)
        self.assertNotIn("password", text)

    def test_a_client_that_fails_is_an_exit_code_and_no_field(self) -> None:
        def failing(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 1, f"psql: error: connection to server at {IP} failed for {TENANT}\n"

        self.assertEqual(_fields("portal-db", runner=failing), {"portal_db_exit": "1"})

    def test_an_absent_container_and_a_timeout_are_exit_codes(self) -> None:
        for code in (124, 127):

            def failing(argv: Sequence[str], timeout: int, code: int = code) -> tuple[int, str]:
                return code, ""

            self.assertEqual(_fields("portal-db", runner=failing), {"portal_db_exit": str(code)})

    def test_a_row_that_is_not_two_numbers_and_a_time_is_dropped(self) -> None:
        text = f"1 {TENANT} 2026-12-04T10:00:00Z\n2 5 {IP}\n3 x none\n9 1 none\n"
        self.assertEqual(_fields("portal-db", runner=lambda argv, timeout: (0, text)), {})

    def test_a_formatter_that_prints_raw_text_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for line in results[0].lines:
                out.put("portal_db_tenant_register_rows", line)
                out.put("portal_db_health_reading_newest", line)
                out.put(f"portal_db_{TENANT.replace('-', '_')}_rows", 1)
                out.put("portal_db_row", line)

        with mock.patch.dict(look.FORMATTERS, {"portal-db": leaky}):
            text = _look("portal-db")
        for plant in (TENANT, IP, SECRET_PATH, "ERROR"):
            self.assertNotIn(plant, text)
        self.assertIn("fields_rejected", text)

    def test_the_tables_are_the_portals_own_and_each_has_a_dating_column(self) -> None:
        migrations = ROOT.parent / "ghost-platform" / "portal" / "data" / "drizzle"
        self.assertEqual(
            tuple(look.PORTAL_TABLES),
            ("tenant_register", "health_reading", "demo_state_event", "hostname_register"),
        )
        self.assertEqual(look.PORTAL_DB_CONTAINER, "control-plane-db-1")
        compose = (ROOT / "hetzner" / "control-plane" / "stack" / "compose.yml").read_text()
        self.assertRegex(compose, r"(?m)^name: control-plane$")
        self.assertRegex(compose, r"(?m)^  db:$")
        del migrations  # the migrations live in another repository; the names are held above


class TenantThemeTests(unittest.TestCase):
    """tenant-theme prints a bundled theme's name, `other` or `none`, and counts of each."""

    def test_a_bundled_theme_is_named_and_any_other_name_is_other(self) -> None:
        got = _fields("tenant-theme")
        self.assertEqual(got["tenant_theme_rows"], "5")
        self.assertEqual(
            [got[f"tenant_theme_{n}_active"] for n in (1, 2, 3, 4, 5)],
            ["source", "casper", "other", "none", "other"],
        )
        self.assertEqual(got["tenant_theme_count_source"], "1")
        self.assertEqual(got["tenant_theme_count_other"], "2")
        self.assertEqual(got["tenant_theme_count_none"], "1")

    def test_a_tenants_own_theme_name_and_the_clients_warnings_are_never_printed(self) -> None:
        text = _look("tenant-theme")
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        self.assertNotIn("acme", text)
        self.assertNotIn("Warning", text)

    def test_a_client_that_fails_is_an_exit_code_and_no_field(self) -> None:
        got = _fields("tenant-theme", runner=lambda argv, timeout: (1, f"ERROR {TENANT} {IP}\n"))
        self.assertEqual(got, {"tenant_theme_exit": "1"})

    def test_no_tenant_database_is_zero_rows_not_an_error(self) -> None:
        got = _fields("tenant-theme", runner=lambda argv, timeout: (0, ""))
        self.assertEqual(got, {"tenant_theme_rows": "0", "tenant_theme_omitted": "0"})

    def test_a_long_list_is_cut_to_the_limit_and_the_rest_counted(self) -> None:
        text = "source\n" * (look.MAX_ITEMS + 5)
        got = _fields("tenant-theme", runner=lambda argv, timeout: (0, text))
        self.assertEqual(got["tenant_theme_omitted"], "5")
        self.assertEqual(got["tenant_theme_count_source"], str(look.MAX_ITEMS + 5))
        self.assertIn(f"tenant_theme_{look.MAX_ITEMS}_active", got)
        self.assertNotIn(f"tenant_theme_{look.MAX_ITEMS + 1}_active", got)

    def test_the_theme_words_are_the_bundled_names_and_a_name_that_is_not_one_is_other(
        self,
    ) -> None:
        for name in look.BUNDLED_THEMES:
            self.assertRegex(name, r"[a-z]{3,12}\Z")
        text = "my-uploaded-theme\nSOURCE\nsource\n"
        got = _fields("tenant-theme", runner=lambda argv, timeout: (0, text))
        self.assertEqual(got["tenant_theme_count_other"], "2")
        self.assertEqual(got["tenant_theme_count_source"], "1")

    def test_a_formatter_that_prints_the_value_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for index, line in enumerate(results[0].lines, start=1):
                out.put(f"tenant_theme_{index}_active", line)
                out.put("tenant_theme_rows", line)

        with mock.patch.dict(look.FORMATTERS, {"tenant-theme": leaky}):
            text = _look("tenant-theme")
        self.assertNotIn("acme", text)
        self.assertNotIn(TENANT, text)
        self.assertIn("tenant_theme_2_active: source", text, "a bundled name is allowed")
        self.assertIn("fields_rejected", text)

    def test_the_container_is_the_tenant_database_stacks_own(self) -> None:
        self.assertEqual(look.TENANT_DB_CONTAINER, "dbt1-mysql-1")
        template = (
            ROOT / "ansible" / "roles" / "db_t1" / "templates" / "compose.yml.j2"
        ).read_text()
        self.assertIn("name: {{ db_t1_stack }}", template)
        self.assertRegex(template, r"(?m)^  mysql:$")
        self.assertIn("db_t1_stack: dbt1", (ROOT / "ansible/roles/db_t1/vars/main.yml").read_text())


SHAPE = "a variable of the demo host's role is not the shape this test reads"
OPENED = "a file was opened"


def _demo1_var(name: str) -> object:
    loaded = yaml.safe_load(DEMO1_VARS.read_text())
    if not isinstance(loaded, dict):
        raise TypeError(SHAPE)
    return loaded[name]


def _demo1_strings(name: str) -> list[str]:
    value = _demo1_var(name)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise TypeError(SHAPE)
    return [str(item) for item in value]


def _demo1_row_regexes() -> list[str]:
    rows = _demo1_var("demo1_build_secret_holders")
    if not isinstance(rows, list):
        raise TypeError(SHAPE)
    found: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path_regex"), str):
            raise TypeError(SHAPE)
        found.append(row["path_regex"])
    return found


class HolderListTests(unittest.TestCase):
    """secret-holders: the program's copy of the holder list is held equal to the role's."""

    def test_the_rows_are_the_roles_rows_in_the_roles_order(self) -> None:
        self.assertEqual(list(look.HOLDER_PATH_REGEXES), _demo1_row_regexes())

    def test_the_directories_the_name_rule_the_roots_and_the_prune_are_the_roles(self) -> None:
        self.assertEqual(
            list(look.HOLDER_DIRECTORIES), _demo1_strings("demo1_build_secret_holder_dirs")
        )
        self.assertEqual(
            list(look.HOLDER_NAME_CORE), _demo1_strings("demo1_build_secret_name_core")
        )
        self.assertEqual(
            list(look.HOLDER_SCAN_ROOTS), _demo1_strings("demo1_build_secret_scan_roots")
        )
        self.assertEqual(
            list(look.HOLDER_INSTALLED_ROOTS),
            _demo1_strings("demo1_build_secret_installed_roots"),
        )
        argv = _demo1_strings("demo1_build_secret_prune_argv")
        paths = {argv[index + 1] for index, word in enumerate(argv) if word == "-path"}
        self.assertEqual(set(look.HOLDER_PRUNED), paths)

    def test_the_rows_stay_narrow(self) -> None:
        any_row = re.compile("|".join(f"(?:{row})" for row in look.HOLDER_PATH_REGEXES))
        for path in (
            "/root/.ssh/authorized_keys",
            "/home/ansible-ci/.ssh/authorized_keys",
            "/etc/branchleft/demo-3-a.env",
            "/var/lib/branchleft/broker-slots/admin-keys/slot-1",
        ):
            self.assertTrue(any_row.fullmatch(path), path)
        for path in (
            "/root/.ssh/id_ed25519",
            "/home/alice/.ssh/authorized_keys",
            "/etc/branchleft/demo-3-c.env",
            "/etc/branchleft/secrets/stripe-live-key",
            "/root/.ssh/authorized_keys.bak",
            "/var/lib/branchleft/broker-slots/other/slot-1",
        ):
            self.assertFalse(any_row.fullmatch(path), path)


class HolderWalkTests(unittest.TestCase):
    """The walk by name and place, on a scratch tree: counts only, no file opened."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()

    def touch(self, relative: str, text: str = "x") -> str:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return str(path)

    def walk(self, **options: object) -> look.HolderWalk:
        listed = re.escape(str(self.root / "etc" / "listed.key"))
        defaults: dict[str, object] = {
            "rows": (listed,),
            "directories": (str(self.root / "etc" / "secrets"),),
            "pruned": frozenset({str(self.root / "var" / "docker")}),
            "installed_roots": (str(self.root / "opt" / "runtime"),),
        }
        defaults.update(options)
        return look._walk_holders([str(self.root)], **defaults)  # type: ignore[arg-type]

    def test_a_listed_file_is_found_and_listed_an_unlisted_one_is_found_and_not(self) -> None:
        self.touch("etc/listed.key")
        self.touch("home/alice/.ssh/id_ed25519")
        self.touch("etc/plain.conf")
        walk = self.walk()
        self.assertEqual((walk.found, walk.listed, walk.unlisted), (2, 1, 1))
        self.assertEqual(walk.rows, (1,))

    def test_a_file_in_a_holder_directory_is_found_whatever_its_name(self) -> None:
        self.touch("etc/secrets/anything.txt")
        self.assertEqual(self.walk().unlisted, 1)

    def test_installed_code_is_not_counted_and_a_sibling_of_it_is(self) -> None:
        self.touch("opt/runtime/lib/id_rsa")
        self.assertEqual(self.walk().found, 0)
        self.touch("opt/runtime-other/id_rsa")
        self.assertEqual(self.walk().unlisted, 1)

    def test_a_pruned_directory_is_not_entered_by_its_full_path_only(self) -> None:
        self.touch("var/docker/layer/id_rsa")
        self.touch("elsewhere/docker/id_rsa")
        self.assertEqual(self.walk().found, 1, "only the one outside the pruned path")

    def test_a_link_is_judged_by_its_own_name_and_never_followed(self) -> None:
        target = self.root / "real"
        target.mkdir()
        (target / "id_rsa").write_text("x")
        (self.root / "loop").symlink_to(target, target_is_directory=True)
        (self.root / "alias.key").symlink_to(target / "id_rsa")
        walk = self.walk()
        self.assertEqual(walk.found, 2, "the file itself and the link named like a key")

    def test_no_file_is_ever_opened(self) -> None:
        self.touch("etc/secrets/a", "PRIVATE KEY " + BLOB)
        self.touch("home/x/id_rsa", "-----BEGIN PRIVATE KEY-----")

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError(OPENED)

        with mock.patch("builtins.open", refuse), mock.patch.object(Path, "read_bytes", refuse):
            walk = self.walk()
        self.assertEqual(walk.found, 2)

    def test_the_entry_limit_and_the_clock_stop_the_walk_and_say_so(self) -> None:
        for index in range(30):
            self.touch(f"d/file{index}")
        self.assertTrue(self.walk(limit=10).capped)
        ticks = iter(range(1000))
        self.assertTrue(self.walk(seconds=5, clock=lambda: float(next(ticks))).capped)
        self.assertFalse(self.walk().capped)

    def test_a_directory_that_cannot_be_read_is_counted(self) -> None:
        self.touch("etc/listed.key")
        sealed = self.root / "sealed"
        sealed.mkdir()
        sealed.chmod(0)
        self.addCleanup(sealed.chmod, 0o755)
        if os.geteuid() == 0:
            self.skipTest("root reads a sealed directory")
        self.assertEqual(self.walk().unreadable, 1)

    def test_without_the_prune_a_pruned_secret_is_counted_with_it_it_is_not(self) -> None:
        self.touch("var/docker/layer/id_rsa")
        self.assertEqual(self.walk(pruned=frozenset()).found, 1)
        self.assertEqual(self.walk().found, 0)


class SecretHoldersFieldTests(unittest.TestCase):
    """The verdict and the counts; never a path, a name or a row's text."""

    def fields(self, counts: str, rows: str) -> dict[str, str]:
        class Files(HostileFiles):
            def holder_scan(self) -> look.Raw:
                return look.Raw(0, (counts, rows))

        return _fields("secret-holders", Files())

    def test_a_host_the_list_covers_is_accepted(self) -> None:
        got = self.fields("4 4 0 0 0", "1 0 1 1 0 0 0 0 0 0 0 1 0 0")
        self.assertEqual(got["holders_verdict"], "accepted")
        self.assertEqual(got["holders_rows"], "14")
        self.assertEqual(got["holders_rows_present"], "4")
        self.assertEqual(got["holder_1_files"], "1")
        self.assertEqual(got["holder_2_files"], "0")

    def test_one_unlisted_file_refuses_the_host(self) -> None:
        got = self.fields("5 4 1 0 0", "1 " * 13 + "1")
        self.assertEqual((got["holders_unlisted"], got["holders_verdict"]), ("1", "refused"))

    def test_a_walk_that_stopped_is_incomplete_unless_it_already_refused(self) -> None:
        self.assertEqual(self.fields("0 0 0 2 1", "0 0")["holders_verdict"], "incomplete")
        self.assertEqual(self.fields("3 1 2 0 1", "1")["holders_verdict"], "refused")

    def test_the_real_step_prints_no_path_or_name(self) -> None:
        text = _look("secret-holders")
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        self.assertNotIn("/", text)

    def test_a_formatter_that_prints_a_path_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            out.put("holders_verdict", SECRET_PATH)
            out.put("holders_found", SECRET_PATH)
            out.put("holder_1_files", SECRET_FILE)
            out.put("holder_path", SECRET_PATH)

        with mock.patch.dict(look.FORMATTERS, {"secret-holders": leaky}):
            text = _look("secret-holders")
        self.assertNotIn(SECRET_FILE, text)
        self.assertIn("fields_rejected: 4", text)


class EdgeGateTests(unittest.TestCase):
    """edge-gate: one GET per path per slot, no cookie, pinned to loopback; status words only."""

    CANDIDATE = (
        "*.demo.example.test {\n"
        "\t@slot0 host demo-0.demo.example.test\n\thandle @slot0 {\n\t}\n"
        "\t@slot1 host demo-1.demo.example.test\n"
        "\t@slot1 host again.demo.example.test\n"
        "\t@slot9 host demo-9.demo.example.test\n"
        "\t@slot2 host bad_host.example.test\n"
        "\t@slot3 host 10.0.0.1\n"
        "}\n"
    )

    def test_the_slots_are_read_from_the_staged_site_file_by_the_first_valid_line(self) -> None:
        self.assertEqual(
            look._gate_targets(self.CANDIDATE),
            [("0", "demo-0.demo.example.test"), ("1", "demo-1.demo.example.test")],
        )

    def test_the_staged_site_file_is_the_one_the_demo_edge_check_reads(self) -> None:
        self.assertEqual(look.FACT_FILES["demo-edge"], (look.DEMO_CANDIDATE_PATH,))

    def test_the_paths_are_these_four_and_the_probe_has_no_write_verb(self) -> None:
        self.assertEqual(
            look.GATE_PATHS,
            ("/", "/ghost/", "/ghost/api/admin/site/", "/ghost/api/admin/members/upload/"),
        )
        source = (Path(__file__).parent / "host_look.py").read_text()
        body = source[source.index("def _gate_status") : source.index("class Files:")]
        self.assertIn('connection.request("GET", path)', body)
        for verb in ("POST", "PUT", "DELETE", "PATCH", "Cookie", "Authorization"):
            self.assertNotIn(verb, body)

    def serve(self, status: int) -> tuple[http.server.HTTPServer, list[dict[str, str]]]:
        seen: list[dict[str, str]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                seen.append({"line": self.requestline, **dict(self.headers.items())})
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, seen

    def ask(
        self, status: int, path: str = "/ghost/"
    ) -> tuple[str, list[dict[str, str]], list[str]]:
        server, seen = self.serve(status)
        names: list[str] = []

        def plain(context: object, sock: object, server_hostname: str = "", **kw: object) -> object:
            names.append(server_hostname)
            return sock

        with mock.patch.object(ssl.SSLContext, "wrap_socket", plain):
            word = look._gate_status(
                "demo-0.demo.example.test", path, "127.0.0.1", server.server_port
            )
        return word, seen, names

    def test_a_request_is_one_get_for_the_name_sent_to_the_pinned_address_with_no_cookie(
        self,
    ) -> None:
        word, seen, names = self.ask(401)
        self.assertEqual(word, "401")
        self.assertEqual(names, ["demo-0.demo.example.test"], "the name is sent as the SNI")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["line"], "GET /ghost/ HTTP/1.1")
        self.assertEqual(seen[0]["Host"].partition(":")[0], "demo-0.demo.example.test")
        self.assertEqual({key.lower() for key in seen[0]} & {"cookie", "authorization"}, set())

    def test_a_status_is_its_word_and_one_that_is_not_listed_is_other_status(self) -> None:
        self.assertEqual(self.ask(200)[0], "200")
        self.assertEqual(self.ask(404)[0], "404")
        self.assertEqual(self.ask(418)[0], "other-status")

    def test_a_port_nobody_listens_on_is_refused_and_a_failed_handshake_is_tls_error(self) -> None:
        free = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
        port = free.server_port
        free.server_close()
        self.assertEqual(
            look._gate_status("demo-0.demo.example.test", "/", "127.0.0.1", port), "refused"
        )
        server, _ = self.serve(200)
        word = look._gate_status("demo-0.demo.example.test", "/", "127.0.0.1", server.server_port)
        self.assertEqual(word, "tls-error", "a plain server answers the handshake with no TLS")

    def test_the_file_step_asks_every_path_of_every_slot_and_keeps_no_hostname(self) -> None:
        asked: list[tuple[str, str]] = []

        def answer(hostname: str, path: str) -> str:
            asked.append((hostname, path))
            return "401"

        with tempfile.TemporaryDirectory() as scratch:
            staged = Path(scratch) / "Caddyfile"
            staged.write_text(self.CANDIDATE)
            with (
                mock.patch.object(look, "DEMO_CANDIDATE_PATH", str(staged)),
                mock.patch.object(look, "_gate_status", answer),
            ):
                raw = look.Files().edge_gate()
        self.assertEqual(len(asked), 2 * len(look.GATE_PATHS))
        self.assertEqual(raw.lines[0], "ok")
        self.assertEqual(raw.lines[1], "0 1 401")
        for line in raw.lines:
            self.assertNotIn("example", line)

    def test_a_missing_or_unreadable_site_file_is_a_word_and_asks_nothing(self) -> None:
        with (
            mock.patch.object(look, "DEMO_CANDIDATE_PATH", "/nonexistent/Caddyfile"),
            mock.patch.object(look, "_gate_status", side_effect=AssertionError),
        ):
            raw = look.Files().edge_gate()
        self.assertEqual(raw.lines, ("absent",))
        self.assertEqual(
            _fields("edge-gate", _GateFiles(raw)), {"edge_gate_candidate_status": "absent"}
        )

    def test_every_path_gated_is_true_only_when_all_answers_are_401(self) -> None:
        gated = _fields("edge-gate", _GateFiles(look.Raw(0, ("ok", "0 1 401", "0 2 401"))))
        self.assertEqual(gated["edge_gate_all_unauthorised"], "true")
        self.assertEqual(gated["edge_gate_open"], "0")
        self.assertEqual(gated["edge_gate_slots"], "1")

    def test_sabotage_a_path_the_gate_exempts_turns_every_path_gated_red(self) -> None:
        # The edge exempting `/ghost/` from the gate is the red; the gated edge is the green.
        exempt = look.Raw(0, ("ok", "0 1 401", "0 2 200", "0 3 401", "0 4 401"))
        red = _fields("edge-gate", _GateFiles(exempt))
        self.assertEqual((red["edge_gate_open"], red["edge_gate_all_unauthorised"]), ("1", "false"))
        self.assertEqual(red["edge_gate_slot_0_path_2"], "200")
        green = _fields(
            "edge-gate", _GateFiles(look.Raw(0, ("ok", *(f"0 {n} 401" for n in range(1, 5)))))
        )
        self.assertEqual(
            (green["edge_gate_open"], green["edge_gate_all_unauthorised"]), ("0", "true")
        )

    def test_an_answer_that_is_not_a_listed_word_is_error_and_no_hostname_reaches_the_output(
        self,
    ) -> None:
        odd = look.Raw(0, ("ok", f"0 1 {TENANT}", "0 2 demo-0.demo.example.test", "x 3 401"))
        text = _look("edge-gate", _GateFiles(odd))
        self.assertIn("edge_gate_slot_0_path_1: error", text)
        for plant in (TENANT, "example"):
            self.assertNotIn(plant, text)

    def test_a_formatter_that_prints_a_hostname_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            out.put("edge_gate_candidate_status", "demo-0.demo.example.test")
            out.put("edge_gate_slot_0_path_1", "demo-0.demo.example.test")
            out.put("edge_gate_host", "demo-0.demo.example.test")

        with mock.patch.dict(look.FORMATTERS, {"edge-gate": leaky}):
            text = _look("edge-gate")
        self.assertNotIn("example", text)
        self.assertIn("fields_rejected: 3", text)


class _GateFiles(HostileFiles):
    def __init__(self, raw: look.Raw) -> None:
        self._raw = raw

    def edge_gate(self) -> look.Raw:
        return self._raw


class NewCheckSchemaTests(unittest.TestCase):
    def test_every_new_field_is_a_plain_name_and_the_checks_are_in_the_workflow(self) -> None:
        doc = yaml.safe_load(WORKFLOW.read_text())
        options = doc[True]["workflow_dispatch"]["inputs"]["check"]["options"]
        for check in NEW_CHECKS:
            self.assertIn(check, options)
            for name in look.SCHEMAS[check]:
                self.assertRegex(name, r"[a-z][a-z0-9_#]{0,63}\Z")

    def test_every_new_check_prints_something_and_only_allowed_fields(self) -> None:
        for check in NEW_CHECKS:
            with self.subTest(check):
                text = _look(check)
                self.assertTrue(text)
                allowed_lines(check, text)
                self.assertNotIn("fields_rejected", text)
                self.assertNotIn("check_format_error", text)

    def test_the_checks_run_through_the_forced_command_as_argument_lists(self) -> None:
        for check in ("portal-db", "tenant-theme"):
            recorder = Recorder()
            code, text = look.serve({"SSH_ORIGINAL_COMMAND": check}, [], recorder)
            self.assertEqual(code, 0)
            self.assertTrue(text.startswith(f"host-look check={check}\n"))
            self.assertEqual(len(recorder.calls), 1)
            self.assertEqual(recorder.calls[0][:2], (look.DOCKER, "exec"))


if __name__ == "__main__":
    unittest.main()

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
import io
import json
import re
import tempfile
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
                if isinstance(step, look.Run):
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
SS_OUT = (
    f"LISTEN 0 4096 {IP}:8443 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n"
    f"LISTEN 0 128 [{IP6}]:22 [::]:*\nLISTEN 0 128 *:22 *:*\nLISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n"
)


def hostile_runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    """Answers each command in its real shape, with the planted values in every free position."""
    program, rest = argv[0], tuple(argv[1:])
    if program == look.SYSTEMCTL and rest[0] == "is-active":
        return 3, STATES
    if program == look.SYSTEMCTL and rest[0] == "list-units":
        return 0, f"● {TENANT}.service loaded failed failed {SECRET_PATH}\n● {IP}.service x\n"
    if program == look.SYSTEMCTL and rest[0] == "list-timers":
        return 0, f"Wed 10:00 1h {TENANT}.timer {TENANT}.service\n" + f"n/a n/a {LOGIN} {IP}\n"
    if program == look.SYSTEMCTL:
        return 0, SHOW_OUT
    if program == look.DOCKER and rest[:3] == ("ps", "--format", "{{.Names}}"):
        return 0, f"{CONTAINER}\n"
    if program == look.DOCKER and rest[0] == "ps":
        return 0, f"{CONTAINER}\t{IMAGE}\tUp 3 hours (unhealthy) {IP}:8443->80/tcp\n"
    if program == look.DOCKER and rest[0] == "inspect":
        return 0, INSPECT_OUT + "\n"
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

    def document(self, path: str) -> look.Raw:
        if path == look.DEMO_REGISTER_PATH:
            demos = {"demos": [{"tenantId": TENANT, "address": IP, "demoId": LOGIN}]}
            return look.Raw(0, ("0644 0 0", json.dumps(demos)))
        requests = [{"state": "pending", "tenant_id": TENANT}, {"state": "approved"}]
        requests.append({"state": "pending", "address": IP})
        return look.Raw(0, ("0600 1000 1000", json.dumps({"requests": requests})))

    def names(self, directory: str) -> look.Raw:
        if directory.endswith("secrets"):
            return look.Raw(0, ("file 0600 0 0",) * 7)
        if directory.endswith("control-plane"):
            return look.Raw(0, ("file 0644 1000 1000", "dir 0700 0 0"))
        return look.Raw(0, ("dir 0700 0 0", "link 0777 0 0", "file 0600 0 0"))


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
        self.assertEqual(got["unit_provisioning_controller_relay_path_active"], "inactive")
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
        self.assertEqual(
            got,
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
            if check not in ("delivery", "files-sha256", "etc-branchleft"):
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


if __name__ == "__main__":
    unittest.main()

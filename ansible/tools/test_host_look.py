"""Tests for the read-only host look: the check table, the program and the workflow's end.

The controls: an input outside the lists is refused, a command that writes is refused, and nothing
but an allowed field reaches the output (the job log is world-readable). Each is shown to fail by
sabotage: `SabotageTests` and `FieldSabotageTests` run the same cases against a stand-in whose guard
is removed, and the case then goes through (the red), and against the real guard, where it is
refused (the green). `FieldTests` plants a tenant id, addresses, a secret path and a login in the
input of every check and holds that none reaches its output.
"""

from __future__ import annotations

import ast
import base64
import functools
import hashlib
import http.client
import importlib.util
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import tempfile
import threading
import types
import unittest
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Final, cast
from unittest import mock

import host_look as look
import host_look_client as client
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "host-look.yml"
PROMETHEUS_CONFIG = ROOT / "hetzner" / "monitoring" / "stack" / "prometheus" / "prometheus.yml"
COMPOSE = ROOT / "hetzner" / "monitoring" / "stack" / "compose.yml"
ROLE_DEFAULTS = ROOT / "ansible" / "roles" / "host_age_identity" / "defaults" / "main.yml"
# A well-formed age public key shape (58 bech32 characters after age1), public by design.
AGE_PUBLIC_KEY = "age1" + "q" * 58
# A post-quantum hybrid public key shape (`age1pq1` and 1952 characters), public by design.
AGE_PQ_PUBLIC_KEY = "age1pq1" + "q" * 1952
SSH_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
# A public stand-in of the request-signing half: 64 lower-case hex digits, never a real key.
BROKER_REQUEST_PUBLIC = "ab" * 32
CONTROL_PLANE_DEFAULTS = ROOT / "ansible" / "roles" / "control_plane" / "defaults" / "main.yml"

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

    def test_mx1_is_never_a_host(self) -> None:
        for host in look.NEVER_HOSTS:
            self.assertNotIn(host, look.HOSTS)

    def test_no_word_of_any_command_is_a_write_word(self) -> None:
        for steps in look.CHECKS.values():
            for step in steps:
                # The one exception: the exact volume listing, allowed by exact match.
                if isinstance(step, look.Run) and step.argv not in (
                    *look.PORTAL_DB_ARGVS,
                    *look.IDENTITY_DB_ARGVS,
                    look.VOLUME_LS_ARGV,
                ):
                    for word in step.argv[1:]:
                        self.assertNotIn(word, look._FORBIDDEN_WORDS)

    def test_only_eight_programs_are_ever_started(self) -> None:
        programs = {
            step.argv[0]
            for steps in look.CHECKS.values()
            for step in steps
            if isinstance(step, look.Run)
        }
        self.assertEqual(
            programs,
            {
                look.SYSTEMCTL,
                look.DOCKER,
                look.JOURNALCTL,
                look.SS,
                look.SSHD,
                look.IPTABLES,
                look.IP6TABLES,
                look.NFT,
            },
        )

    def test_a_journal_read_is_bounded_and_not_a_follow(self) -> None:
        for steps in look.CHECKS.values():
            for step in steps:
                if isinstance(step, look.Run) and step.argv[0] == look.JOURNALCTL:
                    # Only the ssh unit's accepted logins are read wider (JournalWindowGuardTests).
                    wide = look.JOURNAL_ACCEPTED_GREP in step.argv
                    bound = look.JOURNAL_WIDE_MAX_LINES if wide else 500
                    self.assertLessEqual(int(step.argv[step.argv.index("-n") + 1]), bound)
                    if wide:
                        self.assertEqual(step.argv[1:3], ("-u", look.SSH_UNIT))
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
        self.assertEqual(len(recorder.calls), 4)
        for call in recorder.calls:
            self.assertTrue(call[0].startswith("/"))

    def test_a_container_name_that_is_not_plain_is_never_passed_on(self) -> None:
        recorder = Recorder()
        look.serve({"SSH_ORIGINAL_COMMAND": "container-health"}, [], recorder)
        inspected = [call for call in recorder.calls if call[1] == "inspect"]
        # Each of the two inspect texts asks for the one plain name, and only that name.
        self.assertEqual([call[-1] for call in inspected], ["web", "web"])
        self.assertEqual(inspected[0][2], "--format")
        self.assertEqual(inspected[0][3], look.INSPECT_FORMAT)
        self.assertEqual(inspected[1][3], look.NODE_ENV_FORMAT)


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
    ("nft flush", look.Run((look.NFT, "flush", "ruleset"))),
    (
        "nft delete of the NAT table",
        look.Run((look.NFT, "delete", "table", "ip", "branchleft_edge_nat")),
    ),
    ("nft list of every rule", look.Run((look.NFT, "-j", "list", "ruleset"))),
    (
        "nft list of another table",
        look.Run((look.NFT, "-j", "list", "table", "inet", "branchleft_edge")),
    ),
    ("nft list with one more word", look.Run((*look.NFT_NAT_ARGV, "-a"))),
    (
        "a digest of crowdsec's local config",
        look.Digest("/opt/branchleft/edge/crowdsec/config.yaml.local"),
    ),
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
    "/opt/branchleft/edge/compose.yml": "sha256_edge_t_compose",
    "/usr/local/sbin/branchleft-deploy": "sha256_branchleft_deploy",
    "/usr/local/sbin/branchleft-tenant-entry": "sha256_tenant_entry_program",
    "/opt/branchleft/monitoring/alertmanager/alertmanager.yml.tmpl": (
        "sha256_edge1_alertmanager_template"
    ),
    "/opt/branchleft/monitoring/prometheus/alerts.yml": "sha256_edge1_prometheus_alerts",
    "/opt/branchleft/monitoring/prometheus/prometheus.yml": "sha256_edge1_prometheus_config",
    "/opt/branchleft/edge/crowdsec/scenarios/ghost-admin-login-bruteforce.yaml": (
        "sha256_edge_crowdsec_login_scenario"
    ),
    "/opt/branchleft/edge/crowdsec/remediation/simulation.yaml": "sha256_edge_crowdsec_simulation",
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
    "/opt/branchleft/monitoring/compose.yml",
    "/opt/branchleft/edge/crowdsec/config.yaml.local",
    "/opt/branchleft/edge/crowdsec/scenarios/../config.yaml.local",
    "/opt/branchleft/monitoring/ntfy/server.yml.tmpl",
    "/opt/branchleft/monitoring/grafana/provisioning/datasources/prometheus.yaml",
    "/opt/branchleft/monitoring/alertmanager/../ntfy/server.yml.tmpl",
    "/opt/branchleft/monitoring/prometheus/prometheus-token.yml",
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

    def test_the_edge1_monitoring_files_are_the_roles_own_and_only_their_two_directories(
        self,
    ) -> None:
        role = yaml.safe_load(
            (ROOT / "ansible/roles/monitoring_stack/vars/main.yml").read_text(encoding="utf-8")
        )
        project = role["monitoring_stack_project_dir"]
        delivered = {f"{project}/{name}" for name in role["monitoring_stack_files"]}
        listed = {path for path in look.DIGEST_PATHS if path.startswith(f"{project}/")}
        self.assertEqual(len(listed), 3)
        self.assertLessEqual(listed, delivered, "a listed file the role does not deliver")
        self.assertEqual(
            {path.rpartition("/")[0] for path in listed},
            {f"{project}/alertmanager", f"{project}/prometheus"},
        )
        for directory in look.DIGEST_DIRECTORIES:
            if directory.startswith(project):
                self.assertIn(directory, {f"{project}/alertmanager", f"{project}/prometheus"})
        for name in ("ntfy", "grafana", "blackbox"):
            self.assertNotIn(f"{project}/{name}", look.DIGEST_DIRECTORIES)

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


class ExistingListEntryTests(unittest.TestCase):
    """The entries added to the existing lists: each is read-only, and each path is the one its role
    makes. The digests the guard refuses are pinned out, so a later edit that widens a guard to fit
    one of them fails here."""

    NEW_SECRETS = (
        "/etc/branchleft/ntfy-pager.env",
        "/etc/branchleft/control-plane/portal-support/smtp-password",
        "/run/pull-trigger-delivery/demo1-dns-token",
    )
    NEW_STATS = ("/var/lib/branchleft", "/etc/sudoers.d/edge-entry")
    NEW_DIRECTORIES = (
        "/var/lib/branchleft/edge-descriptors",
        "/var/lib/branchleft/support-access-exporter",
    )
    NEW_UNITS = (
        "branchleft-compose@monitoring.service",
        "branchleft-break-glass-expire.service",
        "branchleft-break-glass-expire.timer",
        "branchleft-break-glass-textfile.service",
        "branchleft-break-glass-textfile.timer",
    )
    # Digests planned for these files and refused by the guard: a directory not on the digest list,
    # or a file the role renders (its digest equals no file on main).
    REFUSED_DIGESTS = (
        "/opt/branchleft/edge/crowdsec/config.yaml.local",
        "/usr/local/lib/branchleft/break-glass/break-glass-grant.mjs",
        "/var/lib/branchleft/backup-worker-exporter/branchleft_slot_image.prom",
    )

    def test_each_new_entry_passes_its_guard(self) -> None:
        for path in self.NEW_SECRETS:
            with self.subTest(path):
                look.assert_read_only(look.SecretStat(path))
        for path in self.NEW_STATS:
            with self.subTest(path):
                self.assertIn(path, look.FACT_FILES["owners"])
                look.assert_fact_path(path, "owners")
        for directory in self.NEW_DIRECTORIES:
            with self.subTest(directory):
                look.assert_read_only(look.Names(directory))
        for unit in self.NEW_UNITS:
            with self.subTest(unit):
                self.assertIn(unit, look.UNITS)

    def test_a_planned_digest_the_guard_refuses_stays_refused(self) -> None:
        for path in self.REFUSED_DIGESTS:
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_digest_path(path)
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Digest(path))

    def test_an_unlisted_path_beside_the_new_entries_is_refused(self) -> None:
        for step in (
            look.Stat("/var/lib/branchleft/support-access-exporter"),
            look.Names("/var/lib/branchleft"),
            look.SecretStat("/etc/branchleft/ntfy-pager.env.bak"),
        ):
            with self.subTest(step), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(step)

    def test_the_new_paths_are_the_roles_paths(self) -> None:
        def role_value(name: str, file: str, key: str) -> object:
            text = (ROOT / "ansible/roles" / name / file).read_text(encoding="utf-8")
            return yaml.safe_load(text)[key]

        pins = (
            ("demo1_build", "vars/main.yml", "demo1_build_dns_delivered_file", self.NEW_SECRETS[2]),
            (
                "monitoring_stack",
                "vars/main.yml",
                "monitoring_stack_ntfy_env_file",
                self.NEW_SECRETS[0],
            ),
            (
                "control_plane",
                "vars/main.yml",
                "control_plane_portal_support_password_file",
                self.NEW_SECRETS[1],
            ),
            ("broker_deploy", "defaults/main.yml", "broker_deploy_state_dir", self.NEW_STATS[0]),
            (
                "breakglass_grant_host",
                "vars/main.yml",
                "breakglass_grant_host_textfile_dir",
                self.NEW_DIRECTORIES[1],
            ),
            (
                "edge_stack",
                "vars/main.yml",
                "edge_stack_entry_descriptor_dir",
                self.NEW_DIRECTORIES[0],
            ),
            ("monitoring_stack", "vars/main.yml", "monitoring_stack_unit", self.NEW_UNITS[0]),
        )
        for name, file, key, expected in pins:
            with self.subTest(key):
                self.assertEqual(role_value(name, file, key), expected)
        edge_entry = (ROOT / "ansible/roles/edge_entry/README.md").read_text(encoding="utf-8")
        self.assertIn(self.NEW_STATS[1], edge_entry)

    def test_no_sudoers_file_is_read_by_the_file_stat_digest(self) -> None:
        # `file-stat` prints a SHA-256 for every path in STAT_PATHS, so no sudoers grant may be
        # there.
        for path in look.STAT_PATHS:
            with self.subTest(path):
                self.assertFalse(path.startswith("/etc/sudoers.d/"))
        # The edge grant is an owner-facts path: lstat only, its digest is in no digest list.
        self.assertNotIn(self.NEW_STATS[1], look.STAT_PATHS)
        self.assertNotIn(self.NEW_STATS[1], look.DIGEST_FIELDS)
        self.assertNotIn(self.NEW_STATS[1], look.EXPORT_DIGEST_FIELDS)
        self.assertIn(self.NEW_STATS[1], look.FACT_FILES["owners"])

    PRIVILEGED_RULES = (
        "/etc/sudoers.d/ansible-ci",
        "/etc/sudoers.d/ansible-look",
        "/etc/sudoers.d/branchleft-slot",
        "/etc/pull-trigger/config.json",
    )

    def test_no_privileged_rule_file_is_in_any_list_that_prints_a_digest(self) -> None:
        # Every list whose entries get a SHA-256 printed: the delivered digests, the export
        # digests and the file-stat digest. A rule's text is rendered from templates on main, so a
        # digest of it lets anyone test guessed text against the log.
        digested = (*look.DIGEST_FIELDS, *look.EXPORT_DIGEST_FIELDS, *look.STAT_PATHS)
        for path in digested:
            with self.subTest(path):
                self.assertFalse(path.startswith("/etc/sudoers.d/"))
                self.assertFalse(path.startswith("/etc/pull-trigger/"))
        for path in self.PRIVILEGED_RULES:
            with self.subTest(path):
                self.assertNotIn(path, digested)
                self.assertIn(path, look.FACT_FILES["owners"])
                self.assertNotIn(path, look.DIGEST_PATHS)
                with self.assertRaises(look.NotReadOnly):
                    look.assert_digest_path(path)

    def test_the_sudoers_directory_is_not_a_digest_directory(self) -> None:
        self.assertNotIn("/etc/sudoers.d", look.DIGEST_DIRECTORIES)
        self.assertNotIn("/etc/pull-trigger", look.DIGEST_DIRECTORIES)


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
    f"verb=restack slug={TENANT} result=refused reason=frozen-setting",
    f"verb=restack slug={TENANT} result=refused reason=slug-in-use",
    f"verb=rm-rf slug={TENANT} result=refused reason=frozen-setting",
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
    "relay: 0 new approval(s) added, 2 already held",
    "relay: 2 approval(s) no longer listed removed from the ledger",
    "relay: 1 new approval(s) added, 4 already held",
    "relay: 1 approval(s) no longer listed removed from the ledger",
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
DB_OUT = "12|2026-12-14T21:12:03Z|1|1|0\n"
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


KEX_KNOWN = (
    "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"
    "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256"
)
# `sshd -T` as it prints: every resolved keyword, with the planted values in the free positions.
SSHD_T_OUT = (
    f"port 22\nlistenaddress {IP}:22\nlistenaddress [{IP6}]:22\nhostkey {SECRET_PATH}\n"
    f"allowusers {LOGIN}\nbanner {BLOB}\nkexalgorithms {KEX_KNOWN},{TENANT}-sha256\n"
    f"macs hmac-sha2-256\nauthorizedkeysfile {SECRET_PATH}\n"
)
SSHD_V_OUT = f"OpenSSH_10.0p1 Debian-7, OpenSSL 3.5.1 1 Jul 2025 {TENANT} {IP}\n"


def _call_arguments(query: str, name: str) -> list[str]:
    """The argument text of each call of `name(` in a SQL text, matched by balanced parentheses."""
    found: list[str] = []
    start = query.find(name + "(")
    while start != -1:
        depth, begin = 0, start + len(name)
        for index in range(begin, len(query)):
            if query[index] == "(":
                depth += 1
            elif query[index] == ")":
                depth -= 1
                if depth == 0:
                    found.append(query[begin + 1 : index])
                    break
        start = query.find(name + "(", begin + 1)
    return found


def _nat_listing(*, comment: str = "", counter: bool = True) -> str:
    """`nft -j list table` of the NAT table in its real shape, one masquerade rule."""
    expr: list[object] = [{"match": {"left": comment, "right": comment}}]
    if counter:
        expr.append({"counter": {"packets": 12, "bytes": 3456}})
    expr.append({"masquerade": None})
    rule = {"family": "ip", "table": "branchleft_edge_nat", "comment": comment, "expr": expr}
    return json.dumps({"nftables": [{"table": {"name": comment}}, {"rule": rule}]})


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
    if tuple(argv) == look.PORTAL_DB_ARGV:
        return 0, DB_OUT
    if program == look.DOCKER and rest[:2] == ("volume", "ls"):
        return 0, VOLUME_LIST
    if program == look.DOCKER:
        return 0, f"{IMAGE}\t{IMAGE_DIGEST}\t{IMAGE_ID}\n<none>:<none>\t<none>\t{IMAGE_ID}\n"
    if program == look.NFT:
        return 0, _nat_listing(comment=f"{TENANT} {IP} {SECRET_PATH}")
    if program == look.SS:
        return 0, SS_OUT
    if program == look.SSHD:
        return 0, SSHD_T_OUT if rest == ("-T",) else SSHD_V_OUT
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
APPROVAL_A = f"apr-{BLOB}"
APPROVAL_B = f"apr-{LOGIN}.{IP}"
APPROVAL_C = "apr-c"
OTHER_TENANT = f"other-{LOGIN}"


def _state(
    approval: str,
    event: str,
    step: str | None = None,
    *,
    at: str = "2026-12-04T14:52:50.079Z",
    reason: str | None = None,
    tenant: str = TENANT,
) -> str:
    """One run-history line, as the controller's store writes it."""
    record: dict[str, object] = {"at": at, "approvalId": approval, "event": event}
    if step is not None:
        record |= {"key": f"{tenant}/{step}", "inputDigest": f"sha256:{'a' * 64}", "attempt": 1}
    if reason is not None:
        record["reason"] = reason
    return json.dumps(record)


# Approval A is the demo tenant's run, finished with two steps not applicable; B is another
# tenant's, stopped by a failed step whose reason holds an address and a path; C was halted.
RUN_STATE = "\n".join(
    (
        _state(APPROVAL_A, "started", "create-database", at="2026-12-04T14:52:41.001Z"),
        _state(APPROVAL_A, "complete", "create-database", at="2026-12-04T14:52:42.002Z"),
        _state(APPROVAL_A, "not-applicable", "publish-mail-dns", reason=f"mail off {IP}"),
        _state(APPROVAL_A, "not-applicable", "enrol-backups", reason="backups off"),
        _state(APPROVAL_A, "started", "first-deploy"),
        _state(APPROVAL_A, "complete", "first-deploy"),
        _state(APPROVAL_A, "run-complete", at="2026-12-04T14:52:55.500Z"),
        _state(APPROVAL_B, "started", "create-database", tenant=OTHER_TENANT),
        _state(APPROVAL_B, "attempt-failed", "create-database", tenant=OTHER_TENANT, reason="x"),
        _state(
            APPROVAL_B,
            "step-failed",
            "create-database",
            tenant=OTHER_TENANT,
            reason=f"SshTransportError: {LOGIN}@{IP} {SECRET_PATH}",
        ),
        _state(APPROVAL_C, "run-halted", reason=f"approval withdrawn {SECRET_FILE}"),
    )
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
    "present dir 0755 0 0",
    "present file 0440 0 0",
    "present file 0440 0 0",
    "present file 0440 0 0",
    "present file 0440 0 0",
    "present file 0644 0 0",
)


# The two keys of the jump hosts' owner variables (public keys), and a key file built from them:
# the CI key's line lists a planted address, the controller's lists a real target and the planted
# address, a comment and a trailing comment hold plants, and a quoted option holds a `permitopen`.
CI_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOXEOya/JF6dWqkYRMusenbM7/5Qzah8JNUs/qtdCCVl"
CONTROLLER_PUBLIC_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH4BMWTrLt4jaXNkHrNI6ELNNRRBbUzK5TpuWOSinHMU"
)
JUMP_KEY_OPTIONS = "restrict,port-forwarding"
JUMP_KEY_FORCED = 'command="/usr/sbin/nologin"'


def _jump_line(key: str, *targets: str, comment: str = "") -> str:
    permits = "".join(f',permitopen="{target}"' for target in targets)
    return f"{JUMP_KEY_OPTIONS}{permits},{JUMP_KEY_FORCED} {key} {comment}".rstrip()


JUMP_KEY_FILE_TEXT = (
    f"# {TENANT} {SECRET_PATH}\n"
    + _jump_line(CI_PUBLIC_KEY, f"{IP}:22", comment=f"{LOGIN}@{IP}")
    + "\n"
    + _jump_line(CONTROLLER_PUBLIC_KEY, "94.130.108.53:22", f"{IP}:22", comment=BLOB)
    + "\n"
)


# The sign-in settings with the tenant name, an id and an address planted in it.
SIGNIN_PLANTED = json.dumps(
    {"prospectOrgId": TENANT, "clientIds": {"prospect": IP}, "tenantOrgIds": {TENANT: IP}}
)


# The identity check's answer with a tenant name and an address planted among its kinds.
IDENTITY_CHECK_PLANTED = json.dumps(
    {"exit": 3, "create": ["application", TENANT], "differs": ["application", IP]}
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
            "edge-entry-key": (
                "ok",
                f'restrict,command="{SECRET_PATH}" ssh-ed25519 AAAA {TENANT}@{IP}\n',
            ),
            "tenant-ids": (
                "ok",
                CONTROLLER_REGISTER,
                "ok",
                DEMO_REGISTER,
                "ok",
                REQUEST_STATE,
            ),
            "run-state": ("ok", RUN_STATE + "\n"),
            "demo-edge": ("ok", EDGE_FILE),
            "routes": ("ok", ROUTE_V4, "ok", ROUTE_V6),
            "resolver": ("ok", RESOLV_CONF),
            "owners": OWNER_LINES,
            "jump-keys": ("ok", JUMP_KEY_FILE_TEXT),
            "backup-status": ("ok", BACKUP_METRICS, "ok", BACKUP_FAILURE),
            "mail-collector-state": ("ok", f"on ready {SECRET_PATH}\n"),
            "mail-collector-last-drain": ("ok", f'{{"lastDrainAt": "{SECRET_PATH}"}}\n'),
            "status-uptime": ("ok", STATUS_UPTIME_TEXT),
            "signin-settings": ("ok", SIGNIN_PLANTED),
            "identity-outcome": ("ok", _outcome_text(OUTCOME_CANARY, [OUTCOME_CANARY], 3)),
            "identity-check": ("ok", IDENTITY_CHECK_PLANTED),
            "controller-config": ("ok", CUSTOMER_CONFIG_TEXT),
            "host-age-public": ("ok", AGE_PUBLIC_KEY + "\n"),
            "host-age-sealed": ("absent",),
            "approval-signing-public": ("ok", SSH_PUBLIC_KEY + "\n"),
            "broker-request-public": ("ok", BROKER_REQUEST_PUBLIC + "\n"),
            "tenant-scrape-public": ("ok", SSH_PUBLIC_KEY + "\n"),
            "database-login-verifier": ("ok", f"{PLANTED_PASSWORD}\n{TENANT} {SECRET_PATH}\n"),
            "database-ca-certificate": (
                "ok",
                f"{IP} {TENANT}\n{CERTIFICATE_FILE}extra {SECRET_PATH}",
            ),
            "edge-live-colours": ("ok", f"{TENANT}.sites.example.test b 40000 40001\n"),
            "warmup-ledger": ("ok", f"{TENANT} {IP} {SECRET_PATH}\n"),
            "resources": (
                "ok",
                f"MemTotal: {TENANT} kB\nMemAvailable:    {IP} kB\nSwapTotal: 4096 kB\n",
                f"ok 1073741824 {TENANT}",
                "unreadable none none",
                f"ok 2147483648 {SECRET_PATH}",
            ),
        }
        return look.Raw(0, texts[name])

    def prometheus_series(self) -> look.Raw:
        # A line for a name the check does not have is never printed.
        return look.Raw(0, (f"{TENANT} {SECRET_PATH}", "mx1_deferral_6h 4"))

    def grafana_health(self) -> look.Raw:
        return look.Raw(0, ("ok",))

    def tenant_scrape_up(self) -> look.Raw:
        # The network is never reached by a test: the three words are fixed here.
        return look.Raw(0, ("db-t1 up", "app-t1 absent", "edge-t down"))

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
        if directory.endswith("control-plane/journey"):
            return look.Raw(0, ("file 0400 0 0", "file 0400 0 0"))
        if directory.endswith("control-plane"):
            return look.Raw(0, ("file 0644 1000 1000", "dir 0700 0 0"))
        return look.Raw(0, ("dir 0700 0 0", "link 0777 0 0", "file 0600 0 0"))

    def answer(self, slot: str, colour: str) -> look.Raw:
        return look.Raw(0, ("200" if (slot, colour) == ("0", "a") else "refused",))

    def media_trees(self) -> look.Raw:
        return look.Raw(0, ("7 0", "3 1"))

    def export_manifest(self) -> look.Raw:
        return look.Raw(1)


def _manifest_body(tenant: str, *, tree: int, carried: int, unreferenced: int = 0) -> str:
    """A sidecar manifest's media section with the counts the bundler writes."""
    media = {
        "treeFileCount": tree,
        "carried": carried,
        "carriedBytes": 0,
        "oversized": 0,
        "notSent": 0,
        "unreferenced": unreferenced,
        "unrepresentable": 0,
        "danglingReferences": 0,
    }
    return json.dumps({"tenantId": tenant, "mediaFiles": media})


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

    def test_the_health_line_is_not_a_run_and_its_newest_shows_as_its_own_fields(self) -> None:
        run = "verdict=unchanged exit=0 reason=ok mode=apply commit=" + "a" * 40
        health_old = "health-report=red count=2 commit=" + "b" * 40
        health_new = "health-report=known-red count=1 commit=" + "c" * 40 + " reason=none"

        class LogFiles(HostileFiles):
            """The hostile files, with a delivery log of two runs and two health lines."""

            def tail(self, path: str) -> look.Raw:
                if path.endswith("pull-trigger.log"):
                    return look.Raw(0, (run, health_old, run, health_new))
                return super().tail(path)

        text = look.run_check("delivery", hostile_runner, LogFiles())
        got = dict(allowed_lines("delivery", text))
        self.assertEqual(got["runs_logged"], "2")
        self.assertEqual(got["health_report_last_word"], "known-red")
        self.assertEqual(got["health_report_last_count"], "1")
        self.assertEqual(got["health_report_last_commit"], "c" * 12)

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
        self.assertNotIn("sha256_sudoers_ansible_ci", got)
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
        self.assertEqual(got["entry_verb_restack_refused"], "2")
        # A verb outside the closed list and a result outside the three are counted nowhere.
        self.assertEqual(sum(int(v) for k, v in got.items() if k.startswith("entry_verb_")), 6)
        # Only the refusal for a frozen setting counts here, and never the other restack refusal.
        self.assertEqual(got["entry_restack_frozen_setting_refused"], "1")

    def test_a_failed_entry_journal_read_says_unreadable_not_zero(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv[1:3]) == ("-t", "branchleft-tenant-entry"):
                return 1, ""
            return hostile_runner(argv, timeout)

        text = look.run_check("controller-pass", runner, HostileFiles())
        got = dict(allowed_lines("controller-pass", text))
        self.assertEqual(got["entry_restack_frozen_setting_refused"], "unreadable")
        self.assertEqual(got["db_entry_created"], "2")
        self.assertEqual(got["db_entry_created_undelivered"], "1")
        # Only the entry point's own refusal line counts, not a line that merely says "refused".
        self.assertEqual(got["db_entry_refused"], "1")

    def test_the_relay_runs_are_counted_by_what_they_did(self) -> None:
        got = self.fields("controller-pass")
        # Two runs added (2 and 1 approvals); the removal-only run and the mixed run each removed.
        self.assertEqual(got["relay_runs_added"], "2")
        self.assertEqual(got["relay_approvals_added"], "3")
        self.assertEqual(got["relay_runs_removed"], "2")
        self.assertEqual(got["relay_approvals_removed"], "3")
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
                elif isinstance(
                    step, (look.EachContainer, look.EachContainerRootfs, look.EgressProbe)
                ):
                    raw_text += hostile_runner((look.DOCKER, "ps", "--format", "{{.Names}}"), 1)[1]
                elif isinstance(step, look.Fact):
                    raw_text += "".join(HostileFiles().fact(step.name).lines)
                elif isinstance(step, look.TenantRouterUnits):
                    unit = look.TENANT_ROUTER_UNIT.format(uid="30001")
                    raw_text += hostile_runner(look._tenant_journal(unit), 1)[1]
            # host-age-key's fixture is a public key, not a planted value: not counted here.
            # secret-file-mode reads metadata only (SecretStat), so it has no planted text to find.
            # caddy-config prints only words, the image id and digests; its no-content property is
            # CaddyConfigTests.test_the_content_is_never_printed.
            # file-stat reads Stat steps (owner, mode and digest), not planted text. Its no-content
            # property is FileStatTests.test_the_content_is_never_printed.
            # mail-spool-queue reads a SQLite database (SpoolQueue), not planted text; its output
            # is held to exact fields by MailSpoolQueueTests, which prints no row or address.
            if check not in (
                "delivery",
                "demo-export-manifest",
                "files-sha256",
                "etc-branchleft",
                "file-stat",
                "host-age-key",
                "approval-signing-key",
                "secret-file-mode",
                "caddy-config",
                # Both read files whose text is not a planted fixture: the Caddyfile's own hashes
                # and TCP words, and sample counts. Their no-content tests are in NewCheckTests.
                "edget-caddy-upstreams",
                "uptime-independent-count",
                "mail-spool-queue",
                # Reads the tenant descriptors and the ask endpoint's status, not planted text. Its
                # no-name property is in TrialAndCertTests (the served name is never printed).
                "edget-cert-check",
                # Read over HTTP by the Files methods; their no-content tests are in
                # EdgeReadTests.
                "prometheus-series",
                "grafana-health",
                # Reads the controller's `current` link target, not planted text; its digest-only
                # output is held to exact values by ControllerReleaseTests.
                "controller-release",
                # Reads the drain token file (hashed, never printed) and the route table's
                # destinations (printed as block names and words). Their no-content tests are in
                # test_spool_look.py.
                "drain-token-hash",
                "spool-alias-block",
            ):
                self.assertTrue(any(plant in raw_text for plant in PLANTS), check)


class _Answer:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, limit: int) -> bytes:
        return self._body[:limit]


def _fake_http(
    answer: Callable[[str], tuple[int, bytes]], seen: list[tuple[object, ...]]
) -> type[http.client.HTTPConnection]:
    """A connection class that records each request and answers from `answer`; no socket."""

    class Fake:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            self.where = (host, port)
            self.path = ""

        def request(self, method: str, path: str, **extra: object) -> None:
            seen.append((*self.where, method, path, extra))
            self.path = path

        def getresponse(self) -> _Answer:
            return _Answer(*answer(self.path))

        def close(self) -> None:
            pass

    return cast("type[http.client.HTTPConnection]", Fake)


def _always(status: int, body: bytes) -> Callable[[str], tuple[int, bytes]]:
    def answer(path: str) -> tuple[int, bytes]:
        return status, body

    return answer


def _nft_answer(code: int, output: str) -> look.Runner:
    def run(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        return code, output

    return run


NEW_EDGE_CHECKS = ("prometheus-series", "edge-nat-counter", "grafana-health", "edge-entry-key")


class _RecordingFiles(look.Files):
    def __init__(self) -> None:
        self.read: list[str] = []

    def prometheus_series(self) -> look.Raw:
        self.read.append("prometheus")
        return look.Raw(0)

    def grafana_health(self) -> look.Raw:
        self.read.append("grafana")
        return look.Raw(0)

    def fact(self, name: str) -> look.Raw:
        self.read.append(name)
        return look.Raw(0)


class EdgeReadTests(unittest.TestCase):
    """The edge looks: the Prometheus series, the NAT counter, Grafana's health and the
    edge-entry key's option word."""

    RESTART = (look.SYSTEMCTL, "restart", "docker.service")

    def test_a_write_beside_each_new_check_runs_nothing(self) -> None:
        for name in NEW_EDGE_CHECKS:
            with self.subTest(name):
                poisoned = {name: (*look.CHECKS[name], look.Run(self.RESTART))}
                recorder, files = Recorder(), _RecordingFiles()
                with (
                    mock.patch.object(look, "CHECKS", poisoned),
                    self.assertRaises(look.NotReadOnly),
                ):
                    look.run_check(name, recorder, files)
                self.assertEqual((recorder.calls, files.read), ([], []))
                # Red: the guard removed, the write is run.
                red = Recorder()
                with (
                    mock.patch.object(look, "CHECKS", poisoned),
                    mock.patch.object(look, "assert_read_only", lambda step: None),
                ):
                    look.run_check(name, red, _RecordingFiles())
                self.assertIn(self.RESTART, red.calls)

    def test_the_prometheus_reads_are_constant_gets_of_the_loopback(self) -> None:
        def answer(path: str) -> tuple[int, bytes]:
            if path == look.PROMETHEUS_RULES_PATH:
                groups = [{"rules": [{"name": "Zed", "query": IP}, {"name": "Abe"}]}]
                return 200, json.dumps({"status": "success", "data": {"groups": groups}}).encode()
            value = [] if "queue_rescheduled" in path else [{"value": [1, "2.6"], "m": TENANT}]
            data = {"resultType": "vector", "result": value}
            return 200, json.dumps({"status": "success", "data": data}).encode()

        seen: list[tuple[object, ...]] = []
        words = look._prometheus_series(_fake_http(answer, seen))
        for host, port, method, _path, extra in seen:
            self.assertEqual((host, port, method, extra), ("127.0.0.1", 9090, "GET", {}))
        self.assertEqual(len(seen), len(look.PROMETHEUS_QUERIES) + 1)
        self.assertEqual(words["mx1_deferral_6h"], "absent", "a missing series is not zero")
        self.assertEqual(words["mx1_bounce_6h"], "3")
        self.assertEqual(words["prometheus_alert_rules"], "2")
        self.assertEqual(
            words["prometheus_alert_names_sha256"], hashlib.sha256(b"Abe\nZed\n").hexdigest()
        )

    def test_a_prometheus_that_does_not_answer_or_answers_badly_is_a_word(self) -> None:
        def refused(path: str) -> tuple[int, bytes]:
            raise ConnectionRefusedError

        seen: list[tuple[object, ...]] = []
        words = look._prometheus_series(_fake_http(refused, seen))
        self.assertEqual(set(words.values()), {"refused"})
        self.assertEqual(len(seen), 1, "one timeout or refusal, not one per query")
        for body in (b"", b"[]", b'{"status":"error"}', TENANT.encode()):
            with self.subTest(body):
                got = look._prometheus_series(_fake_http(_always(200, body), []))
                self.assertEqual(set(got.values()), {"error"})
        big = b"x" * (look.PROMETHEUS_BODY_LIMIT + 1)
        got = look._prometheus_series(_fake_http(_always(200, big), []))
        self.assertEqual(set(got.values()), {"error"})

    def test_the_series_check_prints_only_numbers_and_words(self) -> None:
        text = look.run_check("prometheus-series", hostile_runner, HostileFiles())
        got = dict(allowed_lines("prometheus-series", text))
        self.assertEqual(got["mx1_deferral_6h"], "4")
        self.assertEqual(got["mx1_bounce_6h"], "error", "a field with no line")
        self.assertNotIn(TENANT, text)
        out = look.Out(look.SCHEMAS["prometheus-series"])
        look.fmt_prometheus_series(out, [look.Raw(0, (f"mx1_bounce_6h {TENANT}",))])
        self.assertNotIn(TENANT, out.text())

    def test_grafana_health_is_one_word_from_one_get_with_no_header(self) -> None:
        for body, word in (
            (b'{"database":"ok","commit":"abc"}', "ok"),
            (b'{"database":"failing"}', "failing"),
            (b'{"database":"' + TENANT.encode() + b'"}', "error"),
            (b"<html>", "error"),
        ):
            with self.subTest(body):
                seen: list[tuple[object, ...]] = []
                got = look._grafana_health(_fake_http(_always(200, body), seen))
                self.assertEqual(got, word)
                self.assertEqual(seen, [("10.20.1.10", 3000, "GET", "/api/health", {})])

    def test_the_nat_counter_prints_counts_and_no_rule_text(self) -> None:
        text = look.run_check("edge-nat-counter", hostile_runner, HostileFiles())
        self.assertEqual(
            dict(allowed_lines("edge-nat-counter", text)),
            {
                "edge_nat_status": "read",
                "edge_nat_masquerade_rules": "1",
                "edge_nat_masquerade_packets": "12",
                "edge_nat_masquerade_bytes": "3456",
            },
        )
        for code, listing, status in (
            (1, f"Error: {SECRET_PATH}", "unreadable"),
            (0, TENANT, "unreadable"),
            (0, _nat_listing(counter=False), "no-counter"),
            (0, '{"nftables": []}', "no-masquerade"),
        ):
            with self.subTest(status):
                got = look.run_check("edge-nat-counter", _nft_answer(code, listing))
                self.assertIn(f"edge_nat_status: {status}\n", got)
                self.assertNotIn("packets", got)

    def test_the_edge_entry_line_the_role_renders_is_restrict_and_anything_added_is_not(
        self,
    ) -> None:
        role = yaml.safe_load((ROOT / "ansible/roles/edge_entry/vars/main.yml").read_text())
        template = ROOT / "ansible/roles/edge_entry/templates/authorized_keys.j2"
        line = template.read_text().rstrip("\n")
        values = {**role, "edge_entry_key": "ssh-ed25519 AAAAC3Nz+/abc== controller"}
        for name in (
            "edge_entry_key_options",
            "edge_entry_sudo",
            "edge_entry_program",
            "edge_entry_serve_flag",
            "edge_entry_key",
        ):
            line = line.replace("{{ " + name + " }}", str(values[name]))
        self.assertEqual(look._edge_entry_option_word(line), "restrict")
        for changed, word in (
            (line.replace("restrict,", "restrict,pty,"), "other"),
            (line.replace('" ssh-ed25519', '",port-forwarding ssh-ed25519'), "other"),
            (line.replace("restrict,", ""), "other"),
            ("restrict ssh-ed25519 AAAA", "other"),
            ("ssh-ed25519 AAAA", "none"),
        ):
            with self.subTest(changed):
                self.assertEqual(look._edge_entry_option_word(changed), word)

    def test_the_key_the_command_and_the_comment_are_never_printed(self) -> None:
        text = look.run_check("edge-entry-key", hostile_runner, HostileFiles())
        self.assertEqual(
            dict(allowed_lines("edge-entry-key", text)),
            {"edge_entry_key_status": "read", "edge_entry_key_option": "restrict"},
        )
        for lines, status in (("", "not-one-line"), ("ssh-a x\nssh-b y\n", "not-one-line")):
            out = look.Out(look.SCHEMAS["edge-entry-key"])
            look.fmt_edge_entry_key(out, [look.Raw(0, ("ok", lines))])
            self.assertEqual(out.text(), f"edge_entry_key_status: {status}\n")

    def test_the_key_file_is_exempt_only_under_its_own_name_and_is_the_roles_own(self) -> None:
        path = look.EDGE_ENTRY_KEY_FILE
        role = yaml.safe_load((ROOT / "ansible/roles/edge_entry/vars/main.yml").read_text())
        self.assertEqual(path, role["edge_entry_authorized_keys"])
        look.assert_read_only(look.Fact("edge-entry-key"))
        for name in ("", "jump-keys", "owners"):
            with self.subTest(name), self.assertRaises(look.NotReadOnly):
                look.assert_fact_path(path, name)
        with self.assertRaises(look.NotReadOnly):
            look.assert_fact_path(path + "2", "edge-entry-key")

    def test_the_addresses_and_names_are_those_the_repository_gives(self) -> None:
        compose = (ROOT / "hetzner/monitoring/stack/compose.yml").read_text()
        self.assertIn(f"'{look.GRAFANA_ADDRESS}:{look.GRAFANA_PORT}:3000'", compose)
        self.assertIn(f"'{look.TENANT_SCRAPE_ADDRESS}:{look.TENANT_SCRAPE_PORT}:9090'", compose)
        firewall = yaml.safe_load((ROOT / "ansible/roles/edge_firewall/vars/main.yml").read_text())
        self.assertEqual(look.NFT, firewall["edge_firewall_nft_binary"])
        self.assertEqual(look.NFT_NAT_ARGV[-1], firewall["edge_firewall_nat_table"])
        lanes = (ROOT / "mail/provision/lane_metrics.py").read_text()
        queries = dict(look.PROMETHEUS_QUERIES)
        for kind in ("deferral", "bounce", "rejection"):
            metric = queries[f"mx1_{kind}_6h"].split("(")[2].split("[")[0]
            self.assertIn(f'"{kind}": "{metric}"', lanes)


class EdgeRootfsTests(unittest.TestCase):
    """The read-only root filesystem of each running container: a service name from a closed list,
    and `true`, `false` or `unreadable`. A failed inspect is never a boolean."""

    NAMES = ("tenant-caddy-1", "tenant-media-1", "tenant-odd-1")

    def runner(self, listing: tuple[int, str], answers: dict[str, tuple[int, str]]) -> look.Runner:
        def run(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv[:2]) == (look.DOCKER, "ps"):
                return listing
            if tuple(argv[:2]) == (look.DOCKER, "inspect"):
                return answers[argv[-1]]
            raise look.NotReadOnly("unexpected-command")

        return run

    def test_each_container_prints_its_service_and_whether_its_root_is_read_only(self) -> None:
        planted = "planted-secret-token-7731"
        runner = self.runner(
            (0, "\n".join(self.NAMES) + "\n"),
            {
                self.NAMES[0]: (0, "readonly=true service=caddy"),
                self.NAMES[1]: (0, "readonly=false service=media-cache"),
                self.NAMES[2]: (0, f"readonly=false service={planted}"),
            },
        )
        got = _fields("edge-rootfs-readonly", runner=runner)
        self.assertEqual(got["rootfs_state"], "read")
        self.assertEqual(got["rootfs_containers"], "3")
        self.assertEqual(got["rootfs_1_service"], "caddy")
        self.assertEqual(got["rootfs_1_readonly"], "true")
        self.assertEqual(got["rootfs_2_service"], "media-cache")
        self.assertEqual(got["rootfs_2_readonly"], "false")
        self.assertEqual(got["rootfs_3_service"], "other")
        self.assertEqual(got["rootfs_3_readonly"], "false")
        text = _look("edge-rootfs-readonly", runner=runner)
        self.assertNotIn(planted, text)
        for name in self.NAMES:
            self.assertNotIn(name, text)

    def test_an_inspect_that_fails_is_unreadable_even_when_its_text_says_true(self) -> None:
        # Without the fallback to `unreadable` on a failed inspect, this text prints `true`.
        runner = self.runner(
            (0, self.NAMES[0] + "\n"), {self.NAMES[0]: (1, "readonly=true service=caddy")}
        )
        got = _fields("edge-rootfs-readonly", runner=runner)
        self.assertEqual(got["rootfs_1_readonly"], "unreadable")
        self.assertEqual(got["rootfs_1_service"], "none")

    def test_an_answer_of_another_shape_is_unreadable_never_a_boolean(self) -> None:
        runner = self.runner(
            (0, self.NAMES[0] + "\n"), {self.NAMES[0]: (0, "Error: no such container")}
        )
        got = _fields("edge-rootfs-readonly", runner=runner)
        self.assertEqual(got["rootfs_1_readonly"], "unreadable")
        self.assertEqual(got["rootfs_1_service"], "none")

    def test_an_empty_service_label_prints_none(self) -> None:
        runner = self.runner(
            (0, self.NAMES[0] + "\n"), {self.NAMES[0]: (0, "readonly=true service=")}
        )
        got = _fields("edge-rootfs-readonly", runner=runner)
        self.assertEqual(got["rootfs_1_service"], "none")
        self.assertEqual(got["rootfs_1_readonly"], "true")

    def test_a_failed_listing_prints_its_state_word_alone(self) -> None:
        got = _fields("edge-rootfs-readonly", runner=self.runner((1, ""), {}))
        self.assertEqual(got["rootfs_state"], "unreadable")
        self.assertNotIn("rootfs_containers", got)

    def test_the_format_reads_only_the_read_only_flag_and_the_compose_service_label(self) -> None:
        self.assertIn(".HostConfig.ReadonlyRootfs", look.ROOTFS_FORMAT)
        self.assertIn('"com.docker.compose.service"', look.ROOTFS_FORMAT)
        for forbidden in ("Env", "Name", "Image", "Mounts", "Id"):
            self.assertNotIn(forbidden, look.ROOTFS_FORMAT)
        look.assert_read_only(look.EachContainerRootfs())


META = ("169.254.169.254", 80)
# The peer is the database host (from the policy-db-host file) on ssh: the host reaches it itself
# before a container is asked. The database host is db-t1's private address.
DATABASE = ("10.20.1.200", 3306)
PRIVATE_PEER = ("10.20.1.200", 22)


class EgressFiles(look.Files):
    """The host's addresses, the host's own reach to the peer, and the connect's answers, all
    supplied by a test. The real fork path is tested on its own, below."""

    def __init__(
        self,
        targets: tuple[str | None, int | None, str | None, int | None] = (
            DATABASE[0],
            DATABASE[1],
            PRIVATE_PEER[0],
            PRIVATE_PEER[1],
        ),
        words: dict[tuple[str, int], str] | None = None,
        host_word: str = "connected",
    ) -> None:
        self.targets = targets
        self.words = {META: "refused", PRIVATE_PEER: "timeout", DATABASE: "connected"}
        self.words.update(words or {})
        self.host_word = host_word
        self.calls: list[tuple[int, str, int]] = []

    def egress_targets(self) -> tuple[str | None, int | None, str | None, int | None]:
        return self.targets

    def host_connect(self, host: str, port: int) -> str:
        return self.host_word

    def egress_connect(self, pid: int, host: str, port: int) -> str:
        self.calls.append((pid, host, port))
        return self.words.get((host, port), "refused")


GHOST_TEXT = "{pid} bridge ghost"
BRIDGE_TEXT = "{pid} bridge"
NONE_TEXT = "{pid} none"


class EgressTests(unittest.TestCase):
    NAMES = ("ghost-tenant-a", "ghost-tenant-b")

    def runner(
        self,
        names: Sequence[str],
        pid: str = "4242",
        shapes: Mapping[str, str] | None = None,
    ) -> look.Runner:
        """`docker ps` lists `names`; an inspect answers with the container's shape: a Ghost
        container on a bridge by default, or `shapes[name]` (a text with `{pid}`)."""

        def run(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv[:2]) == (look.DOCKER, "ps"):
                return 0, "".join(name + "\n" for name in names)
            if tuple(argv[:2]) == (look.DOCKER, "inspect"):
                shape = (shapes or {}).get(argv[-1], GHOST_TEXT)
                return 0, shape.format(pid=pid) + "\n"
            return 1, ""

        return run

    def egress(self, files: look.Files, runner: look.Runner) -> dict[str, str]:
        return _fields("container-egress", files=files, runner=runner)

    def text(self, files: look.Files, runner: look.Runner) -> str:
        return _look("container-egress", files=files, runner=runner)

    def test_healthy_database_reachable_and_the_others_refused_is_yes(self) -> None:
        got = self.egress(EgressFiles(), self.runner(self.NAMES))
        self.assertEqual(got["container_egress_ok"], "yes")
        self.assertEqual(got["containers_probed"], "2")
        self.assertEqual(got["container_1_metadata"], "refused_or_dropped refused")
        self.assertEqual(got["container_1_private"], "refused_or_dropped timeout")
        self.assertEqual(got["container_1_database"], "connected")
        self.assertEqual(got["container_2_database"], "connected")

    def test_metadata_reachable_is_no(self) -> None:
        files = EgressFiles(words={META: "connected"})
        self.assertEqual(self.egress(files, self.runner(self.NAMES))["container_egress_ok"], "no")

    def test_private_address_reachable_is_no(self) -> None:
        files = EgressFiles(words={PRIVATE_PEER: "connected"})
        self.assertEqual(self.egress(files, self.runner(self.NAMES))["container_egress_ok"], "no")

    def test_database_unreachable_is_unknown_never_yes(self) -> None:
        files = EgressFiles(words={DATABASE: "refused"})
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_database"], "refused_or_dropped refused")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_no_container_is_unknown(self) -> None:
        got = self.egress(EgressFiles(), self.runner(()))
        self.assertEqual(got["containers_probed"], "0")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_tool_missing_is_not_tried_and_unknown(self) -> None:
        missing = {META: "tool-missing", PRIVATE_PEER: "tool-missing", DATABASE: "tool-missing"}
        files = EgressFiles(words=missing)
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_metadata"], "not_tried tool-missing")
        self.assertEqual(got["container_1_database"], "not_tried tool-missing")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_timeout_on_the_database_is_unknown(self) -> None:
        files = EgressFiles(words={DATABASE: "timeout"})
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_database"], "refused_or_dropped timeout")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_no_database_address_is_not_tried_and_unknown(self) -> None:
        files = EgressFiles(targets=(None, None, PRIVATE_PEER[0], PRIVATE_PEER[1]))
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_database"], "not_tried no-database-address")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_an_untried_private_probe_is_unknown_even_with_the_database_connected(self) -> None:
        files = EgressFiles(targets=(DATABASE[0], DATABASE[1], None, None))
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_database"], "connected")
        self.assertEqual(got["container_1_private"], "not_tried no-private-address")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_a_failed_listing_is_unknown(self) -> None:
        got = self.egress(EgressFiles(), lambda argv, timeout: (127, ""))
        self.assertEqual(got["egress_listing_exit"], "127")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_containers_past_the_bound_are_counted_not_probed(self) -> None:
        names = tuple(f"ghost-{n}" for n in range(look.EGRESS_MAX_CONTAINERS + 1))
        files = EgressFiles()
        got = self.egress(files, self.runner(names))
        self.assertEqual(got["containers_probed"], str(look.EGRESS_MAX_CONTAINERS))
        self.assertEqual(got["containers_omitted"], "1")

    def test_a_connected_metadata_with_an_omitted_container_is_no_not_unknown(self) -> None:
        names = tuple(f"ghost-{n}" for n in range(look.EGRESS_MAX_CONTAINERS + 1))
        got = self.egress(EgressFiles(words={META: "connected"}), self.runner(names))
        self.assertEqual(got["containers_omitted"], "1")
        self.assertEqual(got["container_egress_ok"], "no")

    def test_the_peer_is_the_database_host_from_its_file_on_port_22(self) -> None:
        literals = types.SimpleNamespace(db_port="3306", gateway_ip="10.20.1.10")
        checks = types.SimpleNamespace(read_literals=lambda text: literals)
        with tempfile.TemporaryDirectory() as tmp:
            told = Path(tmp) / "policy-db-host"
            told.write_text("10.20.1.200\n", encoding="utf-8")
            program = Path(tmp) / "policy.py"
            program.write_text("# the policy program\n", encoding="utf-8")
            with (
                mock.patch.object(look, "POLICY_DB_HOST_FILE_PATH", str(told)),
                mock.patch.object(look, "POLICY_PROGRAM_PATH", str(program)),
                mock.patch.object(look, "_load_chain_checks", lambda: checks),
            ):
                targets = look.Files().egress_targets()
        self.assertEqual(targets, ("10.20.1.200", 3306, "10.20.1.200", 22))

    def test_without_the_database_file_there_is_no_peer_and_the_gateway_is_never_used(self) -> None:
        literals = types.SimpleNamespace(db_port="3306", gateway_ip="10.20.1.10")
        checks = types.SimpleNamespace(read_literals=lambda text: literals)
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "policy.py"
            program.write_text("# the policy program\n", encoding="utf-8")
            with (
                mock.patch.object(look, "POLICY_DB_HOST_FILE_PATH", str(Path(tmp) / "absent")),
                mock.patch.object(look, "POLICY_PROGRAM_PATH", str(program)),
                mock.patch.object(look, "_load_chain_checks", lambda: checks),
            ):
                targets = look.Files().egress_targets()
        self.assertEqual(targets, (None, 3306, None, None))

    def test_omitted_containers_make_the_verdict_unknown_even_when_all_probed_are_healthy(
        self,
    ) -> None:
        names = tuple(f"ghost-{n}" for n in range(look.EGRESS_MAX_CONTAINERS + 1))
        got = self.egress(EgressFiles(), self.runner(names))
        self.assertEqual(got["container_1_database"], "connected")
        self.assertEqual(got["containers_omitted"], "1")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_the_host_cannot_reach_the_peer_so_the_private_line_is_not_tried(self) -> None:
        files = EgressFiles(host_word="refused")
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_private"], "not_tried no-private-listener")
        self.assertEqual(got["container_1_database"], "connected")
        self.assertEqual(got["container_egress_ok"], "unknown")
        self.assertFalse(
            any(
                port == PRIVATE_PEER[1] and host == PRIVATE_PEER[0]
                for _pid, host, port in files.calls
            )
        )

    def test_a_mail_container_on_no_network_beside_a_ghost_does_not_force_unknown(self) -> None:
        names = ("ghost-tenant-a", "mail-spool")
        shapes = {"mail-spool": NONE_TEXT}
        got = self.egress(EgressFiles(), self.runner(names, shapes=shapes))
        self.assertEqual(got["container_2_metadata"], "not_applicable network-none")
        self.assertEqual(got["container_2_database"], "not_applicable network-none")
        self.assertEqual(got["container_1_database"], "connected")
        self.assertEqual(got["container_egress_ok"], "yes")

    def test_a_bridged_non_ghost_container_is_probed_but_not_judged_on_the_database(self) -> None:
        names = ("ghost-tenant-a", "sidecar")
        shapes = {"sidecar": BRIDGE_TEXT}
        files = EgressFiles(words={DATABASE: "refused"})
        got = self.egress(files, self.runner(names, shapes=shapes))
        self.assertEqual(got["container_2_database"], "not_applicable not-ghost")
        self.assertEqual(got["container_2_metadata"], "refused_or_dropped refused")
        self.assertEqual(got["container_1_database"], "refused_or_dropped refused")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_no_ghost_container_at_all_is_unknown_never_yes(self) -> None:
        got = self.egress(EgressFiles(), self.runner(("sidecar",), shapes={"sidecar": BRIDGE_TEXT}))
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_an_unreached_connect_is_not_tried_never_blocked(self) -> None:
        files = EgressFiles(words={META: "unreached"})
        got = self.egress(files, self.runner(self.NAMES))
        self.assertEqual(got["container_1_metadata"], "not_tried unreached")
        self.assertEqual(got["container_egress_ok"], "unknown")

    def test_a_child_that_ends_silently_is_not_tried_never_blocked(self) -> None:
        # The real fork path. The child exits before it writes anything.
        real = look.Files()
        with mock.patch.object(look, "_connect_in_namespace", lambda *args: os._exit(0)):
            word = real.egress_connect(os.getpid(), META[0], META[1])
        self.assertEqual(word, "child-failed")
        self.assertEqual(look._egress_word(word), "not_tried child-failed")

    def test_a_child_that_raises_is_not_tried_never_blocked(self) -> None:
        def boom(*args: object) -> str:
            raise OSError  # a connect that failed in the child, whatever its message

        real = look.Files()
        with mock.patch.object(look, "_connect_in_namespace", boom):
            word = real.egress_connect(os.getpid(), META[0], META[1])
        self.assertEqual(word, "child-failed")

    def test_the_real_fork_path_returns_the_fake_connect_word_from_the_child(self) -> None:
        # The fork, the pipe and the wait are real; only the connect itself is the fake.
        real = look.Files()
        with mock.patch.object(look, "_connect_in_namespace", lambda pid, host, port: "refused"):
            self.assertEqual(real.egress_connect(os.getpid(), META[0], META[1]), "refused")
        self.assertEqual(look._egress_word("refused"), "refused_or_dropped refused")

    def test_a_fork_that_fails_is_not_tried(self) -> None:
        real = look.Files()
        with mock.patch.object(os, "fork", side_effect=OSError("no fork")):
            self.assertEqual(real.egress_connect(os.getpid(), META[0], META[1]), "child-failed")

    def test_no_name_or_address_or_pid_is_printed(self) -> None:
        text = self.text(EgressFiles(), self.runner(self.NAMES, pid="4242"))
        for forbidden in (*self.NAMES, "10.20.1.20", "10.20.1.50", "169.254", "4242", "3306"):
            self.assertNotIn(forbidden, text)

    def test_the_probe_is_read_only_and_takes_no_input(self) -> None:
        look.assert_read_only(look.EgressProbe())
        self.assertEqual(look.CHECKS["container-egress"], (look.EgressProbe(),))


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
            ("unknown-host", "units"),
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

    def test_edge1_is_the_first_hop_so_it_connects_with_no_jump(self) -> None:
        env = {
            **self.ENV,
            "HOST": "edge1",
            "TARGETS": json.dumps({"edge1": "ansible-look@203.0.113.1"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-look@203.0.113.1\nansible-look@203.0.113.2\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        (argv,) = recorder.calls
        self.assertNotIn("-F", argv)
        self.assertFalse(any(word.startswith("ProxyJump=") for word in argv))
        self.assertEqual(argv[-2], "ansible-look@203.0.113.1")

    def test_edget_takes_edge1_as_its_only_jump(self) -> None:
        env = {
            **self.ENV,
            "HOST": "edget",
            "TARGETS": json.dumps({"edget": "ansible-look@203.0.113.2"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-look@203.0.113.2\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        (argv,) = recorder.calls
        self.assertIn("ProxyJump=jump_hop", argv)
        self.assertNotIn("ProxyJump=jump_hop,jump_hop2", argv)
        self.assertEqual(argv[-2], "ansible-look@203.0.113.2")

    def test_an_ordinary_host_keeps_the_full_chain_unchanged(self) -> None:
        env = {
            **self.ENV,
            "HOST": "app1",
            "TARGETS": json.dumps({"app1": "ansible-look@198.51.100.8"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-look@198.51.100.8\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        (argv,) = recorder.calls
        self.assertIn("ProxyJump=jump_hop,jump_hop2", argv)
        self.assertEqual(argv[-2], "ansible-look@198.51.100.8")

    def test_edge1_whose_address_is_not_its_jump_secret_is_refused_loudly(self) -> None:
        env = {
            **self.ENV,
            "HOST": "edge1",
            "TARGETS": json.dumps({"edge1": "ansible-look@203.0.113.9"}),
        }
        recorder = Recorder()
        code, text = client.look_at(env, recorder)
        self.assertEqual(code, 2)
        self.assertIn("refused", text)
        self.assertEqual(recorder.calls, [])

    def test_edget_whose_address_is_not_its_second_hop_secret_is_refused_loudly(self) -> None:
        env = {
            **self.ENV,
            "HOST": "edget",
            "TARGETS": json.dumps({"edget": "ansible-look@203.0.113.2"}),
            "JUMP2_HOST": "hop@203.0.113.3",
            "JUMP2_KEY": "K2",
        }
        recorder = Recorder()
        code, text = client.look_at(env, recorder)
        self.assertEqual(code, 2)
        self.assertIn("refused", text)
        self.assertEqual(recorder.calls, [])

    def test_the_cut_is_by_name_not_by_address(self) -> None:
        env = {
            **self.ENV,
            "HOST": "app1",
            "TARGETS": json.dumps({"app1": "ansible-look@203.0.113.1"}),
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        (argv,) = recorder.calls
        self.assertIn("ProxyJump=jump_hop", argv)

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


class PortalDatabaseTests(unittest.TestCase):
    """The portal database's migrations, approval table and controller roles, by one fixed query.

    The read runs inside the database container as the server's own superuser login, with the
    password taken from the container's environment by name (never its value), and the session is
    forced read-only by the server. Red then green: the exec guard widened lets a write script
    through, and the real guard refuses it.
    """

    def test_the_read_is_one_fixed_argument_list_into_the_database_container(self) -> None:
        self.assertEqual(
            look.PORTAL_DB_ARGV,
            (
                look.DOCKER,
                "exec",
                look.CONTROL_PLANE_DB_CONTAINER,
                "sh",
                "-c",
                look.PORTAL_DB_SCRIPT,
            ),
        )
        self.assertEqual(look.CONTROL_PLANE_DB_CONTAINER, "control-plane-db-1")

    def test_the_script_asks_the_server_for_a_read_only_session_and_names_no_write(self) -> None:
        self.assertIn("default_transaction_read_only=on", look.PORTAL_DB_SCRIPT)
        writes = re.compile(r"\b(insert|update|delete|create|alter|drop|grant|truncate)\b", re.I)
        self.assertIsNone(writes.search(look.PORTAL_DB_SCRIPT))

    def test_the_password_is_named_by_its_variable_and_its_value_is_never_in_the_script(
        self,
    ) -> None:
        self.assertIn('"$POSTGRES_PASSWORD"', look.PORTAL_DB_SCRIPT)
        self.assertNotIn("PGPASSWORD=sk", look.PORTAL_DB_SCRIPT)

    def test_any_other_exec_is_refused(self) -> None:
        for argv in (
            (look.DOCKER, "exec", "other-container", "sh", "-c", look.PORTAL_DB_SCRIPT),
            (look.DOCKER, "exec", "-i", look.CONTROL_PLANE_DB_CONTAINER, "sh", "-s"),
            (
                look.DOCKER,
                "exec",
                look.CONTROL_PLANE_DB_CONTAINER,
                "sh",
                "-c",
                look.PORTAL_DB_SCRIPT + "; psql -c 'drop table portal.approval'",
            ),
        ):
            with self.subTest(argv=argv[2:4]), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Run(argv))

    def test_the_answer_prints_counts_a_time_and_flags_and_nothing_else(self) -> None:
        out = look.Out(look.SCHEMAS["controller-pass"])
        look.fmt_portal_database(out, look.Raw(0, (DB_OUT.strip(),)))
        got = dict(allowed_lines("controller-pass", out.text()))
        self.assertEqual(got["database_status"], "read")
        self.assertEqual(got["database_migrations_applied"], "12")
        self.assertEqual(got["database_migrations_last_applied"], "2026-12-14T21:12:03Z")
        self.assertEqual(got["database_approval_table"], "true")
        self.assertEqual(got["database_controller_role"], "true")
        self.assertEqual(got["database_controller_login"], "false")

    def test_an_error_or_an_odd_answer_prints_unreadable_and_no_text(self) -> None:
        for answer in (
            "",
            "ERROR: password authentication failed for user postgres",
            "12|not-a-time|1|1|1",
            "12|2026-12-14T21:12:03Z|1|1",
        ):
            with self.subTest(answer=answer[:20]):
                out = look.Out(look.SCHEMAS["controller-pass"])
                look.fmt_portal_database(out, look.Raw(0, (answer,)) if answer else look.Raw(1))
                text = out.text()
                self.assertIn("database_status: unreadable", text)
                self.assertNotIn("database_migrations_applied", text)
                self.assertNotIn("password", text)
                self.assertNotIn("ERROR", text)

    def test_the_read_reaches_the_controller_pass_output_through_its_one_step(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv) == look.PORTAL_DB_ARGV:
                return 0, DB_OUT
            return hostile_runner(argv, timeout)

        text = look.run_check("controller-pass", runner, HostileFiles())
        self.assertIn("database_controller_role: true\n", text)
        self.assertIn("database_migrations_applied: 12\n", text)

    def test_red_then_green_an_exec_guard_that_allows_any_exec_lets_a_write_script_through(
        self,
    ) -> None:
        write = (
            look.DOCKER,
            "exec",
            look.CONTROL_PLANE_DB_CONTAINER,
            "sh",
            "-c",
            "psql -c 'drop table portal.approval'",
        )
        # Red: with the guard widened to take the write, the write is accepted.
        with mock.patch.object(look, "PORTAL_DB_ARGVS", look.PORTAL_DB_ARGVS | {write}):
            look.assert_read_only(look.Run(write))
        # Green: the real guard refuses it.
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Run(write))


# Checks the program has and the workflow does not offer yet: the menu is the owner's merge, in a
# pull request of its own. An entry here is only needed until the menu offers that check.
AWAITING_THE_WORKFLOW = frozenset(
    {
        "edge-entry-key",
        "edge-nat-counter",
        "ghost-services",
        "grafana-health",
        "journal-egress-revert",
        "mail-collector-last-drain",
        "mail-spool-running",
        "portal-accounts",
        "prometheus-series",
        "warmup-ledger",
    }
)


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text()
        self.doc = yaml.safe_load(self.text)
        self.inputs = self.doc[True]["workflow_dispatch"]["inputs"]

    def test_the_only_trigger_is_a_dispatch(self) -> None:
        self.assertEqual(set(self.doc[True]), {"workflow_dispatch"})

    def test_the_choices_are_exactly_the_hosts_and_the_checks(self) -> None:
        self.assertEqual(self.inputs["host"]["options"], sorted(look.HOSTS))
        options = self.inputs["check"]["options"]
        self.assertEqual(options, sorted(set(options)))
        self.assertLessEqual(set(options), set(look.CHECKS))
        self.assertLessEqual(set(look.CHECKS) - set(options), AWAITING_THE_WORKFLOW)
        self.assertEqual({i["type"] for i in self.inputs.values()}, {"choice"})

    def test_mx1_is_named_nowhere_as_a_choice(self) -> None:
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


GATEWAY = dict(look.BROKER_LISTEN_ADDRESSES)["gateway"]


class TrialBrokerListenTests(unittest.TestCase):
    """The trial-broker-listen check: yes or no for the broker port on each expected address, and
    never an address. A wildcard listener on the port accepts on every address, so it counts."""

    def runner(self, lines: str, code: int = 0) -> look.Runner:
        def run(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            self.assertEqual(tuple(argv), (look.SS, "-H", "-l", "-t", "-n"))
            return code, lines

        return run

    def fields(self, lines: str, code: int = 0) -> dict[str, str]:
        runner = self.runner(lines, code)
        checked = look.run_check("trial-broker-listen", runner)
        return dict(allowed_lines("trial-broker-listen", checked))

    def test_the_one_command_is_the_listing_and_the_table_is_valid(self) -> None:
        self.assertEqual(
            look.CHECKS["trial-broker-listen"],
            (look.Run((look.SS, "-H", "-l", "-t", "-n")),),
        )
        look.validate_table()

    def test_both_expected_addresses_listening_on_the_port_are_yes(self) -> None:
        lines = f"LISTEN 0 128 {GATEWAY}:18090 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:18090 0.0.0.0:*\n"
        got = self.fields(lines)
        self.assertEqual(got["broker_listen_gateway"], "yes")
        self.assertEqual(got["broker_listen_loopback"], "yes")
        self.assertNotIn("broker_listen_exit", got, "an exit is printed only when it is not 0")

    def test_only_the_loopback_listener_is_up_and_the_gateway_says_no(self) -> None:
        got = self.fields("LISTEN 0 128 127.0.0.1:18090 0.0.0.0:*\n")
        self.assertEqual(got["broker_listen_gateway"], "no")
        self.assertEqual(got["broker_listen_loopback"], "yes")

    def test_another_port_or_another_address_is_not_the_listener(self) -> None:
        lines = (
            f"LISTEN 0 128 {GATEWAY}:18091 0.0.0.0:*\n"
            "LISTEN 0 128 127.0.0.2:18090 0.0.0.0:*\n"
            f"LISTEN 0 128 {GATEWAY}0:18090 0.0.0.0:*\n"
            "LISTEN 0 128 [::1]:18090 [::]:*\n"
        )
        got = self.fields(lines)
        self.assertEqual(got["broker_listen_gateway"], "no")
        self.assertEqual(got["broker_listen_loopback"], "no")

    def test_a_wildcard_on_the_port_covers_both_addresses(self) -> None:
        for wildcard in ("*:18090", "0.0.0.0:18090", "[::]:18090"):
            with self.subTest(wildcard=wildcard):
                got = self.fields(f"LISTEN 0 128 {wildcard} *:*\n")
                self.assertEqual(got["broker_listen_gateway"], "yes")
                self.assertEqual(got["broker_listen_loopback"], "yes")

    def test_a_failed_read_prints_its_exit_and_no_yes_or_no(self) -> None:
        got = self.fields("", code=1)
        self.assertEqual(got, {"broker_listen_exit": "1"})

    def test_nothing_printed_names_an_address_or_a_port(self) -> None:
        lines = f"LISTEN 0 128 {GATEWAY}:18090 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:18090 0.0.0.0:*\n"
        text = look.run_check("trial-broker-listen", self.runner(lines))
        for needle in ("172.31", "127.0", "18090", GATEWAY):
            self.assertNotIn(needle, text)


class SshEffectiveTests(unittest.TestCase):
    """The ssh-effective check prints the version and the exchange names of the closed list, and
    nothing else `sshd -T` says."""

    def runner(self, effective: str, version: str = SSHD_V_OUT, code: int = 0) -> look.Runner:
        def run(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            self.assertIn(tuple(argv), look.SSHD_ARGVS)
            return (code, effective) if tuple(argv) == look.SSHD_EFFECTIVE_ARGV else (0, version)

        return run

    def fields(self, runner: look.Runner) -> dict[str, str]:
        return dict(allowed_lines("ssh-effective", look.run_check("ssh-effective", runner)))

    def test_the_two_commands_are_the_one_exact_argument_lists(self) -> None:
        self.assertEqual(
            look.CHECKS["ssh-effective"],
            (look.Run((look.SSHD, "-T")), look.Run((look.SSHD, "-V"))),
        )
        look.validate_table()

    def test_it_prints_the_version_and_the_exchange_and_nothing_else(self) -> None:
        got = self.fields(self.runner(SSHD_T_OUT))
        self.assertEqual(
            got,
            {
                "openssh_major": "10",
                "openssh_minor": "0",
                "kexalgorithms_lines": "1",
                "kexalgorithms": f"{KEX_KNOWN},other",
                "kex_count": "7",
                "kex_other": "1",
                "kex_post_quantum_first": "true",
                "kex_curve25519_offered": "true",
            },
        )
        text = look.run_check("ssh-effective", self.runner(SSHD_T_OUT))
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        for word in ("hostkey", "listenaddress", "allowusers", "banner", "macs"):
            self.assertNotIn(word, text)

    def test_a_classical_first_list_says_so_and_a_list_without_curve25519_says_so(self) -> None:
        got = self.fields(self.runner("kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n"))
        self.assertEqual(got["kex_post_quantum_first"], "false")
        self.assertEqual(got["kex_curve25519_offered"], "true")
        got = self.fields(self.runner("kexalgorithms mlkem768x25519-sha256\n"))
        self.assertEqual(got["kex_post_quantum_first"], "true")
        self.assertEqual(got["kex_curve25519_offered"], "false")

    def test_no_line_or_two_lines_of_the_keyword_print_a_count_and_no_exchange(self) -> None:
        for text, lines in (("port 22\n", "0"), ("kexalgorithms a\nkexalgorithms b\n", "2")):
            got = self.fields(self.runner(text))
            self.assertEqual(got["kexalgorithms_lines"], lines)
            self.assertNotIn("kexalgorithms", got)

    def test_a_failed_daemon_prints_its_exit_code_and_no_exchange(self) -> None:
        got = self.fields(self.runner(f"kexalgorithms {KEX_KNOWN}\n", code=255))
        self.assertEqual(got["sshd_effective_exit"], "255")
        self.assertNotIn("kexalgorithms", got)
        self.assertEqual(got["openssh_major"], "10")

    def test_only_t_and_v_are_read_only_and_each_alone(self) -> None:
        refused: tuple[tuple[str, ...], ...] = (
            (look.SSHD, "-T", "-f", "/etc/ssh/sshd_config"),
            (look.SSHD, "-T", "-C", f"user={LOGIN}"),
            (look.SSHD, "-T", "-V"),
            (look.SSHD, "-t"),
            (look.SSHD, "-G"),
            (look.SSHD,),
            ("sshd", "-T"),
        )
        for argv in refused:
            with self.subTest(argv=argv), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Run(argv))
        for allowed in look.SSHD_ARGVS:
            look.assert_read_only(look.Run(allowed))

    def test_red_then_green_a_wider_guard_lets_a_path_through_the_real_one_refuses(self) -> None:
        wide = (look.SSHD, "-T", "-C", f"user={LOGIN}")
        # Red: with the guard widened the sabotaged step is accepted.
        with mock.patch.object(look, "SSHD_ARGVS", look.SSHD_ARGVS | {wide}):
            look.assert_read_only(look.Run(wide))
        # Green: the real guard refuses it.
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Run(wide))

    def test_red_then_green_a_formatter_that_prints_the_raw_line_is_stopped_by_the_schema(
        self,
    ) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for line in results[0].lines:
                out.put("kexalgorithms", line)
                out.put("kexalgorithms", line.partition(" ")[2])
                out.put("kex_count", line)

        with mock.patch.dict(look.FORMATTERS, {"ssh-effective": leaky}):
            text = look.run_check("ssh-effective", self.runner(SSHD_T_OUT))
        for plant in PLANTS:
            self.assertNotIn(plant, text)
        self.assertIn("fields_rejected", text)

    def test_red_then_green_an_unknown_name_has_two_guards_the_list_and_the_schema(self) -> None:
        # Red: the formatter's list widened to the planted name hands the name to the schema, which
        # refuses the whole field (the second guard) and counts it.
        with mock.patch.object(look, "KEX_NAMES", (*look.KEX_NAMES, f"{TENANT}-sha256")):
            red = look.run_check("ssh-effective", self.runner(SSHD_T_OUT))
        self.assertNotIn(TENANT, red)
        self.assertNotIn("kexalgorithms:", red)
        self.assertIn("fields_rejected: 1", red)
        # Green: with the real list the name is `other` and the field is printed.
        green = look.run_check("ssh-effective", self.runner(SSHD_T_OUT))
        self.assertNotIn(TENANT, green)
        self.assertIn(",other\n", green)

    def test_the_known_names_include_everything_the_role_pins(self) -> None:
        pinned = yaml.safe_load((ROOT / "ansible/roles/host_baseline/vars/main.yml").read_text())[
            "host_baseline_kex_algorithms"
        ]
        self.assertEqual(set(pinned) - set(look.KEX_NAMES), set())
        self.assertEqual(pinned[: len(look.KEX_HYBRIDS)], list(look.KEX_HYBRIDS))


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
        self.assertEqual(len(look.EXPORT_DIGEST_FIELDS), 51)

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

    COMMIT_ID = "36862c8e7df6b824650b5b3e9a496fbc580fe5d2"

    def test_the_commit_is_printed_as_its_id_when_the_file_holds_one(self) -> None:
        commit_id = self.COMMIT_ID

        class Holds(HostileFiles):
            def commit(self, path: str) -> look.Raw:
                return look.Raw(0, (f"{commit_id}\n",))

        text = look.run_check("files-sha256", hostile_runner, Holds())
        got = dict(allowed_lines("files-sha256", text))
        self.assertEqual(got["export_bundler_source_commit"], self.COMMIT_ID)

    def test_a_commit_file_that_is_not_an_id_is_a_word_and_its_text_is_not_printed(self) -> None:
        class Junk(HostileFiles):
            def commit(self, path: str) -> look.Raw:
                return look.Raw(0, ("token=abc123 " + "x" * 40,))

        text = look.run_check("files-sha256", hostile_runner, Junk())
        got = dict(allowed_lines("files-sha256", text))
        self.assertEqual(got["export_bundler_source_commit"], "malformed")
        self.assertNotIn("token=abc123", text)

    def test_an_absent_commit_file_is_the_word_absent(self) -> None:
        class Absent(HostileFiles):
            def commit(self, path: str) -> look.Raw:
                return look.Raw(1)

        text = look.run_check("files-sha256", hostile_runner, Absent())
        got = dict(allowed_lines("files-sha256", text))
        self.assertEqual(got["export_bundler_source_commit"], "absent")

    def test_the_real_commit_reader_gives_the_id_a_plain_file_holds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release-id.txt"
            path.write_text(f"{self.COMMIT_ID}\n", encoding="ascii")
            raw = look.Files().commit(str(path))
            self.assertEqual(look._commit(raw), self.COMMIT_ID)
            missing = look.Files().commit(str(Path(tmp) / "missing"))
            self.assertEqual(look._commit(missing), "absent")
            link = Path(tmp) / "link"
            link.symlink_to(path)
            self.assertEqual(look._commit(look.Files().commit(str(link))), "malformed")

    def test_the_commit_step_reads_only_the_role_commit_file(self) -> None:
        look.assert_read_only(look.Commit(look.EXPORT_COMMIT_PATH))
        for path in (
            "/root/export-bundler/package.json",
            "/root/export-bundler/dist/operatorToken.js",
            "/root/export-bundler-state/COMMIT",
            "/etc/passwd",
        ):
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Commit(path))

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
    "trial-broker-listen": ("broker_listen_gateway", "broker_listen_loopback"),
    "controller-pass": (
        "tenant_ids_controller_status",
        "database_status",
        "database_migrations_applied",
        "database_migrations_last_applied",
        "database_approval_table",
        "database_controller_role",
        "database_controller_login",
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
        "run_state_status",
        "run_state_lines",
        "run_state_lines_refused",
        "run_state_approvals",
        "run_state_approvals_run_complete",
        "run_state_approvals_run_halted",
        "run_state_first_record",
        "run_state_last_record",
        "run_state_1_final",
        "run_state_1_tenant",
        "run_state_1_steps_complete",
        "run_state_1_steps_not_applicable",
        "run_state_1_steps_failed",
        "run_state_1_attempts_failed",
        "run_state_1_digest_mismatches",
        "run_state_1_run_complete_records",
        "run_state_1_last_failure",
        "run_state_1_last_record",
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
    "image-digests": ("image_1_revision", "image_2_revision", "demo_edge_image"),
    "etc-branchleft": (
        "tenant_scrape_up_db_t1",
        "tenant_scrape_up_app_t1",
        "tenant_scrape_up_edge_t",
        "tenant_scrape_public_status",
        "tenant_scrape_public_key",
        "run_branchleft_state",
        "run_branchleft_files",
        "run_branchleft_root_only",
        "run_branchleft_files_not_private",
        "journey_dir_state",
        "journey_dir_files",
        "journey_dir_root_only",
        "journey_dir_files_not_private",
        "signin_settings_status",
        "signin_settings_prospect_org",
        "signin_settings_prospect_client",
        "signin_settings_tenants",
        "signin_run_status",
        "signin_run_outcome",
        "signin_run_exit",
        "signin_run_kind_organisation",
        "signin_run_kind_project",
        "signin_run_kind_role",
        "signin_run_kind_application",
        "signin_run_kind_grant",
        "signin_run_kind_smtp",
        "signin_run_kind_user",
        "signin_run_kind_text",
        "signin_run_kind_policy",
        "signin_run_kind_restriction",
        "signin_run_kind_other",
        "signin_check_status",
        "signin_check_exit",
        "signin_check_application",
        "signin_check_other",
        "counter_volume_state",
        "counter_volume_owner_uid",
        "counter_volume_owner_gid",
        "counter_file_kind",
        "counter_file_mode",
        "counter_file_owner_uid",
        "run_branchleft_dir_mode",
        "state_root_state",
        "state_root_owner_uid",
        "sudoers_edge_entry_state",
        "sudoers_edge_entry_mode",
        "sudoers_edge_entry_owner_uid",
        "sudoers_ansible_ci_state",
        "sudoers_ansible_ci_mode",
        "sudoers_ansible_ci_owner_uid",
        "sudoers_ansible_look_state",
        "sudoers_ansible_look_mode",
        "sudoers_ansible_look_owner_uid",
        "sudoers_branchleft_slot_state",
        "sudoers_branchleft_slot_mode",
        "sudoers_branchleft_slot_owner_uid",
        "pull_trigger_config_state",
        "pull_trigger_config_mode",
        "pull_trigger_config_owner_uid",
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


# Every unit a role installs (a unit file under a role's files/ or templates/, never a molecule
# scenario's) must be on the closed list `look.UNITS`, so a failed one is named and not `other`.
# A role that adds a unit and forgets the list turns this test red. A unit whose installed name
# differs from its file's name is aliased here.
ROLE_UNIT_INSTALLED_AS = {
    # node_exporter's unit file is named for the package; the role's `node_exporter_unit_path`
    # installs it as node_exporter.service.
    "node-exporter.service": "node_exporter.service",
    # The export bundler's sweep templates are installed as branchleft-export-sweep.*.
    "export-sweep.service": "branchleft-export-sweep.service",
    "export-sweep.timer": "branchleft-export-sweep.timer",
    # The gauge-only unit is installed under the content-safety unit name (safety_service_unit).
    "content-safety-gauge.service": "content-safety.service",
}


def _role_unit_names() -> set[str]:
    roles = ROOT / "ansible" / "roles"
    names: set[str] = set()
    for path in roles.rglob("*"):
        parts = set(path.relative_to(roles).parts)
        if not path.is_file() or "molecule" in parts or not parts & {"files", "templates"}:
            continue
        name = path.name.removesuffix(".j2")
        if re.fullmatch(r"[a-z][a-z0-9-]*\.(service|timer|path)", name):
            names.add(name)
    return names


class RoleUnitTests(unittest.TestCase):
    def test_every_unit_a_role_installs_is_on_the_closed_list(self) -> None:
        roles = _role_unit_names()
        self.assertGreater(len(roles), 60, "the scan must find the roles' unit files")
        for unit in sorted(roles):
            installed = ROLE_UNIT_INSTALLED_AS.get(unit, unit)
            self.assertIn(installed, look.UNITS, f"{unit} is installed by a role, not on UNITS")


def _units_text(failed_lines: str) -> str:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if argv[0] == look.SYSTEMCTL and tuple(argv[1:2]) == ("list-units",):
            return 0, failed_lines
        return hostile_runner(argv, timeout)

    return _look("units", runner=runner)


class FailedUnitNameTests(unittest.TestCase):
    def test_a_failed_unit_on_the_list_is_named(self) -> None:
        text = _units_text(f"● docker.service loaded failed failed Docker {SECRET_PATH}\n")
        got = dict(allowed_lines("units", text))
        self.assertEqual(got["failed_units"], "1")
        self.assertEqual(got["failed_unit_1"], "docker.service")
        self.assertNotIn(SECRET_PATH, text, "the description of a unit is never printed")

    def test_a_unit_off_the_list_is_other_and_its_name_is_never_printed(self) -> None:
        name = "branchleft-tenant-zz9.service"
        text = _units_text(f"● {name} loaded failed failed {SECRET_PATH}\n")
        got = dict(allowed_lines("units", text))
        self.assertEqual(got["failed_units"], "1")
        self.assertEqual(got["failed_unit_1"], "other")
        self.assertNotIn(name, text)
        self.assertNotIn("zz9", text)

    def test_no_failed_unit_prints_no_name_and_a_count_of_zero(self) -> None:
        got = dict(allowed_lines("units", _units_text("")))
        self.assertEqual(got["failed_units"], "0")
        self.assertEqual([key for key in got if key.startswith("failed_unit_")], [])


def _failed_block(name: str, file: str, **changed: str) -> str:
    props = {
        "Id": name,
        "ActiveState": "failed",
        "FragmentPath": file,
        "Result": "exit-code",
        "ExecMainStatus": "7",
        "StateChangeTimestamp": "Tue 2026-12-22 03:04:05 UTC",
        **changed,
    }
    return "".join(f"{key}={value}\n" for key, value in props.items())


def _failed_got(*blocks: str) -> tuple[dict[str, str], str]:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if tuple(argv) == look.FAILED_UNITS_ARGV:
            return 0, "\n".join(blocks)
        return hostile_runner(argv, timeout)

    text = _look("units", runner=runner)
    return dict(allowed_lines("units", text)), text


class FailedUnitDetailTests(unittest.TestCase):
    """Each failed unit gets a word, a time, a result and an exit code; never a site's name."""

    def test_a_packaged_unit_is_named_with_when_and_its_exit_code(self) -> None:
        got, _ = _failed_got(
            _failed_block("apt-daily.service", "/usr/lib/systemd/system/apt-daily.service")
        )
        self.assertEqual(got["failed_1_unit"], "apt-daily.service")
        self.assertEqual(got["failed_1_since"], "2026-12-22T03:04:05Z")
        self.assertEqual(got["failed_1_result"], "exit-code")
        self.assertEqual(got["failed_1_exit_status"], "7")

    def test_an_instance_is_named_by_its_template_and_what_it_stands_for_never_shows(self) -> None:
        for template in (
            "/etc/systemd/system/branchleft-compose@.service",
            "/usr/lib/systemd/system/getty@.service",
        ):
            with self.subTest(template=template):
                base = template.rpartition("/")[2]
                got, text = _failed_got(_failed_block(base.replace("@", "@zz9-news"), template))
                self.assertEqual(got["failed_1_unit"], base)
                self.assertNotIn("zz9", text)

    def test_every_unit_on_the_closed_list_is_named_in_full(self) -> None:
        # Two of them are instances: their names are on the list, so they are safe to print.
        self.assertIn("branchleft-compose@demo-tenant.service", look.UNITS)
        got, _ = _failed_got(*(_failed_block(unit, "") for unit in look.UNITS))
        self.assertEqual(
            [got.get(f"failed_{n}_unit") for n in range(1, len(look.UNITS) + 1)], list(look.UNITS)
        )
        self.assertNotIn("fields_rejected", got)

    def test_an_unlisted_file_of_our_own_shows_only_a_word(self) -> None:
        for file, word in (
            ("/etc/systemd/system/zz9-news.service", "own-unlisted"),
            ("/run/systemd/transient/zz9-news.service", "no-packaged-file"),
            ("", "no-packaged-file"),
            ("/usr/lib/systemd/system/foo@zz9-news.service", "no-packaged-file"),
            ("/usr/lib/systemd/system/zz9/../x\\x2dnews.service", "no-packaged-file"),
        ):
            with self.subTest(file=file):
                got, text = _failed_got(_failed_block("zz9-news.service", file))
                self.assertEqual(got["failed_1_unit"], word)
                self.assertNotIn("zz9", text)

    def test_only_failed_units_count_and_a_missing_property_is_none(self) -> None:
        # A systemd that ignored the state filter would list every unit.
        file = "/usr/lib/systemd/system/logrotate.timer"
        got, _ = _failed_got(
            _failed_block(
                "ssh.service", "/usr/lib/systemd/system/ssh.service", ActiveState="active"
            ),
            _failed_block("logrotate.timer", file, ExecMainStatus="", StateChangeTimestamp=""),
        )
        self.assertEqual(got["failed_1_unit"], "logrotate.timer")
        self.assertEqual(got["failed_1_since"], "none")
        self.assertEqual(got["failed_1_exit_status"], "none")
        self.assertNotIn("failed_2_unit", got)

    def test_the_pattern_is_allowed_in_that_one_command_only(self) -> None:
        look._assert_command(look.FAILED_UNITS_ARGV)
        for bad in (
            (look.SYSTEMCTL, "show", "--no-pager", "*"),
            (*look.FAILED_UNITS_ARGV, "docker.service"),
            (*look.FAILED_UNITS_ARGV[:5], "--property=Environment", "*"),
        ):
            with self.subTest(bad=bad), self.assertRaises(look.NotReadOnly):
                look._assert_command(bad)

    def test_every_template_unit_a_role_installs_is_named_by_its_file(self) -> None:
        roles = ROOT / "ansible" / "roles"
        found = {
            path.name.removesuffix(".j2")
            for path in roles.rglob("*@.service*")
            if set(path.relative_to(roles).parts) & {"files", "templates"}
        }
        self.assertGreaterEqual(len(found), 2, "the scan must find the roles' template units")
        self.assertEqual(found - set(look.OWN_UNIT_TEMPLATES), set())


def _show_runner(finish: str) -> look.Runner:
    """Answers `systemctl show` of a unit with its finish time as given, the rest as hostile."""

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if argv[0] == look.SYSTEMCTL and look.SHOW_PROPERTY_FLAG in argv:
            return 0, SHOW_OUT + f"ExecMainExitTimestamp={finish}\n"
        return hostile_runner(argv, timeout)

    return runner


def _timers_runner(timers: str) -> look.Runner:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if argv[0] == look.SYSTEMCTL and tuple(argv[1:2]) == ("list-timers",):
            return 0, timers
        return hostile_runner(argv, timeout)

    return runner


class DbDumpRunTests(unittest.TestCase):
    def test_a_unit_prints_when_its_last_run_finished(self) -> None:
        got = _fields("unit-status", runner=_show_runner("Wed 2026-12-02 10:20:00 UTC"))
        self.assertEqual(got["unit_branchleft_db_dump_service_finished"], "2026-12-02T10:20:00Z")

    def test_a_unit_with_no_finish_time_prints_none(self) -> None:
        got = _fields("unit-status", runner=_show_runner("n/a"))
        self.assertEqual(got["unit_branchleft_db_dump_service_finished"], "none")

    def test_a_timers_next_run_is_printed_in_utc(self) -> None:
        timers = (
            "Sun 2026-12-20 03:00:00 UTC 5h left Sat 2026-12-19 03:00:00 UTC 19h ago "
            "branchleft-db-dump.timer branchleft-db-dump.service\n"
        )
        got = _fields("units", runner=_timers_runner(timers))
        self.assertEqual(got["unit_branchleft_db_dump_timer_next"], "2026-12-20T03:00:00Z")

    def test_a_timer_not_listed_or_with_no_next_run_prints_none(self) -> None:
        timers = "n/a n/a n/a n/a branchleft-db-dump.timer branchleft-db-dump.service\n"
        got = _fields("units", runner=_timers_runner(timers))
        self.assertEqual(got["unit_branchleft_db_dump_timer_next"], "none")
        got = _fields("units", runner=_timers_runner(""))
        self.assertEqual(got["unit_branchleft_db_dump_timer_next"], "none")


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

    def test_the_backup_pull_warm_up_and_stage_units_are_in_the_unit_checks(self) -> None:
        for unit in (
            "branchleft-binlog-pull.service",
            "branchleft-binlog-pull.timer",
            "branchleft-control-plane-backup.service",
            "branchleft-control-plane-backup.timer",
            "branchleft-control-plane-backup-failed.service",
            "branchleft-backup-worker.service",
            "branchleft-backup-worker.timer",
            "warmup-controller.service",
            "warmup-controller.timer",
        ):
            self.assertIn(unit, look.UNITS)
            self.assertRegex(unit, look.UNIT_NAME)

    def test_the_demo_tenant_slot_unit_is_read_for_its_three_states(self) -> None:
        unit = "branchleft-compose@demo-tenant.service"
        self.assertIn(unit, look.UNITS)
        self.assertRegex(unit, look.UNIT_NAME)
        got = _fields("unit-status")
        slug = look._slug(unit)
        self.assertEqual(got[f"unit_{slug}_load"], "loaded")
        self.assertEqual(got[f"unit_{slug}_active"], "active")
        self.assertEqual(got[f"unit_{slug}_sub"], "running")

    def test_a_host_without_the_demo_tenant_unit_reads_not_found_and_inactive(self) -> None:
        unit = "branchleft-compose@demo-tenant.service"
        absent = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\n"

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if argv[-1] == unit and look.SYSTEMCTL in argv and "show" in argv:
                return 0, absent
            return hostile_runner(argv, timeout)

        got = _fields("unit-status", runner=runner)
        slug = look._slug(unit)
        self.assertEqual(got[f"unit_{slug}_load"], "not-found")
        self.assertEqual(got[f"unit_{slug}_active"], "inactive")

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

    def test_the_journey_directory_shows_the_two_files_and_that_each_is_private_to_root(
        self,
    ) -> None:
        got = _fields("etc-branchleft")
        self.assertEqual(got["journey_dir_state"], "present")
        self.assertEqual(got["journey_dir_files"], "2")
        self.assertEqual(got["journey_dir_root_only"], "true")
        self.assertEqual(got["journey_dir_files_not_private"], "0")
        self.assertIn("/var/lib/branchleft/control-plane/journey", look.LIST_DIRECTORIES)

    def test_a_journey_file_open_to_others_is_counted_not_private(self) -> None:
        class Open(HostileFiles):
            def names(self, directory: str) -> look.Raw:
                if directory.endswith("journey"):
                    return look.Raw(0, ("file 0400 0 0", "file 0644 1000 1000"))
                return super().names(directory)

        got = _fields("etc-branchleft", Open())
        self.assertEqual(got["journey_dir_files"], "2")
        self.assertEqual(got["journey_dir_root_only"], "false")
        self.assertEqual(got["journey_dir_files_not_private"], "1")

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
                return look.Raw(0, (OWNER_LINES[0], "absent none none none none", *OWNER_LINES[2:]))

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
        "warmup-ledger": ("/var/lib/branchleft/warmup-controller/ledger.jsonl",),
        "tenant-ids": (
            "/etc/branchleft/provisioning-controller/register.json",
            "/etc/branchleft/control-plane/provisioning/demos/demos.json",
            "/var/lib/branchleft/control-plane/provisioning/state.json",
        ),
        "run-state": ("/var/lib/branchleft/provisioning-controller/run-state.jsonl",),
        "controller-config": ("/etc/branchleft/provisioning-controller/config.json",),
        "demo-edge": ("/var/lib/branchleft/demo-candidates/Caddyfile",),
        "resolver": ("/etc/resolv.conf",),
        "routes": ("/proc/net/route", "/proc/net/ipv6_route"),
        "owners": (
            "/var/lib/docker/volumes/website_contact-metrics/_data",
            "/var/lib/docker/volumes/website_contact-metrics/_data/contact-send-failures.count",
            "/run/branchleft",
            "/var/lib/branchleft",
            "/etc/sudoers.d/edge-entry",
            "/etc/sudoers.d/ansible-ci",
            "/etc/sudoers.d/ansible-look",
            "/etc/sudoers.d/branchleft-slot",
            "/etc/pull-trigger/config.json",
        ),
        "jump-keys": ("/etc/ssh/authorized_keys.d/branchleft-jump",),
        "backup-status": (
            "/var/lib/branchleft/backup-worker-exporter/control_plane_backup.prom",
            "/var/lib/branchleft/backup-worker-exporter/control_plane_backup_failed.prom",
        ),
        "resources": ("/proc/meminfo", "/", "/var/backups", "/var/lib/docker"),
        "mail-collector-state": ("/etc/branchleft/mail-collector/state",),
        "mail-collector-last-drain": ("/var/lib/branchleft/mail-collector/last-drain.json",),
        "status-uptime": ("/var/lib/branchleft/status-uptime/report.json",),
        "signin-settings": ("/etc/branchleft/control-plane/identity-outputs.json",),
        "identity-outcome": ("/var/lib/branchleft/control-plane/identity-outcome.json",),
        "identity-check": ("/var/lib/branchleft/control-plane/identity-check.json",),
        "host-age-public": ("/etc/branchleft/host-age.pub",),
        "host-age-sealed": ("/etc/branchleft/sealed-status",),
        "approval-signing-public": ("/etc/branchleft/approval-signing.pub",),
        "broker-request-public": ("/etc/branchleft/broker-request-key.pub",),
        "database-login-verifier": ("/etc/branchleft/database-logins/tenants-db-dump/verifier",),
        "database-ca-certificate": ("/var/lib/docker/volumes/dbt1_mysql-data/_data/ca.pem",),
        "tenant-scrape-public": ("/etc/branchleft/tenant-scrape/tunnel-public-key",),
        "edge-live-colours": ("/etc/branchleft/edge-tenants/live-colours.txt",),
        "edge-entry-key": ("/home/edge-entry/.ssh/authorized_keys",),
    }

    def test_the_files_the_program_may_read_are_exactly_these(self) -> None:
        self.assertEqual(dict(look.FACT_FILES), self.EXPECTED)
        for name, paths in look.FACT_FILES.items():
            for path in paths:
                with self.subTest(path):
                    look.assert_fact_path(path, name)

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
            mock.patch.object(look, "assert_fact_path", lambda candidate, name="": None),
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

    def test_the_jump_key_file_is_the_one_exemption_from_the_secret_rule_by_name_and_path(
        self,
    ) -> None:
        path = look.JUMP_KEY_FILE
        self.assertEqual(
            look.FACT_PATH_EXEMPTIONS,
            {
                "jump-keys": path,
                "database-ca-certificate": look.DATABASE_CA_FILE,
                "edge-entry-key": look.EDGE_ENTRY_KEY_FILE,
            },
        )
        self.assertTrue(look.SECRET_FILE_NAME.search(path), "the rule still matches the path")
        look.assert_fact_path(path, "jump-keys")
        # The same path under any other name, or none, is refused.
        for name in ("", "resolver", "owners", "tenant-ids", "jump-key", "JUMP-KEYS"):
            with self.subTest(name), self.assertRaises(look.NotReadOnly):
                look.assert_fact_path(path, name)
        # Under its own name, every other path stays refused: a neighbour, a prefix, a longer name,
        # another key file, a walk, a double slash, a trailing slash, a link-like spelling.
        for other in (
            "/etc/ssh/authorized_keys.d/other",
            "/etc/ssh/authorized_keys.d/branchleft-jump2",
            "/etc/ssh/authorized_keys.d/branchleft-jump-spool",
            "/etc/ssh/authorized_keys.d",
            "/etc/ssh/authorized_keys",
            "/root/.ssh/authorized_keys",
            "/etc/ssh/authorized_keys.d/../ssh_host_ed25519_key",
            "/etc/ssh/authorized_keys.d//branchleft-jump",
            "/etc/ssh/authorized_keys.d/branchleft-jump/",
            "/etc/ssh/./authorized_keys.d/branchleft-jump",
            "etc/ssh/authorized_keys.d/branchleft-jump",
        ):
            with self.subTest(other), self.assertRaises(look.NotReadOnly):
                look.assert_fact_path(other, "jump-keys")

    def test_red_then_green_the_jump_key_exemption_does_not_let_another_path_be_read(self) -> None:
        other = "/etc/ssh/authorized_keys.d/branchleft-jump-spool"
        poisoned = {**look.FACT_FILES, "jump-keys": (other,)}

        class Files(look.Files):
            def __init__(self) -> None:
                self.read: list[str] = []

            def fact(self, name: str) -> look.Raw:
                self.read += list(poisoned[name])
                return look.Raw(0, ("ok", ""))

        step = {"journal-ssh-keys": (look.Fact("jump-keys"),)}
        red = Files()
        # Red: an exemption that is by name alone lets the table name another path in the folder.
        with (
            mock.patch.object(look, "FACT_FILES", poisoned),
            mock.patch.object(look, "CHECKS", step),
            mock.patch.object(look, "FACT_PATH_EXEMPTIONS", {"jump-keys": other}),
        ):
            look.run_check("journal-ssh-keys", Recorder(), red)
        self.assertEqual(red.read, [other], "red: the exemption was widened and the file is read")
        # Green: with the real exemption the same table is refused and nothing is read.
        green = Files()
        with (
            mock.patch.object(look, "FACT_FILES", poisoned),
            mock.patch.object(look, "CHECKS", step),
            self.assertRaises(look.NotReadOnly),
        ):
            look.run_check("journal-ssh-keys", Recorder(), green)
        self.assertEqual(green.read, [], "green: the other path was never read")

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
                counts = {
                    "tenant-ids": 6,
                    "run-state": 2,
                    "controller-config": 2,
                    "demo-edge": 2,
                    "routes": 4,
                    "resolver": 2,
                    "owners": 9,
                    "signin-settings": 2,
                    "identity-outcome": 2,
                    "identity-check": 2,
                    "tenant-scrape-public": 2,
                }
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
    STACK_NAMES["zitadel"]: f"ghcr.io/zitadel/zitadel:v4.23.2@{ZITADEL_DIGEST}",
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
        self.assertNotIn("registry.example", text)

    def test_each_container_prints_its_reference_as_name_tag_and_digest(self) -> None:
        got, _ = self.look_at(list(STACK_NAMES.values()))
        self.assertEqual(
            got["portal_stack_portal_image"], f"ghcr.io/branchleft/portal-apps@{STACK_PIN}"
        )
        self.assertEqual(
            got["portal_stack_zitadel_image"],
            f"ghcr.io/zitadel/zitadel:v4.23.2@{ZITADEL_DIGEST}",
        )

    def test_a_tenant_registry_reference_is_other_and_its_name_never_prints(self) -> None:
        refs = {**STACK_REFS, STACK_NAMES["console"]: f"registry.example/{TENANT}/x@{STACK_PIN}"}
        got, text = self.look_at(list(STACK_NAMES.values()), refs)
        self.assertEqual(got["portal_stack_console_image"], "other")
        self.assertEqual(got["portal_stack_console_digest"], STACK_PIN)
        self.assertNotIn(TENANT, text)
        self.assertNotIn("registry.example", text)

    def test_a_stopped_container_or_a_tagless_reference_is_none_or_digest_only(self) -> None:
        refs = {**STACK_REFS, STACK_NAMES["portal"]: f"ghcr.io/branchleft/portal-apps@{STACK_PIN}"}
        got, _ = self.look_at([STACK_NAMES["portal"]], refs)
        self.assertEqual(
            got["portal_stack_portal_image"], f"ghcr.io/branchleft/portal-apps@{STACK_PIN}"
        )
        self.assertEqual(got["portal_stack_console_image"], "none")

    def test_a_reference_with_no_digest_prints_other_never_the_text(self) -> None:
        refs = {**STACK_REFS, STACK_NAMES["portal"]: "ghcr.io/branchleft/portal-apps:latest"}
        got, text = self.look_at(list(STACK_NAMES.values()), refs)
        self.assertEqual(got["portal_stack_portal_image"], "other")
        self.assertNotIn("latest", text)

    def test_the_closed_list_is_the_only_repositories_a_line_may_name(self) -> None:
        self.assertEqual(
            set(look.PORTAL_IMAGE_REPOSITORIES),
            {"ghcr.io/branchleft/portal-apps", "ghcr.io/zitadel/zitadel"},
        )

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

    def test_the_router_unit_is_a_digest_path_and_the_sudoers_grant_is_refused(self) -> None:
        look.assert_digest_path("/etc/systemd/system/branchleft-health-router@.service")
        with self.assertRaises(look.NotReadOnly):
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

    def _export_root(self, root: Path) -> tuple[Path, Path]:
        out = root / "out"
        out.mkdir()
        volumes = root / "volumes"
        return out, volumes

    def _manifest(self, out: Path, name: str, body: str, mtime: float) -> Path:
        path = out / name
        path.write_text(body)
        os.utime(path, (mtime, mtime))
        return path

    def test_the_newest_export_manifest_gives_its_counts_and_the_served_tree(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            out, volumes = self._export_root(Path(root))
            old = '{"tenantId": "demo-1", "mediaFiles": {"treeFileCount": 9, "carried": 9}}'
            self._manifest(out, "a.manifest.json", old, 1.0)
            self._manifest(
                out,
                "b.manifest.json",
                _manifest_body("demo-2", tree=2, carried=2),
                2.0,
            )
            data = volumes / "ghost-demo-2-content" / "_data"
            for rel in ("images/a.jpg", "images/size/a-600.jpg", "media/m.mp4"):
                (data / rel).parent.mkdir(parents=True, exist_ok=True)
                (data / rel).write_bytes(b"x")
            with (
                mock.patch.object(look, "EXPORT_OUT_DIR", out),
                mock.patch.object(look, "DOCKER_VOLUME_ROOT", volumes),
            ):
                fields = _fields("demo-export-manifest", files=look.Files())
        values = dict(fields)
        self.assertEqual(values["export_manifest_status"], "ok")
        self.assertEqual(values["export_manifest_tree_files"], "2")
        self.assertEqual(values["export_manifest_carried"], "2")
        self.assertEqual(values["export_manifest_served_files"], "2")
        self.assertEqual(values["export_manifest_agree"], "yes")
        self.assertNotIn("demo-2", dict(fields).values())

    def _served_export(self, root: Path, body: str, files: tuple[str, ...]) -> dict[str, str]:
        out, volumes = self._export_root(root)
        self._manifest(out, "d.manifest.json", body, 1.0)
        data = volumes / "ghost-demo-2-content" / "_data"
        for rel in files:
            (data / rel).parent.mkdir(parents=True, exist_ok=True)
            (data / rel).write_bytes(b"x")
        with (
            mock.patch.object(look, "EXPORT_OUT_DIR", out),
            mock.patch.object(look, "DOCKER_VOLUME_ROOT", volumes),
        ):
            return dict(_fields("demo-export-manifest", files=look.Files()))

    def test_a_carried_count_one_short_of_the_tree_fails_the_check(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            values = self._served_export(
                Path(root),
                _manifest_body("demo-2", tree=2, carried=1),
                ("images/a.jpg", "images/b.jpg"),
            )
        self.assertEqual(values["export_manifest_status"], "ok")
        self.assertEqual(values["export_manifest_served_files"], "2")
        self.assertEqual(values["export_manifest_carried_agree"], "no")
        self.assertEqual(values["export_manifest_agree"], "no")

    def test_a_file_deliberately_left_out_is_not_a_shortfall(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            values = self._served_export(
                Path(root),
                _manifest_body("demo-2", tree=3, carried=2, unreferenced=1),
                ("images/a.jpg", "images/b.jpg", "media/m.mp4"),
            )
        self.assertEqual(values["export_manifest_left_out"], "1")
        self.assertEqual(values["export_manifest_carried_agree"], "yes")
        self.assertEqual(values["export_manifest_agree"], "yes")

    def test_a_manifest_without_the_left_out_counts_says_so(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            values = self._served_export(
                Path(root),
                '{"tenantId": "demo-2", "mediaFiles": {"treeFileCount": 2, "carried": 2}}',
                ("images/a.jpg", "images/b.jpg"),
            )
        self.assertEqual(values["export_manifest_status"], "no-breakdown")
        self.assertNotIn("export_manifest_agree", values)

    def test_a_manifest_link_or_an_oversized_one_is_refused_and_nothing_is_read(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            out, volumes = self._export_root(Path(root))
            target = Path(root) / "elsewhere.json"
            target.write_text(
                '{"tenantId": "demo-1", "mediaFiles": {"treeFileCount": 1, "carried": 1}}'
            )
            (out / "x.manifest.json").symlink_to(target)
            with (
                mock.patch.object(look, "EXPORT_OUT_DIR", out),
                mock.patch.object(look, "DOCKER_VOLUME_ROOT", volumes),
            ):
                self.assertEqual(look.Files().export_manifest().code, 3)
                (out / "x.manifest.json").unlink()
                self._manifest(out, "y.manifest.json", "x" * (look.EXPORT_MANIFEST_LIMIT + 1), 1.0)
                self.assertEqual(look.Files().export_manifest().code, 4)

    def test_no_export_yet_and_no_media_section_are_words_not_counts(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            out, volumes = self._export_root(Path(root))
            with (
                mock.patch.object(look, "EXPORT_OUT_DIR", out),
                mock.patch.object(look, "DOCKER_VOLUME_ROOT", volumes),
            ):
                first = dict(_fields("demo-export-manifest", files=look.Files()))
                self.assertEqual(first["export_manifest_status"], "absent")
                self._manifest(out, "c.manifest.json", '{"tenantId": "demo-3"}', 1.0)
                values = dict(_fields("demo-export-manifest", files=look.Files()))
        self.assertEqual(values["export_manifest_status"], "no-media")
        self.assertNotIn("export_manifest_tree_files", values)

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


COLLECTOR_UNIT = "branchleft-health-collect.service"
COLLECTOR_MESSAGES = (
    f"health: {TENANT}: recorded read",
    f"health: acme-{LOGIN}: left out: unknown-tenant",
    "health: run done: recorded=3 unknown=1 left_out=0 failed=0",
    f"health: {LOGIN}-site: recorded unknown: a colour was not read",
    "health: run done: recorded=4 unknown=0 left_out=2 failed=1",
)


def _collector_runner(messages: Sequence[str]) -> look.Runner:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        return 0, _journal_text("branchleft-health-collect", messages)

    return runner


RELAY_JOURNAL_MESSAGES = (
    "relay: 2 new approval(s) added, 0 already held",
    "relay: 1 departure(s) left out of the ledger",
    "relay: ledger up to date, 2 approval(s) held",
    "relay refused: E-ENTRY",
    "relay: 0 new approval(s) added, 1 already held",
    "relay: 3 approval(s) no longer listed removed from the ledger",
    "relay: 1 new approval(s) added, 5 already held",
    "relay: 2 approval(s) no longer listed removed from the ledger",
)
RELAY_REMOVAL_ONLY_MESSAGES = (
    "relay: 0 new approval(s) added, 2 already held",
    "relay: 4 approval(s) no longer listed removed from the ledger",
)
RELAY_NO_REMOVAL_MESSAGES = (
    "relay: 2 new approval(s) added, 0 already held",
    "relay: ledger up to date, 2 approval(s) held",
)


def _relay_runner(messages: Sequence[str]) -> look.Runner:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        return 0, _journal_text("provisioning-controller-relay", messages)

    return runner


class JournalRelayTests(unittest.TestCase):
    """journal-relay: the approvals relay's journal, counts only, by the allowed journalctl read."""

    def test_the_check_is_one_bounded_journal_read_of_the_relay_unit(self) -> None:
        self.assertEqual(
            look.CHECKS["journal-relay"],
            (look._journal_unit("provisioning-controller-relay.service", 200),),
        )

    def test_the_relay_runs_and_departures_are_counted(self) -> None:
        got = _fields("journal-relay", runner=_relay_runner(RELAY_JOURNAL_MESSAGES))
        # Two runs added (2 and 1 approvals; the 0 run counts nothing). Two runs removed (3 and 2).
        self.assertEqual(got["relay_runs_added"], "2")
        self.assertEqual(got["relay_approvals_added"], "3")
        self.assertEqual(got["relay_runs_removed"], "2")
        self.assertEqual(got["relay_approvals_removed"], "5")
        self.assertEqual(got["relay_runs_unchanged"], "1")
        self.assertEqual(got["relay_runs_refused"], "1")
        self.assertEqual(got["relay_runs_departures_left_out"], "1")
        self.assertEqual(got["relay_departures_left_out"], "1")

    def test_no_departure_line_counts_zero(self) -> None:
        got = _fields("journal-relay", runner=_relay_runner(RELAY_JOURNAL_MESSAGES[:1]))
        self.assertEqual(got["relay_runs_departures_left_out"], "0")
        self.assertEqual(got["relay_departures_left_out"], "0")

    def test_a_removal_only_run_is_counted_as_removed_and_nothing_else(self) -> None:
        got = _fields("journal-relay", runner=_relay_runner(RELAY_REMOVAL_ONLY_MESSAGES))
        self.assertEqual(got["relay_runs_removed"], "1")
        self.assertEqual(got["relay_approvals_removed"], "4")
        self.assertEqual(got["relay_runs_added"], "0")
        self.assertEqual(got["relay_runs_unchanged"], "0")

    def test_a_journal_with_no_removal_line_counts_both_removal_fields_zero(self) -> None:
        got = _fields("journal-relay", runner=_relay_runner(RELAY_NO_REMOVAL_MESSAGES))
        self.assertEqual(got["relay_runs_removed"], "0")
        self.assertEqual(got["relay_approvals_removed"], "0")

    def test_the_ledger_count_is_the_relay_figure_after_its_last_counted_run(self) -> None:
        # The last counted run added 1 to the 5 it found held: the ledger holds 6 after it.
        got = _fields("journal-relay", runner=_relay_runner(RELAY_JOURNAL_MESSAGES))
        self.assertEqual(got["relay_ledger_held_last"], "6")

    def test_a_removal_only_run_leaves_the_count_at_what_the_ledger_held_after_it(self) -> None:
        got = _fields("journal-relay", runner=_relay_runner(RELAY_REMOVAL_ONLY_MESSAGES))
        self.assertEqual(got["relay_ledger_held_last"], "2")

    def test_a_journal_with_no_counted_run_reports_none(self) -> None:
        got = _fields("journal-relay", runner=_relay_runner(("relay refused: E-ENTRY",)))
        self.assertEqual(got["relay_ledger_held_last"], "none")


class JournalHealthTests(unittest.TestCase):
    """journal-health: the collector's own journal, by the allowed `journalctl -u UNIT -n N`."""

    def test_the_check_is_one_bounded_journal_read_of_the_collectors_unit(self) -> None:
        self.assertEqual(look.CHECKS["journal-health"], (look._journal_unit(COLLECTOR_UNIT, 200),))
        argv = look.CHECKS["journal-health"][0].argv  # type: ignore[union-attr]
        self.assertEqual(argv[0], look.JOURNALCTL)
        self.assertEqual(argv[1:4], ("-u", COLLECTOR_UNIT, "-n"))
        self.assertLessEqual(int(argv[4]), look.JOURNAL_MAX_LINES)
        look.validate_table()

    def test_the_unit_and_its_timer_are_on_the_list_of_units_a_look_may_name(self) -> None:
        self.assertIn(COLLECTOR_UNIT, look.UNITS)
        self.assertIn("branchleft-health-collect.timer", look.UNITS)
        got = _fields("unit-status")
        self.assertIn("unit_branchleft_health_collect_timer_active", got)
        self.assertIn("unit_branchleft_health_collect_service_load", got)

    def test_without_the_unit_on_the_list_the_journal_read_is_refused(self) -> None:
        shorter = tuple(unit for unit in look.UNITS if unit != COLLECTOR_UNIT)
        with (
            mock.patch.object(look, "UNITS", shorter),
            self.assertRaises(look.NotReadOnly),
        ):
            look.assert_read_only(look._journal_unit(COLLECTOR_UNIT, 200))
        look.assert_read_only(look._journal_unit(COLLECTOR_UNIT, 200))

    def test_the_last_run_gives_its_time_and_four_counts(self) -> None:
        got = _fields("journal-health", runner=_collector_runner(COLLECTOR_MESSAGES))
        self.assertEqual(got["journal_health_runs"], "2")
        self.assertEqual(got["journal_health_last_run"], "2026-12-02T10:04:00Z")
        self.assertEqual(got["journal_health_last_recorded"], "4")
        self.assertEqual(got["journal_health_last_unknown"], "0")
        self.assertEqual(got["journal_health_last_left_out"], "2")
        self.assertEqual(got["journal_health_last_failed"], "1")
        self.assertEqual(got["journal_health_entries"], "5")

    def test_the_newest_versions_line_gives_its_counts_and_its_versions(self) -> None:
        messages = (
            *COLLECTOR_MESSAGES,
            "health: health_versions tenants=1 version_match_true=1 "
            "version_match_false=0 unrecognised=0 versions=6.50.0",
            "health: health_versions tenants=3 version_match_true=2 "
            "version_match_false=1 unrecognised=0 versions=6.54.0,6.55.0",
            "health: run done: recorded=3 unknown=0 left_out=0 failed=0",
        )  # fmt: skip
        got = _fields("journal-health", runner=_collector_runner(messages))
        self.assertEqual(got["journal_health_versions_tenants"], "3")
        self.assertEqual(got["journal_health_versions_match_true"], "2")
        self.assertEqual(got["journal_health_versions_match_false"], "1")
        self.assertEqual(got["journal_health_version_1"], "6.54.0")
        self.assertEqual(got["journal_health_version_2"], "6.55.0")
        self.assertNotIn("journal_health_version_3", got)
        self.assertEqual(got["journal_health_last_recorded"], "3")

    def test_a_run_with_no_versions_line_prints_no_version_fields(self) -> None:
        got = _fields("journal-health", runner=_collector_runner(COLLECTOR_MESSAGES))
        self.assertFalse([name for name in got if name.startswith("journal_health_version")])

    def test_a_label_that_is_not_a_version_shape_is_dropped_and_never_printed(self) -> None:
        messages = (
            "health: health_versions tenants=0 version_match_true=0 version_match_false=0 "
            "unrecognised=1 versions=demo-tenant",
        )
        text = look.run_check("journal-health", _collector_runner(messages))
        self.assertNotIn("demo-tenant", text)
        self.assertNotIn("journal_health_versions_tenants", text)

    def test_an_empty_version_list_prints_counts_and_no_version_name(self) -> None:
        messages = (
            "health: health_versions tenants=0 version_match_true=0 "
            "version_match_false=0 unrecognised=0 versions=",
        )
        got = _fields("journal-health", runner=_collector_runner(messages))
        self.assertEqual(got["journal_health_versions_tenants"], "0")
        self.assertFalse([name for name in got if name.startswith("journal_health_version_")])

    def test_a_versions_line_with_a_tenant_name_is_dropped_not_printed(self) -> None:
        messages = (
            "health: health_versions tenants=1 version_match_true=1 "
            "version_match_false=0 unrecognised=0 versions=6.55.0 acme-site",
        )
        text = look.run_check("journal-health", _collector_runner(messages))
        self.assertNotIn("acme", text)
        self.assertNotIn("journal_health_versions_tenants", text)

    def test_a_tenant_line_is_counted_and_its_name_never_printed(self) -> None:
        text = _look("journal-health", runner=_collector_runner(COLLECTOR_MESSAGES))
        got = dict(allowed_lines("journal-health", text))
        self.assertEqual(got["journal_health_tenants_recorded"], "2")
        for plant in (TENANT, LOGIN, "acme", "unknown-tenant", "healthy"):
            self.assertNotIn(plant, text)

    def test_the_collectors_real_tenant_lines_are_all_counted(self) -> None:
        # Lines copied from healthCollect.ts: `recorded read`, and `recorded unknown: <reason>`
        # (the reason was missed before, so the count fell short of the tenants recorded).
        real = (
            f"health: {TENANT}: recorded read",
            f"health: {LOGIN}-site: recorded unknown: a colour was not read",
            f"health: {LOGIN}-web: recorded unknown: not one colour serving",
            f"health: {LOGIN}-api: write failed",
        )
        text = _look("journal-health", runner=_collector_runner(real))
        got = dict(allowed_lines("journal-health", text))
        self.assertEqual(got["journal_health_tenants_recorded"], "3")
        self.assertNotIn(TENANT, text)
        self.assertNotIn("not one colour", text)

    def test_no_run_line_is_zero_runs_and_no_last_run_field(self) -> None:
        got = _fields("journal-health", runner=_collector_runner(("started", "stopped")))
        self.assertEqual(got["journal_health_runs"], "0")
        self.assertNotIn("journal_health_last_run", got)

    def test_an_idle_run_is_counted_as_idle_and_is_not_a_recorded_run(self) -> None:
        # The collector's only line of a run that found no tenant placed: it exits 0 and writes no
        # `run done` line, so the run used to be invisible to the look.
        line = "branchleft-health-collect: the portal places no tenant on a host: nothing to read"
        idle = (line,) * 3
        got = _fields("journal-health", runner=_collector_runner(idle))
        self.assertEqual(got["journal_health_idle_runs"], "3")
        self.assertEqual(got["journal_health_runs"], "0")
        self.assertRegex(
            got["journal_health_last_idle_run"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        )
        self.assertNotIn("journal_health_last_run", got)

    def test_an_idle_run_line_with_anything_more_is_not_counted(self) -> None:
        line = "branchleft-health-collect: the portal places no tenant on a host: nothing to read"
        odd = (
            f"{line} {TENANT}",
            "the portal places no tenant on a host: nothing to read",
        )
        got = _fields("journal-health", runner=_collector_runner(odd))
        self.assertEqual(got["journal_health_idle_runs"], "0")
        self.assertNotIn("journal_health_last_idle_run", got)
        self.assertNotIn(TENANT, look.run_check("journal-health", _collector_runner(odd)))

    def test_a_run_with_tenants_and_an_idle_run_are_counted_apart(self) -> None:
        mixed = (
            "health: run done: recorded=3 unknown=0 left_out=0 failed=0",
            "branchleft-health-collect: the portal places no tenant on a host: nothing to read",
        )
        got = _fields("journal-health", runner=_collector_runner(mixed))
        self.assertEqual(got["journal_health_runs"], "1")
        self.assertEqual(got["journal_health_idle_runs"], "1")
        self.assertEqual(got["journal_health_last_recorded"], "3")

    def test_a_run_line_that_is_not_exactly_the_collectors_is_not_a_run(self) -> None:
        odd = (
            f"health: run done: recorded={TENANT} unknown=0 left_out=0 failed=0",
            "health: run done: recorded=1 unknown=0 left_out=0 failed=0 extra",
            f"health: run done: recorded=1 unknown=0 left_out=0 failed=0 {SECRET_PATH}",
            "run done: recorded=999999999 unknown=0 left_out=0 failed=0",
        )
        got = _fields("journal-health", runner=_collector_runner(odd))
        self.assertEqual(got["journal_health_runs"], "0")

    def test_a_journal_that_fails_is_an_exit_code_and_no_run_field(self) -> None:
        got = _fields(
            "journal-health", runner=lambda argv, timeout: (1, f"No journal for {TENANT} {IP}\n")
        )
        self.assertEqual(got["journal_health_exit"], "1")
        self.assertEqual(got["journal_health_runs"], "0")
        self.assertNotIn("journal_health_last_run", got)

    def test_a_formatter_that_prints_a_line_is_stopped_by_the_schema(self) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for line in results[0].lines:
                out.put("journal_health_last_recorded", line)
                out.put("journal_health_last_run", line)
                out.put("journal_health_line", line)

        with mock.patch.dict(look.FORMATTERS, {"journal-health": leaky}):
            text = _look("journal-health", runner=_collector_runner(COLLECTOR_MESSAGES))
        for plant in (TENANT, LOGIN, "recorded healthy"):
            self.assertNotIn(plant, text)
        self.assertIn("fields_rejected", text)


def _key_fingerprint(line: str) -> str:
    """The OpenSSH SHA256 fingerprint of one `ssh-ed25519 AAAA...` public key line."""
    blob = base64.b64decode(line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


EDGET_VARS = ROOT / "ansible" / "owner_vars" / "edget.yml"
CONTROLLER_FP = "SHA256:Lm48k5iloLSnPjuaSFRxmNr/fmHTi59fVmWQ1sqlVoI"
CI_FP = "SHA256:MDIsZuEy3wpzqeeRSwksfA82kcNUyryjj0S6AjGr4gQ"
OTHER_FP = "SHA256:" + "A" * 43
EDGET_ADDRESS = "10.20.1.210"


def _accepted(user: str, source: str, fingerprint: str | None, method: str = "publickey") -> str:
    tail = f": ED25519 {fingerprint}" if fingerprint else ""
    return f"Accepted {method} for {user} from {source} port 40022 ssh2{tail}"


class _JumpKeyFiles(look.Files):
    """The jump key file's state word and text; nothing else is read."""

    def __init__(self, state: str = "absent", text: str = "") -> None:
        self.reply = look.Raw(0, (state, text))

    def fact(self, name: str) -> look.Raw:
        if name != "jump-keys":
            raise AssertionError(name)
        return self.reply


def _ssh_keys(*messages: str, code: int = 0) -> str:
    text = _journal_text("sshd", messages)
    return look.run_check("journal-ssh-keys", lambda argv, timeout: (code, text), _JumpKeyFiles())


def _jump_keys(text: str, state: str = "ok") -> dict[str, str]:
    """The fields of journal-ssh-keys for a journal with no login and this jump key file."""
    out = look.run_check(
        "journal-ssh-keys", lambda argv, timeout: (0, ""), _JumpKeyFiles(state, text)
    )
    return dict(allowed_lines("journal-ssh-keys", out))


def _ssh_key_rows(text: str) -> dict[str, dict[str, str]]:
    """The indexed `ssh_key_N_*` fields of an output, by N."""
    rows: dict[str, dict[str, str]] = {}
    for name, value in allowed_lines("journal-ssh-keys", text):
        found = re.fullmatch(r"ssh_key_(\d+)_(\w+)", name)
        if found:
            rows.setdefault(found[1], {})[found[2]] = value
    return rows


class JournalSshKeysTests(unittest.TestCase):
    """journal-ssh-keys: which key was accepted, from what kind of source, for which account.

    It is one bounded read of ssh.service's journal. It prints the key's SHA256 fingerprint (a hash
    of a public key), a label from a closed table of fingerprints, the source as a label from a
    closed table of addresses or else the kind of address, and the account only from a closed list.
    Never an address, and never an account name outside the list.
    """

    def test_the_check_is_one_bounded_read_of_the_ssh_units_accepted_logins_and_one_file(
        self,
    ) -> None:
        self.assertEqual(
            look.CHECKS["journal-ssh-keys"],
            (look._journal_accepted("ssh.service", 5000), look.Fact("jump-keys")),
        )
        argv = look.CHECKS["journal-ssh-keys"][0].argv  # type: ignore[union-attr]
        self.assertEqual(argv[0], look.JOURNALCTL)
        self.assertEqual(argv[1:4], ("-u", "ssh.service", "-n"))
        self.assertEqual(int(argv[4]), look.JOURNAL_WIDE_MAX_LINES)
        self.assertEqual(look.JOURNAL_WIDE_MAX_LINES, 5000)
        self.assertEqual(argv[5:], ("--no-pager", "-o", "short-iso", look.JOURNAL_ACCEPTED_GREP))
        self.assertNotIn("-f", argv)
        look.validate_table()

    def test_each_distinct_key_source_and_account_is_one_row_with_a_count(self) -> None:
        text = _ssh_keys(
            _accepted("tenant-entry", EDGET_ADDRESS, CONTROLLER_FP),
            _accepted("tenant-entry", EDGET_ADDRESS, CONTROLLER_FP),
            _accepted("tenantdb", EDGET_ADDRESS, CONTROLLER_FP),
            _accepted("ansible-ci", "10.0.0.5", CI_FP),
            _accepted(LOGIN, "8.8.8.8", OTHER_FP),
        )
        self.assertNotIn("8.8.8.8", text)
        self.assertEqual(
            _ssh_key_rows(text),
            {
                "1": {
                    "fingerprint": CONTROLLER_FP,
                    "label": "controller",
                    "source": "edget",
                    "user": "tenant-entry",
                    "count": "2",
                },
                "2": {
                    "fingerprint": CONTROLLER_FP,
                    "label": "controller",
                    "source": "edget",
                    "user": "tenantdb",
                    "count": "1",
                },
                "3": {
                    "fingerprint": CI_FP,
                    "label": "ci",
                    "source": "private",
                    "user": "ansible-ci",
                    "count": "1",
                },
                "4": {
                    "fingerprint": OTHER_FP,
                    "label": "other",
                    "source": "public",
                    "user": "other",
                    "count": "1",
                },
            },
        )
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["journal_ssh_keys_accepted"], "5")
        self.assertEqual(got["journal_ssh_keys_accepted_with_key"], "5")
        self.assertEqual(got["journal_ssh_keys_accepted_without_key"], "0")
        self.assertEqual(got["journal_ssh_keys_groups"], "4")

    def test_no_address_and_no_unlisted_account_is_ever_printed(self) -> None:
        text = _ssh_keys(
            _accepted(LOGIN, IP, CONTROLLER_FP),
            _accepted("tenant-entry", IP6, CONTROLLER_FP),
            _accepted("tenant-entry", "10.20.1.99", CONTROLLER_FP),
            _accepted("tenant-entry", "8.8.8.8", CONTROLLER_FP),
            _accepted("tenant-entry", "127.0.0.1", CONTROLLER_FP),
            _accepted("tenant-entry", EDGET_ADDRESS, CONTROLLER_FP),
        )
        for plant in (*PLANTS, "10.20.1.99", EDGET_ADDRESS, "10.20.1", "2001", "8.8.8", "127.0"):
            self.assertNotIn(plant, text)
        self.assertEqual(
            [row["source"] for row in _ssh_key_rows(text).values()],
            ["private", "private", "public", "loopback", "edget"],
        )

    def test_red_then_green_an_unknown_account_prints_other_not_its_name(self) -> None:
        lines = (_accepted(LOGIN, EDGET_ADDRESS, CONTROLLER_FP),)
        # The list alone is not the only guard: widened, the schema's own enum still refuses it.
        with mock.patch.object(look, "KEY_ACCOUNTS", (*look.KEY_ACCOUNTS, LOGIN)):
            second = _ssh_keys(*lines)
        self.assertNotIn(LOGIN, second)
        self.assertIn("fields_rejected", second)
        # Red: with the planted name on the list and in the schema it is printed.
        widened = {**look.SCHEMAS["journal-ssh-keys"], "ssh_key_#_user": re.compile(LOGIN)}
        with (
            mock.patch.object(look, "KEY_ACCOUNTS", (*look.KEY_ACCOUNTS, LOGIN)),
            mock.patch.dict(look.SCHEMAS, {"journal-ssh-keys": widened}),
        ):
            red = _ssh_keys(*lines)
        self.assertIn(f"ssh_key_1_user: {LOGIN}\n", red)
        # Green: the real list does not hold it, so the row says `other`.
        green = _ssh_keys(*lines)
        self.assertEqual(_ssh_key_rows(green)["1"]["user"], "other")
        self.assertNotIn(LOGIN, green)

    def test_red_then_green_a_source_label_that_is_an_address_is_stopped_by_the_schema(
        self,
    ) -> None:
        lines = (_accepted("tenant-entry", IP, CONTROLLER_FP),)
        # Red: a table that labels the planted address with itself would print it, so the formatter
        # hands it to the schema, which refuses the field (the second guard) and counts it.
        with mock.patch.object(look, "KEY_SOURCES", {IP: IP}):
            red = _ssh_keys(*lines)
        self.assertNotIn(IP, red)
        self.assertIn("fields_rejected", red)
        # Green: with the real table the address is only a kind, and nothing is refused.
        green = _ssh_keys(*lines)
        self.assertEqual(_ssh_key_rows(green)["1"]["source"], "private")
        self.assertNotIn("fields_rejected", green)

    def test_red_then_green_a_formatter_that_prints_the_raw_line_is_stopped_by_the_schema(
        self,
    ) -> None:
        def leaky(out: look.Out, results: Sequence[look.Raw]) -> None:
            for line in results[0].lines:
                out.put("ssh_key_1_source", line)
                out.put("ssh_key_1_user", line.split(" for ")[-1].split()[0])
                out.put("ssh_key_1_fingerprint", line)

        text = _journal_text("sshd", (_accepted(LOGIN, IP, OTHER_FP),))
        with mock.patch.dict(look.FORMATTERS, {"journal-ssh-keys": leaky}):
            red = look.run_check(
                "journal-ssh-keys", lambda argv, timeout: (0, text), _JumpKeyFiles()
            )
        for plant in (IP, LOGIN):
            self.assertNotIn(plant, red)
        self.assertIn("fields_rejected: 3", red)

    def test_a_fingerprint_is_exactly_43_characters_after_sha256_and_ends_the_word(self) -> None:
        long = f"SHA256:{BLOB}"
        text = _ssh_keys(
            _accepted("tenant-entry", EDGET_ADDRESS, long),
            _accepted("tenant-entry", EDGET_ADDRESS, "SHA256:short"),
            _accepted("tenant-entry", EDGET_ADDRESS, f"MD5:{'a' * 43}"),
        )
        self.assertNotIn(BLOB[:43], text)
        self.assertEqual(_ssh_key_rows(text), {})
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["journal_ssh_keys_accepted"], "3")
        self.assertEqual(got["journal_ssh_keys_accepted_without_key"], "3")

    def test_a_login_without_a_key_is_counted_and_has_no_row(self) -> None:
        text = _ssh_keys(
            _accepted(LOGIN, IP, None, method="password"),
            _accepted("tenant-entry", EDGET_ADDRESS, CONTROLLER_FP),
            "Failed publickey for tenant-entry from 10.20.1.99 port 1 ssh2: ED25519 " + OTHER_FP,
            "Connection closed by authenticating user tenant-entry 10.20.1.99 port 2",
        )
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["journal_ssh_keys_accepted"], "2")
        self.assertEqual(got["journal_ssh_keys_accepted_with_key"], "1")
        self.assertEqual(got["journal_ssh_keys_accepted_without_key"], "1")
        self.assertEqual(list(_ssh_key_rows(text)), ["1"])
        self.assertNotIn(OTHER_FP, text)

    def test_a_certificate_login_prints_the_certificate_fingerprint_and_not_its_name(self) -> None:
        line = (
            f"Accepted publickey for tenant-entry from {EDGET_ADDRESS} port 5 ssh2: ED25519-CERT "
            f'{OTHER_FP} ID "{TENANT} {LOGIN}" (serial 9) CA ED25519 {CONTROLLER_FP}'
        )
        text = _ssh_keys(line)
        self.assertEqual(_ssh_key_rows(text)["1"]["fingerprint"], OTHER_FP)
        self.assertEqual(_ssh_key_rows(text)["1"]["label"], "other")
        for plant in PLANTS:
            self.assertNotIn(plant, text)

    def test_rows_are_capped_and_the_group_count_says_how_many_there_were(self) -> None:
        many = "\n".join(
            f"2026-12-02T10:00:{n % 60:02d}+0000 h sshd[1]: "
            + _accepted("tenant-entry", EDGET_ADDRESS, "SHA256:" + f"{n:043d}")
            for n in range(70)
        )
        text = look.run_check("journal-ssh-keys", lambda argv, timeout: (0, many), _JumpKeyFiles())
        self.assertEqual(len(_ssh_key_rows(text)), look.MAX_ITEMS)
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["journal_ssh_keys_groups"], "70")

    def test_a_failed_read_prints_its_exit_code_and_no_row(self) -> None:
        text = _ssh_keys(code=1)
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["journal_ssh_keys_exit"], "1")
        self.assertEqual(_ssh_key_rows(text), {})

    FORGED = (
        # The words are inside another message: a refused login that names a user `Accepted ...`.
        f"Invalid user Accepted publickey for tenant-entry from {EDGET_ADDRESS} port 1 ssh2: "
        f"ED25519 {CONTROLLER_FP}",
        # A user name that carries a whole sshd prefix and an accepted line.
        f"Invalid user x sshd[2]: Accepted publickey for tenant-entry from {EDGET_ADDRESS} "
        f"port 1 ssh2: ED25519 {CONTROLLER_FP}",
        f"Failed password for invalid user Accepted x for a from {EDGET_ADDRESS} port 1 ssh2",
    )

    def test_red_then_green_an_accepted_line_inside_another_message_is_not_a_login(self) -> None:
        text = _ssh_keys(*self.FORGED)
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["journal_ssh_keys_accepted"], "0")
        self.assertEqual(got["journal_ssh_keys_accepted_with_key"], "0")
        self.assertEqual(got["journal_ssh_keys_groups"], "0")
        self.assertEqual(_ssh_key_rows(text), {})
        self.assertNotIn(EDGET_ADDRESS, text)
        # The real line, with the same fields, still counts: the anchor refuses only the forgery.
        real = _ssh_keys(_accepted("tenant-entry", EDGET_ADDRESS, CONTROLLER_FP))
        self.assertEqual(_ssh_key_rows(real)["1"]["source"], "edget")

    def test_the_same_forgery_is_not_counted_by_the_journal_ssh_check_either(self) -> None:
        text = _journal_text("sshd", self.FORGED)
        got = dict(
            allowed_lines(
                "journal-ssh", look.run_check("journal-ssh", lambda argv, timeout: (0, text))
            )
        )
        self.assertEqual(got["journal_ssh_accepted"], "0")
        for kind in look.SOURCE_CLASSES:
            self.assertEqual(got[f"journal_ssh_accepted_from_{kind}"], "0", kind)

    def test_an_ipv4_mapped_address_is_matched_as_the_ipv4_address(self) -> None:
        text = _ssh_keys(
            _accepted("tenant-entry", f"::ffff:{EDGET_ADDRESS}", CONTROLLER_FP),
            _accepted("tenant-entry", "::ffff:8.8.8.8", CONTROLLER_FP),
            _accepted("tenant-entry", "::ffff:10.20.1.99", CONTROLLER_FP),
        )
        self.assertEqual(
            [row["source"] for row in _ssh_key_rows(text).values()],
            ["edget", "public", "private"],
        )
        for plant in (EDGET_ADDRESS, "ffff", "8.8.8"):
            self.assertNotIn(plant, text)

    def test_the_tables_are_held_equal_to_the_repository(self) -> None:
        doc = yaml.safe_load(EDGET_VARS.read_text())
        by_label = {
            ("controller" if "destinations" in entry else "ci"): _key_fingerprint(entry["key"])
            for entry in doc["ci_jump_keys"]
        }
        self.assertEqual(dict(look.KEY_LABELS), {fp: label for label, fp in by_label.items()})
        self.assertEqual(look.KEY_SOURCES, {doc["ci_jump_own_address"]: "edget"})
        owners = {
            "tenant-entry": "ansible/roles/tenant_entry/vars/main.yml",
            "tenantdb": "ansible/roles/db_t1_tenant_entry/vars/main.yml",
            "ansible-look": "ansible/roles/host_look/vars/main.yml",
            "ansible-ci": "ansible/roles/ci_login/vars/main.yml",
            "dbtunnel": "ansible/roles/tunnel_account/vars/main.yml",
        }
        for account, path in owners.items():
            self.assertIn(account, (ROOT / path).read_text(), path)
            self.assertIn(account, look.KEY_ACCOUNTS)
        self.assertEqual(set(look.KEY_ACCOUNTS), {*owners, "root"})

    def test_the_jump_account_is_not_named_in_the_source(self) -> None:
        # The jump account's name is held out of this public repository (ci_jump vars), so the
        # list of accounts cannot hold it; a login as it prints `other`.
        for account in look.KEY_ACCOUNTS:
            self.assertRegex(account, r"[a-z][a-z-]{1,31}\Z")
        # The key file's own path is the one place the word appears: it is the role's file name.
        text = Path(look.__file__).read_text().replace(look.JUMP_KEY_FILE, "")
        self.assertNotIn("branchleft-jump", text)


class StateFiles(HostileFiles):
    """The planted files, with the run history (and the register) replaced by a test's own."""

    def __init__(
        self,
        state: tuple[str, str] | None = None,
        register: tuple[str, str] | None = None,
    ) -> None:
        self.state = state
        self.register = register

    def fact(self, name: str) -> look.Raw:
        raw = super().fact(name)
        if name == "run-state" and self.state is not None:
            return look.Raw(0, self.state)
        if name == "tenant-ids" and self.register is not None:
            return look.Raw(0, (*self.register, *raw.lines[2:]))
        return raw


def _state_fields(text: str, register: tuple[str, str] | None = None) -> dict[str, str]:
    return _fields("controller-pass", StateFiles(("ok", text), register))


def _registered(tenant: str, slot: str) -> tuple[str, str]:
    return "ok", json.dumps({"entries": [{"tenantId": tenant, "appHostSlot": slot}]})


class RecordedRunsTests(unittest.TestCase):
    """controller_runs counts the runs the controller recorded, not the journal's last 200 lines."""

    def test_a_run_older_than_the_journal_window_is_still_counted(self) -> None:
        recorded = (
            "\n".join(
                (
                    _state(APPROVAL_A, "run-complete", at="2026-12-04T14:52:55.500Z"),
                    _state(APPROVAL_B, "run-complete", at="2026-12-04T16:10:00.000Z"),
                    _state(APPROVAL_C, "run-halted", at="2026-12-04T16:20:00.000Z"),
                )
            )
            + "\n"
        )

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if "provisioning-controller.service" in argv:
                # The window holds only no-op passes, as it does on ops1 a day later.
                return 0, _journal_text(
                    "provisioning-controller.service", ("pass: 0 approval(s) pending",)
                )
            return hostile_runner(argv, timeout)

        got = _fields("controller-pass", StateFiles(("ok", recorded)), runner)
        self.assertEqual(got["controller_runs"], "3")
        self.assertEqual(got["controller_runs_complete"], "2")
        self.assertEqual(got["controller_runs_stopped"], "1")


def _step_words(got: dict[str, str]) -> dict[str, str]:
    return {step: got[f"run_state_step_{look._slug(step)}"] for step in look.CONTROLLER_STEPS}


class RunStepStateTests(unittest.TestCase):
    """Each step's state for the demo tenant, from every approval's records in file order."""

    def words(self, *lines: str, register: tuple[str, str] | None = None) -> dict[str, str]:
        text = "\n".join((*lines, ""))
        return _step_words(_state_fields(text, register or _registered(TENANT, "demo-tenant")))

    def test_a_completion_in_an_earlier_approval_stands_after_a_later_approval_without_it(
        self,
    ) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "create-database"),
            _state(APPROVAL_B, "started", "first-deploy"),
            _state(APPROVAL_B, "complete", "first-deploy"),
        )
        self.assertEqual(got["create-database"], "complete")
        self.assertEqual(got["first-deploy"], "complete")
        self.assertEqual(got["publish-mail-dns"], "absent")

    def test_a_later_started_does_not_hide_a_complete(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "create-database"),
            _state(APPROVAL_B, "started", "create-database"),
        )
        self.assertEqual(got["create-database"], "complete")

    def test_a_later_refusal_does_not_hide_a_complete(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "create-database"),
            _state(APPROVAL_B, "digest-mismatch", "create-database"),
        )
        self.assertEqual(got["create-database"], "complete")

    def test_refused_lines_make_a_step_without_a_completion_unreadable(self) -> None:
        got = self.words(
            "this line is not a record",
            '{"approval": "truncated',
            _state(APPROVAL_A, "complete", "create-database"),
            _state(APPROVAL_A, "started", "first-deploy"),
        )
        self.assertEqual(got["create-database"], "complete")
        self.assertEqual(got["first-deploy"], "unreadable")
        self.assertEqual(got["publish-mail-dns"], "unreadable")

    def test_not_applicable_sticks_against_later_started_and_failed(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "not-applicable", "publish-mail-dns"),
            _state(APPROVAL_B, "started", "publish-mail-dns"),
            _state(APPROVAL_B, "step-failed", "publish-mail-dns", reason="x"),
        )
        self.assertEqual(got["publish-mail-dns"], "not-applicable")

    def test_of_a_complete_and_a_not_applicable_the_later_one_is_the_state(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "enrol-backups"),
            _state(APPROVAL_B, "not-applicable", "enrol-backups"),
        )
        self.assertEqual(got["enrol-backups"], "not-applicable")

    def test_without_a_completion_the_last_event_of_the_step_is_the_state(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "step-failed", "first-deploy", reason="x"),
            _state(APPROVAL_B, "started", "first-deploy"),
        )
        self.assertEqual(got["first-deploy"], "started")
        got = self.words(
            _state(APPROVAL_A, "started", "first-deploy"),
            _state(APPROVAL_B, "step-failed", "first-deploy", reason="x"),
        )
        self.assertEqual(got["first-deploy"], "failed")

    def test_the_register_read_without_a_demo_entry_makes_every_step_unreadable(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "create-database"),
            register=_registered(TENANT, f"slot-{LOGIN}"),
        )
        self.assertEqual(set(got.values()), {"unreadable"})

    def test_a_register_not_read_makes_every_step_unreadable(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "create-database"),
            register=("absent", ""),
        )
        self.assertEqual(set(got.values()), {"unreadable"})

    def test_a_demo_entry_with_no_record_of_a_step_makes_that_step_absent(self) -> None:
        got = self.words(_state(APPROVAL_A, "started", "first-deploy"))
        self.assertEqual(got["first-deploy"], "started")
        self.assertEqual(got["create-database"], "absent")

    def test_another_tenants_records_never_count(self) -> None:
        got = self.words(
            _state(APPROVAL_A, "complete", "create-database", tenant=OTHER_TENANT),
            _state(APPROVAL_B, "started", "first-deploy", tenant=OTHER_TENANT),
            _state(APPROVAL_B, "started", "publish-mail-dns"),
        )
        self.assertEqual(got["create-database"], "absent")
        self.assertEqual(got["first-deploy"], "absent")
        self.assertEqual(got["publish-mail-dns"], "started")


class RunStateTests(unittest.TestCase):
    """The controller's run history, read for each approval's final event and step counts."""

    def test_each_approval_prints_its_final_event_tenant_and_step_counts_by_position(self) -> None:
        got = _fields("controller-pass")
        self.assertEqual(got["run_state_status"], "ok")
        self.assertEqual(got["run_state_lines"], "11")
        self.assertEqual(got["run_state_lines_refused"], "0")
        self.assertEqual(got["run_state_approvals"], "3")
        self.assertEqual(got["run_state_approvals_run_complete"], "1")
        self.assertEqual(got["run_state_approvals_run_halted"], "1")
        self.assertEqual(got["run_state_first_record"], "2026-12-04T14:52:41Z")
        self.assertEqual(got["run_state_last_record"], "2026-12-04T14:52:55Z")
        demo = {
            "final": "run-complete",
            "tenant": "demo-tenant",
            "steps_complete": "2",
            "steps_not_applicable": "2",
            "steps_failed": "0",
            "attempts_failed": "0",
            "digest_mismatches": "0",
            "run_complete_records": "1",
            "last_failure": "none",
            "last_record": "2026-12-04T14:52:55Z",
        }
        stopped = {
            "final": "step-failed",
            "tenant": "unknown",
            "steps_complete": "0",
            "steps_not_applicable": "0",
            "steps_failed": "1",
            "attempts_failed": "1",
            "run_complete_records": "0",
            "last_failure": "ssh_transport",
        }
        halted = {"final": "run-halted", "tenant": "none", "last_failure": "none"}
        for position, want in ((1, demo), (2, stopped), (3, halted)):
            for field, value in want.items():
                with self.subTest(position=position, field=field):
                    self.assertEqual(got[f"run_state_{position}_{field}"], value)
        self.assertNotIn("run_state_4_final", got)

    def test_no_id_key_digest_reason_or_tenant_id_is_printed(self) -> None:
        text = _look("controller-pass")
        for plant in (*PLANTS, APPROVAL_A, APPROVAL_B, OTHER_TENANT, "sha256", "mail off", "apr-"):
            self.assertNotIn(plant, text)
        shown = [line for line in text.splitlines() if line.startswith("run_state_")]
        self.assertTrue(shown)
        for line in shown:
            name, _, value = line.partition(": ")
            self.assertTrue(look.field_ok(look.SCHEMAS["controller-pass"], name, value), line)

    def test_the_tenant_is_the_test_slug_only_when_the_register_says_so(self) -> None:
        keyed = "\n".join((_state(APPROVAL_A, "complete", "create-database"), ""))
        cases = (
            (_registered(TENANT, "demo-tenant"), "demo-tenant"),
            (_registered(TENANT, f"slot-{LOGIN}"), "other"),
            (_registered(f"x-{TENANT}", "demo-tenant"), "unknown"),
            (("absent", ""), "unknown"),
            (("ok", "not json"), "unknown"),
        )
        for register, word in cases:
            with self.subTest(register=register[0], word=word):
                got = _state_fields(keyed, register)
                self.assertEqual(got["run_state_1_tenant"], word)

    def test_a_key_that_says_demo_tenant_is_not_the_test_tenant_unless_registered(self) -> None:
        forged = "\n".join(
            (_state(APPROVAL_A, "complete", "create-database", tenant="demo-tenant"), "")
        )
        got = _state_fields(forged, _registered(TENANT, "demo-tenant"))
        self.assertEqual(got["run_state_1_tenant"], "unknown")
        got = _state_fields(forged, _registered("demo-tenant", f"slot-{LOGIN}"))
        self.assertEqual(got["run_state_1_tenant"], "other")

    def test_step_keys_of_two_tenants_in_one_approval_are_mixed(self) -> None:
        text = "\n".join(
            (
                _state(APPROVAL_A, "complete", "create-database"),
                _state(APPROVAL_A, "complete", "first-deploy", tenant=OTHER_TENANT),
                "",
            )
        )
        got = _state_fields(text, _registered(TENANT, "demo-tenant"))
        self.assertEqual(got["run_state_1_tenant"], "mixed")

    def test_a_step_done_twice_counts_once_and_the_last_record_of_a_step_wins(self) -> None:
        text = "\n".join(
            (
                _state(APPROVAL_A, "complete", "create-database"),
                _state(APPROVAL_A, "complete", "create-database"),
                _state(APPROVAL_A, "complete", "first-deploy"),
                _state(APPROVAL_A, "not-applicable", "first-deploy"),
                "",
            )
        )
        got = _state_fields(text)
        self.assertEqual(got["run_state_1_steps_complete"], "1")
        self.assertEqual(got["run_state_1_steps_not_applicable"], "1")

    def test_a_line_not_of_the_controllers_shape_is_refused_counted_and_never_read(self) -> None:
        good = _state(APPROVAL_A, "complete", "create-database")
        base = json.loads(good)
        bad_lines = [
            "not json " + SECRET_PATH,
            "",
            json.dumps([base]),
            json.dumps({**base, "approvalId": f"{TENANT}/{IP}"}),
            json.dumps({**base, "approvalId": 7}),
            json.dumps({k: v for k, v in base.items() if k != "approvalId"}),
            json.dumps({**base, "event": "run-deleted"}),
            json.dumps({**base, "event": ["complete"]}),
            json.dumps({**base, "at": "yesterday"}),
            json.dumps({**base, "at": 1733323970}),
            json.dumps({k: v for k, v in base.items() if k != "key"}),
            json.dumps({k: v for k, v in base.items() if k != "inputDigest"}),
            json.dumps({**base, "key": f"{TENANT}/{SECRET_FILE}"}),
            json.dumps({**base, "key": f"{TENANT}/{TENANT}/create-database"}),
            json.dumps({**base, "key": "/create-database"}),
            json.dumps({**base, "attempt": True}),
            json.dumps({**base, "attempt": "1"}),
            json.dumps({**base, "reason": {"secret": IP}}),
            json.dumps({**base, "event": "run-complete"}),
            json.dumps({**base, "at": "٢٠٢٦-12-04T14:52:50Z"}),
            json.dumps({**base, "at": "２０２６-12-04T14:52:50Z"}),
            json.dumps({**base, "at": "9999-99-99T99:99:99Z"}),
            json.dumps({**base, "at": "2026-02-30T14:52:50Z"}),
            json.dumps({**base, "at": "2026-12-04T14:52:50Zjunk"}),
            json.dumps({**base, "at": "2026-12-04T14:52:50Z\n"}),
            json.dumps({**base, "at": "2026-12-04T14:52:50+00:00"}),
            json.dumps({**base, "approvalId": "a" * 129}),
            json.dumps({**base, "approvalId": f"{TENANT}\n"}),
            json.dumps({**base, "reason": "x" * (look.RUN_STATE_REASON_LIMIT + 1)}),
            "[" * 100000,
            "[" * 100000 + "]" * 100000,
        ]
        text = "\n".join((good, *bad_lines, good, ""))
        got = _state_fields(text)
        self.assertEqual(got["run_state_lines"], "2")
        self.assertEqual(got["run_state_lines_refused"], str(len(bad_lines)))
        self.assertEqual(got["run_state_approvals"], "1")
        self.assertEqual(got["run_state_1_final"], "complete")
        printed = _look("controller-pass", StateFiles(("ok", text)))
        self.assertNotIn(
            "fields_rejected", printed, "the schema is the second guard, not the first"
        )
        for plant in PLANTS:
            self.assertNotIn(plant, printed)

    def test_a_time_is_printed_only_as_ascii_digits_of_a_real_date(self) -> None:
        for at, want in (
            ("2026-12-04T14:52:50Z", "2026-12-04T14:52:50Z"),
            ("2026-12-04T14:52:50.123456789Z", "2026-12-04T14:52:50Z"),
            ("2028-02-29T00:00:00Z", "2028-02-29T00:00:00Z"),
            ("2026-02-29T00:00:00Z", None),
            ("٢٠٢٦-12-04T14:52:50Z", None),
            ("2026-12-04T24:00:00Z", None),
            ("2026-12-04T14:52:50", None),
            (None, None),
            (1733323970, None),
        ):
            with self.subTest(at=at):
                self.assertEqual(look._run_state_time(at), want)

    def test_a_last_line_with_no_newline_is_a_write_that_never_finished_and_is_ignored(
        self,
    ) -> None:
        good = _state(APPROVAL_A, "complete", "create-database")
        got = _state_fields(good + "\n" + _state(APPROVAL_A, "run-complete"))
        self.assertEqual(got["run_state_lines"], "1")
        self.assertEqual(got["run_state_lines_refused"], "0")
        self.assertEqual(got["run_state_1_final"], "complete")

    def test_an_empty_history_prints_zero_counts_and_no_approval(self) -> None:
        got = _state_fields("")
        self.assertEqual(got["run_state_status"], "ok")
        self.assertEqual(got["run_state_lines"], "0")
        self.assertEqual(got["run_state_approvals"], "0")
        self.assertNotIn("run_state_1_final", got)
        self.assertNotIn("run_state_first_record", got)

    def test_a_file_that_was_not_read_is_one_word(self) -> None:
        for state, word in (
            ("absent", "absent"),
            ("unreadable", "unreadable"),
            ("not-regular", "not-regular"),
            ("too-large", "too-large"),
            (f"{TENANT}", "unreadable"),
        ):
            with self.subTest(state=state):
                text = _look("controller-pass", StateFiles((state, RUN_STATE + "\n")))
                got = dict(allowed_lines("controller-pass", text))
                self.assertEqual(got["run_state_status"], word)
                self.assertNotIn("run_state_lines", got)
                self.assertNotIn("run_state_1_final", got)
                self.assertNotIn(TENANT, text)

    def test_only_the_last_twenty_approvals_are_shown_and_all_are_counted(self) -> None:
        lines = [
            _state(f"apr-{n}", "run-complete", at=f"2026-12-04T14:52:{n:02d}Z") for n in range(25)
        ]
        got = _state_fields("\n".join((*lines, "")))
        self.assertEqual(got["run_state_approvals"], "25")
        self.assertEqual(got["run_state_approvals_run_complete"], "25")
        self.assertEqual(got["run_state_1_last_record"], "2026-12-04T14:52:05Z")
        self.assertEqual(got["run_state_20_last_record"], "2026-12-04T14:52:24Z")
        self.assertNotIn("run_state_21_final", got)

    def test_the_failure_word_is_the_last_failed_step_and_text_outside_the_words_is_other(
        self,
    ) -> None:
        text = "\n".join(
            (
                _state(APPROVAL_A, "step-failed", "create-database", reason="SshTransportError: x"),
                _state(APPROVAL_A, "step-failed", "first-deploy", reason=f"surprise {SECRET_PATH}"),
                "",
            )
        )
        got = _state_fields(text)
        self.assertEqual(got["run_state_1_last_failure"], "other")
        self.assertEqual(got["run_state_1_steps_failed"], "2")

    def test_the_run_history_is_one_named_read_of_one_file(self) -> None:
        self.assertEqual(
            look.FACT_FILES["run-state"],
            ("/var/lib/branchleft/provisioning-controller/run-state.jsonl",),
        )
        steps = look.CHECKS["controller-pass"]
        self.assertEqual(
            [s for s in steps if s == look.Fact("run-state")], [look.Fact("run-state")]
        )
        for check, others in look.CHECKS.items():
            if check != "controller-pass":
                self.assertNotIn(look.Fact("run-state"), others, check)

    def test_the_event_words_are_the_controllers_own(self) -> None:
        self.assertEqual(
            look.RUN_STATE_EVENTS,
            (
                "started", "complete", "not-applicable", "attempt-failed", "step-failed",
                "digest-mismatch", "run-halted", "run-complete",
            ),
        )  # fmt: skip


def _loose_times() -> dict[str, re.Pattern[str]]:
    """The time fields of the run history with the old, Unicode-digit pattern."""
    loose = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
    return {name: loose for name in look.SCHEMAS["controller-pass"] if name.endswith("_record")}


class RunStateSabotageTests(unittest.TestCase):
    """Red then green: each guard removed lets its case through; the real guard stops it."""

    def test_with_a_loose_time_pattern_unicode_digits_are_printed_and_with_it_they_are_not(
        self,
    ) -> None:
        arabic = "٢٠٢٦-12-04T14:52:50Z"
        line = json.dumps({**json.loads(_state(APPROVAL_A, "run-complete")), "at": arabic})
        loose = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?Z\Z")
        with (
            mock.patch.object(look, "RUN_STATE_AT", loose),
            mock.patch.object(look, "_TS", re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")),
            mock.patch.dict(
                look.SCHEMAS,
                {"controller-pass": {**look.SCHEMAS["controller-pass"], **_loose_times()}},
            ),
        ):
            red = _state_fields(line + "\n")
        self.assertEqual(red.get("run_state_first_record"), arabic, "red: the time is printed")
        green = _state_fields(line + "\n")
        self.assertEqual(green["run_state_lines_refused"], "1", "green: the line is refused")
        self.assertNotIn("run_state_first_record", green)

    HOSTILE = "\n".join(
        (
            _state(APPROVAL_A, "complete", "create-database"),
            json.dumps({"approvalId": f"{TENANT}/{IP}", "event": "complete", "at": "x"}),
            json.dumps({"approvalId": APPROVAL_B, "event": "run-deleted", "at": "x"}),
            "",
        )
    )

    def test_without_the_shape_check_a_malformed_line_is_read_and_with_it_it_is_refused(
        self,
    ) -> None:
        def lenient(text: str) -> look._StateLine | None:
            try:
                value = json.loads(text)
            except ValueError:
                return None
            return look._StateLine(
                str(value["approvalId"]),
                str(value["event"]),
                None,
                None,
                "2026-12-04T14:52:50Z",
                None,
            )

        with mock.patch.object(look, "_state_line", lenient):
            red = _state_fields(self.HOSTILE)
        self.assertEqual(red["run_state_lines_refused"], "0", "red: the lines were read")
        self.assertEqual(red["run_state_approvals"], "3")
        green = _state_fields(self.HOSTILE)
        self.assertEqual(green["run_state_lines_refused"], "2", "green: both are refused")
        self.assertEqual(green["run_state_approvals"], "1")

    def test_without_the_schema_a_leaking_tenant_word_is_printed_and_with_it_it_is_not(
        self,
    ) -> None:
        def leaky(tenants: set[str], demo: set[str], known: set[str] | None) -> str:
            return ",".join(sorted(tenants))

        schema = look.SCHEMAS["controller-pass"]
        open_schema = {**schema, "run_state_#_tenant": re.compile(r".*")}
        with mock.patch.object(look, "_run_state_tenant", leaky):
            with mock.patch.dict(look.SCHEMAS, {"controller-pass": open_schema}):
                red = _look("controller-pass")
            green = _look("controller-pass")
        self.assertIn(TENANT, red, "red: with no schema the tenant id reaches the output")
        self.assertNotIn(TENANT, green)
        self.assertIn("fields_rejected", green)


def _journal_step(unit: str, count: int, *extra: str, selector: str = "-u") -> look.Run:
    return look.Run(
        (look.JOURNALCTL, selector, unit, "-n", str(count), "--no-pager", "-o", "short-iso", *extra)
    )


class JournalReachTests(unittest.TestCase):
    """The first and last entry times are the earliest and the latest, in either listing order."""

    @staticmethod
    def _lists(order: Sequence[str]) -> look.Runner:
        answer = "\n".join(order) + "\n"

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 0, answer

        return runner

    def test_the_times_do_not_depend_on_the_order_journalctl_lists_the_entries(self) -> None:
        lines = _journal_text("sshd", [_accepted("root", "10.0.0.5", CI_FP) for _ in range(3)])
        forward = lines.splitlines()
        for order in (forward, forward[::-1]):
            text = look.run_check("journal-ssh-keys", self._lists(order), _JumpKeyFiles())
            got = dict(allowed_lines("journal-ssh-keys", text))
            self.assertLess(got["journal_ssh_keys_first_entry"], got["journal_ssh_keys_last_entry"])
        self.assertEqual(got["journal_ssh_keys_entries"], "3")


class JournalWindowGuardTests(unittest.TestCase):
    """The wide read is the ssh unit's accepted logins, by one filter and one bound, alone."""

    GREP = look.JOURNAL_ACCEPTED_GREP

    def test_the_one_wide_read_is_allowed_and_every_other_over_500_is_refused(self) -> None:
        look.assert_read_only(_journal_step("ssh.service", 5000, self.GREP))
        look.assert_read_only(_journal_step("ssh.service", 1, self.GREP))
        look.assert_read_only(_journal_step("ssh.service", 500))
        look.assert_read_only(_journal_step("docker.service", 500))
        for step in (
            _journal_step("ssh.service", 501),
            _journal_step("ssh.service", 5000),
            _journal_step("ssh.service", 5001, self.GREP),
            _journal_step("ssh.service", 0, self.GREP),
            _journal_step("ssh.service", 100000, self.GREP),
            _journal_step("docker.service", 501),
            _journal_step("docker.service", 5000, self.GREP),
            _journal_step("branchleft-broker.service", 600, self.GREP),
            _journal_step("branchleft-tenant-entry", 5000, self.GREP, selector="-t"),
            _journal_step("ssh.service", 5000, self.GREP, self.GREP),
        ):
            with self.subTest(step.argv), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(step)

    def test_no_other_filter_and_no_other_flag_is_allowed(self) -> None:
        for flag in (
            "--grep=.*",
            "--grep=Accepted",
            "--grep=Accepted \\w+ for",
            "--grep=Accepted \\w+ for .*",
            "-g",
            "--grep",
            "--since=-7d",
            "--case-sensitive=no",
            "--output-fields=MESSAGE",
            "--file=/etc/shadow",
            "-f",
        ):
            with self.subTest(flag), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(_journal_step("ssh.service", 5000, flag))
            with self.subTest(flag + " with the filter"), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(_journal_step("ssh.service", 5000, self.GREP, flag))

    def test_red_then_green_the_wide_window_cannot_be_used_on_another_unit(self) -> None:
        step = _journal_step("docker.service", 5000, self.GREP)
        poisoned = {"journal-docker": (step,)}
        red = Recorder()
        # Red: with the journal guard removed the oversized read of another unit starts.
        with (
            mock.patch.object(look, "CHECKS", poisoned),
            mock.patch.object(look, "_assert_journalctl", lambda args: None),
        ):
            look.run_check("journal-docker", red)
        self.assertEqual(red.calls, [step.argv], "red: the read starts")
        green = Recorder()
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("journal-docker", green)
        self.assertEqual(green.calls, [], "green: nothing is started")

    def test_red_then_green_the_wide_window_is_bounded(self) -> None:
        step = _journal_step("ssh.service", 5001, self.GREP)
        poisoned = {"journal-ssh": (step,)}
        red = Recorder()
        with (
            mock.patch.object(look, "CHECKS", poisoned),
            mock.patch.object(look, "JOURNAL_WIDE_MAX_LINES", 10**6),
        ):
            look.run_check("journal-ssh", red)
        self.assertEqual(red.calls, [step.argv], "red: with the bound lifted the read starts")
        green = Recorder()
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("journal-ssh", green)
        self.assertEqual(green.calls, [], "green: nothing is started")


class JumpKeyReadTests(unittest.TestCase):
    """The controller's line of the jump key file: its fingerprint and the labels of its targets."""

    EDGE1_LINE = _jump_line(CONTROLLER_PUBLIC_KEY, "94.130.108.53:22")
    EDGET_LINE = _jump_line(CONTROLLER_PUBLIC_KEY, "10.20.1.201:22", "10.20.1.200:22")

    def test_the_path_and_the_targets_are_held_equal_to_the_repository(self) -> None:
        roles = yaml.safe_load((ROOT / "ansible/roles/ci_jump/vars/main.yml").read_text())
        self.assertEqual(look.JUMP_KEY_FILE, roles["ci_jump_key_file"])
        self.assertEqual(look.FACT_FILES["jump-keys"], (roles["ci_jump_key_file"],))
        port = f":{roles['ci_jump_port']}"
        names = {
            "10.20.1.201": "appt1",
            "10.20.1.200": "dbt1",
            "10.20.1.202": "micros1",
            "94.130.108.53": "edget",
        }
        edge1 = yaml.safe_load((ROOT / "ansible/owner_vars/edge1.yml").read_text())
        edget = yaml.safe_load((ROOT / "ansible/owner_vars/edget.yml").read_text())
        listed = []
        for doc in (edge1, edget):
            (entry,) = (entry for entry in doc["ci_jump_keys"] if "destinations" in entry)
            self.assertEqual(entry["key"], CONTROLLER_PUBLIC_KEY)
            listed += [f"{address}{port}" for address in entry["destinations"]]
        self.assertEqual(
            dict(look.PERMITOPEN_TARGETS),
            {target: names[target.removesuffix(port)] + port for target in listed},
        )

    def test_edge1s_controller_line_prints_edget_alone(self) -> None:
        got = _jump_keys(f"{_jump_line(CI_PUBLIC_KEY, '8.8.8.8:22')}\n{self.EDGE1_LINE}\n")
        self.assertEqual(
            got,
            {
                "journal_ssh_keys_entries": "0",
                "journal_ssh_keys_entries_error": "0",
                "journal_ssh_keys_entries_timeout": "0",
                "journal_ssh_keys_entries_denied": "0",
                "journal_ssh_keys_first_entry": "none",
                "journal_ssh_keys_last_entry": "none",
                "journal_ssh_keys_accepted": "0",
                "journal_ssh_keys_accepted_with_key": "0",
                "journal_ssh_keys_accepted_without_key": "0",
                "journal_ssh_keys_groups": "0",
                "jump_keys_state": "ok",
                "jump_controller_key_lines": "1",
                "jump_controller_key_fingerprint": CONTROLLER_FP,
                "jump_controller_key_permitopen_count": "1",
                "jump_controller_key_permitopen_1": "edget:22",
            },
        )

    def test_edgets_controller_line_prints_the_two_tenants_hosts(self) -> None:
        got = _jump_keys(f"{_jump_line(CI_PUBLIC_KEY, '10.20.1.210:22')}\n{self.EDGET_LINE}\n")
        self.assertEqual(got["jump_controller_key_permitopen_count"], "2")
        self.assertEqual(got["jump_controller_key_permitopen_1"], "appt1:22")
        self.assertEqual(got["jump_controller_key_permitopen_2"], "dbt1:22")
        self.assertNotIn("jump_controller_key_permitopen_3", got)

    def test_a_target_outside_the_table_prints_other_and_never_itself(self) -> None:
        for target in (f"{IP}:22", "94.130.108.53:2222", "94.130.108.53", "[::1]:22", "edge-t:22"):
            with self.subTest(target):
                text = look.run_check(
                    "journal-ssh-keys",
                    lambda argv, timeout: (0, ""),
                    _JumpKeyFiles("ok", _jump_line(CONTROLLER_PUBLIC_KEY, target) + "\n"),
                )
                self.assertNotIn(target, text)
                self.assertIn("jump_controller_key_permitopen_1: other\n", text)
                self.assertNotIn("fields_rejected", text)

    def test_the_ci_keys_targets_and_every_other_line_are_never_printed(self) -> None:
        files = _JumpKeyFiles("ok", JUMP_KEY_FILE_TEXT)
        text = look.run_check("journal-ssh-keys", lambda argv, timeout: (0, ""), files)
        for plant in (*PLANTS, "94.130.108.53", "AAAAC3", "ssh-ed25519", "restrict", "nologin"):
            self.assertNotIn(plant, text)
        got = dict(allowed_lines("journal-ssh-keys", text))
        self.assertEqual(got["jump_controller_key_lines"], "1")
        self.assertEqual(got["jump_controller_key_permitopen_count"], "2")
        self.assertEqual(got["jump_controller_key_permitopen_1"], "edget:22")
        self.assertEqual(got["jump_controller_key_permitopen_2"], "other")

    def test_a_permitopen_inside_another_options_quotes_is_not_a_target(self) -> None:
        line = (
            'restrict,command="echo permitopen=\\"10.20.1.200:22\\" and, more",'
            f'permitopen="94.130.108.53:22" {CONTROLLER_PUBLIC_KEY}'
        )
        got = _jump_keys(line)
        self.assertEqual(got["jump_controller_key_permitopen_count"], "1")
        self.assertEqual(got["jump_controller_key_permitopen_1"], "edget:22")

    def test_option_names_are_case_insensitive_and_a_bare_line_has_no_target(self) -> None:
        got = _jump_keys(f'PermitOpen="10.20.1.201:22",restrict {CONTROLLER_PUBLIC_KEY} x\n')
        self.assertEqual(got["jump_controller_key_permitopen_1"], "appt1:22")
        bare = _jump_keys(f"{CONTROLLER_PUBLIC_KEY} x\n")
        self.assertEqual(bare["jump_controller_key_lines"], "1")
        self.assertEqual(bare["jump_controller_key_permitopen_count"], "0")
        self.assertNotIn("jump_controller_key_permitopen_1", bare)

    def test_a_file_without_the_controllers_key_says_none_and_prints_no_fingerprint(self) -> None:
        for text in ("", "\n# only a comment\n", _jump_line(CI_PUBLIC_KEY, "94.130.108.53:22")):
            with self.subTest(text):
                got = _jump_keys(text)
                self.assertEqual(got["jump_keys_state"], "ok")
                self.assertEqual(got["jump_controller_key_lines"], "0")
                self.assertEqual(got["jump_controller_key_permitopen_count"], "0")
                self.assertNotIn("jump_controller_key_fingerprint", got)

    def test_two_controller_lines_are_counted_and_their_targets_listed_together(self) -> None:
        got = _jump_keys(f"{self.EDGE1_LINE}\n{self.EDGE1_LINE}\n")
        self.assertEqual(got["jump_controller_key_lines"], "2")
        self.assertEqual(got["jump_controller_key_permitopen_count"], "2")

    def test_a_state_other_than_ok_prints_the_state_alone(self) -> None:
        for state in ("absent", "unreadable", "not-regular", "too-large"):
            with self.subTest(state):
                got = _jump_keys(self.EDGE1_LINE, state)
                self.assertEqual(got["jump_keys_state"], state)
                self.assertNotIn("jump_controller_key_lines", got)

    def test_a_malformed_line_is_skipped_without_an_error(self) -> None:
        text = "\n".join(
            (
                "ssh-ed25519 not*base64",
                "ssh-ed25519",
                'restrict,permitopen="unterminated ssh-ed25519 AAAA',
                "\x00 \\ \" ' {{",
                "ssh-ed25519 " + "A" * 5000,
                self.EDGE1_LINE,
            )
        )
        got = _jump_keys(text)
        self.assertNotIn("check_format_error", got)
        self.assertEqual(got["jump_controller_key_lines"], "1")

    def test_the_fingerprint_field_accepts_the_controllers_alone_and_a_label_only_its_words(
        self,
    ) -> None:
        schema = look.SCHEMAS["journal-ssh-keys"]
        self.assertTrue(look.field_ok(schema, "jump_controller_key_fingerprint", CONTROLLER_FP))
        self.assertFalse(look.field_ok(schema, "jump_controller_key_fingerprint", CI_FP))
        self.assertFalse(look.field_ok(schema, "jump_controller_key_fingerprint", OTHER_FP))
        for value in ("edget:22", "appt1:22", "dbt1:22", "other"):
            self.assertTrue(look.field_ok(schema, "jump_controller_key_permitopen_1", value))
        for value in ("94.130.108.53:22", "10.20.1.201:22", IP, "edget:23", "edget", ""):
            self.assertFalse(look.field_ok(schema, "jump_controller_key_permitopen_1", value))

    def test_red_then_green_a_target_label_that_is_an_address_is_stopped_by_the_schema(
        self,
    ) -> None:
        line = _jump_line(CONTROLLER_PUBLIC_KEY, f"{IP}:22") + "\n"
        files = _JumpKeyFiles("ok", line)

        def run() -> str:
            return look.run_check("journal-ssh-keys", lambda argv, timeout: (0, ""), files)

        # Red: a table that labels the planted address with itself is stopped by the schema, which
        # refuses the field and counts it.
        with mock.patch.object(look, "PERMITOPEN_TARGETS", {f"{IP}:22": f"{IP}:22"}):
            second = run()
        self.assertNotIn(IP, second)
        self.assertIn("fields_rejected", second)
        # Red: with the schema widened too, the address is printed. That is what the schema stops.
        widened = {
            **look.SCHEMAS["journal-ssh-keys"],
            "jump_controller_key_permitopen_#": re.compile(re.escape(f"{IP}:22")),
        }
        with (
            mock.patch.object(look, "PERMITOPEN_TARGETS", {f"{IP}:22": f"{IP}:22"}),
            mock.patch.dict(look.SCHEMAS, {"journal-ssh-keys": widened}),
        ):
            red = run()
        self.assertIn(f"jump_controller_key_permitopen_1: {IP}:22\n", red)
        # Green: the real table says `other`.
        green = run()
        self.assertIn("jump_controller_key_permitopen_1: other\n", green)
        self.assertNotIn(IP, green)
        self.assertNotIn("fields_rejected", green)

    def test_red_then_green_only_the_controllers_line_is_read(self) -> None:
        ci_only = _jump_line(CI_PUBLIC_KEY, "94.130.108.53:22") + "\n"
        self.assertEqual(_jump_keys(ci_only)["jump_controller_key_permitopen_count"], "0")
        # Red: a formatter that does not select by fingerprint reads the CI key's line too.
        with mock.patch.object(look, "CONTROLLER_FINGERPRINT", CI_FP):
            red = _jump_keys(ci_only)
        self.assertEqual(red["jump_controller_key_permitopen_count"], "1")
        # Green: the real fingerprint does not match the CI key.
        self.assertNotIn("jump_controller_key_fingerprint", _jump_keys(ci_only))


def _readable(*messages: str) -> str:
    """The `controller-pass` output for a controller journal holding exactly these messages."""
    text = _journal_text("provisioning-controller", messages)

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        return (0, text) if "provisioning-controller.service" in argv else (0, "")

    return look.run_check("controller-pass", runner, HostileFiles())


class ReadableApprovalsTests(unittest.TestCase):
    """controller-pass prints `readable_approvals`: the controller's count, or `unreadable`.

    The controller prints `{"readable_approvals":N}` on each pass (N rows of the approvals table
    that its database role can read), or the fixed word `unreadable`. Nothing else is accepted.
    """

    def value(self, *messages: str) -> str | None:
        text = _readable(*messages)
        return dict(allowed_lines("controller-pass", text)).get("readable_approvals")

    def test_a_count_and_the_word_unreadable_are_printed(self) -> None:
        self.assertEqual(self.value('{"readable_approvals":3}'), "3")
        self.assertEqual(self.value('{"readable_approvals":0}'), "0")
        self.assertEqual(self.value('{"readable_approvals":"unreadable"}'), "unreadable")

    def test_the_latest_pass_is_the_one_shown(self) -> None:
        got = self.value(
            '{"readable_approvals":1}',
            json.dumps(RUN_COMPLETE),
            '{"readable_approvals":"unreadable"}',
            '{"readable_approvals":4}',
        )
        self.assertEqual(got, "4")

    def test_no_such_line_prints_no_field(self) -> None:
        self.assertIsNone(self.value(json.dumps(RUN_COMPLETE)))
        self.assertNotIn("fields_rejected", _readable(json.dumps(RUN_COMPLETE)))

    def test_the_line_does_not_change_what_the_other_fields_say(self) -> None:
        plain = dict(allowed_lines("controller-pass", _readable(json.dumps(RUN_COMPLETE))))
        counted = dict(
            allowed_lines(
                "controller-pass", _readable(json.dumps(RUN_COMPLETE), '{"readable_approvals":2}')
            )
        )
        self.assertEqual(counted.pop("readable_approvals"), "2")
        for name in ("journal_controller_entries", "journal_controller_last_entry"):
            plain.pop(name)
            counted.pop(name)
        self.assertEqual(plain, counted)

    BAD = (
        ('"' + TENANT + '"', "a tenant name"),
        ('"' + LOGIN + '"', "a name"),
        ("-1", "a negative number"),
        ("3.5", "a fraction"),
        ("1000000000", "ten digits"),
        ("true", "a boolean"),
        ("null", "null"),
        ('"3"', "a number as text"),
        ('"Unreadable"', "another case of the word"),
        ('"unreadable "', "the word with a space"),
        ('{"tenant":"' + TENANT + '"}', "a nested object"),
        ('["' + TENANT + '"]', "a list"),
    )

    def test_red_then_green_anything_else_is_refused_and_never_printed(self) -> None:
        for value, label in self.BAD:
            with self.subTest(label):
                text = _readable('{"readable_approvals":' + value + "}")
                self.assertNotIn("readable_approvals", text)
                for plant in (TENANT, LOGIN, "1000000000", "3.5"):
                    self.assertNotIn(plant, text)
                self.assertIn("fields_rejected: 1", text)

    def test_red_then_green_each_of_the_two_guards_alone_keeps_a_tenant_name_out(self) -> None:
        line = '{"readable_approvals":"' + TENANT + '"}'

        def raw(out: look.Out, records: Sequence[dict[str, object]]) -> None:
            out.put("readable_approvals", records[-1]["readable_approvals"])

        widened = {**look.SCHEMAS["controller-pass"], "readable_approvals": re.compile(r".+")}
        # Red: with both guards removed (the formatter passes the value on, the schema takes any
        # text) the tenant name is printed.
        with (
            mock.patch.object(look, "_readable_approvals", raw),
            mock.patch.dict(look.SCHEMAS, {"controller-pass": widened}),
        ):
            red = _readable(line)
        self.assertIn(f"readable_approvals: {TENANT}", red)
        # Each guard alone is enough: the formatter's check with a schema that takes any text ...
        with mock.patch.dict(look.SCHEMAS, {"controller-pass": widened}):
            formatter_only = _readable(line)
        self.assertNotIn(TENANT, formatter_only)
        # ... and the schema with a formatter that passes the value on.
        with mock.patch.object(look, "_readable_approvals", raw):
            schema_only = _readable(line)
        self.assertNotIn(TENANT, schema_only)
        self.assertIn("fields_rejected: 1", schema_only)
        # Green: both in place, nothing printed and the refusal counted.
        green = _readable(line)
        self.assertNotIn(TENANT, green)
        self.assertIn("fields_rejected: 1", green)

    def test_another_key_in_the_line_is_not_the_count(self) -> None:
        text = _readable('{"readable_approvals_extra":5,"tenant":"' + TENANT + '"}')
        self.assertNotIn("readable_approvals", text)
        self.assertNotIn(TENANT, text)


class SshFailureTests(unittest.TestCase):
    """An ssh exit 255 names its hop and reason from closed lists; the raw text is not printed."""

    CASES = (
        ("open failed: administratively prohibited: open failed\n", "jump", "refused"),
        ("channel 0: open failed: connect failed: Connection refused\n", "target", "refused"),
        ("ssh: connect to host 198.51.100.7 port 22: Operation timed out\n", "jump", "timeout"),
        ("ssh: connect to host 198.51.100.7 port 22: Connection refused\n", "jump", "refused"),
        ("Host key verification failed.\n", "unknown", "hostkey"),
        ("ansible-look@198.51.100.8: Permission denied (publickey).\n", "unknown", "auth"),
        ("Connection timed out during banner exchange\n", "unknown", "timeout"),
        ("kex_exchange_identification: Connection closed by remote host\n", "unknown", "other"),
    )

    def test_each_raw_text_is_classed_into_the_closed_lists(self) -> None:
        for raw, hop, reason in self.CASES:
            self.assertEqual(client.classify_ssh_failure(raw), (hop, reason), raw)
            self.assertIn(hop, client.HOPS)
            self.assertIn(reason, client.REASONS)

    def test_the_header_names_the_hop_and_reason_and_never_the_raw_text(self) -> None:
        env = {
            "HOST": "app1",
            "CHECK": "units",
            "TARGETS": json.dumps({"app1": "ansible-look@198.51.100.8"}),
            "KEY": "KEYBODY",
            "KNOWN_HOSTS": "198.51.100.8 ssh-ed25519 AAAA",
            "JUMP_HOST": "jump@203.0.113.1",
            "JUMP_KEY": "JUMPKEYBODY",
        }
        for raw, hop, reason in self.CASES:

            def runner(argv: Sequence[str], timeout: int, raw: str = raw) -> tuple[int, str]:
                return 255, raw

            code, text = client.look_at(env, runner)
            self.assertEqual(code, 1)
            self.assertIn(f"look_ssh_fail_hop={hop} look_ssh_fail_reason={reason}\n", text)
            leaks = ("198.51.100.8", "203.0.113.1", "ansible-look", "Permission", "Connection")
            for address in leaks:
                self.assertNotIn(address, text, (raw, address))

    HOSTKEY_ENV = {
        "HOST": "app1",
        "CHECK": "units",
        "TARGETS": json.dumps({"app1": "ansible-look@198.51.100.80"}),
        "KEY": "KEYBODY",
        "KNOWN_HOSTS": "198.51.100.8 ssh-ed25519 AAAA",
        "JUMP_HOST": "jump@198.51.100.8",
        "JUMP_KEY": "JUMPKEYBODY",
        "JUMP2_HOST": "hop@203.0.113.2",
        "JUMP2_KEY": "JUMP2KEYBODY",
        "JUMP2_HOSTS": "ansible-look@198.51.100.80\n",
    }

    @staticmethod
    def _missing(address: str) -> str:
        return (
            f"No ED25519 host key is known for {address} and you have requested strict "
            "checking.\nHost key verification failed.\n"
        )

    def _hop_of(self, raw: str, env: dict[str, str]) -> str:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 255, raw

        _, text = client.look_at(env, runner)
        self.assertIn("look_ssh_fail_reason=hostkey\n", text)
        for address in ("198.51.100.8", "198.51.100.80", "203.0.113.2", "known for"):
            self.assertNotIn(address, text, (raw, address))
        return next(
            word.partition("=")[2] for word in text.split() if word.startswith("look_ssh_fail_hop=")
        )

    def test_a_missing_host_key_names_the_hop_whose_address_it_names(self) -> None:
        env = self.HOSTKEY_ENV
        self.assertEqual(self._hop_of(self._missing("198.51.100.80"), env), "target")
        self.assertEqual(self._hop_of(self._missing("198.51.100.8"), env), "jump")
        self.assertEqual(self._hop_of(self._missing("203.0.113.2"), env), "jump2")

    def test_a_changed_host_key_and_a_port_form_name_the_hop_too(self) -> None:
        changed = (
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
            "Offending ED25519 key in /tmp/x/known_hosts:3\n"
            "Host key for 198.51.100.80 has changed and you have requested strict checking.\n"
            "Host key verification failed.\n"
        )
        self.assertEqual(self._hop_of(changed, self.HOSTKEY_ENV), "target")
        ported = self._missing("[198.51.100.8]:2222")
        self.assertEqual(self._hop_of(ported, self.HOSTKEY_ENV), "jump")

    def test_a_longer_address_is_not_taken_for_a_shorter_one(self) -> None:
        # The jump is 198.51.100.8 and the target 198.51.100.80: each is its own hop.
        env = {**self.HOSTKEY_ENV, "JUMP2_HOSTS": ""}
        self.assertEqual(self._hop_of(self._missing("198.51.100.80"), env), "target")
        self.assertEqual(self._hop_of(self._missing("198.51.100.8"), env), "jump")

    def test_an_address_of_no_hop_in_the_chain_stays_unknown(self) -> None:
        env = {**self.HOSTKEY_ENV, "JUMP2_HOSTS": ""}
        # jump2 is not in this chain, so its address names no hop; nor does a stranger's.
        self.assertEqual(self._hop_of(self._missing("203.0.113.2"), env), "unknown")
        self.assertEqual(self._hop_of(self._missing("192.0.2.9"), env), "unknown")
        self.assertEqual(self._hop_of("Host key verification failed.\n", env), "unknown")

    def test_edge1_and_edget_name_their_own_hop(self) -> None:
        edge1 = {
            "HOST": "edge1",
            "CHECK": "units",
            "TARGETS": json.dumps({"edge1": "ansible-look@198.51.100.8"}),
            "KEY": "K",
            "KNOWN_HOSTS": "x",
            "JUMP_HOST": "jump@198.51.100.8",
            "JUMP_KEY": "J",
        }
        self.assertEqual(self._hop_of(self._missing("198.51.100.8"), edge1), "target")
        edget = {
            **edge1,
            "HOST": "edget",
            "TARGETS": json.dumps({"edget": "ansible-look@203.0.113.2"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "J2",
        }
        self.assertEqual(self._hop_of(self._missing("203.0.113.2"), edget), "target")
        self.assertEqual(self._hop_of(self._missing("198.51.100.8"), edget), "jump")

    def test_a_clean_exit_carries_no_failure_field(self) -> None:
        env = {**ClientTests.ENV}
        _, text = client.look_at(env, Recorder("active\n"))
        self.assertNotIn("look_ssh_fail", text)


KEY_A = "ssh-ed25519 " + "A" * 68
KEY_B = "ssh-ed25519 " + "B" * 68
KEY_C = "ssh-ed25519 " + "C" * 68


def _known_hosts_of(env: dict[str, str], committed: str) -> str:
    """The text of the known_hosts file the one ssh call is given (read before it is removed)."""
    seen: list[str] = []

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        option = next(a for a in argv if a.startswith("UserKnownHostsFile="))
        seen.append(Path(option.partition("=")[2]).read_text())
        return 0, "ok\n"

    client.look_at(env, runner, committed)
    return seen[0]


class CommittedHostKeyTests(unittest.TestCase):
    """The look also trusts the committed public keys, by host name, never by address.

    The control: a committed key is written to the temporary known_hosts only under the address
    of the hop of that name (the target, edge1 as the first jump, edget as the second), so a line
    for one host never vouches for another host's address, and the file holds no address.
    """

    ENV = {
        "HOST": "app1",
        "CHECK": "units",
        "TARGETS": json.dumps(
            {"app1": "ansible-look@198.51.100.8", "ops1": "ansible-look@10.0.0.7"}
        ),
        "KEY": "KEYBODY",
        "KNOWN_HOSTS": "198.51.100.7 ssh-ed25519 SECRETLINE",
        "JUMP_HOST": "jump@203.0.113.1",
        "JUMP_KEY": "JUMPKEYBODY",
    }

    def test_the_target_gets_its_committed_key_under_its_address_beside_the_secret(self) -> None:
        text = _known_hosts_of(self.ENV, f"app1 {KEY_A}\n")
        lines = text.splitlines()
        self.assertIn("198.51.100.7 ssh-ed25519 SECRETLINE", lines)
        self.assertIn(f"198.51.100.8 {KEY_A}", lines)

    def test_another_hosts_line_is_never_written_under_this_hosts_address(self) -> None:
        text = _known_hosts_of(self.ENV, f"ops1 {KEY_B}\napp1 {KEY_A}\n")
        self.assertNotIn(KEY_B, text)
        self.assertEqual(text.count(KEY_A), 1)

    def test_the_first_jump_is_edge1_and_the_second_is_edget(self) -> None:
        env = {
            **self.ENV,
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "J2",
            "JUMP2_HOSTS": "ansible-look@198.51.100.8\n",
        }
        text = _known_hosts_of(env, f"edge1 {KEY_A}\nedget {KEY_B}\napp1 {KEY_C}\n")
        lines = text.splitlines()
        self.assertIn(f"203.0.113.1 {KEY_A}", lines)
        self.assertIn(f"203.0.113.2 {KEY_B}", lines)
        self.assertIn(f"198.51.100.8 {KEY_C}", lines)

    def test_a_hop_the_chain_does_not_use_gets_nothing(self) -> None:
        # No second hop for this address: edget's committed key is not written at all.
        text = _known_hosts_of({**self.ENV, "JUMP2_HOST": "hop@203.0.113.2"}, f"edget {KEY_B}\n")
        self.assertNotIn(KEY_B, text)
        self.assertNotIn("203.0.113.2", text)

    def test_edge1_and_edget_as_targets_get_their_own_key(self) -> None:
        edge1 = {
            **self.ENV,
            "HOST": "edge1",
            "TARGETS": json.dumps({"edge1": "ansible-look@203.0.113.1"}),
        }
        self.assertIn(f"203.0.113.1 {KEY_A}", _known_hosts_of(edge1, f"edge1 {KEY_A}\n"))
        edget = {
            **self.ENV,
            "HOST": "edget",
            "TARGETS": json.dumps({"edget": "ansible-look@203.0.113.2"}),
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "J2",
        }
        text = _known_hosts_of(edget, f"edge1 {KEY_A}\nedget {KEY_B}\n")
        self.assertIn(f"203.0.113.1 {KEY_A}", text.splitlines())
        self.assertIn(f"203.0.113.2 {KEY_B}", text.splitlines())

    def test_with_nothing_committed_the_file_is_the_secret_alone(self) -> None:
        text = _known_hosts_of(self.ENV, "# nothing yet\n\n")
        self.assertEqual(text, "198.51.100.7 ssh-ed25519 SECRETLINE\n")

    def test_a_malformed_committed_file_is_refused_and_repeats_nothing(self) -> None:
        bad = (
            f"mx1 {KEY_A}",  # never a look host
            f"198.51.100.8 {KEY_A}",  # an address, not a name
            f"app1 {KEY_A}\napp1 {KEY_B}",  # two lines for one host
            "app1 ssh-rsa " + "A" * 68,  # not ed25519
            "app1 ssh-ed25519 " + "A" * 40,  # a short body
            f"app1 {KEY_A} trailing",  # anything after the key
            f"app1,198.51.100.8 {KEY_A}",  # an address smuggled in the name field
            f"@cert-authority app1 {KEY_A}",  # a marker
            f"app1 {KEY_A}\r",  # a stray carriage return is not whitespace here
        )
        for text in bad:
            recorder = Recorder()
            code, out = client.look_at(self.ENV, recorder, text)
            self.assertEqual((code, recorder.calls), (2, []), text)
            self.assertEqual(out, "host-look refused: the-committed-host-keys-are-malformed\n")

    def test_the_committed_file_in_the_repository_is_well_formed_and_holds_no_address(self) -> None:
        text = client.COMMITTED_HOST_KEYS.read_text()
        keys = client.parse_committed(text)
        self.assertLessEqual(set(keys), set(look.HOSTS))
        self.assertNotIn("mx1", keys)
        self.assertNotRegex(text, r"\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f]*:")

    def test_the_key_shape_is_the_one_the_role_pins(self) -> None:
        role = (ROOT / "ansible/roles/host_look/vars/main.yml").read_text()
        shape = re.search(r"^host_look_key_shape: '(.*)'$", role, re.MULTILINE)
        self.assertIsNotNone(shape)
        assert shape is not None  # noqa: S101 (narrows the type for mypy)
        self.assertEqual(client.KEY_SHAPE, shape.group(1))


# The last controller run, one record per step place (ws#4173): the record of a run is the closed
# step list of the controller, and a step key of any other name is never printed.
LAST_RUN = {
    "status": "stopped",
    "approvalId": "a3",
    "tenantId": TENANT,
    "ran": [f"{TENANT}/confirm-register-assignment", f"{TENANT}/{SECRET_FILE}"],
    "skipped": [f"{TENANT}/escrow-stack-passphrase"],
    "notApplicable": [f"{TENANT}/create-database"],
    "stoppedAt": {"key": f"{TENANT}/render-host-secrets", "reason": "step-failed"},
    "reportFailures": 0,
}


def _controller_output(records: Sequence[dict[str, object]]) -> str:
    text = _journal_text("provisioning-controller.service", [json.dumps(r) for r in records])

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if argv[0] == look.JOURNALCTL and argv[2] == "provisioning-controller.service":
            return 0, text
        return hostile_runner(argv, timeout)

    return look.run_check("controller-pass", runner, HostileFiles())


# The provisioning service's container, read for one fact (ws#4749): whether the owner login's
# secret file is mounted in it. The inspect answers with the format's own words, or with nothing.
PROVISIONING = look.PORTAL_STACK_CONTAINERS["provisioning"]


def _secret_runner(*, running: bool, answer: str, code: int = 0) -> look.Runner:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if tuple(argv) == (look.DOCKER, "ps", "--format", "{{.Names}}"):
            return 0, (f"{PROVISIONING}\n" if running else "")
        if tuple(argv[:2]) == (look.DOCKER, "inspect") and look.OWNER_SECRET_FORMAT in argv:
            return code, answer
        return hostile_runner(argv, timeout)

    return runner


def _secret_fields(runner: look.Runner) -> dict[str, str]:
    text = look.run_check("container-health", runner, HostileFiles())
    return dict(allowed_lines("container-health", text))


class Town2FactTests(unittest.TestCase):
    """The facts added for the Town 2 issues. Each is red before its change, green after."""

    def test_the_last_run_gives_each_known_step_its_place(self) -> None:
        got = dict(allowed_lines("controller-pass", _controller_output([RUN_COMPLETE, LAST_RUN])))
        self.assertEqual(got["controller_last_run_step_confirm_register_assignment"], "ran")
        self.assertEqual(got["controller_last_run_step_escrow_stack_passphrase"], "skipped")
        self.assertEqual(got["controller_last_run_step_create_database"], "not-applicable")
        self.assertEqual(got["controller_last_run_step_render_host_secrets"], "stopped")
        self.assertEqual(got["controller_last_run_step_publish_mail_dns"], "not-reached")

    def test_only_the_last_run_is_reported(self) -> None:
        got = dict(allowed_lines("controller-pass", _controller_output([LAST_RUN, RUN_COMPLETE])))
        self.assertEqual(got["controller_last_run_step_confirm_register_assignment"], "not-reached")
        self.assertEqual(got["controller_last_run_step_create_database"], "not-reached")

    def test_no_run_prints_no_step_place(self) -> None:
        text = _controller_output([])
        self.assertNotIn("controller_last_run_step_", text)

    def test_a_step_key_outside_the_list_is_never_printed(self) -> None:
        text = _controller_output([LAST_RUN])
        self.assertNotIn(TENANT, text)
        self.assertNotIn(SECRET_FILE, text)

    def test_every_step_place_is_a_field_of_the_check(self) -> None:
        text = _controller_output([LAST_RUN])
        for step in look.CONTROLLER_STEPS:
            self.assertIn(f"controller_last_run_step_{look._slug(step)}: ", text)

    def test_the_secret_mount_is_yes_when_the_destination_is_mounted(self) -> None:
        got = _secret_fields(_secret_runner(running=True, answer="checked owner-secret\n"))
        self.assertEqual(got["provisioning_owner_login_secret_mounted"], "yes")

    def test_the_secret_mount_is_no_when_the_destination_is_not_mounted(self) -> None:
        got = _secret_fields(_secret_runner(running=True, answer="checked\n"))
        self.assertEqual(got["provisioning_owner_login_secret_mounted"], "no")

    def test_the_secret_mount_is_not_running_when_the_container_is_not(self) -> None:
        got = _secret_fields(_secret_runner(running=False, answer=""))
        self.assertEqual(got["provisioning_owner_login_secret_mounted"], "not-running")

    def test_an_inspect_that_fails_is_unreadable(self) -> None:
        got = _secret_fields(_secret_runner(running=True, answer="", code=1))
        self.assertEqual(got["provisioning_owner_login_secret_mounted"], "unreadable")

    def test_text_that_is_not_the_format_is_unreadable_and_never_printed(self) -> None:
        hostile = "checked owner-secret " + " ".join(PLANTS)
        text = look.run_check(
            "container-health",
            _secret_runner(running=True, answer=hostile + "\n"),
            HostileFiles(),
        )
        self.assertIn("provisioning_owner_login_secret_mounted: unreadable", text)
        for plant in PLANTS:
            self.assertNotIn(plant, text)

    def test_the_format_reads_the_destination_of_mounts_and_nothing_else(self) -> None:
        fmt = look.OWNER_SECRET_FORMAT
        self.assertIn(".Mounts", fmt)
        self.assertIn(".Destination", fmt)
        self.assertIn(look.OWNER_FILE_MOUNT, fmt)
        for forbidden in (".Source", ".Name", ".Env", ".Labels", ".HostConfig", ".Config"):
            self.assertNotIn(forbidden, fmt)
        look.assert_read_only(look.NamedContainers(fmt))

    def test_the_guard_accepts_only_the_exact_format_words(self) -> None:
        self.assertIsNotNone(look._OWNER_SECRET_LINE.fullmatch("checked"))
        self.assertIsNotNone(look._OWNER_SECRET_LINE.fullmatch("checked owner-secret"))
        self.assertIsNone(look._OWNER_SECRET_LINE.fullmatch("checked owner-secret PLANT"))


SHIPPED_AT = 1765700000
VERIFIED_AT = 1765699000
FAILED_AT = 1765600000
BACKUP_METRICS = (
    "# HELP control_plane_backup_last_success_timestamp_seconds Unix time of the last success.\n"
    "# TYPE control_plane_backup_last_success_timestamp_seconds gauge\n"
    f'control_plane_backup_last_success_timestamp_seconds{{stage="shipped_offsite"}} {SHIPPED_AT}\n'
    "control_plane_backup_last_success_timestamp_seconds"
    f'{{stage="verified_on_host"}} {VERIFIED_AT}\n'
    f'control_plane_backup_last_success_timestamp_seconds{{stage="{TENANT}"}} 1\n'
)
BACKUP_FAILURE = (
    "# HELP control_plane_backup_last_failure_timestamp_seconds Unix time of a failure.\n"
    "# TYPE control_plane_backup_last_failure_timestamp_seconds gauge\n"
    f"control_plane_backup_last_failure_timestamp_seconds {FAILED_AT}\n"
)


def _stamp(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


STATUS_UPTIME_TEXT = json.dumps(
    {
        "window_days": 90,
        "generated_at": "2026-12-20T02:00:30Z",
        "endpoints": [
            {
                "endpoint_key": f"sites_{TENANT}",
                "samples": 129_600,
                "successes": 129_500,
                "uptime_percent": 99.9229,
                "expected_samples": 129_600,
                "coverage_percent": 100.0,
                "first_sample": "2026-09-21T02:00:00Z",
            },
            {
                "endpoint_key": "test_test",
                "samples": 1_000,
                "successes": 1_000,
                "uptime_percent": 100.0,
                "expected_samples": 129_600,
                "coverage_percent": 0.77,
                "first_sample": "2026-12-19T02:00:00Z",
            },
        ],
    }
)


class StatusUptimeTests(unittest.TestCase):
    """The 90-day report's fixed numbers only: no endpoint name, no path. Red before the check,
    green after."""

    def _fields(self, text: str) -> dict[str, str]:
        out = look.Out(look.SCHEMAS["status-uptime"])
        look.fmt_status_uptime(out, [look.Raw(0, ("ok", text))])
        return dict(allowed_lines("status-uptime", out.text()))

    def test_prints_the_bounds_and_counts_and_never_a_name(self) -> None:
        fields = self._fields(STATUS_UPTIME_TEXT)
        self.assertEqual(fields["status_uptime_state"], "ok")
        self.assertEqual(fields["status_uptime_endpoints"], "2")
        self.assertEqual(fields["status_uptime_window_days"], "90")
        self.assertEqual(fields["status_uptime_min_samples"], "1000")
        self.assertEqual(fields["status_uptime_min_uptime_percent"], "99.9229")
        self.assertEqual(fields["status_uptime_max_uptime_percent"], "100.0000")
        self.assertEqual(fields["status_uptime_min_coverage_percent"], "0.77")
        self.assertNotIn(TENANT, str(fields))
        self.assertNotIn("test_test", str(fields))

    def test_a_report_of_another_shape_prints_malformed_and_nothing_else(self) -> None:
        fields = self._fields('{"endpoints": 3}')
        self.assertEqual(fields, {"status_uptime_state": "malformed"})

    def test_an_absent_report_prints_its_state_word(self) -> None:
        out = look.Out(look.SCHEMAS["status-uptime"])
        look.fmt_status_uptime(out, [look.Raw(0, ("absent", ""))])
        self.assertEqual(
            dict(allowed_lines("status-uptime", out.text())), {"status_uptime_state": "absent"}
        )


SIGNIN_SETTINGS_TEXT = json.dumps(
    {
        "ownerOrgId": "org-example-owner",
        "projectId": "prj-example",
        "prospectOrgId": "org-example-prospect",
        "clientIds": {
            "console": "cli-example-a",
            "portal": "cli-example-b",
            "prospect": "cli-example-c",
        },
        "tenantOrgIds": {"tnt-example-a": "org-example-1", "tnt-example-b": "org-example-2"},
    }
)
SIGNIN_NEEDLES = (
    "tnt-example-a",
    "tnt-example-b",
    "org-example-1",
    "org-example-2",
    "org-example-owner",
    "org-example-prospect",
    "cli-example-a",
    "cli-example-b",
    "cli-example-c",
    "prj-example",
)


def _signin_text(state: str, text: str) -> str:
    out = look.Out(look.SCHEMAS["etc-branchleft"])
    look._signin_settings(out, look.Raw(0, (state, text)))
    return out.text()


class SigninSettingsTests(unittest.TestCase):
    """The sign-in settings: whether the sign-up application's ids are named and how many tenant ids
    the file names, never an id, a name or any text of the file. Red before the formatter, green
    after."""

    def _fields(self, state: str, text: str) -> dict[str, str]:
        return dict(allowed_lines("etc-branchleft", _signin_text(state, text)))

    def test_a_good_file_names_both_prospect_ids_and_counts_the_tenants(self) -> None:
        self.assertEqual(
            self._fields("ok", SIGNIN_SETTINGS_TEXT),
            {
                "signin_settings_status": "ok",
                "signin_settings_prospect_org": "true",
                "signin_settings_prospect_client": "true",
                "signin_settings_tenants": "2",
            },
        )

    def test_two_tenants_print_a_count_and_no_name_or_id(self) -> None:
        text = _signin_text("ok", SIGNIN_SETTINGS_TEXT)
        self.assertEqual(self._fields("ok", SIGNIN_SETTINGS_TEXT)["signin_settings_tenants"], "2")
        self.assertNotIn("fields_rejected", text)
        for needle in SIGNIN_NEEDLES:
            self.assertNotIn(needle, text)

    def test_a_file_with_no_prospect_keys_is_ok_and_both_booleans_are_false(self) -> None:
        text = json.dumps({"ownerOrgId": "org-example-owner", "tenantOrgIds": {}})
        self.assertEqual(
            self._fields("ok", text),
            {
                "signin_settings_status": "ok",
                "signin_settings_prospect_org": "false",
                "signin_settings_prospect_client": "false",
                "signin_settings_tenants": "0",
            },
        )

    def test_an_empty_prospect_id_is_not_named(self) -> None:
        text = json.dumps({"prospectOrgId": "", "clientIds": {"prospect": ""}, "tenantOrgIds": {}})
        fields = self._fields("ok", text)
        self.assertEqual(fields["signin_settings_prospect_org"], "false")
        self.assertEqual(fields["signin_settings_prospect_client"], "false")

    def test_malformed_json_or_the_wrong_shape_prints_malformed_and_nothing_else(self) -> None:
        for text in (
            "{not json",
            '["org-example-1"]',
            json.dumps({"tenantOrgIds": ["org-example-1"]}),
            json.dumps({"ownerOrgId": "org-example-owner"}),
        ):
            with self.subTest(text=text):
                self.assertEqual(self._fields("ok", text), {"signin_settings_status": "malformed"})
                self.assertNotIn("org-example", _signin_text("ok", text))

    def test_an_absent_or_unreadable_file_prints_its_state_word_alone(self) -> None:
        self.assertEqual(self._fields("absent", ""), {"signin_settings_status": "absent"})
        self.assertEqual(self._fields("unreadable", ""), {"signin_settings_status": "unreadable"})
        self.assertEqual(self._fields("too-large", ""), {"signin_settings_status": "too-large"})

    def test_the_check_reads_the_sign_in_settings_last_so_earlier_positions_hold(self) -> None:
        steps = look.CHECKS["etc-branchleft"]
        self.assertEqual(steps[-1], look.Fact("identity-check"))
        self.assertEqual(steps[-2], look.Fact("identity-outcome"))
        self.assertEqual(steps[-3], look.Fact("signin-settings"))
        self.assertEqual(steps[-4], look.Fact("owners"))

    def test_the_planted_values_reach_no_output_and_the_fields_are_counts(self) -> None:
        text = look.run_check("etc-branchleft", hostile_runner, HostileFiles())
        self.assertNotIn(TENANT, text)
        self.assertNotIn(IP, text)
        fields = dict(allowed_lines("etc-branchleft", text))
        self.assertEqual(fields["signin_settings_tenants"], "1")

    def test_the_prospect_url_is_stat_only_and_the_role_names_the_same_files(self) -> None:
        self.assertEqual(
            dict(look.SECRET_STAT_FILES)["control_plane_prospect_url"],
            "/etc/branchleft/control-plane/prospect-database-url",
        )
        look.assert_read_only(
            look.SecretStat("/etc/branchleft/control-plane/prospect-database-url")
        )
        roles = (ROOT / "ansible/roles/control_plane_db/vars/main.yml").read_text(encoding="utf-8")
        self.assertIn("control_plane_db_config_dir: /etc/branchleft/control-plane", roles)
        self.assertIn(
            "control_plane_db_prospect_credential_file: "
            "'{{ control_plane_db_config_dir }}/prospect-database-url'",
            roles,
        )
        self.assertIn(
            "control_plane_db_outputs_file: "
            "'{{ control_plane_db_config_dir }}/identity-outputs.json'",
            roles,
        )


OUTCOME_WORDS = (
    "running", "clean", "hostname", "token", "drift", "failed", "tenants", "restart", "other",
)  # fmt: skip
RUN_KINDS = (
    "organisation", "project", "role", "application", "grant", "smtp", "user", "text", "policy",
    "restriction",
)  # fmt: skip
OUTCOME_CANARY = "CANARY-run-7431"


def _outcome_text(outcome: object, kinds: object, exit_code: object) -> str:
    return json.dumps({"outcome": outcome, "kinds": kinds, "exit": exit_code})


def _outcome_out(state: str, text: str) -> str:
    out = look.Out(look.SCHEMAS["etc-branchleft"])
    look._identity_outcome(out, look.Raw(0, (state, text)))
    return out.text()


def _outcome_fields(state: str, text: str) -> dict[str, str]:
    return dict(allowed_lines("etc-branchleft", _outcome_out(state, text)))


def _outcome_expected(outcome: str, exit_text: str, kinds: Sequence[str]) -> dict[str, str]:
    fields = {
        "signin_run_status": "ok",
        "signin_run_outcome": outcome,
        "signin_run_exit": exit_text,
    }
    for kind in RUN_KINDS:
        fields[f"signin_run_kind_{kind}"] = "true" if kind in kinds else "false"
    fields["signin_run_kind_other"] = "true" if set(kinds) - set(RUN_KINDS) else "false"
    return fields


class IdentityOutcomeTests(unittest.TestCase):
    """The identity outcome record the step writes: its outcome word, its exit code and which kinds
    it names, as fixed words and booleans. No name, detail or other text of the file is printed,
    and a file that is absent, malformed or unreadable prints its status alone. Red before the
    formatter, green after."""

    def test_a_drift_record_prints_its_outcome_exit_and_the_kinds_it_names(self) -> None:
        text = _outcome_text("drift", ["application", "user"], 3)
        self.assertEqual(
            _outcome_fields("ok", text),
            _outcome_expected("drift", "3", ["application", "user"]),
        )

    def test_each_outcome_word_prints_as_itself(self) -> None:
        for word in OUTCOME_WORDS:
            with self.subTest(word=word):
                fields = _outcome_fields("ok", _outcome_text(word, [], 0))
                self.assertEqual(fields["signin_run_outcome"], word)

    def test_an_unknown_outcome_word_prints_unknown_and_never_the_word(self) -> None:
        fields = _outcome_fields("ok", _outcome_text("half-applied", [], 0))
        self.assertEqual(fields["signin_run_outcome"], "unknown")
        self.assertNotIn("half-applied", _outcome_out("ok", _outcome_text("half-applied", [], 0)))

    def test_each_named_kind_prints_true_alone(self) -> None:
        for kind in RUN_KINDS:
            with self.subTest(kind=kind):
                fields = _outcome_fields("ok", _outcome_text("failed", [kind], 1))
                self.assertEqual(fields, _outcome_expected("failed", "1", [kind]))

    def test_an_unknown_kind_sets_the_other_kind_and_is_never_printed(self) -> None:
        text = _outcome_text("tenants", ["widget"], 1)
        fields = _outcome_fields("ok", text)
        self.assertEqual(fields["signin_run_kind_other"], "true")
        self.assertNotIn("widget", _outcome_out("ok", text))

    def test_the_exit_is_an_integer_from_0_to_255_or_none(self) -> None:
        def exit_of(code: object) -> str:
            return _outcome_fields("ok", _outcome_text("clean", [], code))["signin_run_exit"]

        self.assertEqual(exit_of(None), "none")
        self.assertEqual(exit_of(0), "0")
        self.assertEqual(exit_of(255), "255")
        for bad in (256, -1):
            with self.subTest(exit=bad):
                malformed = _outcome_out("ok", _outcome_text("clean", [], bad))
                self.assertEqual(malformed, "signin_run_status: malformed\n")

    def test_a_malformed_file_prints_its_status_alone(self) -> None:
        texts = (
            "{not json",
            "[]",
            _outcome_text(1, [], 0),
            _outcome_text("clean", "application", 0),
            _outcome_text("clean", [1], 0),
            _outcome_text("clean", [], "3"),
            _outcome_text("clean", [], True),
            _outcome_text("clean", [], 1.5),
            json.dumps({"outcome": "clean", "kinds": []}),
            json.dumps({"outcome": "clean", "kinds": [], "exit": 0, "extra": "x"}),
        )
        for text in texts:
            with self.subTest(text=text):
                self.assertEqual(_outcome_out("ok", text), "signin_run_status: malformed\n")

    def test_an_absent_unreadable_or_large_file_prints_its_state_word_alone(self) -> None:
        for state in ("absent", "unreadable", "too-large", "not-regular"):
            with self.subTest(state=state):
                self.assertEqual(_outcome_out(state, ""), f"signin_run_status: {state}\n")

    def test_a_canary_in_the_outcome_and_the_kinds_is_never_printed(self) -> None:
        text = _outcome_text(OUTCOME_CANARY, [OUTCOME_CANARY], 0)
        printed = _outcome_out("ok", text)
        self.assertNotIn(OUTCOME_CANARY, printed)
        self.assertEqual(
            dict(allowed_lines("etc-branchleft", printed))["signin_run_outcome"], "unknown"
        )

    def test_the_check_reads_the_identity_outcome_after_the_sign_in_settings(self) -> None:
        steps = look.CHECKS["etc-branchleft"]
        self.assertEqual(steps[-2], look.Fact("identity-outcome"))
        self.assertEqual(steps[-3], look.Fact("signin-settings"))

    def test_the_fact_is_the_file_the_role_writes_and_the_age_is_left_out(self) -> None:
        self.assertEqual(
            look.FACT_FILES["identity-outcome"],
            ("/var/lib/branchleft/control-plane/identity-outcome.json",),
        )
        role_file = ROOT / "ansible/roles/control_plane/tasks/_identity.yml"
        role = role_file.read_text(encoding="utf-8")
        self.assertIn("control_plane_identity_state_dir: /var/lib/branchleft/control-plane", role)
        self.assertNotIn("signin_run_age_minutes", look.SCHEMAS["etc-branchleft"])


class IdentityCheckTests(unittest.TestCase):
    """What the read-only identity check found: its exit code and a word for each kind of object,
    never a name and never any other text of the file."""

    def _text(self, state: str, text: str) -> str:
        out = look.Out(look.SCHEMAS["etc-branchleft"])
        look._identity_check(out, look.Raw(0, (state, text)))
        return out.text()

    def _fields(self, state: str, text: str) -> dict[str, str]:
        return dict(allowed_lines("etc-branchleft", self._text(state, text)))

    def test_each_kind_says_whether_it_would_be_created_differs_both_or_neither(self) -> None:
        text = json.dumps(
            {"exit": 3, "create": ["application", "role"], "differs": ["application", "text"]}
        )
        self.assertEqual(
            self._fields("ok", text),
            {
                "signin_check_status": "ok",
                "signin_check_exit": "3",
                "signin_check_organisation": "none",
                "signin_check_project": "none",
                "signin_check_role": "create",
                "signin_check_application": "both",
                "signin_check_grant": "none",
                "signin_check_smtp": "none",
                "signin_check_user": "none",
                "signin_check_text": "differs",
                "signin_check_policy": "none",
                "signin_check_restriction": "none",
                "signin_check_other": "none",
            },
        )

    def test_a_kind_outside_the_list_is_other_and_is_never_printed(self) -> None:
        text = json.dumps({"exit": 3, "create": [TENANT], "differs": ["idp"]})
        printed = self._text("ok", text)
        self.assertEqual(self._fields("ok", text)["signin_check_other"], "both")
        self.assertNotIn(TENANT, printed)
        self.assertNotIn("idp", printed)
        self.assertNotIn("fields_rejected", printed)

    def test_a_clean_check_reads_zero_and_every_kind_none(self) -> None:
        fields = self._fields("ok", json.dumps({"exit": 0, "create": [], "differs": []}))
        self.assertEqual(fields.pop("signin_check_status"), "ok")
        self.assertEqual(fields.pop("signin_check_exit"), "0")
        self.assertEqual(set(fields.values()), {"none"})

    def test_any_other_shape_is_malformed_and_nothing_else(self) -> None:
        good: dict[str, object] = {"exit": 3, "create": ["role"], "differs": []}
        for text in (
            "{not json",
            json.dumps([good]),
            json.dumps({**good, "exit": "3"}),
            json.dumps({**good, "exit": True}),
            json.dumps({**good, "exit": None}),
            json.dumps({**good, "exit": 256}),
            json.dumps({**good, "exit": -1}),
            json.dumps({**good, "create": "role"}),
            json.dumps({**good, "differs": [{"role": 1}]}),
            json.dumps({**good, "extra": 1}),
            json.dumps({"exit": 3, "create": []}),
        ):
            with self.subTest(text=text):
                self.assertEqual(self._fields("ok", text), {"signin_check_status": "malformed"})

    def test_a_missing_file_prints_its_state_word_alone(self) -> None:
        for state in ("absent", "unreadable", "too-large"):
            self.assertEqual(self._fields(state, ""), {"signin_check_status": state})

    def test_the_role_writes_the_file_and_the_token_the_look_reads(self) -> None:
        role = (ROOT / "ansible/roles/control_plane/tasks/_identity.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("control_plane_identity_state_dir: /var/lib/branchleft/control-plane", role)
        self.assertIn("'{{ control_plane_identity_state_dir }}/identity-check.json'", role)
        self.assertIn("'{{ control_plane_identity_state_dir }}/zitadel-state'", role)
        self.assertIn("'{{ control_plane_identity_pat_dir }}/reconciler.pat'", role)
        self.assertEqual(
            look.FACT_FILES["identity-check"],
            ("/var/lib/branchleft/control-plane/identity-check.json",),
        )
        self.assertEqual(
            dict(look.SECRET_STAT_FILES)["control_plane_signin_token"],
            "/var/lib/branchleft/control-plane/zitadel-state/reconciler.pat",
        )
        for paths in look.FACT_FILES.values():
            self.assertFalse([path for path in paths if path.endswith(".pat")])

    def test_the_trial_mail_list_is_looked_at_where_the_role_writes_it(self) -> None:
        settings = (ROOT / "ansible/roles/control_plane/vars/main.yml").read_text(encoding="utf-8")
        self.assertIn(
            "control_plane_lifecycle_config_dir: /etc/branchleft/demo-lifecycle\n", settings
        )
        self.assertIn("'{{ control_plane_lifecycle_config_dir }}/arrival-accounts'\n", settings)
        path = "/etc/branchleft/demo-lifecycle/arrival-accounts"
        self.assertEqual(dict(look.SECRET_STAT_FILES)["demo_lifecycle_mail_list"], path)
        for paths in look.FACT_FILES.values():
            self.assertNotIn(path, paths)


def _backup_fields(metrics: tuple[str, str], now: float) -> dict[str, str]:
    out = look.Out(look.SCHEMAS["backup-status"])
    look._backup_status(out, look.Raw(0, ("ok", metrics[0], "ok", metrics[1])), now)
    return dict(allowed_lines("backup-status", out.text()))


class BackupStatusTests(unittest.TestCase):
    """The newest stored portal copy's age and the backup timer's last results, read from the
    program's own metric files on ops1. Red before the check, green after."""

    def test_the_check_reads_exactly_the_two_metric_files(self) -> None:
        self.assertEqual(
            look.FACT_FILES["backup-status"],
            (
                f"{look.BACKUP_METRICS_DIR}/control_plane_backup.prom",
                f"{look.BACKUP_METRICS_DIR}/control_plane_backup_failed.prom",
            ),
        )
        for path in look.FACT_FILES["backup-status"]:
            look.assert_fact_path(path, "backup-status")

    def test_the_program_writes_the_two_files_this_check_reads(self) -> None:
        files_dir = ROOT / "ansible" / "roles" / "control_plane_backup" / "files"
        program = (files_dir / "branchleft_control_plane_backup.py").read_text()
        self.assertIn(f'METRICS_DIR = pathlib.Path("{look.BACKUP_METRICS_DIR}")', program)
        self.assertIn('METRICS_FILE = "control_plane_backup.prom"', program)
        self.assertIn('FAILED_METRICS_FILE = "control_plane_backup_failed.prom"', program)
        success = "control_plane_backup_last_success_timestamp_seconds"
        failure = "control_plane_backup_last_failure_timestamp_seconds"
        self.assertIn(f'SUCCESS_METRIC = "{success}"', program)
        self.assertIn(f'FAILURE_METRIC = "{failure}"', program)

    def test_the_check_is_one_named_read_and_no_command(self) -> None:
        self.assertEqual(look.CHECKS["backup-status"], (look.Fact("backup-status"),))

    def test_the_age_of_the_newest_copy_is_whole_hours_from_its_ship_time(self) -> None:
        now = SHIPPED_AT + 5 * 3600 + 1800
        got = _backup_fields((BACKUP_METRICS, BACKUP_FAILURE), now)
        self.assertEqual(got["backup_metrics_status"], "ok")
        self.assertEqual(got["backup_shipped_offsite_last"], _stamp(SHIPPED_AT))
        self.assertEqual(got["backup_shipped_offsite_age_hours"], "5")
        self.assertEqual(got["backup_verified_on_host_last"], _stamp(VERIFIED_AT))
        self.assertEqual(got["backup_failure_status"], "ok")
        self.assertEqual(got["backup_failure_last"], _stamp(FAILED_AT))
        self.assertEqual(got["backup_failed_after_last_ship"], "false")

    def test_the_shipped_copy_digest_is_printed_when_the_program_recorded_it(self) -> None:
        digest = "ab" * 32
        metrics = BACKUP_METRICS + (
            f'control_plane_backup_last_shipped_sha256{{sha256="{digest}"}} 1\n'
        )
        got = _backup_fields((metrics, BACKUP_FAILURE), SHIPPED_AT + 3600)
        self.assertEqual(got["backup_shipped_offsite_sha256"], digest)

    def test_no_recorded_digest_prints_none(self) -> None:
        got = _backup_fields((BACKUP_METRICS, BACKUP_FAILURE), SHIPPED_AT + 3600)
        self.assertEqual(got["backup_shipped_offsite_sha256"], "none")

    def test_a_failure_after_the_last_copy_is_flagged(self) -> None:
        later = f"control_plane_backup_last_failure_timestamp_seconds {SHIPPED_AT + 60}\n"
        got = _backup_fields((BACKUP_METRICS, later), SHIPPED_AT + 3600)
        self.assertEqual(got["backup_failed_after_last_ship"], "true")

    def test_absent_metric_files_print_their_state_and_no_time(self) -> None:
        out = look.Out(look.SCHEMAS["backup-status"])
        look._backup_status(out, look.Raw(0, ("absent", "", "absent", "")), SHIPPED_AT)
        got = dict(allowed_lines("backup-status", out.text()))
        self.assertEqual(
            got, {"backup_metrics_status": "absent", "backup_failure_status": "absent"}
        )

    def test_no_shipped_copy_prints_none_and_no_age(self) -> None:
        only_verified = "".join(
            line for line in BACKUP_METRICS.splitlines(True) if "shipped_offsite" not in line
        )
        got = _backup_fields((only_verified, ""), SHIPPED_AT + 3600)
        self.assertEqual(got["backup_shipped_offsite_last"], "none")
        self.assertNotIn("backup_shipped_offsite_age_hours", got)

    def test_text_outside_the_two_metric_lines_is_never_printed(self) -> None:
        out = look.Out(look.SCHEMAS["backup-status"])
        look._backup_status(
            out, look.Raw(0, ("ok", BACKUP_METRICS, "ok", BACKUP_FAILURE)), SHIPPED_AT
        )
        text = out.text()
        self.assertNotIn(TENANT, text)
        self.assertNotIn("stage=", text)

    def test_the_check_runs_through_run_check_with_the_planted_files(self) -> None:
        class Planted(look.Files):
            def fact(self, name: str) -> look.Raw:
                if name != "backup-status":
                    raise AssertionError(name)
                return look.Raw(0, ("ok", BACKUP_METRICS, "ok", BACKUP_FAILURE))

        text = look.run_check("backup-status", hostile_runner, Planted())
        self.assertIn("backup_shipped_offsite_last: ", text)
        for line in text.splitlines():
            name, _, value = line.partition(": ")
            self.assertTrue(look.field_ok(look.SCHEMAS["backup-status"], name, value), line)


MEMINFO = (
    "MemTotal:       16384000 kB\n"
    "MemFree:          100000 kB\n"
    "MemAvailable:    8192000 kB\n"
    "SwapTotal:       2097148 kB\n"
    "SwapFree:        2097000 kB\n"
    "HugePages_Total:       0\n"
)
GIB = 1024**3


class ResourcesTests(unittest.TestCase):
    """Memory, swap and the three filesystems' totals and free bytes, read by one named read with
    no command. Red before the check, green after."""

    def _fields(self, raw: look.Raw) -> dict[str, str]:
        out = look.Out(look.SCHEMAS["resources"])
        look._resources(out, raw)
        return dict(allowed_lines("resources", out.text()))

    def test_the_check_reads_meminfo_and_the_three_filesystems_only(self) -> None:
        self.assertEqual(
            look.FACT_FILES["resources"],
            ("/proc/meminfo", "/", "/var/backups", "/var/lib/docker"),
        )
        for path in look.FACT_FILES["resources"]:
            look.assert_fact_path(path, "resources")

    def test_the_check_is_one_named_read_and_no_command(self) -> None:
        self.assertEqual(look.CHECKS["resources"], (look.Fact("resources"),))

    def test_the_root_path_is_allowed_for_this_read_only(self) -> None:
        look.assert_fact_path("/", "resources")
        for name in ("", "backup-status", "owners"):
            with self.subTest(name), self.assertRaises(look.NotReadOnly):
                look.assert_fact_path("/", name)

    def test_memory_and_swap_are_whole_mib_from_kib(self) -> None:
        raw = look.Raw(
            0,
            (
                "ok",
                MEMINFO,
                f"ok {100 * GIB} {50 * GIB}",
                f"ok {10 * GIB} {GIB}",
                f"ok {20 * GIB} {2 * GIB}",
            ),
        )
        got = self._fields(raw)
        self.assertEqual(got["mem_total_mib"], "16000")
        self.assertEqual(got["mem_available_mib"], "8000")
        self.assertEqual(got["swap_total_mib"], "2047")
        self.assertEqual(got["swap_free_mib"], "2047")
        self.assertEqual(got["disk_root_total_mib"], str(100 * 1024))
        self.assertEqual(got["disk_root_free_mib"], str(50 * 1024))
        self.assertEqual(got["disk_var_backups_total_mib"], str(10 * 1024))
        self.assertEqual(got["disk_var_backups_free_mib"], "1024")
        self.assertEqual(got["disk_var_lib_docker_total_mib"], str(20 * 1024))
        self.assertEqual(got["disk_var_lib_docker_free_mib"], "2048")

    def test_an_absent_path_prints_absent_and_no_number(self) -> None:
        raw = look.Raw(
            0,
            (
                "ok",
                MEMINFO,
                f"ok {GIB} {GIB}",
                "absent none none",
                "unreadable none none",
            ),
        )
        got = self._fields(raw)
        self.assertEqual(got["disk_var_backups_total_mib"], "absent")
        self.assertEqual(got["disk_var_backups_free_mib"], "absent")
        self.assertEqual(got["disk_var_lib_docker_total_mib"], "absent")
        self.assertEqual(got["disk_var_lib_docker_free_mib"], "absent")

    def test_an_unreadable_meminfo_prints_absent_for_its_four_keys(self) -> None:
        raw = look.Raw(0, ("absent", "", f"ok {GIB} {GIB}", "absent none none", "absent none none"))
        got = self._fields(raw)
        for key in ("mem_total_mib", "mem_available_mib", "swap_total_mib", "swap_free_mib"):
            self.assertEqual(got[key], "absent")

    def test_text_outside_the_fixed_fields_is_never_printed(self) -> None:
        hostile = look.Raw(
            0,
            (
                "ok",
                f"MemTotal: {TENANT} kB\nMemAvailable: {IP} kB\n{SECRET_PATH}\n",
                f"ok {GIB} {TENANT}",
                f"ok {GIB} {GIB}",
                f"ok {GIB} {GIB}",
            ),
        )
        out = look.Out(look.SCHEMAS["resources"])
        look._resources(out, hostile)
        text = out.text()
        for planted in (TENANT, IP, SECRET_PATH):
            self.assertNotIn(planted, text)
        self.assertIn("mem_total_mib: absent", text)

    def test_the_check_runs_through_run_check_with_planted_files(self) -> None:
        class Planted(look.Files):
            def fact(self, name: str) -> look.Raw:
                if name != "resources":
                    raise AssertionError(name)
                return look.Raw(
                    0,
                    ("ok", MEMINFO, f"ok {GIB} {GIB}", "absent none none", "absent none none"),
                )

        text = look.run_check("resources", hostile_runner, Planted())
        self.assertIn("mem_total_mib: 16000", text)
        for line in text.splitlines():
            name, _, value = line.partition(": ")
            self.assertTrue(look.field_ok(look.SCHEMAS["resources"], name, value), line)

    def test_a_real_read_gives_integers_or_absent_for_a_missing_path(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as scratch:
            meminfo = Path(scratch) / "meminfo"
            meminfo.write_text(MEMINFO)
            missing = str(Path(scratch) / "no-such-directory")
            with mock.patch.dict(
                look.FACT_FILES,
                {"resources": (str(meminfo), scratch, missing, scratch)},
            ):
                raw = look.Files().fact("resources")
        self.assertEqual(raw.lines[0], "ok")
        self.assertIn("MemTotal:", raw.lines[1])
        self.assertEqual(raw.lines[3], "absent none none")
        self.assertRegex(raw.lines[4], r"^ok \d+ \d+$")


class SecretFileModeTests(unittest.TestCase):
    """Mode, owner, group and age of each host-only secret file, from its metadata alone. The file
    is never opened. Red before the check, green after."""

    def test_the_check_is_one_secret_stat_per_listed_file(self) -> None:
        self.assertEqual(
            look.CHECKS["secret-file-mode"],
            tuple(look.SecretStat(path) for _slug, path in look.SECRET_STAT_FILES),
        )

    def test_only_the_listed_paths_pass_the_read_only_rules(self) -> None:
        for _slug, path in look.SECRET_STAT_FILES:
            look.assert_read_only(look.SecretStat(path))
        for path in ("/etc/branchleft/secrets/stripe-live-key", "/etc/passwd"):
            with self.subTest(path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.SecretStat(path))

    def test_the_listed_paths_are_the_roles_paths(self) -> None:
        paths = dict(look.SECRET_STAT_FILES)
        self.assertEqual(paths["edge_env"], "/etc/branchleft/edge.env")
        edge = (ROOT / "ansible/roles/edge_stack/vars/main.yml").read_text(encoding="utf-8")
        self.assertIn("edge_stack_env_file: /etc/branchleft/edge.env", edge)
        tunnel = (ROOT / "ansible/roles/tunnel_account/vars/main.yml").read_text(encoding="utf-8")
        self.assertIn("tunnel_account_key_dir: /etc/branchleft/db-tunnel", tunnel)
        self.assertIn("tunnel_account_key_file: '{{ tunnel_account_key_dir }}/id_ed25519'", tunnel)

    def test_the_stat_never_opens_the_file(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as scratch:
            secret = Path(scratch) / "x.env"
            secret.write_text("TOKEN=planted\n", encoding="utf-8")
            secret.chmod(0o600)
            with (
                mock.patch("builtins.open", side_effect=AssertionError("opened")),
                mock.patch.object(Path, "read_bytes", side_effect=AssertionError("read")),
                mock.patch.object(Path, "read_text", side_effect=AssertionError("read")),
            ):
                raw = look.Files().secret_stat(str(secret))
        self.assertEqual(raw.code, 0)
        mode, _uid, _gid, mtime = raw.lines[0].split()
        self.assertEqual(mode, "0600")
        self.assertTrue(mtime.isdigit())

    def test_a_symlink_at_a_listed_path_is_not_regular(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "real.env"
            target.write_text("TOKEN=planted\n", encoding="utf-8")
            target.chmod(0o600)
            link = Path(scratch) / "link.env"
            link.symlink_to(target)
            raw = look.Files().secret_stat(str(link))
        self.assertEqual(raw.code, 3)
        out = look.Out(look.SCHEMAS["secret-file-mode"])
        look.fmt_secret_file_mode(out, [raw] * len(look.SECRET_STAT_FILES))
        self.assertIn("_state: not-regular", out.text())
        self.assertNotIn("_mode:", out.text())

    def test_an_absent_file_prints_absent_and_no_mode(self) -> None:
        out = look.Out(look.SCHEMAS["secret-file-mode"])
        look.fmt_secret_file_mode(out, [look.Raw(1)] * len(look.SECRET_STAT_FILES))
        text = out.text()
        self.assertEqual(text.count("_state: absent"), len(look.SECRET_STAT_FILES))
        self.assertNotIn("_mode:", text)

    def test_a_present_file_prints_mode_owner_group_and_age_days(self) -> None:
        import time

        slug, _path = look.SECRET_STAT_FILES[0]
        results = [look.Raw(1)] * len(look.SECRET_STAT_FILES)
        results[0] = look.Raw(0, (f"0600 0 0 {int(time.time()) - 3 * 86400}",))
        out = look.Out(look.SCHEMAS["secret-file-mode"])
        look.fmt_secret_file_mode(out, results)
        fields = dict(allowed_lines("secret-file-mode", out.text()))
        self.assertEqual(fields[f"secret_{slug}_state"], "present")
        self.assertEqual(fields[f"secret_{slug}_mode"], "0600")
        self.assertEqual(fields[f"secret_{slug}_owner"], "0")
        self.assertEqual(fields[f"secret_{slug}_group"], "0")
        self.assertEqual(fields[f"secret_{slug}_age_days"], "3")

    def test_every_printed_line_is_allowed_by_the_schema(self) -> None:
        out = look.Out(look.SCHEMAS["secret-file-mode"])
        look.fmt_secret_file_mode(out, [look.Raw(0, ("0400 0 0 0",))] * len(look.SECRET_STAT_FILES))
        for line in out.text().splitlines():
            name, _, value = line.partition(": ")
            self.assertTrue(look.field_ok(look.SCHEMAS["secret-file-mode"], name, value), line)


class DockerUserChainTests(unittest.TestCase):
    """The docker-user-chain check: the policy unit is watched, and the verdict is the checks
    module's own. Red is a chain that lacks an owned rule; green is the policy's own listing."""

    POLICY = (
        Path(__file__).resolve().parents[1]
        / "roles/deploy_tooling/files/branchleft_docker_user_policy.py"
    )
    CHECKS = (
        Path(__file__).resolve().parents[1] / "roles/deploy_tooling/library/deploy_tooling_chain.py"
    )

    def _listing(
        self, drop: int | None = None, variant: str = "standard", db_host: str | None = None
    ) -> str:
        """The DOCKER-USER listing the policy's own rules give, one rule optionally left out.

        db_host, when given, is the database host the chain's accept is written for (the one the
        settings file gives an app host); without it the program's own literal is used.
        """
        import dataclasses
        import importlib.util

        spec = importlib.util.spec_from_file_location("deploy_tooling_chain", self.CHECKS)
        if spec is None or spec.loader is None:
            self.fail("the checks module cannot be loaded from its file")
        checks = importlib.util.module_from_spec(spec)
        import sys

        sys.modules["deploy_tooling_chain"] = checks
        spec.loader.exec_module(checks)
        literals = checks.read_literals(self.POLICY.read_text(encoding="utf-8"))
        if db_host is not None:
            literals = dataclasses.replace(literals, db_host=db_host)
        chain = next(
            item
            for item in checks.policies(literals, variant)
            if item.family == "iptables" and item.chain == "DOCKER-USER"
        )
        lines = ["-N DOCKER-USER"]
        for index, owned in enumerate(chain.owned):
            if index != drop:
                lines.append(f"-A DOCKER-USER {checks.render(owned.rule)}")
        return "\n".join(lines) + "\n"

    def _verdict(self, listing: str, code: int = 0, drop_in: str | None = None) -> dict[str, str]:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            self.assertEqual(tuple(argv), look.DOCKER_USER_ARGV)
            return code, listing

        # Without a settings file named, the check looks at a path that does not exist, so the
        # program's own literal stands; a test that names one writes it to a temporary file.
        with (
            mock.patch.object(look, "POLICY_PROGRAM_PATH", str(self.POLICY)),
            mock.patch.object(look, "CHAIN_MODULE_PATH", str(self.CHECKS)),
            mock.patch.object(
                look, "POLICY_DB_HOST_FILE_PATH", drop_in or "/nonexistent/policy-db-host"
            ),
        ):
            text = look.run_check("docker-user-chain", runner)
        return dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)

    def test_the_unit_and_the_chain_listing_are_the_closed_ones(self) -> None:
        self.assertIn("branchleft-docker-user-policy.service", look.UNITS)
        self.assertEqual(
            look.DOCKER_USER_ARGV, (look.IPTABLES, "-t", "filter", "-S", "DOCKER-USER")
        )
        self.assertIn("docker-user-chain", look.CHECKS)

    def test_a_listing_with_no_docker_user_rule_missing_is_intact(self) -> None:
        got = self._verdict(self._listing())
        self.assertEqual(got["docker_user_chain"], "intact")
        self.assertEqual(got["docker_user_variant"], "standard")

    def test_sabotage_a_chain_missing_the_policy_is_red(self) -> None:
        # Sabotage: the first owned rule (the established accept) is left out: reopened.
        listing = self._listing(drop=0)
        got = self._verdict(listing)
        self.assertNotEqual(got["docker_user_chain"], "intact")
        self.assertEqual(got["docker_user_chain"], "reopened")

    def test_an_appt1_shaped_host_is_intact_against_its_settings_file(self) -> None:
        # appt1: the program's literal is the estate's database host, its settings file gives the
        # tenant ring's, and the chain carries the accept for the tenant host. Judged on the file.
        with tempfile.TemporaryDirectory() as directory:
            drop_in = Path(directory) / "policy-db-host"
            drop_in.write_text("10.20.1.200\n", encoding="utf-8")
            listing = self._listing(db_host="10.20.1.200")
            got = self._verdict(listing, drop_in=str(drop_in))
        self.assertEqual(got["docker_user_chain"], "intact")
        self.assertEqual(got["docker_user_variant"], "standard")

    def test_an_appt1_shaped_chain_with_no_settings_file_is_reopened(self) -> None:
        # Without the settings file the check expects the program's literal, so a tenant accept is a
        # reopened chain: the host would be reported, not passed.
        got = self._verdict(self._listing(db_host="10.20.1.200"))
        self.assertEqual(got["docker_user_chain"], "reopened")

    def test_the_settings_file_path_is_the_one_the_role_writes_and_the_program_reads(self) -> None:
        import yaml

        role = Path(__file__).resolve().parents[1] / "roles" / "deploy_tooling"
        variables = yaml.safe_load((role / "vars" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(
            variables["deploy_tooling_policy_db_host_path"], look.POLICY_DB_HOST_FILE_PATH
        )
        program = (role / "files" / "branchleft_docker_user_policy.py").read_text(encoding="utf-8")
        self.assertIn(f'DB_HOST_FILE = "{look.POLICY_DB_HOST_FILE_PATH}"', program)

    def test_a_failed_listing_is_cannot_check_and_no_rule_text_is_printed(self) -> None:
        got = self._verdict("", code=1)
        self.assertEqual(got["docker_user_chain"], "cannot-check")
        self.assertEqual(got["docker_user_listing_exit"], "1")
        self.assertEqual(
            set(got),
            {
                "docker_user_listing_exit",
                "docker_user_chain",
                "docker_user_variant",
                "docker_user_policy_rules",
                "docker_user_foreign_rules",
            },
        )


class DemoEgressChainTests(unittest.TestCase):
    """The demo-egress-chain check: eight fixed listings, one per chain per family. Green is the
    fence the role's verify.yml asserts; a host without the fence is not-installed, exit 0. Words
    and counts only: no rule text is ever printed."""

    ROLE_VERIFY = (
        Path(__file__).resolve().parents[1] / "roles/demo1_egress_spool/molecule/default/verify.yml"
    )
    # The rule text `iptables -S` prints for each chain, the same shapes verify.yml asserts.
    # These are the IPv4 listings, with the default reject type `iptables -S` prints after REJECT.
    CHAIN_TEXT = {
        look.DEMO_EGRESS_CHAIN: (
            f"-N {look.DEMO_EGRESS_CHAIN}\n"
            f"-A {look.DEMO_EGRESS_CHAIN} -i docker0 ! -o docker0 -j REJECT"
            " --reject-with icmp-port-unreachable\n"
            f"-A {look.DEMO_EGRESS_CHAIN} -i br-+ ! -o br-+ -j REJECT"
            " --reject-with icmp-port-unreachable\n"
        ),
        look.DEMO_INPUT_CHAIN: (
            f"-N {look.DEMO_INPUT_CHAIN}\n"
            f"-A {look.DEMO_INPUT_CHAIN} -j REJECT --reject-with icmp-port-unreachable\n"
        ),
        "DOCKER-USER": (
            f"-N DOCKER-USER\n-A DOCKER-USER -j {look.DEMO_EGRESS_CHAIN}\n"
            "-A DOCKER-USER -j RETURN\n"
        ),
        "INPUT": (
            "-P INPUT ACCEPT\n"
            f"-A INPUT -i docker0 -j {look.DEMO_INPUT_CHAIN}\n"
            f"-A INPUT -i br-+ -j {look.DEMO_INPUT_CHAIN}\n"
        ),
    }
    MISSING = (1, "No chain/target/match by that name.\n")

    def _text(self, argv: tuple[str, ...]) -> str:
        """One listing's text as `iptables -S` prints it: IPv6 names its reject type icmp6."""
        text = self.CHAIN_TEXT[argv[-1]]
        if argv[0] == look.IP6TABLES:
            return text.replace("icmp-port-unreachable", "icmp6-port-unreachable")
        return text

    def _good(self) -> dict[tuple[str, ...], tuple[int, str]]:
        """The fence as installed, in both families: every listing present and in order."""
        return {argv: (0, self._text(argv)) for argv in look.DEMO_EGRESS_ARGVS}

    def _verdict(self, outputs: dict[tuple[str, ...], tuple[int, str]]) -> dict[str, str]:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            self.assertIn(tuple(argv), look.DEMO_EGRESS_ARGVS)
            code, text = outputs[tuple(argv)]
            return code, text

        text = look.run_check("demo-egress-chain", runner)
        return dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)

    def _with(
        self, tool: str, chain: str, code: int, text: str
    ) -> dict[tuple[str, ...], tuple[int, str]]:
        """The installed fence with one family's one chain listing replaced."""
        outputs = self._good()
        outputs[(tool, "-t", "filter", "-S", chain)] = (code, text)
        return outputs

    def test_the_check_is_registered_and_its_argvs_are_the_closed_listing_set(self) -> None:
        self.assertIn("demo-egress-chain", look.CHECKS)
        self.assertEqual(len(look.DEMO_EGRESS_ARGVS), 8)
        self.assertTrue(set(look.DEMO_EGRESS_ARGVS) <= look.FIREWALL_LISTING_ARGVS)

    def test_the_names_are_the_role_verify_names(self) -> None:
        # The constants are the role's own names, as its verify.yml spells them.
        text = self.ROLE_VERIFY.read_text(encoding="utf-8")
        self.assertIn(look.DEMO_EGRESS_CHAIN, text)
        self.assertIn(look.DEMO_INPUT_CHAIN, text)
        self.assertIn("DOCKER-USER, -j, BRANCHLEFT-DEMO-EGRESS", text)
        self.assertEqual(look.DEMO_JUMP_FIRST, "-A DOCKER-USER -j BRANCHLEFT-DEMO-EGRESS")

    def test_an_installed_fence_in_both_families_is_installed(self) -> None:
        got = self._verdict(self._good())
        self.assertEqual(got["demo_egress_fence"], "installed")
        for word in look.DEMO_FAMILY_WORDS:
            self.assertEqual(got[f"demo_egress_{word}_jump_first"], "yes")
            self.assertEqual(got[f"demo_egress_{word}_deny_last"], "yes")
            self.assertEqual(got[f"demo_input_{word}_deny_last"], "yes")
            self.assertEqual(got[f"demo_input_{word}_jumps"], "2")
            self.assertEqual(got[f"demo_egress_{word}_rules"], "2")
            self.assertEqual(got[f"demo_input_{word}_rules"], "1")

    def test_the_real_suffixed_listings_say_installed_in_each_family(self) -> None:
        # Each family's deny-last text carries the reject type iptables prints by default.
        v4 = self._text((look.IPTABLES, "-t", "filter", "-S", look.DEMO_EGRESS_CHAIN))
        v6 = self._text((look.IP6TABLES, "-t", "filter", "-S", look.DEMO_EGRESS_CHAIN))
        self.assertIn("-j REJECT --reject-with icmp-port-unreachable", v4)
        self.assertIn("-j REJECT --reject-with icmp6-port-unreachable", v6)
        got = self._verdict(self._good())
        self.assertEqual(got["demo_egress_fence"], "installed")
        self.assertEqual(got["demo_egress_v4_deny_last"], "yes")
        self.assertEqual(got["demo_egress_v6_deny_last"], "yes")
        self.assertEqual(got["demo_input_v4_deny_last"], "yes")
        self.assertEqual(got["demo_input_v6_deny_last"], "yes")

    def test_a_v6_egress_chain_with_no_deny_rule_is_not_yes(self) -> None:
        # The IPv6 egress chain has no deny rule at all: deny-last reads `no` and the fence is
        # incomplete, while the IPv4 family on the same host still reads `yes`.
        text = f"-N {look.DEMO_EGRESS_CHAIN}\n-A {look.DEMO_EGRESS_CHAIN} -j RETURN\n"
        got = self._verdict(self._with(look.IP6TABLES, look.DEMO_EGRESS_CHAIN, 0, text))
        self.assertEqual(got["demo_egress_fence"], "incomplete")
        self.assertEqual(got["demo_egress_v6_deny_last"], "no")
        self.assertEqual(got["demo_egress_v4_deny_last"], "yes")

    def test_a_host_without_the_fence_is_not_installed(self) -> None:
        outputs = {
            argv: (
                self.MISSING
                if argv[-1] in (look.DEMO_EGRESS_CHAIN, look.DEMO_INPUT_CHAIN)
                else (0, self._text(argv))
            )
            for argv in look.DEMO_EGRESS_ARGVS
        }
        got = self._verdict(outputs)
        self.assertEqual(got["demo_egress_fence"], "not-installed")
        self.assertEqual(got["demo_egress_v4_chain"], "absent")
        self.assertEqual(got["demo_egress_v6_chain"], "absent")
        self.assertNotIn("demo_egress_v4_listing_exit", got)

    def test_a_jump_that_is_not_first_is_incomplete(self) -> None:
        jump = f"-A DOCKER-USER -j {look.DEMO_EGRESS_CHAIN}\n"
        text = f"-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n{jump}"
        got = self._verdict(self._with(look.IPTABLES, "DOCKER-USER", 0, text))
        self.assertEqual(got["demo_egress_fence"], "incomplete")
        self.assertEqual(got["demo_egress_v4_jump_first"], "no")
        self.assertEqual(got["demo_egress_v6_jump_first"], "yes")

    def test_a_deny_that_is_not_last_is_incomplete(self) -> None:
        text = (
            f"-N {look.DEMO_EGRESS_CHAIN}\n"
            f"-A {look.DEMO_EGRESS_CHAIN} -i br-+ ! -o br-+ -j REJECT"
            " --reject-with icmp6-port-unreachable\n"
            f"-A {look.DEMO_EGRESS_CHAIN} -i docker0 ! -o docker0 -j REJECT"
            " --reject-with icmp6-port-unreachable\n"
            f"-A {look.DEMO_EGRESS_CHAIN} -j RETURN\n"
        )
        got = self._verdict(self._with(look.IP6TABLES, look.DEMO_EGRESS_CHAIN, 0, text))
        self.assertEqual(got["demo_egress_fence"], "incomplete")
        self.assertEqual(got["demo_egress_v6_deny_last"], "no")
        self.assertEqual(got["demo_egress_v4_deny_last"], "yes")

    def test_sabotage_a_missing_input_jump_is_incomplete(self) -> None:
        text = f"-P INPUT ACCEPT\n-A INPUT -i docker0 -j {look.DEMO_INPUT_CHAIN}\n"
        got = self._verdict(self._with(look.IPTABLES, "INPUT", 0, text))
        self.assertEqual(got["demo_egress_fence"], "incomplete")
        self.assertEqual(got["demo_input_v4_jumps"], "1")

    def test_a_listing_that_cannot_be_read_is_cannot_check(self) -> None:
        got = self._verdict(
            self._with(look.IPTABLES, look.DEMO_EGRESS_CHAIN, 4, "some other failure\n")
        )
        self.assertEqual(got["demo_egress_fence"], "cannot-check")
        self.assertEqual(got["demo_egress_v4_listing_exit"], "4")

    def test_no_rule_text_or_interface_name_is_printed(self) -> None:
        got = self._verdict(self._good())
        printed = "\n".join(got.values())
        for secret in ("-A ", "docker0", "br-+", "REJECT", "RETURN", "BRANCHLEFT"):
            self.assertNotIn(secret, printed)
        self.assertEqual(
            set(got),
            {
                "demo_egress_fence",
                *(f"demo_egress_{w}_chain" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_input_{w}_chain" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_egress_{w}_jump_first" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_input_{w}_jumps" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_egress_{w}_rules" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_input_{w}_rules" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_egress_{w}_deny_last" for w in look.DEMO_FAMILY_WORDS),
                *(f"demo_input_{w}_deny_last" for w in look.DEMO_FAMILY_WORDS),
            },
        )


# The answer of the settings read: migration recorded, columns, table, role, UPDATE, DELETE.
SETTINGS_OUT = "1|9|1|1|0|0\n"
HISTORY_OUT = "12\n"


class PortalDbLookTests(unittest.TestCase):
    """The `portal-db-look` check: the migration count, the UTC time of the last migration and
    whether the approval table exists, read as the `look` login by one fixed statement. The
    password is read by psql from the file the stack mounts (PGPASSFILE), never from an argument,
    and no row data is printed."""

    ANSWER = "9|2026-12-06T06:57:59Z|1"

    def test_the_argument_list_is_the_fixed_read_as_the_look_login(self) -> None:
        argv = look.PORTAL_DB_LOOK_ARGV
        self.assertIn(argv, look.PORTAL_DB_ARGVS)
        self.assertIn("--username=look", argv)
        self.assertIn("PGPASSFILE=/run/look/pgpass", argv)
        self.assertIn("--user", argv)
        self.assertEqual(argv[argv.index("--user") + 1], "postgres")
        self.assertNotIn("postgres", [a for a in argv if a.startswith("--username")])
        joined = " ".join(argv)
        self.assertNotIn("POSTGRES_PASSWORD", joined)
        self.assertNotRegex(joined, r"(?i)password=(?!/run/look/pgpass)")

    def test_the_query_reads_only_the_migration_table_and_the_catalog(self) -> None:
        query = look.PORTAL_DB_LOOK_QUERY.lower()
        self.assertIsNone(re.search(r"\b(insert|update|delete|create|alter|grant)\b", query))
        self.assertIn("drizzle.__drizzle_migrations", query)

    def test_the_answer_prints_the_level_the_time_and_the_table_flag(self) -> None:
        out = look.Out(look.SCHEMAS["portal-db-look"])
        look.fmt_portal_db_look(out, (look.Raw(0, (self.ANSWER,)),))
        self.assertEqual(
            out.text(),
            "portal_db_look_status: read\n"
            "portal_db_look_migrations: 9\n"
            "portal_db_look_last_migration: 2026-12-06T06:57:59Z\n"
            "portal_db_look_approval_table: true\n",
        )

    def test_a_row_value_or_an_odd_answer_prints_unreadable_and_nothing_of_it(self) -> None:
        for answer in ("9|2026-12-06T06:57:59Z|1|Jane Example", "ERROR: x", "9|none"):
            with self.subTest(answer=answer):
                out = look.Out(look.SCHEMAS["portal-db-look"])
                look.fmt_portal_db_look(out, (look.Raw(0, (answer,)),))
                self.assertEqual(out.text(), "portal_db_look_status: unreadable\n")
                self.assertNotIn("Jane", out.text())

    def test_the_check_prints_only_its_allowed_fields(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv) == look.PORTAL_DB_LOOK_ARGV:
                return 0, self.ANSWER + "\n"
            return hostile_runner(argv, timeout)

        text = look.run_check("portal-db-look", runner, HostileFiles())
        self.assertNotIn("fields_rejected", text)
        self.assertEqual(
            {name for name, _ in allowed_lines("portal-db-look", text)},
            {
                "portal_db_look_status",
                "portal_db_look_migrations",
                "portal_db_look_last_migration",
                "portal_db_look_approval_table",
            },
        )

    # Sabotage: a row value reaching the output is what the output-schema test must refuse.

    def test_sabotage_a_row_value_in_the_answer_is_refused_by_the_schema(self) -> None:
        out = look.Out(look.SCHEMAS["portal-db-look"])
        out.put("portal_db_look_status", "read")
        out.put("portal_db_look_migrations", "Jane Example")
        self.assertEqual(out.rejected, 1)
        self.assertNotIn("Jane", out.text())


class IdentityCountsTests(unittest.TestCase):
    """The `identity-counts` check: how many organisations and people the sign-in service holds,
    when they were made, and how many came through its own sign-up forms, as counts and dates.

    Two fixed statements run in the database container, against the `zitadel` database's event log
    (`eventstore.events2`). They select counts and dates only, so no name, login, id, domain or
    payload can reach the output. A failed read, a missing table or an odd answer prints
    `identity_counts_status: unreadable` and nothing else.
    """

    COUNTS_OUT = "2|1|2026-12-01T10:00:00Z|4|1|2026-12-10T09:00:00Z|1|1|2|2026-12-10T09:00:00Z"
    DAYS_OUT = (
        "2026-12-10 orgs=0 people=1 form=1\n"
        "2026-12-03 orgs=1 people=0 form=1\n"
        "2026-11-22 orgs=1 people=1 form=0"
    )

    def test_the_two_reads_are_fixed_argument_lists_into_the_zitadel_database(self) -> None:
        for argv in (look.IDENTITY_COUNTS_ARGV, look.IDENTITY_DAYS_ARGV):
            with self.subTest(argv=argv[-1][-40:]):
                self.assertEqual(argv[:5], (look.DOCKER, "exec", "control-plane-db-1", "sh", "-c"))
                self.assertIn("--dbname=zitadel", argv[5])
                self.assertIn("default_transaction_read_only=on", argv[5])
                self.assertIn('"$POSTGRES_PASSWORD"', argv[5])
                self.assertIn("ON_ERROR_STOP=1", argv[5])
                self.assertIn(argv, look.IDENTITY_DB_ARGVS)

    def test_the_database_is_one_of_a_closed_set_of_two(self) -> None:
        self.assertEqual(look.IDENTITY_DATABASES, frozenset({"portal", "zitadel"}))
        for database in ("postgres", "template1", "", "zitadel; drop table x"):
            with self.subTest(database=database), self.assertRaises(ValueError):
                look._identity_db_argv("select 1", database)
        self.assertIn("--dbname=portal", look._identity_db_argv("select 1", "portal")[5])

    def test_the_queries_name_no_write_statement(self) -> None:
        for query in (look.IDENTITY_COUNTS_QUERY, look.IDENTITY_DAYS_QUERY):
            with self.subTest(query=query[:30]):
                bare = re.sub(r"'[^']*'", "''", query)
                writes = r"\b(insert|update|delete|alter|drop|grant|truncate|create)\b"
                self.assertIsNone(re.search(writes, bare, re.I))

    def test_the_queries_count_exactly_the_made_and_removed_events(self) -> None:
        for event in (
            "'org.added'",
            "'org.removed'",
            "'user.human.added'",
            "'user.human.selfregistered'",
            "'user.machine.added'",
            "'user.removed'",
        ):
            with self.subTest(event=event):
                self.assertIn(event, look.IDENTITY_COUNTS_QUERY)
        self.assertIn("creator = 'LOGIN'", look.IDENTITY_COUNTS_QUERY)
        self.assertIn("FROM eventstore.events2", look.IDENTITY_COUNTS_QUERY)
        self.assertIn("interval '60 days'", look.IDENTITY_DAYS_QUERY)
        self.assertIn("LIMIT 60", look.IDENTITY_DAYS_QUERY)

    def test_the_answer_prints_counts_and_dates_only(self) -> None:
        out = look.Out(look.SCHEMAS["identity-counts"])
        look.fmt_identity_counts(
            out,
            (look.Raw(0, (self.COUNTS_OUT,)), look.Raw(0, tuple(self.DAYS_OUT.splitlines()))),
        )
        got = dict(allowed_lines("identity-counts", out.text()))
        self.assertEqual(got["identity_counts_status"], "read")
        self.assertEqual(got["identity_orgs_made"], "2")
        self.assertEqual(got["identity_orgs_removed"], "1")
        self.assertEqual(got["identity_orgs_last_made"], "2026-12-01T10:00:00Z")
        self.assertEqual(got["identity_people_made"], "4")
        self.assertEqual(got["identity_people_and_machines_removed"], "1")
        self.assertEqual(got["identity_people_last_made"], "2026-12-10T09:00:00Z")
        self.assertEqual(got["identity_machines_made"], "1")
        self.assertEqual(got["identity_orgs_made_by_form"], "1")
        self.assertEqual(got["identity_people_made_by_form"], "2")
        self.assertEqual(got["identity_form_last_made"], "2026-12-10T09:00:00Z")
        self.assertEqual(got["identity_day_01"], "2026-12-10 orgs=0 people=1 form=1")
        self.assertEqual(got["identity_day_03"], "2026-11-22 orgs=1 people=1 form=0")
        self.assertEqual(len(got), 11 + 3)

    def test_an_empty_log_is_unreadable_and_never_a_zero(self) -> None:
        out = look.Out(look.SCHEMAS["identity-counts"])
        look.fmt_identity_counts(
            out, (look.Raw(0, ("0|0|none|0|0|none|0|0|0|none",)), look.Raw(0, ()))
        )
        self.assertEqual(out.text(), "identity_counts_status: unreadable\n")

    def test_nothing_made_by_a_form_or_lately_prints_zero_and_none(self) -> None:
        out = look.Out(look.SCHEMAS["identity-counts"])
        line = "1|0|2026-10-01T10:00:00Z|1|0|2026-10-01T10:00:00Z|1|0|0|none"
        look.fmt_identity_counts(out, (look.Raw(0, (line,)), look.Raw(0, ())))
        got = dict(allowed_lines("identity-counts", out.text()))
        self.assertEqual(got["identity_orgs_made_by_form"], "0")
        self.assertEqual(got["identity_people_made_by_form"], "0")
        self.assertEqual(got["identity_form_last_made"], "none")
        self.assertFalse(any(name.startswith("identity_day_") for name in got))

    def test_a_failed_read_or_an_odd_answer_prints_unreadable_and_nothing_else(self) -> None:
        cases = (
            (look.Raw(1), look.Raw(0, ())),
            (look.Raw(0, ('ERROR:  relation "events2" does not exist',)), look.Raw(0, ())),
            (look.Raw(0, ("2|1|2026-12-01|4",)), look.Raw(0, ())),
            (look.Raw(0, (self.COUNTS_OUT,)), look.Raw(1)),
            (look.Raw(0, (self.COUNTS_OUT,)), look.Raw(0, ("2026-12-10 orgs=x people=1 form=1",))),
            (look.Raw(0, (self.COUNTS_OUT,)), look.Raw(0, ("2026-12-10 orgs=0 people=1",))),
        )
        for flags, days in cases:
            with self.subTest(flags=flags.lines[:1], days=days.lines[:1]):
                out = look.Out(look.SCHEMAS["identity-counts"])
                look.fmt_identity_counts(out, (flags, days))
                self.assertEqual(out.text(), "identity_counts_status: unreadable\n")

    def test_more_than_sixty_day_lines_is_unreadable(self) -> None:
        days = tuple(f"2026-12-{(d % 28) + 1:02d} orgs=1 people=0 form=0" for d in range(61))
        out = look.Out(look.SCHEMAS["identity-counts"])
        look.fmt_identity_counts(out, (look.Raw(0, (self.COUNTS_OUT,)), look.Raw(0, days)))
        self.assertEqual(out.text(), "identity_counts_status: unreadable\n")

    def test_sixty_day_lines_are_numbered_to_sixty(self) -> None:
        days = tuple(f"2026-12-{(d % 28) + 1:02d} orgs=1 people=0 form=0" for d in range(60))
        out = look.Out(look.SCHEMAS["identity-counts"])
        look.fmt_identity_counts(out, (look.Raw(0, (self.COUNTS_OUT,)), look.Raw(0, days)))
        got = dict(allowed_lines("identity-counts", out.text()))
        self.assertIn("identity_day_60", got)
        self.assertNotIn("identity_day_61", got)

    def test_the_check_prints_only_allowed_fields_under_a_hostile_runner(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv) == look.IDENTITY_COUNTS_ARGV:
                return 0, self.COUNTS_OUT
            if tuple(argv) == look.IDENTITY_DAYS_ARGV:
                return 0, self.DAYS_OUT
            return hostile_runner(argv, timeout)

        text = look.run_check("identity-counts", runner, HostileFiles())
        for word in PLANTS:
            self.assertNotIn(word, text)
        self.assertNotIn("fields_rejected", text)
        self.assertEqual(len(allowed_lines("identity-counts", text)), 11 + 3)

    def test_red_then_green_an_allowlist_that_takes_a_write_lets_it_through(self) -> None:
        write = (
            look.DOCKER,
            "exec",
            look.CONTROL_PLANE_DB_CONTAINER,
            "sh",
            "-c",
            "psql -c 'delete from eventstore.events2'",
        )
        # Red: with the write in the allowlist, the write is accepted.
        with mock.patch.object(look, "IDENTITY_DB_ARGVS", look.IDENTITY_DB_ARGVS | {write}):
            look.assert_read_only(look.Run(write))
        # Green: the real allowlist refuses it.
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Run(write))

    def test_the_check_is_in_the_menu_table_the_schema_and_the_formatter_table(self) -> None:
        self.assertIn("identity-counts", look.CHECKS)
        self.assertIn("identity-counts", look.SCHEMAS)
        self.assertIn("identity-counts", look.FORMATTERS)


class PortalSettingsTests(unittest.TestCase):
    """The `portal-settings` check: the migration, the settings columns, the history table, its
    row count and the tenant role's grants on it, read by two fixed statements in the database
    container.

    The read is the migrations read's shape (one container, a read-only session, the password by
    name), so the exec guard refuses any other script, and nothing it prints names a tenant.
    Red then green for the guard is `test_red_then_green_an_allowlist_that_takes_a_write...`.
    """

    def test_the_two_reads_are_fixed_argument_lists_into_the_database_container(self) -> None:
        for argv in (look.PORTAL_SETTINGS_ARGV, look.PORTAL_HISTORY_ARGV):
            with self.subTest(argv=argv[-1][-60:]):
                self.assertEqual(argv[:5], (look.DOCKER, "exec", "control-plane-db-1", "sh", "-c"))
                self.assertIn("default_transaction_read_only=on", argv[5])
                self.assertIn('"$POSTGRES_PASSWORD"', argv[5])
                self.assertIn("ON_ERROR_STOP=1", argv[5])
                self.assertIn(argv, look.PORTAL_DB_ARGVS)

    def test_the_queries_name_no_write_statement(self) -> None:
        # The privilege names are quoted literals that a grant check reads; no statement writes.
        for query in (look.PORTAL_SETTINGS_QUERY, look.PORTAL_HISTORY_QUERY):
            with self.subTest(query=query[:30]):
                bare = re.sub(r"'[^']*'", "''", query)
                writes = r"\b(insert|update|delete|alter|drop|grant|truncate|create)\b"
                self.assertIsNone(re.search(writes, bare, re.I))

    def test_the_migration_hash_is_a_sha256_of_the_file(self) -> None:
        self.assertRegex(look.SETTINGS_MIGRATION_HASH, r"[0-9a-f]{64}\Z")
        self.assertIn(f"hash = '{look.SETTINGS_MIGRATION_HASH}'", look.PORTAL_SETTINGS_QUERY)

    def test_the_answer_prints_facts_and_the_row_count_and_no_name(self) -> None:
        out = look.Out(look.SCHEMAS["portal-settings"])
        flags = look.Raw(0, (SETTINGS_OUT.strip(),))
        look.fmt_portal_settings(out, (flags, look.Raw(0, (HISTORY_OUT.strip(),))))
        got = dict(allowed_lines("portal-settings", out.text()))
        self.assertEqual(got["portal_settings_status"], "read")
        self.assertEqual(got["portal_settings_migration_recorded"], "true")
        self.assertEqual(got["portal_settings_columns_present"], "9")
        self.assertEqual(got["portal_history_table"], "true")
        self.assertEqual(got["portal_history_status"], "read")
        self.assertEqual(got["portal_history_rows"], "12")
        self.assertEqual(got["portal_tenant_role"], "true")
        self.assertEqual(got["portal_tenant_history_update"], "false")
        self.assertEqual(got["portal_tenant_history_delete"], "false")
        self.assertNotIn("tenant", out.text().replace("portal_tenant", ""))

    def test_a_missing_history_table_is_absent_and_prints_no_count(self) -> None:
        out = look.Out(look.SCHEMAS["portal-settings"])
        flags = look.Raw(0, ("0|0|0|0|0|0",))
        look.fmt_portal_settings(out, (flags, look.Raw(3, ())))
        got = dict(allowed_lines("portal-settings", out.text()))
        self.assertEqual(got["portal_history_status"], "absent")
        self.assertEqual(got["portal_settings_migration_recorded"], "false")
        self.assertNotIn("portal_history_rows", got)

    def test_a_grant_on_the_history_is_printed_as_true(self) -> None:
        out = look.Out(look.SCHEMAS["portal-settings"])
        look.fmt_portal_settings(out, (look.Raw(0, ("1|9|1|1|1|0",)), look.Raw(0, ("3",))))
        got = dict(allowed_lines("portal-settings", out.text()))
        self.assertEqual(got["portal_tenant_history_update"], "true")
        self.assertEqual(got["portal_tenant_history_delete"], "false")

    def test_an_error_or_an_odd_answer_prints_unreadable_and_no_text(self) -> None:
        for flags in (
            look.Raw(1),
            look.Raw(0, ("ERROR: password authentication failed",)),
            look.Raw(0, ("1|9|1|1|0",)),
        ):
            with self.subTest(flags=flags.lines[:1]):
                out = look.Out(look.SCHEMAS["portal-settings"])
                look.fmt_portal_settings(out, (flags, look.Raw(0, ("12",))))
                text = out.text()
                self.assertIn("portal_settings_status: unreadable", text)
                self.assertNotIn("password", text)
                self.assertNotIn("ERROR", text)
                self.assertNotIn("portal_settings_migration_recorded", text)

    def test_a_history_count_that_is_not_one_number_is_unreadable_not_printed(self) -> None:
        out = look.Out(look.SCHEMAS["portal-settings"])
        look.fmt_portal_settings(out, (look.Raw(0, ("1|9|1|1|0|0",)), look.Raw(0, ("ERROR: x",))))
        text = out.text()
        self.assertIn("portal_history_status: unreadable", text)
        self.assertNotIn("portal_history_rows", text)

    def test_the_check_prints_only_its_allowed_fields_under_a_hostile_runner(self) -> None:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv) == look.PORTAL_SETTINGS_ARGV:
                return 0, SETTINGS_OUT
            if tuple(argv) == look.PORTAL_HISTORY_ARGV:
                return 0, HISTORY_OUT
            return hostile_runner(argv, timeout)

        text = look.run_check("portal-settings", runner, HostileFiles())
        self.assertIn("portal_history_rows: 12\n", text)
        self.assertNotIn("fields_rejected", text)
        for word in PLANTS:
            self.assertNotIn(word, text)
        self.assertEqual(
            {name for name, _ in allowed_lines("portal-settings", text)},
            {
                "portal_settings_status",
                "portal_settings_migration_recorded",
                "portal_settings_columns_present",
                "portal_history_table",
                "portal_history_status",
                "portal_history_rows",
                "portal_tenant_role",
                "portal_tenant_history_update",
                "portal_tenant_history_delete",
            },
        )

    def test_red_then_green_an_allowlist_that_takes_a_write_lets_it_through(self) -> None:
        write = (
            look.DOCKER,
            "exec",
            look.CONTROL_PLANE_DB_CONTAINER,
            "sh",
            "-c",
            "psql -c 'delete from portal.tenant_history'",
        )
        # Red: with the write in the allowlist, the write is accepted.
        with mock.patch.object(look, "PORTAL_DB_ARGVS", look.PORTAL_DB_ARGVS | {write}):
            look.assert_read_only(look.Run(write))
        # Green: the real allowlist refuses it.
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Run(write))

    def test_any_other_exec_or_a_write_script_is_refused(self) -> None:
        write = (
            look.DOCKER,
            "exec",
            look.CONTROL_PLANE_DB_CONTAINER,
            "sh",
            "-c",
            "psql -c 'delete from portal.tenant_history'",
        )
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Run(write))


CADDY_SAMPLE = """{
\tadmin off
}

(snippet) {
\theader X-Snippet 1
}

tenant-one.example, www.tenant-one.example {
\treverse_proxy 10.20.1.5:8080
}

tenant-two.example {
\treverse_proxy @media 10.20.1.6:9000 {
\t\theader_up Host {upstream_hostport}
\t}
\treverse_proxy https://media.example {
\t\theader_up -Cookie
\t}
}
"""


class NewCheckTests(unittest.TestCase):
    """The two checks added to the host look: the edge's Caddy upstreams and the independent uptime
    collector's sample count. Both are read-only file reads: no command, no write, nothing printed
    but hashes, counts, ports, TCP words and times."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_neither_check_runs_a_command(self) -> None:
        for check in ("edget-caddy-upstreams", "uptime-independent-count"):
            with self.subTest(check=check):
                self.assertTrue(all(not isinstance(s, look.Run) for s in look.CHECKS[check]))
                look.validate_table()

    def test_the_site_blocks_and_their_upstreams_are_parsed_without_matchers_or_snippets(
        self,
    ) -> None:
        sites = look._caddy_sites(CADDY_SAMPLE)
        self.assertEqual(
            sites,
            [
                ("tenant-one.example, www.tenant-one.example", ["10.20.1.5:8080"]),
                ("tenant-two.example", ["10.20.1.6:9000", "https://media.example"]),
            ],
        )

    def test_a_split_upstream_is_host_and_port_and_a_bad_one_is_none(self) -> None:
        self.assertEqual(look._split_upstream("10.20.1.5:8080"), ("10.20.1.5", 8080))
        # Red on main: `isdigit` takes superscript digits, and `int()` then raises.
        for token in (
            "10.20.1.5",
            "10.20.1.5:0",
            "10.20.1.5:99999",
            "{$UPSTREAM}",
            "host:x",
            "10.20.1.5:\u00b2",
            "10.20.1.5:\u0663",
            "10.20.1.5:1\u00b2",
            "10.20.1.5:",
        ):
            with self.subTest(token=token):
                self.assertIsNone(look._split_upstream(token))

    def test_the_probe_connects_only_to_private_ipv4_and_budgets_the_connects(self) -> None:
        with mock.patch.object(socket, "create_connection") as connect:
            self.assertEqual(look._tcp_word("198.51.100.77", 443, [5]), "not-private")
            self.assertEqual(look._tcp_word("media.example", 443, [5]), "not-ipv4")
            self.assertEqual(look._tcp_word("10.20.1.5", 443, [0]), "skipped")
        connect.assert_not_called()

    def test_the_file_is_read_and_printed_as_counts_positions_and_words_only(self) -> None:
        caddyfile = Path(self.tmp.name) / "Caddyfile"
        caddyfile.write_text(CADDY_SAMPLE, encoding="utf-8")
        refused = mock.Mock(side_effect=ConnectionRefusedError)
        with (
            mock.patch.object(look, "EDGE_CADDYFILE", str(caddyfile)),
            mock.patch.object(socket, "create_connection", refused),
        ):
            text = look.run_check("edget-caddy-upstreams", hostile_runner, look.Files())
        fields = allowed_lines("edget-caddy-upstreams", text)
        self.assertIn(("edget_caddy_state", "read"), fields)
        self.assertIn(("edget_caddy_sites", "2"), fields)
        self.assertIn(("edget_caddy_upstreams", "3"), fields)
        self.assertIn(("edget_caddy_upstreams_reachable", "0"), fields)
        self.assertIn(("edget_caddy_upstreams_unreachable", "2"), fields)
        self.assertIn(("edget_caddy_upstreams_unparsed", "1"), fields)
        self.assertIn(("edget_caddy_upstream_1_reachable", "no"), fields)
        self.assertIn(("edget_caddy_upstream_1_tcp", "refused"), fields)
        self.assertIn(("edget_caddy_upstream_3_tcp", "unparsed"), fields)
        self.assertEqual(refused.call_count, 2)
        # No hash, address, site label, host or port is printed: the header rules allow none.
        self.assertFalse([name for name, _ in fields if "hash" in name or "port" in name])
        for private in (
            "tenant-one",
            "tenant-two",
            "media.example",
            "10.20.1.5",
            "10.20.1.6",
            "8080",
            "9000",
        ):
            self.assertNotIn(private, text)

    def test_a_listening_upstream_is_open_and_a_closed_one_is_refused(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            open_port = server.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                closed_port = probe.getsockname()[1]
            budget = [4]
            self.assertEqual(look._tcp_word("127.0.0.1", open_port, budget), "open")
            self.assertEqual(look._tcp_word("127.0.0.1", closed_port, budget), "refused")

    def test_an_upstream_past_the_listing_limit_is_counted_not_listed(self) -> None:
        many = (
            "a.example {\n"
            + "".join(f"\treverse_proxy 10.20.1.{n % 250 + 1}:8080\n" for n in range(205))
            + "}\n"
        )
        caddyfile = Path(self.tmp.name) / "Caddyfile"
        caddyfile.write_text(many, encoding="utf-8")
        refused = mock.Mock(side_effect=ConnectionRefusedError)
        with (
            mock.patch.object(look, "EDGE_CADDYFILE", str(caddyfile)),
            mock.patch.object(socket, "create_connection", refused),
        ):
            text = look.run_check("edget-caddy-upstreams", hostile_runner, look.Files())
        fields = allowed_lines("edget-caddy-upstreams", text)
        self.assertIn(("edget_caddy_upstreams", "205"), fields)
        self.assertIn(("edget_caddy_upstreams_unlisted", "5"), fields)
        self.assertIn(("edget_caddy_upstream_200_tcp", "skipped"), fields)
        self.assertNotIn("edget_caddy_upstream_201_tcp", [name for name, _ in fields])
        self.assertEqual(refused.call_count, look.EDGE_PROBE_LIMIT)

    def test_a_missing_caddyfile_prints_its_state_word_only(self) -> None:
        missing = Path(self.tmp.name) / "absent" / "Caddyfile"
        with mock.patch.object(look, "EDGE_CADDYFILE", str(missing)):
            text = look.run_check("edget-caddy-upstreams", hostile_runner, look.Files())
        self.assertEqual(text, "edget_caddy_state: absent\n")

    def test_the_uptime_count_is_the_samples_of_the_last_day_and_the_newest_time(self) -> None:
        now = int(datetime.now(UTC).timestamp())
        samples = Path(self.tmp.name)
        (samples / "alpha.tsv").write_text(f"{now - 100}\t1\n{now - 90000}\t1\n", encoding="ascii")
        (samples / "beta.tsv").write_text(f"{now - 3600}\t0\n", encoding="ascii")
        (samples / "notes.txt").write_text("ignored\n", encoding="ascii")
        with mock.patch.object(look, "UPTIME_SAMPLES_DIR", str(samples)):
            text = look.run_check("uptime-independent-count", hostile_runner, look.Files())
        fields = dict(allowed_lines("uptime-independent-count", text))
        self.assertEqual(fields["uptime_independent_state"], "read")
        self.assertEqual(fields["uptime_independent_samples_24h"], "2")
        self.assertEqual(fields["uptime_independent_endpoints"], "2")
        self.assertEqual(
            fields["uptime_independent_newest"],
            datetime.fromtimestamp(now - 100, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        self.assertNotIn("alpha", text)
        self.assertNotIn("beta", text)

    def test_an_absent_or_malformed_sample_store_prints_only_its_state(self) -> None:
        with mock.patch.object(look, "UPTIME_SAMPLES_DIR", str(Path(self.tmp.name) / "none")):
            text = look.run_check("uptime-independent-count", hostile_runner, look.Files())
        self.assertEqual(text, "uptime_independent_state: absent\n")
        samples = Path(self.tmp.name)
        (samples / "gamma.tsv").write_text("not a sample line\n", encoding="ascii")
        with mock.patch.object(look, "UPTIME_SAMPLES_DIR", str(samples)):
            text = look.run_check("uptime-independent-count", hostile_runner, look.Files())
        self.assertEqual(text, "uptime_independent_state: unreadable\n")
        self.assertNotIn("gamma", text)

    def test_the_demo1_secret_files_are_listed_and_each_is_a_demo1_holder_row(self) -> None:
        paths = {path for _slug, path in look.SECRET_STAT_FILES}
        demo1 = {
            "/etc/branchleft/broker.env",
            "/etc/branchleft/mail-spool.env",
            "/etc/branchleft/node-exporter-tls/server.key",
            "/etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard",
        }
        self.assertLessEqual(demo1, paths)
        broker = yaml.safe_load(
            (ROOT / "ansible/roles/demo1_build/vars/main.yml").read_text(encoding="utf-8")
        )["demo1_build_broker_env_file"]
        self.assertEqual(broker, "/etc/branchleft/broker.env")
        holders = yaml.safe_load(
            (ROOT / "ansible/roles/demo1_build/vars/main.yml").read_text(encoding="utf-8")
        )["demo1_build_secret_holders"]
        regexes = [row["path_regex"] for row in holders if "path_regex" in row]
        for path in sorted(demo1 - {"/etc/branchleft/broker.env"}):
            with self.subTest(path=path):
                self.assertTrue(any(re.fullmatch(rx, path) for rx in regexes), path)
                look.assert_read_only(look.SecretStat(path))


if __name__ == "__main__":
    unittest.main()


NEW_PORTAL_CHECKS = (
    "portal-billing",
    "portal-documents",
    "portal-controller-grants",
    "portal-placement",
)


def assert_single_select(test: unittest.TestCase, query: str) -> None:
    """Hold a query to one read-only SELECT: no `;`, no write or DDL word outside its literals."""
    bare = re.sub(r"'[^']*'", "''", query)
    test.assertNotIn(";", bare)
    test.assertRegex(bare.lstrip(), r"(?i)\ASELECT\b")
    test.assertIsNone(
        re.search(
            r"(?i)\b(insert|update|delete|alter|drop|grant|revoke|truncate|create|copy|call|do)\b",
            bare,
        )
    )


class PortalNewReadsTests(unittest.TestCase):
    """The four portal reads added for the host look: billing, documents, the controller role's
    grants on the approval tables, and placement. Each is one fixed read of the database container
    (the settings read's shape), prints counts, booleans or fixed identifiers, and names nothing."""

    ARGVS: Sequence[tuple[str, ...]] = (
        look.PORTAL_BILLING_ARGV,
        look.PORTAL_DOCUMENTS_ARGV,
        look.PORTAL_CONTROLLER_GRANTS_ARGV,
        look.PORTAL_PLACEMENT_ARGV,
    )
    QUERIES: Sequence[str] = (
        look.PORTAL_BILLING_QUERY,
        look.PORTAL_DOCUMENTS_QUERY,
        look.PORTAL_CONTROLLER_GRANTS_QUERY,
        look.PORTAL_PLACEMENT_QUERY,
    )

    def run_answer(self, check: str, answer: str, code: int = 0) -> str:
        argv_for = dict(zip(NEW_PORTAL_CHECKS, self.ARGVS, strict=True))[check]

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv) == argv_for:
                return code, answer + "\n"
            return hostile_runner(argv, timeout)

        return look.run_check(check, runner, HostileFiles())

    def test_each_argument_list_is_the_fixed_read_in_the_database_container(self) -> None:
        for argv in self.ARGVS:
            with self.subTest(argv=argv[-1][-60:]):
                self.assertEqual(argv[:5], (look.DOCKER, "exec", "control-plane-db-1", "sh", "-c"))
                self.assertIn("default_transaction_read_only=on", argv[5])
                self.assertIn(argv, look.PORTAL_DB_ARGVS)
                look.assert_read_only(look.Run(argv))

    def test_each_query_is_one_read_only_select_and_the_guard_refuses_a_write(self) -> None:
        for query in self.QUERIES:
            with self.subTest(query=query[:40]):
                assert_single_select(self, query)
        # Red: a query that deletes is refused by the same test.
        with self.assertRaises(AssertionError):
            assert_single_select(self, "SELECT 1; delete portal.tenant_billing")

    def test_each_new_check_is_registered_in_the_table_the_schema_and_the_formatter(self) -> None:
        for check in NEW_PORTAL_CHECKS:
            with self.subTest(check=check):
                self.assertIn(check, look.CHECKS)
                self.assertIn(check, look.SCHEMAS)
                self.assertIn(check, look.CHECKS)
                self.assertIsNotNone(self.run_answer(check, "garbage"))

    def test_billing_prints_the_migration_flag_and_one_word_for_the_clean_up(self) -> None:
        text = self.run_answer("portal-billing", "1|3|2|5|4|6")
        self.assertEqual(
            text,
            "portal_billing_status: read\n"
            "portal_billing_migration_recorded: true\n"
            "portal_billing_rows: 3\n"
            "portal_cleanup_would_act: some\n",
        )

    def test_billing_says_none_only_when_all_three_counts_are_zero(self) -> None:
        self.assertIn(
            "portal_cleanup_would_act: none\n",
            self.run_answer("portal-billing", "1|3|0|0|4|0"),
        )
        for answer in ("1|3|1|0|0|0", "1|3|0|1|0|0", "1|3|0|0|0|1"):
            with self.subTest(answer=answer):
                self.assertIn(
                    "portal_cleanup_would_act: some\n",
                    self.run_answer("portal-billing", answer),
                )

    def test_billing_an_unrecorded_migration_and_an_odd_answer(self) -> None:
        self.assertIn(
            "portal_billing_migration_recorded: false",
            self.run_answer("portal-billing", "0|0|0|0|0|0"),
        )
        for answer in (
            "1|3|2|5|4|Jane Example",
            "1|3|2|5|4|6|Jane",
            "ERROR: x",
            "1|3|2|5|4",
            "1|3|2|5|4|",
        ):
            with self.subTest(answer=answer):
                text = self.run_answer("portal-billing", answer)
                self.assertEqual(
                    text,
                    "portal_billing_status: unreadable\nportal_cleanup_would_act: unreadable\n",
                )
                self.assertNotIn("Jane", text)

    def test_documents_prints_the_published_versions_and_the_accepting_tenants(self) -> None:
        text = self.run_answer("portal-documents", "4|2")
        self.assertIn("portal_document_versions_published: 4\n", text)
        self.assertIn("portal_documents_tenants_accepted: 2\n", text)

    def test_documents_an_odd_answer_is_unreadable(self) -> None:
        for answer in ("4|2|Jane", "ERROR: x", "4"):
            with self.subTest(answer=answer):
                text = self.run_answer("portal-documents", answer)
                self.assertEqual(text, "portal_documents_status: unreadable\n")

    def test_grants_the_pinned_set_is_within_expected(self) -> None:
        answer = (
            "approval.SELECT,controller_fact.INSERT,controller_fact.SELECT,"
            "move_approval.SELECT|10|0"
        )
        text = self.run_answer("portal-controller-grants", answer)
        self.assertIn("portal_controller_grant_1: approval.SELECT\n", text)
        self.assertIn("portal_controller_grant_4: move_approval.SELECT\n", text)
        self.assertIn("portal_controller_grants_count: 4\n", text)
        self.assertIn("portal_controller_grants_within_expected: true\n", text)

    def test_the_expected_grants_are_the_ones_the_pinned_image_grants(self) -> None:
        # The list is the one ghost-platform f6f9ea9e grants (migrations 0031-0032, manifest.ts).
        # The digest beside it must be the one the ops1 portal image is pinned to, so a pin that
        # moves without this list (or this list without its pin) fails here, not silently.
        ops1 = yaml.safe_load((ROOT / "ansible/owner_vars/ops1.yml").read_text())
        pinned = ops1["control_plane_app_image"].rsplit("sha256:", 1)[1]
        self.assertEqual(pinned, look.PORTAL_IMAGE_DIGEST)
        self.assertEqual(len(look.MOVE_APPROVAL_READ_COLUMNS), 10)

    def test_grants_an_extra_privilege_is_not_within_expected(self) -> None:
        # Red: the same read with one extra write grant on the approvals is reported, not passed.
        answer = (
            "approval.DELETE,approval.SELECT,controller_fact.INSERT,"
            "controller_fact.SELECT,move_approval.SELECT|10|0"
        )
        text = self.run_answer("portal-controller-grants", answer)
        self.assertIn("portal_controller_grants_within_expected: false\n", text)

    def test_grants_an_unexpected_column_is_not_within_expected(self) -> None:
        answer = "approval.SELECT,controller_fact.INSERT,move_approval.SELECT|9|1"
        text = self.run_answer("portal-controller-grants", answer)
        self.assertIn("portal_controller_grants_within_expected: false\n", text)

    def test_grants_no_grant_prints_none_and_is_not_within_expected(self) -> None:
        text = self.run_answer("portal-controller-grants", "none|0|0")
        self.assertIn("portal_controller_grants_count: 0\n", text)
        self.assertIn("portal_controller_grants_within_expected: false\n", text)
        self.assertNotIn("portal_controller_grant_1", text)

    def test_has_any_column_privilege_only_ever_gets_a_column_privilege(self) -> None:
        # Red on main: `has_any_column_privilege` accepts only SELECT, INSERT, UPDATE and
        # REFERENCES, so PostgreSQL raises on DELETE, TRUNCATE and TRIGGER. Every call is read
        # with its argument text; a quoted privilege in it must be a column privilege, and a call
        # whose privilege comes from a row must sit in a CASE that routes the rest to the table.
        for query in (look.PORTAL_CONTROLLER_GRANTS_QUERY, look.PORTAL_SETTINGS_QUERY):
            with self.subTest(query=query[:40]):
                for argument in _call_arguments(query, "has_any_column_privilege"):
                    for word in re.findall(r"'([A-Z]+)'", argument):
                        if word in look.PG_PRIVILEGE_NAMES:
                            self.assertIn(word, look.COLUMN_PRIVILEGES)
                    if "v.p" in argument:
                        self.assertIn(
                            f"WHEN v.p IN ({look.COLUMN_PRIVILEGE_LIST_SQL})",
                            query,
                        )
                        self.assertIn("ELSE has_table_privilege(", query)

    def test_the_new_portal_reads_carry_a_five_second_statement_timeout(self) -> None:
        for argv in (
            look.PORTAL_BILLING_ARGV,
            look.PORTAL_DOCUMENTS_ARGV,
            look.PORTAL_CONTROLLER_GRANTS_ARGV,
            look.PORTAL_PLACEMENT_ARGV,
        ):
            with self.subTest(argv=argv[-1][-40:]):
                self.assertIn("statement_timeout=5000", argv[5])
                self.assertIn("default_transaction_read_only=on", argv[5])

    def test_grants_a_name_outside_the_fixed_pairs_is_unreadable_and_not_printed(self) -> None:
        text = self.run_answer("portal-controller-grants", "jane.SELECT|8|0")
        self.assertEqual(text, "portal_controller_grants_status: unreadable\n")
        self.assertNotIn("jane", text)

    def test_placement_prints_counts_and_the_complete_flag(self) -> None:
        text = self.run_answer("portal-placement", "5|4|3|9|2|1|1|1")
        self.assertIn("portal_placement_tenants_allocated: 5\n", text)
        self.assertIn("portal_placement_allocated_complete: false\n", text)
        self.assertIn("portal_placement_history_rows: 9\n", text)
        self.assertIn("portal_placement_ring_slot0: 2\n", text)
        same = self.run_answer("portal-placement", "4|4|3|9|2|1|1|0")
        self.assertIn("portal_placement_allocated_complete: true\n", same)

    def test_placement_an_odd_answer_is_unreadable_and_names_nothing(self) -> None:
        for answer in ("5|4|3|9|2|1|1|1|Jane", "ERROR: x", "5|4"):
            with self.subTest(answer=answer):
                text = self.run_answer("portal-placement", answer)
                self.assertEqual(text, "portal_placement_status: unreadable\n")
                self.assertNotIn("Jane", text)

    def test_every_new_check_prints_only_its_allowed_fields(self) -> None:
        answers = {
            "portal-billing": "1|3|2|5|4",
            "portal-documents": "4|2",
            "portal-controller-grants": "approval.SELECT,controller_fact.INSERT,"
            "move_approval.SELECT|8|0",
            "portal-placement": "5|4|3|9|2|1|1|1",
        }
        for check, answer in answers.items():
            with self.subTest(check=check):
                text = self.run_answer(check, answer)
                self.assertNotIn("fields_rejected", text)
                for word in PLANTS:
                    self.assertNotIn(word, text)
                allowed_lines(check, text)


class MailCollectorStateFiles(look.Files):
    """Answers the collector's state file with a planted state word and text; others as they are."""

    def __init__(self, state: str, text: str) -> None:
        self.state = state
        self.text = text

    def fact(self, name: str) -> look.Raw:
        if name == "mail-collector-state":
            return look.Raw(0, (self.state, self.text))
        return super().fact(name)


MAIL_COLLECTOR_STATE_TEXT = "mail_collector_decision"
MAIL_COLLECTOR_STATE_KEYS = (
    "mail_collector_state_status",
    "mail_collector_decision",
    "mail_collector_reason",
)


class MailCollectorStateTests(unittest.TestCase):
    """The unit-status check prints the collector's decision and reason from its state file: two
    closed words and the status word, never the file's text. The file is the role's own state."""

    def fields(self, state: str, text: str) -> dict[str, str]:
        got = _look("unit-status", files=MailCollectorStateFiles(state, text))
        return {
            name: value
            for name, value in allowed_lines("unit-status", got)
            if name in MAIL_COLLECTOR_STATE_KEYS
        }

    def test_an_on_decision_is_printed_as_its_words(self) -> None:
        got = self.fields("ok", "on ready\n")
        self.assertEqual(
            {
                "mail_collector_state_status": "ok",
                "mail_collector_decision": "on",
                "mail_collector_reason": "ready",
            },
            got,
        )

    def test_a_held_running_collector_is_printed_as_left_running(self) -> None:
        got = self.fields("ok", "left-running value-not-usable\n")
        self.assertEqual("left-running", got["mail_collector_decision"])
        self.assertEqual("value-not-usable", got["mail_collector_reason"])

    def test_a_missing_file_prints_absent_and_no_decision(self) -> None:
        got = self.fields("absent", "")
        self.assertEqual({"mail_collector_state_status": "absent"}, got)

    def test_a_file_with_other_words_prints_malformed_and_never_its_text(self) -> None:
        # A planted stand-in shaped like a secret line, never a real one.
        planted = "COLLECTOR_SMTP_PASS=CANARYplantedPASS0123456789"
        got_text = _look("unit-status", files=MailCollectorStateFiles("ok", planted + "\n"))
        self.assertNotIn("CANARYplanted", got_text)
        got = self.fields("ok", planted + "\n")
        self.assertEqual({"mail_collector_state_status": "malformed"}, got)

    def test_a_decision_word_not_in_the_closed_list_is_malformed(self) -> None:
        got = self.fields("ok", "on sometimes\n")
        self.assertEqual({"mail_collector_state_status": "malformed"}, got)

    def test_the_state_file_is_the_roles_variable(self) -> None:
        role = ROOT / "ansible" / "roles" / "mail_collector" / "vars" / "main.yml"
        text = role.read_text(encoding="utf-8")
        self.assertIn(f"mail_collector_state_file: {look.MAIL_COLLECTOR_STATE_FILE}", text)
        self.assertEqual((look.MAIL_COLLECTOR_STATE_FILE,), look.FACT_FILES["mail-collector-state"])


class HostAgeKeyTests(unittest.TestCase):
    """The host-age-key check prints the age public key only, and only when it is well formed."""

    class OneFile(look.Files):
        """A Files whose one named read is the given state and text, and nothing else."""

        def __init__(self, state: str, text: str) -> None:
            self.state = state
            self.text = text

        def fact(self, name: str) -> look.Raw:
            if name == "host-age-sealed":
                return look.Raw(0, ("absent",))
            return look.Raw(0, (self.state, self.text))

    def run_with(self, state: str, text: str) -> dict[str, str]:
        text_out = look.run_check("host-age-key", hostile_runner, self.OneFile(state, text))
        return dict(allowed_lines("host-age-key", text_out))

    def test_a_well_formed_key_is_printed(self) -> None:
        got = self.run_with("ok", AGE_PUBLIC_KEY + "\n")
        expected = {
            "host_age_public_status": "ok",
            "host_age_public_key": AGE_PUBLIC_KEY,
            "sealed_status": "absent",
        }
        self.assertEqual(expected, got)

    def test_a_well_formed_post_quantum_key_is_printed(self) -> None:
        got = self.run_with("ok", AGE_PQ_PUBLIC_KEY + "\n")
        self.assertEqual("ok", got["host_age_public_status"])
        self.assertEqual(AGE_PQ_PUBLIC_KEY, got["host_age_public_key"])

    def test_a_missing_file_prints_a_word_and_no_key(self) -> None:
        got = self.run_with("absent", "")
        self.assertEqual({"host_age_public_status": "absent", "sealed_status": "absent"}, got)

    def test_a_malformed_file_prints_malformed_and_never_its_text(self) -> None:
        # A planted stand-in shaped like a private identity, never a real one.
        planted = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
        text_out = look.run_check("host-age-key", hostile_runner, self.OneFile("ok", planted))
        self.assertNotIn("AGE-SECRET", text_out)
        got = dict(allowed_lines("host-age-key", text_out))
        self.assertEqual({"host_age_public_status": "malformed", "sealed_status": "absent"}, got)

    def test_the_published_path_is_the_roles_default(self) -> None:
        text = ROLE_DEFAULTS.read_text(encoding="utf-8")
        self.assertIn(f"host_age_identity_public_file: {look.HOST_AGE_PUBLIC_FILE}", text)


class SealedStatusTests(unittest.TestCase):
    """The host-age-key check also prints the sealed-value status file: its state, and when ok, the
    counts and the refused values by name. Its own two lines come first; a value-like line is never
    printed."""

    class TwoFiles(look.Files):
        """Files whose two named reads are the given states and texts; the public half is well
        formed."""

        def __init__(self, sealed_state: str, sealed_text: str) -> None:
            self.sealed = (sealed_state, sealed_text)

        def fact(self, name: str) -> look.Raw:
            if name == "host-age-public":
                return look.Raw(0, ("ok", AGE_PUBLIC_KEY + "\n"))
            state, text = self.sealed
            return look.Raw(0, (state, text))

    def run_with(self, state: str, text: str) -> str:
        return look.run_check("host-age-key", hostile_runner, self.TwoFiles(state, text))

    def test_the_public_lines_come_first_and_stay_as_they_were(self) -> None:
        lines = self.run_with("absent", "").splitlines()
        self.assertEqual(lines[0], "host_age_public_status: ok")
        self.assertEqual(lines[1], f"host_age_public_key: {AGE_PUBLIC_KEY}")

    def test_an_absent_status_file_prints_absent_and_no_counts(self) -> None:
        got = dict(allowed_lines("host-age-key", self.run_with("absent", "")))
        self.assertEqual(got["sealed_status"], "absent")
        self.assertNotIn("sealed_ok_count", got)

    def test_a_good_status_prints_counts_and_the_refused_by_name_and_state(self) -> None:
        text = "a-one ok new\nb-two not-opened kept\nc-three blank none\n"
        got = dict(allowed_lines("host-age-key", self.run_with("ok", text)))
        self.assertEqual(got["sealed_status"], "ok")
        self.assertEqual(got["sealed_ok_count"], "1")
        self.assertEqual(got["sealed_refused_count"], "2")
        self.assertEqual(got["sealed_refused"], "b-two=not-opened/kept,c-three=blank/none")

    def test_no_refused_value_prints_none(self) -> None:
        got = dict(allowed_lines("host-age-key", self.run_with("ok", "a-one ok new\n")))
        self.assertEqual(got["sealed_refused"], "none")
        self.assertEqual(got["sealed_refused_count"], "0")

    def test_a_name_outside_the_pattern_makes_the_file_malformed(self) -> None:
        got = dict(allowed_lines("host-age-key", self.run_with("ok", "Bad_Name ok new\n")))
        self.assertEqual(
            got,
            {
                "host_age_public_status": "ok",
                "host_age_public_key": AGE_PUBLIC_KEY,
                "sealed_status": "malformed",
            },
        )

    def test_a_state_outside_the_list_makes_the_file_malformed(self) -> None:
        text_out = self.run_with("ok", "a-one weird none\n")
        self.assertIn("sealed_status: malformed", text_out)
        self.assertNotIn("weird", text_out)

    def test_a_disposition_outside_the_list_makes_the_file_malformed(self) -> None:
        text_out = self.run_with("ok", "a-one blank later\n")
        self.assertIn("sealed_status: malformed", text_out)
        self.assertNotIn("later", text_out)

    def test_a_value_like_line_is_never_printed(self) -> None:
        # A planted stand-in shaped like a private identity, never a real one.
        planted = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
        for body in (f"{planted}\n", f"a-one ok new {planted}\n", f"a-one ok new\n{planted}\n"):
            with self.subTest(body[:20]):
                text_out = self.run_with("ok", body)
                self.assertNotIn("AGE-SECRET", text_out)
                self.assertNotIn(planted, text_out)

    def test_the_status_path_is_the_roles_default(self) -> None:
        text = ROLE_DEFAULTS.read_text(encoding="utf-8")
        self.assertIn(f"host_age_identity_status_file: {look.SEALED_STATUS_FILE}", text)


class ApprovalSigningKeyTests(unittest.TestCase):
    """The approval-signing-key check prints the ed25519 public key only, and only when the file
    holds exactly one well-formed public key line. The request-signing public half is printed only
    when its file holds exactly 64 lower-case hex digits and an optional line feed. Nothing else is
    printed."""

    class OneFile(look.Files):
        """A Files whose two named reads are the given states and texts, and nothing else."""

        def __init__(
            self,
            state: str,
            text: str,
            broker: tuple[str, str] = ("absent", ""),
            image: look.Raw | None = None,
        ) -> None:
            self.state = state
            self.text = text
            self.broker = broker
            self.image = image or look.Raw(1)

        def fact(self, name: str) -> look.Raw:
            if name == "broker-request-public":
                return look.Raw(0, self.broker)
            return look.Raw(0, (self.state, self.text))

        def public_key_file(self, path: str) -> look.Raw:
            return self.image

    def run_with(
        self,
        state: str,
        text: str,
        broker: tuple[str, str] = ("absent", ""),
        image: look.Raw | None = None,
    ) -> dict[str, str]:
        text_out = look.run_check(
            "approval-signing-key", hostile_runner, self.OneFile(state, text, broker, image)
        )
        return dict(allowed_lines("approval-signing-key", text_out))

    def image_out(self, image: look.Raw) -> str:
        return look.run_check(
            "approval-signing-key", hostile_runner, self.OneFile("absent", "", image=image)
        )

    def test_a_well_formed_public_key_line_is_printed(self) -> None:
        got = self.run_with("ok", SSH_PUBLIC_KEY + "\n")
        expected = {
            "approval_signing_public_status": "ok",
            "approval_signing_public_key": SSH_PUBLIC_KEY,
            "broker_request_public_status": "absent",
            "image_push_public_status": "absent",
        }
        self.assertEqual(expected, got)

    def test_a_missing_file_prints_a_word_and_no_key(self) -> None:
        self.assertEqual(
            {
                "approval_signing_public_status": "absent",
                "broker_request_public_status": "absent",
                "image_push_public_status": "absent",
            },
            self.run_with("absent", ""),
        )

    def test_the_image_push_key_is_printed_when_root_0644_and_64_hex_and_a_line_feed(self) -> None:
        got = self.run_with(
            "absent", "", image=look.Raw(0, ("0644 0", BROKER_REQUEST_PUBLIC + "\n"))
        )
        self.assertEqual("ok", got["image_push_public_status"])
        self.assertEqual(BROKER_REQUEST_PUBLIC, got["image_push_public_key"])

    def test_the_image_push_key_without_a_line_feed_is_printed(self) -> None:
        got = self.run_with("absent", "", image=look.Raw(0, ("0644 0", BROKER_REQUEST_PUBLIC)))
        self.assertEqual(BROKER_REQUEST_PUBLIC, got["image_push_public_key"])

    def test_a_missing_image_push_file_prints_absent(self) -> None:
        got = self.run_with("absent", "", image=look.Raw(1))
        self.assertEqual("absent", got["image_push_public_status"])
        self.assertNotIn("image_push_public_key", got)

    def test_a_link_or_other_non_regular_file_prints_not_regular(self) -> None:
        got = self.run_with("absent", "", image=look.Raw(3))
        self.assertEqual("not-regular", got["image_push_public_status"])

    def test_an_unreadable_image_push_file_prints_unreadable(self) -> None:
        got = self.run_with("absent", "", image=look.Raw(2))
        self.assertEqual("unreadable", got["image_push_public_status"])

    def test_an_oversize_image_push_file_prints_too_large(self) -> None:
        got = self.run_with("absent", "", image=look.Raw(4))
        self.assertEqual("too-large", got["image_push_public_status"])

    def test_a_wrong_mode_or_owner_prints_wrong_access_and_never_the_key(self) -> None:
        for owner_mode in ("0600 0", "0666 0", "0644 1000", "0640 0", "0755 1000"):
            with self.subTest(owner_mode=owner_mode):
                text_out = self.image_out(look.Raw(0, (owner_mode, BROKER_REQUEST_PUBLIC + "\n")))
                got = dict(allowed_lines("approval-signing-key", text_out))
                self.assertEqual("wrong-access", got["image_push_public_status"])
                self.assertNotIn("image_push_public_key", got)
                self.assertNotIn(BROKER_REQUEST_PUBLIC, text_out)

    def test_wrong_content_prints_malformed_and_never_its_text(self) -> None:
        # Planted stand-ins, shaped like the wrong things a file might hold; never a real key.
        planted = (
            "-----BEGIN " + "PRIVATE KEY-----\nPLANTEDSEED\n",
            BROKER_REQUEST_PUBLIC.upper() + "\n",
            BROKER_REQUEST_PUBLIC + "0\n",
            " " + BROKER_REQUEST_PUBLIC + "\n",
            BROKER_REQUEST_PUBLIC + "\n" + BROKER_REQUEST_PUBLIC + "\n",
            SSH_PUBLIC_KEY + "\n",
        )
        for bad in planted:
            with self.subTest(bad=bad[:12]):
                text_out = self.image_out(look.Raw(0, ("0644 0", bad)))
                self.assertNotIn("PLANTED", text_out)
                self.assertNotIn("PRIVATE", text_out)
                got = dict(allowed_lines("approval-signing-key", text_out))
                self.assertEqual("malformed", got["image_push_public_status"])
                self.assertNotIn("image_push_public_key", got)

    def test_nothing_of_a_wrong_file_is_printed_by_any_refusal(self) -> None:
        # A planted private-looking text under each refusal; its words must never reach the output.
        planted = "PLANTEDSECRET " + BROKER_REQUEST_PUBLIC
        refusals = (
            look.Raw(0, ("0600 0", planted)),
            look.Raw(0, ("0644 1000", planted)),
            look.Raw(0, ("0644 0", planted)),
            look.Raw(3),
            look.Raw(4),
            look.Raw(2),
        )
        for image in refusals:
            with self.subTest(image=image.code):
                text_out = self.image_out(image)
                self.assertNotIn("PLANTEDSECRET", text_out)
                self.assertNotIn("PLANTED", text_out)

    def test_a_symlink_to_a_planted_file_is_never_followed(self) -> None:
        # The real method, on a temporary directory: a link to a file of planted text is refused as
        # not regular, and the file it names is never read.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.txt"
            target.write_text("PLANTEDSECRET\n", encoding="utf-8")
            link = Path(tmp) / "push.pub.hex"
            link.symlink_to(target)
            raw = look.Files().public_key_file(str(link))
            self.assertEqual(3, raw.code)
            self.assertEqual((), raw.lines)
            missing = look.Files().public_key_file(str(Path(tmp) / "absent.hex"))
            self.assertEqual(1, missing.code)

    def test_the_image_push_file_is_the_role_path_with_root_0644(self) -> None:
        self.assertEqual("/etc/branchleft/image-push/push.pub.hex", look.IMAGE_PUSH_PUBLIC_FILE)
        self.assertEqual("0", look.IMAGE_PUSH_PUBLIC_OWNER)
        self.assertEqual("0644", look.IMAGE_PUSH_PUBLIC_MODE)
        self.assertEqual((look.IMAGE_PUSH_PUBLIC_FILE,), tuple(sorted(look.PUBLIC_KEY_FILES)))

    def test_a_private_key_or_any_other_text_prints_malformed_and_never_its_text(self) -> None:
        # A planted stand-in shaped like a private key, never a real one.
        planted = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAAPLANTED\n"
        text_out = look.run_check(
            "approval-signing-key", hostile_runner, self.OneFile("ok", planted)
        )
        self.assertNotIn("PRIVATE", text_out)
        self.assertNotIn("PLANTED", text_out)
        got = dict(allowed_lines("approval-signing-key", text_out))
        self.assertEqual("malformed", got["approval_signing_public_status"])

    def test_two_key_lines_are_malformed(self) -> None:
        got = self.run_with("ok", SSH_PUBLIC_KEY + "\n" + SSH_PUBLIC_KEY + "\n")
        self.assertEqual("malformed", got["approval_signing_public_status"])

    def test_the_request_public_half_is_printed_when_it_is_64_hex_and_a_line_feed(self) -> None:
        got = self.run_with("absent", "", ("ok", BROKER_REQUEST_PUBLIC + "\n"))
        self.assertEqual("ok", got["broker_request_public_status"])
        self.assertEqual(BROKER_REQUEST_PUBLIC, got["broker_request_public_key"])

    def test_the_request_public_half_without_a_line_feed_is_printed(self) -> None:
        got = self.run_with("absent", "", ("ok", BROKER_REQUEST_PUBLIC))
        self.assertEqual(BROKER_REQUEST_PUBLIC, got["broker_request_public_key"])

    def test_a_request_public_half_that_is_not_exactly_64_lower_case_hex_is_malformed(self) -> None:
        for bad in (
            BROKER_REQUEST_PUBLIC.upper() + "\n",
            BROKER_REQUEST_PUBLIC + "0\n",
            " " + BROKER_REQUEST_PUBLIC + "\n",
            BROKER_REQUEST_PUBLIC + "\n" + BROKER_REQUEST_PUBLIC + "\n",
            SSH_PUBLIC_KEY + "\n",
        ):
            with self.subTest(bad=bad[:12]):
                text_out = look.run_check(
                    "approval-signing-key", hostile_runner, self.OneFile("absent", "", ("ok", bad))
                )
                got = dict(allowed_lines("approval-signing-key", text_out))
                self.assertEqual("malformed", got["broker_request_public_status"])
                self.assertNotIn("broker_request_public_key", got)

    def test_the_published_paths_are_the_control_plane_defaults(self) -> None:
        text = CONTROL_PLANE_DEFAULTS.read_text(encoding="utf-8")
        self.assertIn(
            f"control_plane_approval_signing_public_file: {look.APPROVAL_SIGNING_PUBLIC_FILE}", text
        )
        vars_text = (ROOT / "ansible" / "roles" / "control_plane" / "vars" / "main.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            f"control_plane_lifecycle_request_public_file: {look.BROKER_REQUEST_PUBLIC_FILE}",
            vars_text,
        )
        self.assertEqual("/etc/branchleft/broker-request-key.pub", look.BROKER_REQUEST_PUBLIC_FILE)


PLANTED_PASSWORD: Final = "Plant" + "x" * 38  # 43 characters, a password's shape; never a real one
DATABASE_VERIFIER: Final = "$A$005$" + "a" * 20 + "B" * 43
# A self-signed test CA certificate of the one accepted shape: v3, the MySQL CA subject, and one
# basicConstraints extension saying CA true. Only its text is kept here; its key was not.
CA_CERTIFICATE_PEM: Final = """-----BEGIN CERTIFICATE-----
MIICczCCAhmgAwIBAgIJAMSiRef9Tx4zMAoGCCqGSM49BAMCMDwxOjA4BgNVBAMM
MU15U1FMX1NlcnZlcl84LjAuMzZfQXV0b19HZW5lcmF0ZWRfQ0FfQ2VydGlmaWNh
dGUwHhcNMjYxMjI0MTQyODM2WhcNMzYxMjIxMTQyODM2WjA8MTowOAYDVQQDDDFN
eVNRTF9TZXJ2ZXJfOC4wLjM2X0F1dG9fR2VuZXJhdGVkX0NBX0NlcnRpZmljYXRl
MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAA
AAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA////
///////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSd
NgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5
RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA
//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABAWjLSSPVfdgqDzca8g58CWY
j3LNU+6N6YkCaVKP14FDyMrm9rO5AgCFu46B18ZmJIHYNgOQNwYZR2JVo3cI8cCj
EDAOMAwGA1UdEwQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgE1NUETvZflhJjUi0
X7bOosuXZxVh6yLiDpwbPu+KVTgCIQDyPFKRl9w0WLXZH+VJOocGLVGdYdo7Jg3z
kJuUHrvN8w==
-----END CERTIFICATE-----
"""
# The same certificate with one more extension (subject key identifier): refused.
EXTRA_EXTENSION_PEM: Final = """-----BEGIN CERTIFICATE-----
MIICkTCCAjigAwIBAgIJAM423sVh0HUGMAoGCCqGSM49BAMCMDwxOjA4BgNVBAMM
MU15U1FMX1NlcnZlcl84LjAuMzZfQXV0b19HZW5lcmF0ZWRfQ0FfQ2VydGlmaWNh
dGUwHhcNMjYxMjI0MTQyODQwWhcNMzYxMjIxMTQyODQwWjA8MTowOAYDVQQDDDFN
eVNRTF9TZXJ2ZXJfOC4wLjM2X0F1dG9fR2VuZXJhdGVkX0NBX0NlcnRpZmljYXRl
MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAA
AAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA////
///////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSd
NgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5
RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA
//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABO59dosDJWIrYzz9542NNMOX
1dbFv7pEUTKtPyUM9sRkCR4FUn4vj3jkF2yfQhYTCKEaLKhmk4KYWeH2R9xNtsOj
LzAtMAwGA1UdEwQFMAMBAf8wHQYDVR0OBBYEFHbrzGI9KZnR5ERuCzupgoSA9bnG
MAoGCCqGSM49BAMCA0cAMEQCIHoFr/pedtk3zpIWEuaNHt/WAd7pDEA+hXasb443
+mdFAiA0eEEosRq+jBKnjOv5m9VHRlbGxAhpt9aWQgzWXRvSpg==
-----END CERTIFICATE-----
"""


def _body_of(pem: str) -> str:
    """The base64 lines of one PEM block, joined: the form the check prints."""
    return "".join(pem.splitlines()[1:-1])


CERTIFICATE_BODY: Final = _body_of(CA_CERTIFICATE_PEM)
CERTIFICATE_DER: Final = base64.b64decode(CERTIFICATE_BODY)


def _pem(body: str, label: str = "CERTIFICATE") -> str:
    lines = [body[start : start + 64] for start in range(0, len(body), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


CERTIFICATE_FILE: Final = _pem(CERTIFICATE_BODY)


class DatabaseLoginTests(unittest.TestCase):
    """The database-login check prints a login's check value and the database's CA certificate body,
    each only in its own shape. A password-shaped text, a second block, a private key or any other
    text is `malformed` and is never printed. Both reads are bounded and never follow a link."""

    class Given(look.Files):
        """A Files whose two named reads are the given states and texts, and nothing else."""

        def __init__(self, verifier: tuple[str, str], certificate: tuple[str, str]) -> None:
            self.verifier = verifier
            self.certificate = certificate

        def fact(self, name: str) -> look.Raw:
            if name == "database-login-verifier":
                return look.Raw(0, self.verifier)
            if name == "database-ca-certificate":
                return look.Raw(0, self.certificate)
            return look.Raw(0, ("absent", ""))

    absent: Final = ("absent", "")

    def run_text(self, verifier: tuple[str, str], certificate: tuple[str, str]) -> str:
        return look.run_check("database-login", hostile_runner, self.Given(verifier, certificate))

    def run_with(self, verifier: tuple[str, str], certificate: tuple[str, str]) -> dict[str, str]:
        return dict(allowed_lines("database-login", self.run_text(verifier, certificate)))

    def test_a_check_value_of_the_right_shape_is_printed(self) -> None:
        got = self.run_with(("ok", DATABASE_VERIFIER + "\n"), self.absent)
        self.assertEqual("ok", got["database_login_verifier_status"])
        self.assertEqual(DATABASE_VERIFIER, got["database_login_verifier"])
        self.assertEqual("absent", got["database_ca_certificate_status"])
        self.assertNotIn("database_ca_certificate", got)

    def test_hosts_without_the_files_print_the_absent_word_and_no_value(self) -> None:
        got = self.run_with(self.absent, self.absent)
        self.assertEqual(
            {
                "database_login_verifier_status": "absent",
                "database_ca_certificate_status": "absent",
            },
            got,
        )

    def test_a_password_shaped_text_or_a_second_line_is_malformed_and_never_printed(self) -> None:
        for bad in (
            PLANTED_PASSWORD + "\n",
            PLANTED_PASSWORD,
            DATABASE_VERIFIER + "\n" + DATABASE_VERIFIER + "\n",
            DATABASE_VERIFIER + " \n",
            DATABASE_VERIFIER + "\n\n",
            "x" + DATABASE_VERIFIER + "\n",
        ):
            with self.subTest(bad=bad[:8]):
                text_out = self.run_text(("ok", bad), self.absent)
                self.assertNotIn(PLANTED_PASSWORD, text_out)
                got = dict(allowed_lines("database-login", text_out))
                self.assertEqual("malformed", got["database_login_verifier_status"])
                self.assertNotIn("database_login_verifier", got)

    def test_a_certificate_block_prints_its_body_on_one_line(self) -> None:
        got = self.run_with(self.absent, ("ok", CERTIFICATE_FILE))
        self.assertEqual("ok", got["database_ca_certificate_status"])
        self.assertEqual(CERTIFICATE_BODY, got["database_ca_certificate"])

    def test_text_beside_the_block_a_second_block_or_a_private_key_is_malformed(self) -> None:
        key_body = base64.b64encode(b"\x30\x82" + PLANTED_PASSWORD.encode()).decode("ascii")
        planted_key = _pem(key_body, "PRIVATE KEY")
        for bad in (
            CERTIFICATE_FILE + "extra\n",
            "extra\n" + CERTIFICATE_FILE,
            CERTIFICATE_FILE + CERTIFICATE_FILE,
            CERTIFICATE_FILE + "\n",
            CERTIFICATE_FILE.rstrip("\n"),
            planted_key,
        ):
            with self.subTest(bad=bad[:14]):
                text_out = self.run_text(self.absent, ("ok", bad))
                self.assertNotIn(CERTIFICATE_BODY, text_out)
                self.assertNotIn("extra", text_out)
                self.assertNotIn(PLANTED_PASSWORD, text_out)
                got = dict(allowed_lines("database-login", text_out))
                self.assertEqual("malformed", got["database_ca_certificate_status"])
                self.assertNotIn("database_ca_certificate", got)

    def test_a_body_outside_the_shape_or_not_base64_is_malformed(self) -> None:
        for body in ("MII" + "A" * 396, "MII" + "A" * 8190, "MII" + "*" * 397, "MIG" + "A" * 397):
            with self.subTest(body=body[:6]):
                got = self.run_with(self.absent, ("ok", _pem(body)))
                self.assertEqual("malformed", got["database_ca_certificate_status"])
                self.assertNotIn("database_ca_certificate", got)

    def test_a_password_named_file_is_never_read_into_the_check_value(self) -> None:
        self.assertEqual((look.DATABASE_VERIFIER_FILE,), look.FACT_FILES["database-login-verifier"])
        self.assertTrue(look.DATABASE_VERIFIER_FILE.endswith("/verifier"))
        with tempfile.TemporaryDirectory() as tmp:
            planted = Path(tmp) / "verifier"
            planted.write_text(PLANTED_PASSWORD + "\n", encoding="ascii")
            with mock.patch.dict(look.FACT_FILES, {"database-login-verifier": (str(planted),)}):
                raw = look.Files().fact("database-login-verifier")
            out = look.Out(look.SCHEMAS["database-login"])
            look.fmt_database_login(out, [raw, look.Raw(0, self.absent)])
            self.assertNotIn(PLANTED_PASSWORD, out.text())
            self.assertIn("database_login_verifier_status: malformed", out.text())

    def test_a_link_or_an_oversized_certificate_file_is_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.pem"
            target.write_text(CERTIFICATE_FILE, encoding="ascii")
            link = Path(tmp) / "ca.pem"
            link.symlink_to(target)
            big = Path(tmp) / "big.pem"
            big.write_text(CERTIFICATE_FILE + "A" * 9000, encoding="ascii")
            for path, state in ((link, "not-regular"), (big, "too-large")):
                with self.subTest(path=path.name):
                    fake = {"database-ca-certificate": (str(path),)}
                    with mock.patch.dict(look.FACT_FILES, fake):
                        raw = look.Files().fact("database-ca-certificate")
                    self.assertEqual(state, raw.lines[0])
                    self.assertEqual("", raw.lines[1])

    def test_the_verifier_path_is_the_role_root_and_its_name(self) -> None:
        vars_path = ROOT / "ansible" / "roles" / "database_login_values" / "vars" / "main.yml"
        vars_text = vars_path.read_text(encoding="utf-8")
        verifier = Path(look.DATABASE_VERIFIER_FILE)
        self.assertIn(f"database_login_values_root: {verifier.parent.parent}", vars_text)
        self.assertIn(f"database_login_values_names: [{verifier.parent.name}]", vars_text)

    def test_the_certificate_exemption_is_its_own_name_and_path_only(self) -> None:
        look.assert_fact_path(look.DATABASE_CA_FILE, "database-ca-certificate")
        with self.assertRaises(look.NotReadOnly):
            look.assert_fact_path(look.DATABASE_CA_FILE, "database-login-verifier")
        with self.assertRaises(look.NotReadOnly):
            look.assert_fact_path(look.DATABASE_CA_FILE + "x.pem", "database-ca-certificate")


def _der(tag: int, body: bytes) -> bytes:
    """One DER element with a definite, minimal length."""
    if len(body) < 0x80:
        head = bytes([len(body)])
    else:
        count = (len(body).bit_length() + 7) // 8
        head = bytes([0x80 | count]) + len(body).to_bytes(count, "big")
    return bytes([tag]) + head + body


class CertificateShapeTests(unittest.TestCase):
    """The database's CA certificate is accepted only in its one shape. Key material, a repeated or
    trailing certificate, another subject or issuer, and an extra extension are all refused, and
    the text of a refused file is never printed."""

    def test_the_fixture_certificate_is_accepted(self) -> None:
        self.assertEqual(CERTIFICATE_BODY, look._certificate_body(CA_CERTIFICATE_PEM))

    def test_a_certificate_with_one_more_extension_is_refused(self) -> None:
        self.assertIsNone(look._certificate_body(EXTRA_EXTENSION_PEM))

    def test_a_pkcs1_key_relabelled_as_a_certificate_is_refused(self) -> None:
        integers = b"".join(_der(0x02, b"\x00" + bytes([index]) * 120) for index in range(1, 4))
        pem = _pem_of(_der(0x30, _der(0x02, b"\x00") + integers))
        self.assertIsNotNone(look._DATABASE_CA_BODY.fullmatch(_body_of(pem)))
        self.assertIsNone(look._certificate_body(pem))

    def test_a_pkcs8_key_relabelled_as_a_certificate_is_refused(self) -> None:
        algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")))
        pem = _pem_of(_der(0x30, _der(0x02, b"\x00") + algorithm + _der(0x04, bytes(400))))
        self.assertIsNotNone(look._DATABASE_CA_BODY.fullmatch(_body_of(pem)))
        self.assertIsNone(look._certificate_body(pem))

    def test_the_certificate_repeated_is_refused(self) -> None:
        self.assertIsNone(look._certificate_body(_pem_of(CERTIFICATE_DER * 2)))

    def test_a_trailing_byte_after_the_certificate_is_refused(self) -> None:
        self.assertIsNone(look._certificate_body(_pem_of(CERTIFICATE_DER + b"\x00")))

    def test_another_subject_is_refused(self) -> None:
        der = CERTIFICATE_DER.replace(b"MySQL_Server_8.0.36", b"Other_Server_8.0.36")
        self.assertEqual(2, CERTIFICATE_DER.count(b"MySQL_Server_8.0.36"))
        self.assertIsNone(look._certificate_body(_pem_of(der)))

    def test_a_certificate_not_signed_by_itself_is_refused(self) -> None:
        # The issuer name comes first in the certificate: only that occurrence is changed.
        der = CERTIFICATE_DER.replace(b"MySQL_Server_8.0.36", b"Other_Server_8.0.36", 1)
        self.assertIsNone(look._certificate_body(_pem_of(der)))

    def test_the_element_reader_refuses_a_length_that_is_not_minimal_or_runs_past_its_parent(
        self,
    ) -> None:
        for bad in (
            b"\x30\x81\x05\x02\x01\x00\x05\x00",  # long form for a length under 0x80
            b"\x30\x82\x00\x05\x02\x01\x00\x05\x00",  # a leading zero in the length
            b"\x30\x05\x02\x01\x00",  # the contents run past the end
            b"\x30\x80\x02\x01\x00\x00\x00",  # an indefinite length
            b"\x02\x01\x00\x00",  # bytes left over after the last element
        ):
            with self.subTest(bad=bad.hex()):
                with self.assertRaises(look._DerError):
                    look._der_children(bad)


def _pem_of(der: bytes) -> str:
    """The PEM block of some DER bytes, as the host would hold them."""
    return _pem(base64.b64encode(der).decode("ascii"))


class EdgeLiveColourTests(unittest.TestCase):
    """The edge-live-colour check prints, per tenant name, a short hash of the name, the live
    colour, the port routes.map sends it to, the live colour's port and whether they agree; then the
    counts. A name is never printed."""

    class OneFile(look.Files):
        """A Files whose one named read is the given state and text, and nothing else."""

        def __init__(self, state: str, text: str) -> None:
            self.state = state
            self.text = text

        def fact(self, name: str) -> look.Raw:
            return look.Raw(0, (self.state, self.text))

    @staticmethod
    def hashed(name: str) -> str:
        return hashlib.sha256(name.encode("ascii")).hexdigest()[:12]

    def run_with(self, state: str, text: str) -> tuple[str, dict[str, str]]:
        raw_out = look.run_check("edge-live-colour", hostile_runner, self.OneFile(state, text))
        return raw_out, dict(allowed_lines("edge-live-colour", raw_out))

    def test_a_route_that_agrees_with_its_live_colour_passes(self) -> None:
        text = "alpha.sites.example.test b 40001 40001\nbeta.sites.example.test a 40000 40000\n"
        _, got = self.run_with("ok", text)
        expected = {
            "edge_live_status": "ok",
            "edge_live_1_hash": self.hashed("alpha.sites.example.test"),
            "edge_live_1_colour": "b",
            "edge_live_1_port": "40001",
            "edge_live_1_live_port": "40001",
            "edge_live_1_agree": "yes",
            "edge_live_2_hash": self.hashed("beta.sites.example.test"),
            "edge_live_2_colour": "a",
            "edge_live_2_port": "40000",
            "edge_live_2_live_port": "40000",
            "edge_live_2_agree": "yes",
            "edge_live_tenants": "2",
            "edge_live_agree": "2",
        }
        self.assertEqual(expected, got)

    def test_a_route_to_port_a_while_b_is_live_reports_agree_no(self) -> None:
        # The route goes to ports.a (40000) but the live colour is b, whose port is 40001.
        _, got = self.run_with("ok", "alpha.sites.example.test b 40000 40001\n")
        self.assertEqual("no", got["edge_live_1_agree"])
        self.assertEqual("0", got["edge_live_agree"])
        self.assertEqual("1", got["edge_live_tenants"])

    def test_a_tenant_name_is_never_printed(self) -> None:
        raw_out, _ = self.run_with("ok", f"{TENANT}.sites.example.test b 40001 40001\n")
        self.assertNotIn(TENANT, raw_out)
        self.assertNotIn("sites.example.test", raw_out)

    def test_the_count_line_comes_last(self) -> None:
        raw_out, _ = self.run_with("ok", "alpha.sites.example.test a 40000 40000\n")
        self.assertTrue(raw_out.splitlines()[-1].startswith("edge_live_agree: "), raw_out)

    def test_a_missing_file_prints_its_status_and_nothing_else(self) -> None:
        _, got = self.run_with("absent", "")
        self.assertEqual({"edge_live_status": "absent"}, got)

    def test_a_line_that_is_not_four_fields_is_malformed_and_never_printed(self) -> None:
        raw_out, got = self.run_with("ok", f"{TENANT}.sites.example.test b 40000\n")
        self.assertEqual({"edge_live_status": "malformed"}, got)
        self.assertNotIn(TENANT, raw_out)

    def test_more_tenants_than_the_index_allows_is_too_many(self) -> None:
        text = "".join(f"h{number}.example a 40000 40000\n" for number in range(1000))
        _, got = self.run_with("ok", text)
        self.assertEqual({"edge_live_status": "too-many"}, got)

    def test_the_file_is_the_one_the_entry_program_writes_beside_routes_map(self) -> None:
        entry = (ROOT / "hetzner" / "edge-t" / "entry" / "branchleft_edge_entry.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('ROUTES_DIR = "/etc/branchleft/edge-tenants"', entry)
        self.assertIn('LIVE_COLOURS_NAME = "live-colours.txt"', entry)
        self.assertEqual(look.EDGE_LIVE_COLOURS_FILE, f"{look.EDGE_ROUTES_DIR}/live-colours.txt")


# The deploy wrapper's source, read for its raise sites: the words must cover every message it can
# raise, so a new raise without a pattern fails here rather than printing `other` on the host.
DEPLOY_SOURCE = ROOT / "hetzner" / "provision" / "branchleft_deploy.py"
# A raise that only adds the stack or service in front of another's message (its own word is the
# inner one's); the text of such a raise is this, with each `{...}` written as PLACEHOLDER.
DEPLOY_PREFIX_ONLY = re.compile(r"service PLACEHOLDER: PLACEHOLDER")


def _message_text(node: ast.expr) -> str:
    """A raise's message as the program writes it, each `{...}` replaced by the word PLACEHOLDER.

    Raises:
        AssertionError: when the message is built any other way than a literal or an f-string.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            str(part.value) if isinstance(part, ast.Constant) else "PLACEHOLDER"
            for part in node.values
        )
    raise AssertionError(ast.dump(node))


def _is_deploy_error(node: ast.AST | None) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "DeployError"
    )


def _deploy_raise_texts() -> list[str]:
    """Every message the wrapper builds as a DeployError: raised here, or returned for a raise
    elsewhere (`_refuse_offline` returns its error, and each caller raises it)."""
    tree = ast.parse(DEPLOY_SOURCE.read_text(encoding="utf-8"))
    texts = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            if _is_deploy_error(node.exc):
                texts.append(_message_text(node.exc.args[0]))
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
            if _is_deploy_error(node.value):
                texts.append(_message_text(node.value.args[0]))
    return texts


def _journal_deploy_line(message: str) -> str:
    return f"2026-12-17T12:05:00+0000 ops1 branchleft-deploy: {message}"


class DeployRefusalTests(unittest.TestCase):
    """The journal check `journal-deploy`: one stack and one closed word per refusal, no text."""

    def fields(self, lines: str) -> dict[str, str]:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 0, lines

        return dict(allowed_lines("journal-deploy", look.run_check("journal-deploy", runner)))

    def test_every_message_the_wrapper_raises_has_a_word_other_than_other(self) -> None:
        # Fifty-five messages today: a new DeployError in the wrapper changes this count on
        # purpose, so
        # that its word is added with it.
        texts = [t for t in _deploy_raise_texts() if not DEPLOY_PREFIX_ONLY.fullmatch(t)]
        self.assertEqual(len(texts), 55)
        for text in texts:
            with self.subTest(text=text[:70]):
                self.assertNotEqual(look.deploy_refusal_word(text), look.OTHER)

    def test_every_word_is_the_message_of_some_raise_in_the_wrapper(self) -> None:
        texts = [t for t in _deploy_raise_texts() if not DEPLOY_PREFIX_ONLY.fullmatch(t)]
        reached = {look.deploy_refusal_word(text) for text in texts}
        self.assertEqual(set(look.DEPLOY_REFUSAL_CLASSES) - reached, set())

    def test_a_prefix_only_raise_is_the_two_known_ones(self) -> None:
        prefixed = [t for t in _deploy_raise_texts() if DEPLOY_PREFIX_ONLY.fullmatch(t)]
        self.assertEqual(len(prefixed), 2)

    def test_a_refusal_prints_its_time_stack_and_word_and_never_its_message(self) -> None:
        digest = "ghcr.io/branchleft/x@sha256:" + "a" * 64
        got = self.fields(
            _journal_deploy_line(
                "'control-plane': refused: restart of branchleft-compose@control-plane "
                f"failed; rolled back to {digest}"
            )
            + "\n"
        )
        self.assertEqual(got["journal_deploy_refusals"], "1")
        self.assertEqual(got["journal_deploy_refusal_1_at"], "2026-12-17T12:05:00Z")
        self.assertEqual(got["journal_deploy_refusal_1_stack"], "control-plane")
        self.assertEqual(got["journal_deploy_refusal_1_class"], "rolled_back")

    def test_a_stack_that_is_not_a_valid_name_is_other_and_no_planted_value_prints(self) -> None:
        text = self.fields(
            _journal_deploy_line(f"'{TENANT} {IP}': refused: invalid stack name: '{LOGIN}'") + "\n"
        )
        self.assertEqual(text["journal_deploy_refusal_1_stack"], "other")
        self.assertEqual(text["journal_deploy_refusal_1_class"], "stack_name")
        rendered = "\n".join(f"{k}: {v}" for k, v in text.items())
        for plant in (TENANT, IP, LOGIN):
            self.assertNotIn(plant, rendered)

    def test_a_message_no_pattern_matches_is_other(self) -> None:
        got = self.fields(_journal_deploy_line("'ops1': refused: something new") + "\n")
        self.assertEqual(got["journal_deploy_refusal_1_class"], "other")

    def test_a_refusal_with_the_journald_pid_after_the_tag_is_counted(self) -> None:
        # journald writes the tag with the pid: `branchleft-deploy[1234]:`, not the bare tag.
        line = (
            "2026-12-17T12:05:00+0000 ops1 branchleft-deploy[1234]: "
            "'control-plane': refused: no compose file at /opt/x"
        )
        got = self.fields(line + "\n")
        self.assertEqual(got["journal_deploy_refusals"], "1")
        self.assertEqual(got["journal_deploy_refusal_1_stack"], "control-plane")
        self.assertEqual(got["journal_deploy_refusal_1_class"], "no_compose_file")

    def test_an_app_host_tenant_slug_in_the_journald_pid_shape_is_other_and_never_printed(
        self,
    ) -> None:
        # On app hosts the wrapper's stack is the tenant's slug, so a made-up one stands in here.
        slug = "example-tenant-gazette"
        hex_slug = "a" * 32
        lines = (
            _journal_deploy_line(f"'{slug}': refused: no compose file at /opt/x").replace(
                "branchleft-deploy:", "branchleft-deploy[4242]:"
            )
            + "\n"
            + _journal_deploy_line(f"'{hex_slug}': refused: no compose file at /opt/x").replace(
                "branchleft-deploy:", "branchleft-deploy[4243]:"
            )
            + "\n"
        )
        got = self.fields(lines)
        self.assertEqual(got["journal_deploy_refusals"], "2")
        self.assertEqual(got["journal_deploy_refusal_1_stack"], "other")
        self.assertEqual(got["journal_deploy_refusal_2_stack"], "other")
        rendered = "\n".join(f"{k}: {v}" for k, v in got.items())
        self.assertNotIn(slug, rendered)
        self.assertNotIn(hex_slug, rendered)

    def test_only_refusals_are_counted_a_rollback_line_is_not_one(self) -> None:
        got = self.fields(
            _journal_deploy_line("'ops1': automatic rollback from a to b -- restart failed")
            + "\n"
            + _journal_deploy_line("'ops1': refused: no compose file at /opt/x")
            + "\n"
        )
        self.assertEqual(got["journal_deploy_entries"], "2")
        self.assertEqual(got["journal_deploy_refusals"], "1")
        self.assertEqual(got["journal_deploy_refusal_1_class"], "no_compose_file")

    def test_the_read_is_the_newest_twenty_since_a_fixed_bound(self) -> None:
        calls: list[tuple[str, ...]] = []

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            calls.append(tuple(argv))
            return 0, ""

        look.run_check("journal-deploy", runner)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0][1:],
            (
                "-t", "branchleft-deploy", "-n", "20", "--no-pager", "-o", "short-iso",
                "--since=-14d",
            ),
        )  # fmt: skip

    def test_a_refusal_word_is_a_closed_word_in_the_schema(self) -> None:
        for word in look.DEPLOY_REFUSAL_CLASSES:
            self.assertRegex(word, r"[a-z_]+\Z")
        schema = look.SCHEMAS["journal-deploy"]
        self.assertIn(look.OTHER, schema["journal_deploy_refusal_#_class"].pattern)


class CaddyConfigTests(unittest.TestCase):
    """The caddy-config check reads the Caddyfile the running caddy container sees (through the
    container's root), the host's Caddyfile, and the container's state and mount words. It prints
    no content, names no path, and runs only the fixed commands."""

    CONTENT_RUNNING = b"reverse_proxy running\n"
    CONTENT_HOST = b"reverse_proxy host\n"
    PID = "4242"
    IMAGE = "sha256:" + "a" * 64
    INSPECT = f"state=running image={IMAGE} mount=expected:ro file-mount"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        container_etc = root / "proc" / self.PID / "root" / "etc" / "caddy"
        container_etc.mkdir(parents=True)
        (container_etc / "Caddyfile").write_bytes(self.CONTENT_RUNNING)
        host_dir = root / "host-caddy"
        host_dir.mkdir()
        (host_dir / "Caddyfile").write_bytes(self.CONTENT_HOST)
        # Change times cannot be set on disk, so every path under the test root reports a change
        # time of two hours ago unless a test sets its own with `set_ctime`. Real mtimes are kept.
        real_lstat = os.lstat
        self.root_key = os.path.normpath(str(root))
        self.default_ctime = datetime.now(UTC).timestamp() - 7200
        self.ctimes: dict[str, float] = {}

        def lstat(path: str) -> os.stat_result:
            info = real_lstat(path)
            key = os.path.normpath(path)
            if not key.startswith(self.root_key):
                return info
            ctime = self.ctimes.get(key, self.default_ctime)
            return os.stat_result(
                (
                    info.st_mode, info.st_ino, info.st_dev, info.st_nlink, info.st_uid,
                    info.st_gid, info.st_size, int(info.st_atime), int(info.st_mtime), int(ctime),
                ),
                {"st_atime": info.st_atime, "st_mtime": info.st_mtime, "st_ctime": ctime},
            )  # fmt: skip

        self.patches = [
            mock.patch.object(look, "PROC_ROOT", str(root / "proc")),
            mock.patch.object(look, "EDGE_CADDY_DIR", str(host_dir)),
            mock.patch.object(look, "EDGE_MEDIA_DIR", str(root / "host-media")),
        ]
        self.lstat_patch = mock.patch.object(look, "_lstat", lstat)
        for patch in self.patches:
            patch.start()
        self.lstat_patch.start()

    def tearDown(self) -> None:
        self.lstat_patch.stop()
        for patch in self.patches:
            patch.stop()
        self.tmp.cleanup()

    def fake(
        self, ps: str, inspect: str, pid: str, calls: list[tuple[str, ...]]
    ) -> Callable[[Sequence[str], int], tuple[int, str]]:
        def run(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            calls.append(tuple(argv))
            if tuple(argv) == look.CADDY_PS_ARGV:
                return 0, ps
            if tuple(argv) == look.CADDY_INSPECT_ARGV:
                return 0, inspect
            if tuple(argv) == look.CADDY_PID_ARGV:
                return 0, pid
            self.fail(f"unexpected command {argv!r}")

        return run

    def look_at(
        self, ps: str = "edge-caddy-1\n", inspect: str | None = None, pid: str = PID
    ) -> tuple[dict[str, str], str, list[tuple[str, ...]]]:
        calls: list[tuple[str, ...]] = []
        text = look.run_check(
            "caddy-config", self.fake(ps, inspect or self.INSPECT, pid, calls), look.Files()
        )
        return dict(allowed_lines("caddy-config", text)), text, calls

    def test_the_check_is_the_one_fixed_step(self) -> None:
        self.assertEqual(tuple(look.CHECKS["caddy-config"]), (look.CaddyConfig(),))
        look.assert_read_only(look.CaddyConfig())

    def test_the_running_file_is_read_through_the_container_root(self) -> None:
        got, _, _ = self.look_at()
        running = hashlib.sha256(self.CONTENT_RUNNING).hexdigest()
        self.assertEqual(running, got["caddy_running_sha256"])
        self.assertEqual(hashlib.sha256(self.CONTENT_HOST).hexdigest(), got["caddy_host_sha256"])
        self.assertEqual("no", got["caddy_running_matches_host"])
        self.assertEqual("running", got["caddy_state"])
        self.assertEqual(self.IMAGE, got["caddy_image_id"])
        self.assertEqual("expected", got["caddy_dir_mount"])
        self.assertEqual("ro", got["caddy_dir_mode"])
        self.assertEqual("yes", got["caddy_file_mount"])

    def test_the_same_bytes_on_both_sides_match(self) -> None:
        (Path(look.EDGE_CADDY_DIR) / "Caddyfile").write_bytes(self.CONTENT_RUNNING)
        got, _, _ = self.look_at()
        self.assertEqual("yes", got["caddy_running_matches_host"])

    def test_a_stopped_container_says_absent_and_is_never_inspected(self) -> None:
        got, _, calls = self.look_at(ps="", inspect="")
        self.assertEqual("absent", got["caddy_state"])
        self.assertEqual("none", got["caddy_running_sha256"])
        self.assertEqual("unknown", got["caddy_running_matches_host"])
        self.assertNotIn(look.CADDY_INSPECT_ARGV, calls)

    def test_a_pid_that_is_not_a_number_is_never_used(self) -> None:
        got, _, _ = self.look_at(pid="../../etc")
        self.assertEqual("none", got["caddy_running_sha256"])

    def test_a_directory_mount_of_another_source_is_reported_as_other(self) -> None:
        got, _, _ = self.look_at(inspect=f"state=running image={self.IMAGE} mount=other:rw")
        self.assertEqual("other", got["caddy_dir_mount"])
        self.assertEqual("rw", got["caddy_dir_mode"])
        self.assertEqual("no", got["caddy_file_mount"])

    def test_the_content_is_never_printed(self) -> None:
        planted = "PLANTED-CADDYFILE-CONTENT"
        container_file = Path(look.PROC_ROOT) / self.PID / "root" / "etc" / "caddy" / "Caddyfile"
        container_file.write_text(planted, encoding="utf-8")
        _, text, _ = self.look_at()
        self.assertNotIn(planted, text)
        self.assertIn(hashlib.sha256(planted.encode()).hexdigest(), text)

    def test_the_inspect_arguments_are_refused_unless_they_are_the_fixed_ones(self) -> None:
        look._assert_command(look.CADDY_INSPECT_ARGV)
        with self.assertRaises(look.NotReadOnly):
            look._assert_command(
                (look.DOCKER, "inspect", "--format", "{{.Config.Env}}", look.EDGE_CADDY_CONTAINER)
            )

    MEDIA_ONE = b"media one\n"
    MEDIA_TWO = b"media two\n"

    @staticmethod
    def media_digest(files: dict[str, bytes]) -> str:
        """The digest the check must print: each file in name order, as its name, a NUL, its
        length in decimal, a NUL and its bytes."""
        digest = hashlib.sha256()
        for name in sorted(files):
            data = files[name]
            digest.update(name.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
        return digest.hexdigest()

    def put_media(self, container: dict[str, bytes], host: dict[str, bytes]) -> None:
        """The media files the running container sees, and the host directory they come from."""
        container_dir = Path(look.PROC_ROOT) / self.PID / "root" / "etc" / "caddy-media"
        for directory, files in ((container_dir, container), (Path(look.EDGE_MEDIA_DIR), host)):
            directory.mkdir(parents=True, exist_ok=True)
            for name, data in files.items():
                (directory / name).write_bytes(data)

    def inspect_started(self, started: float) -> str:
        stamp = datetime.fromtimestamp(started, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return f"{self.INSPECT} started={stamp}"

    def write_autosave(self, when: float) -> None:
        path = Path(look.PROC_ROOT) / self.PID / "root" / "config" / "caddy" / "autosave.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
        os.utime(path, (when, when))

    @staticmethod
    def now() -> float:
        return datetime.now(UTC).timestamp()

    def test_the_media_count_and_one_digest_match_the_host(self) -> None:
        files = {"a.caddy": self.MEDIA_ONE, "b.caddy": self.MEDIA_TWO}
        self.put_media(files, files)
        got, _, _ = self.look_at()
        self.assertEqual("2", got["caddy_media_count"])
        self.assertEqual(self.media_digest(files), got["caddy_media_sha256"])
        self.assertEqual("2", got["caddy_media_host_count"])
        self.assertEqual(self.media_digest(files), got["caddy_media_host_sha256"])
        self.assertEqual("yes", got["caddy_media_matches_host"])

    def test_a_renamed_file_changes_the_digest(self) -> None:
        self.put_media({"b.caddy": self.MEDIA_ONE}, {"a.caddy": self.MEDIA_ONE})
        got, _, _ = self.look_at()
        self.assertNotEqual(got["caddy_media_sha256"], got["caddy_media_host_sha256"])
        self.assertEqual("no", got["caddy_media_matches_host"])

    def test_a_split_file_changes_the_digest(self) -> None:
        self.put_media(
            {"a.caddy": self.MEDIA_ONE, "b.caddy": self.MEDIA_TWO},
            {"a.caddy": self.MEDIA_ONE + self.MEDIA_TWO},
        )
        got, _, _ = self.look_at()
        self.assertNotEqual(got["caddy_media_sha256"], got["caddy_media_host_sha256"])
        self.assertEqual("no", got["caddy_media_matches_host"])

    def test_no_media_directory_is_the_word_absent(self) -> None:
        got, _, _ = self.look_at()
        self.assertEqual("absent", got["caddy_media_sha256"])
        self.assertEqual("0", got["caddy_media_count"])
        self.assertEqual("absent", got["caddy_media_host_sha256"])
        self.assertEqual("yes", got["caddy_media_matches_host"])

    def test_the_media_content_and_its_dates_are_never_printed(self) -> None:
        planted = "PLANTED-MEDIA-CONTENT"
        self.put_media({"a.caddy": planted.encode()}, {"a.caddy": planted.encode()})
        self.write_autosave(self.now() + 3600)
        _, text, _ = self.look_at(inspect=self.inspect_started(self.now() - 7200))
        self.assertNotIn(planted, text)
        self.assertIsNone(re.search(r"\d{4}-\d\d-\d\d", text))

    GOOD_MOUNT = f"state=running image={IMAGE} mount=expected:ro"
    # The autosave's mtime and the container's start, relative to now. The load is after the start
    # and after every default change time (two hours ago).
    LOAD = -3600
    START = -7200

    def same_caddyfile(self) -> None:
        (Path(look.EDGE_CADDY_DIR) / "Caddyfile").write_bytes(self.CONTENT_RUNNING)

    def container_path(self, rel: str) -> str:
        return os.path.normpath(f"{look.PROC_ROOT}/{self.PID}/root{rel}")

    def set_ctime(self, path: str, when: float) -> None:
        self.ctimes[os.path.normpath(path)] = when

    def put_file(self, rel: str, data: bytes) -> None:
        path = Path(self.container_path(rel))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def good_inspect(self, started: float) -> str:
        stamp = datetime.fromtimestamp(started, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return f"{self.GOOD_MOUNT} started={stamp}"

    def all_good(self) -> str:
        """Every input as it must be, the autosave written after the start and after every change.
        Returns the loaded word."""
        self.same_caddyfile()
        self.put_media({"a.caddy": self.MEDIA_ONE}, {"a.caddy": self.MEDIA_ONE})
        self.put_file("/etc/caddy-media/folders/x.map", b"x\n")
        self.put_file("/etc/caddy-tenants/t.map", b"t\n")
        self.write_autosave(self.now() + self.LOAD)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        return got["caddy_loaded"]

    def test_all_inputs_as_they_must_be_load_is_yes(self) -> None:
        self.assertEqual("yes", self.all_good())

    def test_a_media_file_changed_after_the_load_is_unknown(self) -> None:
        self.all_good()
        self.set_ctime(self.container_path("/etc/caddy-media/a.caddy"), self.now() - 1800)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_media_file_deleted_after_the_load_is_unknown(self) -> None:
        both = {"a.caddy": self.MEDIA_ONE, "b.caddy": self.MEDIA_TWO}
        self.put_media(both, both)
        self.put_file("/etc/caddy-media/folders/x.map", b"x\n")
        # The delete removes b.caddy on both sides, so the digests still agree; only the
        # directory's change time (set after the load) shows that a file went.
        (Path(self.container_path("/etc/caddy-media")) / "b.caddy").unlink()
        (Path(look.EDGE_MEDIA_DIR) / "b.caddy").unlink()
        self.same_caddyfile()
        self.write_autosave(self.now() + self.LOAD)
        self.set_ctime(self.container_path("/etc/caddy-media"), self.now() - 1800)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_folder_map_written_after_the_load_is_unknown(self) -> None:
        self.all_good()
        self.set_ctime(self.container_path("/etc/caddy-media/folders/x.map"), self.now() - 1800)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_tenant_map_written_after_the_load_is_unknown(self) -> None:
        self.all_good()
        self.set_ctime(self.container_path("/etc/caddy-tenants/t.map"), self.now() - 1800)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_caddyfile_replaced_after_the_load_is_unknown(self) -> None:
        self.all_good()
        self.set_ctime(f"{look.EDGE_CADDY_DIR}/Caddyfile", self.now() - 1800)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_running_caddyfile_that_differs_from_the_host_is_unknown(self) -> None:
        self.all_good()
        (Path(look.EDGE_CADDY_DIR) / "Caddyfile").write_bytes(self.CONTENT_HOST)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_media_that_differs_from_the_host_is_unknown(self) -> None:
        self.all_good()
        self.put_media({"a.caddy": self.MEDIA_TWO}, {"a.caddy": self.MEDIA_ONE})
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_file_mount_or_another_source_mount_is_unknown(self) -> None:
        self.all_good()
        good = self.good_inspect(self.now() + self.START)
        for inspect in (
            good.replace("mount=expected:ro", "mount=expected:ro file-mount"),
            good.replace("mount=expected:ro", "mount=other:ro"),
        ):
            self.assertIn("started=", inspect)
            with self.subTest(inspect=inspect.split(" started=")[0]):
                got, _, _ = self.look_at(inspect=inspect)
                self.assertEqual("unknown", got["caddy_loaded"])

    def test_no_autosave_with_a_recent_start_is_unknown(self) -> None:
        self.same_caddyfile()
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() - 60))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_an_autosave_older_than_the_start_is_unknown(self) -> None:
        self.same_caddyfile()
        self.write_autosave(self.now() - 3600)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() - 1800))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_ctime_newer_than_an_old_mtime_is_unknown(self) -> None:
        self.all_good()
        old = self.now() - 10000
        # Every input's mtime is old, so only a change time can make the load unknown.
        for rel in (
            "/etc/caddy-media/a.caddy",
            "/etc/caddy-media/folders/x.map",
            "/etc/caddy-tenants/t.map",
        ):
            os.utime(self.container_path(rel), (old, old))
        path = self.container_path("/etc/caddy-media/a.caddy")
        self.set_ctime(path, self.now() - 1800)
        got, _, _ = self.look_at(inspect=self.good_inspect(self.now() + self.START))
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_no_load_record_is_unknown(self) -> None:
        got, _, _ = self.look_at(inspect=self.INSPECT)
        self.assertEqual("unknown", got["caddy_loaded"])

    def test_a_stopped_container_has_no_load_record(self) -> None:
        got, _, _ = self.look_at(ps="", inspect="")
        self.assertEqual("unknown", got["caddy_loaded"])


class FileStatTests(unittest.TestCase):
    """The file-stat check prints, for the two paths the edge's entry program reads, whether each
    exists, its kind, octal mode, owner and group names, and the SHA-256 of a regular file's
    content (`dir` for a directory). No content, no other path and no name outside the list."""

    class Lines(look.Files):
        """A Files whose one stat per path is the given line, and nothing else."""

        def __init__(self, by_path: dict[str, str]) -> None:
            self.by_path = by_path

        def file_stat(self, path: str) -> look.Raw:
            # A path the test does not set is absent: the later STAT_PATHS entries are read by
            # their own tests.
            return look.Raw(0, (self.by_path.get(path, "absent none none none none none"),))

    TARGETS = "/etc/branchleft/edge-targets.json"
    DESCRIPTORS = "/var/lib/branchleft/edge-descriptors"

    def run_with(self, targets: str, descriptors: str) -> tuple[str, dict[str, str]]:
        files = self.Lines({self.TARGETS: targets, self.DESCRIPTORS: descriptors})
        raw_out = look.run_check("file-stat", hostile_runner, files)
        return raw_out, {
            key: value
            for key, value in allowed_lines("file-stat", raw_out)
            if key.startswith("edge_")
        }

    def test_the_check_reads_exactly_the_listed_paths(self) -> None:
        self.assertEqual(set(look.STAT_PATHS), {self.TARGETS, self.DESCRIPTORS})
        self.assertEqual(
            tuple(look.CHECKS["file-stat"]), tuple(look.Stat(path) for path in look.STAT_PATHS)
        )

    def test_the_paths_are_the_ones_the_entry_program_reads(self) -> None:
        entry = (ROOT / "hetzner" / "edge-t" / "entry" / "branchleft_edge_entry.py").read_text(
            encoding="utf-8"
        )
        self.assertIn(f'DESCRIPTOR_DIR = "{self.DESCRIPTORS}"', entry)
        self.assertIn(f'TARGETS_FILE = "{self.TARGETS}"', entry)

    def test_a_present_file_prints_its_state_kind_mode_owner_group_and_digest(self) -> None:
        digest = hashlib.sha256(b"appHostIps").hexdigest()
        _, got = self.run_with(
            f"present file 0644 root root {digest}", "present dir 0755 root root dir"
        )
        self.assertEqual(
            {
                "edge_targets_state": "present",
                "edge_targets_kind": "file",
                "edge_targets_mode": "0644",
                "edge_targets_owner": "root",
                "edge_targets_group": "root",
                "edge_targets_sha256": digest,
                "edge_descriptors_state": "present",
                "edge_descriptors_kind": "dir",
                "edge_descriptors_mode": "0755",
                "edge_descriptors_owner": "root",
                "edge_descriptors_group": "root",
                "edge_descriptors_sha256": "dir",
            },
            got,
        )

    def test_an_absent_path_prints_absent_and_none(self) -> None:
        raw_out, got = self.run_with(
            "absent none none none none none", "absent none none none none none"
        )
        self.assertEqual("absent", got["edge_targets_state"])
        self.assertEqual("none", got["edge_targets_mode"])
        self.assertEqual("none", got["edge_descriptors_sha256"])
        self.assertNotIn("fields_rejected", raw_out)

    def test_an_owner_or_group_outside_the_list_prints_other(self) -> None:
        digest = hashlib.sha256(b"x").hexdigest()
        _, got = self.run_with(
            f"present file 0600 ansible-look operator {digest}", "present dir 0755 root root dir"
        )
        self.assertEqual("other", got["edge_targets_owner"])
        self.assertEqual("other", got["edge_targets_group"])

    def test_a_symlink_is_reported_as_a_link_with_no_digest(self) -> None:
        _, got = self.run_with("present link 0777 root root none", "present dir 0755 root root dir")
        self.assertEqual("link", got["edge_targets_kind"])
        self.assertEqual("none", got["edge_targets_sha256"])

    def test_real_lines_for_a_file_a_directory_and_an_absent_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            file_path = Path(tmp) / "targets.json"
            file_path.write_bytes(b'{"appHostIps": []}')
            file_line = look._stat_line(str(file_path))
            dir_line = look._stat_line(tmp)
            absent_line = look._stat_line(str(Path(tmp) / "missing"))
        self.assertTrue(file_line.startswith("present file 0"), file_line)
        self.assertTrue(file_line.endswith(hashlib.sha256(b'{"appHostIps": []}').hexdigest()))
        self.assertTrue(dir_line.startswith("present dir 0"), dir_line)
        self.assertTrue(dir_line.endswith(" dir"), dir_line)
        self.assertEqual("absent none none none none none", absent_line)

    def test_a_symlink_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.json"
            target.write_bytes(b"{}")
            link = Path(tmp) / "link.json"
            link.symlink_to(target)
            line = look._stat_line(str(link))
        self.assertTrue(line.startswith("present link "), line)
        self.assertTrue(line.endswith(" none"), line)

    def test_the_content_is_never_printed(self) -> None:
        planted = "PLANTED-STAND-IN-CONTENT"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            path.write_text(planted, encoding="utf-8")
            line = look._stat_line(str(path))
        absent = "absent none none none none none"
        files = self.Lines({self.TARGETS: line, self.DESCRIPTORS: absent})
        raw_out = look.run_check("file-stat", hostile_runner, files)
        self.assertNotIn(planted, line)
        self.assertNotIn(planted, raw_out)
        self.assertIn(hashlib.sha256(planted.encode()).hexdigest(), raw_out)

    def test_a_path_outside_the_list_is_refused_before_anything_runs(self) -> None:
        for path in (
            "/etc/shadow",
            "/etc/branchleft/secrets/stripe-live-key",
            "/etc/branchleft/../shadow",
            "/var/lib/branchleft/edge-descriptors/../../secret",
        ):
            with self.subTest(path=path), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Stat(path))


class TenantRouterUnitTests(unittest.TestCase):
    """The `tenant-routers` check: per claimed tenant's router unit, by position, its systemd state,
    restarts and exit status, and the closed reason its journal gives (an error class, and the
    exception class name alone). Nothing of a uid, a unit name, a port, an address or a message is
    printed, and a secret-like name prints as `redacted`."""

    UID = "30001"
    SHOW_UP = (
        "ActiveState=activating\nSubState=auto-restart\nResult=exit-code\n"
        "NRestarts=4\nExecMainStatus=1\n"
    )
    JOURNAL = (
        "2026-12-21T11:00:00+0000 appt1 systemd[1]: branchleft-tenant-health@30001.service: "
        "Main process exited, code=exited, status=1/FAILURE\n"
        "2026-12-21T11:00:00+0000 appt1 python3[99]: OSError: [Errno 99] Can't assign requested "
        "address 10.20.30.40:40002 tenant-alpha-customer\n"
    )

    class Units(look.Files):
        def __init__(self, uids: tuple[str, ...]) -> None:
            self.uids = uids

        def tenant_router_uids(self) -> look.Raw:
            return look.Raw(0, self.uids)

    def _run(self, uids: tuple[str, ...], show: str, journal: str) -> str:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if "show" in argv:
                return 0, show
            return 0, journal

        return look.run_check("tenant-routers", runner, self.Units(uids))

    def test_a_restarting_router_reports_its_state_and_the_closed_reason(self) -> None:
        got = dict(
            allowed_lines("tenant-routers", self._run((self.UID,), self.SHOW_UP, self.JOURNAL))
        )
        self.assertEqual(got["tenant_routers_units"], "1")
        self.assertEqual(got["tenant_router_1_active"], "activating")
        self.assertEqual(got["tenant_router_1_sub"], "auto-restart")
        self.assertEqual(got["tenant_router_1_result"], "exit-code")
        self.assertEqual(got["tenant_router_1_restarts"], "4")
        self.assertEqual(got["tenant_router_1_exec_status"], "1")
        self.assertEqual(got["tenant_router_1_error_class"], "exit-code")
        self.assertEqual(got["tenant_router_1_exception"], "OSError")

    def test_nothing_of_the_uid_name_port_address_or_message_is_printed(self) -> None:
        text = self._run((self.UID,), self.SHOW_UP, self.JOURNAL)
        for planted in (self.UID, "30001", "40002", "10.20.30.40", "tenant-alpha", "Can't assign"):
            self.assertNotIn(planted, text)

    def test_a_secret_like_exception_name_prints_as_redacted(self) -> None:
        journal = "2026-12-21T11:00:00+0000 appt1 python3[9]: SecretAccessError: boom\n"
        got = dict(allowed_lines("tenant-routers", self._run((self.UID,), self.SHOW_UP, journal)))
        self.assertEqual(got["tenant_router_1_exception"], "redacted")
        self.assertNotIn("SecretAccessError", self._run((self.UID,), self.SHOW_UP, journal))

    def test_a_long_digit_bearing_run_in_the_name_is_redacted(self) -> None:
        journal = "2026-12-21T11:00:00+0000 appt1 python3[9]: Err9f3a8c2d1b7e4a6f0c9d2e1bError: x\n"
        self.assertNotIn(
            "Err9f3a8c2d1b7e4a6f0c9d2e1b", self._run((self.UID,), self.SHOW_UP, journal)
        )

    def test_the_secret_like_check_is_what_redacts_the_name(self) -> None:
        # Red without the redaction: with the marker list emptied, the same secret-like name prints.
        journal = "2026-12-21T11:00:00+0000 appt1 python3[9]: SecretAccessError: boom\n"
        with mock.patch.object(look, "SECRET_LIKE", re.compile(r"(?!)")):
            text = self._run((self.UID,), self.SHOW_UP, journal)
        self.assertIn("SecretAccessError", text)

    def test_a_router_with_no_journal_reason_reads_none(self) -> None:
        got = dict(
            allowed_lines("tenant-routers", self._run((self.UID,), "ActiveState=active\n", ""))
        )
        self.assertEqual(got["tenant_router_1_error_class"], "none")
        self.assertEqual(got["tenant_router_1_exception"], "none")
        self.assertEqual(got["tenant_router_1_restarts"], "none")

    def test_no_claim_means_no_unit_lines(self) -> None:
        got = dict(allowed_lines("tenant-routers", self._run((), "", "")))
        self.assertEqual(got["tenant_routers_units"], "0")
        self.assertNotIn("tenant_router_1_active", got)

    def test_only_the_router_unit_form_is_asked_of_systemd_and_the_journal(self) -> None:
        unit = look.TENANT_ROUTER_UNIT.format(uid=self.UID)
        look._assert_command(look._tenant_show(unit))
        look._assert_command(look._tenant_journal(unit))
        for bad in (
            "branchleft-tenant-health@root.service",
            "branchleft-tenant-health@1000.service",
            "branchleft-tenant-health@300011.service",
        ):
            with self.subTest(unit=bad), self.assertRaises(look.NotReadOnly):
                look._assert_command(look._tenant_journal(bad))
            with self.subTest(unit=bad), self.assertRaises(look.NotReadOnly):
                look._assert_command(look._tenant_show(bad))

    def test_the_journal_read_is_bounded(self) -> None:
        argv = look._tenant_journal(look.TENANT_ROUTER_UNIT.format(uid=self.UID))
        self.assertLessEqual(int(argv[argv.index("-n") + 1]), look.JOURNAL_MAX_LINES)
        self.assertNotIn("-f", argv)

    def test_the_register_reader_keeps_only_well_formed_router_uids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            register = Path(tmp) / "register"
            register.mkdir()
            (register / "tenant-alpha.json").write_text('{"uid": 30001, "port": 40000}')
            (register / "tenant-beta.json").write_text('{"uid": 5, "port": 40000}')
            unit = Path(tmp) / "unit"
            unit.write_text("[Unit]\n")
            with (
                mock.patch.object(look, "TENANT_REGISTER_DIR", str(register)),
                mock.patch.object(look, "TENANT_ROUTER_UNIT_FILE", str(unit)),
            ):
                raw = look.Files().tenant_router_uids()
            self.assertEqual(raw.lines, ("30001",))
            with mock.patch.object(look, "TENANT_ROUTER_UNIT_FILE", str(Path(tmp) / "absent")):
                self.assertEqual(look.Files().tenant_router_uids().lines, ())

    def test_the_check_is_registered_and_its_fields_are_the_schema(self) -> None:
        self.assertIn("tenant-routers", look.CHECKS)
        self.assertIn("tenant-routers", look.FORMATTERS)
        self.assertIn("tenant-routers", look.SCHEMAS)


class TenantRouterLookTests(unittest.TestCase):
    """The look's tenant-router counts: whether the router unit is installed, and for each claimed
    tenant whether its unit is active and its /healthz answers 200. Counts and fixed words only: a
    tenant's name, uid, port and the bind address are never printed."""

    CLAIM_NAME = "tenant-alpha-customer"
    BIND = "10.20.30.40"
    STATES_UP = (
        "branchleft-tenant-health@30001.service loaded active running -\n"
        "branchleft-tenant-health@30002.service loaded active running -\n"
    )

    class Probe(look.Files):
        def __init__(self, lines: tuple[str, ...]) -> None:
            self.lines = lines

        def tenant_routers(self) -> look.Raw:
            return look.Raw(0, self.lines)

    def _fields_for(self, lines: tuple[str, ...], states: str) -> dict[str, str]:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if look.SYSTEMCTL in argv and "list-units" in argv and "--all" in argv:
                return 0, states
            return hostile_runner(argv, timeout)

        return _fields("unit-status", files=self.Probe(lines), runner=runner)

    def test_a_host_not_running_the_routers_says_not_wired_and_is_not_red(self) -> None:
        got = self._fields_for(("not-wired",), "")
        self.assertEqual(got["tenant_routers_wired"], "no")
        self.assertEqual(got["tenant_routers_state"], "not-wired")
        self.assertEqual(got["tenant_routers_claims"], "0")
        self.assertEqual(got["tenant_routers_red"], "0")

    def test_claims_with_an_active_unit_and_a_200_are_green(self) -> None:
        got = self._fields_for(("ok", "30001 40000 200", "30002 40004 200"), self.STATES_UP)
        self.assertEqual(got["tenant_routers_wired"], "yes")
        self.assertEqual(got["tenant_routers_state"], "ok")
        self.assertEqual(got["tenant_routers_claims"], "2")
        self.assertEqual(got["tenant_routers_active"], "2")
        self.assertEqual(got["tenant_routers_absent"], "0")
        self.assertEqual(got["tenant_routers_healthy"], "2")
        self.assertEqual(got["tenant_routers_red"], "0")

    def test_a_claimed_tenant_with_no_router_unit_is_red_and_counted_absent(self) -> None:
        one_up = "branchleft-tenant-health@30001.service loaded active running -\n"
        got = self._fields_for(("ok", "30001 40000 200", "30002 40004 refused"), one_up)
        self.assertEqual(got["tenant_routers_absent"], "1")
        self.assertEqual(got["tenant_routers_healthy"], "1")
        self.assertEqual(got["tenant_routers_red"], "1")

    def test_an_active_router_whose_healthz_is_not_200_is_red(self) -> None:
        got = self._fields_for(("ok", "30001 40000 200", "30002 40004 503"), self.STATES_UP)
        self.assertEqual(got["tenant_routers_active"], "2")
        self.assertEqual(got["tenant_routers_healthy"], "1")
        self.assertEqual(got["tenant_routers_red"], "1")

    def test_a_claim_whose_bind_address_is_refused_is_red_not_hidden(self) -> None:
        got = self._fields_for(("bind-refused", "30001 40000 not-probed"), "")
        self.assertEqual(got["tenant_routers_state"], "bind-refused")
        self.assertEqual(got["tenant_routers_claims"], "1")
        self.assertEqual(got["tenant_routers_red"], "1")

    def test_the_look_prints_no_name_uid_port_or_address(self) -> None:
        text = _look("unit-status", files=self.Probe(("ok", "30001 40000 200")), runner=None)
        for planted in (self.CLAIM_NAME, self.BIND, "30001", "40000"):
            self.assertNotIn(planted, text)

    def test_the_real_reader_finds_a_live_router_on_the_bind_address_and_prints_nothing_of_it(
        self,
    ) -> None:
        class Answer(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server's naming
                self.send_response(200 if self.path == "/healthz" else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            health_port = server.server_address[1]
            claim_port = health_port - look.TENANT_HEALTH_OFFSET
            with tempfile.TemporaryDirectory() as tmp:
                register = Path(tmp) / "register"
                register.mkdir()
                (register / f"{self.CLAIM_NAME}.json").write_text(
                    f'{{"uid": 30001, "port": {claim_port}}}', encoding="utf-8"
                )
                bind = Path(tmp) / "bind-address"
                bind.write_text("127.0.0.1\n", encoding="utf-8")
                unit = Path(tmp) / "unit"
                unit.write_text("[Unit]\n", encoding="utf-8")
                with (
                    mock.patch.object(look, "TENANT_REGISTER_DIR", str(register)),
                    mock.patch.object(look, "TENANT_BIND_FILE", str(bind)),
                    mock.patch.object(look, "TENANT_ROUTER_UNIT_FILE", str(unit)),
                ):
                    raw = look.Files().tenant_routers()
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(raw.lines, ("ok", "30001 " + str(claim_port) + " 200"))
        self.assertNotIn(self.CLAIM_NAME, "\n".join(raw.lines))

    def test_the_real_reader_refuses_a_public_bind_address_and_probes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            register = Path(tmp) / "register"
            register.mkdir()
            (register / f"{self.CLAIM_NAME}.json").write_text(
                '{"uid": 30001, "port": 40000}', encoding="utf-8"
            )
            bind = Path(tmp) / "bind-address"
            bind.write_text("8.8.8.8\n", encoding="utf-8")
            unit = Path(tmp) / "unit"
            unit.write_text("[Unit]\n", encoding="utf-8")
            with (
                mock.patch.object(look, "TENANT_REGISTER_DIR", str(register)),
                mock.patch.object(look, "TENANT_BIND_FILE", str(bind)),
                mock.patch.object(look, "TENANT_ROUTER_UNIT_FILE", str(unit)),
            ):
                raw = look.Files().tenant_routers()
        self.assertEqual(raw.lines, ("bind-refused", "30001 40000 not-probed"))


VENDORED_ROUTER = (
    ROOT
    / "ansible/roles/tenant_health_router/files/ghost-platform/demo-host/provision/health_router.py"
)


def _vendored_router() -> ModuleType:
    """The vendored tenant router, loaded as a module of its own: its decision is the real one.

    Raises:
        AssertionError: when the vendored file cannot be loaded.
    """
    spec = importlib.util.spec_from_file_location("vendored_health_router", VENDORED_ROUTER)
    if spec is None or spec.loader is None:
        raise AssertionError
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NodeEnvFormatTests(unittest.TestCase):
    EXPECTED: str = (
        '{{range .Config.Env}}{{if eq (printf "%.9s" .) "NODE_ENV="}} env-key{{end}}'
        '{{if eq . "NODE_ENV=production"}} env-production{{end}}{{end}}'
    )

    def test_the_format_text_is_pinned_exactly(self) -> None:
        self.assertEqual(look.NODE_ENV_FORMAT, self.EXPECTED)

    def test_every_action_is_a_fixed_test_and_every_printed_word_is_a_literal(self) -> None:
        actions = re.findall(r"\{\{(.*?)\}\}", look.NODE_ENV_FORMAT)
        allowed = {
            "range .Config.Env",
            'if eq (printf "%.9s" .) "NODE_ENV="',
            'if eq . "NODE_ENV=production"',
            "end",
        }
        self.assertEqual(set(actions) - allowed, set())
        self.assertNotIn("{{.}}", look.NODE_ENV_FORMAT)
        self.assertNotIn("json", look.NODE_ENV_FORMAT)
        # Text outside the actions is only the two fixed words.
        literal = re.sub(r"\{\{.*?\}\}", " ", look.NODE_ENV_FORMAT).split()
        self.assertEqual(sorted(set(literal)), ["env-key", "env-production"])
        # `.Config.Env` appears once, and only as the range's subject.
        self.assertEqual(look.NODE_ENV_FORMAT.count(".Config.Env"), 1)
        self.assertIn("{{range .Config.Env}}", look.NODE_ENV_FORMAT)

    def test_the_environment_format_stays_refused_by_the_inspect_step(self) -> None:
        for fmt in ("{{.Config.Env}}", look.NODE_ENV_FORMAT + "{{.Config.Env}}"):
            with self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.EachContainer(fmt))
        self.assertNotIn(look.NODE_ENV_FORMAT, look.INSPECT_FORMATS)


class NodeEnvHostileTests(unittest.TestCase):
    def _runner(self, env_text: str) -> look.Runner:
        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv[1:2]) == ("inspect",) and argv[3] == look.NODE_ENV_FORMAT:
                return 0, env_text
            return hostile_runner(argv, timeout)

        return runner

    def test_planted_env_lines_names_and_secrets_never_reach_the_output(self) -> None:
        hostile = f"NODE_ENV=production SECRET=hunter2 {CONTAINER} {IMAGE} {TENANT}\n"
        text = look.run_check("container-health", self._runner(hostile), HostileFiles())
        got = dict(allowed_lines("container-health", text))
        for planted in ("hunter2", "SECRET", TENANT, IMAGE, CONTAINER, "NODE_ENV"):
            self.assertNotIn(planted, text)
        self.assertEqual(got["containers_node_env_checked"], "0")
        self.assertEqual(got["containers_node_env_production_all"], "false")

    def test_the_fixed_words_are_counted_and_all_production_is_true_only_when_every_one_is(
        self,
    ) -> None:
        production = look.run_check(
            "container-health", self._runner("env-key env-production"), HostileFiles()
        )
        got = dict(allowed_lines("container-health", production))
        self.assertEqual(got["containers_node_env_checked"], "1")
        self.assertEqual(got["containers_node_env_production"], "1")
        self.assertEqual(got["containers_node_env_production_all"], "true")
        staging = look.run_check("container-health", self._runner("env-key"), HostileFiles())
        got = dict(allowed_lines("container-health", staging))
        self.assertEqual(got["containers_node_env_checked"], "1")
        self.assertEqual(got["containers_node_env_production"], "0")
        self.assertEqual(got["containers_node_env_production_all"], "false")

    def test_no_container_with_a_node_env_key_reads_as_not_checked(self) -> None:
        text = look.run_check("container-health", self._runner("\n"), HostileFiles())
        got = dict(allowed_lines("container-health", text))
        self.assertEqual(got["containers_node_env_checked"], "0")
        self.assertEqual(got["containers_node_env_production_all"], "false")


class TenantColourTests(unittest.TestCase):
    """Loopback claims answered by the vendored tenant handler, its Ghost probe stubbed: each
    claim's colour names and the colourless GET go through the router's real decision."""

    def setUp(self) -> None:
        self.router = _vendored_router()
        self.servers: list[ThreadingHTTPServer] = []
        self.tmp = tempfile.TemporaryDirectory()
        self.register = Path(self.tmp.name) / "register"
        self.register.mkdir()
        (self.register / "bind-address").write_text("127.0.0.1\n")
        self.unit = Path(self.tmp.name) / "unit.service"
        self.unit.write_text("")
        self.patches = [
            mock.patch.object(look, "TENANT_REGISTER_DIR", str(self.register)),
            mock.patch.object(look, "TENANT_BIND_FILE", str(self.register / "bind-address")),
            mock.patch.object(look, "TENANT_ROUTER_UNIT_FILE", str(self.unit)),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self) -> None:
        for patch in self.patches:
            patch.stop()
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.tmp.cleanup()

    def _claim(
        self,
        name: str,
        ghost: Callable[[int, int], int] | None = None,
        *,
        stub: type | None = None,
    ) -> None:
        """One claim on an ephemeral health port, its app port two below. The real tenant handler
        is installed once the app port is known; `ghost(app, port)` is its Ghost probe. `stub`
        replaces the handler with a fixed one instead.

        Raises:
            AssertionError: when neither a Ghost probe nor a stub is given.
        """
        server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        self.servers.append(server)
        app = server.server_address[1] - self.router.TENANT_HEALTH_OFFSET
        if stub is not None:
            server.RequestHandlerClass = stub
        elif ghost is None:
            raise AssertionError
        else:
            probe = functools.partial(ghost, app)
            server.RequestHandlerClass = self.router.make_tenant_handler(app, "127.0.0.1", probe)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        claim = {"uid": 1000 + len(self.servers), "port": app}
        (self.register / f"{name}.json").write_text(json.dumps(claim))

    def _answers(self) -> tuple[int, int, str]:
        a, b, refused = look.Files().tenant_colours().lines
        return int(a), int(b), refused

    def test_each_colour_is_answered_by_name_and_the_colourless_get_is_refused(self) -> None:
        self._claim("one", lambda app, port: 200)
        self.assertEqual(self._answers(), (1, 1, "true"))

    def test_the_count_follows_the_colour_whose_ghost_answers(self) -> None:
        # Only colour a's Ghost, on the claim's own app port, answers 200.
        self._claim("one", lambda app, port: 200 if port == app else 503)
        self.assertEqual(self._answers(), (1, 0, "true"))

    def test_a_stub_that_answers_200_to_a_colourless_get_is_not_refused(self) -> None:
        class Always200(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._claim("one", stub=Always200)
        self.assertEqual(self._answers(), (1, 1, "false"))

    def test_an_unreadable_claim_counts_as_not_answering_and_is_not_refused(self) -> None:
        self._claim("one", lambda app, port: 200)
        (self.register / "broken.json").write_text("not json")
        self.assertEqual(self._answers(), (1, 1, "false"))

    def test_no_claim_is_not_refused(self) -> None:
        self.assertEqual(self._answers(), (0, 0, "false"))

    def test_the_offsets_header_and_health_offset_are_the_vendored_routers(self) -> None:
        router = _vendored_router()
        self.assertEqual(dict(look.TENANT_COLOUR_OFFSETS), dict(router.TENANT_COLOUR_OFFSETS))
        self.assertEqual(look.TENANT_HEALTH_OFFSET, router.TENANT_HEALTH_OFFSET)
        self.assertEqual(look.COLOUR_HEADER, router.COLOUR_HEADER)


SPOOL_NOW: Final = 1_800_000_000.0
SPOOL_SCHEMA: Final = (
    "CREATE TABLE queue_batches (batch_id TEXT PRIMARY KEY, domain TEXT NOT NULL,"
    " email_id TEXT, payload TEXT NOT NULL, created_at REAL NOT NULL, completed_at REAL,"
    " lease_id TEXT);"
    "CREATE TABLE queue_recipients (id TEXT NOT NULL, batch_id TEXT NOT NULL,"
    " recipient TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',"
    " drain_count INTEGER NOT NULL DEFAULT 0, available_at REAL NOT NULL, held_until REAL,"
    " last_error TEXT, PRIMARY KEY (batch_id, recipient));"
)


def _make_spool(
    path: Path,
    batches: Sequence[tuple[str, float]],
    recipients: Sequence[tuple[str, str]],
) -> None:
    """A spool database with the shim's two queue tables: batches as (id, created_at), recipients as
    (batch id, status). Only the columns the look reads carry real values."""
    connection = sqlite3.connect(path)
    connection.executescript(SPOOL_SCHEMA)
    for batch_id, created in batches:
        connection.execute(
            "INSERT INTO queue_batches (batch_id, domain, payload, created_at)"
            " VALUES (?, 'example.test', '{}', ?)",
            (batch_id, created),
        )
    for index, (batch_id, status) in enumerate(recipients):
        connection.execute(
            "INSERT INTO queue_recipients (id, batch_id, recipient, status, available_at)"
            " VALUES (?, ?, ?, ?, 0)",
            (f"id-{index}", batch_id, f"r{index}@example.test", status),
        )
    connection.commit()
    connection.close()


class SpoolFiles(look.Files):
    """The real files class with the spool read pointed at one test database."""

    def __init__(self, path: str) -> None:
        self.path = path

    def spool_queue(self) -> look.Raw:
        return look.spool_queue_summary(self.path, now=lambda: SPOOL_NOW)


def _spool_fields(path: str) -> dict[str, str]:
    return dict(allowed_lines("mail-spool-queue", _look("mail-spool-queue", SpoolFiles(path))))


class MailSpoolQueueTests(unittest.TestCase):
    """The mail spool's queue look: a good answer, an empty one, and an unreadable source, which
    must read as `unreadable` and never as zero."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)

    def tearDown(self) -> None:
        self._dir.cleanup()

    def test_a_good_queue_prints_the_counts_and_the_two_ages(self) -> None:
        database = self.root / "spool.sqlite"
        _make_spool(
            database,
            batches=[("b1", SPOOL_NOW - 7200), ("b2", SPOOL_NOW - 100)],
            recipients=[("b1", "pending"), ("b1", "held"), ("b1", "sent"), ("b2", "failed")],
        )
        self.assertEqual(
            _spool_fields(str(database)),
            {
                "mail_spool_state": "ok",
                "mail_spool_pending": "1",
                "mail_spool_held": "1",
                "mail_spool_sent": "1",
                "mail_spool_delivered": "0",
                "mail_spool_failed": "1",
                "mail_spool_suppressed": "0",
                "mail_spool_other": "0",
                "mail_spool_newest_batch_minutes": "1",
                "mail_spool_oldest_undrained_hours": "2",
            },
        )

    def test_a_delivered_email_shows_as_delivered_not_as_nothing(self) -> None:
        database = self.root / "spool.sqlite"
        _make_spool(database, batches=[("b1", SPOOL_NOW - 300)], recipients=[("b1", "delivered")])
        self.assertEqual(
            _spool_fields(str(database)),
            {
                "mail_spool_state": "ok",
                "mail_spool_pending": "0",
                "mail_spool_held": "0",
                "mail_spool_sent": "0",
                "mail_spool_delivered": "1",
                "mail_spool_failed": "0",
                "mail_spool_suppressed": "0",
                "mail_spool_other": "0",
                "mail_spool_newest_batch_minutes": "5",
                "mail_spool_oldest_undrained_hours": "none",
            },
        )

    def test_an_empty_spool_prints_seven_zeros_and_none_twice(self) -> None:
        database = self.root / "spool.sqlite"
        _make_spool(database, batches=[], recipients=[])
        self.assertEqual(
            _spool_fields(str(database)),
            {
                "mail_spool_state": "ok",
                "mail_spool_pending": "0",
                "mail_spool_held": "0",
                "mail_spool_sent": "0",
                "mail_spool_delivered": "0",
                "mail_spool_failed": "0",
                "mail_spool_suppressed": "0",
                "mail_spool_other": "0",
                "mail_spool_newest_batch_minutes": "none",
                "mail_spool_oldest_undrained_hours": "none",
            },
        )

    def test_an_unknown_status_counts_as_other_and_its_word_is_never_printed(self) -> None:
        database = self.root / "spool.sqlite"
        _make_spool(database, batches=[("b1", SPOOL_NOW - 60)], recipients=[("b1", "zorblax")])
        text = _look("mail-spool-queue", SpoolFiles(str(database)))
        self.assertNotIn("zorblax", text)
        fields = _spool_fields(str(database))
        self.assertEqual(fields["mail_spool_other"], "1")
        self.assertEqual(fields["mail_spool_pending"], "0")
        self.assertEqual(fields["mail_spool_oldest_undrained_hours"], "none")

    def test_the_six_statuses_are_the_shims_and_the_look_counts_exactly_those(self) -> None:
        shim_statuses = ("pending", "held", "sent", "delivered", "failed", "suppressed")
        self.assertEqual(look.SPOOL_STATUSES, shim_statuses)

    def test_an_unreadable_source_prints_its_state_and_never_a_count(self) -> None:
        garbage = self.root / "garbage.sqlite"
        garbage.write_bytes(b"not a database at all" * 50)
        no_tables = self.root / "empty.sqlite"
        sqlite3.connect(no_tables).close()
        for path, state in (
            (garbage, "unreadable"),
            (no_tables, "unreadable"),
            (self.root / "absent.sqlite", "absent"),
            (self.root, "not-regular"),
        ):
            fields = _spool_fields(str(path))
            self.assertEqual(fields, {"mail_spool_state": state}, str(path))

    def test_the_fixed_path_is_the_mail_spool_volume_the_role_mounts(self) -> None:
        role = (ROOT / "ansible" / "roles" / "demo1_egress_spool" / "vars" / "main.yml").read_text()
        self.assertIn("demo1_egress_spool_volume: branchleft-mail-spool-data", role)
        self.assertTrue(
            look.SPOOL_DB_PATH.endswith("/branchleft-mail-spool-data/_data/spool.sqlite")
        )
        self.assertIn("mail-spool-queue", look.CHECKS)


class _RefusedConnection:
    """A stand-in connection whose request fails the way a refused connect does."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        self.args = args

    def request(self, *args: object) -> None:
        raise ConnectionRefusedError

    def close(self) -> None:
        return None


class _StatusConnection(_RefusedConnection):
    """A stand-in connection that answers with one fixed status and no body the look keeps."""

    status = 200

    def request(self, *args: object) -> None:
        return None

    def getresponse(self) -> object:
        status = self.status

        class _Response:
            def __init__(self) -> None:
                self.status = status

        return _Response()


class TrialAndCertTests(unittest.TestCase):
    """The trials' state count on ops1 and the certificate check's answer on the tenant edge.

    Both are fixed reads: one argument list into the portal database, and one GET of the ask
    endpoint for a name the look holds itself. Neither prints a name, a demo id or an address. A
    read that fails prints `unreadable`, never a zero or a pass.
    """

    def test_the_trial_read_is_a_fixed_read_only_argv_on_the_portal_database(self) -> None:
        self.assertIn(look.PORTAL_TRIAL_STATES_ARGV, look.PORTAL_DB_ARGVS)
        look.assert_read_only(look.Run(look.PORTAL_TRIAL_STATES_ARGV))
        writes = re.compile(r"\b(insert|update|delete|create|alter|drop|grant|truncate)\b", re.I)
        self.assertIsNone(writes.search(look.PORTAL_TRIAL_STATES_QUERY))

    def test_the_trial_query_takes_each_demos_newest_state_and_the_list_is_the_portal_one(
        self,
    ) -> None:
        self.assertIn("DISTINCT ON (demo_id)", look.PORTAL_TRIAL_STATES_QUERY)
        self.assertIn("ORDER BY demo_id, sequence DESC", look.PORTAL_TRIAL_STATES_QUERY)
        self.assertEqual(len(look.DEMO_STATES), 14)
        self.assertEqual(look.DEMO_STATES[0], "VERIFIED")
        self.assertEqual(look.DEMO_STATES[-1], "PURGED")

    def test_a_good_answer_prints_one_count_per_state_and_the_other_count(self) -> None:
        counts = ["3", "0", "2", "1", *["0"] * 10, "4"]
        out = look.Out(look.SCHEMAS["portal-trial-states"])
        look.fmt_portal_trial_states(out, [look.Raw(0, ("|".join(counts),))])
        text = out.text()
        self.assertIn("portal_trials_status: read\n", text)
        self.assertIn("portal_trials_verified: 3\n", text)
        self.assertIn("portal_trials_provisioning: 1\n", text)
        self.assertIn("portal_trials_other_state: 4\n", text)
        self.assertEqual(text.count("portal_trials_"), 1 + len(look.DEMO_STATES) + 1)

    def test_an_unreadable_trial_read_prints_unreadable_and_no_count(self) -> None:
        bad_answers = (
            look.Raw(1),
            look.Raw(1, ("ERROR:  relation does not exist",)),
            look.Raw(0, ("ERROR:  relation does not exist",)),
            look.Raw(0, ("1|2|3",)),
            look.Raw(0, ("1|2|3", "4")),
        )
        for raw in bad_answers:
            with self.subTest(raw=raw):
                out = look.Out(look.SCHEMAS["portal-trial-states"])
                look.fmt_portal_trial_states(out, [raw])
                self.assertEqual(out.text(), "portal_trials_status: unreadable\n")

    def test_the_served_name_is_a_tenant_ours_name_and_nothing_else(self) -> None:
        ours = {"kind": "tenant", "hostname": {"kind": "ours", "sub": "acme"}}
        self.assertEqual(
            look._tenant_served_name(json.dumps(ours)),
            "acme." + look.EDGE_PLATFORM_ZONE,
        )
        demo = {"kind": "demo", "hostname": {"kind": "ours", "sub": "acme"}}
        theirs = {"kind": "tenant", "hostname": {"kind": "theirs", "fqdn": "example.org"}}
        upper = {"kind": "tenant", "hostname": {"kind": "ours", "sub": "Acme"}}
        values: tuple[object, ...] = (demo, theirs, upper, [], "text")
        for value in values:
            with self.subTest(value=value):
                self.assertIsNone(look._tenant_served_name(json.dumps(value)))
        self.assertIsNone(look._tenant_served_name("{not json"))

    def test_a_hostile_sub_is_refused_and_the_name_check_refuses_it_on_its_own(self) -> None:
        hostile = ["a.b", "a/b", "a&domain=x", "a\n", 'a"', "a b", "-a", "a-"]
        for sub in hostile:
            descriptor = {"kind": "tenant", "hostname": {"kind": "ours", "sub": sub}}
            with self.subTest(sub=sub):
                self.assertIsNone(look._tenant_served_name(json.dumps(descriptor)))
        # With the label check taken out, the name check alone must refuse every sub that is not a
        # hostname's characters. `a.b` is left out: a dot is a valid hostname character, so only the
        # label check refuses it (a two-level tenant name), and that is asserted above.
        permissive = re.compile(r"[\s\S]*")
        with mock.patch.object(look, "EDGE_SUB", permissive):
            for sub in (s for s in hostile if s != "a.b"):
                descriptor = {"kind": "tenant", "hostname": {"kind": "ours", "sub": sub}}
                with self.subTest(sub=sub, check="name only"):
                    self.assertIsNone(look._tenant_served_name(json.dumps(descriptor)))

    def test_the_status_words_come_from_the_ask_endpoint_and_a_failed_connect_is_unreachable(
        self,
    ) -> None:
        with mock.patch.object(http.client, "HTTPConnection", _StatusConnection):
            _StatusConnection.status = 200
            self.assertEqual(look._ask_word("acme.example"), "200")
            _StatusConnection.status = 403
            self.assertEqual(look._ask_word("acme.example"), "403")
            _StatusConnection.status = 500
            self.assertEqual(look._ask_word("acme.example"), "other")
        with mock.patch.object(http.client, "HTTPConnection", _RefusedConnection):
            self.assertEqual(look._ask_word("acme.example"), "unreachable")

    def test_the_check_prints_both_words_and_never_the_served_name(self) -> None:
        served = "secret-tenant." + look.EDGE_PLATFORM_ZONE

        def ask(name: str) -> str:
            return "200" if name == served else "403"

        with mock.patch.object(look, "_served_name", return_value=(served, "found")):
            with mock.patch.object(look, "_ask_word", side_effect=ask):
                text = _look("edget-cert-check", look.Files())
        self.assertNotIn("secret-tenant", text)
        self.assertIn("edget_cert_check_served: 200\n", text)
        self.assertIn("edget_cert_check_unserved: 403\n", text)

    def test_no_served_name_or_no_descriptor_dir_prints_that_word_never_a_status(self) -> None:
        for why in ("no-served-name", "no-descriptor-dir"):
            with self.subTest(why=why):
                with mock.patch.object(look, "_served_name", return_value=(None, why)):
                    with mock.patch.object(look, "_ask_word", return_value="403"):
                        fields = _fields("edget-cert-check", look.Files())
                self.assertEqual(fields["edget_cert_check_served"], why)
                self.assertEqual(fields["edget_cert_check_unserved"], "403")

    def test_a_check_that_cannot_be_read_prints_unreadable_for_each_line(self) -> None:
        for raw in (look.Raw(1), look.Raw(0, ("garbage",))):
            with self.subTest(raw=raw):
                out = look.Out(look.SCHEMAS["edget-cert-check"])
                look.fmt_edge_cert_check(out, [raw])
                text = out.text()
                self.assertIn("edget_cert_check_served: unreadable\n", text)
                self.assertIn("edget_cert_check_unserved: unreadable\n", text)
                self.assertNotIn(": 200", text)
        # A served line that parsed keeps its own word; the missing unserved line is unreadable.
        out = look.Out(look.SCHEMAS["edget-cert-check"])
        look.fmt_edge_cert_check(out, [look.Raw(0, ("served 200",))])
        self.assertEqual(
            out.text(),
            "edget_cert_check_served: 200\nedget_cert_check_unserved: unreadable\n",
        )

    def test_the_probe_address_and_zone_are_the_edge_stacks_own_values(self) -> None:
        text = (ROOT / "ansible" / "roles" / "edge_stack" / "vars" / "main.yml").read_text()
        self.assertIn(f"edge_stack_odask_address: {look.EDGE_ODASK_ADDRESS}\n", text)
        self.assertIn(f"platformZone: {look.EDGE_PLATFORM_ZONE}\n", text)
        address = ipaddress.IPv4Address(look.EDGE_ODASK_ADDRESS)
        self.assertTrue(any(address in net for net in look.TENANT_BIND_NETWORKS))
        self.assertTrue(look.EDGE_UNSERVED_NAME.endswith(".invalid"))


SPOOL_NULLABLE_SCHEMA = """
CREATE TABLE queue_batches (batch_id TEXT PRIMARY KEY, domain TEXT NOT NULL,
    email_id TEXT, payload TEXT NOT NULL, created_at, completed_at REAL, lease_id TEXT);
CREATE TABLE queue_recipients (id TEXT NOT NULL, batch_id TEXT NOT NULL,
    recipient TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
    drain_count INTEGER NOT NULL DEFAULT 0, available_at REAL NOT NULL, held_until REAL,
    last_error TEXT, PRIMARY KEY (batch_id, recipient));
"""


def _listing(directory: Path) -> list[tuple[str, int, int, int]]:
    """Each entry's name, owner, group and mode: what a look must never change."""
    rows = []
    for entry in directory.iterdir():
        info = entry.stat()
        rows.append((entry.name, info.st_uid, info.st_gid, info.st_mode))
    return sorted(rows)


class SpoolSidecarTests(unittest.TestCase):
    """The spool look creates no file beside the live spool, and reads a value that is not a number
    as `unreadable`. A WAL database is opened read-only only with its -shm present, read immutable
    only with neither -wal nor -shm, and any other state, or a change between the check and the
    read, is `unreadable`. Red then green: the listing before and after each state is compared.
    """

    def _clean_wal_database(self, directory: Path) -> Path:
        """A spool in WAL mode with no writer open: its -wal and -shm are gone after the close."""
        database = directory / "spool.sqlite"
        _make_spool(database, batches=[("b1", SPOOL_NOW - 120)], recipients=[("b1", "pending")])
        connection = sqlite3.connect(database)
        connection.execute("PRAGMA journal_mode=WAL").fetchall()
        connection.close()
        return database

    def test_no_sidecar_files_reads_immutable_and_creates_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            database = self._clean_wal_database(directory)
            self.assertFalse((directory / "spool.sqlite-wal").exists())
            self.assertFalse((directory / "spool.sqlite-shm").exists())
            before = _listing(directory)
            raw = look.spool_queue_summary(str(database), now=lambda: SPOOL_NOW)
            self.assertEqual(raw.lines[0], "ok")
            self.assertEqual(_listing(directory), before)

    def test_a_live_wal_with_its_shm_reads_read_only_and_creates_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            database = directory / "spool.sqlite"
            writer = sqlite3.connect(database)
            writer.execute("PRAGMA journal_mode=WAL").fetchall()
            writer.executescript(SPOOL_SCHEMA)
            writer.execute(
                "INSERT INTO queue_batches (batch_id, domain, payload, created_at)"
                " VALUES ('b1', 'example.test', '{}', ?)",
                (SPOOL_NOW - 120,),
            )
            writer.execute(
                "INSERT INTO queue_recipients (id, batch_id, recipient, status, available_at)"
                " VALUES ('id-0', 'b1', 'r0@example.test', 'pending', 0)"
            )
            writer.commit()
            self.assertTrue((directory / "spool.sqlite-shm").exists())
            before = _listing(directory)
            try:
                raw = look.spool_queue_summary(str(database), now=lambda: SPOOL_NOW)
                after = _listing(directory)
            finally:
                writer.close()
            self.assertEqual(raw.lines[0], "ok")
            self.assertEqual(raw.lines[1], "1")
            self.assertEqual(after, before)

    def test_a_wal_without_its_shm_is_unreadable_and_creates_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            database = self._clean_wal_database(directory)
            (directory / "spool.sqlite-wal").write_bytes(b"not a write-ahead log")
            before = _listing(directory)
            raw = look.spool_queue_summary(str(database), now=lambda: SPOOL_NOW)
            self.assertEqual(raw, look.Raw(0, ("unreadable",)))
            self.assertEqual(_listing(directory), before)

    def test_a_change_between_the_check_and_the_read_is_unreadable_never_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            database = self._clean_wal_database(directory)
            states = [(False, False), (True, False)]
            with mock.patch.object(look, "_spool_sidecars", side_effect=states):
                raw = look.spool_queue_summary(str(database), now=lambda: SPOOL_NOW)
            self.assertEqual(raw, look.Raw(0, ("unreadable",)))

    def test_a_created_at_that_is_not_a_number_is_unreadable(self) -> None:
        for value in ("soon", None, b"\x01"):
            with self.subTest(value=value):
                with tempfile.TemporaryDirectory() as tmp:
                    database = Path(tmp) / "spool.sqlite"
                    connection = sqlite3.connect(database)
                    connection.executescript(SPOOL_NULLABLE_SCHEMA)
                    connection.execute(
                        "INSERT INTO queue_batches (batch_id, domain, payload, created_at)"
                        " VALUES ('b1', 'example.test', '{}', ?)",
                        (value,),
                    )
                    connection.execute(
                        "INSERT INTO queue_recipients"
                        " (id, batch_id, recipient, status, available_at)"
                        " VALUES ('id-0', 'b1', 'r0@example.test', 'pending', 0)"
                    )
                    connection.commit()
                    connection.close()
                    raw = look.spool_queue_summary(str(database), now=lambda: SPOOL_NOW)
                self.assertEqual(raw, look.Raw(0, ("unreadable",)))

    def test_whole_age_refuses_a_value_that_is_not_a_number(self) -> None:
        self.assertEqual(look._whole_age(SPOOL_NOW, "soon", 60), "unreadable")
        self.assertEqual(look._whole_age(SPOOL_NOW, b"\x01", 60), "unreadable")
        self.assertEqual(look._whole_age(SPOOL_NOW, None, 60), "none")


class EdgeServiceListTests(unittest.TestCase):
    """`EDGE_SERVICES` is the edge project's services, the compose file's and the certificate
    check's override, so a new service turns this red until the list names it."""

    def test_the_list_is_the_services_of_the_edge_project(self) -> None:
        services: set[str] = set()
        for name in ("compose.yml", "compose.override.yml.j2"):
            text = (ROOT / "hetzner" / "edge-t" / "stack" / name).read_text()
            document = yaml.safe_load(text)
            services |= set(document["services"])
        self.assertEqual(set(look.EDGE_SERVICES), services)
        self.assertIn("odask", look.EDGE_SERVICES)


PLANT_VALUE = "hunter2-plant-value"


class SiteTestReadingsTests(unittest.TestCase):
    """The demo tenant's readings: each controller step's state in its latest run, counts of
    secret-shaped text in the controller's log and state, and the entry journal's attested lines.
    Counts and closed words only; `unreadable` where a read failed, never a zero."""

    def test_each_step_takes_the_last_event_of_the_demo_tenants_latest_run(self) -> None:
        got = _state_fields(RUN_STATE + "\n", _registered(TENANT, look.DEMO_TENANT_SLOT))
        self.assertEqual(got["run_state_step_create_database"], "complete")
        self.assertEqual(got["run_state_step_first_deploy"], "complete")
        self.assertEqual(got["run_state_step_publish_mail_dns"], "not-applicable")
        self.assertEqual(got["run_state_step_enrol_backups"], "not-applicable")
        self.assertEqual(got["run_state_step_mint_media_credential"], "absent")

    def test_a_started_step_and_a_failed_step_are_named_as_such(self) -> None:
        text = "\n".join(
            (
                _state(APPROVAL_A, "started", "create-owner-account"),
                _state(APPROVAL_A, "step-failed", "publish-hostnames", reason="x"),
                "",
            )
        )
        got = _state_fields(text, _registered(TENANT, look.DEMO_TENANT_SLOT))
        self.assertEqual(got["run_state_step_create_owner_account"], "started")
        self.assertEqual(got["run_state_step_publish_hostnames"], "failed")

    def test_a_register_that_was_not_read_makes_every_step_unreadable(self) -> None:
        got = _state_fields(RUN_STATE + "\n", ("unreadable", ""))
        self.assertEqual(got["run_state_status"], "ok")
        self.assertEqual(got["run_state_step_create_database"], "unreadable")

    def test_a_state_file_not_read_makes_every_step_and_count_unreadable(self) -> None:
        text = _look("controller-pass", StateFiles(("unreadable", RUN_STATE + "\n")))
        got = dict(allowed_lines("controller-pass", text))
        for step in look.CONTROLLER_STEPS:
            self.assertEqual(got[f"run_state_step_{look._slug(step)}"], "unreadable")
        self.assertEqual(got["controller_secret_shaped_state"], "unreadable")
        self.assertNotIn(TENANT, text)

    def test_a_secret_in_the_state_is_counted_and_never_printed(self) -> None:
        line = _state(
            APPROVAL_A, "step-failed", "create-database", reason=f"password={PLANT_VALUE}"
        )
        got = _state_fields(line + "\n", _registered(TENANT, look.DEMO_TENANT_SLOT))
        self.assertEqual(got["controller_secret_shaped_state"], "1")
        self.assertNotIn(PLANT_VALUE, repr(got))

    def test_the_secret_shape_rule_counts_values_and_skips_digests_and_ids(self) -> None:
        cases = {
            "": 0,
            "started create-database": 0,
            f"sha256:{'a' * 64}": 0,
            "2f6c1e3a-9b7d-4c2e-8a1f-0d5e6b7c8d9e": 0,
            "password=" + PLANT_VALUE: 1,
            '"secret": "abcdefgh"': 1,
            "x" * 40: 1,
        }
        for text, expected in cases.items():
            with self.subTest(text=text[:20]):
                self.assertEqual(look._secret_shaped(text), expected)

    def test_the_controller_log_count_is_a_count_and_unreadable_when_not_read(self) -> None:
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._controller_log_secrets(
            out, look.Raw(0, (f"2026-12-04T13:44:09+0000 ops1 unit[1]: password={PLANT_VALUE}",))
        )
        self.assertIn("controller_secret_shaped_log: 1\n", out.text())
        self.assertNotIn(PLANT_VALUE, out.text())
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._controller_log_secrets(out, look.Raw(1, ()))
        self.assertIn("controller_secret_shaped_log: unreadable\n", out.text())

    def test_the_attested_verified_lines_are_counted_in_the_entry_journal(self) -> None:
        digest = "a" * 64
        verified = (
            f"2026-12-04T13:50:00+0000 app-t1 branchleft-tenant-entry[9]: verified: "
            f"ghcr.io/x/y@sha256:{digest} "
            "was attested by signer/registry-push.yml on refs/heads/main"
        )
        other = "2026-12-04T13:51:00+0000 app-t1 x: other"
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._attested_lines(out, look.Raw(0, (verified, other)))
        self.assertIn("entry_attested_verified_lines: 1\n", out.text())
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._attested_lines(out, look.Raw(1, ()))
        self.assertIn("entry_attested_verified_lines: unreadable\n", out.text())

    def test_the_owner_lines_are_counted_with_the_newest_time_and_no_line_is_printed(self) -> None:
        done = (
            "2026-12-04T13:50:00+0000 app-t1 branchleft-tenant-entry[9]: "
            "verb=owner slug=zz9 result=done"
        )
        failed = (
            "2026-12-04T13:52:00+0000 app-t1 branchleft-tenant-entry[9]: "
            "verb=owner slug=zz9 result=failed step=owner"
        )
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._owner_created(out, look.Raw(0, (done, failed)))
        text = out.text()
        self.assertIn("owner_created_lines: 1\n", text)
        self.assertIn("owner_created_newest: 2026-12-04T13:50:00Z\n", text)
        self.assertNotIn("zz9", text)

    def test_zero_owner_lines_and_an_unreadable_journal_are_different_answers(self) -> None:
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._owner_created(out, look.Raw(0, ("-- No entries --",)))
        self.assertIn("owner_created_lines: 0\n", out.text())
        self.assertIn("owner_created_newest: none\n", out.text())
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._owner_created(out, look.Raw(1, ()))
        self.assertIn("owner_created_lines: unreadable\n", out.text())
        self.assertIn("owner_created_newest: unreadable\n", out.text())

    def test_a_full_read_says_the_journal_is_beyond_reach_not_zero(self) -> None:
        line = (
            "2026-12-04T13:50:00+0000 app-t1 branchleft-tenant-entry[9]: "
            "verb=start slug=zz9 result=done"
        )
        out = look.Out(look.SCHEMAS["controller-pass"])
        look._owner_created(out, look.Raw(0, (line,) * look.OWNER_ENTRY_LINES))
        self.assertIn("owner_created_lines: beyond-reach\n", out.text())
        self.assertNotIn("owner_created_lines: 0\n", out.text())


# Made-up keys only: the same shape as an ed25519 public key, never a real one.
TUNNEL_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAT" + "B" * 43


class TenantScrapePublicKeyTests(unittest.TestCase):
    """`etc-branchleft` prints the monitoring tunnel's public half: its type and base64 only."""

    class OneFile(HostileFiles):
        """A HostileFiles whose tunnel read is the given state and text."""

        def __init__(self, state: str, text: str) -> None:
            self.state = state
            self.text = text

        def fact(self, name: str) -> look.Raw:
            if name == "tenant-scrape-public":
                return look.Raw(0, (self.state, self.text))
            return super().fact(name)

    def run_with(self, state: str, text: str) -> tuple[dict[str, str], str]:
        out = look.run_check("etc-branchleft", hostile_runner, self.OneFile(state, text))
        fields = {
            name: value
            for name, value in allowed_lines("etc-branchleft", out)
            if name.startswith("tenant_scrape_public")
        }
        return fields, out

    def test_a_key_line_with_a_comment_prints_its_type_and_base64_only(self) -> None:
        got, out = self.run_with("ok", f"{TUNNEL_KEY} operator-note\n")
        self.assertEqual(
            {"tenant_scrape_public_status": "ok", "tenant_scrape_public_key": TUNNEL_KEY}, got
        )
        self.assertNotIn("operator-note", out)

    def test_a_key_line_without_a_comment_is_printed(self) -> None:
        got, _ = self.run_with("ok", TUNNEL_KEY + "\n")
        self.assertEqual(
            {"tenant_scrape_public_status": "ok", "tenant_scrape_public_key": TUNNEL_KEY}, got
        )

    def test_a_missing_file_prints_a_word_and_no_key(self) -> None:
        got, _ = self.run_with("absent", "")
        self.assertEqual({"tenant_scrape_public_status": "absent"}, got)

    def test_two_lines_are_unreadable_and_no_part_of_the_text_is_printed(self) -> None:
        first = f"{TUNNEL_KEY} first-note"
        second = f"{TUNNEL_KEY} second-note"
        got, out = self.run_with("ok", f"{first}\n{second}\n")
        self.assertEqual({"tenant_scrape_public_status": "unreadable"}, got)
        for part in (first, second, TUNNEL_KEY, "first-note", "second-note"):
            self.assertNotIn(part, out)

    def test_another_key_type_is_unreadable(self) -> None:
        rsa = "ssh-rsa " + "C" * 68 + " operator-note\n"
        got, out = self.run_with("ok", rsa)
        self.assertEqual({"tenant_scrape_public_status": "unreadable"}, got)
        self.assertNotIn("ssh-rsa", out)
        self.assertNotIn("operator-note", out)

    def test_a_private_key_is_unreadable_and_no_part_of_its_text_is_printed(self) -> None:
        # The header is built from parts: no whole header line is written in this file.
        header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        body = "b3BlbnNzaC1rZXktdjEAAAAAPLANTED"
        footer = "-----END " + "OPENSSH PRIVATE KEY-----"
        got, out = self.run_with("ok", f"{header}\n{body}\n{footer}\n")
        self.assertEqual({"tenant_scrape_public_status": "unreadable"}, got)
        for part in (header, body, footer, "PRIVATE", "PLANTED", "BEGIN", "END"):
            self.assertNotIn(part, out)

    def test_the_client_side_drops_a_line_that_does_not_fit_the_schema(self) -> None:
        text = (
            "tenant_scrape_public_status: ok\ntenant_scrape_public_key: ssh-rsa " + "C" * 68 + "\n"
        )
        kept, dropped = look.filter_output("etc-branchleft", text)
        self.assertEqual(dropped, 1)
        self.assertEqual(kept, "tenant_scrape_public_status: ok\n")

    def test_the_path_is_the_role_copy_and_no_secret_rule_names_any_part_of_it(self) -> None:
        roles = yaml.safe_load(
            (ROOT / "ansible/roles/tenant_scrape_tunnel/vars/main.yml").read_text()
        )
        key_dir = roles["tenant_scrape_tunnel_key_dir"]
        self.assertEqual(look.TENANT_SCRAPE_PUBLIC_FILE, f"{key_dir}/tunnel-public-key")
        self.assertEqual(
            roles["tenant_scrape_tunnel_public_copy_file"],
            "{{ tenant_scrape_tunnel_key_dir }}/tunnel-public-key",
        )
        for part in look.TENANT_SCRAPE_PUBLIC_FILE.split("/")[1:]:
            self.assertIsNone(look.SECRET_FILE_NAME.search(part), part)
        look.assert_fact_path(look.TENANT_SCRAPE_PUBLIC_FILE, "tenant-scrape-public")
        self.assertEqual(
            look.FACT_PATH_EXEMPTIONS,
            {
                "jump-keys": look.JUMP_KEY_FILE,
                "database-ca-certificate": look.DATABASE_CA_FILE,
                "edge-entry-key": look.EDGE_ENTRY_KEY_FILE,
            },
        )


class TenantScrapeUpTests(unittest.TestCase):
    """`etc-branchleft` says whether edge1's Prometheus reads the three tenant hosts: one word each,
    from one GET of one fixed query on the loopback port. Never an address, a number or any text."""

    class FakeResponse:
        def __init__(self, status: int, body: bytes) -> None:
            self.status = status
            self.body = body

        def read(self, amount: int = -1) -> bytes:
            return self.body if amount < 0 else self.body[:amount]

    def factory(
        self,
        status: int = 200,
        body: bytes = b"",
        raises: type[BaseException] | None = None,
    ) -> type[http.client.HTTPConnection]:
        """A stand-in for `http.client.HTTPConnection` that records each call in `self.calls`."""
        self.calls: list[tuple[object, ...]] = []
        calls = self.calls
        response = self.FakeResponse(status, body)

        class Fake:
            def __init__(self, host: str, port: int, timeout: float) -> None:
                calls.append(("init", host, port, timeout))

            def request(self, method: str, url: str, *args: object, **kwargs: object) -> None:
                calls.append(("request", method, url, args, tuple(sorted(kwargs))))
                if raises is not None:
                    raise raises()

            def getresponse(self) -> object:
                return response

            def close(self) -> None:
                calls.append(("close",))

        return Fake  # type: ignore[return-value]

    @staticmethod
    def vector(*entries: object) -> bytes:
        payload = {
            "status": "success",
            "data": {"resultType": "vector", "result": list(entries)},
        }
        return json.dumps(payload).encode("utf-8")

    @staticmethod
    def entry(host: str, value: object) -> dict[str, object]:
        return {"metric": {"job": "node", "host": host}, "value": [1700000000, value]}

    def words(
        self,
        body: bytes = b"",
        status: int = 200,
        raises: type[BaseException] | None = None,
    ) -> dict[str, str]:
        return look._tenant_scrape_up(self.factory(status=status, body=body, raises=raises))

    def test_all_three_up_prints_up_for_each(self) -> None:
        body = self.vector(
            self.entry("db-t1", "1"), self.entry("app-t1", "1"), self.entry("edge-t", "1")
        )
        self.assertEqual(self.words(body), {"db-t1": "up", "app-t1": "up", "edge-t": "up"})

    def test_one_down_is_down_and_the_others_stand(self) -> None:
        body = self.vector(
            self.entry("db-t1", "1"), self.entry("app-t1", "0"), self.entry("edge-t", "1")
        )
        self.assertEqual(self.words(body), {"db-t1": "up", "app-t1": "down", "edge-t": "up"})

    def test_a_host_with_no_series_is_absent(self) -> None:
        self.assertEqual(
            self.words(self.vector(self.entry("db-t1", "1"))),
            {"db-t1": "up", "app-t1": "absent", "edge-t": "absent"},
        )

    def test_a_refused_connection_is_refused_for_every_host(self) -> None:
        self.assertEqual(
            self.words(raises=ConnectionRefusedError),
            {"db-t1": "refused", "app-t1": "refused", "edge-t": "refused"},
        )

    def test_a_timeout_is_timeout_for_every_host(self) -> None:
        self.assertEqual(
            self.words(raises=TimeoutError),
            {"db-t1": "timeout", "app-t1": "timeout", "edge-t": "timeout"},
        )

    def test_a_status_other_than_200_is_error_for_every_host(self) -> None:
        body = self.vector(
            self.entry("db-t1", "1"), self.entry("app-t1", "1"), self.entry("edge-t", "1")
        )
        self.assertEqual(
            self.words(body, status=503),
            {"db-t1": "error", "app-t1": "error", "edge-t": "error"},
        )

    def test_a_body_that_is_not_json_is_error_for_every_host(self) -> None:
        self.assertEqual(
            self.words(b"<html>not json</html>"),
            {"db-t1": "error", "app-t1": "error", "edge-t": "error"},
        )

    def test_a_body_nested_too_deeply_to_parse_is_error_for_every_host(self) -> None:
        deep = b"[" * 30_000 + b"]" * 30_000  # under the body limit, past the parser's depth
        self.assertEqual(
            self.words(deep),
            {"db-t1": "error", "app-t1": "error", "edge-t": "error"},
        )

    def test_a_body_over_the_limit_is_error_for_every_host(self) -> None:
        over = self.vector(self.entry("db-t1", "1")) + b" " * look.TENANT_SCRAPE_BODY_LIMIT
        self.assertEqual(
            self.words(over),
            {"db-t1": "error", "app-t1": "error", "edge-t": "error"},
        )

    def test_a_host_seen_twice_is_error_and_the_others_stand(self) -> None:
        body = self.vector(
            self.entry("app-t1", "1"),
            self.entry("app-t1", "1"),
            self.entry("db-t1", "1"),
        )
        self.assertEqual(self.words(body), {"db-t1": "up", "app-t1": "error", "edge-t": "absent"})

    def test_a_value_other_than_0_or_1_is_error_for_that_host_only(self) -> None:
        body = self.vector(self.entry("app-t1", "2"), self.entry("db-t1", "1"))
        self.assertEqual(self.words(body), {"db-t1": "up", "app-t1": "error", "edge-t": "absent"})
        self.assertEqual(
            self.words(self.vector(self.entry("edge-t", 1))),
            {"db-t1": "absent", "app-t1": "absent", "edge-t": "error"},
        )

    def test_an_unknown_host_name_never_reaches_the_output(self) -> None:
        body = self.vector(self.entry("planted-tenant-name", "1"), self.entry("db-t1", "1"))
        self.assertEqual(self.words(body), {"db-t1": "up", "app-t1": "absent", "edge-t": "absent"})

        words_seen = look._tenant_scrape_up(self.factory(body=body))

        class Answer(HostileFiles):
            def tenant_scrape_up(self) -> look.Raw:
                return look.Raw(0, tuple(f"{host} {word}" for host, word in words_seen.items()))

        out = look.run_check("etc-branchleft", hostile_runner, Answer())
        self.assertNotIn("planted-tenant-name", out)

    def test_the_request_is_one_get_of_the_fixed_path_on_the_loopback_port(self) -> None:
        self.words(body=self.vector(self.entry("db-t1", "1")))
        self.assertEqual(self.calls[0], ("init", "127.0.0.1", 9090, look.PROBE_SECONDS))
        self.assertEqual(self.calls[1], ("request", "GET", look.TENANT_SCRAPE_QUERY_PATH, (), ()))
        self.assertEqual(self.calls[-1], ("close",))

    def test_the_fixed_path_is_the_query_percent_encoded(self) -> None:
        self.assertEqual(
            look.TENANT_SCRAPE_QUERY_PATH,
            "/api/v1/query?query=" + urllib.parse.quote(look.TENANT_SCRAPE_QUERY, safe=""),
        )
        self.assertEqual(
            look.TENANT_SCRAPE_QUERY,
            'up{job="node",host=~"db-t1|app-t1|edge-t"}',
        )

    def test_the_job_hosts_address_and_port_are_held_to_the_prometheus_files(self) -> None:
        config = yaml.safe_load(PROMETHEUS_CONFIG.read_text(encoding="utf-8"))
        (node,) = [job for job in config["scrape_configs"] if job["job_name"] == "node"]
        self.assertEqual(look.TENANT_SCRAPE_JOB, "node")
        tenant_hosts = {host for host, _field in look.TENANT_SCRAPE_HOSTS}
        labelled = {
            target["labels"]["host"]
            for target in node["static_configs"]
            if target["labels"].get("host") in tenant_hosts
            and target["labels"].get("expected_up") == "true"
        }
        self.assertEqual(labelled, {host for host, _field in look.TENANT_SCRAPE_HOSTS})
        self.assertEqual(
            look.TENANT_SCRAPE_QUERY,
            f'up{{job="{look.TENANT_SCRAPE_JOB}",host=~"'
            + "|".join(host for host, _field in look.TENANT_SCRAPE_HOSTS)
            + '"}',
        )
        self.assertIn(
            f"'{look.TENANT_SCRAPE_ADDRESS}:{look.TENANT_SCRAPE_PORT}:9090'",
            COMPOSE.read_text(encoding="utf-8"),
        )
        self.assertEqual(look.TENANT_SCRAPE_PORT, 9090)
        self.assertEqual(look.TENANT_SCRAPE_ADDRESS, "127.0.0.1")

    def test_each_field_is_one_word_of_the_allowed_set(self) -> None:
        for _host, field in look.TENANT_SCRAPE_HOSTS:
            pattern = look._TENANT_SCRAPE_UP_SCHEMA[f"tenant_scrape_up_{field}"]
            for word in look.TENANT_SCRAPE_WORDS:
                self.assertIsNotNone(pattern.fullmatch(word))
            self.assertIsNone(pattern.fullmatch("200"))


EDGE_REF = f"branchleft-demo-edge@sha256:{'e' * 64}"
EDGE_OTHER = f"branchleft-demo-edge@sha256:{'f' * 64}"


def _edge_word(
    code: int, text: str, reference: str = EDGE_REF, recorder: Recorder | None = None
) -> tuple[str, str]:
    """The printed `demo_edge_image` word and the whole output, for one pinned reference."""

    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if recorder is not None:
            recorder(argv, timeout)
        if tuple(argv[1:3]) == ("image", "inspect") and argv[-1] == EDGE_REF:
            return code, text
        return hostile_runner(argv, timeout)

    with mock.patch.object(look, "DEMO_EDGE_IMAGE", reference):
        text_out = _look("image-digests", runner=runner)
    return dict(allowed_lines("image-digests", text_out))["demo_edge_image"], text_out


class DemoEdgeImageWordTests(unittest.TestCase):
    """`demo_edge_image`: one word, from the role's own check asked of Docker; never `absent` on a
    failure, and never the reference itself."""

    def test_present_when_docker_lists_the_pinned_reference(self) -> None:
        word, _ = _edge_word(0, json.dumps([EDGE_REF]) + "\n")
        self.assertEqual(word, "present")

    def test_absent_when_docker_lists_only_another_digest(self) -> None:
        word, _ = _edge_word(0, json.dumps([EDGE_OTHER]) + "\n")
        self.assertEqual(word, "absent")

    def test_absent_when_docker_says_no_such_image(self) -> None:
        word, _ = _edge_word(1, f"Error: No such image: {EDGE_REF}\n")
        self.assertEqual(word, "absent")

    def test_a_docker_failure_is_unknown_never_absent(self) -> None:
        for text in ("", "Cannot connect to the Docker daemon. Is the docker daemon running?\n"):
            word, _ = _edge_word(1, text)
            self.assertEqual(word, "unknown")

    def test_a_time_out_or_a_missing_program_is_unknown(self) -> None:
        for code in (124, 127):
            word, _ = _edge_word(code, "")
            self.assertEqual(word, "unknown")

    def test_an_answer_the_check_cannot_read_is_unknown(self) -> None:
        for text in ("not json\n", "null\n", '{"a": 1}\n', "[1, 2]\n"):
            word, _ = _edge_word(0, text)
            self.assertEqual(word, "unknown")

    def test_no_pin_is_unknown_and_asks_docker_nothing(self) -> None:
        recorder = Recorder()
        word, _ = _edge_word(0, "", reference="", recorder=recorder)
        self.assertEqual(word, "unknown")
        asked = [call for call in recorder.calls if "{{json .RepoDigests}}" in call]
        self.assertEqual(asked, [])

    def test_docker_is_asked_with_the_roles_exact_command_and_reference(self) -> None:
        recorder = Recorder()
        _edge_word(0, json.dumps([EDGE_REF]) + "\n", recorder=recorder)
        self.assertIn(
            (look.DOCKER, "image", "inspect", "--format", "{{json .RepoDigests}}", EDGE_REF),
            recorder.calls,
        )

    def test_the_reference_is_never_printed(self) -> None:
        _, text_out = _edge_word(0, json.dumps([EDGE_REF]) + "\n")
        self.assertNotIn(EDGE_REF, text_out)
        self.assertNotIn("branchleft-demo-edge", text_out)
        self.assertEqual(text_out.count("demo_edge_image: "), 1)
        self.assertNotIn("demo_gate_image", text_out)

    def test_the_constant_is_the_roles_pin(self) -> None:
        role = (
            Path(__file__).resolve().parents[1] / "roles" / "demo1_edge" / "defaults" / "main.yml"
        )
        pin = yaml.safe_load(role.read_text())["demo1_edge_image"]
        self.assertEqual(look.DEMO_EDGE_IMAGE, pin)


class ControllerReleaseTests(unittest.TestCase):
    """The controller check prints the digest of the release its current link points at, as
    `sha256:` and 12 hex digits, or one word for why not. No path is printed."""

    SHA = "a" * 63 + "b"

    def run_with(self, build: Callable[[Path], None]) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            releases = base / "releases"
            releases.mkdir()
            build(base)
            with (
                mock.patch.object(look, "CONTROLLER_CURRENT_LINK", str(base / "current")),
                mock.patch.object(look, "CONTROLLER_RELEASES_DIR", str(releases)),
            ):
                text = look.run_check("controller-release", hostile_runner, look.Files())
        return dict(allowed_lines("controller-release", text))

    def test_a_current_link_to_a_release_prints_its_digest_in_twelve_hex_digits(self) -> None:
        def build(base: Path) -> None:
            (base / "releases" / self.SHA).mkdir()
            (base / "current").symlink_to(base / "releases" / self.SHA)

        got = self.run_with(build)
        self.assertEqual(got, {"controller_release": f"sha256:{self.SHA[:12]}"})

    def test_an_absent_link_says_absent(self) -> None:
        self.assertEqual(self.run_with(lambda base: None), {"controller_release": "absent"})

    def test_a_current_that_is_a_directory_not_a_link_says_not_a_link(self) -> None:
        def build(base: Path) -> None:
            (base / "current").mkdir()

        self.assertEqual(self.run_with(build), {"controller_release": "not-a-link"})

    def test_a_link_outside_the_releases_directory_or_not_a_digest_is_malformed(self) -> None:
        def outside(base: Path) -> None:
            (base / "elsewhere").mkdir()
            (base / "current").symlink_to(base / "elsewhere")

        def not_digest(base: Path) -> None:
            (base / "releases" / "latest").mkdir()
            (base / "current").symlink_to(base / "releases" / "latest")

        self.assertEqual(self.run_with(outside), {"controller_release": "malformed"})
        self.assertEqual(self.run_with(not_digest), {"controller_release": "malformed"})

    def test_the_check_is_in_the_workflow_menu(self) -> None:
        self.assertIn("controller-release", look.CHECKS)
        workflow = (ROOT / ".github/workflows/host-look.yml").read_text(encoding="utf-8")
        self.assertIn("          - controller-release\n", workflow)


CUSTOMER_CONFIG_TEXT = json.dumps(
    {
        "source": "database",
        "stateFile": "/var/lib/branchleft/provisioning-controller/run-state.jsonl",
        "customerStack": {
            "size": "standard",
            "databaseHost": "CANARY-DB-HOST",
            "databasePort": 3306,
            "s3Region": "CANARY-REGION",
            "s3Endpoint": "https://CANARY-ENDPOINT.example.test",
        },
    }
)


class ControllerConfigFiles(HostileFiles):
    """The planted files, with the controller's configuration replaced by a test's own."""

    def __init__(self, config: tuple[str, ...]) -> None:
        self.config = config

    def fact(self, name: str) -> look.Raw:
        if name == "controller-config":
            return look.Raw(0, self.config)
        return super().fact(name)


def _config_fields(*config: str) -> dict[str, str]:
    return _fields("controller-pass", ControllerConfigFiles(config))


class ControllerCustomerStackTests(unittest.TestCase):
    SETTINGS = ("size", "database_host", "database_port", "s3_region", "s3_endpoint")

    def test_the_configuration_file_is_the_controllers_one_fixed_path(self) -> None:
        self.assertEqual(
            look.FACT_FILES["controller-config"],
            ("/etc/branchleft/provisioning-controller/config.json",),
        )

    def test_the_switch_and_each_customer_setting_print_as_yes_or_no(self) -> None:
        got = _config_fields("ok", CUSTOMER_CONFIG_TEXT)
        self.assertEqual(got["controller_config_status"], "ok")
        self.assertEqual(got["controller_database_switch"], "true")
        self.assertEqual(got["controller_customer_stack_present"], "true")
        for name in self.SETTINGS:
            self.assertEqual(got[f"controller_customer_{name}_set"], "true", name)

    def test_no_value_host_region_or_endpoint_of_the_file_is_printed(self) -> None:
        text = _look("controller-pass", ControllerConfigFiles(("ok", CUSTOMER_CONFIG_TEXT)))
        for canary in ("CANARY-DB-HOST", "CANARY-REGION", "CANARY-ENDPOINT", "standard"):
            self.assertNotIn(canary, text)

    def test_a_switched_off_configuration_has_no_customer_stack(self) -> None:
        got = _config_fields("ok", json.dumps({"approvalsFile": "/x"}))
        self.assertEqual(got["controller_database_switch"], "false")
        self.assertEqual(got["controller_customer_stack_present"], "false")
        self.assertEqual(got["controller_customer_s3_region_set"], "false")

    def test_an_empty_or_missing_setting_is_not_set(self) -> None:
        stack = {"size": "standard", "databaseHost": "", "s3Region": "nbg1"}
        got = _config_fields("ok", json.dumps({"source": "database", "customerStack": stack}))
        self.assertEqual(got["controller_customer_database_host_set"], "false")
        self.assertEqual(got["controller_customer_database_port_set"], "false")
        self.assertEqual(got["controller_customer_s3_region_set"], "true")

    def test_an_absent_or_malformed_file_prints_its_state_only(self) -> None:
        self.assertEqual(_config_fields("absent")["controller_config_status"], "absent")
        got = _config_fields("ok", "{not json")
        self.assertEqual(got["controller_config_status"], "malformed")
        self.assertNotIn("controller_customer_stack_present", got)


NEW_LOOK_CHECKS = ("ghost-services", "journal-egress-revert", "portal-accounts", "warmup-ledger")


def _answering(argv_wanted: tuple[str, ...], code: int, answer: str) -> look.Runner:
    def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if tuple(argv) == argv_wanted:
            return code, answer
        return hostile_runner(argv, timeout)

    return runner


class LedgerFiles(HostileFiles):
    def __init__(self, state: str, text: str) -> None:
        self.state = state
        self.text = text

    def fact(self, name: str) -> look.Raw:
        return look.Raw(0, (self.state, self.text))


def _ledger_line(kind: str, day: str, action: str = "hold") -> str:
    return json.dumps(
        {
            "kind": kind,
            "day": day,
            "action": action,
            "stageAfter": 2,
            "realSent": 40,
            "reasons": ["repeated_deferral:CANARY-RECEIVER"],
            "gates": [{"name": "CANARY-GATE", "value": "CANARY-VALUE"}],
        }
    )


class NewLookChecksTests(unittest.TestCase):
    def test_each_new_check_refuses_a_write_and_runs_nothing(self) -> None:
        for name in NEW_LOOK_CHECKS:
            with self.subTest(name):
                write = look.Run((look.SYSTEMCTL, "restart", "docker.service"))
                poisoned = {name: (*look.CHECKS[name], write)}
                recorder = Recorder()
                with (
                    mock.patch.object(look, "CHECKS", poisoned),
                    self.assertRaises(look.NotReadOnly),
                ):
                    look.run_check(name, recorder)
                self.assertEqual(recorder.calls, [])

    def test_sabotage_each_new_name_red_without_the_guard_green_with_it(self) -> None:
        write = (look.SYSTEMCTL, "restart", "docker.service")
        for name in NEW_LOOK_CHECKS:
            with self.subTest(name):
                poisoned = {name: (look.Run(write),)}
                red = Recorder()
                with (
                    mock.patch.object(look, "CHECKS", poisoned),
                    mock.patch.object(look, "assert_read_only", lambda step: None),
                ):
                    look.run_check(name, red)
                self.assertEqual(red.calls, [write])
                green = Recorder()
                with (
                    mock.patch.object(look, "CHECKS", poisoned),
                    self.assertRaises(look.NotReadOnly),
                ):
                    look.run_check(name, green)
                self.assertEqual(green.calls, [])

    def test_a_variant_of_each_new_command_is_refused(self) -> None:
        writes = look.PORTAL_ACCOUNTS_ARGV[-1].replace("SELECT", "DELETE", 1)
        for argv in (
            (*look.GHOST_SERVICES_ARGV, "--all"),
            (*look.GHOST_SERVICES_ARGV[:5], "{{.Names}} {{.Command}}"),
            (*look.PORTAL_ACCOUNTS_ARGV[:-1], writes),
        ):
            with self.subTest(argv=argv[-1][:40]), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(look.Run(argv))

    def test_the_accounts_query_is_one_read_only_select(self) -> None:
        assert_single_select(self, look.PORTAL_ACCOUNTS_QUERY)

    def test_accounts_print_counts_or_unreadable(self) -> None:
        def text(answer: str) -> str:
            runner = _answering(look.PORTAL_ACCOUNTS_ARGV, 0, answer + "\n")
            return look.run_check("portal-accounts", runner, HostileFiles())

        good = text("3|4|0|0|1|2|0|1")
        self.assertIn("portal_enquiries: 3\n", good)
        self.assertIn("portal_support_access_closed: 2\n", good)
        for answer in ("3|4", "3|4|0|0|1|2|0|alice@example.test", "ERROR: x"):
            self.assertEqual(text(answer), "portal_accounts_status: unreadable\n")

    def test_ghost_services_count_stacks_and_name_none(self) -> None:
        answer = f"{TENANT}\tghost-a\n{TENANT}\tghost-b\nother\tghost-a\n{TENANT}\tdb\n"
        runner = _answering(look.GHOST_SERVICES_ARGV, 0, answer)
        text = look.run_check("ghost-services", runner, HostileFiles())
        self.assertIn("ghost_stacks: 2\n", text)
        self.assertIn("ghost_stacks_both_up: 1\n", text)
        self.assertIn("ghost_stacks_one_up: 1\n", text)
        self.assertNotIn(TENANT, text)

    def test_the_ledger_prints_counts_and_no_reason_receiver_or_gate(self) -> None:
        lines = "\n".join(
            (
                _ledger_line("daily", "2026-12-01"),
                _ledger_line("event", "2026-12-01", "stop"),
                _ledger_line("daily", "2026-12-20"),
                _ledger_line("event", "2026-12-20", "step_down"),
            )
        )
        files = LedgerFiles("ok", lines)
        text = look.run_check("warmup-ledger", hostile_runner, files)
        fields = dict(allowed_lines("warmup-ledger", text))
        self.assertEqual(fields["warmup_ledger_day_rows"], "2")
        self.assertEqual(fields["warmup_ledger_last_day"], "2026-12-20")
        self.assertEqual(fields["warmup_ledger_last_action"], "step_down")
        self.assertEqual(fields["warmup_ledger_events_7d"], "1")
        self.assertEqual(fields["warmup_ledger_previous_day_real_sent"], "40")
        self.assertNotIn("CANARY", text)

    def test_a_bad_or_missing_ledger_says_so_and_prints_nothing_of_it(self) -> None:
        for state, body, word in (
            ("absent", "", "absent"),
            ("ok", "CANARY", "malformed"),
            ("ok", "[" * 100000, "malformed"),
        ):
            with self.subTest(word=word, size=len(body)):
                files = LedgerFiles(state, body)
                text = look.run_check("warmup-ledger", hostile_runner, files)
                self.assertEqual(text, f"warmup_ledger_status: {word}\n")


class MailCollectorLastDrainAndSpoolTests(unittest.TestCase):
    """The collector's last drain (ops1) and the mail spool's compose state (demo1): one word or one
    UTC time each, and anything else is named as the state it is, never as a value."""

    STAMP = "2026-12-29T10:25:40.123Z"

    def _drain(self, state: str, text: str) -> str:
        out = look.Out(look.SCHEMAS["mail-collector-last-drain"])
        look.fmt_mail_collector_last_drain(out, [look.Raw(0, (state, text))])
        return out.text()

    def _running(self, code: int, *lines: str) -> str:
        out = look.Out(look.SCHEMAS["mail-spool-running"])
        look.fmt_mail_spool_running(out, [look.Raw(code, lines)])
        return out.text()

    def test_a_drain_time_is_printed_only_as_its_one_key(self) -> None:
        good = f'{{"lastDrainAt": "{self.STAMP}"}}\n'
        self.assertIn(f"mail_collector_last_drain_at: {self.STAMP}", self._drain("ok", good))
        self.assertIn("mail_collector_last_drain_status: ok", self._drain("ok", good))
        extra = f'{{"lastDrainAt": "{self.STAMP}", "target": "x"}}'
        self.assertNotIn("lastDrainAt", self._drain("ok", extra))
        self.assertIn("mail_collector_last_drain_status: malformed", self._drain("ok", extra))
        self.assertIn("mail_collector_last_drain_status: malformed", self._drain("ok", "not json"))
        self.assertIn("mail_collector_last_drain_status: absent", self._drain("absent", ""))

    def test_a_drain_time_in_another_format_is_not_printed(self) -> None:
        self.assertNotIn("lastDrainAt", self._drain("ok", '{"lastDrainAt": "yesterday"}'))
        self.assertNotIn("lastDrainAt", self._drain("ok", '{"lastDrainAt": "2026-12-29T10:25Z"}'))

    def test_the_spool_state_is_the_service_state_or_a_named_absence(self) -> None:
        self.assertIn(
            "mail_spool_running: running",
            self._running(0, "mail-spool\trunning", "branchleft-mail-spool-drain\texited"),
        )
        self.assertIn("mail_spool_running: exited", self._running(0, "mail-spool\texited"))
        self.assertIn("mail_spool_running: absent", self._running(0, "other\trunning"))
        self.assertIn("mail_spool_running: absent", self._running(0))
        self.assertIn("mail_spool_running: unreadable", self._running(1))
        self.assertIn("mail_spool_running: unknown", self._running(0, "mail-spool\tweird"))

    def test_the_spool_listing_is_the_one_fixed_argument_list(self) -> None:
        look.assert_read_only(look.Run(look.MAIL_SPOOL_ARGV))
        widened = (*look.MAIL_SPOOL_ARGV[:-1], "{{.Names}}")
        with self.assertRaises(look.NotReadOnly):
            look.assert_read_only(look.Run(widened))
        self.assertIn("mail-spool-running", look.CHECKS)
        self.assertIn("mail-collector-last-drain", look.CHECKS)

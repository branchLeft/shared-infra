"""Unit tests for the look: a declared, read-only set of host facts printed by a check run.

Three things are proved. A declared fact prints one fixed line. An entry that is not one of the
closed kinds, that carries a field the kind does not name, or whose value is command-like or
outside its allowed place is refused by name and nothing is run for it. And the look never
changes what a run is: the verdict and the exit status are those of the same run without it,
and an apply or a step prints no look.
"""

import calendar
import contextlib
import hashlib
import http.client
import http.server
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import pull_trigger as trigger
import yaml  # type: ignore[import-untyped]
from test_pull_trigger import (
    GIT,
    GPG,
    GPGCONF,
    SSH_KEYGEN,
    Remote,
    Run,
    Scene,
    SshKey,
    fake_ansible,
    make_ssh_key,
    playbook_text,
    valid_config_data,
)

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
README = ROLE / "README.md"
PLAY = "ansible/playbooks/host.yml"
OTHER_PLAY = "ansible/playbooks/other.yml"
UNIT_FACT = {
    "issue": 7,
    "name": "demo-unit",
    "playbook": PLAY,
    "kind": "unit_active",
    "unit": "demo.service",
}
FILE_FACT = {
    "issue": 7,
    "name": "demo-file",
    "playbook": PLAY,
    "kind": "file_sha256",
    "path": "/usr/local/bin/demo",
}
HTTP_FACT = {
    "issue": 7,
    "name": "demo-http",
    "playbook": PLAY,
    "kind": "http_status",
    "port": 8080,
    "url_path": "/health",
}
# The credential-assignment pattern of the plan job's secret scan, held here as the scan holds it
# (github-workflows, host_output_scan.py). A line of the look that matched it would fail the plan
# of every host, so no line may.
SCAN_ASSIGNMENT = re.compile(
    r"(passw(or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)"
    r'[A-Za-z0-9_.-]*"?\s*[:=]\s*"?[^\s"]{4,}',
    re.IGNORECASE,
)


def declaration(*facts: Mapping[str, object]) -> str:
    """Return the text of a look file holding these entries."""
    return json.dumps({"facts": list(facts)})


def with_fact(base: Mapping[str, object], **changes: object) -> dict[str, object]:
    """Return a copy of a fact with fields changed; a value of None removes the field."""
    fact = dict(base)
    for key, value in changes.items():
        if value is None:
            fact.pop(key, None)
        else:
            fact[key] = value
    return fact


def refusals_of(text: str, roots: Sequence[str] = trigger.LOOK_FILE_ROOTS) -> list[str]:
    """Return the reasons the entries of a look file were refused, in order."""
    return [item.why.value for item in trigger.parse_look(text, roots).refusals]


def declare_http(test: unittest.TestCase, *ports: int) -> None:
    """Declare the loopback ports the test's http facts may GET, until the test ends."""
    for name in ("demo-http", "demo-miss"):
        patcher = mock.patch.dict(trigger.LOOK_HTTP_PORTS, {name: frozenset(ports)})
        patcher.start()
        test.addCleanup(patcher.stop)


class ParseTests(unittest.TestCase):
    """What the file may hold: one closed list of kinds, each with exactly its own fields."""

    def setUp(self) -> None:
        """Declare the port the shared http fact names, so only the tests below vary it."""
        declare_http(self, 8080)

    def test_an_http_fact_whose_service_is_not_declared_is_refused(self) -> None:
        with mock.patch.dict(trigger.LOOK_HTTP_PORTS, {}, clear=True):
            self.assertEqual(["service-not-declared"], refusals_of(declaration(HTTP_FACT)))

    def test_an_http_fact_naming_a_port_its_service_does_not_declare_is_refused(self) -> None:
        self.assertEqual(
            ["port-not-allowed"], refusals_of(declaration(with_fact(HTTP_FACT, port=8081)))
        )
        self.assertEqual([], refusals_of(declaration(HTTP_FACT)))

    def test_each_kind_with_its_own_fields_is_accepted(self) -> None:
        parsed = trigger.parse_look(declaration(UNIT_FACT, FILE_FACT, HTTP_FACT))
        self.assertEqual("ok", parsed.file)
        self.assertEqual([], list(parsed.refusals))
        self.assertEqual(
            ["unit_active", "file_sha256", "http_status"],
            [fact.kind.value for fact in parsed.facts],
        )

    def test_the_optional_host_name_of_an_http_fact_is_accepted(self) -> None:
        text = declaration(with_fact(HTTP_FACT, host="app.example.test"))
        self.assertEqual([], refusals_of(text))

    def test_a_command_like_entry_is_refused_by_name_whatever_shape_it_takes(self) -> None:
        cases = {
            "a kind that is a command": (
                with_fact(UNIT_FACT, kind="command", run="id"),
                "unknown-kind",
            ),
            "a shell kind": ({"kind": "shell", "cmd": "id"}, "unknown-kind"),
            "an exec kind": (with_fact(UNIT_FACT, kind="exec"), "unknown-kind"),
            "no kind at all": (with_fact(UNIT_FACT, kind=None), "unknown-kind"),
            "a kind that is a list": (with_fact(UNIT_FACT, kind=["unit_active"]), "unknown-kind"),
            "a run field on a unit fact": (with_fact(UNIT_FACT, run="id"), "unknown-field"),
            "a command field on a file fact": (
                with_fact(FILE_FACT, command="cat /etc/shadow"),
                "unknown-field",
            ),
            "an args field on an http fact": (with_fact(HTTP_FACT, args=["-v"]), "unknown-field"),
            "a unit field on a file fact": (
                with_fact(FILE_FACT, unit="x.service"),
                "unknown-field",
            ),
            "a path field on a unit fact": (
                with_fact(UNIT_FACT, path="/usr/local/bin/x"),
                "unknown-field",
            ),
            "a missing path": (with_fact(FILE_FACT, path=None), "missing-field"),
            "a missing unit": (with_fact(UNIT_FACT, unit=None), "missing-field"),
            "a missing port": (with_fact(HTTP_FACT, port=None), "missing-field"),
            "an entry that is a string": ("id", "entry-shape"),
            "an entry that is a list": (["unit_active"], "entry-shape"),
        }
        for label, (entry, reason) in cases.items():
            with self.subTest(label):
                self.assertEqual([reason], refusals_of(json.dumps({"facts": [entry]})))

    def test_a_unit_that_is_not_a_plain_unit_name_is_refused(self) -> None:
        hostile = [
            "demo.service; id",
            "demo.service && id",
            "demo.service id",
            "$(id).service",
            "`id`.service",
            "-demo.service",
            "--help.service",
            "demo.service\n",
            "demo.service\nid",
            " demo.service",
            "demo",
            "demo.sh",
            "../demo.service",
            "/etc/demo.service",
            "demo\x00.service",
            "",
            "a" * 200 + ".service",
            7,
            ["demo.service"],
        ]
        for unit in hostile:
            with self.subTest(unit=unit):
                self.assertEqual(
                    ["bad-unit"], refusals_of(declaration(with_fact(UNIT_FACT, unit=unit)))
                )

    def test_a_file_outside_the_four_directories_or_not_plain_is_refused(self) -> None:
        hostile = [
            "/etc/shadow",
            "/etc/branchleft/host-inputs.json",
            "/etc/pull-trigger/config.json",
            "/root/.ssh/authorized_keys",
            "/var/lib/pull-trigger/last-applied",
            "/usr/local/bin/../../../etc/shadow",
            "/usr/local/bin/./demo",
            "/usr/local/bin//demo",
            "/usr/local/bin/demo/",
            "/usr/local/bin/",
            "/usr/local/bin",
            "/usr/local/binx/demo",
            "/usr/local/bin/demo\n",
            "/usr/local/bin/de mo",
            "/usr/local/bin/$(id)",
            "/usr/local/bin/demo;id",
            "usr/local/bin/demo",
            "demo",
            "/usr/local/bin/.hidden",
            "/usr/local/bin/" + "a" * 250,
            "/usr/local/bin/demo\x00",
            "",
            7,
            ["/usr/local/bin/demo"],
        ]
        for path in hostile:
            with self.subTest(path=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(FILE_FACT, path=path)))
                )

    def test_a_file_in_each_allowed_directory_is_accepted(self) -> None:
        for path in (
            "/etc/systemd/system/demo@.service",
            "/usr/local/bin/demo",
            "/usr/local/lib/demo/helper.py",
            "/usr/local/sbin/pull-trigger",
        ):
            with self.subTest(path=path):
                self.assertEqual([], refusals_of(declaration(with_fact(FILE_FACT, path=path))))

    def test_the_monitoring_directory_reads_only_the_three_public_copies(self) -> None:
        """The rendered files hold secrets, so only exact repository copies can be hashed."""
        base = "/opt/branchleft/monitoring/"
        for name in (
            "alertmanager/alertmanager.yml.tmpl",
            "prometheus/alerts.yml",
            "prometheus/prometheus.yml",
        ):
            with self.subTest(accepted=name):
                self.assertEqual(
                    [], refusals_of(declaration(with_fact(FILE_FACT, path=base + name)))
                )
        for name in (
            "alertmanager/alertmanager.yml",
            "ntfy/server.yml",
            "prometheus/mx1-metrics-password",
            "prometheus/demo_tls_probe.yml",
            "prometheus/prometheus.demo1.yml",
            "alertmanager/alertmanager.yml.tmpl.bak",
            "alertmanager/new-rendered-output.yml",
            "../../../etc/shadow",
            "",
        ):
            with self.subTest(refused=name):
                self.assertEqual(
                    ["path-not-allowed"],
                    refusals_of(declaration(with_fact(FILE_FACT, path=base + name))),
                )

    def test_the_public_copies_are_repository_files_and_never_a_rendered_output(self) -> None:
        repository = Path(__file__).resolve().parents[5]
        stack = repository / "hetzner" / "monitoring" / "stack"
        rendered = {"alertmanager.yml", "server.yml", "mx1-metrics-password", "demo_tls_probe.yml"}
        # The drain token's folder is held by its own test below, not by the monitoring stack.
        root = "/opt/branchleft/monitoring/"
        for name in trigger.LOOK_PUBLIC_FILES[root]:
            with self.subTest(name=name):
                relative = name.removeprefix(root)
                self.assertTrue((stack / relative).is_file())
                self.assertNotIn(Path(relative).name, rendered)

    def test_a_port_or_path_or_host_that_is_not_loopback_http_is_refused(self) -> None:
        cases = [
            ("port", 0, "bad-port"),
            ("port", 65536, "bad-port"),
            ("port", -1, "bad-port"),
            ("port", True, "bad-port"),
            ("port", "8080", "bad-port"),
            ("port", 80.5, "bad-port"),
            ("url_path", "health", "bad-url-path"),
            ("url_path", "/health?x=1", "bad-url-path"),
            ("url_path", "/health#top", "bad-url-path"),
            ("url_path", "/../etc", "bad-url-path"),
            ("url_path", "/a/./b", "bad-url-path"),
            ("url_path", "//evil.example/x", "bad-url-path"),
            ("url_path", "/a b", "bad-url-path"),
            ("url_path", "/health\r\nX: 1", "bad-url-path"),
            ("url_path", "http://example.test/", "bad-url-path"),
            ("url_path", "/" + "a" * 200, "bad-url-path"),
            ("host", "Example.test", "bad-host-name"),
            ("host", "a b", "bad-host-name"),
            ("host", "a\r\nX: 1", "bad-host-name"),
            ("host", "-bad.test", "bad-host-name"),
            ("host", "", "bad-host-name"),
            ("host", 7, "bad-host-name"),
        ]
        for field, value, reason in cases:
            with self.subTest(field=field, value=value):
                text = declaration(with_fact(HTTP_FACT, **{field: value}))
                self.assertEqual([reason], refusals_of(text))

    def test_an_http_fact_has_no_field_that_could_name_another_address(self) -> None:
        for field in ("address", "url", "ip", "scheme", "method", "headers", "body"):
            with self.subTest(field=field):
                self.assertEqual(
                    ["unknown-field"],
                    refusals_of(declaration(with_fact(HTTP_FACT, **{field: "127.0.0.1"}))),
                )

    def test_the_issue_the_name_and_the_playbook_are_checked(self) -> None:
        cases = [
            ("issue", 0, "bad-issue"),
            ("issue", -3, "bad-issue"),
            ("issue", True, "bad-issue"),
            ("issue", "7", "bad-issue"),
            ("issue", 7.5, "bad-issue"),
            ("issue", 10**9, "bad-issue"),
            ("name", "Demo", "bad-name"),
            ("name", "demo unit", "bad-name"),
            ("name", "demo_unit", "bad-name"),
            ("name", "1demo", "bad-name"),
            ("name", "demo\n", "bad-name"),
            ("name", "", "bad-name"),
            ("name", "a" * 49, "bad-name"),
            ("name", 7, "bad-name"),
            ("playbook", "ansible/playbooks/../x.yml", "bad-playbook"),
            ("playbook", "/ansible/playbooks/x.yml", "bad-playbook"),
            ("playbook", "ansible/roles/x.yml", "bad-playbook"),
            ("playbook", "ansible/playbooks/x.sh", "bad-playbook"),
            ("playbook", 7, "bad-playbook"),
        ]
        for field, value, reason in cases:
            with self.subTest(field=field, value=value):
                self.assertEqual(
                    [reason], refusals_of(declaration(with_fact(UNIT_FACT, **{field: value})))
                )

    def test_a_name_with_a_word_the_plan_scan_reads_is_refused(self) -> None:
        for word in ("secret", "token", "password", "passwd", "passphrase", "credential", "apikey"):
            with self.subTest(word=word):
                self.assertEqual(
                    ["bad-name"],
                    refusals_of(declaration(with_fact(UNIT_FACT, name=f"my-{word}-unit"))),
                )
        for word in ("api-key", "private-key"):
            with self.subTest(word=word):
                self.assertEqual(
                    ["bad-name"],
                    refusals_of(declaration(with_fact(UNIT_FACT, name=f"my-{word}"))),
                )

    def test_a_name_used_twice_refuses_the_second(self) -> None:
        text = declaration(UNIT_FACT, with_fact(FILE_FACT, name="demo-unit"))
        parsed = trigger.parse_look(text)
        self.assertEqual(1, len(parsed.facts))
        self.assertEqual(["duplicate-name"], [item.why.value for item in parsed.refusals])
        self.assertEqual(2, parsed.refusals[0].entry)

    def test_one_bad_entry_does_not_hide_the_others(self) -> None:
        text = declaration(
            UNIT_FACT, with_fact(FILE_FACT, name="demo-bad", path="/etc/shadow"), HTTP_FACT
        )
        parsed = trigger.parse_look(text)
        self.assertEqual(["demo-unit", "demo-http"], [fact.name for fact in parsed.facts])
        self.assertEqual(
            [(2, "path-not-allowed")], [(r.entry, r.why.value) for r in parsed.refusals]
        )
        self.assertEqual(3, parsed.declared)

    def test_a_file_that_is_not_the_one_shape_is_refused_whole(self) -> None:
        good = declaration(UNIT_FACT)
        cases = {
            "not json": ("{", "file-not-json"),
            "empty": ("", "file-not-json"),
            "not a document": ("facts", "file-not-json"),
            "a repeated key": ('{"facts": [], "facts": []}', "file-not-json"),
            "a repeated key inside an entry": (
                '{"facts": [{"kind": "unit_active", "kind": "file_sha256"}]}',
                "file-not-json",
            ),
            "not a number": ('{"facts": [{"issue": NaN}]}', "file-not-json"),
            "a list": ("[]", "file-shape"),
            "no facts key": ("{}", "file-shape"),
            "another key": (good[:-1] + ', "run": "id"}', "file-shape"),
            "facts is an object": ('{"facts": {}}', "file-shape"),
            "too large": (good + " " * trigger.MAX_LOOK_BYTES, "file-too-large"),
            "too many": (
                declaration(*[with_fact(UNIT_FACT, name=f"n{i}") for i in range(65)]),
                "file-too-many",
            ),
            "too deep": ("[" * 30_000, "file-not-json"),
        }
        for label, (text, reason) in cases.items():
            with self.subTest(label):
                parsed = trigger.parse_look(text)
                self.assertEqual(reason, parsed.file)
                self.assertEqual((), parsed.facts)

    def test_the_declared_file_of_the_repository_has_no_refusal(self) -> None:
        """CI fails a declaration that any host would refuse, so a merged file has none."""
        path = ANSIBLE / "tools" / "look" / "facts.json"
        self.assertTrue(path.is_file(), "the repository's look file must exist")
        parsed = trigger.parse_look(path.read_text(encoding="utf-8"))
        self.assertEqual("ok", parsed.file)
        self.assertEqual([], [(r.entry, r.why.value) for r in parsed.refusals])
        self.assertGreater(len(parsed.facts), 0)

    def test_every_declared_playbook_exists_and_the_mail_host_holds_exactly_one_fact(self) -> None:
        """The mail host may carry one look fact: the public half of its DKIM key, and no other."""
        path = ANSIBLE / "tools" / "look" / "facts.json"
        for fact in trigger.parse_look(path.read_text(encoding="utf-8")).facts:
            with self.subTest(name=fact.name):
                self.assertTrue((ANSIBLE.parent / fact.playbook).is_file(), fact.playbook)
        declared = json.loads(path.read_text(encoding="utf-8"))["facts"]
        mail = [entry for entry in declared if entry["playbook"] == "ansible/playbooks/mx1.yml"]
        self.assertEqual(
            [
                {
                    "issue": 6003,
                    "name": "mx1-sites-dkim",
                    "playbook": MAIL_PLAY,
                    "kind": "ssh_public_key",
                    "path": "/etc/branchleft/mail-sending/sites-dkim.pub",
                }
            ],
            mail,
        )

    def test_the_seeding_tool_is_looked_at_where_the_bootstrap_installs_it(self) -> None:
        """appt1 and dbt1 each show the digest of the one file their bootstrap installs.

        The expected value is the SHA-256 of the repository's own tool at the applied commit; the
        look can only print what the host holds, so this pins that the declared path is the
        bootstrap's destination for exactly that source and that the file the digest is read
        against exists in the repository. It also pins the gated delivery: the role each host's
        playbook applies after the loader installs the same file at the same path, owner and mode.
        """
        facts = trigger.parse_look(
            (ANSIBLE / "tools" / "look" / "facts.json").read_text(encoding="utf-8")
        ).facts
        tool = ANSIBLE / "tools" / "seed_host_inputs.py"
        self.assertTrue(tool.is_file())
        for host in ("appt1", "dbt1"):
            with self.subTest(host=host):
                play = f"ansible/playbooks/{host}.yml"
                name = f"seed-tool-{host}"
                declared = [f for f in facts if f.playbook == play and f.name == name]
                self.assertEqual(1, len(declared))
                self.assertIs(trigger.LookKind.FILE_SHA256, declared[0].kind)
                bootstrap = (ANSIBLE / "playbooks" / "bootstrap" / f"{host}.yml").read_text(
                    encoding="utf-8"
                )
                self.assertIn("tools/seed_host_inputs.py", bootstrap)
                self.assertIn(f"dest: {declared[0].path}\n", bootstrap)
                self.assert_the_delivery_installs_the_tool_where_the_bootstrap_does(
                    host, declared[0].path
                )

    def test_the_tenant_entry_facts_are_looked_at_where_their_roles_install_them(self) -> None:
        """The entry program and judge on appt1, and the entry program on dbt1, are declared.

        Each declared path must be the role variable that the role's copy task writes to, the
        source of that copy must exist in the role's files, and the look reads the file the
        copy writes (a file fact, never a directory or a link). The digest is read from the
        host, so this pins the path, not the bytes.
        """
        facts = trigger.parse_look(
            (ANSIBLE / "tools" / "look" / "facts.json").read_text(encoding="utf-8")
        ).facts
        cases = {
            "appt1-tenant-entry-program": (
                "appt1",
                "tenant_entry",
                "tenant_entry_program",
                "branchleft_tenant_entry.py",
            ),
            "appt1-tenant-entry-judge": (
                "appt1",
                "tenant_entry",
                "tenant_entry_judge",
                "tenant_compose_check.py",
            ),
            "dbt1-tenant-db-entry-program": (
                "dbt1",
                "db_t1_tenant_entry",
                "db_t1_tenant_entry_program_path",
                "tenant_db_entry.py",
            ),
        }
        for name, (host, role, variable, source) in cases.items():
            with self.subTest(name=name):
                declared = [f for f in facts if f.name == name]
                self.assertEqual(1, len(declared))
                fact = declared[0]
                self.assertIs(trigger.LookKind.FILE_SHA256, fact.kind)
                self.assertEqual(f"ansible/playbooks/{host}.yml", fact.playbook)
                role_vars = yaml.safe_load(
                    (ANSIBLE / "roles" / role / "vars" / "main.yml").read_text(encoding="utf-8")
                )
                self.assertEqual(fact.path, self.resolved(role_vars, variable))
                play = (ANSIBLE / "playbooks" / f"{host}.yml").read_text(encoding="utf-8")
                self.assertIn(f"role: ../roles/{role} ", play)
                self.assertTrue((ANSIBLE / "roles" / role / "files" / source).is_file())

    def resolved(self, role_vars: Mapping[str, object], variable: str) -> str:
        """Expand the one level of ``{{ name }}`` a role variable refers to, as Ansible would."""
        value = str(role_vars[variable])
        for name, text in role_vars.items():
            if isinstance(text, str) and "{{" not in text:
                value = value.replace("{{ " + name + " }}", text)
        return value

    def assert_the_delivery_installs_the_tool_where_the_bootstrap_does(
        self, host: str, declared_path: str
    ) -> None:
        """The gated delivery of ``host`` copies the tool to the bootstrap's dest, root-only.

        The bootstrap installs the tool once, on a fresh host; a host enrolled before it holds an
        older hand copy that only a delivery can replace. So the role the host's playbook applies
        must write the same path, owner and mode as the bootstrap's copy task, from the same
        source, and must come after the loader in the playbook and the host's role list.
        """
        role = ANSIBLE / "roles" / "seed_host_inputs_tool"
        role_vars = yaml.safe_load((role / "vars" / "main.yml").read_text(encoding="utf-8"))
        tasks = yaml.safe_load((role / "tasks" / "main.yml").read_text(encoding="utf-8"))
        bootstrap_play = yaml.safe_load(
            (ANSIBLE / "playbooks" / "bootstrap" / f"{host}.yml").read_text(encoding="utf-8")
        )[0]
        bootstrap = bootstrap_play["tasks"][0]["ansible.builtin.copy"]

        # The delivery task: one copy, every value read from the role's constants.
        copies = [task for task in tasks if "ansible.builtin.copy" in task]
        self.assertEqual(1, len(copies), "the role must hold exactly one copy task")
        copy = copies[0]["ansible.builtin.copy"]
        self.assertEqual("{{ seed_host_inputs_tool_src }}", copy["src"])
        self.assertEqual("{{ seed_host_inputs_tool_dest }}", copy["dest"])
        self.assertEqual("{{ seed_host_inputs_tool_owner }}", copy["owner"])
        self.assertEqual("{{ seed_host_inputs_tool_group }}", copy["group"])
        self.assertEqual("{{ seed_host_inputs_tool_mode }}", copy["mode"])
        for key in ("when", "tags", "check_mode", "ignore_errors", "failed_when"):
            self.assertNotIn(key, copies[0], f"the delivery copy must not carry {key}")

        # The constants equal the bootstrap's copy and the look's declared path.
        self.assertEqual(bootstrap["dest"], role_vars["seed_host_inputs_tool_dest"])
        self.assertEqual(declared_path, role_vars["seed_host_inputs_tool_dest"])
        self.assertEqual(bootstrap["owner"], role_vars["seed_host_inputs_tool_owner"])
        self.assertEqual(bootstrap["group"], role_vars["seed_host_inputs_tool_group"])
        self.assertEqual(bootstrap["mode"], role_vars["seed_host_inputs_tool_mode"])
        self.assertEqual("0700", role_vars["seed_host_inputs_tool_mode"])
        source = role_vars["seed_host_inputs_tool_src"].replace("{{ role_path }}", str(role))
        self.assertEqual(
            (ANSIBLE / "tools" / "seed_host_inputs.py").resolve(), Path(source).resolve()
        )

        # The host applies the role right after the loader, in its playbook and its role list.
        playbook = (ANSIBLE / "playbooks" / f"{host}.yml").read_text(encoding="utf-8")
        play = yaml.safe_load(playbook)[0]
        applied = [entry["role"] for entry in play["roles"]]
        loader = applied.index("../roles/host_inputs")
        self.assertEqual("../roles/seed_host_inputs_tool", applied[loader + 1], host)
        listed = yaml.safe_load(
            (ANSIBLE / "checks" / "host_roles" / f"{host}.yml").read_text(encoding="utf-8")
        )
        self.assertEqual("seed_host_inputs_tool", listed[listed.index("host_inputs") + 1], host)

    def test_the_readme_names_every_kind_and_every_reason(self) -> None:
        text = README.read_text(encoding="utf-8")
        for kind in trigger.LookKind:
            with self.subTest(kind=kind.value):
                self.assertIn(f"`{kind.value}`", text)
        for why in trigger.LookWhy:
            with self.subTest(why=why.value):
                self.assertIn(f"`{why.value}`", text)

    def test_no_word_the_look_can_print_is_one_the_plan_scan_reads(self) -> None:
        words = [why.value for why in trigger.LookWhy] + [kind.value for kind in trigger.LookKind]
        words += sorted(trigger.LOOK_UNIT_STATES) + ["absent", "unknown", "skipped-time"]
        for word in words:
            with self.subTest(word=word):
                for field in ("reason", "result", "file", "kind"):
                    self.assertIsNone(SCAN_ASSIGNMENT.search(f"look {field}={word}"))


def fake_systemctl(directory: Path, word: str, code: int = 0) -> Path:
    """Write a stand-in for systemctl that records how it was called and prints ``word``."""
    script = directory / "systemctl"
    calls = directory / "systemctl-calls.txt"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"with open({str(calls)!r}, 'a', encoding='utf-8') as handle:\n"
        "    handle.write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"print({word!r})\n"
        f"sys.exit({code})\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def systemctl_calls(directory: Path) -> list[str]:
    """Return what the stand-in systemctl was asked, one line a call."""
    calls = directory / "systemctl-calls.txt"
    return calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []


class QuietHandler(http.server.BaseHTTPRequestHandler):
    """A loopback server whose answers carry a body no result may repeat."""

    def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
        """Answer by path: 200, 404, or a redirect that must not be followed."""
        paths = {"/health": 200, "/missing": 404, "/moved": 302, "/broken": 503}
        status = paths.get(self.path, 404)
        body = b"BODY-THE-LOOK-MUST-NOT-REPEAT"
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Seen-Host", self.headers.get("Host", ""))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - the base's name
        """Print nothing."""


class LookerTests(unittest.TestCase):
    """What each kind reads, and that nothing but its fixed words and digests comes back."""

    def setUp(self) -> None:
        """Make a directory that stands for the allowed root, and the stand-in programs."""
        self.root = Path(tempfile.mkdtemp(prefix="look")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.allowed = self.root / "allowed"
        self.allowed.mkdir()
        self.roots = (f"{self.allowed}/",)

    def looker(self, systemctl: Path | None = None, total: float = 60.0) -> trigger.Looker:
        """Return a looker that reads the stand-in root and runs the stand-in systemctl."""
        tools = trigger.Tools(systemctl=systemctl or fake_systemctl(self.bin, "active"))
        return trigger.Looker(tools, threading.Event(), self.roots, total)

    def facts(self, *entries: Mapping[str, object]) -> trigger.LookDeclaration:
        """Parse entries against the stand-in root."""
        return trigger.parse_look(declaration(*entries), self.roots)

    def test_a_declared_file_prints_its_digest_and_no_content(self) -> None:
        target = self.allowed / "demo"
        target.write_text("PRIVATE-CONTENT-THE-LOOK-MUST-NOT-REPEAT\n", encoding="utf-8")
        parsed = self.facts(with_fact(FILE_FACT, path=str(target)))
        lines = self.looker().lines(parsed, PLAY)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        self.assertEqual(
            [
                f"look issue=7 name=demo-file kind=file_sha256 result={digest}",
                "look-summary declared=1 here=1 refused=0 file=ok",
            ],
            lines,
        )
        self.assertNotIn("PRIVATE", "".join(lines))

    def test_a_narrowed_root_hashes_the_named_file_and_never_a_sibling_or_link(self) -> None:
        public = self.allowed / "alerts.yml"
        public.write_text("public rules\n", encoding="utf-8")
        rendered = self.allowed / "alertmanager.yml"
        rendered.write_text("SECRET-FROM-THE-ENV-FILE\n", encoding="utf-8")
        link = self.allowed / "alerts-link.yml"
        link.symlink_to(rendered)
        narrowed = {f"{self.allowed}/": frozenset({str(public), str(link)})}
        with mock.patch.dict(trigger.LOOK_PUBLIC_FILES, narrowed, clear=True):
            self.assertTrue(trigger.look_public_file(str(public)))
            self.assertFalse(trigger.look_public_file(str(rendered)))
            looker = self.looker()
            self.assertEqual(
                hashlib.sha256(public.read_bytes()).hexdigest(), looker._file_digest(str(public))
            )
            self.assertEqual("outside-root", looker._file_digest(str(rendered)))
            self.assertEqual("outside-root", looker._file_digest(str(link)))

    def test_the_drain_token_gives_its_digest_only_in_the_one_shape(self) -> None:
        """A digest is printed only for exactly 64 lower-case hex characters with no line end. Any
        other content is the shape word, with no digest and no part of the content."""
        token = self.allowed / "appt1"
        shapes = {str(token): re.compile(r"[0-9a-f]{64}")}
        narrowed = {f"{self.allowed}/": frozenset({str(token)})}
        good = b"0123456789abcdef" * 4
        cases: list[tuple[str, bytes, str]] = [
            ("good", good, hashlib.sha256(good).hexdigest()),
            ("one-short", good[:-1], trigger.LOOK_SHAPE_REFUSED),
            ("one-line-end-more", good + b"\n", trigger.LOOK_SHAPE_REFUSED),
            ("upper-case", good.upper(), trigger.LOOK_SHAPE_REFUSED),
            ("empty", b"", trigger.LOOK_SHAPE_REFUSED),
            ("not-text", b"\xff" * 64, trigger.LOOK_SHAPE_REFUSED),
        ]
        with (
            mock.patch.dict(trigger.LOOK_PUBLIC_FILES, narrowed, clear=True),
            mock.patch.dict(trigger.LOOK_DIGEST_SHAPES, shapes, clear=True),
        ):
            looker = self.looker()
            for name, content, expected in cases:
                with self.subTest(case=name):
                    token.write_bytes(content)
                    result = looker._file_digest(str(token))
                    self.assertEqual(expected, result)
                    if expected == trigger.LOOK_SHAPE_REFUSED:
                        self.assertNotIn(good.decode("ascii")[:8], result)

    def test_a_file_that_cannot_be_hashed_gives_a_word_and_never_the_error(self) -> None:
        directory = self.allowed / "adir"
        directory.mkdir()
        outside = self.root / "outside"
        outside.write_text("x", encoding="utf-8")
        link = self.allowed / "link"
        link.symlink_to(outside)
        inside = self.allowed / "inside"
        inside.write_text("x", encoding="utf-8")
        inner = self.allowed / "inner-link"
        inner.symlink_to(inside)
        unreadable = self.allowed / "locked"
        unreadable.write_text("x", encoding="utf-8")
        unreadable.chmod(0)
        self.addCleanup(unreadable.chmod, stat.S_IRUSR | stat.S_IWUSR)
        cases = {
            "absent": (self.allowed / "nothing", "absent"),
            "a directory": (directory, "not-regular"),
            "a link out of the root": (link, "outside-root"),
            "a link inside the root": (inner, hashlib.sha256(b"x").hexdigest()),
        }
        if os.geteuid() != 0:
            cases["a file that cannot be read"] = (unreadable, "unreadable")
        for label, (path, expected) in cases.items():
            with self.subTest(label):
                parsed = self.facts(with_fact(FILE_FACT, path=str(path)))
                self.assertEqual(expected, self.looker().result(parsed.facts[0]))

    def test_a_file_over_the_size_limit_is_not_read(self) -> None:
        target = self.allowed / "big"
        target.write_bytes(b"x" * 100)
        parsed = self.facts(with_fact(FILE_FACT, path=str(target)))
        with mock.patch.object(trigger, "LOOK_MAX_FILE_BYTES", 10):
            self.assertEqual("too-large", self.looker().result(parsed.facts[0]))

    def test_a_unit_is_asked_by_one_fixed_argument_list_and_answers_a_closed_word(self) -> None:
        parsed = self.facts(UNIT_FACT)
        for word in sorted(trigger.LOOK_UNIT_STATES):
            with self.subTest(word=word):
                looker = self.looker(fake_systemctl(self.bin, word, 0 if word == "active" else 3))
                self.assertEqual(word, looker.result(parsed.facts[0]))
        self.assertEqual("--no-pager", systemctl_calls(self.bin)[0].split()[1])
        self.assertEqual("is-active --no-pager -- demo.service", systemctl_calls(self.bin)[0])

    def test_a_unit_answer_that_is_not_a_known_word_is_not_repeated(self) -> None:
        parsed = self.facts(UNIT_FACT)
        looker = self.looker(fake_systemctl(self.bin, "ERROR-text-from-the-host token=abc12345"))
        self.assertEqual("unknown", looker.result(parsed.facts[0]))

    def test_a_systemctl_that_is_missing_or_hangs_gives_unknown(self) -> None:
        parsed = self.facts(UNIT_FACT)
        missing = trigger.Looker(
            trigger.Tools(systemctl=self.bin / "absent"), threading.Event(), self.roots
        )
        self.assertEqual("unknown", missing.result(parsed.facts[0]))
        slow = self.bin / "slow"
        slow.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n", encoding="utf-8")
        slow.chmod(0o755)
        with mock.patch.object(trigger, "LOOK_UNIT_SECONDS", 0.3):
            self.assertEqual("unknown", self.looker(slow).result(parsed.facts[0]))

    def serve(self) -> int:
        """Start the loopback server and return its port."""
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = int(server.server_address[1])
        declare_http(self, port)
        return port

    def test_an_http_fact_prints_only_the_status_of_one_get_to_loopback(self) -> None:
        port = self.serve()
        cases = {"/health": "200", "/missing": "404", "/moved": "302", "/broken": "503"}
        for url_path, expected in cases.items():
            with self.subTest(url_path):
                parsed = self.facts(with_fact(HTTP_FACT, port=port, url_path=url_path))
                lines = self.looker().lines(parsed, PLAY)
                self.assertEqual(
                    f"look issue=7 name=demo-http kind=http_status result={expected}", lines[0]
                )
                self.assertNotIn("BODY", "".join(lines))

    def test_the_host_header_is_the_declared_name_but_the_connection_is_loopback(self) -> None:
        port = self.serve()
        seen: list[str] = []
        original = QuietHandler.do_GET

        def record(handler: QuietHandler) -> None:
            seen.append(handler.headers.get("Host", ""))
            original(handler)

        with mock.patch.object(QuietHandler, "do_GET", record):
            parsed = self.facts(with_fact(HTTP_FACT, port=port, host="app.example.test"))
            self.looker().result(parsed.facts[0])
            parsed = self.facts(with_fact(HTTP_FACT, port=port))
            self.looker().result(parsed.facts[0])
        self.assertEqual(["app.example.test", "localhost"], seen)

    def test_an_http_fact_that_cannot_be_reached_or_times_out_gives_a_word(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed = int(probe.getsockname()[1])
        declare_http(self, closed)
        parsed = self.facts(with_fact(HTTP_FACT, port=closed))
        self.assertEqual("unreachable", self.looker().result(parsed.facts[0]))
        with socket.socket() as silent:
            silent.bind(("127.0.0.1", 0))
            silent.listen(1)
            declare_http(self, int(silent.getsockname()[1]))
            parsed = self.facts(with_fact(HTTP_FACT, port=int(silent.getsockname()[1])))
            with mock.patch.object(trigger, "LOOK_HTTP_SECONDS", 0.3):
                self.assertEqual("timeout", self.looker().result(parsed.facts[0]))

    def test_a_port_the_service_does_not_declare_is_never_connected_to(self) -> None:
        port = self.serve()
        fact = trigger.LookFact(
            issue=7,
            name="demo-http",
            playbook=PLAY,
            kind=trigger.LookKind.HTTP_STATUS,
            port=port,
            url_path="/health",
        )
        with mock.patch.dict(trigger.LOOK_HTTP_PORTS, {"demo-http": frozenset()}):
            with mock.patch.object(http.client, "HTTPConnection") as connection:
                self.assertEqual("port-not-allowed", trigger.Looker._http_status(fact))
        connection.assert_not_called()

    def test_a_refused_entry_runs_nothing_and_is_named(self) -> None:
        marker = self.root / "marker"
        entries = [
            with_fact(UNIT_FACT, name="one", run=f"touch {marker}"),
            with_fact(UNIT_FACT, name="two", unit=f"x.service; touch {marker}"),
            with_fact(FILE_FACT, name="three", path="/etc/shadow"),
            with_fact(UNIT_FACT, name="four", kind="command"),
        ]
        parsed = self.facts(*entries)
        lines = self.looker().lines(parsed, PLAY)
        self.assertEqual(
            [
                "look-refused entry=1 reason=unknown-field",
                "look-refused entry=2 reason=bad-unit",
                "look-refused entry=3 reason=path-not-allowed",
                "look-refused entry=4 reason=unknown-kind",
                "look-summary declared=4 here=0 refused=4 file=ok",
            ],
            lines,
        )
        self.assertFalse(marker.exists())
        self.assertEqual([], systemctl_calls(self.bin))

    def test_a_fact_for_another_playbook_is_checked_but_not_looked_at(self) -> None:
        parsed = self.facts(UNIT_FACT, with_fact(UNIT_FACT, name="elsewhere", playbook=OTHER_PLAY))
        lines = self.looker().lines(parsed, OTHER_PLAY)
        self.assertEqual(
            [
                "look issue=7 name=elsewhere kind=unit_active result=active",
                "look-summary declared=2 here=1 refused=0 file=ok",
            ],
            lines,
        )
        self.assertEqual(1, len(systemctl_calls(self.bin)))

    def test_a_refused_file_prints_one_summary_and_looks_at_nothing(self) -> None:
        parsed = trigger.refused_look_file(trigger.LookWhy.FILE_NOT_REGULAR)
        self.assertEqual(
            ["look-summary declared=0 here=0 refused=0 file=file-not-regular"],
            self.looker().lines(parsed, PLAY),
        )

    def test_a_look_past_its_time_or_after_a_stop_reads_nothing_more(self) -> None:
        parsed = self.facts(UNIT_FACT)
        late = self.looker(total=-1.0).lines(parsed, PLAY)
        self.assertEqual(
            "look issue=7 name=demo-unit kind=unit_active result=skipped-time", late[0]
        )
        stopped = threading.Event()
        stopped.set()
        tools = trigger.Tools(systemctl=fake_systemctl(self.bin, "active"))
        lines = trigger.Looker(tools, stopped, self.roots).lines(parsed, PLAY)
        self.assertEqual(
            "look issue=7 name=demo-unit kind=unit_active result=skipped-time", lines[0]
        )
        self.assertEqual([], systemctl_calls(self.bin))

    def test_every_line_has_the_one_shape_and_none_matches_the_plan_scan(self) -> None:
        port = self.serve()
        target = self.allowed / "demo"
        target.write_text("x", encoding="utf-8")
        parsed = self.facts(
            UNIT_FACT,
            with_fact(FILE_FACT, path=str(target)),
            with_fact(FILE_FACT, name="gone", path=str(self.allowed / "gone")),
            with_fact(HTTP_FACT, port=port),
            with_fact(HTTP_FACT, name="demo-miss", port=port, url_path="/missing"),
        )
        lines = self.looker().lines(parsed, PLAY)
        for line in lines[:-1]:
            with self.subTest(line=line):
                self.assertIsNotNone(trigger.LOOK_LINE.fullmatch(line))
                self.assertIsNone(SCAN_ASSIGNMENT.search(line))
        self.assertIsNone(SCAN_ASSIGNMENT.search(lines[-1]))
        self.assertTrue(lines[-1].startswith("look-summary "))

    def test_a_line_that_is_not_of_the_one_shape_is_not_printed(self) -> None:
        fact = trigger.LookFact(
            7, "demo-unit", PLAY, trigger.LookKind.UNIT_ACTIVE, unit="x.service"
        )
        looker = self.looker()
        with mock.patch.object(looker, "result", return_value="free text with spaces"):
            self.assertEqual(
                "look-refused entry=0 reason=line-shape",
                looker._line(fact),
            )


class LookEndToEndTests(unittest.TestCase):
    """The whole program on real repositories: the look follows a check and nothing else."""

    keys: dict[str, SshKey]
    root: Path
    remote: Remote
    commits: dict[str, str]
    web_port: int

    @classmethod
    def setUpClass(cls) -> None:
        """Make a key and a signed history with each kind of look file."""
        cls.root = Path(tempfile.mkdtemp(prefix="pt-look-"))
        keys_dir = cls.root / "keys"
        keys_dir.mkdir()
        cls.keys = {"a": make_ssh_key(keys_dir, "signer-a")}
        cls.remote = Remote.create(cls.root)
        a = cls.keys["a"]
        look = "ansible/tools/look/facts.json"
        commits: dict[str, str] = {}
        commits["plain"] = cls.remote.commit({PLAY: playbook_text("plain")}, "plain", None, a)
        good = declaration(UNIT_FACT, FILE_FACT)
        commits["declared"] = cls.remote.commit({look: good}, "declared", commits["plain"], a)
        hostile = declaration(
            with_fact(UNIT_FACT, name="hostile-a", run="touch HOSTILE-MARKER"),
            with_fact(UNIT_FACT, name="hostile-b", unit="x.service; touch HOSTILE-MARKER"),
            with_fact(FILE_FACT, name="hostile-c", path="/etc/shadow"),
            UNIT_FACT,
        )
        commits["hostile"] = cls.remote.commit({look: hostile}, "hostile", commits["declared"], a)
        commits["broken"] = cls.remote.commit({look: "{"}, "broken", commits["hostile"], a)
        commits["linked"] = cls.remote.commit(
            {look: "->../../../etc/hostname"}, "linked", commits["broken"], a
        )
        commits["big"] = cls.remote.commit(
            {look: " " * (trigger.MAX_LOOK_BYTES + 1)}, "big", commits["linked"], a
        )
        cls.remote.set_ref("main", commits["big"])
        cls.commits = commits

    @classmethod
    def tearDownClass(cls) -> None:
        """Remove the fixture."""
        shutil.rmtree(cls.root, ignore_errors=True)

    def make_scene(self, word: str = "active") -> Scene:
        """Make a host with its own copy of the remote and a stand-in systemctl."""
        root = Path(tempfile.mkdtemp(prefix="pt", dir="/tmp")).resolve()  # noqa: S108
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        root.chmod(0o700)
        bare = root / "remote.git"
        shutil.copytree(self.remote.bare, bare)
        config_dir = root / "etc"
        config_dir.mkdir(mode=0o755)
        helper = root / "bin"
        helper.mkdir()
        ansible = fake_ansible(helper)
        fake_systemctl(helper, word)
        data = valid_config_data(
            remote_url=f"file://{bare}",
            signers=[{"format": "ssh", "key": self.keys["a"].public_line}],
            ansible_playbook=str(ansible),
            state_dir=str(root / "state"),
            log_dir=str(root / "logs"),
            timeout_seconds=60,
        )
        config_path = config_dir / "config.json"
        config_path.write_text(json.dumps(data), encoding="utf-8")
        config_path.chmod(0o644)
        return Scene(
            root,
            Remote(bare, self.remote.work),
            config_path,
            root / "state",
            root / "logs",
            ansible,
            helper / "calls.txt",
        )

    def request(self, scene: Scene, commit: str, mode: str = "check") -> Run:
        """Call the program as the forced command would."""
        out, relayed, errors = io.StringIO(), io.BytesIO(), io.StringIO()
        argv = ["--mode", mode, "--config", str(scene.config_path)]
        tools = trigger.Tools(
            git=GIT,
            gpg=Path(GPG or "/usr/bin/gpg"),
            gpgconf=Path(GPGCONF or "/usr/bin/gpgconf"),
            ssh_keygen=SSH_KEYGEN,
            systemctl=scene.root / "bin" / "systemctl",
        )
        with contextlib.redirect_stderr(errors):
            code = trigger.main(
                argv, {"SSH_ORIGINAL_COMMAND": commit}, threading.Event(), tools, out, relayed
            )
        return Run(code, out.getvalue().strip(), errors.getvalue(), relayed.getvalue().decode())

    @staticmethod
    def look_lines(run: Run) -> list[str]:
        """Return the lines of the relayed output that belong to the look."""
        return [line for line in run.relayed.splitlines() if line.startswith("look")]

    @staticmethod
    def without_commit(summary: str) -> str:
        """Return a summary line with its commit removed, so two commits' lines compare."""
        return re.sub(r"commit=[0-9a-f]{40}", "commit=-", summary)

    def test_a_declared_fact_prints_after_the_playbook_output(self) -> None:
        scene = self.make_scene("active")
        result = self.request(scene, self.commits["declared"])
        self.assertEqual(11, result.code, result.summary + result.errors)
        lines = result.relayed.splitlines()
        self.assertIn("PLAY RECAP", result.relayed)
        self.assertEqual(
            [
                "look issue=7 name=demo-unit kind=unit_active result=active",
                "look issue=7 name=demo-file kind=file_sha256 result=absent",
                "look-summary declared=2 here=2 refused=0 file=ok",
            ],
            lines[-3:],
        )
        self.assertEqual(
            ["is-active --no-pager -- demo.service"], systemctl_calls(scene.root / "bin")
        )

    def test_the_look_changes_neither_the_verdict_nor_the_exit_status(self) -> None:
        plain = self.request(self.make_scene(), self.commits["plain"])
        for name in ("declared", "hostile", "broken", "linked", "big"):
            with self.subTest(name):
                looked = self.request(self.make_scene(), self.commits[name])
                self.assertEqual(plain.code, looked.code)
                self.assertEqual(
                    self.without_commit(plain.summary), self.without_commit(looked.summary)
                )
                self.assertEqual(1, len(looked.summary.splitlines()))

    def test_a_commit_with_no_look_file_prints_no_look(self) -> None:
        result = self.request(self.make_scene(), self.commits["plain"])
        self.assertEqual([], self.look_lines(result))

    def test_an_apply_and_a_failed_playbook_print_no_look(self) -> None:
        scene = self.make_scene()
        applied = self.request(scene, self.commits["declared"], mode="apply")
        self.assertEqual(10, applied.code, applied.summary + applied.errors)
        self.assertEqual([], self.look_lines(applied))
        self.assertEqual([], systemctl_calls(scene.root / "bin"))
        scene = self.make_scene()
        scene.ansible.write_text(
            scene.ansible.read_text(encoding="utf-8").replace("sys.exit(0)", "sys.exit(2)"),
            encoding="utf-8",
        )
        failed = self.request(scene, self.commits["declared"])
        self.assertEqual(30, failed.code, failed.summary + failed.errors)
        # A playbook that failed still ended by itself, so the look follows it.
        self.assertEqual(3, len(self.look_lines(failed)))

    def test_a_command_like_entry_is_refused_and_runs_nothing(self) -> None:
        scene = self.make_scene()
        result = self.request(scene, self.commits["hostile"])
        self.assertEqual(11, result.code, result.summary + result.errors)
        self.assertEqual(
            [
                "look-refused entry=1 reason=unknown-field",
                "look-refused entry=2 reason=bad-unit",
                "look-refused entry=3 reason=path-not-allowed",
                "look issue=7 name=demo-unit kind=unit_active result=active",
                "look-summary declared=4 here=1 refused=3 file=ok",
            ],
            self.look_lines(result),
        )
        self.assertEqual(
            ["is-active --no-pager -- demo.service"], systemctl_calls(scene.root / "bin")
        )
        self.assertFalse(list(scene.root.rglob("HOSTILE-MARKER")))
        self.assertNotIn("HOSTILE", result.relayed)
        self.assertNotIn("shadow", result.relayed)

    def test_a_look_file_that_is_broken_linked_or_too_large_is_refused_whole(self) -> None:
        for name, reason in (
            ("broken", "file-not-json"),
            ("linked", "file-not-regular"),
            ("big", "file-too-large"),
        ):
            with self.subTest(name):
                scene = self.make_scene()
                result = self.request(scene, self.commits[name])
                self.assertEqual(11, result.code, result.summary + result.errors)
                self.assertEqual(
                    [f"look-summary declared=0 here=0 refused=0 file={reason}"],
                    self.look_lines(result),
                )
                self.assertEqual([], systemctl_calls(scene.root / "bin"))

    def test_the_output_of_a_unit_that_is_not_a_known_word_is_never_relayed(self) -> None:
        scene = self.make_scene("HOST-TEXT secret=hunter2hunter2")
        result = self.request(scene, self.commits["declared"])
        self.assertIn("result=unknown", result.relayed)
        self.assertNotIn("hunter2", result.relayed + result.errors)

    def test_a_fault_in_the_look_never_changes_the_verdict(self) -> None:
        plain = self.request(self.make_scene(), self.commits["plain"])
        with mock.patch.object(trigger.Looker, "lines", side_effect=RuntimeError("TEXT-OF-FAULT")):
            result = self.request(self.make_scene(), self.commits["declared"])
        self.assertEqual(plain.code, result.code)
        self.assertEqual(self.without_commit(plain.summary), self.without_commit(result.summary))
        self.assertEqual(["look-refused entry=0 reason=look-fault"], self.look_lines(result))
        self.assertNotIn("TEXT-OF-FAULT", result.relayed + result.errors)
        with mock.patch.object(trigger, "parse_look", side_effect=RuntimeError("TEXT-OF-FAULT")):
            result = self.request(self.make_scene(), self.commits["declared"])
        self.assertEqual(plain.code, result.code)
        self.assertEqual(
            ["look-summary declared=0 here=0 refused=0 file=look-fault"], self.look_lines(result)
        )

    def test_a_caller_that_has_gone_does_not_change_the_verdict(self) -> None:
        scene = self.make_scene()

        class Gone(io.RawIOBase):
            def writable(self) -> bool:
                return True

            def write(self, _data: object) -> int:
                raise BrokenPipeError

        out, errors = io.StringIO(), io.StringIO()
        tools = trigger.Tools(
            git=GIT,
            gpg=Path(GPG or "/usr/bin/gpg"),
            gpgconf=Path(GPGCONF or "/usr/bin/gpgconf"),
            ssh_keygen=SSH_KEYGEN,
            systemctl=scene.root / "bin" / "systemctl",
        )
        argv = ["--mode", "check", "--config", str(scene.config_path)]
        gone = io.BufferedWriter(Gone())
        with contextlib.redirect_stderr(errors):
            code = trigger.main(
                argv,
                {"SSH_ORIGINAL_COMMAND": self.commits["declared"]},
                threading.Event(),
                tools,
                out,
                gone,
            )
        self.assertEqual(11, code, out.getvalue() + errors.getvalue())


class DemoRouterPortTests(unittest.TestCase):
    """The allow-list's demo1 router ports are the slot ports the router binds: base plus slot."""

    def test_each_demo1_router_port_is_its_slot_port_from_10100(self) -> None:
        for slot in range(7):
            with self.subTest(slot=slot):
                self.assertEqual(
                    frozenset({10100 + slot}), trigger.LOOK_HTTP_PORTS[f"demo1-router-{slot}"]
                )

    def test_the_slot_zero_port_is_10100_and_not_the_exporter_port(self) -> None:
        self.assertEqual(frozenset({10100}), trigger.LOOK_HTTP_PORTS["demo1-slot0-port"])
        self.assertNotIn(9100, trigger.LOOK_HTTP_PORTS["demo1-slot0-port"])


SSH_FACT = {
    "issue": 4169,
    "name": "provisioning-controller-pubkey",
    "playbook": PLAY,
    "kind": "ssh_public_key",
    "path": "/etc/branchleft/provisioning-controller/ssh.pub",
}
KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIPubKeyBytesHereForTestOnly0123456789"


class SshPublicKeyTests(unittest.TestCase):
    """The one public key a look fact may read: one exact path, and only its key line printed."""

    def test_every_path_the_look_may_read_as_a_key_ends_in_pub(self) -> None:
        """A private half's path is never on the list: each path ends in `.pub`."""
        for path in trigger.LOOK_SSH_PUBLIC_KEY_PATHS:
            with self.subTest(path=path):
                self.assertTrue(path.endswith(".pub"))

    def setUp(self) -> None:
        """Make a directory for the key files, and the stand-in programs, as LookerTests does."""
        self.root = Path(tempfile.mkdtemp(prefix="look-key")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.roots = (f"{self.root}/",)

    def looker(self) -> trigger.Looker:
        """Return a looker with the stand-in systemctl; no unit is asked in these tests."""
        tools = trigger.Tools(systemctl=fake_systemctl(self.bin, "active"))
        return trigger.Looker(tools, threading.Event(), self.roots, 60.0)

    def test_only_the_exact_path_is_accepted(self) -> None:
        self.assertEqual([], refusals_of(declaration(SSH_FACT)))
        for allowed_path in (
            "/etc/branchleft/broker-tunnel/id_ed25519.pub",
            "/etc/ssh/ssh_host_ed25519_key.pub",
        ):
            self.assertEqual([], refusals_of(declaration(with_fact(SSH_FACT, path=allowed_path))))
        hostile = [
            "/etc/branchleft/provisioning-controller/other.pub",
            "/etc/branchleft/provisioning-controller/*",
            "/etc/branchleft/provisioning-controller/ssh.pub.bak",
            "/etc/branchleft/provisioning-controller/",
            "/etc/branchleft/provisioning-controller",
            "/etc/branchleft/provisioning-controller/ssh.pub\n",
            "/etc/branchleft/host-inputs.json",
            "/etc/branchleft/provisioning-controller/../ssh.pub",
            "/etc/branchleft/broker-tunnel/id_ed25519",
            "/etc/ssh/ssh_host_ed25519_key",
            "",
            7,
        ]
        for path in hostile:
            with self.subTest(path=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(SSH_FACT, path=path)))
                )

    def test_the_key_line_is_printed_without_its_comment(self) -> None:
        key = self.root / "ssh.pub"
        key.write_text(f"ssh-ed25519 {KEY_BLOB} ci-comment-private-note\n", encoding="utf-8")
        with mock.patch.object(trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(key)})):
            parsed = trigger.parse_look(declaration(with_fact(SSH_FACT, path=str(key))), self.roots)
            lines = self.looker().lines(parsed, PLAY)
        self.assertEqual(
            [
                f"look issue=4169 name=provisioning-controller-pubkey kind=ssh_public_key "
                f"result=ssh-ed25519 {KEY_BLOB}",
                "look-summary declared=1 here=1 refused=0 file=ok",
            ],
            lines,
        )
        self.assertNotIn("comment", "".join(lines))
        self.assertIsNone(SCAN_ASSIGNMENT.search(lines[0]))

    def test_a_file_that_is_not_an_ssh_public_key_prints_a_word_only(self) -> None:
        cases = {
            "pem": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nSECRET-BODY\n",
            "dsa": f"ssh-dss {KEY_BLOB}\n",
            "no-blob": "ssh-ed25519\n",
            "bad-blob": "ssh-ed25519 not*base64!\n",
            "binary": "\xff\xfe\x00",
            "empty": "",
        }
        for label, content in cases.items():
            with self.subTest(case=label):
                key = self.root / f"ssh-{label}.pub"
                key.write_bytes(content.encode("latin-1"))
                fact = with_fact(SSH_FACT, path=str(key))
                with mock.patch.object(trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(key)})):
                    parsed = trigger.parse_look(declaration(fact), self.roots)
                    lines = self.looker().lines(parsed, PLAY)
                self.assertEqual(
                    "look issue=4169 name=provisioning-controller-pubkey kind=ssh_public_key "
                    "result=not-ssh-key",
                    lines[0],
                )
                self.assertNotIn("SECRET-BODY", "".join(lines))

    def test_a_missing_or_linked_key_file_gives_a_word(self) -> None:
        target = self.root / "real.pub"
        target.write_text(f"ssh-ed25519 {KEY_BLOB}\n", encoding="utf-8")
        link = self.root / "link.pub"
        link.symlink_to(target)
        for label, path, word in (
            ("absent", self.root / "gone.pub", "absent"),
            ("link", link, "unreadable"),
        ):
            with self.subTest(case=label):
                with mock.patch.object(
                    trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(path)})
                ):
                    fact = with_fact(SSH_FACT, path=str(path))
                    parsed = trigger.parse_look(declaration(fact), self.roots)
                    lines = self.looker().lines(parsed, PLAY)
                self.assertIn(f"result={word}", lines[0])

    def test_the_list_of_readable_key_files_is_closed_to_the_listed_public_keys(self) -> None:
        """The controller's key, ops1's broker tunnel key, the host's ed25519 key and the spool
        path accounts' public keys on app-t1 and demo1, all `.pub`."""
        self.assertEqual(
            frozenset(
                {
                    "/etc/branchleft/tunnel-keys/tenants-db/id_ed25519.pub",
                    "/etc/branchleft/provisioning-controller/ssh.pub",
                    "/etc/branchleft/broker-tunnel/id_ed25519.pub",
                    "/etc/ssh/ssh_host_ed25519_key.pub",
                    "/etc/branchleft/spool-paths/appt1.key.pub",
                    "/etc/branchleft/spool-paths/demo1.key.pub",
                    "/etc/branchleft/mail-sending/sites-dkim.pub",
                }
            ),
            trigger.LOOK_SSH_PUBLIC_KEY_PATHS,
        )
        for path in trigger.LOOK_SSH_PUBLIC_KEY_PATHS:
            self.assertTrue(path.endswith(".pub"), path)

    def test_the_spool_path_key_is_accepted_and_its_neighbours_are_refused(self) -> None:
        spool = "/etc/branchleft/spool-paths/appt1.key.pub"
        self.assertEqual([], refusals_of(declaration(with_fact(SSH_FACT, path=spool))))
        for path in (
            "/etc/branchleft/spool-paths/appt1.key",
            "/etc/branchleft/spool-paths/appt1.key.pub.bak",
            "/etc/branchleft/spool-paths/other.pub",
            "/etc/branchleft/spool-paths/*",
        ):
            with self.subTest(refused=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(SSH_FACT, path=path)))
                )

    def test_the_demo1_spool_key_is_accepted_and_its_neighbours_are_refused(self) -> None:
        spool = "/etc/branchleft/spool-paths/demo1.key.pub"
        self.assertEqual([], refusals_of(declaration(with_fact(SSH_FACT, path=spool))))
        for path in (
            "/etc/branchleft/spool-paths/demo1.key",
            "/etc/branchleft/spool-paths/demo1.key.pub.bak",
            "/etc/branchleft/spool-paths/demo1.pub",
            "/etc/branchleft/spool-paths/*",
        ):
            with self.subTest(refused=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(SSH_FACT, path=path)))
                )

    def test_a_link_at_the_spool_path_key_is_not_followed(self) -> None:
        target = self.root / "elsewhere.pub"
        target.write_text(f"ssh-ed25519 {KEY_BLOB} ci-comment\n", encoding="utf-8")
        link = self.root / "appt1.key.pub"
        link.symlink_to(target)
        with mock.patch.object(trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(link)})):
            parsed = trigger.parse_look(
                declaration(with_fact(SSH_FACT, path=str(link))), self.roots
            )
            lines = self.looker().lines(parsed, PLAY)
        self.assertIn("result=unreadable", "".join(lines))
        self.assertNotIn(KEY_BLOB, "".join(lines))

    def test_the_drain_token_is_hashed_and_nothing_beside_it_is(self) -> None:
        drain_file = "/etc/branchleft/mail-collector/drain-tokens/appt1"
        self.assertEqual([], refusals_of(declaration(with_fact(FILE_FACT, path=drain_file))))
        for path in (
            "/etc/branchleft/mail-collector/drain-tokens/appt2",
            "/etc/branchleft/mail-collector/drain-tokens/appt1.bak",
            "/etc/branchleft/mail-collector/drain-tokens/",
            "/etc/branchleft/mail-collector/credentials.env",
            "/etc/branchleft/mail-collector/drain-tokens/../credentials.env",
        ):
            with self.subTest(refused=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(FILE_FACT, path=path)))
                )

    def test_the_demo1_drain_token_is_hashed_and_its_neighbours_are_refused(self) -> None:
        drain_file = "/etc/branchleft/mail-collector/drain-tokens/demo1"
        self.assertEqual([], refusals_of(declaration(with_fact(FILE_FACT, path=drain_file))))
        for path in (
            "/etc/branchleft/mail-collector/drain-tokens/demo1.bak",
            "/etc/branchleft/mail-collector/drain-tokens/demo1.key",
            "/etc/branchleft/mail-collector/drain-tokens/demo2",
            "/etc/branchleft/mail-collector/drain-tokens/",
            "/etc/branchleft/mail-collector/drain-tokens/../credentials.env",
        ):
            with self.subTest(refused=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(FILE_FACT, path=path)))
                )

    def test_the_demo1_drain_token_gives_its_digest_only_in_the_one_shape(self) -> None:
        token = self.root / "demo1"
        shapes = {str(token): re.compile(r"[0-9a-f]{64}")}
        narrowed = {f"{self.root}/": frozenset({str(token)})}
        good = b"fedcba9876543210" * 4
        with (
            mock.patch.dict(trigger.LOOK_PUBLIC_FILES, narrowed, clear=True),
            mock.patch.dict(trigger.LOOK_DIGEST_SHAPES, shapes, clear=True),
        ):
            looker = self.looker()
            token.write_bytes(good)
            self.assertEqual(hashlib.sha256(good).hexdigest(), looker._file_digest(str(token)))
            for name, content in (("one-short", good[:-1]), ("upper-case", good.upper())):
                with self.subTest(case=name):
                    token.write_bytes(content)
                    self.assertEqual(trigger.LOOK_SHAPE_REFUSED, looker._file_digest(str(token)))

    def test_the_host_key_path_is_accepted_and_no_private_key_path_is(self) -> None:
        host_key = "/etc/ssh/ssh_host_ed25519_key.pub"
        self.assertEqual([], refusals_of(declaration(with_fact(SSH_FACT, path=host_key))))
        hostile = [
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/ssh/ssh_host_rsa_key.pub",
            "/etc/ssh/ssh_host_ecdsa_key.pub",
            "/etc/ssh/ssh_host_ed25519_key.pub.bak",
            "/etc/ssh/ssh_host_ed25519_key.pub\n",
            "/etc/ssh/*.pub",
            "/etc/ssh/",
            "/etc/ssh/../ssh/ssh_host_ed25519_key.pub",
            "/etc/ssh/sshd_config",
        ]
        for path in hostile:
            with self.subTest(path=path):
                self.assertEqual(
                    ["path-not-allowed"], refusals_of(declaration(with_fact(SSH_FACT, path=path)))
                )

    def test_a_private_key_path_is_never_read_even_if_a_fact_is_built_for_it(self) -> None:
        private = self.root / "ssh_host_ed25519_key"
        private.write_text(
            "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nSECRET-BODY\n", encoding="utf-8"
        )
        result = self.looker()._ssh_public_key(str(private))
        self.assertEqual("path-not-allowed", result)

    def test_the_host_key_is_printed_from_the_path_a_fact_names(self) -> None:
        key = self.root / "ssh_host_ed25519_key.pub"
        key.write_text(f"ssh-ed25519 {KEY_BLOB} root@app1\n", encoding="utf-8")
        fact = with_fact(SSH_FACT, name="app1-ssh-host-key", path=str(key))
        with mock.patch.object(trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(key)})):
            parsed = trigger.parse_look(declaration(fact), self.roots)
            lines = self.looker().lines(parsed, PLAY)
        self.assertEqual(
            f"look issue=4169 name=app1-ssh-host-key kind=ssh_public_key "
            f"result=ssh-ed25519 {KEY_BLOB}",
            lines[0],
        )
        self.assertNotIn("root@app1", "".join(lines))
        self.assertIsNone(SCAN_ASSIGNMENT.search(lines[0]))

    def test_every_look_host_declares_its_own_host_key_in_the_repository_file(self) -> None:
        """Each of the eight plan hosts prints its own host key line, so the file can be filled.

        The delivery's plan relays only a fact line, so this fact is the one route by which a
        host's key reaches the log over the strictly checked connection. The name carries the host,
        so a reader forms `NAME ssh-ed25519 KEY` for ansible/tools/look_known_hosts from it.
        """
        facts = trigger.parse_look(
            (ANSIBLE / "tools" / "look" / "facts.json").read_text(encoding="utf-8")
        ).facts
        # The public half of ops1's key for app-t1's mail spool is checked here, and left out of
        # the count further down.
        spool = [f for f in facts if f.name == "ops1-spool-key-pub-appt1"]
        self.assertEqual(
            [("ansible/playbooks/ops1.yml", "/etc/branchleft/spool-paths/appt1.key.pub")],
            [(f.playbook, f.path) for f in spool],
        )
        self.assertIs(trigger.LookKind.SSH_PUBLIC_KEY, spool[0].kind)
        facts = tuple(f for f in facts if f not in spool)
        hosts = ("app1", "appt1", "db1", "dbt1", "demo1", "edge1", "edget", "ops1")
        for host in hosts:
            with self.subTest(host=host):
                declared = [f for f in facts if f.name == f"{host}-ssh-host-key"]
                self.assertEqual(1, len(declared))
                self.assertIs(trigger.LookKind.SSH_PUBLIC_KEY, declared[0].kind)
                self.assertEqual(f"ansible/playbooks/{host}.yml", declared[0].playbook)
                self.assertEqual("/etc/ssh/ssh_host_ed25519_key.pub", declared[0].path)
        keyed = [f for f in facts if f.kind is trigger.LookKind.SSH_PUBLIC_KEY]
        # The eight host keys, the provisioning controller's key, ops1's broker tunnel key, ops1's
        # key for a tunnel to a private host, the spool path key of demo1, and the mail host's DKIM
        # key.
        self.assertEqual(len(hosts) + 5, len(keyed))


UPTIME_FACT = {
    "issue": 2103,
    "name": "ops1-uptime-90d",
    "playbook": PLAY,
    "kind": "uptime_90d",
    "path": "/var/lib/branchleft/status-uptime/report.json",
}
GENERATED = "2026-11-26T10:00:00Z"


def uptime_report(**changes: object) -> dict[str, object]:
    """Return a report of the collector's shape with two endpoints, and the changes applied."""
    report: dict[str, object] = {
        "window_days": 90,
        "generated_at": GENERATED,
        "endpoints": [
            {
                "endpoint_key": "test_test",
                "samples": 4,
                "successes": 3,
                "uptime_percent": 75.0,
                "expected_samples": 129600,
                "coverage_percent": 0.0,
                "first_sample": "2026-11-26T09:00:00Z",
            },
            {
                "endpoint_key": "sites_example-site",
                "samples": 9,
                "successes": 9,
                "uptime_percent": 100.0,
                "expected_samples": 129600,
                "coverage_percent": 0.0,
                "first_sample": "2026-11-26T09:00:00Z",
            },
        ],
    }
    report.update(changes)
    return report


class UptimeFixtures(unittest.TestCase):
    """Shared fixtures for the uptime look tests: a report directory, sample files and look lines.

    Holds no tests itself, so each test below runs exactly once, in the class that owns it.
    """

    def setUp(self) -> None:
        """Make a directory for the report files and a stand-in systemctl."""
        self.root = Path(tempfile.mkdtemp(prefix="look-uptime")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.roots = (f"{self.root}/",)
        self.report = self.root / "report.json"
        self.samples = self.root / "samples"
        self.samples.mkdir()
        self.write_samples(uptime_report())

    def write_samples(self, report: Mapping[str, object], **changes: list[str]) -> None:
        """Write one sample file per endpoint, holding the report's counts inside its window.

        Each file holds the report's sample count, with its success count passing first. Lines
        in ``changes`` replace an endpoint's file (keyed by endpoint key) to seed a disagreement.
        """
        generated = calendar.timegm(time.strptime(GENERATED, "%Y-%m-%dT%H:%M:%SZ"))
        for item in report["endpoints"]:  # type: ignore[attr-defined]
            key = item["endpoint_key"]
            if key in changes:
                lines = changes[key]
            else:
                count = int(item["samples"])
                passed = int(item["successes"])
                lines = [
                    f"{generated - 60 * (index + 1)}\t{1 if index < passed else 0}"
                    for index in range(count)
                ]
            (self.samples / f"{key}.tsv").write_text("\n".join(lines) + "\n", encoding="ascii")

    def lines_for(self, fact: Mapping[str, object], path: Path) -> list[str]:
        """Return the look lines for one fact while the report path is the given file."""
        with (
            mock.patch.object(trigger, "LOOK_UPTIME_REPORT_PATH", str(path)),
            mock.patch.object(trigger, "LOOK_UPTIME_SAMPLES_DIR", str(self.samples)),
        ):
            parsed = trigger.parse_look(declaration(with_fact(fact, path=str(path))), self.roots)
            tools = trigger.Tools(systemctl=fake_systemctl(self.bin, "active"))
            return trigger.Looker(tools, threading.Event(), self.roots, 60.0).lines(parsed, PLAY)

    def write(self, body: str) -> None:
        """Write the report file with the given text."""
        self.report.write_text(body, encoding="utf-8")


class UptimeReportTests(UptimeFixtures):
    """The figures a uptime_90d fact may print: each endpoint's key and percentage, and the time."""

    def test_only_the_exact_report_path_is_accepted(self) -> None:
        self.assertEqual([], refusals_of(declaration(UPTIME_FACT)))
        hostile = [
            "/var/lib/branchleft/status-uptime/samples/test_test.tsv",
            "/var/lib/branchleft/status-uptime/report.json.bak",
            "/var/lib/branchleft/status-uptime/*",
            "/var/lib/branchleft/status-uptime/../report.json",
            "",
            7,
        ]
        for path in hostile:
            with self.subTest(path=path):
                self.assertEqual(
                    ["path-not-allowed"],
                    refusals_of(declaration(with_fact(UPTIME_FACT, path=path))),
                )

    def test_every_endpoint_prints_as_key_and_figure_then_the_time(self) -> None:
        self.write(json.dumps(uptime_report()))
        self.assertEqual(
            [
                "look issue=2103 name=ops1-uptime-90d kind=uptime_90d "
                f"result=sites_example-site=100.0000 test_test=75.0000 {GENERATED}",
                "look-summary declared=1 here=1 refused=0 file=ok",
            ],
            self.lines_for(UPTIME_FACT, self.report),
        )

    def test_no_other_field_of_the_report_reaches_a_line(self) -> None:
        self.write(json.dumps(uptime_report(note="SECRET-FIELD-VALUE")))
        text = "".join(self.lines_for(UPTIME_FACT, self.report))
        for leaked in ("SECRET-FIELD-VALUE", "samples", "successes", "first_sample"):
            with self.subTest(leaked=leaked):
                self.assertNotIn(leaked, text)

    def test_a_report_with_no_endpoints_prints_only_the_time(self) -> None:
        self.write(json.dumps(uptime_report(endpoints=[])))
        self.assertIn(f"result={GENERATED}", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_missing_or_linked_or_directory_report_gives_a_word(self) -> None:
        target = self.root / "real.json"
        target.write_text(json.dumps(uptime_report()), encoding="utf-8")
        link = self.root / "link.json"
        link.symlink_to(target)
        folder = self.root / "dir.json"
        folder.mkdir()
        for label, path, word in (
            ("absent", self.root / "gone.json", "absent"),
            ("link", link, "unreadable"),
            ("directory", folder, "not-regular"),
        ):
            with self.subTest(case=label):
                self.assertIn(f"result={word}", self.lines_for(UPTIME_FACT, path)[0])

    def test_an_oversized_report_gives_a_word(self) -> None:
        self.write("x" * (trigger.LOOK_MAX_REPORT_BYTES + 1))
        self.assertIn("result=too-large", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_report_of_the_wrong_shape_gives_a_word_and_no_text(self) -> None:
        cases = {
            "not-json": "SECRET-BODY {",
            "window": json.dumps(uptime_report(window_days=30)),
            "window-bool": json.dumps(uptime_report(window_days=True)),
            "time": json.dumps(uptime_report(generated_at="yesterday")),
            "endpoints-not-list": json.dumps(uptime_report(endpoints="SECRET-BODY")),
            "not-object": json.dumps([1, 2]),
            "nan": (
                f'{{"window_days": 90, "generated_at": "{GENERATED}", "endpoints": '
                '[{"endpoint_key": "test_test", "uptime_percent": NaN}]}'
            ),
        }
        for label, body in cases.items():
            with self.subTest(case=label):
                self.write(body)
                line = self.lines_for(UPTIME_FACT, self.report)[0]
                self.assertIn("result=not-report", line)
                self.assertNotIn("SECRET-BODY", line)

    def test_a_key_outside_the_strict_shape_gives_not_report(self) -> None:
        for key in ("Upper", "has.dot", "sites_a b", "x" * 65, "", 7):
            with self.subTest(key=key):
                endpoints = uptime_report()["endpoints"]
                endpoints[0]["endpoint_key"] = key  # type: ignore[index]
                self.write(json.dumps(uptime_report(endpoints=endpoints)))
                self.assertIn("result=not-report", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_duplicate_key_gives_not_report(self) -> None:
        endpoints = uptime_report()["endpoints"]
        endpoints[1]["endpoint_key"] = "test_test"  # type: ignore[index]
        self.write(json.dumps(uptime_report(endpoints=endpoints)))
        self.assertIn("result=not-report", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_figure_that_is_not_a_percentage_gives_not_report(self) -> None:
        for figure in ("75.0", True, 101.0, -1, None):
            with self.subTest(figure=figure):
                report = uptime_report()
                report["endpoints"][0]["uptime_percent"] = figure  # type: ignore[index]
                self.write(json.dumps(report))
                self.assertIn("result=not-report", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_figure_the_samples_do_not_agree_with_gives_count_mismatch(self) -> None:
        # One extra failed sample on disk: the report still says 75.0 over four samples.
        generated = calendar.timegm(time.strptime(GENERATED, "%Y-%m-%dT%H:%M:%SZ"))
        self.write_samples(
            uptime_report(),
            test_test=[f"{generated - 60 * n}\t{1 if n <= 3 else 0}" for n in range(1, 6)],
        )
        self.write(json.dumps(uptime_report()))
        self.assertIn("result=count-mismatch", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_tampered_figure_the_count_does_not_give_gives_count_mismatch(self) -> None:
        report = uptime_report()
        report["endpoints"][0]["uptime_percent"] = 80.0  # type: ignore[index]
        self.write(json.dumps(report))
        self.assertIn("result=count-mismatch", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_samples_file_that_is_missing_or_malformed_gives_not_counted(self) -> None:
        (self.samples / "test_test.tsv").unlink()
        self.write(json.dumps(uptime_report()))
        self.assertIn("result=not-counted", self.lines_for(UPTIME_FACT, self.report)[0])
        self.write_samples(uptime_report(), test_test=["SECRET-SAMPLE\t1"])
        line = self.lines_for(UPTIME_FACT, self.report)[0]
        self.assertIn("result=not-counted", line)
        self.assertNotIn("SECRET-SAMPLE", line)

    def test_samples_outside_the_ninety_day_window_are_not_counted(self) -> None:
        # Ninety-one days old is out, the window's start is out, and a sample after the report's
        # time is out: the counts still agree and the figure prints.
        generated = calendar.timegm(time.strptime(GENERATED, "%Y-%m-%dT%H:%M:%SZ"))
        old = [f"{generated - 91 * 86400}\t0", f"{generated - 90 * 86400}\t0"]
        later = [f"{generated + 60}\t0"]
        self.write_samples(
            uptime_report(),
            test_test=old
            + [f"{generated - 60 * n}\t{1 if n <= 3 else 0}" for n in range(1, 5)]
            + later,
        )
        self.write(json.dumps(uptime_report()))
        line = self.lines_for(UPTIME_FACT, self.report)[0]
        self.assertIn("result=sites_example-site=100.0000 test_test=75.0000", line)

    def test_a_seeded_gap_of_known_length_drops_the_printed_figure(self) -> None:
        # A control: 100 probes with a 10-probe outage print 90.0000; the same 100 with the outage
        # removed print 100.0000. The report and the samples are built from the same lines.
        generated = calendar.timegm(time.strptime(GENERATED, "%Y-%m-%dT%H:%M:%SZ"))
        for passed_flags, expected in (
            ([0 if n <= 10 else 1 for n in range(1, 101)], "90.0000"),
            ([1 for n in range(1, 101)], "100.0000"),
        ):
            with self.subTest(expected=expected):
                lines = [f"{generated - 60 * n}\t{flag}" for n, flag in enumerate(passed_flags, 1)]
                self.write_samples(uptime_report(), test_test=lines)
                report = uptime_report()
                report["endpoints"][0].update(  # type: ignore[index]
                    samples=100,
                    successes=sum(passed_flags),
                    uptime_percent=sum(passed_flags),
                )
                self.write(json.dumps(report))
                self.assertIn(f"test_test={expected}", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_400_digit_integer_figure_gives_not_report_and_the_other_facts_stand(self) -> None:
        report = uptime_report()
        report["endpoints"][0]["uptime_percent"] = 10**399  # type: ignore[index]
        self.write(json.dumps(report))
        lines = self.lines_for(UPTIME_FACT, self.report)
        self.assertEqual(
            "look issue=2103 name=ops1-uptime-90d kind=uptime_90d result=not-report", lines[0]
        )
        self.assertEqual("look-summary declared=1 here=1 refused=0 file=ok", lines[1])

    def test_more_than_64_endpoints_gives_not_report_and_64_is_printed(self) -> None:
        one = uptime_report()["endpoints"][0]  # type: ignore[index]
        at_cap = [{**one, "endpoint_key": f"k{number:02d}"} for number in range(64)]
        self.write(json.dumps(uptime_report(endpoints=at_cap)))
        self.assertNotIn("result=not-report", self.lines_for(UPTIME_FACT, self.report)[0])
        over = [*at_cap, {**one, "endpoint_key": "k64"}]
        self.write(json.dumps(uptime_report(endpoints=over)))
        self.assertIn("result=not-report", self.lines_for(UPTIME_FACT, self.report)[0])

    def test_a_negative_zero_figure_prints_as_zero(self) -> None:
        report = uptime_report()
        report["endpoints"][0].update(  # type: ignore[index]
            successes=0, uptime_percent=-0.0
        )
        self.write(json.dumps(report))
        self.write_samples(report)
        line = self.lines_for(UPTIME_FACT, self.report)[0]
        self.assertIn(f"result=sites_example-site=100.0000 test_test=0.0000 {GENERATED}", line)
        self.assertNotIn("-0", line)


COVERAGE_FACT = {**UPTIME_FACT, "name": "ops1-uptime-coverage", "kind": "uptime_coverage"}
FULL_WINDOW = 129_600  # 90 days at one probe a minute


class UptimeCoverageTests(UptimeFixtures):
    """The samples the look counted over the samples a full window holds, per endpoint."""

    def test_coverage_prints_counted_over_expected_and_the_time(self) -> None:
        self.write(json.dumps(uptime_report()))
        line = self.lines_for(COVERAGE_FACT, self.report)[0]
        self.assertEqual(
            "look issue=2103 name=ops1-uptime-coverage kind=uptime_coverage "
            f"result=sites_example-site=9/{FULL_WINDOW} test_test=4/{FULL_WINDOW} {GENERATED}",
            line,
        )

    def test_a_seeded_gap_prints_reduced_coverage(self) -> None:
        # A control: one endpoint with a 600-probe gap (10 hours) inside its 90-day window. The
        # report and the look's count agree on 129000 samples, so the look prints 129000 of 129600.
        generated = calendar.timegm(time.strptime(GENERATED, "%Y-%m-%dT%H:%M:%SZ"))
        lines = [f"{generated - 60 * n}\t1" for n in range(FULL_WINDOW) if not 1000 <= n < 1600]
        report = uptime_report()
        report["endpoints"][0].update(  # type: ignore[index]
            samples=len(lines), successes=len(lines), uptime_percent=100.0
        )
        self.write_samples(report, test_test=lines)
        self.write(json.dumps(report))
        line = self.lines_for(COVERAGE_FACT, self.report)[0]
        self.assertIn(f"test_test={len(lines)}/{FULL_WINDOW}", line)
        self.assertNotIn(f"test_test={FULL_WINDOW}/{FULL_WINDOW}", line)

    def test_no_gap_prints_full_coverage(self) -> None:
        generated = calendar.timegm(time.strptime(GENERATED, "%Y-%m-%dT%H:%M:%SZ"))
        lines = [f"{generated - 60 * n}\t1" for n in range(FULL_WINDOW)]
        report = uptime_report()
        report["endpoints"][0].update(  # type: ignore[index]
            samples=FULL_WINDOW, successes=FULL_WINDOW, uptime_percent=100.0
        )
        self.write_samples(report, test_test=lines)
        self.write(json.dumps(report))
        line = self.lines_for(COVERAGE_FACT, self.report)[0]
        self.assertIn(f"test_test={FULL_WINDOW}/{FULL_WINDOW}", line)

    def test_a_report_expected_count_other_than_a_full_window_is_a_mismatch(self) -> None:
        one = uptime_report()["endpoints"][0]  # type: ignore[index]
        self.write(json.dumps(uptime_report(endpoints=[{**one, "expected_samples": 60}])))
        self.assertIn("result=count-mismatch", self.lines_for(COVERAGE_FACT, self.report)[0])


MAIL_DKIM_PATH = "/etc/branchleft/mail-sending/sites-dkim.pub"
MAIL_PLAY = "ansible/playbooks/mx1.yml"
MAIL_DKIM_FACT = {
    "issue": 6003,
    "name": "mx1-sites-dkim",
    "playbook": MAIL_PLAY,
    "kind": "ssh_public_key",
    "path": MAIL_DKIM_PATH,
}


class MailDkimKeyTests(unittest.TestCase):
    """The mail host's DKIM public key: its exact path, the key line printed, private keys never."""

    def setUp(self) -> None:
        """Make a directory and the stand-in systemctl, as the other key tests do."""
        self.root = Path(tempfile.mkdtemp(prefix="look-mail-dkim")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.roots = (f"{self.root}/",)

    def looker(self) -> trigger.Looker:
        """Return a looker with the stand-in systemctl; no unit is asked in these tests."""
        tools = trigger.Tools(systemctl=fake_systemctl(self.bin, "active"))
        return trigger.Looker(tools, threading.Event(), self.roots, 60.0)

    def test_the_mail_dkim_path_is_accepted_and_its_siblings_are_not(self) -> None:
        self.assertEqual([], refusals_of(declaration(MAIL_DKIM_FACT)))
        hostile = [
            "/etc/branchleft/mail-sending/sites-dkim",
            "/etc/branchleft/mail-sending/sites-dkim.pem",
            "/etc/branchleft/mail-sending/sites-dkim.pub.bak",
            "/etc/branchleft/mail-sending/../sites-dkim.pub",
            "/etc/branchleft/mail-sending/*",
            "/etc/branchleft/mail-sending/",
        ]
        for path in hostile:
            with self.subTest(path=path):
                self.assertEqual(
                    ["path-not-allowed"],
                    refusals_of(declaration(with_fact(MAIL_DKIM_FACT, path=path))),
                )

    def test_an_ssh_rsa_key_prints_its_type_and_key_only(self) -> None:
        key = self.root / "sites-dkim"
        subprocess.run(  # noqa: S603 - a fixed ssh-keygen path and fixed arguments
            [str(SSH_KEYGEN), "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(key)],
            check=True,
        )
        public = Path(f"{key}.pub").read_text(encoding="ascii")
        fields = public.split()
        self.assertEqual("ssh-rsa", fields[0])
        with mock.patch.object(
            trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(key) + ".pub"})
        ):
            fact = with_fact(MAIL_DKIM_FACT, path=str(key) + ".pub")
            parsed = trigger.parse_look(declaration(fact), self.roots)
            lines = self.looker().lines(parsed, MAIL_PLAY)
        self.assertEqual(
            f"look issue=6003 name=mx1-sites-dkim kind=ssh_public_key result=ssh-rsa {fields[1]}",
            lines[0],
        )
        self.assertNotIn(fields[2], "".join(lines))

    def test_a_private_key_at_the_mail_path_prints_a_word_and_no_key_byte(self) -> None:
        pem = self.root / "private.pem"
        subprocess.run(  # noqa: S603 - a fixed openssl command with fixed arguments
            ["openssl", "genrsa", "-out", str(pem), "2048"],  # noqa: S607 - a test host's openssl
            check=True,
            capture_output=True,
        )
        openssh = self.root / "private-openssh"
        subprocess.run(  # noqa: S603 - a fixed ssh-keygen path and fixed arguments
            [str(SSH_KEYGEN), "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(openssh)],
            check=True,
        )
        for label, source in (("pem", pem), ("openssh", openssh)):
            with self.subTest(case=label):
                body = source.read_bytes()
                target = self.root / f"sites-dkim-{label}.pub"
                target.write_bytes(body)
                with mock.patch.object(
                    trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(target)})
                ):
                    fact = with_fact(MAIL_DKIM_FACT, path=str(target))
                    parsed = trigger.parse_look(declaration(fact), self.roots)
                    lines = self.looker().lines(parsed, MAIL_PLAY)
                self.assertEqual(
                    "look issue=6003 name=mx1-sites-dkim kind=ssh_public_key result=not-ssh-key",
                    lines[0],
                )
                body_lines = [ln for ln in body.decode("ascii").splitlines() if len(ln) > 20]
                for body_line in body_lines:
                    self.assertNotIn(body_line, "".join(lines))

    def test_an_absent_mail_key_prints_absent(self) -> None:
        missing = self.root / "sites-dkim.pub"
        with mock.patch.object(trigger, "LOOK_SSH_PUBLIC_KEY_PATHS", frozenset({str(missing)})):
            fact = with_fact(MAIL_DKIM_FACT, path=str(missing))
            parsed = trigger.parse_look(declaration(fact), self.roots)
            lines = self.looker().lines(parsed, MAIL_PLAY)
        self.assertEqual(
            "look issue=6003 name=mx1-sites-dkim kind=ssh_public_key result=absent", lines[0]
        )


if __name__ == "__main__":
    unittest.main()

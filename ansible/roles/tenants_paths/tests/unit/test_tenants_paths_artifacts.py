"""Tests of the tenants_paths role's artifacts and of its tasks' shape.

The templates and the unit are rendered or read as they ship, with jinja2 in strict mode. The table
is the shipped row and a second row for micros1 with a made-up key, and each test runs on both. The
structural tests read the task files and hold the rules the container scenario cannot read: a row's
key is never made, moved or re-moded by this role when it names its own key file, the switch is the
only thing that starts an instance, and the table's uniqueness is asserted. The keys are made up and
have no private half. The jump account's name is made up here, as the README says it must be.
"""

from __future__ import annotations

import base64
import hashlib
import re
import unittest
from pathlib import Path
from typing import cast

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks"
TEMPLATES = ROLE / "templates"
UNIT = ROLE / "files" / "branchleft-tenants-path@.service"

NOLOGIN = "/usr/sbin/nologin"
HOP_SOURCE = "10.20.1.210"
JUMP_USER = "example-jump"
OWN_KEY_FILE = "/etc/branchleft/provisioning-controller/ssh/id_ed25519"
AUTHORIZED_KEYS_FILE = "/etc/ssh/branchleft-tenants-path/authorized_keys"
NON_MODULE_KEYS = frozenset(
    {
        "name",
        "when",
        "loop",
        "loop_control",
        "vars",
        "register",
        "no_log",
        "diff",
        "become",
        "check_mode",
        "changed_when",
        "failed_when",
        "tags",
        "ignore_errors",
        "block",
        "rescue",
        "always",
    }
)
WRITE_MODULES = frozenset(
    {
        "ansible.builtin.file",
        "ansible.builtin.copy",
        "ansible.builtin.template",
        "community.crypto.openssh_keypair",
    }
)
FORWARD_FLAGS = frozenset({"-L", "-R", "-D", "-W", "-J", "-g"})


def made_up_key(label: str) -> str:
    """A public key made up for a test: the key type and 32 digest bytes, with no private half."""
    blob = b"".join(
        len(part).to_bytes(4, "big") + part
        for part in (b"ssh-ed25519", hashlib.sha256(label.encode("ascii")).digest())
    )
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


def shipped_row() -> dict[str, object]:
    """The tenants-db row, read from the role's own table.

    Raises:
        ValueError: the table does not hold exactly one row of that name.
        TypeError: the table is not a list of mappings.
    """
    document = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    rows = document["tenants_paths_targets"]
    if not (isinstance(rows, list) and all(isinstance(row, dict) for row in rows)):
        raise TypeError("table-not-mappings")
    named = [row for row in rows if row["name"] == "tenants-db"]
    if len(named) != 1:
        raise ValueError("not-one-tenants-db-row")
    return dict(named[0])


def second_row() -> dict[str, object]:
    """The micros1 row the owner's later change adds, with a made-up key. It is test data only."""
    return {
        "name": "tenants-micros",
        "far_host": "micros1",
        "address": "10.20.1.202",
        "port": 8444,
        "listen": "127.0.3.202",
        "host_key_var": "provisioning_controller_host_micros1_host_key",
        "public_key": made_up_key("micros"),
        "private_key_file": OWN_KEY_FILE,
    }


def two_rows() -> list[dict[str, object]]:
    first = shipped_row()
    first["public_key"] = made_up_key("dbt1")
    return [first, second_row()]


def environment() -> jinja2.Environment:
    return jinja2.Environment(  # noqa: S701 - plain text, not HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )


def render(template: str, context: dict[str, object]) -> str:
    return (
        environment()
        .from_string((TEMPLATES / template).read_text(encoding="utf-8"))
        .render(context)
    )


def far_rows(rows: list[dict[str, object]], host: str) -> list[dict[str, object]]:
    return [row for row in rows if row["far_host"] == host and row["public_key"]]


def key_line(rows: list[dict[str, object]], host: str) -> str:
    return render(
        "authorized_keys.j2",
        {
            "tenants_paths_far_rows": far_rows(rows, host),
            "tenants_paths_hop_source": HOP_SOURCE,
            "tenants_paths_nologin": NOLOGIN,
        },
    )


def drop_in(rows: list[dict[str, object]], host: str) -> str:
    return render(
        "sshd-drop-in.conf.j2",
        {
            "tenants_paths_user": "tenantspath",
            "tenants_paths_authorized_keys_file": AUTHORIZED_KEYS_FILE,
            "tenants_paths_far_rows": far_rows(rows, host),
            "tenants_paths_nologin": NOLOGIN,
        },
    )


def ssh_config(row: dict[str, object]) -> str:
    name = str(row["name"])
    return render(
        "ssh_config.j2",
        {
            "row_address": row["address"],
            "row_port": row["port"],
            "row_listen": row["listen"],
            "jump_address": "94.130.108.53",
            "jump_user": JUMP_USER,
            "target_user": "tenantspath",
            "identity_file": f"/run/credentials/branchleft-tenants-path@{name}.service/ssh-key",
            "known_hosts_file": f"/etc/branchleft/tenants-paths/{name}.known_hosts",
        },
    )


def key_line_findings(line: str, rows: list[dict[str, object]], host: str) -> list[str]:
    """The findings on one far host's key lines. An empty list means every rule holds."""
    findings: list[str] = []
    lines = [text for text in line.splitlines() if text and not text.startswith("#")]
    if len(lines) != len(far_rows(rows, host)):
        findings.append("the key lines are not one per row")
    for text in lines:
        options = text.split(" ")[0]
        permits = [option for option in options.split(",") if option.startswith("permitopen=")]
        if len(permits) != 1:
            findings.append(f"a key line has {len(permits)} permitopen options, not one")
        if f'from="{HOP_SOURCE}"' not in options.split(","):
            findings.append("a key line lacks from= the hop's address")
        if f'command="{NOLOGIN}"' not in options.split(","):
            findings.append("a key line lacks command= nologin")
        if "restrict" not in options.split(","):
            findings.append("a key line lacks restrict")
    return findings


def ssh_stanzas(text: str) -> dict[str, list[str]]:
    stanzas: dict[str, list[str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        if raw.startswith("#") or not raw.strip():
            continue
        if raw.startswith("Host "):
            current = raw.split()[1]
            stanzas[current] = []
        elif current is not None:
            stanzas[current].append(raw.strip())
    return stanzas


def task_files() -> list[Path]:
    return sorted(TASKS.glob("*.yml"))


def load_tasks(path: Path) -> list[dict[str, object]]:
    """The tasks of a file, including those inside any block, rescue or always section.

    Raises:
        TypeError: the file is not a list.
    """
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, list):
        raise TypeError(f"not-list:{path}")
    return _nested(document)


def _nested(items: list[object]) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for item in items:
        if isinstance(item, dict):
            found.append(item)
            for section in ("block", "rescue", "always"):
                if isinstance(item.get(section), list):
                    found.extend(_nested(item[section]))
    return found


def module_of(task: dict[str, object]) -> str:
    keys = [key for key in task if key not in NON_MODULE_KEYS]
    return str(keys[0]) if keys else ""


class RenderedArtifacts(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = two_rows()

    def test_the_config_has_two_stanzas_and_one_forward_for_the_row(self) -> None:
        stanzas = ssh_stanzas(ssh_config(self.rows[0]))
        self.assertEqual(["tenants-jump", "tenants-target"], list(stanzas))
        forwards = [
            line for lines in stanzas.values() for line in lines if line.startswith("LocalForward ")
        ]
        self.assertEqual(["LocalForward 127.0.3.200:3306 10.20.1.200:3306"], forwards)
        self.assertIn("ProxyJump tenants-jump", stanzas["tenants-target"])
        self.assertIn("ControlPath none", stanzas["tenants-target"])
        self.assertIn("ExitOnForwardFailure yes", stanzas["tenants-target"])

    def test_only_the_jump_hop_is_silent(self) -> None:
        stanzas = ssh_stanzas(ssh_config(self.rows[0]))
        self.assertIn("LogLevel QUIET", stanzas["tenants-jump"])
        self.assertEqual([], [x for x in stanzas["tenants-target"] if x.startswith("LogLevel")])

    def test_the_second_row_forwards_only_its_own_port(self) -> None:
        text = ssh_config(self.rows[1])
        self.assertIn("LocalForward 127.0.3.202:8444 10.20.1.202:8444", text)
        self.assertEqual(1, text.count("LocalForward "))

    def test_the_jump_account_name_is_only_in_the_config_file(self) -> None:
        self.assertIn(JUMP_USER, ssh_config(self.rows[0]))
        self.assertNotIn(JUMP_USER, UNIT.read_text(encoding="utf-8"))

    def test_each_far_key_line_opens_its_own_port_only(self) -> None:
        dbt1 = key_line(self.rows, "dbt1")
        micros1 = key_line(self.rows, "micros1")
        self.assertEqual([], key_line_findings(dbt1, self.rows, "dbt1"))
        self.assertEqual([], key_line_findings(micros1, self.rows, "micros1"))
        self.assertIn('permitopen="10.20.1.200:3306"', dbt1)
        self.assertNotIn("10.20.1.202", dbt1)
        self.assertIn('permitopen="10.20.1.202:8444"', micros1)
        self.assertNotIn("10.20.1.200", micros1)

    def test_the_drop_in_permits_only_its_hosts_rows(self) -> None:
        self.assertIn("PermitOpen 10.20.1.200:3306\n", drop_in(self.rows, "dbt1"))
        self.assertIn("PermitOpen 10.20.1.202:8444\n", drop_in(self.rows, "micros1"))
        self.assertIn("ForceCommand /usr/sbin/nologin", drop_in(self.rows, "micros1"))

    def test_the_unit_names_no_credential_of_its_own(self) -> None:
        self.assertNotIn("LoadCredential", UNIT.read_text(encoding="utf-8"))

    def test_the_unit_runs_the_one_command(self) -> None:
        text = UNIT.read_text(encoding="utf-8")
        exec_line = [line for line in text.splitlines() if line.startswith("ExecStart=")]
        self.assertEqual(
            [
                "ExecStart=/usr/bin/ssh -F /etc/branchleft/tenants-paths/%i.ssh_config "
                "-N -T tenants-target"
            ],
            exec_line,
        )
        flags = {word for word in exec_line[0].split() if word.startswith("-")}
        self.assertFalse(flags & FORWARD_FLAGS)
        self.assertIn("CapabilityBoundingSet=", text)
        self.assertIn("NoNewPrivileges=yes", text)


class KeyLineFindings(unittest.TestCase):
    """Each broken key line is refused by its own finding: the sabotage cases."""

    def setUp(self) -> None:
        self.rows = two_rows()
        self.good = key_line(self.rows, "dbt1")

    def test_the_real_line_has_no_finding(self) -> None:
        self.assertEqual([], key_line_findings(self.good, self.rows, "dbt1"))

    def test_a_second_permitopen_on_a_key_line_is_refused(self) -> None:
        broken = self.good.replace(",command=", ',permitopen="10.20.1.200:22",command=')
        self.assertTrue(
            any("permitopen" in finding for finding in key_line_findings(broken, self.rows, "dbt1"))
        )

    def test_a_key_line_without_from_is_refused(self) -> None:
        broken = self.good.replace(f',from="{HOP_SOURCE}"', "")
        self.assertIn(
            "a key line lacks from= the hop's address", key_line_findings(broken, self.rows, "dbt1")
        )


class TaskShape(unittest.TestCase):
    """The rules the tasks must keep, read from the task files."""

    def all_tasks(self) -> list[dict[str, object]]:
        return [task for path in task_files() for task in load_tasks(path)]

    def test_no_task_writes_or_touches_a_row_key_it_was_not_asked_to_make(self) -> None:
        for task in self.all_tasks():
            module = module_of(task)
            if module not in WRITE_MODULES:
                continue
            args = task[module]
            text = repr(args.get("path", "") if isinstance(args, dict) else "") + repr(
                args.get("dest", "") if isinstance(args, dict) else ""
            )
            self.assertNotIn(
                "private_key_file",
                text,
                f"{task.get('name')} writes a path made from private_key_file",
            )

    def test_no_task_makes_a_key(self) -> None:
        for task in self.all_tasks():
            self.assertNotEqual(
                "community.crypto.openssh_keypair",
                module_of(task),
                f"{task.get('name')} makes a key",
            )

    def test_the_instance_starts_only_for_a_row_named_in_the_switch(self) -> None:
        tasks = load_tasks(TASKS / "_ops1_row.yml")
        starts = [
            task
            for task in tasks
            if module_of(task) == "ansible.builtin.systemd_service"
            and "enabled" in cast(dict[str, object], task[module_of(task)])
        ]
        self.assertEqual(1, len(starts))
        self.assertIn("tenants_paths_enabled", str(starts[0]["when"]))

    def test_the_table_refuses_two_rows_that_share_a_listen_address(self) -> None:
        text = (TASKS / "_validate.yml").read_text(encoding="utf-8")
        self.assertIn("map(attribute='listen') | list | unique", text)

    def test_the_table_refuses_two_rows_that_share_a_private_key_file(self) -> None:
        text = (TASKS / "_validate.yml").read_text(encoding="utf-8")
        self.assertIn("map(attribute='private_key_file') | list | unique", text)

    def test_no_task_reads_a_key_file(self) -> None:
        for task in self.all_tasks():
            if module_of(task) == "ansible.builtin.slurp":
                self.assertNotIn(
                    "private_key",
                    repr(task["ansible.builtin.slurp"]),
                    f"{task.get('name')} reads a key file",
                )

    def test_no_debug_task_prints_a_key_variable(self) -> None:
        for task in self.all_tasks():
            if module_of(task) == "ansible.builtin.debug":
                message = str(task["ansible.builtin.debug"])
                self.assertEqual(
                    [],
                    re.findall(r"\{\{[^}]*key[^}]*\}\}", message),
                    f"{task.get('name')} prints a key",
                )


class TheRowDropIn(unittest.TestCase):
    """The row's drop-in names its key and nothing else: the unit names no credential of its own."""

    def test_the_only_credential_line_is_the_rows_key(self) -> None:
        text = (TASKS / "_ops1_row.yml").read_text(encoding="utf-8")
        written = [line.strip() for line in text.splitlines() if not line.startswith("#")]
        lines = [line for line in written if "LoadCredential" in line]
        self.assertEqual(["LoadCredential=ssh-key:{{ tenants_paths_row.private_key_file }}"], lines)


class DropInDirectives(unittest.TestCase):
    """The sshd drop-in holds each directive of the role's read-back table, with the same value."""

    def test_each_table_entry_is_written_in_the_drop_in(self) -> None:
        variables: dict[str, object] = {
            "tenants_paths_user": "tenantspath",
            "tenants_paths_authorized_keys_file": AUTHORIZED_KEYS_FILE,
            "tenants_paths_far_rows": two_rows(),
            "tenants_paths_nologin": NOLOGIN,
        }
        text = render("sshd-drop-in.conf.j2", variables)
        written = {
            keyword.lower(): value.strip()
            for keyword, _, value in (
                line.strip().partition(" ") for line in text.splitlines() if line.startswith("    ")
            )
        }
        table = {
            "authenticationmethods": "publickey",
            "authorizedkeysfile": "/etc/ssh/branchleft-tenants-path/authorized_keys",
            "allowtcpforwarding": "local",
            "permitlisten": "none",
            "gatewayports": "no",
            "allowagentforwarding": "no",
            "allowstreamlocalforwarding": "no",
            "x11forwarding": "no",
            "permittty": "no",
            "permittunnel": "no",
            "permituserrc": "no",
            "forcecommand": NOLOGIN,
        }
        for keyword, value in table.items():
            self.assertEqual(value, written.get(keyword), keyword)


class TheUnitPin(unittest.TestCase):
    def test_the_unit_matches_its_pin(self) -> None:
        pin = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))[
            "tenants_paths_unit_sha256"
        ]
        self.assertEqual(pin, hashlib.sha256(UNIT.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()

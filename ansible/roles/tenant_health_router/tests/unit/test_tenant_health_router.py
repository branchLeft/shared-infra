"""Pins for the tenant_health_router role: off by default, the vendored bytes match the pin, the
unit runs as an account the role creates, and no task reads vars from a file."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import tempfile
import types
import unittest
from pathlib import Path
from types import ModuleType

import yaml

try:
    from ansible.parsing.dataloader import DataLoader
    from ansible.template import Templar, trust_as_template

    HAVE_ANSIBLE = True
except ImportError:  # the Ansible-free test environment: the string checks below still run
    HAVE_ANSIBLE = False

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "ghost-platform" / "demo-host" / "provision" / "health_router.py"
APPT1 = ROLE.parents[1] / "playbooks" / "appt1.yml"
SCENARIO_PLAY = ROLE / "molecule" / "refuse" / "_role_play.yml"
# The five reason words the role sets (tasks/_install.yml), one refusal task each.
REASONS = (
    "no account for its user",
    "address in use",
    "address not available",
    "bad setting",
    "reason not named by the journal",
)
# Limits of a printed task name, held as constants. Sources:
# github-workflows .github/actions/ssh-check-hosts/host_output_scan.py: NAME_LIMIT = 120 (a name is cut
# to it), and UNSAFE_NAME = [^A-Za-z0-9 _./:;,()=-] (any other character is replaced by "?").
# host_task_tail.py: HEADER = ^TASK \[(?P<name>.+)\] \*{3,}\s*$ (the name sits between the brackets).
NAME_LIMIT = 120
ALLOWED_NAME = r"^[A-Za-z0-9 _./:;,()=-]+$"
# Ansible prints a task of a role given by path as "TASK [PATH : NAME]", with the path as the play gives it
# (appt1 gives ../roles/tenant_health_router; the proof run printed exactly that prefix).
ROLE_PREFIX = "../roles/tenant_health_router : "
REFUSE_TASKS = ROLE / "tasks" / "_refuse.yml"
INSTALL = ROLE / "tasks" / "_install.yml"
ENTRY_PROGRAM = ROLE.parent / "tenant_entry" / "files" / "branchleft_tenant_entry.py"
# Slugs the entry program accepts and refuses; the role's marker pattern must agree with it on each.
SAMPLE_SLUGS = (
    "a",
    "a1",
    "a--b",
    "example-tenant",
    "ghost-tenant-one",
    "x" * 26,
    "x" * 27,
    "A",
    "-x",
    "x-",
    "tenant_one",
    "9lives",
)


def load_mapping(path: Path) -> dict[str, object]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(path)
    return data


def load_entry_program() -> ModuleType:
    """The entry program, loaded from the repository's own file (standard-library imports only).

    Raises:
        ImportError: when the file cannot be loaded as a module.
    """
    spec = importlib.util.spec_from_file_location("branchleft_tenant_entry_contract", ENTRY_PROGRAM)
    if spec is None or spec.loader is None:
        raise ImportError(str(ENTRY_PROGRAM))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def module_constant(path: Path, name: str) -> object:
    """A module-level constant read from the source, so the file is never imported for it.

    Raises:
        KeyError: when the file assigns no such constant.
    """
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise KeyError(name)


class TenantHealthRouterPins(unittest.TestCase):
    def test_the_switch_is_off_by_default(self) -> None:
        defaults = load_mapping(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults["tenant_health_router_enabled"], False)

    def test_the_vendored_program_is_the_pinned_bytes(self) -> None:
        defaults = load_mapping(ROLE / "defaults" / "main.yml")
        digest = hashlib.sha256(PROGRAM.read_bytes()).hexdigest()
        self.assertEqual(defaults["tenant_health_router_program_sha256"], digest)

    def test_the_unit_runs_as_an_account_the_role_creates(self) -> None:
        """No host has an account for a tenant's uid, and systemd refuses a unit whose user has none."""
        unit_path = ROLE / "templates" / "branchleft-tenant-health@.service.j2"
        unit = unit_path.read_text(encoding="utf-8")
        self.assertIn("\nUser={{ tenant_health_router_user }}\n", unit)
        self.assertNotIn("User=%i", unit)
        self.assertNotIn("Group=%i", unit)
        tasks = yaml.safe_load((ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8"))
        users = [task["ansible.builtin.user"] for task in tasks if "ansible.builtin.user" in task]
        self.assertEqual([user["name"] for user in users], ["{{ tenant_health_router_user }}"])
        self.assertIs(users[0]["system"], True)

    def test_no_fixture_makes_an_account_for_a_tenants_uid(self) -> None:
        """The fixtures once made these accounts, so the test passed where appt1 failed."""
        for play in sorted((ROLE / "molecule").rglob("*.yml")):
            text = play.read_text(encoding="utf-8")
            for module in ("ansible.builtin.user:", "ansible.builtin.group:"):
                self.assertNotIn(module, text, play.name)

    def test_no_task_reads_vars_from_a_file(self) -> None:
        for name in ("main.yml", "_install.yml"):
            text = (ROLE / "tasks" / name).read_text(encoding="utf-8")
            self.assertNotIn("include_vars", text, name)

    # Each refusal is one assert task in _install.yml, found by its rule tag in fail_msg.
    # Removing the task turns its test red: the lookup finds no task with that rule.
    def _refusal(self, rule: str) -> dict[str, object]:
        tasks = yaml.safe_load((ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8"))
        found = [
            task["ansible.builtin.assert"]
            for task in tasks
            if isinstance(task, dict)
            and isinstance(task.get("ansible.builtin.assert"), dict)
            and f"(rule: {rule})" in str(task["ansible.builtin.assert"].get("fail_msg", ""))
        ]
        self.assertEqual(
            len(found), 1, f"expected exactly one refusal with rule {rule!r} in _install.yml"
        )
        return found[0]

    def test_refuses_a_bind_address_that_is_not_private(self) -> None:
        refusal = self._refusal("bind-address")
        self.assertIn("is match(tenant_health_router_private_pattern)", str(refusal["that"]))

    def test_refuses_a_claim_that_is_not_a_tenant_uid_and_port_block(self) -> None:
        refusal = self._refusal("claim-shape")
        checks = " ".join(str(item) for item in refusal["that"])
        for bound in (
            "item.uid >= 30000",
            "item.uid <= 30999",
            "item.port >= 40000",
            "item.port <= 65531",
        ):
            self.assertIn(bound, checks)

    def test_refuses_a_vendored_program_that_is_not_the_pinned_bytes(self) -> None:
        refusal = self._refusal("pin")
        self.assertIn("sha256", " ".join(str(item) for item in refusal["that"]))

    # A router is started only when it is not active, and the start is never the reported change.
    def _start_task(self) -> dict[str, object]:
        tasks = yaml.safe_load((ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8"))
        found = [
            task
            for task in tasks
            if isinstance(task, dict) and "ansible.builtin.systemd_service" in task
        ]
        starts = [task for task in found if "state" in task["ansible.builtin.systemd_service"]]
        self.assertEqual(len(starts), 1, "expected exactly one start task in _install.yml")
        return starts[0]

    def test_a_router_is_started_only_when_it_is_not_active(self) -> None:
        start = self._start_task()
        self.assertIn("ActiveState=active", str(start["when"]))
        self.assertIs(start["changed_when"], False)
        self.assertIs(start["failed_when"], False)

    # The refusal is the role's last include (tasks/_refuse.yml): one fail task per reason word, and the
    # flush of handlers that runs before them only when a refusal is about to be raised.
    def _refusal_tasks(self) -> list[dict[str, object]]:
        tasks = yaml.safe_load(REFUSE_TASKS.read_text(encoding="utf-8"))
        return [
            task
            for task in tasks
            if isinstance(task, dict) and isinstance(task.get("ansible.builtin.fail"), dict)
        ]

    def test_no_other_role_has_a_handler_of_the_same_name(self) -> None:
        """Ansible keeps the last handler loaded under a name, so a later role's would run in this one's place
        and out of order: on appt1 the routers would restart before systemd reads their new unit file."""
        own = [handler["name"] for handler in self._handlers(ROLE)]
        self.assertEqual(own, ["Reload systemd for the tenant health routers", "Restart the tenant health routers"])
        others = {
            handler.get("name")
            for role in sorted(ROLE.parent.iterdir())
            if role != ROLE and (role / "handlers" / "main.yml").is_file()
            for handler in self._handlers(role)
        }
        self.assertIn("Restart node_exporter", others)
        self.assertEqual(others & set(own), set())

    def _handlers(self, role: Path) -> list[dict[str, object]]:
        return yaml.safe_load((role / "handlers" / "main.yml").read_text(encoding="utf-8")) or []

    def test_every_notified_name_is_a_handler_of_the_role(self) -> None:
        """The unit file's notice names both, so a changed unit is read and then run."""
        own = {handler["name"] for handler in self._handlers(ROLE)}
        notified: dict[str, set[str]] = {}
        for file in sorted((ROLE / "tasks").glob("*.yml")):
            for task in yaml.safe_load(file.read_text(encoding="utf-8")):
                names = task.get("notify", [])
                notified[task["name"]] = {names} if isinstance(names, str) else set(names)
        self.assertEqual(set().union(*notified.values()), own)
        self.assertEqual(notified["Write the router unit template"], own)

    def test_the_role_has_no_refusal_handler(self) -> None:
        handlers = yaml.safe_load((ROLE / "handlers" / "main.yml").read_text(encoding="utf-8"))
        for handler in handlers:
            self.assertNotIn("ansible.builtin.fail", handler, handler.get("name"))

    def test_the_playbook_has_no_post_tasks(self) -> None:
        play = yaml.safe_load(APPT1.read_text(encoding="utf-8"))[0]
        self.assertNotIn("post_tasks", play)

    def test_the_refusal_is_the_last_include_of_the_role(self) -> None:
        main = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(main[-1]["ansible.builtin.include_tasks"], "_refuse.yml")

    def test_the_flush_runs_only_when_a_refusal_is_about_to_be_raised(self) -> None:
        tasks = yaml.safe_load(REFUSE_TASKS.read_text(encoding="utf-8"))
        flush = tasks[0]
        self.assertEqual(flush["ansible.builtin.meta"], "flush_handlers")
        self.assertEqual(str(flush["when"]), "tenant_health_router_dead | default([]) | length > 0")

    def test_each_reason_word_has_exactly_one_refusal_task_in_the_role(self) -> None:
        names = [str(task["name"]) for task in self._refusal_tasks()]
        self.assertEqual(len(names), len(REASONS))
        for reason in REASONS:
            matching = [name for name in names if name.endswith(", " + reason)]
            self.assertEqual(len(matching), 1, reason)

    def test_each_refusal_name_survives_the_header_limits_and_is_static(self) -> None:
        for task in self._refusal_tasks():
            name = str(task["name"])
            printed = ROLE_PREFIX + name
            self.assertLessEqual(len(printed), NAME_LIMIT, printed)
            self.assertRegex(name, ALLOWED_NAME, name)
            self.assertNotIn("{", name, name)
            self.assertNotIn("]", name, name)
            self.assertTrue(name.startswith("Refuse: a tenant health router will not stay up, "), name)

    def test_each_refusal_task_is_gated_on_the_one_reason_word(self) -> None:
        for task in self._refusal_tasks():
            word = str(task["name"]).rsplit(", ", 1)[1]
            self.assertEqual(
                str(task["when"]),
                f"tenant_health_router_refusal_reason | default('') == '{word}'",
            )

    def test_the_scenario_play_has_no_refusal_of_its_own(self) -> None:
        play = yaml.safe_load(SCENARIO_PLAY.read_text(encoding="utf-8"))[0]
        self.assertNotIn("post_tasks", play)
        self.assertEqual(self._refusal_tasks_in(SCENARIO_PLAY), [])

    def _refusal_tasks_in(self, path: Path) -> list[object]:
        return [t for t in yaml.safe_load(path.read_text(encoding="utf-8"))[0]["tasks"] if "ansible.builtin.fail" in t]

    def test_the_refusal_reason_words_are_the_ones_the_role_sets(self) -> None:
        install = (ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8")
        for reason in REASONS:
            if reason == "reason not named by the journal":
                self.assertIn("'reason not named by the journal'", install)
            else:
                self.assertIn(f"'{reason}' if", install, reason)

    def _reason_expression(self) -> str:
        tasks = yaml.safe_load((ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8"))
        for task in tasks:
            if isinstance(task, dict) and task.get("name") == "Hold the one reason word the refusal names":
                return str(task["ansible.builtin.set_fact"]["tenant_health_router_refusal_reason"]).strip()
        self.fail("no task holds the one reason word")

    # A regular expression with a capture group is not used: its replacement is read by Ansible's own filter,
    # which the string checks cannot see. This fails on the old form (regex_search) with or without Ansible.
    def test_the_reason_word_is_chosen_without_a_regular_expression(self) -> None:
        self.assertNotIn("regex_search", self._reason_expression())
        self.assertNotIn("regex_findall", self._reason_expression())

    # The same expression evaluated by Ansible's templating, where Ansible is installed (the repository's
    # virtual environment has it). Each case gives a string: one of the five reason words.
    @unittest.skipUnless(HAVE_ANSIBLE, "ansible-core is not installed in this environment")
    def test_the_reason_word_evaluates_under_ansible_to_one_of_the_five_words(self) -> None:
        expression = self._reason_expression()
        cases = (
            ("bind: Address already in use", "ActiveState=failed", "address in use"),
            ("bind: Cannot assign requested address", "ActiveState=failed", "address not available"),
            ("unrecognized arguments", "ExecMainStatus=2", "bad setting"),
            ("Traceback (most recent call last):", "ExecMainStatus=1", "reason not named by the journal"),
            ("", "ExecMainStatus=2", "reason not named by the journal"),
            # systemd refuses the unit before the program starts, so the router writes no line.
            ("", "ActiveState=failed\nExecMainStatus=217", "no account for its user"),
            ("", "ExecMainStatus=2170", "reason not named by the journal"),
        )
        for journal, states, word in cases:
            templar = Templar(
                loader=DataLoader(),
                variables={"tenant_health_router_journal_text": journal, "tenant_health_router_dead_states": states},
            )
            value = templar.template(trust_as_template(expression))
            self.assertIsInstance(value, str, journal)
            self.assertIn(value, REASONS)
            self.assertEqual(value, word, journal)

    def test_the_journal_read_is_bound_to_the_current_start(self) -> None:
        install = (ROLE / "tasks" / "_install.yml").read_text(encoding="utf-8")
        self.assertIn("--property=InvocationID", install)
        self.assertIn("_SYSTEMD_INVOCATION_ID=", install)
    def test_refuses_a_register_name_the_role_does_not_know_before_anything_is_written(
        self,
    ) -> None:
        refusal = self._refusal("register-names")
        self.assertIn(
            "reject('match', tenant_health_router_marker_name_pattern)", str(refusal["that"])
        )
        tasks = yaml.safe_load(INSTALL.read_text(encoding="utf-8"))
        refusal_at = next(
            index
            for index, task in enumerate(tasks)
            if isinstance(task, dict)
            and "(rule: register-names)"
            in str(task.get("ansible.builtin.assert", {}).get("fail_msg", ""))
        )
        writers = {
            "ansible.builtin.copy",
            "ansible.builtin.file",
            "ansible.builtin.template",
            "ansible.builtin.systemd_service",
        }
        first_write = min(
            index
            for index, task in enumerate(tasks)
            if isinstance(task, dict) and writers & set(task)
        )
        self.assertLess(refusal_at, first_write)


class EntryProgramContract(unittest.TestCase):
    """The role's names and keys are the entry program's, read from the program's own file."""

    def setUp(self) -> None:
        self.program = load_entry_program()
        self.defaults = load_mapping(ROLE / "defaults" / "main.yml")
        self.pattern = re.compile(str(self.defaults["tenant_health_router_marker_name_pattern"]))

    def test_the_role_recognises_a_marker_name_exactly_when_the_program_accepts_the_slug(
        self,
    ) -> None:
        host = types.SimpleNamespace(paths=self.program.Paths())
        for slug in SAMPLE_SLUGS:
            name = Path(self.program.marker_path(host, slug)).name
            accepted = self.program.SLUG_PATTERN.match(slug) is not None
            matched = self.pattern.match(name) is not None
            self.assertEqual(
                matched,
                accepted,
                f"the marker {name!r}: the role and the entry program disagree on it",
            )

    def test_the_register_is_the_programs_entry_dir(self) -> None:
        self.assertEqual(
            self.defaults["tenant_health_router_register_dir"], self.program.Paths().entry_dir
        )

    def test_the_bind_address_name_is_the_programs(self) -> None:
        self.assertEqual(
            self.defaults["tenant_health_router_bind_address_name"], self.program.BIND_ADDRESS_FILE
        )

    def test_the_role_reads_only_keys_a_marker_holds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            host = types.SimpleNamespace(paths=self.program.Paths(entry_dir=directory))
            self.program.write_marker(host, "example-tenant", 30001, 40000)
            written = json.loads(
                Path(self.program.marker_path(host, "example-tenant")).read_text(encoding="utf-8")
            )
        read_keys = set(re.findall(r"\bitem\.(uid|port)\b", INSTALL.read_text(encoding="utf-8")))
        self.assertEqual(read_keys, {"uid", "port"})
        self.assertLessEqual(
            read_keys,
            set(written),
            f"a marker holds {sorted(written)}; the role reads {sorted(read_keys)}",
        )


class RouterPortOffsetContract(unittest.TestCase):
    """The router's health port is the claim's port_health, inside the claim's block."""

    def test_the_router_offset_is_the_programs_port_health_offset_and_inside_its_block(
        self,
    ) -> None:
        program = load_entry_program()
        found = {
            int(value)
            for value in re.findall(
                r"port_health=\{port \+ (\d+)\}", ENTRY_PROGRAM.read_text(encoding="utf-8")
            )
        }
        self.assertEqual(len(found), 1, "the entry program names one port_health offset")
        health_offset = found.pop()
        install_offsets = {
            int(value)
            for value in re.findall(
                r"HEALTH_PORT=\{\{ item\.port \+ (\d+) \}\}", INSTALL.read_text(encoding="utf-8")
            )
        }
        self.assertEqual(install_offsets, {health_offset})
        self.assertEqual(module_constant(PROGRAM, "TENANT_HEALTH_OFFSET"), health_offset)
        self.assertLess(health_offset, program.PORT_BLOCK_SIZE)


if __name__ == "__main__":
    unittest.main()

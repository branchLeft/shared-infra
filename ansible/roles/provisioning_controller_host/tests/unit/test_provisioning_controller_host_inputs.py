"""The two files the controller reads before it talks to the app host, and what delivers them.

The controller (branchLeft/ghost-platform, services/provisioning-controller) reads `secrets.json`
and `stack.json` from its inputs directory before it sends the `secrets` and `stack` verbs, and
stops the run when either is missing. Nothing but this role delivers them. These tests hold what
the role writes to what the controller and the app host's entry program accept, and hold the
owner's address out of everything the repository carries.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from types import ModuleType
from typing import cast

import jinja2
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
STACK_FILE = ROLE / "files" / "stack.json"
SECRETS_TEMPLATE = ROLE / "templates" / "secrets.json.j2"
PREFIX = "provisioning_controller_host_"
EMAIL_INPUT = PREFIX + "demo_tenant_owner_email"
SLOT = "demo-tenant"
# What the template names is pinned to the render core's own output: ghost-platform
# `render-core/test/golden/demo-tenant.secrets.env` at commit 8c7f410a. A change there is a
# deliberate edit of the vars file and of this pin together.
SECRETS_TEMPLATE_SHA256 = "ef52ca687fe64e125891ff6376103248c0da8dee0fb0f32bb4a9ad55f9dca9da"
# A sentinel no other value could contain, so "appears nowhere" is a substring check.
SENTINEL_LOCAL = "owner-sentinel-4f2a9c71"
SENTINEL = f"{SENTINEL_LOCAL}@sentinel-owner.example.test"

# The shapes the controller accepts, copied from `fileTenantEntryInputs.ts` in
# branchLeft/ghost-platform. A key outside these stops every run.
STACK_ENTRY_KEYS = {"size", "mail", "environment", "owner"}
OWNER_KEYS = {"name", "siteTitle", "colour"}
SECRETS_DOC_KEYS = {"template", "literals"}
# The keys the controller takes from the literals and from nowhere else (`LITERAL_KEYS`).
LITERAL_KEYS = {"GHOST_OWNER_EMAIL"}
# The pin the first deploy writes (the register's digest shape), so the judge sees a whole tenant.
IMAGE_ENV = "IMAGE=ghcr.io/branchleft/ghost-tenant@sha256:" + "0" * 64 + "\n"
TEMPLATE_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=$")


def load_module(name: str, path: Path) -> ModuleType:
    """Load one single-file program by its path, as the host's own tests load it.

    Raises:
        ImportError: when the path cannot be loaded.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ENTRY = load_module(
    "branchleft_tenant_entry_for_inputs_test",
    ROLES / "tenant_entry" / "files" / "branchleft_tenant_entry.py",
)
JUDGE = load_module(
    "tenant_compose_check_for_inputs_test",
    ROLES / "tenant_entry" / "files" / "tenant_compose_check.py",
)


def load_yaml(path: Path) -> dict[str, object]:
    """Read one YAML file."""
    return cast(dict[str, object], YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def template_text() -> str:
    """The secrets template the role holds, as the vars file states it."""
    return cast(str, load_yaml(ROLE / "vars" / "main.yml")[PREFIX + "secrets_template"])


def stack_entry() -> dict[str, object]:
    """The demo tenant's entry of the stack file."""
    doc = json.loads(STACK_FILE.read_text(encoding="utf-8"))
    return cast(dict[str, object], doc[SLOT])


def render_secrets(email: str) -> str:
    """Render the secrets file's template the way the role's task does."""
    env = jinja2.Environment(  # noqa: S701 - the output is JSON, never HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    env.filters["to_json"] = json.dumps
    values: dict[str, object] = {
        PREFIX + "secrets_template": template_text(),
        PREFIX + "secrets_slot": SLOT,
        EMAIL_INPUT: email,
    }
    return env.from_string(SECRETS_TEMPLATE.read_text(encoding="utf-8")).render(**values)


class StackFile(unittest.TestCase):
    """`stack.json`: public, one entry for the one slot the register names."""

    def test_it_holds_exactly_the_slot_the_register_names(self) -> None:
        register = json.loads((ROLE / "files" / "register.json").read_text(encoding="utf-8"))
        slots = {entry["appHostSlot"] for entry in register["entries"]}
        doc = json.loads(STACK_FILE.read_text(encoding="utf-8"))
        self.assertEqual(slots, set(doc))

    def test_each_entry_has_only_the_keys_the_controller_reads(self) -> None:
        entry = stack_entry()
        self.assertTrue(set(entry) <= STACK_ENTRY_KEYS)
        self.assertTrue({"size", "mail", "environment"} <= set(entry))
        self.assertTrue(set(cast(dict[str, object], entry["owner"])) <= OWNER_KEYS)

    def test_the_entry_program_accepts_every_parameter(self) -> None:
        entry = stack_entry()
        environment = cast(dict[str, object], entry["environment"])
        self.assertIn(entry["size"], ENTRY.SIZES)
        self.assertIsInstance(entry["mail"], bool)
        self.assertTrue(0 < len(environment) <= ENTRY.MAX_ENVIRONMENT)
        for name, value in environment.items():
            self.assertRegex(name, ENTRY.ENV_KEY_PATTERN, name)
            ENTRY.environment_value(value)

    def test_the_owner_step_gets_a_site_address_and_text_the_host_accepts(self) -> None:
        entry = stack_entry()
        owner = cast(dict[str, str], entry["owner"])
        url = cast(dict[str, object], entry["environment"])["url"]
        self.assertIsInstance(url, str)
        self.assertRegex(cast(str, url), ENTRY.SITE_URL_PATTERN)
        for field in ("name", "siteTitle"):
            self.assertRegex(owner[field], ENTRY.OWNER_TEXT_PATTERN, field)
        self.assertLessEqual(len(owner["name"]), 64)
        self.assertLessEqual(len(owner["siteTitle"]), 120)

    def test_the_judge_accepts_the_stack_it_builds_against_the_secrets_template(self) -> None:
        entry = stack_entry()
        environment = cast(dict[str, object], entry["environment"])
        parameters = ENTRY.StackParameters(
            cast(str, entry["size"]),
            cast(bool, entry["mail"]),
            {name: ENTRY.environment_value(value) for name, value in environment.items()},
        )
        text = ENTRY.build_stack(SLOT, {"uid": 30001, "port": 8101}, "10.20.1.201", parameters)
        keys = [
            m.group(1) for line in template_text().split("\n") if (m := TEMPLATE_LINE.match(line))
        ]
        secrets = "".join(f"{key}=filled-for-this-test\n" for key in keys)
        verdict = JUDGE.judge(
            JUDGE.Params(
                slug=SLOT,
                compose_text=text,
                uid=30001,
                secrets_env_text=secrets,
                image_env_text=IMAGE_ENV,
            )
        )
        self.assertEqual((), verdict.refusals)

    def test_every_secret_it_names_is_a_key_of_the_template(self) -> None:
        keys = {
            m.group(1) for line in template_text().split("\n") if (m := TEMPLATE_LINE.match(line))
        }
        environment = cast(dict[str, object], stack_entry()["environment"])
        named = {v["secret"] for v in environment.values() if isinstance(v, dict)}
        self.assertTrue(named)
        self.assertTrue(named <= keys, sorted(named - keys))

    def test_it_turns_off_ghosts_own_welcome_email(self) -> None:
        # Ghost's set-up route sends its own welcome email unless this is false, and the file
        # path copies the environment verbatim (no fixed block is merged in), so it must be here.
        environment = cast(dict[str, object], stack_entry()["environment"])
        self.assertIs(False, environment.get("sendWelcomeEmail"))

    def test_it_holds_no_address_of_a_person(self) -> None:
        # The one address it holds is the tenant's sending address, a role address on its own
        # domain that Ghost's mail setting needs: it names no person.
        environment = cast(dict[str, object], stack_entry()["environment"])
        text = json.dumps({k: v for k, v in environment.items() if k != "mail__from"})
        self.assertNotRegex(text, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
        owner = cast(dict[str, object], stack_entry()["owner"])
        self.assertNotIn("email", {key.lower() for key in owner})


class SecretsTemplate(unittest.TestCase):
    """`secrets.json`: the render core's template, and the owner's address as the one literal."""

    def test_the_template_is_the_render_cores_output(self) -> None:
        digest = hashlib.sha256(template_text().encode("utf-8")).hexdigest()
        self.assertEqual(SECRETS_TEMPLATE_SHA256, digest)

    def test_the_template_has_only_lines_the_controller_can_fill(self) -> None:
        names: list[str] = []
        for line in template_text().split("\n"):
            if line == "" or line.startswith("#"):
                continue
            match = TEMPLATE_LINE.match(line)
            self.assertIsNotNone(match, "a line the controller cannot fill")
            names.append(cast(re.Match[str], match).group(1))
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(LITERAL_KEYS <= set(names))

    def test_the_file_has_the_two_keys_the_controller_reads(self) -> None:
        doc = json.loads(render_secrets(SENTINEL))
        self.assertEqual(SECRETS_DOC_KEYS, set(doc))
        self.assertEqual(template_text(), doc["template"])
        self.assertEqual({SLOT: {"GHOST_OWNER_EMAIL": SENTINEL}}, doc["literals"])

    def test_the_address_is_in_the_literals_and_nowhere_else_the_role_carries(self) -> None:
        self.assertIn(SENTINEL_LOCAL, render_secrets(SENTINEL))
        # An address cannot be in the template: it is a host input and the repository holds none.
        for path in (
            STACK_FILE,
            SECRETS_TEMPLATE,
            ROLE / "vars" / "main.yml",
            ROLE / "defaults" / "main.yml",
            ROLE / "files" / "register.json",
        ):
            self.assertNotIn(SENTINEL_LOCAL, path.read_text(encoding="utf-8"), path.name)
        self.assertNotRegex(template_text(), r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")

    def test_a_quote_or_line_break_in_the_address_cannot_add_a_key(self) -> None:
        doc = json.loads(render_secrets('a"b\n", "template": "x'))
        self.assertEqual(SECRETS_DOC_KEYS, set(doc))
        self.assertEqual(template_text(), doc["template"])


class Tasks(unittest.TestCase):
    """The tasks that deliver the two files."""

    def tasks(self) -> list[dict[str, object]]:
        """The role's tasks."""
        return cast(
            list[dict[str, object]],
            YAML(typ="safe").load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")),
        )

    def task_writing(self, variable: str) -> dict[str, object]:
        """The one task whose destination is the named path variable."""
        found = [
            t
            for t in self.tasks()
            if variable
            in json.dumps(t.get("ansible.builtin.copy") or t.get("ansible.builtin.template") or {})
        ]
        self.assertEqual(1, len(found), variable)
        return found[0]

    def test_stack_file_is_roots_and_readable_by_the_account(self) -> None:
        task = self.task_writing(PREFIX + "stack_file")
        args = cast(dict[str, str], task.get("ansible.builtin.copy"))
        self.assertEqual("stack.json", args["src"])
        self.assertEqual("root", args["owner"])
        self.assertEqual("{{ " + PREFIX + "account }}", args["group"].replace("'", "").strip())
        self.assertEqual("0640", args["mode"])

    def test_secrets_file_is_hidden_closed_and_written_only_when_the_address_is_set(self) -> None:
        task = self.task_writing(PREFIX + "secrets_file")
        args = cast(dict[str, str], task.get("ansible.builtin.template"))
        self.assertEqual("secrets.json.j2", args["src"])
        self.assertEqual("root", args["owner"])
        self.assertEqual("0640", args["mode"])
        self.assertIs(True, task.get("no_log"))
        self.assertIs(False, task.get("diff"))
        self.assertIn(EMAIL_INPUT, json.dumps(task.get("when")))

    def test_the_address_is_checked_for_shape_without_being_shown(self) -> None:
        checks = [
            t
            for t in self.tasks()
            if "ansible.builtin.assert" in t and EMAIL_INPUT in json.dumps(t)
        ]
        self.assertTrue(checks)
        for task in checks:
            self.assertIs(True, task.get("no_log"))


if __name__ == "__main__":
    unittest.main()

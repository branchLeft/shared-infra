"""Pins for the tenant_health_router role: off by default, the vendored bytes match the pin, the
unit runs as the claim's uid, and no task reads vars from a file."""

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

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "ghost-platform" / "demo-host" / "provision" / "health_router.py"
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

    def test_the_unit_runs_as_the_claims_uid_not_a_fixed_one(self) -> None:
        unit_path = ROLE / "templates" / "branchleft-tenant-health@.service.j2"
        unit = unit_path.read_text(encoding="utf-8")
        self.assertIn("User=%i", unit)
        self.assertIn("Group=%i", unit)
        self.assertNotIn("User=3", unit)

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

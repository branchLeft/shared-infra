"""Unit tests that hold the role's pinned files, constants and units to one another.

The tests read the real files, never a copy. They need no host and no Docker. They prove that:
the three vendored files are exactly the bytes the role pins; the service runs the path the role
installs the program at; the role takes no tenant input and never writes the environment file, so
no per-tenant step can enter through it; and the timer is held disabled and stopped. The Molecule
scenario proves the installed result.
"""

import hashlib
import re
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
VARS = ROLE / "vars" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
SPEC = ROLE / "meta" / "argument_specs.yml"
TASKS = ROLE / "tasks" / "main.yml"
VENDORED = ROLE / "files" / "ghost-platform"
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")


def load(path: Path) -> dict[str, object]:
    return cast("dict[str, object]", YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def pins() -> dict[str, str]:
    entries = cast("list[dict[str, str]]", load(VARS)["health_collector_host_files"])
    return {entry["path"]: entry["sha256"] for entry in entries}


def unit_lines(name: str) -> list[str]:
    path = VENDORED / "portal" / "host" / name
    return path.read_text(encoding="utf-8").splitlines()


class PinTests(unittest.TestCase):
    def test_each_vendored_file_is_the_one_its_pin_names(self) -> None:
        for path, expected in pins().items():
            actual = hashlib.sha256((VENDORED / path).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, path)

    def test_no_vendored_file_is_left_out_of_the_pins(self) -> None:
        on_disk = sorted(
            item.relative_to(VENDORED).as_posix() for item in VENDORED.rglob("*") if item.is_file()
        )
        self.assertEqual(on_disk, sorted(pins()))

    def test_the_source_commit_is_one_full_sha(self) -> None:
        sha = load(DEFAULTS)["health_collector_host_source_sha"]
        self.assertIsInstance(sha, str)
        self.assertRegex(cast("str", sha), SHA_PATTERN)


class WiringTests(unittest.TestCase):
    def test_the_service_runs_the_installed_program(self) -> None:
        dest = cast("str", load(VARS)["health_collector_host_program_dest"])
        self.assertIn(
            f"ExecStart={dest} $HEALTH_TENANTS", unit_lines("branchleft-health-collect.service")
        )

    def test_the_two_units_are_the_vendored_files_the_role_holds(self) -> None:
        values = load(VARS)
        self.assertEqual(
            values["health_collector_host_service_src"],
            "portal/host/" + cast("str", values["health_collector_host_service_unit"]),
        )
        self.assertEqual(
            values["health_collector_host_timer_src"],
            "portal/host/" + cast("str", values["health_collector_host_timer_unit"]),
        )
        self.assertIn("health_collector_host_program_src", values)


class NoTenantInputTests(unittest.TestCase):
    """A tenant list kept by hand is a per-tenant step, so nothing of the role may take one."""

    def test_the_role_declares_no_tenant_input(self) -> None:
        options = cast(
            "dict[str, object]",
            cast("dict[str, dict[str, object]]", load(SPEC)["argument_specs"])["main"]["options"],
        )
        self.assertEqual(sorted(options), ["health_collector_host_source_sha"])

    def test_the_role_writes_no_environment_file_and_reads_no_tenant_variable(self) -> None:
        text = TASKS.read_text(encoding="utf-8")
        self.assertNotIn("health-collect.env", text)
        self.assertNotIn("health_collector_host_tenants", text)
        self.assertFalse((ROLE / "templates").exists())

    def test_the_timer_is_held_disabled_and_stopped(self) -> None:
        tasks = cast("list[dict[str, object]]", YAML(typ="safe").load(TASKS.read_text("utf-8")))
        held = [
            cast("dict[str, object]", task["ansible.builtin.systemd_service"])
            for task in tasks
            if "ansible.builtin.systemd_service" in task
        ]
        self.assertEqual(len(held), 1)
        self.assertIs(held[0]["enabled"], False)
        self.assertEqual(held[0]["state"], "stopped")


if __name__ == "__main__":
    unittest.main()

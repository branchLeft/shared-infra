"""Unit tests that hold the role's pinned files, constants and units to one another.

They read the real files, never a copy, and need no host and no Docker. They prove that: the three
vendored files are exactly the bytes the role pins; the service runs the program the role installs and
reads the environment file the role writes; the exporter line is built from the role's app host list,
which names the hosts that run the writer; and the timer is held off while the list is empty and started, after the file is
written, once it is set. The Molecule scenarios prove the installed result.
"""

import hashlib
import ipaddress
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
REPO = ROLE.parents[2]
HOST_ROLES = REPO / "ansible" / "checks" / "host_roles"
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")


def load(path: Path) -> dict[str, object]:
    return cast("dict[str, object]", YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def pins() -> dict[str, str]:
    entries = cast("list[dict[str, str]]", load(VARS)["support_access_collect_host_files"])
    return {entry["path"]: entry["sha256"] for entry in entries}


def vendored_text(name: str) -> str:
    return (VENDORED / "portal" / "host" / name).read_text(encoding="utf-8")


def rendered_address_pattern() -> str:
    values = load(VARS)
    octet = cast("str", values["support_access_collect_host_octet"])
    pattern = cast("str", values["support_access_collect_host_address_pattern"])
    return pattern.replace("{{ support_access_collect_host_octet }}", octet)


def task_conditions(name_part: str) -> list[str]:
    tasks = cast(
        "list[dict[str, object]]", YAML(typ="safe").load(TASKS.read_text(encoding="utf-8"))
    )
    for task in tasks:
        if name_part in str(task.get("name", "")):
            when = task.get("when", [])
            return [when] if isinstance(when, str) else list(cast("list[str]", when))
    raise AssertionError(f"no task named like {name_part!r}")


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
        sha = load(DEFAULTS)["support_access_collect_host_source_sha"]
        self.assertRegex(cast("str", sha), SHA_PATTERN)


class WiringTests(unittest.TestCase):
    def test_the_service_runs_the_installed_program_with_the_exporter_list(self) -> None:
        values = load(VARS)
        dest = cast("str", values["support_access_collect_host_program_dest"])
        service = vendored_text("branchleft-support-access-collect.service").splitlines()
        self.assertIn(f"ExecStart={dest} $SUPPORT_ACCESS_EXPORTERS", service)
        self.assertIn(f"EnvironmentFile={values['support_access_collect_host_env_dest']}", service)
        self.assertEqual(values["support_access_collect_host_env_var"], "SUPPORT_ACCESS_EXPORTERS")

    def test_the_program_takes_its_exporters_as_arguments_only(self) -> None:
        self.assertIn("USAGE_EXIT = 2", vendored_text("branchleft-support-access-collect.py"))

    def test_the_role_declares_its_inputs_and_their_defaults(self) -> None:
        spec = cast("dict[str, object]", load(SPEC)["argument_specs"])
        options = cast("dict[str, object]", cast("dict[str, object]", spec["main"])["options"])
        self.assertEqual(
            sorted(options),
            ["support_access_collect_host_app_hosts", "support_access_collect_host_source_sha"],
        )
        for name, option in options.items():
            self.assertEqual(
                cast("dict[str, object]", option)["default"], load(DEFAULTS)[name], name
            )

    def test_no_tenant_variable_is_anywhere_in_the_role(self) -> None:
        for path in (VARS, DEFAULTS, TASKS, SPEC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("tenant", text.lower(), path.name)


class ExporterTests(unittest.TestCase):
    def test_the_address_pattern_takes_private_dotted_addresses_and_nothing_else(self) -> None:
        pattern = re.compile(rendered_address_pattern())
        for address in ("10.20.1.201", "172.16.5.5", "192.168.0.9"):
            self.assertIsNotNone(pattern.match(address), address)
            self.assertTrue(ipaddress.IPv4Address(address).is_private)
        for address in (
            "8.8.8.8",
            "10.20.01.1",
            "10.20.1.1\n",
            "172.32.0.1",
            "app-t1",
            "10.20.1.256",
        ):
            self.assertIsNone(pattern.match(address), repr(address))

    def test_the_exporter_line_is_built_from_the_list_at_the_node_exporter_port(self) -> None:
        values = load(VARS)
        urls = cast("str", values["support_access_collect_host_exporter_urls"])
        self.assertIn("map('regex_replace', '^', 'http://')", urls)
        self.assertIn("'/metrics'", urls)
        self.assertEqual(values["support_access_collect_host_exporter_port"], 9100)

    def test_the_listed_hosts_are_the_ones_that_run_the_writer(self) -> None:
        listed = cast(
            "list[dict[str, str]]", load(DEFAULTS)["support_access_collect_host_app_hosts"]
        )
        writers = sorted(
            path.stem
            for path in HOST_ROLES.glob("*.yml")
            if "breakglass_grant_host"
            in cast("list[str]", YAML(typ="safe").load(path.read_text(encoding="utf-8")))
        )
        self.assertEqual(sorted(entry["name"] for entry in listed), writers)
        for entry in listed:
            self.assertRegex(entry["address"], rendered_address_pattern())


class ConditionTests(unittest.TestCase):
    def test_the_environment_file_is_written_only_for_a_set_list(self) -> None:
        self.assertEqual(
            task_conditions("Write the exporter list"),
            ["support_access_collect_host_app_hosts | length > 0"],
        )

    def test_the_timer_is_held_off_while_the_list_is_empty_and_started_once_it_is_set(self) -> None:
        self.assertIn(
            "support_access_collect_host_app_hosts | length == 0", task_conditions("Hold the timer")
        )
        self.assertIn(
            "support_access_collect_host_app_hosts | length > 0",
            task_conditions("Enable and start the timer"),
        )

    def test_the_timer_is_started_after_the_environment_file_is_written(self) -> None:
        names = [
            str(task.get("name", ""))
            for task in cast(
                "list[dict[str, object]]",
                YAML(typ="safe").load(TASKS.read_text(encoding="utf-8")),
            )
        ]
        write = next(index for index, name in enumerate(names) if "Write the exporter list" in name)
        start = next(index for index, name in enumerate(names) if "Enable and start" in name)
        self.assertLess(write, start)


if __name__ == "__main__":
    unittest.main()

"""Unit tests that hold the role's pinned files, constants and units to one another.

The tests read the real files, never a copy. They need no host and no Docker. They prove that:
the three vendored files are exactly the bytes the role pins; the service runs the path the role
installs the program at and reads the file the role writes; the role takes a list of hosts and no
tenant input, so no per-tenant step can enter through it; the host list's shapes are the program's;
the owner's list names app-t1 at the address the address plan holds; and the timer is held off
while the list is empty and started, after the file is written, once it is set. The Molecule
scenarios prove the installed result.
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
OWNER_VARS = REPO / "ansible" / "owner_vars" / "ops1.yml"
ADDRESS_PLAN = REPO / "hetzner-host" / "addressPlan.ts"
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
        self.assertIn(f"ExecStart={dest}", unit_lines("branchleft-health-collect.service"))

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


def program_text() -> str:
    return (VENDORED / "portal" / "host" / "branchleft-health-collect.py").read_text(
        encoding="utf-8"
    )


def tasks() -> list[dict[str, object]]:
    return cast("list[dict[str, object]]", YAML(typ="safe").load(TASKS.read_text("utf-8")))


def tasks_named(fragment: str) -> list[dict[str, object]]:
    return [task for task in tasks() if fragment in cast("str", task["name"])]


def systemd_tasks() -> list[dict[str, object]]:
    return [task for task in tasks() if "ansible.builtin.systemd_service" in task]


def conditions(task: dict[str, object]) -> list[str]:
    when = task["when"]
    return cast("list[str]", when if isinstance(when, list) else [when])


def rendered_address_pattern() -> str:
    values = load(VARS)
    octet = cast("str", values["health_collector_host_octet"])
    pattern = cast("str", values["health_collector_host_address_pattern"])
    return pattern.replace("{{ health_collector_host_octet }}", octet)


class HostListTests(unittest.TestCase):
    """The host list is the one per-host fact; a tenant list would be a per-tenant step."""

    def test_the_role_takes_a_host_list_and_no_tenant_input(self) -> None:
        options = cast(
            "dict[str, dict[str, object]]",
            cast("dict[str, dict[str, object]]", load(SPEC)["argument_specs"])["main"]["options"],
        )
        self.assertEqual(
            sorted(options),
            ["health_collector_host_hosts", "health_collector_host_source_sha"],
        )
        entry = cast("dict[str, object]", options["health_collector_host_hosts"]["options"])
        self.assertEqual(sorted(entry), ["address", "name"])
        self.assertEqual(options["health_collector_host_hosts"]["default"], [])
        self.assertEqual(load(DEFAULTS)["health_collector_host_hosts"], [])

    def test_no_tenant_variable_is_anywhere_in_the_role(self) -> None:
        for path in (TASKS, VARS, DEFAULTS, SPEC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("health_collector_host_tenants", text, path.name)
            self.assertNotIn("HEALTH_TENANTS", text, path.name)
        self.assertFalse((ROLE / "templates").exists())

    def test_the_role_writes_the_file_and_variable_the_service_and_program_read(
        self,
    ) -> None:
        values = load(VARS)
        self.assertIn(
            f"EnvironmentFile={values['health_collector_host_env_dest']}",
            unit_lines("branchleft-health-collect.service"),
        )
        self.assertEqual(values["health_collector_host_env_var"], "HEALTH_HOSTS")
        self.assertIn("HOSTS_ENV = 'HEALTH_HOSTS'", program_text())

    def test_the_environment_file_is_written_only_for_a_set_list_and_is_roots_alone(self) -> None:
        [write] = tasks_named("Write the host list")
        self.assertEqual(conditions(write), ["health_collector_host_hosts | length > 0"])
        copy = cast("dict[str, object]", write["ansible.builtin.copy"])
        self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0600"))
        self.assertEqual(copy["dest"], "{{ health_collector_host_env_dest }}")

    def test_the_name_pattern_is_the_programs_own(self) -> None:
        found = re.search(r"^HOST = re\.compile\(r'(.+)'\)$", program_text(), re.MULTILINE)
        self.assertIsNotNone(found)
        pattern = cast("str", load(VARS)["health_collector_host_name_pattern"])
        self.assertEqual(pattern, "^" + cast("re.Match[str]", found).group(1) + "\\Z")

    def test_the_address_pattern_takes_private_dotted_addresses_and_nothing_else(self) -> None:
        pattern = re.compile(rendered_address_pattern())
        for good in (
            "10.20.1.201",
            "10.0.0.0",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "10.255.255.255",
        ):
            self.assertIsNotNone(pattern.match(good), good)
        for bad in (
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "10.20.1.256",
            "10.20.1.01",
            "10.020.1.1",
            "10.20.1",
            "10.20.1.1.1",
            "10.20.1.201\n",
            " 10.20.1.201",
            "10.20.1.201 ",
            "app-t1",
            "",
            "::1",
            "127.0.0.1",
        ):
            self.assertIsNone(pattern.match(bad), repr(bad))

    def test_every_address_the_role_takes_is_one_the_program_takes(self) -> None:
        # The program refuses a non-private address; the role's three ranges are inside that.
        pattern = re.compile(rendered_address_pattern())
        for address in ("10.0.0.1", "172.16.5.5", "192.168.0.9"):
            self.assertIsNotNone(pattern.match(address))
            self.assertTrue(ipaddress.IPv4Address(address).is_private)

    def test_the_owner_list_names_the_tenant_app_host_at_the_address_the_plan_holds(self) -> None:
        listed = cast("list[dict[str, str]]", load(OWNER_VARS)["health_collector_host_hosts"])
        found = re.search(
            r"^\s*appT1: '([0-9.]+)',$", ADDRESS_PLAN.read_text(encoding="utf-8"), re.MULTILINE
        )
        self.assertIsNotNone(found)
        self.assertEqual(
            listed, [{"name": "app-t1", "address": cast("re.Match[str]", found).group(1)}]
        )


class TimerTests(unittest.TestCase):
    def test_the_timer_is_held_off_while_the_list_is_empty_and_started_once_it_is_set(self) -> None:
        held, started = systemd_tasks()
        self.assertEqual(held["name"], "Hold the timer disabled and stopped")
        body = cast("dict[str, object]", held["ansible.builtin.systemd_service"])
        self.assertIs(body["enabled"], False)
        self.assertEqual(body["state"], "stopped")
        self.assertIn("health_collector_host_hosts | length == 0", conditions(held))
        run = cast("dict[str, object]", started["ansible.builtin.systemd_service"])
        self.assertIs(run["enabled"], True)
        self.assertEqual(run["state"], "started")
        self.assertIn("health_collector_host_hosts | length > 0", conditions(started))
        # Only the timer is ever started: the service is a oneshot the timer runs.
        for task in (held, started):
            self.assertEqual(
                cast("dict[str, object]", task["ansible.builtin.systemd_service"])["name"],
                "{{ health_collector_host_timer_unit }}",
            )

    def test_the_timer_is_started_after_the_environment_file_is_written(self) -> None:
        names = [cast("str", task["name"]) for task in tasks()]
        write = next(
            index for index, name in enumerate(names) if name.startswith("Write the host list")
        )
        start = next(
            index
            for index, name in enumerate(names)
            if name.startswith("Enable and start the timer")
        )
        self.assertLess(write, start)

    def test_the_host_list_is_checked_before_anything_is_written(self) -> None:
        names = [cast("str", task["name"]) for task in tasks()]
        check = next(index for index, name in enumerate(names) if "host name or address" in name)
        twice = next(index for index, name in enumerate(names) if "named twice" in name)
        install = next(
            index
            for index, name in enumerate(names)
            if name.startswith("Install the collector program")
        )
        self.assertLess(check, install)
        self.assertLess(twice, install)


if __name__ == "__main__":
    unittest.main()

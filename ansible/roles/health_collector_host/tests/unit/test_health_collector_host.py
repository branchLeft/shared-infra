"""Unit tests that hold the role's pinned files, constants and units to one another.

The tests read the real files, never a copy. They need no host and no Docker. They prove that:
the three vendored files are exactly the bytes the role pins; the service runs the path the role
installs the program at and reads the environment file the role writes, under the name the
role's template gives the one line; the timer is the unit the role holds; and the tenants shape
accepts what the program takes and refuses what could break out of the environment file. The
Molecule scenarios prove the installed result.
"""

import hashlib
import re
import unittest
from pathlib import Path
from typing import cast

import jinja2
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
VARS = ROLE / "vars" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
TEMPLATE = ROLE / "templates" / "health-collect.env.j2"
VENDORED = ROLE / "files" / "ghost-platform"
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")


def load(path: Path) -> dict[str, object]:
    return cast("dict[str, object]", YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def pins() -> dict[str, str]:
    entries = cast("list[dict[str, str]]", load(VARS)["health_collector_host_files"])
    return {entry["path"]: entry["sha256"] for entry in entries}


def tenants_pattern() -> re.Pattern[str]:
    """The role's tenants shape as the task matches it, the pattern variables rendered."""
    values = load(VARS)
    # A regular expression, never HTML, so nothing is escaped.
    environment = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
    rendered: dict[str, str] = {}
    for name in (
        "health_collector_host_address_pattern",
        "health_collector_host_word_pattern",
        "health_collector_host_tenants_pattern",
    ):
        rendered[name] = environment.from_string(cast("str", values[name])).render(rendered)
    return re.compile(rendered["health_collector_host_tenants_pattern"])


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
    def test_the_service_runs_the_installed_program_with_the_tenants(self) -> None:
        dest = cast("str", load(VARS)["health_collector_host_program_dest"])
        self.assertIn(
            f"ExecStart={dest} $HEALTH_TENANTS", unit_lines("branchleft-health-collect.service")
        )

    def test_the_service_reads_the_environment_file_the_role_writes(self) -> None:
        env_file = cast("str", load(VARS)["health_collector_host_env_file"])
        self.assertIn(
            f"EnvironmentFile={env_file}", unit_lines("branchleft-health-collect.service")
        )

    def test_the_template_writes_the_one_variable_the_service_expands(self) -> None:
        self.assertEqual(
            TEMPLATE.read_text(encoding="utf-8"),
            "HEALTH_TENANTS={{ health_collector_host_tenants_in }}\n",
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

    def test_the_environment_file_is_closed_to_everyone_but_root(self) -> None:
        self.assertEqual(load(VARS)["health_collector_host_env_mode"], "0600")


class TenantsShapeTests(unittest.TestCase):
    ONE = "acme-one=http://10.20.30.41:9110/metrics"
    TWO_COLOURS = "acme-one=http://10.20.30.41:9110/metrics,http://10.20.30.42:9110/metrics"

    def accepts(self, value: str) -> bool:
        return tenants_pattern().match(value) is not None

    def test_one_tenant_and_several_are_accepted(self) -> None:
        self.assertTrue(self.accepts(self.ONE))
        self.assertTrue(self.accepts(self.TWO_COLOURS))
        self.assertTrue(self.accepts(f"{self.ONE} acme-two=http://10.20.30.51:9110/metrics"))

    def test_what_could_break_out_of_the_environment_file_is_refused(self) -> None:
        for bad in (
            "",
            "acme-one",
            "acme-one=http://sidecar.example:9110/metrics",
            "acme-one=https://10.20.30.41:9110/metrics",
            "acme-one=http://10.20.30.41:9110/other",
            f'{self.ONE}"',
            f"{self.ONE}\nHEALTH_X=1",
            f"{self.ONE}\n",
            f"{self.ONE}  {self.ONE}",
            f"{self.ONE} $HOME",
            f"{self.ONE}#",
            f"{self.ONE}\\",
            "Acme=http://10.20.30.41:9110/metrics",
        ):
            self.assertFalse(self.accepts(bad), repr(bad))


if __name__ == "__main__":
    unittest.main()

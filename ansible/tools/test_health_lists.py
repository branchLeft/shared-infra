"""Tests for health_lists.py: one fixture per rule, and the real tree must pass."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

import health_lists

HOST = "edge1"
VARS_FILE = "ansible/roles/r/vars/main.yml"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _listing(
    units: tuple[str, ...] = ("keep.service",),
    timers: tuple[tuple[str, str], ...] = (),
    compose: tuple[tuple[str, tuple[str, ...]], ...] = (),
) -> str:
    body = {
        "schema": 1,
        "host": HOST,
        "units": list(units),
        "timers": [{"timer": timer, "service": service} for timer, service in timers],
        "compose": [{"instance": name, "services": list(services)} for name, services in compose],
        "ports": [],
        "tenants": False,
        "removed": {"compose": [], "timers": [], "units": [], "ports": []},
    }
    return json.dumps(body)


class Fixture:
    """A repository tree with one host, one role, and the list and explained files written."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.explained: list[Mapping[str, str]] = []
        _write(root / "ansible/checks/host_roles" / f"{HOST}.yml", "---\n- r\n")
        _write(root / "ansible/roles/r/files/keep.service", "[Unit]\n")
        _write(root / "ansible/roles/r/vars/main.yml", "---\nx: 1\n")

    def ship(self, name: str, text: str = "[Unit]\n") -> None:
        _write(self.root / "ansible/roles/r/files" / name, text)

    def task(self, text: str) -> None:
        _write(self.root / "ansible/roles/r/tasks/main.yml", text)

    def list_host(self, text: str) -> None:
        _write(self.root / "ansible/health" / f"{HOST}.json", text)

    def explain(self, name: str, kind: str = "unit", file: str = VARS_FILE) -> None:
        entry = {
            "host": HOST,
            "kind": kind,
            "name": name,
            "reason": "a fixture reason",
            "file": file,
        }
        self.explained.append(entry)

    def write_explained(self) -> None:
        body = {"schema": 1, "entries": self.explained}
        _write(self.root / "ansible/health/explained.json", json.dumps(body))

    def run(self, units_file: Path | None = None) -> list[str]:
        self.write_explained()
        return health_lists.check(self.root, hosts=(HOST,), units_file=units_file)


class HealthListsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fixture = Fixture(Path(self._tmp.name))
        self.fixture.list_host(_listing())

    def assert_clean(self, problems: list[str]) -> None:
        self.assertEqual(problems, [])

    def test_listed_and_delivered_passes(self) -> None:
        self.assert_clean(self.fixture.run())

    def test_delivered_but_unlisted_names_host_role_and_name(self) -> None:
        self.fixture.ship("other.service")
        problems = self.fixture.run()
        self.assertEqual(
            problems,
            [
                f"host={HOST} role=r kind=unit name=other.service: "
                "delivered, neither listed nor explained"
            ],
        )

    def test_delivered_and_explained_passes(self) -> None:
        self.fixture.ship("other.service")
        self.fixture.explain("other.service")
        self.assert_clean(self.fixture.run())

    def test_listed_but_not_delivered_is_red(self) -> None:
        self.fixture.list_host(_listing(units=("keep.service", "gone.service")))
        problems = self.fixture.run()
        self.assertTrue(
            any("name=gone.service" in line and "no role delivers" in line for line in problems)
        )

    def test_explained_but_not_delivered_is_red(self) -> None:
        self.fixture.explain("ghost.service")
        problems = self.fixture.run()
        self.assertTrue(
            any("name=ghost.service" in line and "no role delivers" in line for line in problems)
        )

    def test_name_both_listed_and_explained_is_red(self) -> None:
        self.fixture.explain("keep.service")
        problems = self.fixture.run()
        self.assertTrue(
            any(
                "name=keep.service" in line and "both listed and explained" in line
                for line in problems
            )
        )

    def test_missing_explained_file_is_red(self) -> None:
        self.fixture.ship("other.service")
        self.fixture.explain("other.service", file="ansible/roles/r/vars/absent.yml")
        problems = self.fixture.run()
        self.assertTrue(any("explained file missing" in line for line in problems))

    def test_timer_service_is_covered_by_its_timer(self) -> None:
        self.fixture.ship("tick.timer")
        self.fixture.ship("tick.service")
        self.fixture.list_host(_listing(timers=(("tick.timer", "tick.service"),)))
        self.assert_clean(self.fixture.run())

    def test_template_instance_is_covered_by_template_unit(self) -> None:
        self.fixture.ship("slot@.service")
        self.fixture.list_host(_listing(units=("keep.service", "slot@3.service")))
        self.assert_clean(self.fixture.run())

    def test_template_with_hole_in_task_is_covered_by_listed_instance(self) -> None:
        self.fixture.task("- name: 'slot@{{ item }}.service'\n  ansible.builtin.systemd:\n")
        self.fixture.list_host(_listing(units=("keep.service", "slot@0.service")))
        self.assert_clean(self.fixture.run())

    def test_compose_instance_named_in_task_is_checked(self) -> None:
        self.fixture.task("unit: branchleft-compose@web.service\n")
        problems = self.fixture.run()
        self.assertTrue(any("kind=compose name=web" in line for line in problems))
        self.fixture.list_host(_listing(compose=(("web", ("site",)),)))
        self.assert_clean(self.fixture.run())

    def test_comment_mention_is_not_a_delivery(self) -> None:
        self.fixture.task("# branchleft-old.service was retired\n")
        self.assert_clean(self.fixture.run())

    def test_system_unit_is_not_a_delivery(self) -> None:
        self.fixture.task("- name: docker.service\n")
        self.assert_clean(self.fixture.run())

    def test_longer_name_is_not_a_unit_prefix(self) -> None:
        self.fixture.task("when: egress_item.timer_name is defined\n")
        self.assert_clean(self.fixture.run())

    def test_unknown_role_directory_is_refused(self) -> None:
        _write(self.fixture.root / "ansible/checks/host_roles" / f"{HOST}.yml", "---\n- missing\n")
        problems = self.fixture.run()
        self.assertTrue(any("has no role directory" in line for line in problems))

    def test_active_container_unit_not_listed_is_red(self) -> None:
        units = self._units_file({"unit": "stray.service", "active": "active"})
        problems = self.fixture.run(units_file=units)
        self.assertTrue(
            any("name=stray.service" in line and "not listed" in line for line in problems)
        )

    def test_inactive_container_unit_not_listed_passes(self) -> None:
        units = self._units_file({"unit": "stray.service", "active": "inactive"})
        self.assert_clean(self.fixture.run(units_file=units))

    def test_path_unit_in_container_is_not_judged(self) -> None:
        units = self._units_file({"unit": "stray.path", "active": "active"})
        self.assert_clean(self.fixture.run(units_file=units))

    def test_real_tree_passes(self) -> None:
        self.assertEqual(health_lists.check(health_lists.ROOT), [])

    def _units_file(self, entry: Mapping[str, str]) -> Path:
        path = self.fixture.root / "units.json"
        _write(path, json.dumps({"host": HOST, "units": [dict(entry, load="loaded")]}))
        return path


if __name__ == "__main__":
    unittest.main()

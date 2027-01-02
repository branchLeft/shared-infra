"""Tests for health_lists.py: one fixture per rule, and the real tree must pass."""

from __future__ import annotations

import contextlib
import io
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
    outside: tuple[str, ...] = (),
) -> str:
    body = {
        "schema": 1,
        "host": HOST,
        "units": list(units),
        "timers": [
            {
                "timer": timer,
                "service": service,
                **({"last_run": "outside"} if timer in outside else {}),
            }
            for timer, service in timers
        ],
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
        _write(self.root / "ansible/tools/health" / f"{HOST}.json", text)

    def explain(
        self,
        name: str,
        kind: str = "unit",
        file: str = VARS_FILE,
        reason: str = "a fixture reason",
    ) -> None:
        entry = {
            "host": HOST,
            "kind": kind,
            "name": name,
            "reason": reason,
            "file": file,
        }
        self.explained.append(entry)

    def write_explained(self) -> None:
        body = {"schema": 1, "entries": self.explained}
        _write(self.root / "ansible/tools/health/explained.json", json.dumps(body))

    def readme(self, rows: Mapping[str, str]) -> None:
        lines = [
            "# Tools",
            "",
            "### Timers whose last run is not read",
            "",
            "| Timer | Why |",
            "| --- | --- |",
        ]
        lines += [f"| `{name}` | {reason} |" for name, reason in rows.items()]
        _write(self.root / "ansible/tools/README.md", "\n".join(lines) + "\n")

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

    def test_listed_instance_the_role_does_not_create_is_red(self) -> None:
        self.fixture.ship("slot@.service")
        self.fixture.list_host(_listing(units=("keep.service", "slot@9.service")))
        problems = self.fixture.run()
        self.assertTrue(
            any("name=slot@9.service" in line and "not created" in line for line in problems)
        )

    def test_listed_instance_named_by_a_literal_task_is_covered(self) -> None:
        self.fixture.ship("slot@.service")
        self.fixture.task("- name: slot@0.service\n  ansible.builtin.systemd_service:\n")
        self.fixture.list_host(_listing(units=("keep.service", "slot@0.service")))
        self.assert_clean(self.fixture.run())

    def test_label_key_in_a_task_is_not_a_unit(self) -> None:
        self.fixture.task("  label=com.docker.compose.service=portal\n")
        self.assert_clean(self.fixture.run())

    def test_listed_oneshot_without_remain_after_exit_is_red(self) -> None:
        self.fixture.ship("job.service", "[Service]\nType=oneshot\n")
        self.fixture.list_host(_listing(units=("keep.service", "job.service")))
        problems = self.fixture.run()
        self.assertTrue(
            any("name=job.service" in line and "RemainAfterExit" in line for line in problems)
        )

    def test_listed_oneshot_with_remain_after_exit_passes(self) -> None:
        self.fixture.ship("job.service", "[Service]\nType=oneshot\nRemainAfterExit=yes\n")
        self.fixture.list_host(_listing(units=("keep.service", "job.service")))
        self.assert_clean(self.fixture.run())

    def test_oneshot_type_and_remain_after_exit_with_spaces_around_equals(self) -> None:
        self.fixture.ship("job.service", "[Service]\nType = oneshot\nRemainAfterExit = yes\n")
        self.fixture.list_host(_listing(units=("keep.service", "job.service")))
        self.assert_clean(self.fixture.run())
        self.fixture.ship("job.service", "[Service]\nType = oneshot\n")
        problems = self.fixture.run()
        self.assertTrue(any("name=job.service" in line for line in problems))

    def test_last_run_timer_without_a_readme_row_is_red(self) -> None:
        self.fixture.ship("snds.timer")
        self.fixture.ship("snds.service")
        self.fixture.list_host(
            _listing(timers=(("snds.timer", "snds.service"),), outside=("snds.timer",))
        )
        self.fixture.readme({})
        problems = self.fixture.run()
        self.assertTrue(any("name=snds.timer" in line and "README" in line for line in problems))

    def test_last_run_timer_with_a_readme_row_passes(self) -> None:
        self.fixture.ship("snds.timer")
        self.fixture.ship("snds.service")
        self.fixture.list_host(
            _listing(timers=(("snds.timer", "snds.service"),), outside=("snds.timer",))
        )
        self.fixture.readme({"snds.timer": "its result depends on an outside feed"})
        self.assert_clean(self.fixture.run())

    def test_off_reason_is_refused_when_a_role_starts_the_unit_unconditionally(self) -> None:
        self.fixture.ship("other.service")
        self.fixture.explain("other.service", reason=f"off on {HOST}: nothing starts it")
        self.fixture.task(
            "- name: Start other\n  ansible.builtin.systemd_service:\n"
            "    name: other.service\n    state: started\n"
        )
        problems = self.fixture.run()
        self.assertTrue(
            any("name=other.service" in line and "starts it" in line for line in problems)
        )

    def test_off_reason_holds_when_the_start_is_conditional(self) -> None:
        self.fixture.ship("other.service")
        self.fixture.explain("other.service", reason=f"off on {HOST}: nothing starts it")
        self.fixture.task(
            "- name: Start other\n  ansible.builtin.systemd_service:\n"
            "    name: other.service\n    state: started\n  when: gate\n"
        )
        self.assert_clean(self.fixture.run())

    def test_template_with_hole_in_task_is_covered_by_listed_instance(self) -> None:
        self.fixture.task("- name: 'slot@{{ item }}.service'\n  ansible.builtin.systemd:\n")
        self.fixture.list_host(_listing(units=("keep.service", "slot@0.service")))
        self.assert_clean(self.fixture.run())

    def test_template_prefix_held_in_vars_covers_listed_instance(self) -> None:
        _write(self.fixture.root / VARS_FILE, "---\npfx: slot@\n")
        self.fixture.task("- name: '{{ pfx }}{{ item }}.service'\n  ansible.builtin.systemd:\n")
        self.fixture.list_host(_listing(units=("keep.service", "slot@0.service")))
        self.assert_clean(self.fixture.run())

    def test_listed_instance_with_no_template_prefix_is_red(self) -> None:
        _write(self.fixture.root / VARS_FILE, "---\npfx: other@\n")
        self.fixture.task("- name: '{{ pfx }}{{ item }}.service'\n  ansible.builtin.systemd:\n")
        self.fixture.list_host(_listing(units=("keep.service", "slot@0.service")))
        problems = self.fixture.run()
        self.assertTrue(any("name=slot@0.service" in line for line in problems))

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

    def test_active_delivered_unit_not_listed_is_red(self) -> None:
        self.fixture.ship("other.service")
        units = self._units_file({"unit": "other.service", "active": "active"})
        problems = self.fixture.run(units_file=units)
        self.assertTrue(
            any(
                "name=other.service" in line and "not listed" in line and "role=r" in line
                for line in problems
            )
        )

    def test_active_unnamed_unit_is_red_and_its_name_is_withheld(self) -> None:
        units = self._units_file({"unit": "stray.service", "active": "active"})
        problems = self.fixture.run(units_file=units)
        self.assertEqual(len(problems), 1)
        self.assertIn("1 active unit(s) the repository does not name", problems[0])
        self.assertNotIn("stray", "\n".join(problems))

    def test_active_unnamed_compose_slug_is_withheld(self) -> None:
        units = self._units_file({"unit": "branchleft-compose@tenantx.service", "active": "active"})
        problems = self.fixture.run(units_file=units)
        self.assertNotIn("tenantx", "\n".join(problems))
        self.assertEqual(len(problems), 1)

    def test_active_instance_of_a_delivered_template_is_withheld_by_template(self) -> None:
        self.fixture.ship("branchleft-spool-path@.service")
        units = self._units_file(
            {"unit": "branchleft-spool-path@tenantx.service", "active": "active"}
        )
        problems = self.fixture.run(units_file=units)
        text = "\n".join(problems)
        self.assertNotIn("tenantx", text)
        self.assertTrue(
            any(
                "branchleft-spool-path@(withheld).service" in line and "1 instance(s)" in line
                for line in problems
            )
        )

    def test_host_with_no_list_is_not_compared_whatever_its_units_file_holds(self) -> None:
        missing = self.fixture.root / "absent.json"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = health_lists.main(
                [
                    "check",
                    "--host",
                    "micros1",
                    "--units",
                    str(missing),
                    "--if-present",
                    "--round-trip",
                    "success",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("Not compared: host=micros1 has no health list", out.getvalue())

    def test_inactive_container_unit_not_listed_passes(self) -> None:
        path = self.fixture.root / "units.json"
        _write(
            path,
            json.dumps(
                {
                    "host": HOST,
                    "units": [
                        {"unit": "keep.service", "active": "active", "load": "loaded"},
                        {"unit": "stray.service", "active": "inactive", "load": "loaded"},
                    ],
                }
            ),
        )
        self.assert_clean(self.fixture.run(units_file=path))

    def test_container_with_no_active_unit_compared_nothing_is_red(self) -> None:
        units = self._units_file({"unit": "keep.service", "active": "inactive"})
        problems = self.fixture.run(units_file=units)
        self.assertEqual(len(problems), 1)
        self.assertIn("compared nothing", problems[0])

    def test_judged_line_counts_covered_and_new_without_names(self) -> None:
        path = self.fixture.root / "units.json"
        _write(
            path,
            json.dumps(
                {
                    "host": HOST,
                    "units": [
                        {"unit": "keep.service", "active": "active", "load": "loaded"},
                        {"unit": "stray.service", "active": "active", "load": "loaded"},
                    ],
                }
            ),
        )
        self.fixture.write_explained()
        line = health_lists.judged_line(self.fixture.root, path)
        self.assertEqual(
            line,
            f"judged: host={HOST}: the container shows 2 active unit(s) and timer(s); "
            "the list or the explained file covers 1, and 1 are new",
        )
        self.assertNotIn("stray", line)

    def test_judged_line_says_compared_nothing_for_zero_active(self) -> None:
        units = self._units_file({"unit": "keep.service", "active": "inactive"})
        self.fixture.write_explained()
        line = health_lists.judged_line(self.fixture.root, units)
        self.assertIn("0 active units or timers: compared nothing", line)

    def test_missing_units_file_is_red_when_round_trip_succeeded(self) -> None:
        missing = self.fixture.root / "absent.json"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = health_lists.main(
                [
                    "check",
                    "--host",
                    HOST,
                    "--units",
                    str(missing),
                    "--if-present",
                    "--round-trip",
                    "success",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("Red: the round trip succeeded but wrote no units.json", out.getvalue())

    def test_missing_units_file_is_not_compared_when_round_trip_failed(self) -> None:
        missing = self.fixture.root / "absent.json"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = health_lists.main(
                [
                    "check",
                    "--host",
                    HOST,
                    "--units",
                    str(missing),
                    "--if-present",
                    "--round-trip",
                    "failure",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("Not compared: the round trip wrote no units.json", out.getvalue())

    def test_units_without_round_trip_outcome_is_refused(self) -> None:
        missing = self.fixture.root / "absent.json"
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            health_lists.main(["check", "--host", HOST, "--units", str(missing)])

    def test_listed_unit_the_container_does_not_run_is_not_red(self) -> None:
        self.fixture.ship("gone.service")
        self.fixture.list_host(_listing(units=("keep.service", "gone.service")))
        units = self._units_file({"unit": "keep.service", "active": "active"})
        self.fixture.write_explained()
        problems, notes = health_lists.judge(self.fixture.root, hosts=(HOST,), units_file=units)
        self.assertEqual(problems, [])
        self.assertTrue(any("1 listed name(s) the container does not run" in n for n in notes))

    def test_units_file_for_another_host_is_red(self) -> None:
        units = self._units_file({"unit": "keep.service", "active": "active"}, host="ops1")
        problems = self.fixture.run(units_file=units)
        self.assertTrue(any("is for host=ops1" in line for line in problems))

    def test_empty_units_file_is_red(self) -> None:
        path = self.fixture.root / "units.json"
        _write(path, "")
        problems = self.fixture.run(units_file=path)
        self.assertTrue(any("the units file is empty" in line for line in problems))

    def test_units_file_without_units_list_is_red(self) -> None:
        path = self.fixture.root / "units.json"
        _write(path, json.dumps({"host": HOST}))
        problems = self.fixture.run(units_file=path)
        self.assertTrue(any("has no units list" in line for line in problems))

    def test_path_unit_in_container_is_not_judged(self) -> None:
        path = self.fixture.root / "units.json"
        _write(
            path,
            json.dumps(
                {
                    "host": HOST,
                    "units": [
                        {"unit": "keep.service", "active": "active", "load": "loaded"},
                        {"unit": "stray.path", "active": "active", "load": "loaded"},
                    ],
                }
            ),
        )
        self.assert_clean(self.fixture.run(units_file=path))

    def test_real_tree_passes(self) -> None:
        self.assertEqual(health_lists.check(health_lists.ROOT), [])

    def test_held_off_warmup_controller_is_explained_on_ops1_not_listed(self) -> None:
        # The role holds the timer off on ops1 (warmup_controller_timer_enabled is false), so the
        # gate would read a listed timer as red: both names are explained, and neither is listed.
        manifest = health_lists.load_list(health_lists.ROOT, "ops1")
        listed = {spec.timer for spec in manifest.timers} | set(manifest.units)
        explained = {
            (entry.host, entry.name): entry
            for entry in health_lists.load_explained(health_lists.ROOT)
        }
        for name in ("warmup-controller.timer", "warmup-controller.service"):
            self.assertNotIn(name, listed)
            self.assertIn(("ops1", name), explained)
            self.assertTrue(explained[("ops1", name)].reason.startswith("off on ops1:"))

    def test_demo_reaper_and_stop_units_are_explained_on_ops1_not_listed(self) -> None:
        # control_plane delivers both timers and both oneshots to ops1, held off by default
        # (their switches are false): each is explained as off, and none is listed.
        manifest = health_lists.load_list(health_lists.ROOT, "ops1")
        listed = {spec.timer for spec in manifest.timers} | set(manifest.units)
        explained = {
            (entry.host, entry.name): entry
            for entry in health_lists.load_explained(health_lists.ROOT)
        }
        for name in (
            "branchleft-demo-reaper.timer",
            "branchleft-demo-reaper.service",
            "branchleft-demo-stop.timer",
            "branchleft-demo-stop.service",
        ):
            self.assertNotIn(name, listed)
            self.assertIn(("ops1", name), explained)
            self.assertTrue(explained[("ops1", name)].reason.startswith("off on ops1:"))

    def test_media_backup_success_unit_is_explained_on_ops1_not_listed(self) -> None:
        # The success unit is installed only while media_backup is switched on, and ops1 is off by
        # default: it is explained as off, and not listed, so the gate does not read it as red.
        manifest = health_lists.load_list(health_lists.ROOT, "ops1")
        listed = {spec.timer for spec in manifest.timers} | set(manifest.units)
        explained = {
            (entry.host, entry.name): entry
            for entry in health_lists.load_explained(health_lists.ROOT)
        }
        name = "branchleft-media-backup-success.service"
        self.assertNotIn(name, listed)
        self.assertIn(("ops1", name), explained)
        self.assertTrue(explained[("ops1", name)].reason.startswith("off on ops1:"))

    def _units_file(self, entry: Mapping[str, str], host: str = HOST) -> Path:
        path = self.fixture.root / "units.json"
        _write(path, json.dumps({"host": host, "units": [dict(entry, load="loaded")]}))
        return path


if __name__ == "__main__":
    unittest.main()

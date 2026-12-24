"""Unit tests for the db1_backup_timers role's files, its pins and its schedule.

The role copies the unit files and fetches the programs from ghost-platform at a
pinned commit. These tests read the role's own files and its vars, and fail when a
unit names a program the role does not fetch, when the pins are not a full commit
and a digest per program, when a schedule value drifts from the runbook, or when a
program has crept back into the role as a copy.
"""

import re
import unittest
from pathlib import Path

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
VARS = ROLE / "vars" / "main.yml"
UNITS = FILES / "ghost-platform" / "db" / "provision"


def _list_under(key: str) -> list[str]:
    """Return the items of one YAML list in vars/main.yml, read as text."""
    items: list[str] = []
    inside = False
    for line in VARS.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{key}:"):
            inside = True
            continue
        if inside:
            match = re.match(r"^  - (\S+)\s*$", line)
            if match:
                items.append(match.group(1))
            elif line.strip():
                break
    return items


def _mapping_under(key: str) -> dict[str, str]:
    """Return the key and value pairs of one YAML mapping in vars/main.yml, read as text."""
    pairs: dict[str, str] = {}
    inside = False
    for line in VARS.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{key}:"):
            inside = True
            continue
        if inside:
            match = re.match(r"^  (\S+): (\S+)\s*$", line)
            if match:
                pairs[match.group(1)] = match.group(2)
            elif line.strip():
                break
    return pairs


def _scalar(key: str) -> str:
    """Return the value of one top-level scalar in vars/main.yml, read as text."""
    for line in VARS.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{key}:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"{key} is not set in vars/main.yml")


def _unit_value(unit: str, key: str) -> list[str]:
    """Return every value of one key in a unit file."""
    text = (UNITS / unit).read_text(encoding="utf-8")
    return [m.group(1).strip() for m in re.finditer(rf"^{key}=(.*)$", text, re.MULTILINE)]


class ScheduleTests(unittest.TestCase):
    def test_dump_timer_runs_at_0300_utc(self) -> None:
        self.assertEqual(_unit_value("branchleft-db-dump.timer", "OnCalendar"), ["*-*-* 03:00:00"])

    def test_prune_timer_runs_at_0345_utc(self) -> None:
        self.assertEqual(_unit_value("branchleft-db-prune.timer", "OnCalendar"), ["*-*-* 03:45:00"])

    def test_binlog_ship_timer_is_five_minutes_after_boot_then_every_fifteen(self) -> None:
        self.assertEqual(_unit_value("branchleft-db-binlog-ship.timer", "OnBootSec"), ["5min"])
        self.assertEqual(_unit_value("branchleft-db-binlog-ship.timer", "OnUnitActiveSec"), ["15min"])


class VerifyHoldsPastFirstElapseTests(unittest.TestCase):
    """The default scenario's verify must not pass before the binlog-ship timer has fired.

    The timer fires five minutes after boot. A quick harness run reaches verify first
    and never sees a timer that fails at its first elapse, so verify waits for the
    timer's own record of having fired, before it asserts on the timers.
    """

    VERIFY = ROLE / "molecule" / "default" / "verify.yml"

    def _tasks(self) -> list[dict[str, object]]:
        play = yaml.safe_load(self.VERIFY.read_text(encoding="utf-8"))[0]
        return list(play["tasks"])

    def test_verify_waits_for_the_binlog_ship_timer_to_fire_before_asking_systemd_for_the_timers(self) -> None:
        tasks = self._tasks()
        names = [str(task.get("name")) for task in tasks]
        wait = names.index("Wait until the binlog-ship timer has fired once")
        ask = names.index("Ask systemd for each timer")
        self.assertLess(wait, ask)
        task = tasks[wait]
        self.assertEqual(
            task["ansible.builtin.systemd_service"], {"name": "branchleft-db-binlog-ship.timer"}
        )
        self.assertIn("LastTriggerUSecMonotonic", str(task["until"]))
        # Retries times delay must cover the five minutes after boot with room to spare.
        self.assertGreaterEqual(int(str(task["retries"])) * int(str(task["delay"])), 480)


    def _until(self, status: dict[str, str]) -> object:
        """Evaluate the wait's `until` on a timer status, as Ansible would."""
        task = next(
            task
            for task in self._tasks()
            if task.get("name") == "Wait until the binlog-ship timer has fired once"
        )
        condition = " ".join(str(task["until"]).split())
        return jinja2.Environment().compile_expression(condition)(
            db1_backup_timers_verify_first_fire={"status": status}
        )

    def test_the_wait_reads_the_value_systemd_gives_not_a_number(self) -> None:
        # systemd gives a time span (seen in run 46159968444: "6min 435.801ms"), and a
        # timer that has not fired gives the string "0". `| int` turns every span into 0.
        self.assertTrue(
            self._until({"ActiveState": "active", "LastTriggerUSecMonotonic": "6min 435.801ms"})
        )
        self.assertTrue(
            self._until({"ActiveState": "active", "LastTriggerUSecMonotonic": "5min 12us"})
        )

    def test_the_wait_continues_while_an_active_timer_has_not_fired(self) -> None:
        for unfired in ("0", "0us", ""):
            self.assertFalse(
                self._until({"ActiveState": "active", "LastTriggerUSecMonotonic": unfired}), unfired
            )

    def test_the_wait_ends_on_a_timer_that_is_no_longer_active(self) -> None:
        self.assertTrue(
            self._until({"ActiveState": "failed", "LastTriggerUSecMonotonic": "0"})
        )


class DeliveryTests(unittest.TestCase):
    def test_every_listed_unit_is_a_file_in_the_vendored_provision_folder(self) -> None:
        for unit in _list_under("db1_backup_timers_units"):
            self.assertTrue((UNITS / unit).is_file(), unit)

    def test_every_program_a_service_runs_is_fetched(self) -> None:
        fetched = set(_list_under("db1_backup_timers_provision_files")) | set(
            _list_under("db1_backup_timers_recovery_files")
        )
        for unit in _list_under("db1_backup_timers_units"):
            if not unit.endswith(".service"):
                continue
            for exec_start in _unit_value(unit, "ExecStart"):
                program = Path(exec_start.split()[-1]).name
                self.assertIn(program, fetched, f"{unit} runs {program}, which the role does not fetch")

    def test_every_fetched_program_has_a_pinned_digest(self) -> None:
        digests = _mapping_under("db1_backup_timers_program_sha256")
        fetched = set(_list_under("db1_backup_timers_provision_files")) | set(
            _list_under("db1_backup_timers_recovery_files")
        )
        self.assertEqual(set(digests), fetched)
        for name, digest in digests.items():
            self.assertRegex(digest, r"^[0-9a-f]{64}$", name)


class DeliveryControlTests(unittest.TestCase):
    """The task that fetches a program checks its digest and sets its owner and mode.

    A fetch with no checksum, or with a mode other than 0644, still reads as a
    delivery. These tests fail on that, as the refusals scenario does on a host.
    """

    TASKS = ROLE / "tasks" / "main.yml"

    def _fetch_tasks(self) -> list[dict]:
        tasks = yaml.safe_load(self.TASKS.read_text(encoding="utf-8"))
        fetches = [task for task in tasks if "ansible.builtin.get_url" in task]
        self.assertEqual(len(fetches), 2, "expected one fetch task for provision and one for recovery")
        return fetches

    def test_every_fetch_is_checked_against_the_pinned_digest_of_its_item(self) -> None:
        for task in self._fetch_tasks():
            self.assertEqual(
                task["ansible.builtin.get_url"].get("checksum"),
                "sha256:{{ db1_backup_timers_program_sha256[item] }}",
                task["name"],
            )

    def test_every_fetch_is_root_owned_with_mode_0644(self) -> None:
        for task in self._fetch_tasks():
            args = task["ansible.builtin.get_url"]
            self.assertEqual(args.get("owner"), "root", task["name"])
            self.assertEqual(args.get("group"), "root", task["name"])
            self.assertEqual(args.get("mode"), "0644", task["name"])

    def test_every_fetch_is_skipped_only_in_check_mode(self) -> None:
        for task in self._fetch_tasks():
            self.assertEqual(task.get("when"), "not ansible_check_mode", task["name"])

    def test_the_fetches_loop_over_the_two_file_lists(self) -> None:
        loops = {task["loop"] for task in self._fetch_tasks()}
        self.assertEqual(
            loops,
            {"{{ db1_backup_timers_provision_files }}", "{{ db1_backup_timers_recovery_files }}"},
        )

    def test_provision_tenant_db_is_in_the_provision_list_with_its_digest(self) -> None:
        self.assertIn("provision_tenant_db.py", _list_under("db1_backup_timers_provision_files"))
        self.assertRegex(
            _mapping_under("db1_backup_timers_program_sha256")["provision_tenant_db.py"], r"^[0-9a-f]{64}$"
        )


class CheckModePlanTests(unittest.TestCase):
    """The fetches are skipped in check mode, so the plan must report what a real run would fetch.

    Without it a plan of a fresh host shows no program, and the db1_grants plan that follows has
    nothing to go on. The default scenario's converge runs that plan on a fresh host and requires
    provision_tenant_db.py among the changes; these read the tasks that make the report.
    """

    TASKS = ROLE / "tasks" / "main.yml"

    def _task(self, fragment: str) -> dict:
        tasks = yaml.safe_load(self.TASKS.read_text(encoding="utf-8"))
        found = [task for task in tasks if fragment in task["name"]]
        self.assertEqual(len(found), 1, fragment)
        return found[0]

    def test_the_look_at_each_program_runs_only_in_check_mode_over_both_lists(self) -> None:
        task = self._task("Look at each program a real run would fetch")
        self.assertEqual(task.get("when"), "ansible_check_mode")
        self.assertEqual(
            task["loop"], "{{ db1_backup_timers_provision_files + db1_backup_timers_recovery_files }}"
        )
        self.assertEqual(task["ansible.builtin.stat"].get("checksum_algorithm"), "sha256")

    def test_the_look_at_each_program_reads_the_directory_the_fetch_writes_to(self) -> None:
        path = self._task("Look at each program a real run would fetch")["ansible.builtin.stat"]["path"]
        self.assertIn("db1_backup_timers_provision_dir", path)
        self.assertIn("db1_backup_timers_recovery_dir", path)

    def test_the_report_is_a_change_for_a_missing_program_or_other_bytes_than_the_pinned_ones(self) -> None:
        task = self._task("Report each program a real run would fetch")
        self.assertEqual(task.get("when"), "ansible_check_mode")
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        changed = env.compile_expression(task["changed_when"])
        pins = {"a.py": "1" * 64}

        def decide(stat: dict) -> bool:
            return bool(changed(item={"item": "a.py", "stat": stat}, db1_backup_timers_program_sha256=pins))

        self.assertTrue(decide({"exists": False}), "a missing program is not reported as a change")
        self.assertTrue(decide({"exists": True, "checksum": "2" * 64}), "other bytes are not reported as a change")
        self.assertFalse(decide({"exists": True, "checksum": "1" * 64}), "the pinned bytes are reported as a change")


class PinTests(unittest.TestCase):
    def test_the_commit_is_a_full_forty_character_sha(self) -> None:
        self.assertRegex(_scalar("db1_backup_timers_source_sha"), r"^[0-9a-f]{40}$")

    def test_the_fetch_base_names_the_pinned_commit(self) -> None:
        self.assertIn("{{ db1_backup_timers_source_sha }}", _scalar("db1_backup_timers_ghost_raw_base"))
        self.assertIn("raw.githubusercontent.com/branchLeft/ghost-platform/", _scalar("db1_backup_timers_ghost_raw_base"))


class CrossRoleTests(unittest.TestCase):
    """db1_grants runs a program that this role delivers; the two roles' pins must agree."""

    GRANTS_VARS = ROLE.parent / "db1_grants" / "vars" / "main.yml"

    def _grants_list(self, key: str) -> list[str]:
        items: list[str] = []
        inside = False
        for line in self.GRANTS_VARS.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{key}:"):
                inside = True
                continue
            if inside:
                match = re.match(r"^  - (\S+)\s*$", line)
                if match:
                    items.append(match.group(1))
                elif line.strip():
                    break
        return items

    def _grants_mapping(self, key: str) -> dict[str, str]:
        pairs: dict[str, str] = {}
        inside = False
        for line in self.GRANTS_VARS.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{key}:"):
                inside = True
                continue
            if inside:
                match = re.match(r"^  (\S+): (\S+)\s*$", line)
                if match:
                    pairs[match.group(1)] = match.group(2)
                elif line.strip():
                    break
        return pairs

    def test_every_file_db1_grants_runs_is_delivered_here_at_the_same_digest(self) -> None:
        staged = self._grants_list("db1_grants_staged_files")
        self.assertTrue(staged, "db1_grants_staged_files is empty or not read")
        delivered = set(_list_under("db1_backup_timers_provision_files"))
        mine = _mapping_under("db1_backup_timers_program_sha256")
        theirs = self._grants_mapping("db1_grants_program_sha256")
        for name in staged:
            self.assertIn(name, delivered, f"db1_grants runs {name}, which this role does not deliver")
            self.assertIn(name, mine, f"{name} is delivered here with no pinned digest")
            self.assertEqual(mine[name], theirs.get(name), f"{name} is pinned to a different digest in db1_grants")

    def test_db1_grants_pins_the_commit_this_role_fetches_at(self) -> None:
        grants_commit = next(
            line.split(":", 1)[1].strip()
            for line in self.GRANTS_VARS.read_text(encoding="utf-8").splitlines()
            if line.startswith("db1_grants_source_commit:")
        )
        self.assertEqual(grants_commit, _scalar("db1_backup_timers_source_sha"))


if __name__ == "__main__":
    unittest.main()

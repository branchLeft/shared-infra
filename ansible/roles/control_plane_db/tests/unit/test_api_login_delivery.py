"""The provisioning API's login, through the delivery's gates, on the real task files.

The delivery (tasks/_deliver.yml) migrates a digest once: a marker says it is done. The API's login
is made by the principals step inside the same delivery, so a switch turned on after the migration
must still reach that step without running the migration again. These tests evaluate the real
`when:` expressions, and the real login check and the image check, with Ansible's templating.
Nothing of the conditions is copied into the test.

What is held: the block runs on a missing marker, and on a marker when the API's login is due
(switch on, password file absent) and not otherwise; the migration itself is gated on the marker;
the image must name the login before the principals step can make a password file for it; the server
must hold the login after that step, and a failure removes the password file this run made, and only
that."""

import unittest
from pathlib import Path
from typing import cast

from ansible.errors import AnsibleError
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import init_plugin_loader
from ansible.template import Templar, trust_as_template
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
DELIVER = ROLE / "tasks" / "_deliver.yml"
LOGIN = "portal_provisioning_api_login"

Task = dict[str, object]


def _deliver() -> list[Task]:
    loaded: object = YAML(typ="safe").load(DELIVER.read_text(encoding="utf-8"))
    if not isinstance(loaded, list):
        msg = "_deliver.yml is not a list of tasks"
        raise TypeError(msg)
    return cast("list[Task]", loaded)


def _walk(tasks: list[Task]) -> list[Task]:
    """Every task, including those inside blocks, rescue and always, in document order."""
    found: list[Task] = []
    for task in tasks:
        found.append(task)
        for key in ("block", "rescue", "always"):
            if isinstance(task.get(key), list):
                found.extend(_walk(cast("list[Task]", task[key])))
    return found


def _named(prefix: str) -> Task:
    for task in _walk(_deliver()):
        if str(task.get("name", "")).startswith(prefix):
            return task
    msg = f"no task named {prefix!r} in _deliver.yml"
    raise AssertionError(msg)


def _module(task: Task) -> tuple[str, object]:
    for key, value in task.items():
        if key.startswith("ansible.builtin.") or key.startswith("control_plane_db_"):
            return key, value
    msg = f"no module in task {task.get('name')}"
    raise AssertionError(msg)


def _templar(values: dict[str, object]) -> Templar:
    loader = DataLoader()
    loader.set_basedir(str(ROLE))
    return Templar(loader=loader, variables=values)


def _holds(values: dict[str, object], condition: object) -> bool:
    if condition is None:
        return True
    conditions = condition if isinstance(condition, list) else [condition]
    for item in conditions:
        value = _templar(values).template(trust_as_template("{{ " + str(item) + " }}"))
        if not value:
            return False
    return True


def _values(api: bool) -> dict[str, object]:
    """The role's variables with the API switch set, every template resolved by Ansible."""
    init_plugin_loader()
    values: dict[str, object] = {"role_path": str(ROLE)}
    loaded: object = YAML(typ="safe").load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    if isinstance(loaded, dict):
        values.update(cast("dict[str, object]", loaded))
    values["control_plane_db_api_enabled"] = api
    for _ in range(12):
        changed = False
        for name, value in list(values.items()):
            if isinstance(value, str) and "{{" in value:
                try:
                    resolved = _templar(values).template(trust_as_template(value))
                except AnsibleError:
                    continue
                if resolved != value:
                    values[name] = resolved
                    changed = True
        if not changed:
            break
    return values


class DeliveryGateTests(unittest.TestCase):
    """Which steps of the delivery run for each state of the marker, switch and password file."""

    def test_the_block_runs_when_the_marker_is_absent_or_the_api_login_is_due(self) -> None:
        block = _named("Migrate this image's database before the stack is moved onto it")
        due = _named("Note whether the provisioning API's login must be brought up by this run")
        cases = [
            # marker exists, api on, file absent: the login is due
            (True, True, False, True, "a marker with the API login due runs the login steps"),
            (True, True, True, False, "a marker with the API login's file present runs nothing"),
            (True, False, None, False, "a marker with the switch off runs nothing, as before"),
            (False, False, None, True, "no marker runs the delivery, as before"),
            (False, True, True, True, "no marker runs the delivery whatever the file"),
        ]
        for marker, api, cred, expect, why in cases:
            values = _values(api)
            values["control_plane_db_delivery_marker_stat"] = {"stat": {"exists": marker}}
            values["control_plane_db_api_credential_stat"] = (
                {"stat": {"exists": cred}} if cred is not None else {}
            )
            values["control_plane_db_controller_login_due"] = False
            values["control_plane_db_api_login_due"] = _templar(values).template(
                trust_as_template(
                    cast("dict[str, str]", _module(due)[1])["control_plane_db_api_login_due"]
                ),
            )
            with self.subTest(case=why):
                self.assertEqual(expect, _holds(values, block.get("when")), why)

    def test_the_migration_is_gated_on_the_marker_alone(self) -> None:
        migrate = _named("Run the migrate step's tasks on the staged copy")
        for marker, expect in ((False, True), (True, False)):
            values = _values(True)
            values["control_plane_db_delivery_marker_stat"] = {"stat": {"exists": marker}}
            values["control_plane_db_api_login_due"] = True
            with self.subTest(marker=marker):
                self.assertEqual(
                    expect,
                    _holds(values, migrate.get("when")),
                    "the migration must not run again once its marker exists, "
                    "even when the API login is due",
                )


class ImageAndServerTests(unittest.TestCase):
    """The image must name the login before the principals step; the server must hold it after."""

    def test_the_image_must_name_the_login_before_the_principals_step(self) -> None:
        names = [str(t.get("name", "")) for t in _walk(_deliver())]
        image = names.index("Refuse a portal image that does not name the provisioning API's login")
        principals = names.index(
            "Bring the database up to the principals the image's manifest names"
        )
        self.assertLess(
            image, principals, "the image check must come before any password file is made"
        )
        task = _named("Refuse a portal image that does not name the provisioning API's login")
        self.assertEqual(
            "{{ control_plane_db_api_login }}",
            cast("dict[str, str]", task["vars"])["control_plane_db_image_needle"],
        )
        self.assertEqual(LOGIN, _values(True)["control_plane_db_api_login"])
        for api, expect in ((True, True), (False, False)):
            with self.subTest(api=api):
                self.assertEqual(
                    expect,
                    _holds(_values(api), task.get("when")),
                    "the image check runs only with the API switch on",
                )

    def test_the_server_must_hold_the_login_after_the_principals_step(self) -> None:
        check = _named(
            "Check the provisioning API's login is on the server after the principals step"
        )
        inner = cast("list[Task]", check["block"])
        assertion = next(
            t for t in inner if str(t.get("name", "")).startswith("Refuse a database that lacks")
        )
        conditions = cast("dict[str, object]", assertion["ansible.builtin.assert"])["that"]
        for stdout, expect in (("1\n", True), ("0\n", False)):
            values = _values(True)
            values["control_plane_db_api_login_check"] = {"rc": 0, "stdout": stdout}
            with self.subTest(stdout=stdout):
                self.assertEqual(
                    expect,
                    _holds(values, conditions),
                    "the login must count as on the server only when the count is 1",
                )

    def test_a_failed_check_removes_the_password_file_only_when_this_run_made_it(self) -> None:
        check = _named(
            "Check the provisioning API's login is on the server after the principals step"
        )
        rescue = cast("list[Task]", check["rescue"])
        removal = next(
            t
            for t in rescue
            if str(t.get("name", "")).startswith("Take off the password file this run made")
        )
        for existed, expect, why in (
            (False, True, "a file this run made is taken off"),
            (True, False, "a file that was there before is never taken off"),
        ):
            values = _values(True)
            values["control_plane_db_api_credential_stat"] = {"stat": {"exists": existed}}
            with self.subTest(case=why):
                self.assertEqual(expect, _holds(values, removal.get("when")), why)


class FailedPrincipalsRunTests(unittest.TestCase):
    """A failed principals run must leave no password file, so the next apply delivers again."""

    def test_a_failed_principals_run_removes_the_password_file_this_run_made(self) -> None:
        wrapper = _named("Bring the database up to the principals the image's manifest names")
        rescue = cast("list[Task]", wrapper.get("rescue", []))
        removal = next(
            (
                t
                for t in rescue
                if str(t.get("name", "")).startswith(
                    "Take off the provisioning API's password file"
                )
            ),
            None,
        )
        self.assertIsNotNone(
            removal,
            "a principals run that fails must take off the password file this run made, "
            "or the next apply sees the file, skips delivery and reports success",
        )
        removal_task = cast("Task", removal)
        for existed, expect, why in (
            (False, True, "a file this run made is taken off"),
            (True, False, "a file that was there before is never taken off"),
        ):
            values = _values(True)
            values["control_plane_db_api_credential_stat"] = {"stat": {"exists": existed}}
            with self.subTest(case=why):
                self.assertEqual(expect, _holds(values, removal_task.get("when")), why)
        last = rescue[-1]
        self.assertIn(
            "ansible.builtin.fail",
            last,
            "the rescue must end by failing, or the apply goes on after a failed principals run",
        )


if __name__ == "__main__":
    unittest.main()

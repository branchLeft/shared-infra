"""The controller's login, from a host with no password file, through to the role that needs it.

ops1's image is already migrated, and provisioning_controller_host refuses the database switch while
the login's password file is absent. So the delivery must make that file on its own, and a plan,
which makes nothing, must not be refused for a file the apply would make. These tests evaluate the
real `when:` expressions of both roles with Ansible's templating.
"""

import unittest
from pathlib import Path
from typing import cast

from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from ruamel.yaml import YAML
from test_api_login_delivery import Task, _holds, _module, _named, _values, _walk

ROLE = Path(__file__).resolve().parents[2]
HOST = ROLE.parent / "provisioning_controller_host"
BLOCK = "Migrate this image's database before the stack is moved onto it"
REFUSAL = "Refuse the database switch while its login's secret file is missing"


def _yaml(path: Path) -> object:
    loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    return loaded


def _template(values: dict[str, object], text: str) -> object:
    templar = Templar(loader=DataLoader(), variables=values)
    result: object = templar.template(trust_as_template(text))
    return result


def _after_delivery_looked(*, file_exists: bool) -> dict[str, object]:
    """The variables on a migrated host once the delivery has looked for the two password files."""
    values = _values(api=True)
    values["control_plane_db_delivery_marker_stat"] = {"stat": {"exists": True}}
    values["control_plane_db_api_login_due"] = False
    values["control_plane_db_controller_credential_stat"] = {"stat": {"exists": file_exists}}
    # With no such task the fact stays unset, as on a play whose delivery never looks.
    title = "Note whether the controller's login must be brought up by this run"
    for note in _walk(cast("list[Task]", _yaml(ROLE / "tasks" / "_deliver.yml"))):
        if note.get("name") == title:
            facts = cast("dict[str, str]", _module(note)[1])
            values["control_plane_db_controller_login_due"] = _template(
                values, facts["control_plane_db_controller_login_due"]
            )
    return values


def _refuses(values: dict[str, object], *, check_mode: bool, file_exists: bool) -> bool:
    """Whether provisioning_controller_host stops the run, given what the delivery left behind."""
    role_vars = cast("dict[str, str]", _yaml(HOST / "vars" / "main.yml"))
    host = dict(values)
    host["ansible_check_mode"] = check_mode
    host["provisioning_controller_host_database_enabled"] = True
    name = "provisioning_controller_host_database_secret_due"
    if name in role_vars:
        host[name] = _template(host, role_vars[name])
    host["provisioning_controller_host_database_secret_stat"] = {
        "stat": {"exists": file_exists, "isreg": file_exists}
    }
    tasks = cast("list[Task]", _yaml(HOST / "tasks" / "main.yml"))
    task = next(t for t in _walk(tasks) if t.get("name") == REFUSAL)
    if not _holds(host, task.get("when")):
        return False
    assertion = cast("dict[str, object]", task["ansible.builtin.assert"])
    return not _holds(host, assertion["that"])


class ControllerLoginFromNoFileTests(unittest.TestCase):
    def test_a_migrated_host_with_no_file_delivers_the_login(self) -> None:
        values = _after_delivery_looked(file_exists=False)
        self.assertTrue(_holds(values, _named(BLOCK).get("when")))

    def test_a_migrated_host_with_the_file_delivers_nothing(self) -> None:
        values = _after_delivery_looked(file_exists=True)
        self.assertFalse(_holds(values, _named(BLOCK).get("when")))

    def test_the_plan_passes_with_no_file_and_an_apply_without_it_is_refused(self) -> None:
        values = _after_delivery_looked(file_exists=False)
        self.assertFalse(_refuses(values, check_mode=True, file_exists=False), "plan")
        self.assertTrue(_refuses(values, check_mode=False, file_exists=False), "apply")

    def test_a_plan_is_refused_when_no_delivery_would_make_the_file(self) -> None:
        values = _values(api=True)
        self.assertTrue(_refuses(values, check_mode=True, file_exists=False))

    def test_a_failed_run_removes_only_the_file_it_made(self) -> None:
        wrapper = _named("Bring the database up to the principals the image's manifest names")
        check = _named("Check the controller's login is on the server after the principals step")
        prefix = "Take off the controller's password file"
        for parent in (wrapper, check):
            task = next(
                t
                for t in cast("list[Task]", parent["rescue"])
                if str(t.get("name", "")).startswith(prefix)
            )
            for file_exists in (False, True):
                with self.subTest(block=parent["name"], existed=file_exists):
                    values = _after_delivery_looked(file_exists=file_exists)
                    self.assertEqual(not file_exists, _holds(values, task.get("when")))


if __name__ == "__main__":
    unittest.main()

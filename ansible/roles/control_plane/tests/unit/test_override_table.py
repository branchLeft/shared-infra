"""The compose override, followed through both task files for eight switch states.

The override file has two writers in this role: the socket delivery in tasks/main.yml, and the
approval-signing task file (tasks/_approval_signing.yml), which builds the document from the socket
override and adds the key's mount. These tests run the real task files in their order with Ansible's
own templating: every `when:` and the real document expression are evaluated, never copied. The file
system is a dictionary. What is asserted, for each state of the two socket switches and of approval
signing: whether the file exists at the end, and that every mount and secret the states expect is in
it.

They also hold two rules of the same task file: the provisioning API's password file is refused
before any socket is written, and a failed first start removes an override this run made new."""

import hashlib
import unittest
from pathlib import Path
from typing import cast

from ansible_values import ansible_value
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
TASKS_MAIN = ROLE / "tasks" / "main.yml"
TASKS_SIGN = ROLE / "tasks" / "_approval_signing.yml"

KEY = "/etc/branchleft/control-plane/approval-signing/key"
CONTROLLER_DB = "/var/lib/branchleft/control-plane-db-socket:/run/controller-socket"
API_DB = "/var/lib/branchleft/control-plane-db-api-socket:/run/provisioning-socket"
API_PROVISIONING = "/var/lib/branchleft/control-plane-db-api-socket:/run/provisioning-db-socket:ro"
KEY_PROVISIONING = f"{KEY}:/run/approval-signing/key:ro"
API_FILE_NAME = "provisioning-api-password"

# The states, as the switches are set. Each row: the controller's switch, the API's switch, approval
# signing, whether the override file must exist at the end, and every mount and secret that must
# be in it: (service, entry).
# A secret is (service, name) for the service's list and ("", name) for the top-level block.
TABLE: list[tuple[str, bool, bool, bool, bool, list[tuple[str, str]], list[tuple[str, str]]]] = [
    ("both off", False, False, False, False, [], []),
    (
        "API only",
        False,
        True,
        False,
        True,
        [("db", API_DB), ("provisioning", API_PROVISIONING)],
        [("provisioning", API_FILE_NAME), ("", API_FILE_NAME)],
    ),
    ("controller only", True, False, False, True, [("db", CONTROLLER_DB)], []),
    (
        "both",
        True,
        True,
        False,
        True,
        [("db", CONTROLLER_DB), ("db", API_DB), ("provisioning", API_PROVISIONING)],
        [("provisioning", API_FILE_NAME), ("", API_FILE_NAME)],
    ),
    ("both off, signing on", False, False, True, True, [("provisioning", KEY_PROVISIONING)], []),
    (
        "API only, signing on",
        False,
        True,
        True,
        True,
        [("db", API_DB), ("provisioning", API_PROVISIONING), ("provisioning", KEY_PROVISIONING)],
        [("provisioning", API_FILE_NAME), ("", API_FILE_NAME)],
    ),
    (
        "controller only, signing on",
        True,
        False,
        True,
        True,
        [("db", CONTROLLER_DB), ("provisioning", KEY_PROVISIONING)],
        [],
    ),
    (
        "both, signing on",
        True,
        True,
        True,
        True,
        [
            ("db", CONTROLLER_DB),
            ("db", API_DB),
            ("provisioning", API_PROVISIONING),
            ("provisioning", KEY_PROVISIONING),
        ],
        [("provisioning", API_FILE_NAME), ("", API_FILE_NAME)],
    ),
]

Task = dict[str, object]
MAIN_NAMES = (
    "Choose the compose override that matches the switches that are on",
    "Deliver the compose override that mounts the socket directories into the database",
    "Look at the compose override on a host where no socket is on",
    "Remove the compose override this role delivered when no socket is switched on",
    "Make the approval-signing key and its compose override, when the switch is on",
)


def _tasks(path: Path) -> list[Task]:
    loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, list):
        msg = f"{path} is not a list of tasks"
        raise TypeError(msg)
    return cast("list[Task]", loaded)


def _module(task: Task) -> tuple[str, object]:
    for key, value in task.items():
        if key.startswith("ansible.builtin.") or key.startswith("include"):
            return key, value
    msg = f"no module in task {task.get('name')}"
    raise AssertionError(msg)


def _holds(values: dict[str, object], condition: object) -> bool:
    if condition is None:
        return True
    conditions = condition if isinstance(condition, list) else [condition]
    for item in conditions:
        expression = str(item)
        value = ansible_value("{{ " + expression + " }}", values)
        if not value:
            return False
    return True


def _resolved(controller: bool, api: bool, signing: bool) -> dict[str, object]:
    """The role's variables with the switches set, every template resolved by Ansible itself."""
    values: dict[str, object] = {"role_path": str(ROLE)}
    for path in (
        ROLE / "defaults" / "main.yml",
        ROLE / "vars" / "main.yml",
        ROLES / "control_plane_db" / "vars" / "main.yml",
    ):
        loaded: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            values.update(cast("dict[str, object]", loaded))
    values["control_plane_db_controller_enabled"] = controller
    values["control_plane_db_api_enabled"] = api
    values["control_plane_approval_signing_enabled"] = signing
    for _ in range(12):
        changed = False
        for name, value in list(values.items()):
            if isinstance(value, str) and "{{" in value:
                try:
                    resolved = ansible_value(value, values)
                except AssertionError:
                    continue
                if resolved != value:
                    values[name] = resolved
                    changed = True
        if not changed:
            break
    return values


def _run(
    controller: bool, api: bool, signing: bool, initial: dict[str, str] | None = None
) -> dict[str, object]:
    """Follow the override file through the real task files. Returns the file system at the end."""
    values = _resolved(controller, api, signing)
    override = str(values["control_plane_controller_override_file"])
    files: dict[str, str] = dict(initial or {})
    main = _tasks(TASKS_MAIN)
    sign = _tasks(TASKS_SIGN)
    start = next(i for i, t in enumerate(main) if t.get("name") == MAIN_NAMES[0])
    for task in main[start:]:
        name = str(task.get("name", ""))
        if name not in MAIN_NAMES:
            continue
        if name == MAIN_NAMES[0]:
            values["control_plane_controller_override_source"] = _run_value(values, task)
            continue
        if name == MAIN_NAMES[1]:
            module, args = _module(task)
            if _holds(values, task.get("when")):
                source = ansible_value(cast("dict[str, str]", args)["src"], values)
                files[override] = (ROLE / "files" / str(source)).read_text(encoding="utf-8")
            continue
        if name == MAIN_NAMES[2]:
            present = override in files
            digest = hashlib.sha256(files[override].encode()).hexdigest() if present else ""
            if _holds(values, task.get("when")):
                values["control_plane_override_stat"] = {
                    "stat": {"exists": present, "checksum": digest}
                }
            continue
        if name == MAIN_NAMES[3]:
            if _holds(values, task.get("when")):
                files.pop(override, None)
            continue
        # The include of the approval-signing task file, in its own order.
        for sub in sign:
            sub_name = str(sub.get("name", ""))
            if sub_name.startswith("Remove the compose override when approval signing is off"):
                if _holds(values, sub.get("when")):
                    files.pop(override, None)
            elif sub_name.startswith("Work out the compose override with the key mount"):
                if _holds(values, sub.get("when")):
                    values["control_plane_override_document"] = _set_fact_value(values, sub)
            elif sub_name.startswith("Write the compose override that mounts the key"):
                if _holds(values, sub.get("when")):
                    _, args = _module(sub)
                    files[override] = str(
                        ansible_value(cast("dict[str, str]", args)["content"], values)
                    )
    return {"override": override, "files": files}


def _set_fact_value(values: dict[str, object], task: Task) -> object:
    """The value of a set_fact task, templated by Ansible (native when one expression)."""
    _, args = _module(task)
    (raw,) = [str(v) for v in cast("dict[str, object]", args).values()]
    return ansible_value(raw, values)


def _run_value(values: dict[str, object], task: Task) -> str:
    return str(_set_fact_value(values, task))


class OverrideTableTests(unittest.TestCase):
    """For each state: the file exists at the end as the table says; every entry is in it."""

    def test_an_earlier_shipped_override_is_removed_when_every_switch_is_off(self) -> None:
        """A host where an earlier run left the shipped override: all switches off removes it."""
        values = _resolved(False, False, False)
        override = str(values["control_plane_controller_override_file"])
        shipped = (ROLE / "files" / "stack/controller/compose.override.api.yml").read_text(
            encoding="utf-8"
        )
        result = _run(False, False, False, {override: shipped})
        self.assertNotIn(
            override,
            cast("dict[str, str]", result["files"]),
            "an override the role shipped must be removed once no socket is on",
        )

    def test_the_removal_takes_only_an_override_the_role_shipped(self) -> None:
        """With every socket off, the removal's guard takes the shipped file and leaves another."""
        removal = next(
            t for t in _tasks(TASKS_MAIN) if str(t.get("name", "")).startswith(MAIN_NAMES[3])
        )
        shipped = str(_resolved(False, False, False)["control_plane_override_shipped_checksums"])
        for checksum, expect, why in (
            (shipped.split()[0].strip("[],'\""), True, "a file the role shipped is taken off"),
            ("0" * 64, False, "a file the role did not ship is left alone"),
        ):
            values = _resolved(False, False, True)
            values["control_plane_override_stat"] = {"stat": {"exists": True, "checksum": checksum}}
            with self.subTest(case=why):
                self.assertEqual(expect, _holds(values, removal.get("when")), why)

    def test_each_state_leaves_the_override_as_the_table_says(self) -> None:
        for name, controller, api, signing, exists, mounts, secrets in TABLE:
            with self.subTest(state=name):
                result = _run(controller, api, signing)
                files = cast("dict[str, str]", result["files"])
                present = result["override"] in files
                self.assertEqual(
                    exists,
                    present,
                    f"{name}: the compose override must "
                    f"{'exist' if exists else 'be absent'} at the end",
                )
                if not present:
                    continue
                document = cast(
                    "dict[str, object]", YAML(typ="safe").load(files[str(result["override"])])
                )
                services = cast("dict[str, dict[str, object]]", document.get("services", {}))
                for service, entry in mounts:
                    volumes = [
                        str(v)
                        for v in cast("list[object]", services.get(service, {}).get("volumes", []))
                    ]
                    self.assertIn(
                        entry,
                        volumes,
                        f"{name}: the {service} service must keep the mount {entry} "
                        "(a list merge must not drop it)",
                    )
                for service, secret in secrets:
                    if service == "":
                        declared = cast("dict[str, object]", document.get("secrets", {}))
                        self.assertIn(
                            secret,
                            declared,
                            f"{name}: the top-level secret {secret} must be declared",
                        )
                    else:
                        listed = [
                            str(s)
                            for s in cast(
                                "list[object]", services.get(service, {}).get("secrets", [])
                            )
                        ]
                        self.assertIn(
                            secret, listed, f"{name}: {service} must keep the secret {secret}"
                        )


class PasswordRefusalFirstTests(unittest.TestCase):
    """The provisioning API's password file is refused before any socket is written."""

    def test_the_password_refusal_comes_before_every_socket_write(self) -> None:
        names = [str(t.get("name", "")) for t in _tasks(TASKS_MAIN)]
        refusal = next(
            i
            for i, n in enumerate(names)
            if n.startswith("Refuse the provisioning API's socket while its password file")
        )
        writes = [
            i
            for i, n in enumerate(names)
            if n.startswith(
                (
                    "Make the directory the database's controller socket",
                    "Make the directory the database's provisioning API socket",
                    "Deliver the compose override that mounts",
                )
            )
        ]
        self.assertTrue(writes, "the socket writes must be found")
        for index in writes:
            self.assertLess(
                refusal,
                index,
                f"the password refusal must come before {names[index]!r}: "
                "nothing may be written for the sockets first",
            )


class RescueRemovesNewOverrideTests(unittest.TestCase):
    """A failed first start removes an override this run made new; an old one is put back."""

    def _rescue_task(self) -> Task:
        for task in _tasks(TASKS_MAIN):
            rescue = task.get("rescue")
            if isinstance(rescue, list):
                for sub in cast("list[Task]", rescue):
                    if str(sub.get("name", "")).startswith(
                        "Remove the compose override this run made new"
                    ):
                        return sub
        msg = "the rescue must remove the override this run made new"
        raise AssertionError(msg)

    def test_the_rescue_removes_the_override_only_after_a_failed_start_of_a_new_one(self) -> None:
        task = self._rescue_task()
        values = _resolved(True, True, False)
        cases = [
            ({"rc": 1}, False, True, "a failed start of a new override removes it"),
            ({"rc": 0}, False, False, "a clean start keeps the override"),
            ({"rc": 1}, True, False, "an override that was there before is put back, not removed"),
        ]
        raw_failed = "{{ (control_plane_wrapper_start | default({})).rc | default(1) != 0 }}"
        for wrapper, existed, expect, why in cases:
            values["control_plane_wrapper_start"] = wrapper
            values["control_plane_override_before"] = {"stat": {"exists": existed}}
            values["control_plane_stack_start_failed"] = ansible_value(raw_failed, values)
            with self.subTest(case=why):
                self.assertEqual(expect, _holds(values, task.get("when")), why)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the approval-signing key the control_plane role makes on ops1.

The provisioning controller signs each promotion approval with an ed25519 key that the host makes,
once, and keeps. These tests read tasks/_approval_signing.yml, its compose override template and the
include in tasks/main.yml, and fail when a rule is lost: the key is made once and never rewritten;
its owner and mode let only the container's user read it; nothing from it is printed; a switch that
is on without a key refuses by name; and a switch that is off leaves the stack's compose file and
its render as they are on main (no override file, and compose.yml is not changed).
"""

import unittest
from pathlib import Path
from typing import cast

from jinja2 import Environment, StrictUndefined, select_autoescape
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "_approval_signing.yml"
MAIN = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
OVERRIDE_TEMPLATE = ROLE / "templates" / "compose.approval-signing.override.yml.j2"
COMPOSE = ROLE.parents[2] / "hetzner" / "control-plane" / "stack" / "compose.yml"

KEY = "/etc/branchleft/control-plane/approval-signing/key"
PUBLIC = "/etc/branchleft/approval-signing.pub"
MOUNT_TARGET = "/run/approval-signing/key"


Task = dict[str, object]


def _load(path: Path) -> list[Task]:
    document: object = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    if not isinstance(document, list):
        msg = f"{path} is not a list of tasks"
        raise TypeError(msg)
    return cast("list[Task]", document)


def _module(task: Task) -> tuple[str, Task]:
    for name, value in task.items():
        if name not in {"name", "when", "no_log", "diff", "register", "loop", "vars", "tags"}:
            return name, cast("Task", value) if isinstance(value, dict) else {"argv": value}
    msg = f"task has no module: {task}"
    raise AssertionError(msg)


def _argv(args: Task) -> list[str]:
    return [str(item) for item in cast("list[object]", args.get("argv", []))]


class KeyMadeOnceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = _load(TASKS)

    def test_the_key_is_made_by_ssh_keygen_with_a_creates_guard(self) -> None:
        makers = [
            t
            for t in self.tasks
            if _module(t)[0] == "ansible.builtin.command"
            and "ssh-keygen" in " ".join(_argv(_module(t)[1]))
            and "-t" in _argv(_module(t)[1])
        ]
        self.assertEqual(1, len(makers), "exactly one task makes the key")
        _, args = _module(makers[0])
        made = cast("Task", makers[0].get("args", {}))
        self.assertEqual(KEY, made.get("creates", args.get("creates")))
        self.assertIn("ed25519", _argv(args))
        self.assertIn("", _argv(args), "no passphrase")

    def test_no_task_writes_the_key_from_content(self) -> None:
        for task in self.tasks:
            module, args = _module(task)
            if module in {"ansible.builtin.copy", "ansible.builtin.template"}:
                self.assertNotEqual(KEY, args.get("dest"), task.get("name"))

    def test_the_maker_and_the_reader_of_the_key_never_print_it(self) -> None:
        for task in self.tasks:
            text = str(task)
            if KEY in text or "ssh-keygen" in text:
                self.assertIs(True, task.get("no_log"), task.get("name"))
                self.assertIs(False, task.get("diff"), task.get("name"))


class KeyOwnerAndModeTests(unittest.TestCase):
    def test_the_key_is_read_only_by_the_container_user(self) -> None:
        tasks = _load(TASKS)
        keyed = [
            _module(t)[1]
            for t in tasks
            if _module(t)[0] == "ansible.builtin.file" and _module(t)[1].get("path") == KEY
        ]
        self.assertEqual(1, len(keyed))
        self.assertEqual("1000", str(keyed[0]["owner"]))
        self.assertEqual("1000", str(keyed[0]["group"]))
        self.assertEqual("0400", str(keyed[0]["mode"]))

    def test_the_public_half_is_published_at_its_fixed_path_as_0644(self) -> None:
        tasks = _load(TASKS)
        published = [
            _module(t)[1]
            for t in tasks
            if _module(t)[0] == "ansible.builtin.copy" and _module(t)[1].get("dest") == PUBLIC
        ]
        self.assertEqual(1, len(published))
        self.assertEqual("0644", str(published[0]["mode"]))
        self.assertEqual("root", published[0]["owner"])


class RefusalTests(unittest.TestCase):
    def test_on_without_the_key_the_role_refuses_and_names_it(self) -> None:
        tasks = _load(TASKS)
        refusals = [t for t in tasks if _module(t)[0] == "ansible.builtin.assert"]
        self.assertEqual(1, len(refusals))
        fail_msg = str(_module(refusals[0])[1].get("fail_msg", ""))
        self.assertIn("control_plane_approval_signing_enabled", str(refusals[0]))
        self.assertIn("APPROVAL_SIGNING_KEY_FILE", fail_msg)


class OffMeansIdenticalTests(unittest.TestCase):
    def test_the_override_is_written_only_when_on_and_removed_when_off(self) -> None:
        tasks = _load(TASKS)
        override = "{{ control_plane_project_dir }}/compose.override.yml"
        writes = [t for t in tasks if _module(t)[1].get("dest") == override]
        removes = [t for t in tasks if _module(t)[1].get("path") == override]
        self.assertEqual(1, len(writes))
        self.assertEqual(1, len(removes))
        self.assertEqual("absent", _module(removes[0])[1].get("state"))
        self.assertIn(
            "not (control_plane_approval_signing_enabled | bool)", str(removes[0].get("when"))
        )
        self.assertIn("control_plane_approval_signing_enabled | bool", str(writes[0].get("when")))

    def test_the_compose_file_is_not_changed_by_this_role(self) -> None:
        self.assertNotIn("approval", COMPOSE.read_text(encoding="utf-8").lower())

    def test_the_default_switch_is_off(self) -> None:
        loaded = YAML(typ="safe").load(DEFAULTS.read_text(encoding="utf-8"))
        self.assertIs(False, loaded["control_plane_approval_signing_enabled"])

    def test_the_include_sits_after_the_stack_dirs_and_before_the_compose_delivery(self) -> None:
        text = MAIN.read_text(encoding="utf-8")
        include = text.index("_approval_signing.yml")
        self.assertLess(text.index("Create the subdirectories of the stack"), include)
        self.assertLess(include, text.index("Deliver the stack's compose files"))
        self.assertIn("control_plane_approval_signing_enabled", text[include - 500 : include + 200])


class OverrideRenderTests(unittest.TestCase):
    def render(self) -> dict[str, object]:
        env = Environment(
            undefined=StrictUndefined, autoescape=select_autoescape(default_for_string=False)
        )
        text = env.from_string(OVERRIDE_TEMPLATE.read_text(encoding="utf-8")).render(
            control_plane_approval_signing_key_file=KEY,
        )
        document: object = YAML(typ="safe").load(text)
        return cast("dict[str, object]", document)

    def test_only_the_provisioning_service_is_named(self) -> None:
        self.assertEqual({"provisioning"}, set(cast("Task", self.render()["services"])))

    def test_the_service_gets_the_switch_the_file_and_one_read_only_mount(self) -> None:
        service = cast("Task", cast("Task", self.render()["services"])["provisioning"])
        self.assertEqual(
            {"APPROVAL_SIGNING_ENABLED": "on", "APPROVAL_SIGNING_KEY_FILE": MOUNT_TARGET},
            service["environment"],
        )
        self.assertEqual([f"{KEY}:{MOUNT_TARGET}:ro"], service["volumes"])


SOCKET_OVERRIDE = (
    ROLE.parents[2] / "hetzner" / "control-plane" / "stack" / "controller" / "compose.override.yml"
)
SOCKET_MOUNT = "/var/lib/branchleft/control-plane-db-socket:/run/controller-socket"


class BothSwitchesTests(unittest.TestCase):
    """Both switches on at once: the one compose override Compose reads must keep both mounts.

    The controller's socket override and the approval-signing override are delivered to the same
    path (Compose merges only compose.override.yml when no -f is given), so the approval write must
    carry the socket mount too, or the database never mounts the socket directory.
    """

    def test_the_approval_write_is_built_from_the_controllers_override_when_its_switch_is_on(
        self,
    ) -> None:
        tasks = _load(TASKS)
        built = [
            t
            for t in tasks
            if "control_plane_override_document" in str(t)
            and "control_plane_controller_override_source" in str(t)
            and "combine" in str(t)
        ]
        self.assertEqual(1, len(built), "one task builds the merged override from both features")
        self.assertIn("if (control_plane_any_socket_enabled | bool) else {}", str(built[0]))

    def test_the_approval_remove_keeps_the_override_while_any_socket_is_on(self) -> None:
        tasks = _load(TASKS)
        remove = [t for t in tasks if _module(t)[1].get("state") == "absent"]
        self.assertEqual(1, len(remove))
        self.assertEqual(
            [
                "not (control_plane_approval_signing_enabled | bool)",
                "not (control_plane_any_socket_enabled | bool)",
            ],
            remove[0].get("when"),
        )

    def test_merged_document_keeps_both_mounts_and_the_switch(self) -> None:
        controller = cast(
            "Task", YAML(typ="safe").load(SOCKET_OVERRIDE.read_text(encoding="utf-8"))
        )
        approval = OverrideRenderTests().render()

        def merge(base: Task, extra: Task) -> Task:
            out = dict(base)
            for key, value in extra.items():
                if isinstance(value, dict) and isinstance(out.get(key), dict):
                    out[key] = merge(cast("Task", out[key]), cast("Task", value))
                else:
                    out[key] = value
            return out

        document = merge(controller, approval)
        services = cast("Task", document["services"])
        db = cast("Task", services["db"])
        provisioning = cast("Task", services["provisioning"])
        self.assertIn(SOCKET_MOUNT, cast("list[str]", db["volumes"]))
        self.assertEqual([f"{KEY}:{MOUNT_TARGET}:ro"], provisioning["volumes"])
        self.assertEqual(
            "on", cast("Task", provisioning["environment"])["APPROVAL_SIGNING_ENABLED"]
        )


if __name__ == "__main__":
    unittest.main()

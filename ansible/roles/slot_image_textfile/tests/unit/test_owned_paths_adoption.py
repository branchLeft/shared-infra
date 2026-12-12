"""How this role uses the owned_paths module, run on a throwaway host with no container.

The role's task file is replayed: each ``owned_paths`` task is rendered from the role's own vars
and run through the module's Ansible entry point, and each ``copy`` task places the role's own
files. The two directories the role writes into are moved under a temporary directory; nothing
else about the paths, the roots or the declared list is changed. So a change to the role's list,
roots or task order turns a test here red, and the container scenario proves the same on systemd.

What is held:

- the bytes of the manifest, with its ``status`` and ``reason`` keys, are frozen;
- the first run on a host with no manifest removes nothing, whatever is already in the roots;
- a release that stops declaring one path removes exactly that file, and nothing else;
- a path outside the roots, or under them with a name the roots do not allow, is refused.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import owned_paths as module
import yaml
from ansible.module_utils.testing import patch_module_args
from jinja2.nativetypes import NativeEnvironment

ROLE = Path(__file__).resolve().parents[2]
SBIN = "/usr/local/sbin"
UNIT_DIR = "/etc/systemd/system"
PROGRAM = f"{SBIN}/branchleft-slot-image-textfile"
SERVICE = f"{UNIT_DIR}/branchleft-slot-image-textfile.service"
TIMER = f"{UNIT_DIR}/branchleft-slot-image-textfile.timer"
SHA = hashlib.sha256(b"x").hexdigest()

# Format 1 of the manifest as this role writes it: its three paths, one path a later release
# declared and a run died before recording (status pending, no hash), and one a sweep refused to
# remove while it still existed (status retained, with its reason). The keys are sorted, the
# entries are sorted by path, and there is no timestamp. Changing a byte here is a change to what
# hosts hold, so it is a change of the format number in the module, never an edit of this text.
GOLDEN = "\n".join(
    [
        "{",
        '  "entries": [',
        "    {",
        '      "kind": "unit",',
        '      "path": "/etc/systemd/system/branchleft-slot-image-textfile-old.service",',
        '      "reason": "unit_not_stopped",',
        f'      "sha256": "{SHA}",',
        '      "status": "retained"',
        "    },",
        "    {",
        '      "kind": "unit",',
        '      "path": "/etc/systemd/system/branchleft-slot-image-textfile.service",',
        f'      "sha256": "{SHA}"',
        "    },",
        "    {",
        '      "kind": "unit",',
        '      "path": "/etc/systemd/system/branchleft-slot-image-textfile.timer",',
        f'      "sha256": "{SHA}"',
        "    },",
        "    {",
        '      "kind": "file",',
        '      "path": "/usr/local/sbin/branchleft-slot-image-textfile",',
        f'      "sha256": "{SHA}"',
        "    },",
        "    {",
        '      "kind": "file",',
        '      "path": "/usr/local/sbin/branchleft-slot-image-textfile-next",',
        '      "status": "pending"',
        "    }",
        "  ],",
        '  "format": 1,',
        '  "owner": "slot_image_textfile"',
        "}",
        "",
    ]
).encode()


class RoleFailedError(Exception):
    """A task of the role failed, as it would stop the run on a host."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ShapeError(TypeError):
    """A value in a file the test reads is not the shape the test expects."""

    def __init__(self, expected: str, found: object) -> None:
        super().__init__(f"expected {expected}, found {found!r}")


class TaskShapeError(ValueError):
    """A task does not name exactly one module."""

    def __init__(self, keys: Sequence[str], modules: int) -> None:
        super().__init__(f"a task names {modules} modules: {sorted(keys)}")


def as_mapping(value: object) -> dict[str, object]:
    """Return the mapping, with text keys.

    Raises:
        ShapeError: the value is not a mapping.
    """
    if not isinstance(value, dict):
        raise ShapeError("mapping", value)
    return {str(key): item for key, item in value.items()}


def as_list(value: object) -> list[object]:
    """Return the list.

    Raises:
        ShapeError: the value is not a list.
    """
    if not isinstance(value, list):
        raise ShapeError("list", value)
    return list(value)


def as_text(value: object) -> str:
    """Return the text.

    Raises:
        ShapeError: the value is not text.
    """
    if not isinstance(value, str):
        raise ShapeError("text", value)
    return value


def role_tasks() -> list[dict[str, object]]:
    document = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    return [as_mapping(task) for task in as_list(document)]


def task_module(task: Mapping[str, object]) -> str:
    """Return the module a task calls: the one key that is not a keyword.

    Raises:
        TaskShapeError: the task has no such key or more than one.
    """
    keywords = {"name", "register", "loop", "loop_control", "when", "notify", "tags", "vars"}
    names = [key for key in task if key not in keywords]
    if len(names) != 1:
        raise TaskShapeError(list(task), len(names))
    return names[0]


class Host(unittest.TestCase):
    """A throwaway host: the role's two directories, a manifest directory, and a replay."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.sbin = self.tmp / "usr" / "local" / "sbin"
        self.units = self.tmp / "etc" / "systemd" / "system"
        self.elsewhere = self.tmp / "elsewhere"
        for directory in (self.sbin, self.units, self.elsewhere):
            directory.mkdir(parents=True)
        self.settings = module.Settings(self.tmp / "manifests", os.getuid(), os.getgid())
        self.environment = NativeEnvironment()
        self.environment.filters["basename"] = os.path.basename
        self.vars = as_mapping(
            self.moved(yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8")))
        )

    def moved(self, value: object) -> object:
        """Return the value with the role's two directories moved under the temporary one."""
        if isinstance(value, str):
            for old, new in ((SBIN, self.sbin), (UNIT_DIR, self.units)):
                if value == old or value.startswith(old + "/"):
                    return str(new) + value[len(old) :]
            return value
        if isinstance(value, list):
            return [self.moved(item) for item in value]
        if isinstance(value, dict):
            return {key: self.moved(item) for key, item in value.items()}
        return value

    def render(self, value: object, context: Mapping[str, object]) -> object:
        """Return the value with every template in it resolved, to the type it names."""
        if isinstance(value, str):
            if "{{" not in value:
                return value
            # A variable can hold a structure whose own strings are templates, so what a template
            # makes is rendered again, as Ansible does.
            return self.render(self.environment.from_string(value).render(dict(context)), context)
        if isinstance(value, list):
            return [self.render(item, context) for item in value]
        if isinstance(value, dict):
            return {key: self.render(item, context) for key, item in value.items()}
        return value

    def run_module(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Run the module as Ansible would, with the manifest directory moved; return its JSON."""
        buffer = io.StringIO()
        with (
            mock.patch.object(module, "DEFAULT", self.settings),
            patch_module_args(dict(arguments)),
            contextlib.redirect_stdout(buffer),
            contextlib.suppress(SystemExit),
        ):
            module.main()
        document: dict[str, object] = json.loads(buffer.getvalue())
        return document

    def copy(self, task: Mapping[str, object], context: dict[str, object]) -> None:
        """Place the files of one ``copy`` task, from the role's own files/ directory.

        The task's ``when`` is read as Ansible reads it, against the variables resolved first.
        """
        body = as_mapping(task[task_module(task)])
        resolved = {key: self.render(value, context) for key, value in context.items()}
        items: list[object] = [None]
        if "loop" in task:
            items = as_list(self.render(task["loop"], resolved))
        for item in items:
            local = {**resolved, "item": item}
            if "when" in task:
                condition = self.environment.compile_expression(as_text(task["when"]))
                if not condition(local):
                    continue
            source = ROLE / "files" / as_text(self.render(body["src"], local))
            target = Path(as_text(self.render(body["dest"], local)))
            shutil.copyfile(source, target)

    def replay(self, overrides: Mapping[str, object] | None = None) -> dict[str, object]:
        """Run the role's task file once; return the variables its tasks registered.

        ``overrides`` stand for a release that declares something else: an ``include_role`` var
        outranks the role's own, as an older or newer release's file does.

        Raises:
            RoleFailedError: a module task failed.
        """
        context: dict[str, object] = {**self.vars, **(overrides or {})}
        for task in role_tasks():
            kind = task_module(task)
            if kind == "owned_paths":
                answer = self.run_module(as_mapping(self.render(task[kind], context)))
                if answer.get("failed"):
                    raise RoleFailedError(as_text(answer["msg"]))
                if "register" in task:
                    context[as_text(task["register"])] = answer
            elif kind == "ansible.builtin.copy":
                self.copy(task, context)
        return context

    def declared(self, *drop: str) -> list[object]:
        """Return the role's declared list, with the named paths left out."""
        rendered = as_list(self.render(self.vars["slot_image_textfile_declared"], self.vars))
        return [item for item in rendered if as_mapping(item)["path"] not in drop]

    def plant(self, directory: Path, name: str, text: str = "stranger\n") -> Path:
        path = directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def stranger_paths(self) -> list[Path]:
        """Plant files that no release of this role delivers, and return them."""
        return [
            self.plant(self.sbin, "branchleft-slot-image-textfile-old"),
            self.plant(self.units, "branchleft-slot-image-textfile-old.service"),
            self.plant(self.sbin, "other-tool"),
            self.plant(self.units, "other.service"),
        ]

    def manifest(self) -> dict[str, dict[str, str]]:
        """The manifest on the host, by path."""
        raw = module.manifest_path(self.settings, "slot_image_textfile").read_bytes()
        entries = as_list(as_mapping(json.loads(raw))["entries"])
        return {
            as_text(as_mapping(entry)["path"]): {
                key: as_text(item) for key, item in as_mapping(entry).items()
            }
            for entry in entries
        }

    def result(self, context: Mapping[str, object], name: str) -> dict[str, object]:
        return as_mapping(context[f"slot_image_textfile_{name}"])

    def tree(self) -> dict[str, str]:
        """Every path under the two directories with its content."""
        return {
            str(path): path.read_text(encoding="utf-8")
            for top in (self.sbin, self.units)
            for path in sorted(top.rglob("*"))
        }

    def expected(self, *names: str) -> list[str]:
        """The temporary host's path of each of the role's real paths, in the order given."""
        return [str(as_text(self.moved(name))) for name in names]


class FirstRun(Host):
    def test_a_host_with_no_manifest_has_nothing_removed(self) -> None:
        strangers = self.stranger_paths()
        context = self.replay()
        for name in ("plan", "apply"):
            answer = self.result(context, name)
            self.assertTrue(answer["first_run"], name)
            for key in ("to_remove", "to_quarantine", "units_to_stop", "gone", "refused"):
                self.assertEqual(answer[key], [], f"{name} {key}")
        self.assertTrue(all(path.exists() for path in strangers))
        self.assertEqual(
            sorted(self.manifest()), sorted(self.expected(PROGRAM, SERVICE, TIMER)), "adopted"
        )

    def test_the_paths_a_host_already_has_are_adopted_and_not_removed(self) -> None:
        # What app1 holds before the role records anything: the three paths, from an older copy.
        old = self.expected(PROGRAM, SERVICE, TIMER)
        for path in old:
            Path(path).write_text("an older release\n", encoding="utf-8")
        context = self.replay()
        self.assertEqual(self.result(context, "apply")["to_remove"], [])
        for path in old:
            self.assertNotEqual(Path(path).read_text(encoding="utf-8"), "an older release\n")
        recorded = self.manifest()
        program = Path(self.expected(PROGRAM)[0])
        self.assertEqual(
            recorded[str(program)],
            {
                "kind": "file",
                "path": str(program),
                "sha256": hashlib.sha256(program.read_bytes()).hexdigest(),
            },
        )

    def test_a_second_run_changes_nothing_on_the_host_or_in_the_manifest(self) -> None:
        self.replay()
        first = (
            self.tree(),
            module.manifest_path(self.settings, "slot_image_textfile").read_bytes(),
        )
        context = self.replay()
        second = (
            self.tree(),
            module.manifest_path(self.settings, "slot_image_textfile").read_bytes(),
        )
        self.assertEqual(first, second)
        self.assertFalse(self.result(context, "apply")["to_remove"])


class DroppedPath(Host):
    """A release that stops declaring one path removes that file on the next run, and no other."""

    def drop(self, real: str, *, unit: bool) -> None:
        strangers = self.stranger_paths()
        self.replay()
        before = self.tree()
        gone = self.expected(real)[0]
        others = [path for path in self.expected(PROGRAM, SERVICE, TIMER) if path != gone]

        context = self.replay({"slot_image_textfile_declared": self.declared(gone)})

        self.assertEqual(
            self.result(context, "plan")["units_to_stop"],
            ([os.path.basename(gone)] if unit else []),
        )
        self.assertEqual(self.result(context, "apply")["to_remove"], [gone])
        self.assertEqual(self.result(context, "apply")["to_quarantine"], [])
        self.assertEqual(self.result(context, "apply")["refused"], [])
        self.assertFalse(Path(gone).exists())
        after = self.tree()
        self.assertEqual({path: text for path, text in before.items() if path != gone}, after)
        self.assertTrue(all(path.exists() for path in strangers))
        self.assertEqual(sorted(self.manifest()), sorted(others))

        # The release that declares the path again puts it back.
        self.replay()
        self.assertEqual(self.tree(), before)

    def test_dropping_the_timer_removes_the_timer_and_stops_it_first(self) -> None:
        self.drop(TIMER, unit=True)

    def test_dropping_the_service_removes_the_service_and_stops_it_first(self) -> None:
        self.drop(SERVICE, unit=True)

    def test_dropping_the_program_removes_the_program_alone(self) -> None:
        self.drop(PROGRAM, unit=False)

    def test_a_unit_is_not_removed_unless_the_role_says_it_stopped_it(self) -> None:
        self.replay()
        timer = self.expected(TIMER)[0]
        answer = self.run_module(
            {
                "state": "apply",
                "owner": "slot_image_textfile",
                "roots": self.render(self.vars["slot_image_textfile_roots"], self.vars),
                "declared": self.declared(timer),
                "stopped_units": [],
            }
        )
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["refused"], [{"path": timer, "reason": "unit_not_stopped"}])
        self.assertTrue(Path(timer).exists())


class Refusals(Host):
    def test_a_declared_path_outside_the_roots_stops_the_run_and_touches_nothing(self) -> None:
        canary = self.plant(self.elsewhere, "canary")
        outside = [*self.declared(), {"path": str(canary), "kind": "file"}]
        with self.assertRaises(RoleFailedError) as raised:
            self.replay({"slot_image_textfile_declared": outside})
        self.assertIn(str(canary), raised.exception.message)
        self.assertTrue(canary.exists())
        self.assertEqual(self.tree(), {})

    def test_a_listed_path_outside_the_roots_is_refused_and_kept(self) -> None:
        self.replay()
        canary = self.plant(self.elsewhere, "canary")
        self.add_entry(module.Entry(str(canary), "file", sha256=SHA))
        context = self.replay()
        self.assertEqual(
            self.result(context, "apply")["refused"],
            [{"path": str(canary), "reason": "outside_roots"}],
        )
        self.assertEqual(self.result(context, "apply")["to_remove"], [])
        self.assertTrue(canary.exists())

    def test_a_listed_path_under_a_root_with_another_name_is_refused_and_kept(self) -> None:
        self.replay()
        other = self.plant(self.sbin, "other-tool")
        self.add_entry(module.Entry(str(other), "file", sha256=SHA))
        context = self.replay()
        self.assertEqual(
            self.result(context, "apply")["refused"],
            [{"path": str(other), "reason": "name_not_allowed"}],
        )
        self.assertTrue(other.exists())

    def test_a_root_is_not_removed_when_the_role_stops_declaring_everything(self) -> None:
        self.replay()
        self.replay({"slot_image_textfile_declared": []})
        self.assertTrue(self.sbin.is_dir())
        self.assertTrue(self.units.is_dir())

    def add_entry(self, entry: module.Entry) -> None:
        """List one more path in the manifest, as an older release's run would have left it."""
        manifest = module.read_manifest(self.settings, "slot_image_textfile")
        self.assertIsNotNone(manifest)
        kept = () if manifest is None else manifest.entries
        module.write_manifest(self.settings, "slot_image_textfile", [*kept, entry])


class FrozenBytes(unittest.TestCase):
    def test_the_manifest_bytes_are_frozen_with_status_and_reason(self) -> None:
        entries = (
            module.Entry(f"{SBIN}/branchleft-slot-image-textfile-next", "file", status="pending"),
            module.Entry(PROGRAM, "file", sha256=SHA),
            module.Entry(TIMER, "unit", sha256=SHA),
            module.Entry(SERVICE, "unit", sha256=SHA),
            module.Entry(
                f"{UNIT_DIR}/branchleft-slot-image-textfile-old.service",
                "unit",
                sha256=SHA,
                status="retained",
                reason="unit_not_stopped",
            ),
        )
        self.assertEqual(module.encode("slot_image_textfile", entries), GOLDEN)
        read = module.decode("slot_image_textfile", GOLDEN, Path("golden"))
        self.assertEqual(len(read.entries), 5)
        self.assertEqual(module.encode("slot_image_textfile", read.entries), GOLDEN)


class Declaration(Host):
    def test_every_declared_path_is_in_a_root_under_its_prefix(self) -> None:
        roots = tuple(
            module.Root(
                as_text(as_mapping(root)["path"]),
                tuple(as_text(prefix) for prefix in as_list(as_mapping(root)["name_prefixes"])),
            )
            for root in as_list(self.render(self.vars["slot_image_textfile_roots"], self.vars))
        )
        declared = self.declared()
        self.assertEqual(len(declared), 3)
        for item in declared:
            path = as_text(as_mapping(item)["path"])
            self.assertIsInstance(module.root_for(path, roots), module.Root, path)

    def test_the_declared_list_is_the_program_and_the_units_the_tasks_place(self) -> None:
        program = as_text(self.render(self.vars["slot_image_textfile_program"], self.vars))
        names = as_list(self.render(self.vars["slot_image_textfile_unit_names"], self.vars))
        unit_dir = as_text(self.vars["slot_image_textfile_unit_dir"])
        declared = [as_mapping(item) for item in self.declared()]
        self.assertEqual(
            [(item["path"], item["kind"]) for item in declared],
            [(program, "file"), *((f"{unit_dir}/{name}", "unit") for name in names)],
        )
        self.assertEqual(program, str(self.sbin / "branchleft-slot-image-textfile"))
        for name in names:
            self.assertTrue((ROLE / "files" / as_text(name)).is_file(), name)

    def test_every_placement_runs_only_for_a_declared_path(self) -> None:
        copies = [task for task in role_tasks() if task_module(task) == "ansible.builtin.copy"]
        self.assertEqual(len(copies), 2)
        for task in copies:
            self.assertIn("slot_image_textfile_declared", as_text(task["when"]), task["name"])
            body = as_mapping(task["ansible.builtin.copy"])
            if "loop" not in task:
                self.assertTrue((ROLE / "files" / as_text(body["src"])).is_file())

    def test_the_roots_are_only_the_two_shared_directories_with_one_prefix_each(self) -> None:
        roots = as_list(self.render(self.vars["slot_image_textfile_roots"], self.vars))
        self.assertEqual(
            sorted(as_text(as_mapping(root)["path"]) for root in roots),
            sorted([str(self.sbin), str(self.units)]),
        )
        for root in roots:
            self.assertEqual(as_mapping(root)["name_prefixes"], ["branchleft-slot-image-textfile"])


class TaskOrder(unittest.TestCase):
    def test_the_steps_run_in_the_order_the_pattern_keeps(self) -> None:
        steps: list[str] = []
        for task in role_tasks():
            kind = task_module(task)
            if kind == "owned_paths":
                steps.append(as_text(as_mapping(task[kind])["state"]))
            elif kind == "ansible.builtin.systemd_service":
                body = as_mapping(task[kind])
                steps.append(
                    "reload"
                    if body.get("daemon_reload") and "name" not in body
                    else "stop"
                    if body.get("state") == "stopped"
                    else "start"
                )
            elif kind == "ansible.builtin.copy":
                steps.append("deliver")
        collapsed = [
            step for index, step in enumerate(steps) if index == 0 or step != steps[index - 1]
        ]
        self.assertEqual(
            collapsed,
            ["plan", "reload", "stop", "apply", "deliver", "reload", "start", "record"],
        )

    def test_no_task_notifies_and_the_role_has_no_handler(self) -> None:
        self.assertFalse(any("notify" in task for task in role_tasks()))
        self.assertFalse((ROLE / "handlers").exists())

    def test_every_module_task_carries_the_same_owner_roots_and_declared_list(self) -> None:
        for task in role_tasks():
            if task_module(task) != "owned_paths":
                continue
            body = as_mapping(task["owned_paths"])
            self.assertEqual(body["owner"], "{{ slot_image_textfile_owner }}")
            self.assertEqual(body["roots"], "{{ slot_image_textfile_roots }}")
            self.assertEqual(body["declared"], "{{ slot_image_textfile_declared }}")

    def test_the_owner_names_the_manifest_after_the_role(self) -> None:
        owner = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(owner["slot_image_textfile_owner"], ROLE.name)
        self.assertIsNotNone(re.fullmatch(r"[a-z][a-z0-9_]{0,62}", ROLE.name))


def systemd_tasks() -> list[dict[str, object]]:
    return [task for task in role_tasks() if task_module(task) == "ansible.builtin.systemd_service"]


class TaskDetails(Host):
    """Five details of the task file that the other tests do not pin, each changed on its own.

    A task's ``when`` is evaluated as Ansible evaluates it, against the registered values a run
    would hand it. A task with no ``when`` always runs.
    """

    def holds(self, task: Mapping[str, object], local: Mapping[str, object]) -> bool:
        if "when" not in task:
            return True
        condition = self.environment.compile_expression(as_text(task["when"]))
        return bool(condition(dict(local)))

    def reloads(self) -> list[dict[str, object]]:
        """The daemon-reload tasks in order: the one before the stop, then the one after placing."""
        found = [
            task
            for task in systemd_tasks()
            if as_mapping(task["ansible.builtin.systemd_service"]).get("daemon_reload")
        ]
        self.assertEqual(len(found), 2)
        return found

    def enable_task(self) -> dict[str, object]:
        found = [
            task
            for task in systemd_tasks()
            if as_mapping(task["ansible.builtin.systemd_service"]).get("enabled") is True
        ]
        self.assertEqual(len(found), 1)
        return found[0]

    def unit_items(self) -> list[Mapping[str, object]]:
        return [as_mapping(item) for item in self.declared() if as_mapping(item)["kind"] == "unit"]

    def test_the_reload_after_a_change_runs_when_the_plan_or_a_placed_unit_asks(self) -> None:
        plan = self.result(self.replay(), "plan")
        reload = self.reloads()[1]
        quiet = {"slot_image_textfile_units": {"results": [{"changed": False}]}}
        changed = {"slot_image_textfile_units": {"results": [{"changed": True}]}}
        asked = {"slot_image_textfile_plan": {**plan, "reload_needed": True}}
        unasked = {"slot_image_textfile_plan": {**plan, "reload_needed": False}}
        self.assertTrue(self.holds(reload, {**asked, **quiet}))
        self.assertFalse(self.holds(reload, {**unasked, **quiet}))
        self.assertTrue(self.holds(reload, {**unasked, **changed}))

    def test_the_load_before_the_stop_runs_only_when_a_unit_is_to_be_stopped(self) -> None:
        plan = self.result(self.replay(), "plan")
        load = self.reloads()[0]
        stopping = {"slot_image_textfile_plan": {**plan, "units_to_stop": ["x.timer"]}}
        idle = {"slot_image_textfile_plan": {**plan, "units_to_stop": []}}
        self.assertTrue(self.holds(load, stopping))
        self.assertFalse(self.holds(load, idle))

    def test_the_unit_task_starts_the_timer_and_never_restarts_it(self) -> None:
        body = as_mapping(self.enable_task()["ansible.builtin.systemd_service"])
        self.assertEqual(body["state"], "started")
        self.assertEqual(body["enabled"], True)

    def test_only_the_timer_is_enabled_and_started(self) -> None:
        enable = self.enable_task()
        started = [
            unit["path"]
            for unit in self.unit_items()
            if self.holds(enable, {"item": {"item": unit, "stat": {"exists": True}}})
        ]
        self.assertEqual(started, self.expected(TIMER))

    def test_the_enable_waits_for_the_unit_file_to_be_on_disk(self) -> None:
        enable = self.enable_task()
        for unit in self.unit_items():
            absent = {"item": {"item": unit, "stat": {"exists": False}}}
            self.assertFalse(self.holds(enable, absent), str(unit["path"]))
        timer = next(unit for unit in self.unit_items() if unit["path"] == self.expected(TIMER)[0])
        present = {"item": {"item": timer, "stat": {"exists": True}}}
        self.assertTrue(self.holds(enable, present))


if __name__ == "__main__":
    unittest.main()

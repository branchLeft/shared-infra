"""How this role records and removes its sshd drop-ins, on a throwaway host.

The role's own tasks are replayed: every ``owned_paths`` task of ``_ssh_retire.yml`` and
``_ssh.yml`` is rendered from the role's vars and run through the module's Ansible entry point,
and the write tasks are stood in for by placing the files they place. The drop-in directory is
moved under a temporary directory; nothing else about the paths, the roots, the declared list or
the order of the tasks is changed. So a change to the declared list, the roots, the name prefixes
or the order of the steps turns a test here red. The sshd check, the reload and the rollback are
tasks of other modules: the order tests below hold them, and the Molecule scenario runs them.

What is held:

- a release that stops delivering a drop-in removes the one the record lists and no other file,
  whether or not the name is one the role gives its files;
- a host with files and no record has them adopted and nothing removed;
- a changed file is moved to quarantine, never deleted;
- a second run changes nothing;
- sshd is checked as a whole after the removal and before it is reloaded, a failed check puts the
  files back and stops the run, and the record is the last task of the sshd half.
"""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import owned_paths as module
import yaml
from ansible.module_utils.testing import patch_module_args
from jinja2.nativetypes import NativeEnvironment

# The test may be pointed at a copy of the role that a sabotage run has broken.
ROLE = Path(os.environ.get("HOST_BASELINE_ROLE_DIR", Path(__file__).resolve().parents[2])).resolve()
DROPIN_DIR = "/etc/ssh/sshd_config.d"
OWNER = "host_baseline"
HARDENING = "01-branchleft-hardening.conf"
KEX = "02-branchleft-kex.conf"
EXTRA = "02-branchleft-extra.conf"
KEYWORDS = {
    "name", "register", "loop", "loop_control", "when", "notify", "tags", "vars", "check_mode",
    "no_log", "diff", "failed_when", "changed_when", "block", "rescue", "always", "validate",
}  # fmt: skip


class RoleFailedError(Exception):
    """A module task failed, as it would stop the run on a host."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ShapeError(TypeError):
    """A value in a file the test reads is not the shape the test expects."""

    def __init__(self, expected: str, found: object) -> None:
        super().__init__(f"expected {expected}, found {found!r}")


def as_mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ShapeError("mapping", value)
    return {str(key): item for key, item in value.items()}


def as_list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ShapeError("list", value)
    return list(value)


def as_text(value: object) -> str:
    if not isinstance(value, str):
        raise ShapeError("text", value)
    return value


def load(relative: str) -> object:
    return yaml.safe_load((ROLE / relative).read_text(encoding="utf-8"))


def tasks_of(relative: str) -> list[dict[str, object]]:
    return [as_mapping(task) for task in as_list(load(f"tasks/{relative}"))]


def kind(task: Mapping[str, object]) -> str:
    """The module a task calls, as its short name."""
    names = [key for key in task if key not in KEYWORDS]
    return names[0].removeprefix("ansible.builtin.") if names else ""


def body(task: Mapping[str, object]) -> dict[str, object]:
    names = [key for key in task if key not in KEYWORDS]
    return as_mapping(task[names[0]])


def section(task: Mapping[str, object], name: str) -> list[dict[str, object]]:
    return [as_mapping(item) for item in as_list(task[name])]


def module_tasks(relative: str) -> list[dict[str, object]]:
    """Return every ``owned_paths`` task of a task file, in file order, blocks flattened."""
    found: list[dict[str, object]] = []

    def walk(tasks: Sequence[object]) -> None:
        for raw in tasks:
            task = as_mapping(raw)
            for name in ("block", "rescue", "always"):
                if name in task:
                    walk(as_list(task[name]))
            if "owned_paths" in task:
                found.append(task)

    walk(as_list(load(f"tasks/{relative}")))
    return found


class Host(unittest.TestCase):
    """A throwaway host: the drop-in directory under a temporary one, and a manifest one."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.dropins = self.tmp / "etc" / "ssh" / "sshd_config.d"
        self.dropins.mkdir(parents=True)
        self.settings = module.Settings(self.tmp / "manifests", os.getuid(), os.getgid())
        self.environment = NativeEnvironment()
        self.vars: dict[str, object] = {
            **as_mapping(self.moved(load("defaults/main.yml"))),
            **as_mapping(self.moved(load("vars/main.yml"))),
        }

    def moved(self, value: object) -> object:
        """Return the value with the drop-in directory moved under the temporary directory."""
        if isinstance(value, str):
            if value == DROPIN_DIR or value.startswith(DROPIN_DIR + "/"):
                return str(self.dropins) + value[len(DROPIN_DIR) :]
            return value
        if isinstance(value, list):
            return [self.moved(item) for item in value]
        if isinstance(value, dict):
            return {key: self.moved(item) for key, item in value.items()}
        return value

    def render(self, value: object, context: Mapping[str, object]) -> object:
        if isinstance(value, str):
            if "{{" not in value:
                return value
            return self.render(self.environment.from_string(value).render(dict(context)), context)
        if isinstance(value, list):
            return [self.render(item, context) for item in value]
        if isinstance(value, dict):
            return {key: self.render(item, context) for key, item in value.items()}
        return value

    def run_module(self, arguments: Mapping[str, object]) -> dict[str, object]:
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

    def replay(
        self, relative: str, context: dict[str, object], results: dict[str, dict[str, object]]
    ) -> None:
        """Run the file's ``owned_paths`` tasks once, in order, keeping each registered result.

        Raises:
            RoleFailedError: a module task failed.
        """
        for task in module_tasks(relative):
            answer = self.run_module(as_mapping(self.render(task["owned_paths"], context)))
            if answer.get("failed"):
                raise RoleFailedError(as_text(answer["msg"]))
            if "register" in task:
                register = as_text(task["register"])
                results[register] = answer
                context[register] = answer

    def paths_rendered(self, context: dict[str, object]) -> dict[str, object]:
        """Ansible templates a variable when an expression reads it; the test renders these two."""
        for name in ("host_baseline_hardening_dropin", "host_baseline_kex_dropin"):
            context[name] = self.render(self.vars[name], context)
        return context

    def release(
        self, *, kex: bool = True, extra: bool = False, drop_pin: bool = False
    ) -> dict[str, dict[str, object]]:
        """Apply one release as the role's tasks order it: sweep, place the files, record.

        ``kex`` False is a host that falls outside the pin's condition. ``extra`` is a release that
        delivers one more drop-in, ``drop_pin`` one that no longer delivers the pin at all.
        """
        context: dict[str, object] = {
            **self.vars,
            "host_baseline_kex_skip_reason": "" if kex else "excluded host",
        }
        self.paths_rendered(context)
        hardening = {"path": str(self.dropins / HARDENING), "kind": "file"}
        added = {"path": str(self.dropins / EXTRA), "kind": "file"}
        if drop_pin:
            context["host_baseline_declared"] = [hardening]
            context["host_baseline_to_record"] = [hardening]
        if extra:
            context["host_baseline_declared"] = [
                *as_list(self.render(self.vars["host_baseline_declared"], context)),
                added,
            ]
            inner = as_text(self.vars["host_baseline_to_record"]).strip().removeprefix("{{")
            context["host_baseline_to_record"] = (
                f"{{{{ ({inner.removesuffix('}}')}) + [{added}] }}}}"
            )
        results: dict[str, dict[str, object]] = {}
        self.replay("_ssh_retire.yml", context, results)
        written = [HARDENING, *([KEX] if kex and not drop_pin else []), *([EXTRA] if extra else [])]
        for name in written:
            target = self.dropins / name
            if not target.exists():
                target.write_text(f"# {name}\nPort 22\n", encoding="utf-8")
        self.replay("_ssh.yml", context, results)
        return results

    def manifest(self) -> dict[str, dict[str, object]]:
        raw = module.manifest_path(self.settings, OWNER).read_bytes()
        entries = as_list(as_mapping(json.loads(raw))["entries"])
        return {as_text(as_mapping(entry)["path"]): as_mapping(entry) for entry in entries}

    def strangers(self) -> dict[Path, str]:
        """Plant files no release of this role delivers."""
        planted = {
            self.dropins / "50-cloud-init.conf": "cloud-init's\n",
            self.dropins / "02-branchleft-stray.conf": "under a prefix of ours, never recorded\n",
            self.dropins / "05-unrelated.conf": "another name altogether\n",
            self.dropins / "40-branchleft-jump.conf": "ci_jump's\n",
        }
        for path, text in planted.items():
            path.write_text(text, encoding="utf-8")
        return planted

    def assert_kept(self, planted: Mapping[Path, str]) -> None:
        for path, text in planted.items():
            self.assertTrue(path.exists(), f"{path.name} was removed")
            self.assertEqual(path.read_text(encoding="utf-8"), text, path.name)


class Removal(Host):
    def test_a_release_that_stops_delivering_a_dropin_removes_it_and_nothing_else(self) -> None:
        planted = self.strangers()
        self.release(extra=True)
        self.assertIn(str(self.dropins / EXTRA), self.manifest())

        results = self.release()

        self.assertEqual(
            as_list(results["host_baseline_owned_apply"]["to_remove"]), [str(self.dropins / EXTRA)]
        )
        self.assertEqual(results["host_baseline_owned_apply"]["to_quarantine"], [])
        self.assertFalse((self.dropins / EXTRA).exists())
        self.assertTrue((self.dropins / HARDENING).exists())
        self.assertTrue((self.dropins / KEX).exists())
        self.assert_kept(planted)
        self.assertEqual(
            sorted(self.manifest()),
            sorted(str(self.dropins / name) for name in (HARDENING, KEX)),
        )

    def test_a_dropin_the_record_does_not_list_stays_even_under_a_name_of_the_roles(self) -> None:
        self.release()
        planted = self.strangers()
        (self.dropins / EXTRA).write_text("Port 22\n", encoding="utf-8")
        planted[self.dropins / EXTRA] = "Port 22\n"

        results = self.release()

        self.assertEqual(results["host_baseline_owned_apply"]["to_remove"], [])
        self.assertEqual(results["host_baseline_owned_apply"]["to_quarantine"], [])
        self.assert_kept(planted)

    def test_a_host_with_files_and_no_record_has_them_adopted_and_nothing_removed(self) -> None:
        planted = self.strangers()
        for name in (HARDENING, KEX):
            (self.dropins / name).write_text("Port 22\n", encoding="utf-8")

        results = self.release()

        self.assertTrue(results["host_baseline_owned_plan"]["first_run"])
        self.assertEqual(results["host_baseline_owned_apply"]["to_remove"], [])
        self.assert_kept(planted)
        self.assertEqual(
            sorted(self.manifest()),
            sorted(str(self.dropins / name) for name in (HARDENING, KEX)),
        )

    def test_a_release_that_no_longer_delivers_the_pin_at_all_removes_it(self) -> None:
        self.release()
        self.assertIn(str(self.dropins / KEX), self.manifest())

        results = self.release(drop_pin=True)

        self.assertEqual(
            as_list(results["host_baseline_owned_apply"]["to_remove"]), [str(self.dropins / KEX)]
        )
        self.assertFalse((self.dropins / KEX).exists())
        self.assertTrue((self.dropins / HARDENING).exists())

    def test_a_host_that_falls_outside_the_pins_condition_keeps_the_recorded_pin(self) -> None:
        self.release()
        pin = self.dropins / KEX
        before = pin.read_bytes()

        results = self.release(kex=False)

        self.assertEqual(results["host_baseline_owned_plan"]["to_remove"], [])
        self.assertEqual(results["host_baseline_owned_apply"]["to_remove"], [])
        self.assertEqual(results["host_baseline_owned_apply"]["to_quarantine"], [])
        self.assertEqual(pin.read_bytes(), before)
        self.assertIn(str(pin), self.manifest(), "the pin stays recorded")
        again = self.release(kex=False)
        self.assertFalse(again["host_baseline_owned_apply"]["changed"])
        self.assertTrue(pin.exists())

    def test_a_host_outside_the_condition_never_adopts_a_pin_the_record_does_not_list(self) -> None:
        self.release(kex=False)
        pin = self.dropins / KEX
        pin.write_text("KexAlgorithms curve25519-sha256\n", encoding="utf-8")

        self.release(kex=False)

        self.assertTrue(pin.exists())
        self.assertNotIn(str(pin), self.manifest(), "a file the role did not write is not recorded")
        self.release(drop_pin=True)
        self.assertTrue(pin.exists(), "and so is never removed")

    def test_a_skip_host_with_no_pin_changes_nothing_on_its_second_run(self) -> None:
        planted = self.strangers()
        first = self.release(kex=False)
        self.assertTrue(first["host_baseline_record"]["changed"], "the first run begins the record")
        before = module.manifest_path(self.settings, OWNER).read_bytes()

        for run in range(2):
            with self.subTest(run=run + 2):
                again = self.release(kex=False)
                self.assertFalse(again["host_baseline_owned_apply"]["changed"])
                self.assertFalse(again["host_baseline_record"]["changed"])
                self.assertEqual(again["host_baseline_owned_apply"]["to_remove"], [])
                self.assertEqual(module.manifest_path(self.settings, OWNER).read_bytes(), before)
        self.assertEqual(
            sorted(self.manifest()), [str(self.dropins / HARDENING)], "the pin is never listed"
        )
        self.assertFalse((self.dropins / KEX).exists())
        self.assert_kept(planted)

    def test_the_plan_names_the_removal_without_making_it(self) -> None:
        self.release(extra=True)
        context: dict[str, object] = {**self.vars, "host_baseline_kex_skip_reason": ""}
        self.paths_rendered(context)
        ask, plan = module_tasks("_ssh_retire.yml")[:2]
        context["host_baseline_pin_in_record"] = self.run_module(
            as_mapping(self.render(ask["owned_paths"], context))
        )
        answer = self.run_module(as_mapping(self.render(plan["owned_paths"], context)))
        self.assertEqual(as_list(answer["to_remove"]), [str(self.dropins / EXTRA)])
        self.assertTrue((self.dropins / EXTRA).exists())

    def test_a_dropin_changed_since_it_was_recorded_is_quarantined_not_deleted(self) -> None:
        self.release(extra=True)
        (self.dropins / EXTRA).write_text("Port 2222\n", encoding="utf-8")

        results = self.release()

        self.assertEqual(
            as_list(results["host_baseline_owned_apply"]["to_quarantine"]),
            [str(self.dropins / EXTRA)],
        )
        self.assertFalse((self.dropins / EXTRA).exists())
        quarantined = [
            path
            for path in (self.tmp / "manifests").rglob("*")
            if path.is_file() and "__" in path.name
        ]
        self.assertEqual(
            [path.read_text(encoding="utf-8") for path in quarantined], ["Port 2222\n"]
        )

    def test_a_dropin_the_release_declares_is_never_removed_whatever_its_content(self) -> None:
        self.release()
        (self.dropins / HARDENING).write_text("edited by hand\n", encoding="utf-8")

        results = self.release()

        self.assertEqual(results["host_baseline_owned_apply"]["to_remove"], [])
        self.assertEqual(results["host_baseline_owned_apply"]["to_quarantine"], [])
        self.assertEqual((self.dropins / HARDENING).read_text(encoding="utf-8"), "edited by hand\n")

    def test_a_second_run_changes_nothing(self) -> None:
        self.release(extra=True)
        self.release()
        before = module.manifest_path(self.settings, OWNER).read_bytes()

        results = self.release()

        self.assertFalse(results["host_baseline_owned_apply"]["changed"])
        self.assertEqual(module.manifest_path(self.settings, OWNER).read_bytes(), before)

    def test_the_record_holds_the_hash_of_what_the_role_placed(self) -> None:
        self.release()
        entry = self.manifest()[str(self.dropins / HARDENING)]
        expected = hashlib.sha256((self.dropins / HARDENING).read_bytes()).hexdigest()
        self.assertEqual(entry["sha256"], expected)


class Declared(Host):
    def render_declared(self, *, kex: bool) -> list[str]:
        context: dict[str, object] = {
            **self.vars,
            "host_baseline_kex_skip_reason": "" if kex else "excluded host",
        }
        items = as_list(self.render(self.vars["host_baseline_declared"], context))
        return sorted(as_text(as_mapping(item)["path"]) for item in items)

    def written_paths(self) -> list[str]:
        """The ``dest`` of the two tasks of _ssh.yml that write a drop-in."""
        found = [
            as_text(body(task)["dest"])
            for task in tasks_of("_ssh.yml")
            if kind(task) == "copy" and "sshd_config.d" in as_text(body(task)["dest"])
        ]
        return sorted(found)

    def test_the_declared_list_is_the_paths_the_write_tasks_use(self) -> None:
        moved = sorted(as_text(self.moved(path)) for path in self.written_paths())
        self.assertEqual(self.render_declared(kex=True), moved)
        self.assertEqual(self.render_declared(kex=False), moved, "a host's condition is not here")

    def test_the_pin_is_written_only_where_its_condition_holds_and_recorded_with_it(self) -> None:
        pin = [
            task
            for task in tasks_of("_ssh.yml")
            if kind(task) == "copy" and as_text(body(task)["dest"]).endswith(KEX)
        ]
        self.assertEqual(len(pin), 1)
        self.assertEqual(pin[0]["when"], "host_baseline_kex_skip_reason == ''")
        listed: dict[str, list[str]] = {"to_remove": [], "to_quarantine": []}
        for kex, in_record, expected in (
            (True, False, [HARDENING, KEX]),
            (False, False, [HARDENING]),
            (False, True, [HARDENING, KEX]),
        ):
            with self.subTest(kex=kex, in_record=in_record):
                context: dict[str, object] = {
                    **self.vars,
                    "host_baseline_kex_skip_reason": "" if kex else "excluded host",
                    "host_baseline_pin_in_record": {
                        **listed,
                        "to_remove": [str(self.dropins / KEX)] if in_record else [],
                    },
                }
                self.paths_rendered(context)
                items = as_list(self.render(self.vars["host_baseline_to_record"], context))
                names = sorted(Path(as_text(as_mapping(item)["path"])).name for item in items)
                self.assertEqual(names, sorted(expected))

    def test_every_declared_name_is_under_a_prefix_of_the_root(self) -> None:
        roots = as_list(self.render(self.vars["host_baseline_roots"], self.vars))
        self.assertEqual(len(roots), 1)
        root = as_mapping(roots[0])
        self.assertEqual(root["path"], str(self.dropins))
        prefixes = tuple(as_text(prefix) for prefix in as_list(root["name_prefixes"]))
        for path in self.render_declared(kex=True):
            self.assertTrue(Path(path).name.startswith(prefixes), path)
        for stranger in ("50-cloud-init.conf", "40-branchleft-jump.conf", "00-competing.conf"):
            self.assertFalse(stranger.startswith(prefixes), stranger)


class RemovalOrder(unittest.TestCase):
    """The order that makes the removal safe, read from the task files (no unit test runs sshd)."""

    def removal_block(self) -> dict[str, object]:
        blocks = [task for task in tasks_of("_ssh_retire.yml") if "block" in task]
        self.assertEqual(len(blocks), 1)
        return blocks[0]

    def test_the_files_are_kept_and_the_reload_is_noted_before_anything_is_removed(self) -> None:
        top = [kind(task) for task in tasks_of("_ssh_retire.yml")]
        self.assertEqual(
            top[:6], ["owned_paths", "owned_paths", "set_fact", "stat", "slurp", "copy"], top
        )
        self.assertEqual(top[6], "", "the removal is the block after them")
        self.assertEqual(body(tasks_of("_ssh_retire.yml")[1])["state"], "plan")
        self.assertEqual(
            body(tasks_of("_ssh_retire.yml")[5])["dest"], "{{ host_baseline_sshd_reload_marker }}"
        )

    def test_the_removal_is_the_modules_apply_and_nothing_removes_a_dropin_by_hand(self) -> None:
        first = section(self.removal_block(), "block")[0]
        self.assertEqual(kind(first), "owned_paths")
        self.assertEqual(body(first)["state"], "apply")
        absent: set[object] = set()
        for task in tasks_of("_ssh_retire.yml"):
            for inner in (
                task,
                *(section(task, "block") if "block" in task else []),
                *(section(task, "rescue") if "rescue" in task else []),
            ):
                if kind(inner) == "file" and body(inner).get("state") == "absent":
                    absent.add(body(inner)["path"])
        self.assertEqual(absent, {"{{ host_baseline_sshd_reload_marker }}"})
        for task in tasks_of("_ssh.yml"):
            self.assertFalse(kind(task) == "file" and body(task).get("state") == "absent")

    def test_sshd_is_checked_then_reloaded_then_the_note_is_taken_away(self) -> None:
        block = section(self.removal_block(), "block")
        self.assertEqual(
            [kind(task) for task in block], ["owned_paths", "command", "systemd_service", "file"]
        )
        self.assertEqual(
            body(block[1])["argv"], ["/usr/sbin/sshd", "-t", "-f", "/etc/ssh/sshd_config"]
        )
        self.assertNotIn("failed_when", block[1], "a failed check must stop the run")
        self.assertEqual(body(block[2])["state"], "reloaded")
        self.assertEqual(body(block[3])["state"], "absent")
        for task in block[1:3]:
            self.assertIn("not ansible_check_mode", as_text(task["when"]))

    def test_a_failed_check_or_reload_puts_the_files_back_and_stops_the_run(self) -> None:
        rescue = section(self.removal_block(), "rescue")
        self.assertEqual(
            [kind(task) for task in rescue],
            ["copy", "command", "systemd_service", "file", "fail"],
        )
        self.assertIn("b64decode", as_text(body(rescue[0])["content"]))
        self.assertEqual(
            body(rescue[1])["argv"], ["/usr/sbin/sshd", "-t", "-f", "/etc/ssh/sshd_config"]
        )
        self.assertIs(rescue[1]["failed_when"], False)
        self.assertIn("rc | ansible.builtin.default(1) == 0", as_text(rescue[2]["when"]))
        self.assertIn("rc | ansible.builtin.default(1) == 0", as_text(rescue[3]["when"]))
        self.assertIn("ansible_failed_task.name", as_text(body(rescue[4])["msg"]))

    def test_the_sweep_follows_the_first_check_and_precedes_the_writes(self) -> None:
        names = [str(task.get("name")) for task in tasks_of("_ssh.yml")]
        check = names.index("Refuse to go on while the sshd configuration is already invalid")
        sweep = names.index("Remove the sshd drop-ins the present release no longer delivers")
        install = names.index("Install the key-only sshd drop-in")
        self.assertLess(check, sweep)
        self.assertLess(sweep, install)

    def test_the_record_is_the_last_task_of_the_sshd_half_and_follows_the_read_back(self) -> None:
        tasks = tasks_of("_ssh.yml")
        self.assertEqual(kind(tasks[-1]), "owned_paths")
        self.assertEqual(body(tasks[-1])["state"], "record")
        self.assertEqual(body(tasks[-1])["declared"], "{{ host_baseline_to_record }}")
        self.assertEqual(kind(tasks[-2]), "assert")
        self.assertEqual(tasks[-1]["register"], "host_baseline_record")

    def test_the_record_is_read_before_the_sweep_and_without_changing_anything(self) -> None:
        ask = tasks_of("_ssh_retire.yml")[0]
        self.assertEqual(kind(ask), "owned_paths")
        self.assertEqual(body(ask)["state"], "plan")
        self.assertEqual(body(ask)["declared"], "{{ host_baseline_declared_without_pin }}")
        self.assertEqual(ask["register"], "host_baseline_pin_in_record")

    def test_the_sweep_and_the_record_take_the_same_list(self) -> None:
        swept = module_tasks("_ssh_retire.yml")[1:]
        self.assertEqual([body(task)["state"] for task in swept], ["plan", "apply"])
        written = module_tasks("_ssh.yml")
        self.assertEqual([body(task)["state"] for task in written], ["record"])
        for task in [*swept, *written]:
            self.assertEqual(body(task)["declared"], "{{ host_baseline_to_record }}")

    def test_the_owner_names_are_the_roles_own(self) -> None:
        vars_ = as_mapping(load("vars/main.yml"))
        self.assertEqual(vars_["host_baseline_owner"], OWNER)


if __name__ == "__main__":
    unittest.main()

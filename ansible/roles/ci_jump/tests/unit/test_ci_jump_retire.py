"""How this role uses the owned_paths module to take away what it delivered, on a throwaway host.

The role's own tasks are replayed: every ``owned_paths`` task of ``_retire.yml`` and
``_record.yml`` is rendered from the role's vars and defaults and run through the module's Ansible
entry point, and the write steps are stood in for by placing the two files of each account. The
two directories the role writes into are moved under a temporary directory; nothing else about the
paths, the roots, the declared list or the order of the tasks is changed. So a change to the
declared list, the roots, the name prefixes or the order of the steps turns a test here red. The
sshd check, the reload and the rollback are tasks of other modules: ``test_ci_jump_retire_order.py``
holds their order, and the ``retire`` Molecule scenario runs them on a real sshd.

What is held:

- a release that no longer manages the keys removes the drop-in and the key file the record lists,
  and no other file in either directory;
- a host with files and no record has them adopted while the flag is true, and has nothing removed
  while it is false (the safe behaviour: a file the role cannot show it delivered stays);
- a file changed since it was recorded is moved to quarantine, not deleted, and it no longer grants;
- a name the role does not give its files is refused even when a record lists it;
- a second run changes nothing, and the second account's files go on their own flag.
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
ROLE = Path(os.environ.get("CI_JUMP_ROLE_DIR", Path(__file__).resolve().parents[2])).resolve()
SSH = "/etc/ssh"
OWNER = "ci_jump"
DROPIN_TEXT = "# a drop-in\nMatch User someone\n"
KEY_TEXT = 'restrict,port-forwarding,command="/usr/sbin/nologin" ssh-ed25519 AAAA\n'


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


def module_tasks(relative: str) -> list[dict[str, object]]:
    """Return every ``owned_paths`` task of a task file, in file order, blocks flattened."""
    found: list[dict[str, object]] = []

    def walk(tasks: Sequence[object]) -> None:
        for raw in tasks:
            task = as_mapping(raw)
            for section in ("block", "rescue", "always"):
                if section in task:
                    walk(as_list(task[section]))
            if "owned_paths" in task:
                found.append(task)

    walk(as_list(load(relative)))
    return found


class Host(unittest.TestCase):
    """A throwaway host: the role's two directories under a temporary one, and a manifest one."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.ssh = self.tmp / "etc" / "ssh"
        self.keys = self.ssh / "authorized_keys.d"
        self.dropins = self.ssh / "sshd_config.d"
        self.dropins.mkdir(parents=True)
        self.settings = module.Settings(self.tmp / "manifests", os.getuid(), os.getgid())
        self.environment = NativeEnvironment()
        self.environment.filters["bool"] = lambda value: str(value).lower() in {"true", "1", "yes"}
        self.vars: dict[str, object] = {
            **as_mapping(self.moved(load("defaults/main.yml"))),
            **as_mapping(self.moved(load("vars/main.yml"))),
        }

    def moved(self, value: object) -> object:
        """Return the value with ``/etc/ssh`` moved under the temporary directory."""
        if isinstance(value, str):
            if value == SSH or value.startswith(SSH + "/"):
                return str(self.ssh) + value[len(SSH) :]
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

    def release(
        self, *, manage: bool = False, spool: bool = False, place: bool = True
    ) -> dict[str, dict[str, object]]:
        """Apply one release as the role's tasks order it: sweep, place the files, record."""
        context: dict[str, object] = {
            **self.vars,
            "ci_jump_manage_keys": manage,
            "ci_jump_spool_manage_keys": spool,
        }
        results: dict[str, dict[str, object]] = {}
        self.replay("tasks/_retire.yml", context, results)
        if place:
            for flag, names in ((manage, self.first), (spool, self.second)):
                if flag:
                    self.place(names)
        self.replay("tasks/_record.yml", context, results)
        return results

    @property
    def first(self) -> tuple[Path, Path]:
        return (
            Path(as_text(self.render(self.vars["ci_jump_sshd_dropin"], self.vars))),
            Path(as_text(self.render(self.vars["ci_jump_key_file"], self.vars))),
        )

    @property
    def second(self) -> tuple[Path, Path]:
        return (
            Path(as_text(self.render(self.vars["ci_jump_spool_sshd_dropin"], self.vars))),
            Path(as_text(self.render(self.vars["ci_jump_spool_key_file"], self.vars))),
        )

    def place(self, names: tuple[Path, Path]) -> None:
        """Stand in for the write steps: the key directory, the drop-in and the key file."""
        self.keys.mkdir(exist_ok=True)
        names[0].write_text(DROPIN_TEXT, encoding="utf-8")
        names[1].write_text(KEY_TEXT, encoding="utf-8")

    def strangers(self) -> dict[Path, str]:
        """Plant files no release of this role delivers, one in each of the two directories."""
        self.keys.mkdir(exist_ok=True)
        planted = {
            self.keys / "ci-login-keys": "another role's keys\n",
            self.keys / "branchleft-jump-note": "under a prefix of ours, never recorded\n",
            self.dropins / "01-baseline.conf": "host_baseline's\n",
            self.dropins / "02-baseline.conf": "host_baseline's\n",
            self.dropins
            / "40-branchleft-jump-note.conf": "under a prefix of ours, never recorded\n",
            self.dropins / "50-branchleft-hand-made.conf": "the earlier hand-made drop-in\n",
        }
        for path, text in planted.items():
            path.write_text(text, encoding="utf-8")
        return planted

    def manifest(self) -> dict[str, dict[str, object]]:
        raw = module.manifest_path(self.settings, OWNER).read_bytes()
        entries = as_list(as_mapping(json.loads(raw))["entries"])
        return {as_text(as_mapping(entry)["path"]): as_mapping(entry) for entry in entries}

    def assert_kept(self, planted: Mapping[Path, str]) -> None:
        for path, text in planted.items():
            self.assertTrue(path.exists(), f"{path.name} was removed")
            self.assertEqual(path.read_text(encoding="utf-8"), text, path.name)


class Removal(Host):
    def test_a_release_that_stops_managing_the_keys_removes_both_files_and_nothing_else(
        self,
    ) -> None:
        planted = self.strangers()
        self.release(manage=True)
        self.assertEqual(sorted(self.manifest()), sorted(str(path) for path in self.first))

        results = self.release(manage=False)

        self.assertEqual(
            sorted(as_list(results["ci_jump_owned_apply"]["to_remove"])),
            sorted(str(p) for p in self.first),
        )
        self.assertEqual(results["ci_jump_owned_apply"]["to_quarantine"], [])
        self.assertEqual(results["ci_jump_owned_apply"]["refused"], [])
        for path in self.first:
            self.assertFalse(path.exists(), path.name)
        self.assert_kept(planted)
        self.assertEqual(self.manifest(), {})

    def test_the_plan_names_the_removals_without_making_them(self) -> None:
        self.release(manage=True)
        results = self.release(manage=False, place=False)
        self.assertEqual(
            sorted(as_list(results["ci_jump_owned_plan"]["to_remove"])),
            sorted(str(p) for p in self.first),
        )

    def test_only_the_account_whose_flag_went_off_loses_its_files(self) -> None:
        planted = self.strangers()
        self.release(manage=True, spool=True)
        self.release(manage=True, spool=False)
        for path in self.first:
            self.assertTrue(path.exists(), path.name)
        for path in self.second:
            self.assertFalse(path.exists(), path.name)
        self.assert_kept(planted)
        self.assertEqual(sorted(self.manifest()), sorted(str(path) for path in self.first))

    def test_a_second_run_changes_nothing(self) -> None:
        self.release(manage=True)
        self.release(manage=False)
        first = module.manifest_path(self.settings, OWNER).read_bytes()
        results = self.release(manage=False)
        self.assertEqual(module.manifest_path(self.settings, OWNER).read_bytes(), first)
        self.assertEqual(results["ci_jump_owned_apply"]["to_remove"], [])
        self.assertFalse(results["ci_jump_owned_apply"]["changed"])

    def test_a_key_file_changed_since_it_was_recorded_is_moved_not_deleted(self) -> None:
        self.release(manage=True)
        self.first[1].write_text(KEY_TEXT + "# added by hand\n", encoding="utf-8")
        results = self.release(manage=False)
        self.assertEqual(results["ci_jump_owned_apply"]["to_quarantine"], [str(self.first[1])])
        self.assertEqual(results["ci_jump_owned_apply"]["to_remove"], [str(self.first[0])])
        for path in self.first:
            self.assertFalse(path.exists(), path.name)
        quarantined = list((self.settings.manifest_dir / "quarantine").rglob("*"))
        self.assertTrue(any(KEY_TEXT in p.read_text() for p in quarantined if p.is_file()))


class NotOwned(Host):
    """The role never removes a file it cannot show it delivered."""

    def test_files_on_a_host_with_no_record_are_adopted_while_the_flag_is_true(self) -> None:
        self.place(self.first)
        results = self.release(manage=True, place=False)
        self.assertTrue(results["ci_jump_owned_plan"]["first_run"])
        self.assertEqual(results["ci_jump_owned_apply"]["to_remove"], [])
        recorded = self.manifest()
        self.assertEqual(sorted(recorded), sorted(str(path) for path in self.first))
        self.assertEqual(
            recorded[str(self.first[1])]["sha256"], hashlib.sha256(KEY_TEXT.encode()).hexdigest()
        )

    def test_files_on_a_host_with_no_record_stay_while_the_flag_is_false(self) -> None:
        self.place(self.first)
        results = self.release(manage=False)
        self.assertTrue(results["ci_jump_owned_plan"]["first_run"])
        self.assertEqual(results["ci_jump_owned_apply"]["to_remove"], [])
        for path in self.first:
            self.assertTrue(path.exists(), path.name)
        # And on every run after it: the files are still not the record's, so they still stay.
        results = self.release(manage=False)
        self.assertEqual(results["ci_jump_owned_apply"]["to_remove"], [])
        for path in self.first:
            self.assertTrue(path.exists(), path.name)

    def test_a_file_the_record_does_not_list_stays_whatever_its_name(self) -> None:
        planted = self.strangers()
        self.release(manage=True)
        self.release(manage=False)
        self.assert_kept(planted)

    def test_a_deleted_record_stops_the_run_and_removes_nothing(self) -> None:
        self.release(manage=True)
        module.manifest_path(self.settings, OWNER).unlink()
        with self.assertRaises(RoleFailedError):
            self.release(manage=False)
        for path in self.first:
            self.assertTrue(path.exists(), path.name)

    def test_a_name_the_role_does_not_give_its_files_is_refused_even_when_listed(self) -> None:
        # A record that lists a drop-in of another role (a forged or damaged one) under the
        # sshd drop-in directory: the name prefixes refuse it, and the file stays.
        self.release(manage=True)
        baseline = self.dropins / "01-baseline.conf"
        baseline.write_text("host_baseline's\n", encoding="utf-8")
        path = module.manifest_path(self.settings, OWNER)
        document = as_mapping(json.loads(path.read_text()))
        entries = as_list(document["entries"])
        entries.append(
            {
                "kind": "file",
                "path": str(baseline),
                "sha256": hashlib.sha256(b"host_baseline's\n").hexdigest(),
            }
        )
        document["entries"] = sorted(entries, key=lambda entry: as_text(as_mapping(entry)["path"]))
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        path.chmod(0o600)

        results = self.release(manage=False)

        self.assertTrue(baseline.exists())
        refused = as_list(results["ci_jump_owned_apply"]["refused"])
        self.assertIn({"path": str(baseline), "reason": "name_not_allowed"}, refused)

    def test_a_listed_key_directory_file_of_another_name_is_refused_and_stays(self) -> None:
        self.release(manage=True)
        other = self.keys / "ci-login-keys"
        other.write_text("another role's keys\n", encoding="utf-8")
        path = module.manifest_path(self.settings, OWNER)
        document = as_mapping(json.loads(path.read_text()))
        entries = as_list(document["entries"])
        entries.append(
            {
                "kind": "file",
                "path": str(other),
                "sha256": hashlib.sha256(b"another role's keys\n").hexdigest(),
            }
        )
        document["entries"] = sorted(entries, key=lambda entry: as_text(as_mapping(entry)["path"]))
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        path.chmod(0o600)

        results = self.release(manage=False)

        self.assertTrue(other.exists())
        refused = as_list(results["ci_jump_owned_apply"]["refused"])
        self.assertIn({"path": str(other), "reason": "name_not_allowed"}, refused)


class Declared(Host):
    def test_the_declared_list_is_the_paths_the_write_steps_use(self) -> None:
        for name, manage, spool, expected in (
            ("neither", False, False, []),
            ("first", True, False, self.first),
            ("second", False, True, self.second),
            ("both", True, True, (*self.first, *self.second)),
        ):
            context = {
                **self.vars,
                "ci_jump_manage_keys": manage,
                "ci_jump_spool_manage_keys": spool,
            }
            declared = as_list(self.render(self.vars["ci_jump_declared"], context))
            self.assertEqual(
                [as_mapping(item)["path"] for item in declared],
                [str(path) for path in expected],
                name,
            )

    def test_the_roots_name_only_the_prefixes_the_role_gives_its_files(self) -> None:
        roots = {
            as_text(as_mapping(root)["path"]): as_list(as_mapping(root)["name_prefixes"])
            for root in as_list(self.render(self.vars["ci_jump_roots"], self.vars))
        }
        self.assertEqual(
            roots,
            {
                str(self.keys): ["branchleft-jump"],
                str(self.dropins): ["40-branchleft-jump", "41-branchleft-jump-spool"],
            },
        )


if __name__ == "__main__":
    unittest.main()

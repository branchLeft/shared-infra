"""How the look role uses the owned_paths module, run on a throwaway host with no container.

The role's own task files are replayed: each ``owned_paths`` task of ``_retire.yml`` and
``_record.yml`` is rendered from the role's own defaults and vars and run through the module's
Ansible entry point, and the key write is stood in for by a plain write of the key file. The two
directories the role writes into are moved under a temporary directory; nothing else about the
paths, the roots or the declared list is changed. So a change to the role's list, roots or task
order turns a test here red, and the container scenario proves the same with the real tasks.

What is held:

- the first run on a host with no manifest removes nothing, whatever is already there;
- a release that declares no key removes the key file an earlier release wrote, and no other file;
- a key file changed by hand is moved to quarantine, never deleted;
- a second run with no key changes nothing on the host or in the manifest;
- the declared list is the program, and the key file only while a key is declared.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

import owned_paths as module
import yaml
from ansible.module_utils.testing import patch_module_args
from jinja2.filters import do_default
from jinja2.nativetypes import NativeEnvironment

ROLE = Path(__file__).resolve().parents[2]
SBIN = "/usr/local/sbin"
HOME = "/home"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEHOSTKEYONEEXAMPLEHOSTKEYONE00 PLACEHOLDER_look"
OTHER = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEHOSTKEYTWOEXAMPLEHOSTKEYTWO00 PLACEHOLDER_other"
)
PROGRAM = f"{SBIN}/host-look"
KEY_FILE = f"{HOME}/ansible-look/.ssh/authorized_keys"


class RoleFailedError(Exception):
    """A task of the role failed, as it would stop the run on a host."""


class ShapeError(TypeError):
    """A value in a file the test reads is not the shape the test expects."""

    def __init__(self, expected: str, found: object) -> None:
        super().__init__(f"expected {expected}, found {found!r}")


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


def load(relative: str) -> object:
    return yaml.safe_load((ROLE / relative).read_text(encoding="utf-8"))


def declared_paths(context: Mapping[str, object]) -> list[str]:
    return [as_text(as_mapping(item)["path"]) for item in as_list(context["host_look_declared"])]


class Host(unittest.TestCase):
    """A throwaway host: the two directories the role records in, a manifest directory, a replay."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.sbin = self.tmp / "usr" / "local" / "sbin"
        self.home = self.tmp / "home"
        self.keys = self.home / "ansible-look" / ".ssh"
        for directory in (self.sbin, self.keys):
            directory.mkdir(parents=True)
        self.settings = module.Settings(self.tmp / "manifests", os.getuid(), os.getgid())
        self.environment = NativeEnvironment()
        self.environment.filters["ansible.builtin.default"] = do_default
        self.base = {**as_mapping(load("defaults/main.yml")), **as_mapping(load("vars/main.yml"))}

    def moved(self, value: object) -> object:
        """Return the value with the two directories the role writes in moved under the temp one."""
        if isinstance(value, str):
            for old, new in ((SBIN, self.sbin), (HOME, self.home)):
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
            return self.render(self.environment.from_string(value).render(dict(context)), context)
        if isinstance(value, list):
            return [self.render(item, context) for item in value]
        if isinstance(value, dict):
            return {key: self.render(item, context) for key, item in value.items()}
        return value

    def context(self, key: str) -> dict[str, object]:
        """The role's variables for a release that declares ``key``, with paths moved."""
        raw = {**self.base, "host_look_public_key": key}
        return {name: self.moved(self.render(item, raw)) for name, item in raw.items()}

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

    def replay(self, key: str) -> dict[str, object]:
        """Apply a release that declares ``key``: sweep, write the key if one, record.

        Returns the apply task's result.

        Raises:
            RoleFailedError: a module task failed.
        """
        context = self.context(key)
        tasks = [
            as_mapping(task)
            for name in ("tasks/_retire.yml", "tasks/_record.yml")
            for task in as_list(load(name))
        ]
        apply: dict[str, object] = {}
        for task in tasks:
            if "owned_paths" not in task:
                continue
            arguments = as_mapping(self.moved(self.render(task["owned_paths"], context)))
            if arguments["state"] == "record":
                # The key task of _keys.yml sits between the sweep and the record.
                if key:
                    Path(as_text(context["host_look_key_file"])).write_text(
                        f'restrict,command="sudo {context["host_look_program"]}" {key}\n',
                        encoding="utf-8",
                    )
                Path(as_text(context["host_look_program"])).write_text(
                    "program\n", encoding="utf-8"
                )
            answer = self.run_module(arguments)
            if answer.get("failed"):
                raise RoleFailedError(as_text(answer["msg"]))
            if arguments["state"] == "apply":
                apply = answer
        return apply

    def manifest_bytes(self) -> bytes:
        return module.manifest_path(self.settings, "host_look").read_bytes()

    def recorded(self) -> list[str]:
        entries = as_list(as_mapping(json.loads(self.manifest_bytes()))["entries"])
        return sorted(as_text(as_mapping(entry)["path"]) for entry in entries)

    def tree(self) -> dict[str, str]:
        return {
            str(path): path.read_text(encoding="utf-8")
            for top in (self.sbin, self.home)
            for path in sorted(top.rglob("*"))
            if path.is_file()
        }

    def key_file(self) -> Path:
        return self.keys / "authorized_keys"


class FirstRun(Host):
    def test_a_host_with_no_manifest_has_nothing_removed(self) -> None:
        self.key_file().write_text(f"{OTHER}\n", encoding="utf-8")
        before = self.tree()
        answer = self.replay("")
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["to_quarantine"], [])
        self.assertEqual(self.key_file().read_text(encoding="utf-8"), before[str(self.key_file())])
        self.assertEqual(self.recorded(), [str(self.sbin / "host-look")])


class KeyDropped(Host):
    """A release with no key removes the key file an earlier release wrote, and nothing else."""

    def test_an_empty_key_removes_the_key_file_the_role_wrote_and_no_other_file(self) -> None:
        self.replay(KEY)
        self.assertEqual(
            self.recorded(), sorted([str(self.sbin / "host-look"), str(self.key_file())])
        )
        stranger = self.keys / "authorized_keys2"
        stranger.write_text(f"{OTHER}\n", encoding="utf-8")
        elsewhere = self.sbin / "other-tool"
        elsewhere.write_text("not ours\n", encoding="utf-8")
        before = self.tree()

        answer = self.replay("")

        self.assertEqual(answer["to_remove"], [str(self.key_file())])
        self.assertEqual(answer["to_quarantine"], [])
        self.assertFalse(self.key_file().exists())
        self.assertEqual(
            self.tree(),
            {path: text for path, text in before.items() if path != str(self.key_file())},
        )
        self.assertEqual(self.recorded(), [str(self.sbin / "host-look")])

    def test_a_key_file_changed_by_hand_is_quarantined_not_deleted(self) -> None:
        self.replay(KEY)
        self.key_file().write_text(f"{OTHER}\n", encoding="utf-8")

        answer = self.replay("")

        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["to_quarantine"], [str(self.key_file())])
        self.assertFalse(self.key_file().exists())
        quarantined = [
            p for p in self.tmp.joinpath("manifests", "quarantine").rglob("*") if p.is_file()
        ]
        self.assertEqual(len(quarantined), 1)
        self.assertEqual(quarantined[0].read_text(encoding="utf-8"), f"{OTHER}\n")

    def test_a_second_run_with_no_key_changes_nothing(self) -> None:
        self.replay(KEY)
        self.replay("")
        first = (self.tree(), self.manifest_bytes())
        answer = self.replay("")
        self.assertEqual((self.tree(), self.manifest_bytes()), first)
        self.assertEqual(answer["to_remove"], [])
        self.assertFalse(answer["changed"])

    def test_the_release_that_declares_the_key_again_puts_it_back(self) -> None:
        self.replay(KEY)
        before = self.tree()
        self.replay("")
        self.replay(KEY)
        self.assertEqual(self.tree(), before)


class Declared(Host):
    def test_the_program_is_always_declared_and_the_key_file_only_with_a_key(self) -> None:
        self.assertEqual(declared_paths(self.context("")), [str(self.sbin / "host-look")])
        self.assertEqual(
            declared_paths(self.context(KEY)),
            [str(self.sbin / "host-look"), str(self.key_file())],
        )

    def test_the_key_file_is_the_path_the_account_and_the_key_task_use(self) -> None:
        context = self.context(KEY)
        # The key module writes <home>/.ssh/authorized_keys of the account the role makes, and the
        # role pins that account's home, so the recorded path and the written one are the same.
        self.assertEqual(
            context["host_look_key_file"], f"{context['host_look_home']}/.ssh/authorized_keys"
        )
        user = next(
            as_mapping(as_mapping(task)["ansible.builtin.user"])
            for task in as_list(load("tasks/_account.yml"))
            if "ansible.builtin.user" in as_mapping(task)
        )
        self.assertEqual(user["home"], "{{ host_look_home }}")
        self.assertEqual(context["host_look_home"], str(self.home / "ansible-look"))


if __name__ == "__main__":
    unittest.main()

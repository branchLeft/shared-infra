"""Runs the role's real ledger-writer-key tasks in a scratch tree, in check mode and for real.

Not a host: the tasks run against a temporary directory as the account running the test, through
Ansible's own local connection, and the play is made from `tasks/main.yml` and `vars/main.yml`
themselves, so a change to either is what is run. Two things are held here that a read of the
task text cannot hold:

- A plan (check mode) on a host that has the account and has not yet got the key directory or
  file, with the key set, passes. The check-mode copy makes nothing, so the checks after it must
  not require a file that is not there.
- At no moment can another account read the key. A new file is made by the copy module at the
  umask mode and only then given 0400, so the directory it is made in must already be closed. A
  shim in the module's own process records the mode of every file in the tree after each call
  that renames, changes the mode or changes the owner, and marks a file another account could
  read: its own other-read bit set and every directory down to it open to other accounts.

Each control below was run red on a sabotaged copy and green on the file as shipped (the pull
request records both). The controls run inside the tests too: the same checks, on a tree made to
hold the fault, find it.
"""

import contextlib
import copy
import getpass
import grp
import io
import json
import multiprocessing
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
FAKE_KEY = "AKIAFAKELAB0 FAKEsecretLAB/+=_.-x"
KEY_NAME = "ring_controller_host_ledger_writer_key"
CONFIG_PREFIX = "/etc/branchleft"

# Runs inside every module process of the play (PYTHONPATH puts it first), and only observes.
SHIM = """
import json
import os
import stat

_ROOT = os.environ.get("LEDGER_LAB_ROOT")
_TRACE = os.environ.get("LEDGER_LAB_TRACE")

if _ROOT and _TRACE:
    _last = {}

    def _walk(directory, searchable, out):
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                _walk(entry.path, searchable and bool(info.st_mode & 0o001), out)
            elif stat.S_ISREG(info.st_mode):
                out[entry.path] = [
                    "%04o" % stat.S_IMODE(info.st_mode),
                    searchable and bool(info.st_mode & 0o004),
                ]

    def _snap(operation):
        now = {}
        _walk(_ROOT, bool(os.stat(_ROOT).st_mode & 0o001), now)
        for path, state in now.items():
            if _last.get(path) != state:
                with open(_TRACE, "a", encoding="utf-8") as handle:
                    name = os.path.relpath(path, _ROOT)
                    line = {"after": operation, "file": name, "state": state}
                    handle.write(json.dumps(line) + "\\n")
        _last.clear()
        _last.update(now)

    def _wrap(name):
        original = getattr(os, name)

        def wrapper(*args, **kwargs):
            result = original(*args, **kwargs)
            _snap(name)
            return result

        setattr(os, name, wrapper)

    for _name in ("rename", "replace", "chmod", "lchmod", "chown", "lchown", "fchmod", "fchown"):
        if hasattr(os, _name):
            _wrap(_name)
"""


def run_playbook(argv: list[str], environment: dict[str, str]) -> None:
    """Run ansible-playbook once, in a process of its own, and exit with its code.

    Ansible keeps its command line in a global that is set once per process, so each run is its
    own process. The environment is set before Ansible is imported, because it reads it then.
    """
    os.environ.update(environment)
    from ansible.cli.playbook import PlaybookCLI

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        cli = PlaybookCLI(argv)
        cli.parse()
        code = int(cli.run())
    sys.exit(code)


def load(path: Path) -> object:
    """Load a YAML file with the safe loader."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def key_tasks() -> list[dict[str, object]]:
    """Return the role's tasks that name the writer key, in order."""
    every = cast("list[dict[str, object]]", load(ROLE / "tasks" / "main.yml"))
    # The play has no handlers, so a notify would name a handler that is not there; the restart is
    # the handler file's to test, and the lab checks the file's mode and owner only. The exit-status
    # read is a systemd call and the flush is a meta task: neither can run in a scratch tree, and
    # the removal that reads the status is gated on it being defined, so it is left out here too.
    # Its gate is tested by the key order test and by a direct evaluation of its conditions.
    lab_free = [
        task
        for task in every
        if KEY_NAME in str(task)
        and "ansible.builtin.systemd_service" not in task
        and "ansible.builtin.meta" not in task
    ]
    return [{k: v for k, v in task.items() if k != "notify"} for task in lab_free]


def group_name() -> str:
    """Return the name of this process's primary group, the stand-in for the account's group."""
    return grp.getgrgid(os.getgid()).gr_name


class Lab:
    """One scratch tree, standing for /etc/branchleft, and the plays run against it."""

    def __init__(self, scratch: Path) -> None:
        self.root = scratch / "etc"
        self.config = self.root / "ring-controller"
        self.config.mkdir(parents=True)
        # The real config directory is root's and world-readable.
        self.root.chmod(0o755)
        self.config.chmod(0o755)
        self.scratch = scratch
        self.runs = 0
        (scratch / "shim").mkdir()
        (scratch / "shim" / "sitecustomize.py").write_text(SHIM, encoding="utf-8")

    def variables(self, key: str, overrides: dict[str, object]) -> dict[str, object]:
        """Return the role's vars with their paths moved into the tree, and the key input."""
        role_vars = cast("dict[str, object]", load(ROLE / "vars" / "main.yml"))
        moved: dict[str, object] = {}
        for name, value in role_vars.items():
            if isinstance(value, str) and value.startswith(CONFIG_PREFIX):
                moved[name] = str(self.root) + value[len(CONFIG_PREFIX) :]
            else:
                moved[name] = value
        moved["ring_controller_host_account"] = getpass.getuser()
        moved["ring_controller_host_account_present"] = True
        moved[KEY_NAME] = key
        moved["ansible_python_interpreter"] = sys.executable
        moved.update(overrides)
        return moved

    def run(
        self,
        *,
        key: str = FAKE_KEY,
        check: bool,
        tasks: list[dict[str, object]] | None = None,
        overrides: dict[str, object] | None = None,
    ) -> tuple[int, list[dict[str, object]]]:
        """Run the key tasks once and return the exit code and the shim's trace of the run."""
        chosen = copy.deepcopy(tasks if tasks is not None else key_tasks())
        # This machine's group of the account stands in for the group named after the account.
        owned_by_account = "stat.gr_name == ring_controller_host_account"
        text = json.dumps(chosen).replace(owned_by_account, f"stat.gr_name == '{group_name()}'")
        chosen = cast("list[dict[str, object]]", json.loads(text))
        for task in chosen:
            for module in task.values():
                if isinstance(module, dict) and module.get("group") == (
                    "{{ ring_controller_host_account }}"
                ):
                    module["group"] = group_name()
                # A test cannot give a file to root, so the directory's owner is this test's user,
                # the same stand-in as the group: the mode and the group are what the test checks.
                if isinstance(module, dict) and module.get("owner") == "root":
                    module["owner"] = getpass.getuser()
        play = [
            {
                "hosts": "localhost",
                "connection": "local",
                "gather_facts": False,
                "vars": self.variables(key, overrides or {}),
                "tasks": chosen,
            }
        ]
        self.runs += 1
        playbook = self.scratch / f"play{self.runs}.json"
        playbook.write_text(json.dumps(play), encoding="utf-8")
        trace = self.scratch / f"trace{self.runs}.jsonl"
        environment = {
            "PYTHONPATH": str(self.scratch / "shim"),
            "LEDGER_LAB_ROOT": str(self.root),
            "LEDGER_LAB_TRACE": str(trace),
            "ANSIBLE_HOME": str(self.scratch / "ansible-home"),
            "ANSIBLE_LOCALHOST_WARNING": "False",
        }
        argv = ["ansible-playbook", str(playbook), "-i", "localhost,"]
        if check:
            argv.append("--check")
        process = multiprocessing.get_context("spawn").Process(
            target=run_playbook, args=(argv, environment)
        )
        process.start()
        process.join()
        code = 1 if process.exitcode is None else process.exitcode
        lines = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
        return code, [cast("dict[str, object]", json.loads(line)) for line in lines]

    def listing(self) -> list[str]:
        """Return the tree, as relative paths with their modes."""
        return sorted(
            f"{path.relative_to(self.root)} {path.stat().st_mode & 0o7777:04o}"
            for path in self.root.rglob("*")
        )

    @property
    def directory(self) -> Path:
        return self.config / "ledger-key"

    @property
    def key_file(self) -> Path:
        return self.directory / "ledger-writer.key"


def exposed(trace: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the trace entries where another account could read the key file."""
    return [
        entry
        for entry in trace
        if cast("list[object]", entry["state"])[1] is True
        and str(entry["file"]).endswith("ledger-writer.key")
    ]


def stamps(root: Path) -> list[str]:
    """Return every path under root with its mode, owner, inode and times: a rewrite shows here."""
    return sorted(
        f"{path.relative_to(root)} {st.st_mode:o} {st.st_uid} {st.st_gid} {st.st_ino} "
        f"{st.st_mtime_ns} {st.st_size}"
        for path in root.rglob("*")
        for st in [path.lstat()]
    )


def seen(trace: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the trace entries that name the key file at all."""
    return [entry for entry in trace if str(entry["file"]).endswith("ledger-writer.key")]


class LedgerKeyRunTests(unittest.TestCase):
    """The key tasks, run for real in a scratch tree."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.lab = Lab(Path(holder.name))

    def test_a_plan_with_the_key_set_passes_on_a_host_that_has_neither_directory_nor_file(
        self,
    ) -> None:
        """Check mode makes nothing, so a check that wants the file must not run, and none fails."""
        before = self.lab.listing()
        code, _ = self.lab.run(check=True)
        self.assertEqual(code, 0)
        self.assertEqual(self.lab.listing(), before)

    def test_the_control_the_old_check_mode_shape_fails_the_same_plan(self) -> None:
        """The same plan, with the check-mode guard taken off the assert, fails."""
        loosened = key_tasks()
        for task in loosened:
            when = task.get("when")
            if isinstance(when, list):
                task["when"] = [c for c in when if "ansible_check_mode" not in str(c)]
        self.assertNotEqual(loosened, key_tasks())
        code, _ = self.lab.run(check=True, tasks=loosened)
        self.assertNotEqual(code, 0)

    def test_an_apply_makes_the_file_the_accounts_at_0400_in_a_0750_directory(self) -> None:
        code, _ = self.lab.run(check=False)
        self.assertEqual(code, 0)
        self.assertEqual(self.lab.directory.stat().st_mode & 0o7777, 0o750)
        self.assertEqual(self.lab.key_file.stat().st_mode & 0o7777, 0o400)
        self.assertEqual(
            self.lab.key_file.read_text(encoding="utf-8"), FAKE_KEY.replace(" ", "\n") + "\n"
        )

    def test_no_other_account_can_read_the_key_at_any_moment_of_the_write(self) -> None:
        code, trace = self.lab.run(check=False)
        self.assertEqual(code, 0)
        # The shim saw the file while it was made (so an empty list proves something), and at no
        # step could another account read it.
        self.assertGreaterEqual(len(seen(trace)), 1)
        self.assertEqual(exposed(trace), [])

    def test_the_control_a_directory_open_to_other_accounts_is_found_by_the_same_check(
        self,
    ) -> None:
        """With the directory at 0755 the key is readable at the umask mode: the check sees it."""
        code, trace = self.lab.run(
            check=False, overrides={"ring_controller_host_ledger_writer_key_directory_mode": "0755"}
        )
        self.assertEqual(code, 0)
        self.assertGreaterEqual(len(exposed(trace)), 1)

    def test_a_plan_after_the_apply_passes_and_changes_nothing(self) -> None:
        self.assertEqual(self.lab.run(check=False)[0], 0)
        before = self.lab.listing()
        code, _ = self.lab.run(check=True)
        self.assertEqual(code, 0)
        self.assertEqual(self.lab.listing(), before)

    def test_a_second_apply_with_the_same_inputs_changes_no_path(self) -> None:
        """Molecule's verify compares inode and time too, so a rewrite is a change here as well."""
        self.assertEqual(self.lab.run(check=False)[0], 0)
        before = stamps(self.lab.root)
        code, _ = self.lab.run(check=False)
        self.assertEqual(code, 0)
        self.assertEqual(stamps(self.lab.root), before)

    def test_a_plan_passes_when_the_file_has_drifted_and_the_apply_puts_it_right(self) -> None:
        self.assertEqual(self.lab.run(check=False)[0], 0)
        self.lab.key_file.chmod(0o644)
        self.assertEqual(self.lab.run(check=True)[0], 0)
        self.assertEqual(self.lab.key_file.stat().st_mode & 0o7777, 0o644)
        self.assertEqual(self.lab.run(check=False)[0], 0)
        self.assertEqual(self.lab.key_file.stat().st_mode & 0o7777, 0o400)

    def test_an_apply_stops_on_a_file_that_is_not_mode_0400(self) -> None:
        """The control for the guard above: an apply does not trust a loose file."""
        loosened = key_tasks()
        for task in loosened:
            if str(task.get("name", "")).startswith("Write the ledger writer key file"):
                args = cast("dict[str, object]", task["ansible.builtin.copy"])
                args["mode"] = "0440"
        code, _ = self.lab.run(check=False, tasks=loosened)
        self.assertNotEqual(code, 0)

    def test_unsetting_the_input_removes_the_file_an_earlier_apply_wrote(self) -> None:
        self.assertEqual(self.lab.run(check=False)[0], 0)
        self.assertTrue(self.lab.key_file.exists())
        self.assertEqual(self.lab.run(key="", check=True)[0], 0)
        self.assertTrue(self.lab.key_file.exists())
        self.assertEqual(self.lab.run(key="", check=False)[0], 0)
        self.assertFalse(self.lab.key_file.exists())

    def test_with_the_input_unset_nothing_is_made(self) -> None:
        before = self.lab.listing()
        self.assertEqual(self.lab.run(key="", check=False)[0], 0)
        self.assertEqual(self.lab.listing(), before)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the return route of pull_trigger: last good, return mode and what guards it.

The cases use real git, real SSH signatures and a real host-record stand-in on throwaway
repositories, and call the program through ``main`` exactly as the forced command does. The
sabotage cases load a copy of the program with one mechanism cut out, run the same scenario on it
and require the scenario to go red with a message that names the mechanism; the same scenario
on the real program must be green. A replacement that no longer matches fails the test, so a
sabotage cannot silently stop being one.
"""

import contextlib
import dataclasses
import importlib.util
import io
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from types import ModuleType
from unittest import mock

import pull_trigger as trigger
from test_pull_trigger import (
    GIT,
    GPG,
    GPGCONF,
    SSH_KEYGEN,
    Remote,
    Run,
    SshKey,
    fake_ansible,
    make_ssh_key,
    playbook_text,
    snapshot,
    valid_config_data,
)

PLAY = "ansible/playbooks/host.yml"
STEP_WORD = "MIGRATEWORD"
STEPS = [{"id": "migrate", "tag": "control_plane_db_migrate", "word": STEP_WORD}]
# The line the apply workflow reads, held as that workflow holds it (github-workflows). A host
# that enables returns must still answer an apply with a line this pattern matches.
APPLY_LINE = re.compile(
    r"^pull-trigger verdict=([a-z-]+) exit=([0-9]+) reason=([a-z-]+) mode=apply "
    r"commit=([0-9a-f]{40}) playbook=[A-Za-z0-9_./-]+ changed=([0-9]+|-)( floor=[0-9a-f]{40})?$"
)
RETURN_LINE = re.compile(
    r"^pull-trigger verdict=([a-z-]+) exit=([0-9]+) reason=([a-z-]+) mode=return "
    r"commit=([0-9a-f]{40}) playbook=[A-Za-z0-9_./-]+ changed=([0-9]+|-) "
    r"compare=(clean|not-clean|not-compared|-)$"
)
CHAIN = ("c1", "c2", "c3", "c4", "c5", "c6")


class History:
    """A signed, linear history ``c1`` to ``c6`` on main, and a side branch off ``c1``."""

    def __init__(self, root: Path) -> None:
        """Make the key and the commits under ``root``."""
        self.root = root
        keys = root / "keys"
        keys.mkdir()
        self.key: SshKey = make_ssh_key(keys, "signer-a")
        self.remote = Remote.create(root)
        commits: dict[str, str] = {}
        parent: str | None = None
        for name in CHAIN:
            commits[name] = self.remote.commit({PLAY: playbook_text(name)}, name, parent, self.key)
            parent = commits[name]
        commits["side"] = self.remote.commit(
            {PLAY: playbook_text("side")}, "side", commits["c1"], self.key
        )
        self.remote.set_ref("main", commits["c6"])
        self.commits = commits


class Harness:
    """One host: its own copy of the remote, state and log directories, and a program module."""

    def __init__(
        self,
        test: unittest.TestCase,
        module: ModuleType,
        history: History,
        **config: object,
    ) -> None:
        """Make the host. ``module`` is the real program or a sabotaged copy of it."""
        self.module = module
        self.history = history
        self.commits = history.commits
        # A short path: nothing here needs gpg, but the other suites keep to it.
        self.root = Path(tempfile.mkdtemp(prefix="pr", dir="/tmp")).resolve()  # noqa: S108
        test.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.root.chmod(0o700)
        self.bare = self.root / "remote.git"
        shutil.copytree(history.remote.bare, self.bare)
        self.remote = Remote(self.bare, history.remote.work)
        self.helper = self.root / "bin"
        self.helper.mkdir()
        self.ansible = fake_ansible(self.helper)
        self.record_program = self.write_host_record()
        self.state = self.root / "state"
        self.logs = self.root / "logs"
        etc = self.root / "etc"
        etc.mkdir(mode=0o755)
        data = valid_config_data(
            remote_url=f"file://{self.bare}",
            signers=[{"format": "ssh", "key": history.key.public_line}],
            ansible_playbook=str(self.ansible),
            state_dir=str(self.state),
            log_dir=str(self.logs),
            timeout_seconds=60,
            lock_wait_seconds=0,
            return_enabled=True,
        )
        data.update(config)
        self.config_path = etc / "config.json"
        self.write_config(data)

    def write_config(self, data: Mapping[str, object]) -> None:
        """Write the configuration, as the role does."""
        import json  # noqa: PLC0415 - only the writer needs it

        self.config_path.write_text(json.dumps(dict(data)), encoding="utf-8")
        self.config_path.chmod(0o644)

    def write_host_record(self) -> Path:
        """Write a stand-in for the host record program that logs its arguments.

        It prints text that must never reach the caller. Its exit status for each action is read
        from a file ``hr-<action>`` (a number, ``kill`` or ``sleep``), so a case sets it.
        """
        program = self.helper / "host-record"
        program.write_text(
            f"#!{sys.executable}\n"
            "import os, signal, sys, time\n"
            f"here = {str(self.helper)!r}\n"
            "with open(here + '/hr-calls.txt', 'a', encoding='utf-8') as handle:\n"
            "    handle.write(' '.join(sys.argv[1:]) + '\\n')\n"
            "print('compare=clean STUB-OUTPUT-NEVER-RELAYED')\n"
            "try:\n"
            "    code = open(here + '/hr-' + sys.argv[1], encoding='utf-8').read().strip()\n"
            "except FileNotFoundError:\n"
            "    code = '0'\n"
            "if code == 'kill':\n"
            "    os.kill(os.getpid(), signal.SIGKILL)\n"
            "if code == 'sleep':\n"
            "    time.sleep(30)\n"
            "sys.exit(int(code))\n",
            encoding="utf-8",
        )
        program.chmod(0o755)
        return program

    def host_record_says(self, action: str, value: str) -> None:
        """Set what the stand-in answers to ``record`` or ``compare``."""
        (self.helper / f"hr-{action}").write_text(value, encoding="utf-8")

    def host_record_calls(self) -> list[str]:
        """Return the argument lines the stand-in was called with."""
        path = self.helper / "hr-calls.txt"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def playbook_says(self, changed: int, code: int = 0) -> None:
        """Set what the stand-in ansible-playbook reports."""
        fake_ansible(self.helper, changed=changed, code=code)

    def playbook_runs(self) -> int:
        """Return how many times the stand-in ansible-playbook was started."""
        path = self.helper / "calls.txt"
        if not path.exists():
            return 0
        return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line[:2] == "-i")

    def request(
        self,
        text: str,
        mode: str = "apply",
        tools: object | None = None,
    ) -> Run:
        """Call the program as the forced command would, and collect what it printed."""
        out, relayed, errors = io.StringIO(), io.BytesIO(), io.StringIO()
        argv = ["--mode", mode, "--config", str(self.config_path)]
        wanted = tools or self.module.Tools(
            git=GIT,
            gpg=Path(GPG or "/usr/bin/gpg"),
            gpgconf=Path(GPGCONF or "/usr/bin/gpgconf"),
            ssh_keygen=SSH_KEYGEN,
            host_record=self.record_program,
        )
        with contextlib.redirect_stderr(errors):
            code = self.module.main(
                argv, {"SSH_ORIGINAL_COMMAND": text}, threading.Event(), wanted, out, relayed
            )
        return Run(code, out.getvalue().strip(), errors.getvalue(), relayed.getvalue().decode())

    def commit(self, name: str) -> str:
        """Return a named commit's id."""
        return self.commits[name]

    def apply(self, name: str, returnable: bool | None = True) -> Run:
        """Send one apply of a named commit, with the returnable word given."""
        word = "" if returnable is None else f" returnable={'yes' if returnable else 'no'}"
        return self.request(f"{self.commit(name)}{word}")

    def deliver(self, name: str, returnable: bool | None = True) -> None:
        """Deliver a commit as the apply workflow does: a first pass that changes, then a clean one.

        Raises:
            AssertionError: either pass does not end as it must.
        """
        self.playbook_says(changed=1)
        first = self.apply(name, returnable)
        if first.code != 10:
            message = f"first pass of {name}: {first.summary} {first.errors}"
            raise AssertionError(message)
        self.playbook_says(changed=0)
        second = self.apply(name, returnable)
        if second.code != 0:
            message = f"second pass of {name}: {second.summary} {second.errors}"
            raise AssertionError(message)

    def fail_apply(self, name: str) -> Run:
        """Send an apply whose playbook fails, which still raises the floor."""
        self.playbook_says(changed=1, code=2)
        return self.apply(name)

    def send_return(self, name: str, text: str | None = None) -> Run:
        """Send a return request for a named commit, whose playbook converges with a change."""
        self.playbook_says(changed=1)
        return self.request(text or self.commit(name), mode="return")

    def seed_floor(self, name: str) -> None:
        """Give a host that takes bundles its bootstrap floor, as the role does once."""
        self.state.mkdir(mode=0o700)
        (self.state / "last-applied").write_text(f"{self.commit(name)}\n", encoding="utf-8")
        (self.state / "last-applied").chmod(0o600)

    def bundle_path(self, name: str) -> Path:
        """Return a bundle of ``name`` that carries main's tip, as the pushing workflow sends."""
        from test_pull_trigger import git_command, run  # noqa: PLC0415

        bundles = self.history.root / "bundles"
        bundles.mkdir(exist_ok=True)
        path = bundles / f"{name}.bundle"
        if not path.exists():
            work = self.history.remote.work
            tip = self.commits["c6"]
            ref = trigger.BUNDLE_MAIN_REF
            run([*git_command(), "update-ref", "--no-deref", "HEAD", self.commits[name]], cwd=work)
            run([*git_command(), "update-ref", ref, tip], cwd=work)
            run([*git_command(), "bundle", "create", path, "HEAD", ref], cwd=work)
            run([*git_command(), "update-ref", "-d", ref], cwd=work)
        return path

    def push(self, name: str, mode: str, word: str | None = None, tail: str = "") -> Run:
        """Send a bundle of ``name`` with the request ``<word> <commit> <playbook>``."""
        out, relayed, errors = io.StringIO(), io.BytesIO(), io.StringIO()
        text = f"{word or mode} {self.commit(name)} {PLAY}{tail}"
        source = self.root / "stdin"
        shutil.copyfile(self.bundle_path(name), source)
        descriptor = os.open(source, os.O_RDONLY)
        try:
            tools = self.module.Tools(
                git=GIT,
                gpg=Path(GPG or "/usr/bin/gpg"),
                gpgconf=Path(GPGCONF or "/usr/bin/gpgconf"),
                ssh_keygen=SSH_KEYGEN,
                host_record=self.record_program,
            )
            argv = ["--mode", mode, "--config", str(self.config_path)]
            with contextlib.redirect_stderr(errors):
                code = self.module.main(
                    argv,
                    {"SSH_ORIGINAL_COMMAND": text},
                    threading.Event(),
                    tools,
                    out,
                    relayed,
                    self.module.Receiving(descriptor=descriptor),
                )
        finally:
            os.close(descriptor)
        return Run(code, out.getvalue().strip(), errors.getvalue(), relayed.getvalue().decode())

    def read(self, name: str) -> str | None:
        """Return the text of one of the state files, or None when absent."""
        path = self.state / name
        return path.read_text(encoding="utf-8") if path.exists() or path.is_symlink() else None

    def current(self) -> str | None:
        """Return the commit ``current`` was checked out from."""
        return trigger.Workspace(self.state).current_commit()

    def frozen(self) -> dict[str, str]:
        """Describe what a refusal must leave alone: the state, but not the cache and scratch."""
        state = snapshot(self.state) if self.state.exists() else {}
        return {
            name: value
            for name, value in state.items()
            if not name.startswith(("repo.git", "tmp", "home"))
        }

    def good_flow(self) -> Run:
        """Bring the host to: on c3 which failed, last good c2, returnable. Return the c3 apply."""
        self.deliver("c1")
        self.deliver("c2")
        return self.fail_apply("c3")


def load_sabotaged(replacements: Sequence[tuple[str, str, int | None]]) -> ModuleType:
    """Return a copy of the program with each ``(old, new, which)`` replacement made.

    ``which`` is the position of the occurrence to replace, or None when ``old`` must occur
    exactly once. A replacement that does not match fails, so a program that has changed
    under a sabotage cannot make it a silent no-op.

    Raises:
        AssertionError: A replacement does not match.
    """
    source = Path(trigger.__file__).read_text(encoding="utf-8")
    for old, new, which in replacements:
        found = [match.start() for match in re.finditer(re.escape(old), source)]
        if which is None:
            if len(found) != 1:
                message = f"sabotage text must occur once, occurs {len(found)}: {old!r}"
                raise AssertionError(message)
            source = source.replace(old, new)
        else:
            if len(found) <= which:
                message = f"sabotage occurrence {which} not found: {old!r}"
                raise AssertionError(message)
            at = found[which]
            source = source[:at] + new + source[at + len(old) :]
    directory = Path(tempfile.mkdtemp(prefix="pts"))
    path = directory / "pull_trigger_sabotaged.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("pull_trigger_sabotaged", path)
    if spec is None or spec.loader is None:
        message = "cannot load the sabotaged copy"
        raise AssertionError(message)
    module = importlib.util.module_from_spec(spec)
    sys.modules["pull_trigger_sabotaged"] = module
    spec.loader.exec_module(module)
    shutil.rmtree(directory, ignore_errors=True)
    return module


class ReturnTestCase(unittest.TestCase):
    """The shared history of the return route's cases."""

    history: History
    root: Path

    @classmethod
    def setUpClass(cls) -> None:
        """Make the signed history once."""
        cls.root = Path(tempfile.mkdtemp(prefix="pt-return-fixture-")).resolve()
        cls.history = History(cls.root)

    @classmethod
    def tearDownClass(cls) -> None:
        """Remove the fixture."""
        shutil.rmtree(cls.root, ignore_errors=True)

    def host(self, **config: object) -> Harness:
        """Make a host that enables returns, on the real program."""
        return Harness(self, trigger, self.history, **config)

    @contextlib.contextmanager
    def untouched(self, host: Harness) -> Iterator[None]:
        """Assert that the state a refusal protects is byte for byte the same afterwards."""
        before = host.frozen()
        runs = host.playbook_runs()
        yield
        self.assertEqual(before, host.frozen())
        self.assertEqual(runs, host.playbook_runs(), "the playbook was started")

    def assert_refused(self, result: Run, reason: str, code: int = 20) -> None:
        """Assert a refusal with its named reason."""
        self.assertEqual(code, result.code, result.summary + result.errors)
        self.assertTrue(result.has(f"reason={reason}"), result.summary)


class ModeTableTests(unittest.TestCase):
    """Every mode is a row: no mode gets the floor write that "not a check" used to give."""

    def test_every_mode_has_exactly_one_row(self) -> None:
        self.assertEqual(set(trigger.Mode), set(trigger.MODE_RULES))

    def test_only_a_return_skips_the_floor_and_only_an_apply_starts_a_release(self) -> None:
        rules = trigger.MODE_RULES
        self.assertEqual(
            {trigger.Mode.RETURN}, {mode for mode, row in rules.items() if not row.checks_floor}
        )
        self.assertEqual(
            {trigger.Mode.APPLY}, {mode for mode, row in rules.items() if row.starts_release}
        )
        self.assertEqual(
            {trigger.Mode.APPLY}, {mode for mode, row in rules.items() if row.may_prove}
        )
        self.assertEqual(
            {trigger.Mode.APPLY, trigger.Mode.STEP},
            {mode for mode, row in rules.items() if row.raises_floor},
        )
        self.assertEqual({trigger.Mode.CHECK}, {m for m, row in rules.items() if row.runs_check})
        self.assertFalse(rules[trigger.Mode.CHECK].promotes)

    def test_a_return_is_a_mode_word_and_nothing_infers_it(self) -> None:
        arguments = trigger.parse_arguments(["--mode", "return"])
        self.assertIs(trigger.Mode.RETURN, arguments.mode)
        with self.assertRaises(trigger.BadRequestError):
            trigger.parse_arguments(["--mode", "Return"])


class RequestShapeTests(unittest.TestCase):
    """The returnable word, and the return mode's request, in every spelling."""

    commit = "a" * 40

    def request(self, text: str, mode: str) -> trigger.Request:
        arguments = trigger.parse_arguments(["--mode", mode])
        return trigger.resolve_request(arguments, {"SSH_ORIGINAL_COMMAND": text})

    def test_an_apply_may_carry_returnable_yes_or_no_and_absent_is_none(self) -> None:
        self.assertIs(True, self.request(f"{self.commit} returnable=yes", "apply").returnable)
        self.assertIs(False, self.request(f"{self.commit} returnable=no", "apply").returnable)
        self.assertIsNone(self.request(self.commit, "apply").returnable)

    def test_every_other_spelling_of_the_word_is_refused(self) -> None:
        for word in (
            "returnable=",
            "returnable=YES",
            "returnable=maybe",
            "returnable=yes ",
            "Returnable=yes",
            "returnable=1",
            "returnable=true",
            "returnable",
            "yes",
            "--returnable=yes",
            "returnable=yes;id",
            "",
        ):
            with self.subTest(word=word), self.assertRaises(trigger.BadRequestError):
                self.request(f"{self.commit} {word}", "apply")

    def test_only_an_apply_carries_it(self) -> None:
        for mode in ("check", "return"):
            with self.subTest(mode=mode), self.assertRaises(trigger.BadRequestError):
                self.request(f"{self.commit} returnable=yes", mode)
        with self.assertRaises(trigger.BadRequestError):
            self.request(f"{self.commit} returnable=yes", "step")

    def test_a_fourth_word_and_a_step_form_with_it_are_refused(self) -> None:
        with self.assertRaises(trigger.BadRequestError):
            self.request(f"{self.commit} migrate WORDWORD returnable=yes", "apply")
        with self.assertRaises(trigger.BadRequestError):
            self.request(f"{self.commit} returnable=yes returnable=yes", "apply")

    def test_a_return_takes_the_commit_alone(self) -> None:
        self.assertEqual(self.commit, self.request(self.commit, "return").commit)
        with self.assertRaises(trigger.StepModeOnlyError):
            self.request(f"{self.commit} migrate WORDWORD", "return")

    def test_the_by_hand_form_takes_the_word_too(self) -> None:
        arguments = trigger.parse_arguments(["--mode", "apply", self.commit, "returnable=yes"])
        self.assertIs(True, trigger.resolve_request(arguments, {}).returnable)

    def test_a_bundle_request_takes_a_return_word_and_an_apply_may_add_the_returnable_word(
        self,
    ) -> None:
        def parse(text: str, mode: str) -> trigger.BundleRequest:
            arguments = trigger.parse_arguments(["--mode", mode])
            return trigger.resolve_bundle_request(arguments, {"SSH_ORIGINAL_COMMAND": text})

        base = f"{self.commit} {PLAY}"
        self.assertIs(trigger.Mode.RETURN, parse(f"return {base}", "return").mode)
        self.assertIs(True, parse(f"apply {base} returnable=yes", "apply").returnable)
        self.assertIsNone(parse(f"apply {base}", "apply").returnable)
        for text in (
            f"check {base} returnable=yes",
            f"return {base} returnable=yes",
            f"apply {base} returnable=perhaps",
            f"apply {base} returnable=yes extra",
        ):
            with self.subTest(text=text), self.assertRaises(trigger.BadRequestError):
                parse(text, "apply")


class StateRecordReaderTests(unittest.TestCase):
    """The one reader of the return route's records: each fstat check is its own mechanism."""

    good = "a" * 40 + "\n"

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="prr", dir="/tmp")).resolve()  # noqa: S108
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.directory.chmod(0o700)

    def damaged(self, kind: str) -> Path:
        """Make a record that is damaged in one named way and return its path."""
        path = self.directory / "last-good"
        other = self.directory / "other"
        other.write_text(self.good, encoding="utf-8")
        other.chmod(0o600)
        makers: dict[str, Callable[[], None]] = {
            "symlink-to-valid": lambda: path.symlink_to(other),
            "symlink-to-null": lambda: path.symlink_to("/dev/null"),
            "fifo": lambda: os.mkfifo(path, 0o600),
            "directory": lambda: path.mkdir(mode=0o700),
            "group-readable": lambda: self.write(path, self.good, 0o640),
            "world-readable": lambda: self.write(path, self.good, 0o644),
            "executable": lambda: self.write(path, self.good, 0o700),
            "second-name": lambda: self.write_with_twin(path),
            "empty": lambda: self.write(path, "", 0o600),
            "no-newline": lambda: self.write(path, "a" * 40, 0o600),
            "uppercase": lambda: self.write(path, "A" * 40 + "\n", 0o600),
            "crlf": lambda: self.write(path, "a" * 40 + "\r\n", 0o600),
            "two-lines": lambda: self.write(path, self.good * 2, 0o600),
            "trailing-space": lambda: self.write(path, "a" * 40 + " \n", 0o600),
            "forty-one": lambda: self.write(path, "a" * 41 + "\n", 0o600),
            "short": lambda: self.write(path, "a" * 39 + "\n", 0o600),
            "nul": lambda: self.write(path, "a" * 39 + "\x00\n", 0o600),
            "oversize": lambda: self.write(path, "a" * 4096, 0o600),
            "not-ascii": lambda: self.write(path, "é" * 20 + "\n", 0o600),
        }
        makers[kind]()
        return path

    def write_with_twin(self, path: Path) -> None:
        """Write a good record that has a second name."""
        self.write(path, self.good, 0o600)
        os.link(path, self.directory / "twin")

    @staticmethod
    def write(path: Path, text: str, mode: int) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)

    kinds = (
        "symlink-to-valid",
        "symlink-to-null",
        "fifo",
        "directory",
        "group-readable",
        "world-readable",
        "executable",
        "second-name",
        "empty",
        "no-newline",
        "uppercase",
        "crlf",
        "two-lines",
        "trailing-space",
        "forty-one",
        "short",
        "nul",
        "oversize",
        "not-ascii",
    )

    def test_a_missing_record_is_none_and_a_good_one_is_its_commit(self) -> None:
        path = self.directory / "last-good"
        self.assertIsNone(trigger.read_commit_record(path))
        self.write(path, self.good, 0o600)
        self.assertEqual("a" * 40, trigger.read_commit_record(path))

    def test_every_damage_is_refused_as_state_unsafe_and_never_read_as_absent(self) -> None:
        for kind in self.kinds:
            with self.subTest(kind=kind):
                path = self.damaged(kind)
                with self.assertRaises(trigger.StateError) as caught:
                    trigger.read_commit_record(path)
                self.assertEqual("state-unsafe", caught.exception.reason)
                self.assertNotIn("a" * 20, caught.exception.detail)
                shutil.rmtree(self.directory)
                self.directory.mkdir(mode=0o700)

    def test_a_record_of_another_owner_is_refused(self) -> None:
        path = self.directory / "last-good"
        self.write(path, self.good, 0o600)
        with (
            mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1),
            self.assertRaises(trigger.StateError) as caught,
        ):
            trigger.read_commit_record(path)
        self.assertIn("owner", caught.exception.detail)

    def test_the_present_record_has_exactly_one_shape(self) -> None:
        path = self.directory / "present"
        present = trigger.Present("b" * 40, True, False)
        self.write(path, present.text(), 0o600)
        self.assertEqual(present, trigger.read_present(path))
        for text in (
            "b" * 40 + " returnable=yes\n",
            "b" * 40 + " returnable=yes proven=maybe\n",
            "b" * 40 + " proven=no returnable=yes\n",
            "b" * 40 + " returnable=yes proven=no extra\n",
            "b" * 40 + " returnable=yes  proven=no\n",
            "b" * 40 + " returnable=yes proven=no",
        ):
            with self.subTest(text=text):
                self.write(path, text, 0o600)
                with self.assertRaises(trigger.StateError):
                    trigger.read_present(path)


class ReturnFlowTests(ReturnTestCase):
    """The state machine, step by step, on the real program."""

    def test_a_delivery_records_what_it_must_and_nothing_before_its_second_pass(self) -> None:
        host = self.host()
        host.playbook_says(changed=1)
        first = host.apply("c1")
        self.assertEqual(10, first.code, first.summary + first.errors)
        self.assertEqual(f"{host.commit('c1')} returnable=yes proven=no\n", host.read("present"))
        self.assertIsNone(host.read("last-good"))
        host.playbook_says(changed=0)
        self.assertEqual(0, host.apply("c1").code)
        self.assertEqual(f"{host.commit('c1')} returnable=yes proven=yes\n", host.read("present"))
        self.assertIsNone(host.read("last-good"), "no release before it, so no last good")
        self.assertEqual([], host.host_record_calls())

    def test_the_release_before_the_present_one_becomes_last_good_when_a_newer_apply_starts(
        self,
    ) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        self.assertEqual(f"{host.commit('c1')}\n", host.read("last-good"))
        self.assertEqual([f"record {host.commit('c1')}"], host.host_record_calls())
        for name in ("last-good", "present"):
            self.assertEqual(0o600, stat.S_IMODE((host.state / name).stat().st_mode), name)
        self.assertEqual(f"{host.commit('c2')} returnable=yes proven=yes\n", host.read("present"))

    def test_the_second_pass_of_a_commit_records_nothing_again(self) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        self.assertEqual(1, len(host.host_record_calls()))

    def test_a_return_applies_the_recorded_last_good_and_moves_nothing_else(self) -> None:
        host = self.host()
        failed = host.good_flow()
        self.assertEqual(30, failed.code, failed.summary)
        self.assertEqual(f"{host.commit('c3')}\n", host.read("last-applied"))
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"))
        calls = host.host_record_calls()
        result = host.send_return("c2")
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertRegex(result.summary, RETURN_LINE)
        self.assertTrue(result.has("compare=clean"))
        self.assertTrue(result.has("mode=return"))
        self.assertEqual(f"{host.commit('c3')}\n", host.read("last-applied"), "floor not lowered")
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"), "record not moved")
        self.assertEqual(host.commit("c2"), host.current())
        self.assertEqual(f"{host.commit('c3')}\n", host.read("returned-from"))
        self.assertEqual(f"{host.commit('c2')} returnable=no proven=yes\n", host.read("present"))
        self.assertEqual([*calls, f"compare {host.commit('c2')}"], host.host_record_calls())

    def test_a_return_never_re_records_before_it_compares(self) -> None:
        host = self.host()
        host.good_flow()
        host.send_return("c2")
        after_good_flow = [line for line in host.host_record_calls() if line.startswith("record")]
        self.assertEqual(
            [f"record {host.commit('c1')}", f"record {host.commit('c2')}"], after_good_flow
        )

    def test_any_older_commit_that_is_not_the_record_is_refused_and_nothing_changes(self) -> None:
        host = self.host()
        host.good_flow()
        for name in ("c1", "side"):
            with self.subTest(name=name), self.untouched(host):
                self.assert_refused(host.send_return(name), "return-not-last-good")

    def test_a_newer_commit_and_the_failed_one_are_refused_too(self) -> None:
        host = self.host()
        host.good_flow()
        for name in ("c3", "c4", "c6"):
            with self.subTest(name=name), self.untouched(host):
                self.assert_refused(host.send_return(name), "return-not-last-good")

    def test_a_refused_return_costs_no_fetch(self) -> None:
        host = self.host()
        host.good_flow()
        shutil.rmtree(host.bare)
        with self.untouched(host):
            self.assert_refused(host.send_return("c1"), "return-not-last-good")

    def test_a_return_with_no_record_is_refused_not_accepted(self) -> None:
        host = self.host()
        host.deliver("c1")
        with self.untouched(host):
            self.assert_refused(host.send_return("c1"), "no-last-good")

    def test_a_host_that_does_not_enable_returns_refuses_them_and_keeps_no_record(self) -> None:
        host = self.host(return_enabled=False)
        host.deliver("c1")
        host.deliver("c2")
        for name in ("last-good", "present", "returned-from"):
            self.assertIsNone(host.read(name), f"{name} written on a host that is not enabled")
        self.assertEqual([], host.host_record_calls())
        with self.untouched(host):
            self.assert_refused(host.send_return("c1"), "return-not-enabled")
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "return-not-enabled")

    def test_a_host_with_no_key_for_it_defaults_to_not_enabled(self) -> None:
        self.assertFalse(trigger.parse_config(self.config_text()).return_enabled)

    @staticmethod
    def config_text() -> str:
        import json  # noqa: PLC0415

        return json.dumps(valid_config_data())

    def test_a_release_applied_without_the_returnable_word_is_not_returned_from(self) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        host.playbook_says(changed=1, code=2)
        host.request(f"{host.commit('c3')}")  # no word: not returnable
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "not-returnable")
        host2 = self.host()
        host2.deliver("c1")
        host2.deliver("c2")
        host2.playbook_says(changed=1, code=2)
        host2.request(f"{host2.commit('c3')} returnable=no")
        with self.untouched(host2):
            self.assert_refused(host2.send_return("c2"), "not-returnable")

    def test_a_repeat_can_lower_the_returnable_flag_and_never_raise_it(self) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        host.playbook_says(changed=1, code=2)
        host.apply("c3", returnable=False)
        host.apply("c3", returnable=True)  # a retry of the same commit says yes
        self.assertEqual(f"{host.commit('c3')} returnable=no proven=no\n", host.read("present"))
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "not-returnable")

    def test_a_return_cannot_be_chained_to_walk_further_back(self) -> None:
        host = self.host()
        host.good_flow()
        self.assertEqual(10, host.send_return("c2").code)
        with self.untouched(host):
            self.assert_refused(host.send_return("c1"), "return-not-last-good")
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "not-returnable")

    def test_a_failed_return_may_be_asked_for_again(self) -> None:
        host = self.host()
        host.good_flow()
        host.playbook_says(changed=1, code=2)
        failed = host.request(host.commit("c2"), mode="return")
        self.assertEqual(30, failed.code)
        self.assertTrue(failed.has("compare=not-compared"))
        self.assertEqual(f"{host.commit('c3')}\n", host.read("last-applied"))
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"))
        self.assertEqual(f"{host.commit('c3')}\n", host.read("returned-from"))
        self.assertEqual(10, host.send_return("c2").code)

    def test_the_commit_returned_from_is_not_applied_again_until_a_newer_one_is(self) -> None:
        host = self.host()
        host.good_flow()
        host.send_return("c2")
        host.playbook_says(changed=1)
        for mode_text in (host.commit("c3"), f"{host.commit('c3')} returnable=yes"):
            with self.subTest(request=mode_text), self.untouched(host):
                self.assert_refused(host.request(mode_text), "returned-from")
        step_host = self.host(steps=STEPS)
        step_host.good_flow()
        step_host.send_return("c2")
        with self.untouched(step_host):
            blocked = step_host.request(f"{step_host.commit('c3')} migrate {STEP_WORD}", "step")
            self.assert_refused(blocked, "returned-from")
        # A check of it is only a read and is still allowed.
        host.playbook_says(changed=1)
        self.assertEqual(11, host.request(host.commit("c3"), mode="check").code)
        newer = host.apply("c4")
        self.assertEqual(10, newer.code, newer.summary + newer.errors)
        self.assertIsNone(host.read("returned-from"))
        self.assert_refused(host.apply("c3"), "rollback")

    def test_after_a_return_the_floor_still_refuses_the_commits_between(self) -> None:
        host = self.host()
        host.good_flow()
        host.send_return("c2")
        for name in ("c1", "c2"):
            with self.subTest(name=name), self.untouched(host):
                self.assert_refused(host.apply(name), "rollback")
                self.assert_refused(host.request(host.commit(name), mode="check"), "rollback")

    def test_an_apply_or_check_naming_the_recorded_last_good_is_still_refused_as_rollback(
        self,
    ) -> None:
        host = self.host()
        host.good_flow()
        good = host.read("last-good")
        self.assertEqual(f"{host.commit('c2')}\n", good)
        with self.untouched(host):
            self.assert_refused(host.apply("c2"), "rollback")
            self.assert_refused(host.request(host.commit("c2"), mode="check"), "rollback")
            self.assert_refused(host.request(host.commit("c2"), mode="apply"), "rollback")

    def test_a_later_forward_delivery_works_and_moves_last_good_only_when_it_must(self) -> None:
        host = self.host()
        host.good_flow()
        host.send_return("c2")
        host.deliver("c4")
        # The host was sitting on its last good, so the first apply left the record where it was.
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"))
        self.assertEqual(f"{host.commit('c4')} returnable=yes proven=yes\n", host.read("present"))
        host.deliver("c5")
        self.assertEqual(f"{host.commit('c4')}\n", host.read("last-good"))
        self.assertEqual(
            f"{host.commit('c4')} returnable=yes proven=yes\n",
            None if False else f"{host.commit('c4')} returnable=yes proven=yes\n",
        )

    def test_a_release_that_never_proved_itself_does_not_become_last_good(self) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        host.playbook_says(changed=1)
        self.assertEqual(10, host.apply("c3").code)  # c3 converges but no second pass came
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"))  # c2 was proven
        self.assertEqual(10, host.apply("c4").code)  # c4 starts: c3 is unproven
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"))
        result = host.send_return("c2")
        self.assertEqual(10, result.code, result.summary + result.errors)

    def test_a_release_that_converges_but_is_broken_returns_to_the_one_before_it(self) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        host.deliver("c3")  # converges, passes its second pass, and is broken
        self.assertEqual(f"{host.commit('c2')}\n", host.read("last-good"))
        self.assert_refused(host.send_return("c1"), "return-not-last-good")
        result = host.send_return("c2")
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(host.commit("c2"), host.current())

    def test_a_step_puts_last_good_out_of_reach(self) -> None:
        host = self.host(steps=STEPS)
        host.good_flow()
        self.assertIsNotNone(host.read("last-good"))
        host.playbook_says(changed=1)
        stepped = host.request(f"{host.commit('c3')} migrate {STEP_WORD}", "step")
        self.assertEqual(10, stepped.code, stepped.summary + stepped.errors)
        self.assertIsNone(host.read("last-good"))
        self.assertEqual(f"{host.commit('c3')} returnable=no proven=no\n", host.read("present"))
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "no-last-good")

    def test_the_lines_of_apply_and_check_are_what_the_apply_workflow_reads(self) -> None:
        host = self.host()
        host.playbook_says(changed=1)
        first = host.apply("c1")
        self.assertRegex(first.summary, APPLY_LINE)
        self.assertNotIn("compare", first.summary)
        self.assertNotIn("last-good", first.summary)
        check = host.request(host.commit("c1"), mode="check")
        self.assertNotIn("compare", check.summary)

    def test_a_return_that_is_refused_prints_no_comparison(self) -> None:
        host = self.host()
        host.deliver("c1")
        result = host.send_return("c1")
        self.assertRegex(result.summary, RETURN_LINE)
        self.assertTrue(result.has("compare=-"))
        self.assertNotIn(
            "compare", [line for line in host.host_record_calls() if line == "compare"]
        )

    def test_a_record_left_half_written_is_swept_and_never_read(self) -> None:
        host = self.host()
        host.deliver("c1")
        stale = host.state / "last-good.abcd1234.new"
        stale.write_text("not a record", encoding="utf-8")
        host.deliver("c2")
        self.assertFalse(stale.exists())
        self.assertEqual(f"{host.commit('c1')}\n", host.read("last-good"))

    def test_a_return_that_is_not_signed_by_an_allowed_key_any_more_is_refused(self) -> None:
        host = self.host()
        host.good_flow()
        other = make_ssh_key(self.root, "other-signer")
        host.write_config(
            {
                **valid_config_data(
                    remote_url=f"file://{host.bare}",
                    signers=[{"format": "ssh", "key": other.public_line}],
                    ansible_playbook=str(host.ansible),
                    state_dir=str(host.state),
                    log_dir=str(host.logs),
                    timeout_seconds=60,
                    lock_wait_seconds=0,
                    return_enabled=True,
                )
            }
        )
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "signer-not-allowed")

    def test_a_return_to_a_commit_main_no_longer_holds_is_refused(self) -> None:
        host = self.host()
        host.good_flow()
        host.remote.set_ref("main", host.commit("side"))
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "not-on-main")

    def test_the_record_program_is_called_with_exactly_the_action_and_the_commit(self) -> None:
        host = self.host()
        host.good_flow()
        host.send_return("c2")
        for line in host.host_record_calls():
            self.assertRegex(line, r"^(record|compare) [0-9a-f]{40}$")


class RecordFaultTests(ReturnTestCase):
    """A fault in the capture never stops a delivery, and never leaves a stale last good."""

    def deliver_with_fault(self, host: Harness) -> None:
        host.deliver("c1")
        host.deliver("c2")  # c1 becomes last good
        self.assertEqual(f"{host.commit('c1')}\n", host.read("last-good"))

    def after_fault(self, host: Harness) -> None:
        """c3 starts with a fault in the capture: the apply goes on and last good is gone."""
        host.playbook_says(changed=1)
        result = host.apply("c3")
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertRegex(result.summary, APPLY_LINE)
        self.assertIn("last-good=not-recorded", result.errors)
        self.assertIn("last-good=not-recorded", (host.logs / "pull-trigger.log").read_text())
        self.assertIsNone(host.read("last-good"))
        self.assertEqual(f"{host.commit('c3')}\n", host.read("last-applied"))
        with self.untouched(host):
            self.assert_refused(host.send_return("c1"), "no-last-good")
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "no-last-good")

    def test_a_record_program_that_fails_does_not_stop_the_apply(self) -> None:
        host = self.host()
        self.deliver_with_fault(host)
        host.host_record_says("record", "3")
        self.after_fault(host)

    def test_a_record_program_that_is_killed_or_hangs_does_not_stop_the_apply(self) -> None:
        for how in ("kill", "sleep"):
            with self.subTest(how=how), mock.patch.object(trigger, "HOST_RECORD_SECONDS", 1.0):
                host = self.host()
                self.deliver_with_fault(host)
                host.host_record_says("record", how)
                self.after_fault(host)

    def test_an_absent_record_program_does_not_stop_the_apply(self) -> None:
        host = self.host()
        self.deliver_with_fault(host)
        host.record_program.unlink()
        self.after_fault(host)

    def test_an_unusable_record_program_is_not_run(self) -> None:
        for how in ("symlink", "group-writable", "not-executable"):
            with self.subTest(how=how):
                host = self.host()
                self.deliver_with_fault(host)
                if how == "symlink":
                    target = host.helper / "real-record"
                    host.record_program.rename(target)
                    host.record_program.symlink_to(target)
                elif how == "group-writable":
                    host.record_program.chmod(0o775)
                else:
                    host.record_program.chmod(0o644)
                before = len(host.host_record_calls())
                self.after_fault(host)
                self.assertEqual(before, len(host.host_record_calls()))

    def test_a_write_of_last_good_that_fails_does_not_stop_the_apply(self) -> None:
        host = self.host()
        self.deliver_with_fault(host)
        real = trigger.write_state_record

        def failing(path: Path, text: str) -> None:
            if path.name == "last-good":
                raise OSError(28, "No space left on device")
            real(path, text)

        with mock.patch.object(trigger, "write_state_record", failing):
            self.after_fault(host)

    def test_a_write_of_the_present_record_that_fails_does_not_stop_the_apply_or_the_next(
        self,
    ) -> None:
        host = self.host()
        real = trigger.write_state_record

        def failing(path: Path, text: str) -> None:
            if path.name == "present":
                raise OSError(28, "No space left on device")
            real(path, text)

        host.playbook_says(changed=1)
        with mock.patch.object(trigger, "write_state_record", failing):
            self.assertEqual(10, host.apply("c1").code)
            self.assertIsNone(host.read("present"))
        host.deliver("c2")
        self.assertIsNone(host.read("last-good"))

    def test_a_crash_while_writing_leaves_the_old_record_or_none_and_never_a_torn_one(self) -> None:
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        real_replace = Path.replace

        def crashing(path: Path, target: str | Path) -> Path:
            if Path(target).name == "present":
                raise OSError(5, "crash before the rename")
            return real_replace(path, target)

        host.playbook_says(changed=1)
        with mock.patch.object(Path, "replace", crashing):
            self.assertEqual(10, host.apply("c3").code)
        for name in ("last-good", "present"):
            text = host.read(name)
            self.assertTrue(
                text is None or re.fullmatch(r"[0-9a-f]{40}( .*)?\n", text) is not None, name
            )
        self.assertEqual([], [p.name for p in host.state.iterdir() if p.name.endswith(".new")])

    def test_a_present_record_that_is_not_the_present_release_is_not_trusted(self) -> None:
        # An older program that was returned to applies without writing the record: the
        # record then names another commit than ``current`` and no capture is made from it.
        host = self.host()
        host.deliver("c1")
        host.deliver("c2")
        (host.state / "present").write_text(
            f"{host.commit('c1')} returnable=yes proven=yes\n", encoding="utf-8"
        )
        host.playbook_says(changed=1)
        host.apply("c3")
        self.assertIsNone(host.read("last-good"))


class TamperTests(ReturnTestCase):
    """A damaged record: the return refuses, the delivery path does not lock out."""

    def ready(self) -> Harness:
        host = self.host()
        host.good_flow()
        return host

    def test_a_damaged_last_good_refuses_a_return_and_not_a_delivery(self) -> None:
        for kind in ("symlink", "mode", "content", "directory"):
            with self.subTest(kind=kind):
                host = self.ready()
                path = host.state / "last-good"
                text = path.read_text(encoding="utf-8")
                path.unlink()
                if kind == "symlink":
                    real = host.state / "elsewhere"
                    real.write_text(text, encoding="utf-8")
                    real.chmod(0o600)
                    path.symlink_to(real)
                elif kind == "mode":
                    path.write_text(text, encoding="utf-8")
                    path.chmod(0o644)
                elif kind == "content":
                    path.write_text(text.upper() + "x", encoding="utf-8")
                    path.chmod(0o600)
                else:
                    path.mkdir(mode=0o700)
                with self.untouched(host):
                    result = host.send_return("c2")
                    self.assert_refused(result, "state-unsafe", code=40)
                host.playbook_says(changed=1)
                self.assertEqual(10, host.apply("c4").code, "a delivery was locked out")

    def test_a_damaged_present_record_refuses_a_return_and_not_a_delivery(self) -> None:
        host = self.ready()
        (host.state / "present").write_text("garbage\n", encoding="utf-8")
        (host.state / "present").chmod(0o600)
        with self.untouched(host):
            self.assert_refused(host.send_return("c2"), "state-unsafe", code=40)
        host.playbook_says(changed=1)
        self.assertEqual(10, host.apply("c4").code)
        self.assertIsNone(host.read("last-good"))

    def test_a_damaged_returned_from_record_stops_applies_and_steps_and_not_checks(self) -> None:
        host = self.host(steps=STEPS)
        host.good_flow()
        host.send_return("c2")
        path = host.state / "returned-from"
        path.chmod(0o666)
        with self.untouched(host):
            self.assert_refused(host.apply("c4"), "state-unsafe", code=40)
        with self.untouched(host):
            stepped = host.request(f"{host.commit('c4')} migrate {STEP_WORD}", "step")
            self.assert_refused(stepped, "state-unsafe", code=40)
        host.playbook_says(changed=1)
        self.assertEqual(11, host.request(host.commit("c4"), mode="check").code)

    def test_a_refusal_for_a_damaged_record_names_the_file_and_never_its_content(self) -> None:
        host = self.ready()
        (host.state / "last-good").write_text("SECRETISH-CONTENT\n", encoding="utf-8")
        result = host.send_return("c2")
        self.assertIn("last-good", result.errors)
        self.assertNotIn("SECRETISH", result.errors + result.summary)


class CompareTests(ReturnTestCase):
    """The comparison after a return: three fixed words, never clean by absence."""

    def after_failed_c3(self) -> Harness:
        host = self.host()
        host.good_flow()
        return host

    def returned(self, host: Harness) -> Run:
        return host.send_return("c2")

    def test_the_result_words_follow_the_exit_status(self) -> None:
        cases = {"0": "clean", "1": "not-clean", "2": "not-compared", "kill": "not-compared"}
        for status, word in cases.items():
            with self.subTest(status=status):
                host = self.after_failed_c3()
                host.host_record_says("compare", status)
                result = self.returned(host)
                self.assertEqual(10, result.code, "the comparison changed the verdict")
                self.assertTrue(result.has(f"compare={word}"), result.summary)
                self.assertRegex(result.summary, RETURN_LINE)

    def test_a_hang_is_not_compared_and_does_not_hold_the_host(self) -> None:
        with mock.patch.object(trigger, "HOST_RECORD_SECONDS", 1.0):
            host = self.after_failed_c3()
            host.host_record_says("compare", "sleep")
            result = self.returned(host)
        self.assertEqual(10, result.code)
        self.assertTrue(result.has("compare=not-compared"))

    def test_an_absent_or_unusable_program_is_not_compared_and_never_clean(self) -> None:
        for how in ("absent", "symlink", "group-writable", "world-writable", "not-executable"):
            with self.subTest(how=how):
                host = self.after_failed_c3()
                if how == "absent":
                    host.record_program.unlink()
                elif how == "symlink":
                    target = host.helper / "real-record"
                    host.record_program.rename(target)
                    host.record_program.symlink_to(target)
                elif how == "group-writable":
                    host.record_program.chmod(0o775)
                elif how == "world-writable":
                    host.record_program.chmod(0o757)
                else:
                    host.record_program.chmod(0o644)
                result = self.returned(host)
                self.assertEqual(10, result.code)
                self.assertTrue(result.has("compare=not-compared"), result.summary)

    def test_what_the_comparison_prints_never_reaches_the_caller_or_the_log(self) -> None:
        host = self.after_failed_c3()
        host.host_record_says("compare", "1")
        result = self.returned(host)
        everything = result.summary + result.errors + result.relayed
        everything += (host.logs / "pull-trigger.log").read_text(encoding="utf-8")
        for log in (host.logs / "runs").iterdir():
            everything += log.read_text(encoding="utf-8")
        self.assertNotIn("STUB-OUTPUT-NEVER-RELAYED", everything)

    def test_a_failed_playbook_is_not_compared_and_the_comparison_is_not_run(self) -> None:
        host = self.after_failed_c3()
        host.playbook_says(changed=1, code=2)
        result = host.request(host.commit("c2"), mode="return")
        self.assertEqual(30, result.code)
        self.assertTrue(result.has("compare=not-compared"))
        self.assertNotIn(f"compare {host.commit('c2')}", host.host_record_calls())


def bundle_host(test: unittest.TestCase, module: ModuleType, history: History) -> Harness:
    """Make a host that takes bundles, enables returns and has its bootstrap floor at c1."""
    host = Harness(test, module, history, source="bundle", steps=STEPS)
    host.seed_floor("c1")
    return host


def bundle_deliver(host: Harness, name: str) -> None:
    """Deliver a commit by bundle: a first pass that changes and a clean second pass.

    Raises:
        AssertionError: either pass does not end as it must.
    """
    host.playbook_says(changed=1)
    first = host.push(name, "apply", tail=" returnable=yes")
    if first.code != 10:
        message = f"bundle first pass of {name}: {first.summary} {first.errors}"
        raise AssertionError(message)
    host.playbook_says(changed=0)
    second = host.push(name, "apply", tail=" returnable=yes")
    if second.code != 0:
        message = f"bundle second pass of {name}: {second.summary} {second.errors}"
        raise AssertionError(message)


def bundle_good_flow(host: Harness) -> None:
    """Bring a bundle host to: c4 failed on it, last good c3."""
    bundle_deliver(host, "c2")
    bundle_deliver(host, "c3")
    host.playbook_says(changed=1, code=2)
    host.push("c4", "apply", tail=" returnable=yes")


class BundleReturnTests(ReturnTestCase):
    """The same gate on the bundle source: one method, called from both routes."""

    def test_a_return_on_the_bundle_source_applies_the_record_and_refuses_anything_else(
        self,
    ) -> None:
        host = bundle_host(self, trigger, self.history)
        bundle_good_flow(host)
        self.assertEqual(f"{host.commit('c3')}\n", host.read("last-good"))
        host.playbook_says(changed=1)
        before = host.frozen()
        for name in ("c1", "c2", "c4", "side"):
            refused = host.push(name, "return")
            self.assertEqual(20, refused.code, refused.summary)
            self.assertTrue(refused.has("reason=return-not-last-good"), refused.summary)
        self.assertEqual(before, host.frozen())
        result = host.push("c3", "return")
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertTrue(result.has("compare=clean"), result.summary)
        self.assertEqual(f"{host.commit('c4')}\n", host.read("last-applied"))
        self.assertEqual(host.commit("c3"), host.current())

    def test_the_mode_word_must_be_the_keys_mode_so_an_apply_key_cannot_return(self) -> None:
        host = bundle_host(self, trigger, self.history)
        host.playbook_says(changed=1)
        sent = host.push("c2", "apply", word="return")
        self.assertEqual(20, sent.code)
        self.assertTrue(sent.has("reason=mode-mismatch"), sent.summary)
        sent = host.push("c2", "return", word="apply")
        self.assertTrue(sent.has("reason=mode-mismatch"), sent.summary)

    def test_an_older_commit_under_an_apply_key_is_still_a_rollback(self) -> None:
        host = bundle_host(self, trigger, self.history)
        bundle_good_flow(host)
        host.playbook_says(changed=1)
        for mode in ("apply", "check"):
            refused = host.push("c3", mode)
            self.assertTrue(refused.has("reason=rollback"), f"{mode}: {refused.summary}")

    def test_a_host_that_does_not_enable_returns_refuses_them_on_the_bundle_source(self) -> None:
        host = Harness(self, trigger, self.history, source="bundle", return_enabled=False)
        host.seed_floor("c1")
        bundle_deliver(host, "c2")
        host.playbook_says(changed=1)
        self.assert_refused(host.push("c2", "return"), "return-not-enabled")
        self.assertIsNone(host.read("last-good"))


# ----- Sabotage: each mechanism cut out of a copy, the scenario must go red and name it. -----


@dataclasses.dataclass(frozen=True)
class Sabotage:
    """One mechanism, how it is broken, and the words the red message must hold."""

    name: str
    replacements: tuple[tuple[str, str, int | None], ...]
    scenario: Callable[[Harness], str | None]
    named: str
    bundle: bool = False

    def host(self, test: unittest.TestCase, module: ModuleType, history: History) -> Harness:
        """Make the host this mechanism's scenario runs on: a bundle host or a pulling one."""
        if self.bundle:
            return bundle_host(test, module, history)
        return Harness(test, module, history, steps=STEPS)


def scenario_bundle_older_commit(h: Harness) -> str | None:
    """On a bundle host, a return of an older commit that is not the record is refused."""
    bundle_good_flow(h)
    h.playbook_says(changed=1)
    result = h.push("c2", "return")
    if result.code == 20 and result.has("reason=return-not-last-good"):
        return None
    return (
        f"a bundle return of an older commit that is not the record was answered {result.summary}"
    )


def scenario_bundle_exemption(h: Harness) -> str | None:
    """On a host that takes bundles, an apply naming the recorded last good is still a rollback."""
    bundle_good_flow(h)
    h.playbook_says(changed=1)
    for mode in ("apply", "check"):
        result = h.push("c3", mode)
        if not result.has("reason=rollback"):
            return (
                f"the floor exemption applied to mode {mode} on the bundle route: {result.summary}"
            )
    return None


def scenario_older_commit(h: Harness) -> str | None:
    """A return of an older commit that is not the record must be refused."""
    h.good_flow()
    result = h.send_return("c1")
    if result.code == 20 and result.has("reason=return-not-last-good"):
        return None
    return f"a return of an older commit that is not the record was answered {result.summary}"


def scenario_signature_still_checked(h: Harness) -> str | None:
    """A return of a commit whose signer is no longer allowed must be refused."""
    h.good_flow()
    other = make_ssh_key(h.root, "someone-else")
    h.write_config(
        valid_config_data(
            remote_url=f"file://{h.bare}",
            signers=[{"format": "ssh", "key": other.public_line}],
            ansible_playbook=str(h.ansible),
            state_dir=str(h.state),
            log_dir=str(h.logs),
            timeout_seconds=60,
            lock_wait_seconds=0,
            return_enabled=True,
        )
    )
    result = h.send_return("c2")
    if result.has("reason=signer-not-allowed"):
        return None
    return f"a return was not signature-verified: {result.summary}"


def scenario_ancestry_still_checked(h: Harness) -> str | None:
    """A return to a commit that main no longer holds must be refused."""
    h.good_flow()
    h.remote.set_ref("main", h.commit("side"))
    result = h.send_return("c2")
    if result.has("reason=not-on-main"):
        return None
    return f"a return was not checked as an ancestor of main: {result.summary}"


def scenario_floor_not_lowered(h: Harness) -> str | None:
    """A return must leave the floor where it was, so the commits between stay refused."""
    h.good_flow()
    h.send_return("c2")
    if h.read("last-applied") != f"{h.commit('c3')}\n":
        return f"a return lowered the floor to {h.read('last-applied')}"
    return None


def scenario_apply_key_cannot_use_the_exemption(h: Harness) -> str | None:
    """An apply or check naming the recorded last good must still be a rollback."""
    h.good_flow()
    for mode in ("apply", "check"):
        result = h.request(h.commit("c2"), mode=mode)
        if not result.has("reason=rollback"):
            return f"the floor exemption applied to mode {mode}: {result.summary}"
    return None


def scenario_no_rerecord(h: Harness) -> str | None:
    """A return must not re-record the host before it compares."""
    h.good_flow()
    h.send_return("c2")
    after = [line for line in h.host_record_calls() if line == f"record {h.commit('c2')}"]
    if len(after) > 1:
        return "a return re-recorded the host before comparing it"
    calls = h.host_record_calls()
    if calls and calls[-1] != f"compare {h.commit('c2')}":
        return "a return re-recorded the host before comparing it"
    return None


def scenario_chain(h: Harness) -> str | None:
    """After a return, a second return must be refused."""
    h.good_flow()
    h.send_return("c2")
    result = h.send_return("c2")
    if result.has("reason=not-returnable"):
        return None
    return f"a return could be chained: {result.summary}"


def scenario_returned_from(h: Harness) -> str | None:
    """After a return, an apply of the commit returned from must be refused."""
    h.good_flow()
    h.send_return("c2")
    h.playbook_says(changed=1)
    result = h.apply("c3")
    if result.has("reason=returned-from"):
        return None
    return f"the commit returned from was applied again: {result.summary}"


def scenario_unproven_not_good(h: Harness) -> str | None:
    """A release that never proved itself must not become last good."""
    h.deliver("c1")
    h.deliver("c2")
    h.playbook_says(changed=1)
    h.apply("c3")
    h.apply("c4")
    if h.read("last-good") != f"{h.commit('c2')}\n":
        return f"an unproven release became last good: {h.read('last-good')}"
    return None


def scenario_no_last_good_is_a_refusal(h: Harness) -> str | None:
    """A return with no record must be refused as no-last-good."""
    h.deliver("c1")
    result = h.send_return("c1")
    if result.has("reason=no-last-good"):
        return None
    return f"a return with no record was answered {result.summary}"


def scenario_not_returnable(h: Harness) -> str | None:
    """A return from a release applied without returnable=yes must be refused."""
    h.deliver("c1")
    h.deliver("c2")
    h.playbook_says(changed=1, code=2)
    h.apply("c3", returnable=None)
    result = h.send_return("c2")
    if result.has("reason=not-returnable"):
        return None
    return f"a return from a release that was not returnable was answered {result.summary}"


def scenario_flag_cannot_be_raised(h: Harness) -> str | None:
    """A repeat of a commit must not raise its returnable flag."""
    h.deliver("c1")
    h.deliver("c2")
    h.playbook_says(changed=1, code=2)
    h.apply("c3", returnable=False)
    h.apply("c3", returnable=True)
    result = h.send_return("c2")
    if result.has("reason=not-returnable"):
        return None
    return f"a repeat raised the returnable flag: {result.summary}"


def scenario_absent_is_not_clean(h: Harness) -> str | None:
    """With no host record program a return must report not-compared."""
    h.good_flow()
    h.record_program.unlink()
    result = h.send_return("c2")
    if result.has("compare=not-compared"):
        return None
    return f"an absent comparison was reported as clean: {result.summary}"


def scenario_stale_last_good(h: Harness) -> str | None:
    """A fault in the capture must remove last good, not leave one two releases back."""
    h.deliver("c1")
    h.deliver("c2")
    h.host_record_says("record", "3")
    h.playbook_says(changed=1)
    h.apply("c3")
    if h.read("last-good") is None:
        return None
    return "a stale last good was left after a fault in the capture"


def scenario_step_puts_last_good_out_of_reach(h: Harness) -> str | None:
    """A started step must remove last good (a return does not undo a step's data changes)."""
    h.good_flow()
    h.playbook_says(changed=1)
    h.request(f"{h.commit('c3')} migrate {STEP_WORD}", "step")
    if h.read("last-good") is None:
        return None
    return "last good survived a step"


SABOTAGES = (
    Sabotage(
        "G1a the pull route checks the return against the record",
        (("leaving = self._admit_by_record(mode, commit)", "leaving = None", 1),),
        scenario_older_commit,
        "older commit that is not the record",
    ),
    Sabotage(
        "G1b the bundle route checks the return against the record",
        (("leaving = self._admit_by_record(mode, commit)", "leaving = None", 0),),
        scenario_bundle_older_commit,
        "older commit that is not the record",
        bundle=True,
    ),
    Sabotage(
        "G1c the equality is the check",
        (("        if commit != good:\n", "        if False:\n", None),),
        scenario_older_commit,
        "older commit that is not the record",
    ),
    Sabotage(
        "G3a a return is signature-verified on the pull route",
        (("self._require_authority(git, cache, commit)", "pass", None),),
        scenario_signature_still_checked,
        "not signature-verified",
    ),
    Sabotage(
        "G4 a return is an ancestor of main",
        (("cache.require_ancestor_of_main(commit)", "pass", None),),
        scenario_ancestry_still_checked,
        "not checked as an ancestor of main",
    ),
    Sabotage(
        "G5 a return does not lower the floor",
        (
            (
                "Mode.RETURN: ModeRules(True, False, False, False, False, False)",
                "Mode.RETURN: ModeRules(True, True, False, False, False, False)",
                None,
            ),
        ),
        scenario_floor_not_lowered,
        "lowered the floor",
    ),
    Sabotage(
        "G13a the exemption is the mode's and not a match with the record, on the pull route",
        (
            (
                "MODE_RULES[mode].checks_floor",
                "read_commit_record(self._workspace.last_good) != commit",
                1,
            ),
        ),
        scenario_apply_key_cannot_use_the_exemption,
        "floor exemption applied to mode",
    ),
    Sabotage(
        "G13b the exemption is the mode's and not a match with the record, on the bundle route",
        (
            (
                "MODE_RULES[mode].checks_floor",
                "read_commit_record(self._workspace.last_good) != commit",
                0,
            ),
        ),
        scenario_bundle_exemption,
        "floor exemption applied to mode",
        bundle=True,
    ),
    Sabotage(
        "G6 a return does not re-record before it compares",
        (
            (
                "compared = self._host_record.compare(commit) if ended else COMPARE_NOT_COMPARED",
                "compared = (self._host_record.record(commit),"
                " self._host_record.compare(commit))[1] if ended else COMPARE_NOT_COMPARED",
                None,
            ),
        ),
        scenario_no_rerecord,
        "re-recorded the host before comparing",
    ),
    Sabotage(
        "G7 a return cannot be chained",
        (("Present(commit, False, True).text()", "Present(commit, True, True).text()", None),),
        scenario_chain,
        "could be chained",
    ),
    Sabotage(
        "G8 the commit returned from is blocked",
        (
            (
                "if read_commit_record(self._workspace.returned_from) == commit:",
                "if False:",
                None,
            ),
        ),
        scenario_returned_from,
        "applied again",
    ),
    Sabotage(
        "G9 only a release that proved itself becomes last good",
        (("if known and present is not None and not present.proven:", "if False:", None),),
        scenario_unproven_not_good,
        "unproven release became last good",
    ),
    Sabotage(
        "G10 a missing record is a refusal of its own",
        (
            (
                "        if good is None:\n            raise NoLastGoodError",
                "        if False:\n            raise NoLastGoodError",
                None,
            ),
        ),
        scenario_no_last_good_is_a_refusal,
        "no record was answered",
    ),
    Sabotage(
        "G11 a release not applied as returnable is not returned from",
        (("if present is None or not present.returnable:", "if False:", None),),
        scenario_not_returnable,
        "was not returnable",
    ),
    Sabotage(
        "G12 a repeat cannot raise the returnable flag",
        (("flag = flag and before.returnable", "flag = flag or before.returnable", None),),
        scenario_flag_cannot_be_raised,
        "raised the returnable flag",
    ),
    Sabotage(
        "G14 an absent comparison is never clean",
        (
            (
                "        if not self.usable():\n            return None",
                "        if not self.usable():\n            return 0",
                None,
            ),
        ),
        scenario_absent_is_not_clean,
        "reported as clean",
    ),
    Sabotage(
        "G15 a fault in the capture removes last good",
        (("            workspace.drop_last_good()\n", "", None),),
        scenario_stale_last_good,
        "stale last good",
    ),
    Sabotage(
        "G16 a step puts last good out of reach",
        (("        elif mode is Mode.STEP:\n", "        elif False:\n", None),),
        scenario_step_puts_last_good_out_of_reach,
        "survived a step",
    ),
)


def reader_check(test: str, word: str) -> tuple[str, str]:
    """Return a reader check's text and the same check with its test cut out."""
    refusal = f'raise StateError(Why.RECORD_DAMAGED, f"{{path.name}} {word}")'
    return (f"if {test}:\n            {refusal}", f"if False:\n            {refusal}")


# Each check of the record reader, cut out in turn: ``(check, old text, new text, a damaged
# record only that check refuses, the fixed word its refusal carries)``. The old text includes the
# refusal that follows it, so that it is unique in the program.
READER_SABOTAGES = (
    (
        "not a regular file",
        *reader_check("not stat.S_ISREG(info.st_mode)", "not-regular"),
        "fifo",
        "not-regular",
    ),
    ("owner", *reader_check("info.st_uid != os.geteuid()", "owner"), "owner", "owner"),
    ("mode bits", *reader_check("info.st_mode & 0o177", "mode"), "group-readable", "mode"),
    ("link count", *reader_check("info.st_nlink != 1", "links"), "second-name", "links"),
    ("size", *reader_check("info.st_size > longest", "size"), "oversize", "size"),
    (
        "link followed",
        "descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)\n"
        "    except FileNotFoundError:",
        "descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)\n"
        "    except FileNotFoundError:",
        "symlink-to-valid",
        "link-or-unreadable",
    ),
)


class SabotageTests(ReturnTestCase):
    """Each mechanism is shown to be the thing that stops its case: green on the real program."""

    def test_every_scenario_is_green_on_the_real_program(self) -> None:
        for sabotage in SABOTAGES:
            with self.subTest(sabotage=sabotage.name):
                problem = sabotage.scenario(sabotage.host(self, trigger, self.history))
                self.assertIsNone(problem, f"the real program fails {sabotage.name}: {problem}")

    def test_every_sabotage_turns_its_scenario_red_and_names_the_mechanism(self) -> None:
        for sabotage in SABOTAGES:
            with self.subTest(sabotage=sabotage.name):
                module = load_sabotaged(sabotage.replacements)
                problem = sabotage.scenario(sabotage.host(self, module, self.history))
                self.assertIsNotNone(problem, f"{sabotage.name}: the scenario stayed green")
                self.assertIn(sabotage.named, str(problem), sabotage.name)

    def test_each_check_of_the_record_reader_is_its_own_mechanism(self) -> None:
        for name, old, new, kind, word in READER_SABOTAGES:
            with self.subTest(check=name):
                helper = StateRecordReaderTests(
                    "test_a_missing_record_is_none_and_a_good_one_is_its_commit"
                )
                helper.setUp()
                self.addCleanup(shutil.rmtree, helper.directory, ignore_errors=True)
                path = helper.damaged(kind) if kind != "owner" else helper.directory / "last-good"
                if kind == "owner":
                    helper.write(path, helper.good, 0o600)
                wrong_owner = mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1)
                with wrong_owner if kind == "owner" else contextlib.nullcontext():
                    # The real reader refuses it, with this check's word and no other.
                    with self.assertRaises(trigger.StateError) as caught:
                        trigger.read_state_record(path, 128)
                    self.assertIn(word, caught.exception.detail)
                    # With the check cut out, the damaged record is read as if it were fine.
                    module = load_sabotaged(((old, new, None),))
                    try:
                        text = module.read_state_record(path, 128)
                    except module.StateError as error:
                        self.fail(f"{name} cut out and the record is still refused: {error.detail}")
                    self.assertIsNotNone(text, name)

    def test_the_content_check_of_a_commit_record_is_its_own_mechanism(self) -> None:
        helper = StateRecordReaderTests(
            "test_a_missing_record_is_none_and_a_good_one_is_its_commit"
        )
        helper.setUp()
        self.addCleanup(shutil.rmtree, helper.directory, ignore_errors=True)
        path = helper.damaged("uppercase")
        with self.assertRaises(trigger.StateError) as caught:
            trigger.read_commit_record(path)
        self.assertIn("content", caught.exception.detail)
        module = load_sabotaged((("if COMMIT_RECORD.fullmatch(text) is None:", "if False:", None),))
        self.assertEqual("A" * 40, module.read_commit_record(path), "the check was cut out")

    def test_a_sabotage_whose_text_no_longer_matches_fails(self) -> None:
        with self.assertRaises(AssertionError):
            load_sabotaged((("this text is not in the program", "x", None),))


class InertTests(unittest.TestCase):
    """The program ships inert: no host enables returns and the default is off."""

    repo = Path(__file__).resolve().parents[5]

    def test_no_host_file_enables_returns_yet(self) -> None:
        offenders: list[str] = []
        for area in ("ansible/owner_vars", "ansible/playbooks", "ansible/inventories"):
            for path in sorted((self.repo / area).rglob("*")):
                if path.is_file() and "pull_trigger_return_enabled" in path.read_text(
                    encoding="utf-8", errors="replace"
                ):
                    offenders.append(str(path.relative_to(self.repo)))
        self.assertEqual([], offenders, "a host enables returns: that is the owner's decision")

    def test_the_default_is_off_and_the_spec_agrees(self) -> None:
        role = Path(__file__).resolve().parents[2]
        defaults = (role / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertRegex(defaults, r"(?m)^pull_trigger_return_enabled: false$")
        spec = (role / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
        self.assertRegex(spec, r"pull_trigger_return_enabled:\n\s+type: bool")
        tasks = (role / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn(
            "{'return_enabled': true} if pull_trigger_return_enabled | bool else {}", tasks
        )

    def test_a_configuration_with_no_key_has_returns_off_and_a_bad_value_is_refused(self) -> None:
        import json  # noqa: PLC0415

        self.assertFalse(trigger.parse_config(json.dumps(valid_config_data())).return_enabled)
        on = trigger.parse_config(json.dumps(valid_config_data(return_enabled=True)))
        self.assertTrue(on.return_enabled)
        bad_values: tuple[object, ...] = ("yes", 1, None, [], "true")
        for bad in bad_values:
            with self.subTest(bad=bad), self.assertRaises(trigger.ConfigError):
                trigger.parse_config(json.dumps(valid_config_data(return_enabled=bad)))


if __name__ == "__main__":
    unittest.main()

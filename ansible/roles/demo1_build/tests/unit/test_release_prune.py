"""The role removes the release directories of other pins, and only those.

A pin bump lays a new directory under the releases directory, and a return to the older commit
used to leave the newer one behind, so the disk grew with every bump. tasks/_release_prune.yml
removes every directory named for a commit that is not the pinned release or the one `current`
points at. It must not remove the live release, a link, a file or any other name, and must not
follow a link out of the releases directory, because root runs it.

The tasks are run for real, with this interpreter's ansible-playbook, over a scratch tree whose
paths are given as extra variables (which outrank the role's). A sabotage test breaks one
safeguard in a copy of the tasks file and requires the case that guards it to show the damage.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
PRUNE = ROLE / "tasks" / "_release_prune.yml"
PINNED = str(
    yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))[
        "demo1_build_source_sha"
    ]
)
OLD = "a" * 40
OLDER = "b" * 40
UPPER = "1" + "B" * 39  # upper case: not a commit name, and no clash on a case-folding disk
REFUSED = "is a link or is not a directory"
PIN_REFUSED = "is not a full commit id"
NOT_THERE = "is not a real directory. Nothing is removed"
FLAGS_REFUSED = "exists, holds no drain flag and there is no marker"
MAIN = ROLE / "tasks" / "main.yml"
DIRS = ROLE / "tasks" / "_dirs.yml"
FRESH = ROLE / "tasks" / "_flag_fresh.yml"
FIRST = "Look at the drain-flag directory before it is declared"
LAST = "Decide whether this run seeds the drain flags"


@dataclass
class Tree:
    """A scratch host: the releases directory, the current link and a directory outside them."""

    root: Path

    @property
    def releases(self) -> Path:
        """The releases directory."""
        return self.root / "opt/branchleft/demo-host/releases"

    @property
    def current(self) -> Path:
        """The link the role points at the release."""
        return self.root / "opt/branchleft/demo-host/current"

    @property
    def outside(self) -> Path:
        """A directory the role must never touch."""
        return self.root / "outside"

    def release(self, name: str) -> Path:
        """Make a release directory holding a program, and return it."""
        path = self.releases / name
        (path / "demo-host/provision").mkdir(parents=True)
        (path / "demo-host/provision/program.py").write_text("x", encoding="utf-8")
        return path

    def host(self) -> None:
        """What the role leaves: the pinned release, two others, and current at the pinned one."""
        self.outside.mkdir(parents=True)
        (self.outside / "precious").write_text("keep", encoding="utf-8")
        self.release(PINNED)
        self.release(OLD)
        self.release(OLDER)
        self.current.symlink_to(self.releases / PINNED)

    def fresh(self) -> None:
        """What broker_deploy and the broker's first start leave, and the pinned release.

        The only sign of an earlier build the role can read here is another pin's release.
        """
        base = self.root / "var/lib/branchleft-broker"
        for path in (base / "drain-flags", base / "state", base / "lease"):
            path.mkdir(parents=True)
        (self.root / "etc/branchleft").mkdir(parents=True)
        (self.root / "etc/systemd/system").mkdir(parents=True)
        (self.root / "etc/branchleft/broker.env").write_text(
            f"PORT=8090\nBROKER_LEASE_DIR={base / 'lease'}\n"
            f"BROKER_STATE_DIR={base / 'state'}\nBROKER_DRAIN_FLAG_DIR={base / 'drain-flags'}\n",
            encoding="utf-8",
        )
        self.release(PINNED)
        self.release(OLD)
        self.current.symlink_to(self.releases / PINNED)

    def variables(self) -> dict[str, object]:
        """The role variables this tree overrides."""
        base = self.root / "var/lib/branchleft-broker"
        return {
            "demo1_build_releases_dir": str(self.releases),
            "demo1_build_release_dir": str(self.releases / PINNED),
            "demo1_build_current_link": str(self.current),
            "demo1_build_flag_dir": str(base / "drain-flags"),
            "demo1_build_preseed_marker": str(self.root / "etc/branchleft/marker"),
            "demo1_build_broker_env_file": str(self.root / "etc/branchleft/broker.env"),
            "demo1_build_broker_slot_state_dir": str(base / "state"),
            "demo1_build_broker_lease_dir": str(base / "lease"),
            "demo1_build_socket_root": str(self.root / "var/lib/branchleft/demo-router"),
            "demo1_build_candidate_dir": str(self.root / "var/lib/branchleft/demo-candidates"),
            "demo1_build_sidecar_image_env_path": str(self.root / "etc/branchleft/sidecar.env"),
            "demo1_build_slot_dir_base": str(self.root / "opt/branchleft"),
            "demo1_build_unit_dir": str(self.root / "etc/systemd/system"),
            "demo1_build_colour_instances": [],
        }


@dataclass
class Result:
    """What a run left: whether it passed, its output, and every path under the scratch host."""

    ok: bool
    output: str
    listing: list[str]

    def has(self, *parts: str) -> bool:
        """Whether a path (relative to the scratch host) is there; a link ends in @."""
        return str(Path(*parts)) in self.listing


def _dirs_slice() -> list[dict[str, object]]:
    """The tasks of _dirs.yml from the look at the flag directory to the decision to seed."""
    raw = yaml.safe_load(DIRS.read_text(encoding="utf-8"))
    names = [task.get("name") for task in raw]
    tasks: list[dict[str, object]] = raw[names.index(FIRST) : names.index(LAST) + 1]
    return tasks


def _ordered_tasks(main_text: str) -> list[dict[str, object]]:
    """The role's drain-flag proof and the prune, in the order main_text includes them."""
    includes = [
        str(task["ansible.builtin.include_tasks"])
        for task in yaml.safe_load(main_text)
        if "ansible.builtin.include_tasks" in task
    ]
    tasks: list[dict[str, object]] = []
    for name in includes:
        if name == "_dirs.yml":
            tasks.extend(_dirs_slice())
        elif name == "_release_prune.yml":
            tasks.append({"ansible.builtin.include_tasks": "_release_prune.yml"})
    return tasks


def _run(
    plant: Callable[[Tree], None],
    tasks_text: str | None = None,
    check: bool = False,
    *,
    base: Callable[[Tree], None] | None = None,
    variables: dict[str, object] | None = None,
    main_text: str | None = None,
) -> Result:
    """Plant a case on a host, run the tasks, and return what is left.

    With main_text the play is the drain-flag proof and the prune, in the order that text
    includes them; otherwise it is the prune alone.

    Raises:
        AssertionError: this interpreter's environment has no ansible-playbook.
    """
    playbook = Path(sys.executable).parent / "ansible-playbook"
    if not playbook.exists():
        message = f"{playbook} is missing: run these tests with the pinned tool environment"
        raise AssertionError(message)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        tree = Tree(root / "host")
        (base or Tree.host)(tree)
        plant(tree)
        (root / "_flag_fresh.yml").write_text(FRESH.read_text(encoding="utf-8"), encoding="utf-8")
        (root / "_release_prune.yml").write_text(
            tasks_text if tasks_text is not None else PRUNE.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        play = root / "play.yml"
        play.write_text(
            yaml.safe_dump(
                [
                    {
                        "hosts": "localhost",
                        "connection": "local",
                        "gather_facts": False,
                        "vars_files": [
                            str(ROLE / "defaults" / "main.yml"),
                            str(ROLE / "vars" / "main.yml"),
                        ],
                        "tasks": (
                            _ordered_tasks(main_text)
                            if main_text is not None
                            else [{"ansible.builtin.include_tasks": "_release_prune.yml"}]
                        ),
                    }
                ]
            ),
            encoding="utf-8",
        )
        extra = root / "extra.json"
        extra.write_text(
            json.dumps(
                {
                    "ansible_python_interpreter": sys.executable,
                    **tree.variables(),
                    **(variables or {}),
                }
            ),
            encoding="utf-8",
        )
        config = root / "ansible.cfg"
        config.write_text("", encoding="utf-8")
        environment = {
            **os.environ,
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_LOCALHOST_WARNING": "False",
            "ANSIBLE_INVENTORY_UNPARSED_WARNING": "False",
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_HOME": str(root / "ansible-home"),
        }
        command = [str(playbook), "-i", "localhost,", "-e", f"@{extra}", str(play)]
        if check:
            command.insert(1, "--check")
        # The command is built here from fixed paths and the scratch tree.
        done = subprocess.run(  # noqa: S603
            command, capture_output=True, text=True, check=False, env=environment, timeout=240
        )
        listing = [
            str(path.relative_to(tree.root)) + ("@" if path.is_symlink() else "")
            for path in tree.root.rglob("*")
        ]
        return Result(done.returncode == 0, done.stdout + done.stderr, listing)


Job = tuple[Callable[[Tree], None], "str | None", bool]


class Extra(TypedDict, total=False):
    """The keyword arguments of _run a case sets beyond the plant, the tasks text and check mode."""

    base: Callable[[Tree], None]
    variables: dict[str, object]
    main_text: str


def _run_many(jobs: dict[str, Job], extra: dict[str, Extra] | None = None) -> dict[str, Result]:
    """Run several cases at once, each on a tree of its own (a playbook start is most of a run).

    extra holds keyword arguments of _run for a case, by name.
    """
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as pool:
        futures = {
            name: pool.submit(
                _run,
                plant,
                text,
                check,
                base=(extra or {}).get(name, {}).get("base"),
                variables=(extra or {}).get(name, {}).get("variables"),
                main_text=(extra or {}).get(name, {}).get("main_text"),
            )
            for name, (plant, text, check) in jobs.items()
        }
        return {name: future.result() for name, future in futures.items()}


def _release(*parts: str) -> tuple[str, ...]:
    """A path under the releases directory, as the listing prints it."""
    return ("opt/branchleft/demo-host/releases", *parts)


def _nothing(_tree: Tree) -> None:
    """Plant nothing."""


def _remove(path: Path) -> None:
    """Remove a directory tree made by the tree helper, links included, never following one."""
    for inner in sorted(path.rglob("*"), reverse=True):
        if inner.is_dir() and not inner.is_symlink():
            inner.rmdir()
        else:
            inner.unlink()
    path.rmdir()


def _current_at_older(tree: Tree) -> None:
    tree.current.unlink()
    tree.current.symlink_to(tree.releases / OLD)


def _link_entry(tree: Tree) -> None:
    (tree.releases / ("c" * 40)).symlink_to(tree.outside)


def _odd_entries(tree: Tree) -> None:
    for name in ("not-a-commit", UPPER, "d" * 39, "e" * 41, "f" * 40 + ".bak"):
        (tree.releases / name).mkdir()
        (tree.releases / name / "kept").write_text("x", encoding="utf-8")


def _file_entry(tree: Tree) -> None:
    (tree.releases / ("9" * 40)).write_text("a file named for a commit", encoding="utf-8")


def _link_inside_a_stale_release(tree: Tree) -> None:
    (tree.releases / OLD / "demo-host" / "escape").symlink_to(tree.outside)


def _releases_is_a_link(tree: Tree) -> None:
    moved = tree.root / "elsewhere"
    tree.releases.rename(moved)
    tree.releases.symlink_to(moved)


def _releases_is_a_link_to_outside(tree: Tree) -> None:
    for name in (PINNED, OLD, OLDER):
        (tree.outside / name).mkdir()
        (tree.outside / name / "precious").write_text("keep", encoding="utf-8")
    _remove(tree.releases / PINNED)
    _remove(tree.releases / OLD)
    _remove(tree.releases / OLDER)
    tree.releases.rmdir()
    tree.releases.symlink_to(tree.outside)


def _no_releases(tree: Tree) -> None:
    for name in (PINNED, OLD, OLDER):
        _remove(tree.releases / name)
    tree.releases.rmdir()
    tree.current.unlink()


def _only_the_pinned_release(tree: Tree) -> None:
    _remove(tree.releases / OLD)
    _remove(tree.releases / OLDER)


class PruneTests(unittest.TestCase):
    def test_what_is_removed_and_what_is_kept(self) -> None:
        out = _run_many(
            {
                "stale": (_nothing, None, False),
                "current_at_older": (_current_at_older, None, False),
                "link_entry": (_link_entry, None, False),
                "odd_entries": (_odd_entries, None, False),
                "file_entry": (_file_entry, None, False),
                "link_inside": (_link_inside_a_stale_release, None, False),
                "check_mode": (_nothing, None, True),
                "no_releases": (_no_releases, None, False),
                "no_releases_plan": (_no_releases, None, True),
                "plan_names": (_current_at_older, None, True),
                "after_the_move": (_nothing, None, False),
                "only_pinned": (_only_the_pinned_release, None, False),
            }
        )
        with self.subTest(case="stale releases go, the pinned one stays"):
            result = out["stale"]
            self.assertTrue(result.ok, result.output)
            self.assertTrue(result.has(*_release(PINNED, "demo-host/provision/program.py")))
            self.assertFalse(result.has(*_release(OLD)))
            self.assertFalse(result.has(*_release(OLDER)))
        with self.subTest(case="the release current points at stays"):
            result = out["current_at_older"]
            self.assertTrue(result.ok, result.output)
            self.assertTrue(result.has(*_release(OLD, "demo-host/provision/program.py")))
            self.assertTrue(result.has(*_release(PINNED)))
            self.assertFalse(result.has(*_release(OLDER)))
        with self.subTest(case="a link entry is left, and so is what it names"):
            result = out["link_entry"]
            self.assertTrue(result.ok, result.output)
            self.assertTrue(
                result.has(*_release("c" * 40)) or result.has(*_release("c" * 40 + "@"))
            )
            self.assertTrue(result.has("outside", "precious"))
        with self.subTest(case="other names are left"):
            result = out["odd_entries"]
            self.assertTrue(result.ok, result.output)
            for name in ("not-a-commit", UPPER, "d" * 39, "e" * 41, "f" * 40 + ".bak"):
                self.assertTrue(result.has(*_release(name, "kept")), name)
        with self.subTest(case="a file named for a commit is left"):
            result = out["file_entry"]
            self.assertTrue(result.ok, result.output)
            self.assertTrue(result.has(*_release("9" * 40)))
        with self.subTest(case="a link inside a stale release is not followed"):
            result = out["link_inside"]
            self.assertTrue(result.ok, result.output)
            self.assertFalse(result.has(*_release(OLD)))
            self.assertTrue(result.has("outside", "precious"))
        with self.subTest(case="a plan removes nothing"):
            result = out["check_mode"]
            self.assertTrue(result.ok, result.output)
            self.assertTrue(result.has(*_release(OLD)))
            self.assertTrue(result.has(*_release(OLDER)))
            self.assertIn("would be removed", result.output)
        with self.subTest(case="a plan names what it would remove, and marks the live release"):
            printed = out["plan_names"].output
            self.assertIn(f"{OLD} (current today)", printed)
            self.assertIn(OLDER, printed)
            self.assertNotIn(f"{OLDER} (current today)", printed)
            self.assertNotIn(PINNED, printed)
        with self.subTest(case="the plan on a bump is exactly what the apply then removes"):
            # The plan reads current at the older release, as before the apply moves it. The apply
            # has moved it to the pinned release (here, the stale case) and removes both.
            plan = out["plan_names"].output
            apply = out["after_the_move"]
            for name in (OLD, OLDER):
                self.assertIn(name, plan)
                self.assertFalse(apply.has(*_release(name)), name)
            self.assertIn("2 release directories", plan)
        with self.subTest(case="a plan on a host with no releases directory yet is not an error"):
            self.assertTrue(out["no_releases_plan"].ok, out["no_releases_plan"].output)
        with self.subTest(case="an apply without the pinned release removes nothing and stops"):
            self.assertFalse(out["no_releases"].ok, out["no_releases"].output)
            self.assertIn(NOT_THERE, out["no_releases"].output)
        with self.subTest(case="a host with only the pinned release changes nothing"):
            result = out["only_pinned"]
            self.assertTrue(result.ok, result.output)
            self.assertIn("changed=0", result.output)

    def test_a_releases_directory_that_is_a_link_is_refused_and_nothing_is_removed(self) -> None:
        out = _run_many(
            {
                "link": (_releases_is_a_link, None, False),
                "outside": (_releases_is_a_link_to_outside, None, False),
            }
        )
        for name, result in out.items():
            with self.subTest(case=name):
                self.assertFalse(result.ok, result.output)
                self.assertIn(REFUSED, result.output)
        for name in (OLD, OLDER):
            self.assertTrue(out["outside"].has("outside", name, "precious"), name)


class GuardTests(unittest.TestCase):
    """The prune file refuses on its own, run alone, when there is no pin to keep."""

    def test_a_pin_that_is_not_a_commit_id_removes_nothing_and_fails(self) -> None:
        empty: dict[str, object] = {"demo1_build_source_sha": ""}
        jobs: dict[str, Job] = {
            "empty": (_nothing, None, False),
            "null": (_nothing, None, False),
            "short": (_nothing, None, False),
            "upper": (_nothing, None, False),
            "missing": (_remove_pinned, None, False),
        }
        extra: dict[str, Extra] = {
            "empty": {"variables": empty},
            "null": {"variables": {"demo1_build_source_sha": None}},
            "short": {"variables": {"demo1_build_source_sha": "abc123"}},
            "upper": {"variables": {"demo1_build_source_sha": "A" * 40}},
        }
        out = _run_many(jobs, extra)
        for name, result in out.items():
            with self.subTest(case=name):
                self.assertFalse(result.ok, result.output)
                self.assertTrue(result.has("outside", "precious"))
                for release in (OLD, OLDER):
                    self.assertTrue(result.has(*_release(release)), release)
        for name in ("empty", "null", "short", "upper"):
            self.assertIn(PIN_REFUSED, out[name].output, name)
            self.assertTrue(out[name].has(*_release(PINNED)), name)
        self.assertIn(NOT_THERE, out["missing"].output)


def _remove_pinned(tree: Tree) -> None:
    _remove(tree.releases / PINNED)


class OrderTests(unittest.TestCase):
    """A host whose only sign of an earlier build is another pin's release is refused."""

    def test_the_proof_refuses_before_the_prune_can_remove_the_sign(self) -> None:
        main = MAIN.read_text(encoding="utf-8")
        result = _run(_nothing, base=Tree.fresh, main_text=main)
        self.assertFalse(result.ok, result.output)
        self.assertIn(FLAGS_REFUSED, result.output)
        self.assertTrue(result.has(*_release(OLD, "demo-host/provision/program.py")))
        self.assertTrue(result.has(*_release(PINNED)))

    def test_without_another_pin_the_same_host_is_proven_fresh_and_the_prune_has_nothing_to_do(
        self,
    ) -> None:
        main = MAIN.read_text(encoding="utf-8")
        result = _run(_remove_old, base=Tree.fresh, main_text=main)
        self.assertTrue(result.ok, result.output)
        self.assertNotIn(FLAGS_REFUSED, result.output)

    def test_with_the_prune_included_first_the_sign_is_deleted_and_the_host_reads_fresh(
        self,
    ) -> None:
        """The old order: this is the damage the wiring test and the order test exist to catch."""
        result = _run(_nothing, base=Tree.fresh, main_text=_prune_moved_before_dirs())
        self.assertTrue(result.ok, result.output)
        self.assertFalse(result.has(*_release(OLD)))


def _remove_old(tree: Tree) -> None:
    _remove(tree.releases / OLD)


def _include_names(main_text: str) -> list[str]:
    return [
        str(task["ansible.builtin.include_tasks"])
        for task in yaml.safe_load(main_text)
        if "ansible.builtin.include_tasks" in task
    ]


def _prune_moved_before_dirs() -> str:
    """main.yml as it was: the prune included before the drain-flag step.

    Raises:
        AssertionError: main.yml does not hold the include, or the task it moves before, once.
    """
    text = MAIN.read_text(encoding="utf-8")
    block = (
        "- name: Remove the release directories of other pins\n"
        "  ansible.builtin.include_tasks: _release_prune.yml\n"
    )
    if text.count(block) != 1:
        message = "main.yml does not include the prune exactly once in the expected form"
        raise AssertionError(message)
    anchor = "- name: Compare the sudoers grant with the pinned generator\n"
    if text.count(anchor) != 1:
        message = "main.yml has no single task named for the sudoers comparison"
        raise AssertionError(message)
    return text.replace(block, "").replace(anchor, block + "\n" + anchor)


STAT = "demo1_build_prune_dir_stat.stat"
ISDIR = f"      - not {STAT}.exists or {STAT}.isdir\n"
ISLNK = f"      - not {STAT}.exists or not {STAT}.islnk\n"
PIN_SHAPE = (
    "      - demo1_build_source_sha | default('') | string is match(demo1_build_sha_pattern)\n"
)
PIN_DIR = (
    "      - demo1_build_release_dir == demo1_build_releases_dir ~ '/' ~ demo1_build_source_sha\n"
)
THERE = "demo1_build_prune_pinned_stat.stat"
THERE_EXISTS = f"      - {THERE}.exists\n"
THERE_ISDIR = f"      - {THERE}.isdir\n"
THERE_ISLNK = f"      - not {THERE}.islnk\n"
# What each safeguard is, as text in the tasks file, and what replaces it to break it.
BREAKS: dict[str, tuple[str, str]] = {
    "pinned": (
        "{{ ([demo1_build_source_sha] + demo1_build_prune_kept_by_link)",
        "{{ ([] + demo1_build_prune_kept_by_link)",
    ),
    "current": (
        "else [demo1_build_prune_current_stat.stat.lnk_source | basename] }}",
        "else [] }}",
    ),
    "name": ("      - '{{ demo1_build_sha_pattern }}'\n", "      - '.*'\n"),
    "type": ("    file_type: directory\n", "    file_type: any\n"),
    "link": (ISDIR + ISLNK, "      - true\n"),
    "pin": (PIN_SHAPE + PIN_DIR, "      - true\n"),
    "pinned_there": (THERE_EXISTS + THERE_ISDIR + THERE_ISLNK, "      - true\n"),
}


def _broken(safeguard: str) -> str:
    """The tasks file with one safeguard removed.

    Raises:
        AssertionError: the safeguard's text is not in the file exactly once.
    """
    text, replacement = BREAKS[safeguard]
    source = PRUNE.read_text(encoding="utf-8")
    if source.count(text) != 1:
        message = f"the {safeguard} safeguard is not in _release_prune.yml exactly once: {text!r}"
        raise AssertionError(message)
    return source.replace(text, replacement)


class SabotageTests(unittest.TestCase):
    """Break one safeguard and the case that guards it shows the damage."""

    def test_each_removed_safeguard_does_its_damage(self) -> None:
        out = _run_many(
            {
                "pinned": (_current_at_older, _broken("pinned"), False),
                "current": (_current_at_older, _broken("current"), False),
                "name": (_odd_entries, _broken("name"), False),
                "type": (_link_entry, _broken("type"), False),
                "link": (_releases_is_a_link_to_outside, _broken("link"), False),
                "pin": (_current_at_older, _broken("pin"), False),
                "pinned_there": (_remove_pinned, _broken("pinned_there"), False),
            },
            {
                "pin": {"variables": {"demo1_build_source_sha": ""}},
                "pinned_there": {"variables": {}},
            },
        )
        self.assertFalse(
            out["pinned"].has(*_release(PINNED, "demo-host/provision/program.py")), "pinned"
        )
        self.assertFalse(out["current"].has(*_release(OLD)), "the release current points at")
        self.assertFalse(
            out["name"].has(*_release("not-a-commit", "kept")), "a name that is not a commit"
        )
        self.assertFalse(out["type"].has(*_release("c" * 40 + "@")), "a link entry")
        # With no pin to keep every release goes; with the pinned release missing the rest go.
        self.assertFalse(out["pin"].has(*_release(PINNED)), "an empty pin keeps nothing")
        self.assertFalse(out["pin"].has(*_release(OLDER)), "the rest go")
        self.assertFalse(out["pinned_there"].has(*_release(OLD)), "without the pinned release")
        # With the link allowed the removal deletes in the directory the link names.
        self.assertFalse(
            out["link"].has("outside", OLD, "precious"), "a directory outside the releases"
        )

    def test_each_break_is_distinct(self) -> None:
        source = PRUNE.read_text(encoding="utf-8")
        broken = [_broken(name) for name in BREAKS]
        self.assertEqual(len(broken), len(set(broken)))
        self.assertTrue(all(text != source for text in broken))


class WiringTests(unittest.TestCase):
    def test_the_role_includes_the_prune_last_after_every_refusal_and_the_read_back(self) -> None:
        files = _include_names(MAIN.read_text(encoding="utf-8"))
        self.assertEqual(1, files.count("_release_prune.yml"), files)
        self.assertEqual("_release_prune.yml", files[-1], files)
        for before in (
            "_inputs.yml",
            "_holder_scan.yml",
            "_release.yml",
            "_dirs.yml",
            "_integrity.yml",
        ):
            self.assertLess(files.index(before), files.index("_release_prune.yml"), before)

    def test_the_old_order_is_caught(self) -> None:
        files = _include_names(_prune_moved_before_dirs())
        self.assertLess(files.index("_release_prune.yml"), files.index("_dirs.yml"))
        self.assertNotEqual("_release_prune.yml", files[-1])


if __name__ == "__main__":
    unittest.main()

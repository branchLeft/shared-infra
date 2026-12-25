"""The drain flags are seeded on a host proven fresh and on no other; an empty directory with
any sign of an earlier build is refused with the same message.

The broker, started by broker_deploy before this role, makes an empty drain-flag directory on a
host that has never built a colour. tasks/_dirs.yml must seed that one directory and refuse every
other empty, unmarked one, because seeding a host where a colour is live would drain it.
tasks/_flag_fresh.yml reads the host for the signs of an earlier build.

The tasks are run for real, with this interpreter's ansible-playbook: the role's own tasks from the
look at the flag directory to the decision to seed, over a scratch tree, the paths given as extra
variables (which outrank the role's). Each case plants one sign. A sabotage test then breaks the
one check that reads that sign, in a copy of the tasks file, and requires the same case to be
accepted: a case that stayed refused with its check removed would not be testing it. The one
sign the scratch tree cannot plant, an active colour unit, needs systemd and is held by the
fresh_host Molecule scenario.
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
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
DIRS = ROLE / "tasks" / "_dirs.yml"
FRESH = ROLE / "tasks" / "_flag_fresh.yml"
FIRST = "Look at the drain-flag directory before it is declared"
LAST = "Decide whether this run seeds the drain flags"
REFUSED = "exists, holds no drain flag and there is no marker"
SHA = str(
    yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))[
        "demo1_build_source_sha"
    ]
)
ALL_THREE = (
    "{{ demo1_build_fresh_env_ok and demo1_build_fresh_dirs_empty and demo1_build_fresh_no_trace }}"
)
NOT_A_LIST = "the tasks file is not a list of mappings"


def _tasks() -> list[dict[str, object]]:
    """The tasks of _dirs.yml from the look at the flag directory to the decision to seed.

    Raises:
        TypeError: the file is not a list of tasks.
        AssertionError: either task is missing or renamed.
    """
    raw = yaml.safe_load(DIRS.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(task, dict) for task in raw):
        raise TypeError(NOT_A_LIST)
    names = [task.get("name") for task in raw]
    for name in (FIRST, LAST):
        if name not in names:
            message = f"_dirs.yml has no task named {name!r}"
            raise AssertionError(message)
    return raw[names.index(FIRST) : names.index(LAST) + 1]


class Tree:
    """A scratch host: every path the role reads, under one root."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.flag_dir = root / "var/lib/branchleft-broker/drain-flags"
        self.state = root / "var/lib/branchleft-broker/state"
        self.lease = root / "var/lib/branchleft-broker/lease"
        self.env = root / "etc/branchleft/broker.env"
        self.marker = root / "etc/branchleft/demo1-drain-flags-preseeded"
        self.socket_root = root / "var/lib/branchleft/demo-router"
        self.candidates = root / "var/lib/branchleft/demo-candidates"
        self.sidecar_pin = root / "etc/branchleft/demo-sidecar.image.env"
        self.slot_base = root / "opt/branchleft"
        self.unit_dir = root / "etc/systemd/system"
        self.releases = root / "opt/branchleft/demo-host/releases"

    def env_text(self, state: Path | None = None, lease: Path | None = None) -> str:
        """The broker's environment file, naming the directories given or the fresh host's own."""
        return (
            f"PORT=8090\nBROKER_LEASE_DIR={lease or self.lease}\n"
            f"BROKER_STATE_DIR={state or self.state}\nBROKER_DRAIN_FLAG_DIR={self.flag_dir}\n"
        )

    def make_fresh_host(self) -> None:
        """What broker_deploy and the broker's first start leave: the empty directories."""
        for path in (self.flag_dir, self.state, self.lease, self.unit_dir, self.releases / SHA):
            path.mkdir(parents=True, exist_ok=True)
        self.env.parent.mkdir(parents=True, exist_ok=True)
        self.env.write_text(self.env_text(), encoding="utf-8")

    def variables(self) -> dict[str, object]:
        """The role variables this tree overrides."""
        return {
            "demo1_build_flag_dir": str(self.flag_dir),
            "demo1_build_preseed_marker": str(self.marker),
            "demo1_build_broker_env_file": str(self.env),
            "demo1_build_broker_slot_state_dir": str(self.state),
            "demo1_build_broker_lease_dir": str(self.lease),
            "demo1_build_socket_root": str(self.socket_root),
            "demo1_build_candidate_dir": str(self.candidates),
            "demo1_build_sidecar_image_env_path": str(self.sidecar_pin),
            "demo1_build_slot_dir_base": str(self.slot_base),
            "demo1_build_unit_dir": str(self.unit_dir),
            "demo1_build_releases_dir": str(self.releases),
            "demo1_build_colour_instances": [],
        }


def _run(plant: Callable[[Tree], None], fresh_text: str | None = None) -> tuple[str | None, str]:
    """Plant a case on a fresh host and run the tasks.

    Returns the decision to seed ("True" or "False"), or None when the run stopped, and the output.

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
        tree.make_fresh_host()
        plant(tree)
        (root / "_flag_fresh.yml").write_text(
            fresh_text if fresh_text is not None else FRESH.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        decided = root / "decided"
        record = {
            "ansible.builtin.copy": {
                "content": "{{ demo1_build_flags_seed }}",
                "dest": str(decided),
                "mode": "0600",
            }
        }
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
                        "tasks": [*_tasks(), record],
                    }
                ]
            ),
            encoding="utf-8",
        )
        extra = root / "extra.json"
        extra.write_text(
            json.dumps({"ansible_python_interpreter": sys.executable, **tree.variables()}),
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
        # The command is built here from fixed paths and the scratch tree.
        done = subprocess.run(  # noqa: S603
            command, capture_output=True, text=True, check=False, env=environment, timeout=240
        )
        output = done.stdout + done.stderr
        if done.returncode == 0 and decided.exists():
            return decided.read_text(encoding="utf-8"), output
        return None, output


def _run_many(
    jobs: dict[str, tuple[Callable[[Tree], None], str | None]],
) -> dict[str, tuple[str | None, str]]:
    """Run several cases at once, each on a tree of its own (a playbook start is most of a run)."""
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as pool:
        futures = {name: pool.submit(_run, plant, text) for name, (plant, text) in jobs.items()}
        return {name: future.result() for name, future in futures.items()}


def _touch(path: Path) -> None:
    """Make a file, and the directories above it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")


def _plant_state_file(tree: Tree) -> None:
    _touch(tree.state / "0.json")


def _plant_lease_file(tree: Tree) -> None:
    _touch(tree.lease / "0.json")


def _plant_hidden_state_file(tree: Tree) -> None:
    _touch(tree.state / ".0.json.tmp")


def _plant_no_state_dir(tree: Tree) -> None:
    tree.state.rmdir()


def _plant_records_dir(tree: Tree) -> None:
    _touch(tree.state / "records" / "slot-records.json")


def _plant_state_file_beside_records(tree: Tree) -> None:
    _plant_records_dir(tree)
    _plant_state_file(tree)


def _plant_records_file(tree: Tree) -> None:
    _touch(tree.state / "records")


def _plant_records_link(tree: Tree) -> None:
    elsewhere = tree.root / "records-elsewhere"
    elsewhere.mkdir()
    (tree.state / "records").symlink_to(elsewhere)


def _plant_lease_records_dir(tree: Tree) -> None:
    (tree.lease / "records").mkdir()


def _plant_no_lease_dir(tree: Tree) -> None:
    tree.lease.rmdir()


def _plant_linked_lease_dir(tree: Tree) -> None:
    tree.lease.rmdir()
    elsewhere = tree.root / "elsewhere"
    elsewhere.mkdir()
    tree.lease.symlink_to(elsewhere)


def _plant_no_env(tree: Tree) -> None:
    tree.env.unlink()


def _plant_other_state_dir(tree: Tree) -> None:
    tree.env.write_text(tree.env_text(state=tree.root / "elsewhere"), encoding="utf-8")


def _plant_lease_line_twice(tree: Tree) -> None:
    tree.env.write_text(
        tree.env_text() + f"BROKER_LEASE_DIR={tree.root / 'elsewhere'}\n", encoding="utf-8"
    )


def _plant_no_lease_line(tree: Tree) -> None:
    tree.env.write_text(
        "\n".join(
            line for line in tree.env_text().splitlines() if not line.startswith("BROKER_LEASE_DIR")
        )
        + "\n",
        encoding="utf-8",
    )


def _plant_socket_root(tree: Tree) -> None:
    tree.socket_root.mkdir(parents=True)


def _plant_dangling_socket_root(tree: Tree) -> None:
    tree.socket_root.parent.mkdir(parents=True, exist_ok=True)
    tree.socket_root.symlink_to(tree.root / "nowhere")


def _plant_slot_dir(tree: Tree) -> None:
    (tree.slot_base / "demo-3").mkdir(parents=True, exist_ok=True)


def _plant_sidecar_pin(tree: Tree) -> None:
    _touch(tree.sidecar_pin)


def _plant_candidates(tree: Tree) -> None:
    tree.candidates.mkdir(parents=True)


def _plant_dropin_dir(tree: Tree) -> None:
    (tree.unit_dir / "branchleft-compose@demo-0-a.service.d").mkdir(parents=True)


def _plant_compose_template(tree: Tree) -> None:
    _touch(tree.unit_dir / "branchleft-compose@.service")


def _plant_router_template(tree: Tree) -> None:
    _touch(tree.unit_dir / "branchleft-health-router@.service")


def _plant_enablement_link(tree: Tree) -> None:
    wants = tree.unit_dir / "multi-user.target.wants"
    wants.mkdir(parents=True)
    (wants / "branchleft-health-router@0.service").symlink_to(tree.root / "nowhere")


def _plant_other_release(tree: Tree) -> None:
    (tree.releases / ("0" * 40)).mkdir(parents=True)


def _plant_other_release_file(tree: Tree) -> None:
    _touch(tree.releases / "stray")


# case name -> (plant it, the one check whose removal must make it seed)
SIGNS: dict[str, tuple[Callable[[Tree], None], str]] = {
    "a slot state file": (_plant_state_file, "contents"),
    "a lease file": (_plant_lease_file, "contents"),
    "a slot state file beside the records directory": (
        _plant_state_file_beside_records,
        "contents",
    ),
    "a file named records in the state directory": (_plant_records_file, "contents"),
    "a link named records in the state directory": (_plant_records_link, "contents"),
    "a records directory in the lease directory": (_plant_lease_records_dir, "contents"),
    "a hidden file in the state directory": (_plant_hidden_state_file, "contents"),
    "no slot state directory": (_plant_no_state_dir, "plain"),
    "no lease directory": (_plant_no_lease_dir, "plain"),
    "a lease directory that is a link": (_plant_linked_lease_dir, "plain"),
    "no environment file": (_plant_no_env, "env"),
    "an environment file naming another state directory": (_plant_other_state_dir, "env"),
    "an environment file naming the lease directory twice": (_plant_lease_line_twice, "env"),
    "an environment file with no lease directory": (_plant_no_lease_line, "env"),
    "the router's socket tree": (_plant_socket_root, "paths"),
    "a link where the socket tree goes": (_plant_dangling_socket_root, "paths"),
    "a slot directory": (_plant_slot_dir, "paths"),
    "the drain sidecar's pin file": (_plant_sidecar_pin, "paths"),
    "the candidate directory": (_plant_candidates, "paths"),
    "a colour drop-in directory": (_plant_dropin_dir, "units"),
    "the shared compose template": (_plant_compose_template, "units"),
    "the health router's template unit": (_plant_router_template, "units"),
    "a link that enables a router": (_plant_enablement_link, "units"),
    "a release directory of another pin": (_plant_other_release, "releases"),
    "a stray file in the releases directory": (_plant_other_release_file, "releases"),
}

# check name -> (the text of the check in _flag_fresh.yml, what it is replaced with to remove it)
BREAKS: dict[str, tuple[str, str]] = {
    "env": ("{{ demo1_build_fresh_env_ok and ", "{{ "),
    "plain": (
        "| rejectattr('stat.islnk') | list | length == 2",
        "| rejectattr('stat.islnk') | list | length >= 0",
    ),
    "contents": (
        "(demo1_build_fresh_dirs_found.results | map(attribute='matched', default=0) | sum)"
        " == demo1_build_fresh_records | length",
        "true",
    ),
    "paths": (
        "(demo1_build_fresh_paths_stat.results | selectattr('stat.exists') | list | length) == 0",
        "true",
    ),
    "units": ("demo1_build_fresh_units_found.matched == 0", "true"),
    "releases": ("demo1_build_fresh_releases_found.matched == 0", "true"),
}


def _broken(check: str) -> str:
    """The tasks file with one check removed.

    Raises:
        AssertionError: the check's text is not in the file (it was reworded, so the break is void).
    """
    text, replacement = BREAKS[check]
    source = FRESH.read_text(encoding="utf-8")
    if source.count(text) != 1:
        message = f"the {check} check is not in _flag_fresh.yml exactly once: {text!r}"
        raise AssertionError(message)
    return source.replace(text, replacement)


def _plant_pinned_release_contents(tree: Tree) -> None:
    (tree.releases / SHA / "demo-host").mkdir(parents=True)


def _plant_router_template_drop_in(tree: Tree) -> None:
    # A container test lifts the routers' sandbox with one, before the playbook runs.
    _touch(tree.unit_dir / "branchleft-health-router@.service.d" / "10-test.conf")


def _plant_no_flag_directory(tree: Tree) -> None:
    tree.flag_dir.rmdir()


def _plant_marker(tree: Tree) -> None:
    _touch(tree.marker)


def _plant_marker_and_no_flag_directory(tree: Tree) -> None:
    tree.flag_dir.rmdir()
    _touch(tree.marker)


def _plant_a_flag(tree: Tree) -> None:
    _touch(tree.flag_dir / "0-a.drain")


# case name -> (plant it, whether the run seeds)
DECISIONS: dict[str, tuple[Callable[[Tree], None], str]] = {
    "a host the broker just started": (lambda _tree: None, "True"),
    "the pinned release directory is not a sign": (_plant_pinned_release_contents, "True"),
    "the records directory a starting broker makes is not a sign": (_plant_records_dir, "True"),
    "a drop-in on the router template is not a sign": (_plant_router_template_drop_in, "True"),
    "no flag directory: this run makes it, as before": (_plant_no_flag_directory, "True"),
    "the marker, with the broker's empty directory": (_plant_marker, "False"),
    "the marker, with no flag directory": (_plant_marker_and_no_flag_directory, "False"),
    "a directory that holds a flag, with no marker": (_plant_a_flag, "False"),
}


class FreshHostTests(unittest.TestCase):
    def test_the_decision_to_seed(self) -> None:
        results = _run_many({name: (plant, None) for name, (plant, _seed) in DECISIONS.items()})
        for name, (decided, output) in results.items():
            with self.subTest(case=name):
                self.assertEqual(DECISIONS[name][1], decided, output)


class RefusalTests(unittest.TestCase):
    def test_every_sign_of_an_earlier_build_is_refused_with_the_same_message(self) -> None:
        results = _run_many({name: (plant, None) for name, (plant, _check) in SIGNS.items()})
        for name, (decided, output) in results.items():
            with self.subTest(sign=name):
                self.assertIsNone(decided, output)
                self.assertIn(REFUSED, output)
                self.assertIn("rmdir ", output)
                self.assertIn("install -m 0644 -o root -g root /dev/null ", output)


class SabotageTests(unittest.TestCase):
    """Remove the check that reads a sign and the case is seeded: each case tests its check."""

    def test_removing_the_check_that_reads_a_sign_seeds_the_host(self) -> None:
        results = _run_many(
            {name: (plant, _broken(check)) for name, (plant, check) in SIGNS.items()}
        )
        for name, (decided, output) in results.items():
            with self.subTest(sign=name, removed=SIGNS[name][1]):
                self.assertEqual(
                    "True", decided, f"{name}: the case is not tested by its check\n{output}"
                )

    def test_a_proof_that_is_always_true_seeds_every_kind_of_sign(self) -> None:
        source = FRESH.read_text(encoding="utf-8")
        always = source.replace(
            ALL_THREE,
            "true",
        )
        self.assertNotEqual(always, source)
        one_of_each = {
            check: next(name for name, (_plant, kind) in SIGNS.items() if kind == check)
            for check in BREAKS
        }
        results = _run_many({name: (SIGNS[name][0], always) for name in one_of_each.values()})
        for name, (decided, output) in results.items():
            with self.subTest(sign=name):
                self.assertEqual("True", decided, output)

    def test_without_the_records_allowance_a_started_broker_is_refused(self) -> None:
        source = FRESH.read_text(encoding="utf-8")
        broken = source.replace("== demo1_build_fresh_records | length", "== 0")
        self.assertNotEqual(broken, source)
        results = _run_many({"records": (_plant_records_dir, broken)})
        decided, output = results["records"]
        self.assertIsNone(decided, output)
        self.assertIn(REFUSED, output)

    def test_an_allowance_for_any_entry_named_records_seeds_a_file_and_a_link(self) -> None:
        source = FRESH.read_text(encoding="utf-8")
        broken = source.replace("| selectattr('isdir') ", "")
        self.assertNotEqual(broken, source)
        cases = {"file": _plant_records_file, "link": _plant_records_link}
        results = _run_many({name: (plant, broken) for name, plant in cases.items()})
        for name, (decided, output) in results.items():
            with self.subTest(entry=name):
                self.assertEqual("True", decided, output)

    def test_each_break_changes_one_check_only(self) -> None:
        # Two sabotages that remove the same text would hide that a check is untested.
        source = FRESH.read_text(encoding="utf-8")
        results = [_broken(check) for check in BREAKS]
        self.assertEqual(len(results), len(set(results)))
        self.assertTrue(all(result != source for result in results))


if __name__ == "__main__":
    unittest.main()

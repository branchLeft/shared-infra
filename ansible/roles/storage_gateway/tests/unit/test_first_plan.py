"""Unit tests of what the role does about a host that lacks what earlier roles make.

A plan runs in check mode, which installs nothing, so on a new host it meets no Docker client and
none of the directories the roles before this one make. A first plan names them and goes on. The
delivery refuses, and so does every plan of a host this role has already been applied to. A thing
that is there and is wrong is refused in every case.

The role's own tasks run here, under the real ansible-playbook, on made-up results of the two
tasks that look at the host. Nothing on this machine is read or changed.
"""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
PLAYBOOK_PROGRAM = Path(sys.executable).parent / "ansible-playbook"
LOOK = "Look at docker and the parent directories"
LOOK_UNIT = "Look for the gateway's unit, which a host this role has been applied to holds"
AFTER = "Create the service group"
DOCKER = "/usr/bin/docker"
PARENTS = (
    "/etc/branchleft",
    "/var/lib/branchleft",
    "/var/lib/branchleft/backup-worker-exporter",
)
DOCKER_REFUSED = "The docker client is missing"
PARENT_REFUSED = "A parent directory of the role is missing"
SAID = "storage_gateway: not on this host yet"

Stat = dict[str, object]


def there(path: str) -> Stat:
    """Return what stat reports for the thing as the role wants it."""
    return {
        "exists": True,
        "isreg": path == DOCKER,
        "isdir": path != DOCKER,
        "uid": 0,
        "wgrp": False,
        "woth": False,
    }


def host(**wrong: Stat) -> dict[str, Stat]:
    """Return a complete host, with the docker client or the parents replaced."""
    found = {path: there(path) for path in (DOCKER, *PARENTS)}
    if "docker" in wrong:
        found[DOCKER] = wrong["docker"]
    if "parents" in wrong:
        found |= dict.fromkeys(PARENTS, wrong["parents"])
    return found


def run(found: dict[str, Stat], *, check: bool, applied_before: bool) -> tuple[bool, str]:
    """Run the role's tasks on a made-up host; return whether they passed, and the output."""
    text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
    every = cast("list[dict[str, object]]", YAML(typ="safe").load(text))
    names = [str(task["name"]) for task in every]
    chosen = copy.deepcopy(every[names.index(LOOK) : names.index(AFTER)])
    under_test = [task for task in chosen if task["name"] not in {LOOK, LOOK_UNIT}]
    play = [
        {
            "hosts": "all",
            "gather_facts": False,
            "vars": {
                "storage_gateway_stats": {
                    "results": [{"item": path, "stat": stat} for path, stat in found.items()]
                },
                "storage_gateway_unit_before": {"stat": {"exists": applied_before}},
            },
            "tasks": under_test,
        }
    ]
    with tempfile.TemporaryDirectory() as directory:
        playbook = Path(directory) / "play.json"
        playbook.write_text(json.dumps(play), encoding="utf-8")
        argv = [str(PLAYBOOK_PROGRAM), "-i", "localhost,", "--connection", "local", str(playbook)]
        done = subprocess.run(  # noqa: S603 - argv is built here from constants
            argv + (["--check"] if check else []),
            cwd=directory,
            env={
                "PATH": os.environ["PATH"],
                "HOME": directory,
                "LC_ALL": "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
                "ANSIBLE_NOCOLOR": "1",
                # Long lines are not wrapped, so a message is found whole.
                "COLUMNS": "10000",
            },
            capture_output=True,
            text=True,
            check=False,
        )
    return done.returncode == 0, done.stdout + done.stderr


class FirstPlanTest(unittest.TestCase):
    """What a plan names, and what the delivery refuses."""

    def test_the_first_plan_names_what_is_missing_and_goes_on(self) -> None:
        passed, output = run(
            host(docker={"exists": False}, parents={"exists": False}),
            check=True,
            applied_before=False,
        )
        self.assertTrue(passed, output)
        said = next(line for line in output.splitlines() if SAID in line)
        for path in (DOCKER, *PARENTS):
            with self.subTest(path):
                self.assertIn(path, said)

    def test_the_delivery_refuses_the_same_host(self) -> None:
        for wrong, message in (("docker", DOCKER_REFUSED), ("parents", PARENT_REFUSED)):
            with self.subTest(wrong):
                passed, output = run(
                    host(**{wrong: {"exists": False}}), check=False, applied_before=False
                )
                self.assertFalse(passed, output)
                self.assertIn(message, output)
                self.assertNotIn(SAID, output)

    def test_a_plan_of_a_host_the_role_was_applied_to_refuses(self) -> None:
        for wrong, message in (("docker", DOCKER_REFUSED), ("parents", PARENT_REFUSED)):
            with self.subTest(wrong):
                passed, output = run(
                    host(**{wrong: {"exists": False}}), check=True, applied_before=True
                )
                self.assertFalse(passed, output)
                self.assertIn(message, output)

    def test_the_first_plan_refuses_a_thing_that_is_there_and_wrong(self) -> None:
        for wrong, path, message in (
            ("docker", DOCKER, DOCKER_REFUSED),
            ("parents", PARENTS[0], PARENT_REFUSED),
        ):
            for fault in ({"uid": 1000}, {"woth": True}, {"wgrp": True}):
                with self.subTest(wrong, fault=fault):
                    passed, output = run(
                        host(**{wrong: there(path) | fault}), check=True, applied_before=False
                    )
                    self.assertFalse(passed, output)
                    self.assertIn(message, output)

    def test_a_complete_host_passes_and_nothing_is_said(self) -> None:
        for check in (True, False):
            with self.subTest(check=check):
                passed, output = run(host(), check=check, applied_before=False)
                self.assertTrue(passed, output)
                self.assertNotIn(SAID, output)


if __name__ == "__main__":
    unittest.main()

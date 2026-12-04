"""Contract test of the counter volume's ownership task: what keeps a root chown inside the volume.

It reads the role's own tasks and variables and needs no host and no container. Each assertion holds
one mechanism, and the message names it:

- the read of the volume runs in a plan (check_mode false), or the plan skips it and the ownership
  task fails parsing its empty output;
- the path Docker reports is compared to the volume's own directory under the Docker volumes root
  before anything is changed, as the task that follows runs as root;
- the ownership task does not follow links, because the app writes in the directory as uid 1000 and
  a followed link would change the owner of a file outside the volume;
- the ownership task is gated on the read and on the check.
"""

import unittest
from pathlib import Path
from typing import cast

import yaml

ROLE = Path(__file__).resolve().parents[2]

Task = dict[str, object]


def load_tasks() -> list[Task]:
    loaded = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    return cast(list[Task], loaded)


def load_vars() -> dict[str, object]:
    loaded = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    return cast(dict[str, object], loaded)


class TaskCountError(AssertionError):
    """A task name prefix matched no task or more than one."""


def task_named(prefix: str) -> Task:
    found = [task for task in load_tasks() if str(task.get("name", "")).startswith(prefix)]
    if len(found) != 1:
        raise TaskCountError(prefix, len(found))
    return found[0]


def module_args(task: Task, module: str) -> dict[str, object]:
    return cast(dict[str, object], task[module])


class CounterVolumeOwnership(unittest.TestCase):
    def test_read_of_the_volume_runs_in_a_plan(self) -> None:
        read = task_named("Read the counter volume")
        self.assertIs(
            read.get("check_mode"),
            False,
            "the read of the volume must set check_mode: false, or a plan skips it with rc 0 and "
            "empty output and the ownership task fails parsing it",
        )
        self.assertIs(read.get("changed_when"), False, "the read must never report a change")

    def test_the_path_is_checked_before_the_ownership_changes(self) -> None:
        names = [str(task.get("name", "")) for task in load_tasks()]
        check = next(i for i, n in enumerate(names) if n.startswith("Refuse a volume directory"))
        change = next(i for i, n in enumerate(names) if n.startswith("Give the app's user"))
        self.assertLess(check, change, "the path check must come before the ownership change")
        that = cast(
            list[str],
            module_args(task_named("Refuse a volume directory"), "ansible.builtin.assert")["that"],
        )
        text = " ".join(" ".join(that).split())
        self.assertIn(
            "Mountpoint == website_app1_docker_volumes_root"
            " ~ '/' ~ website_app1_counter_volume ~ '/_data'",
            text,
        )
        self.assertEqual(load_vars()["website_app1_docker_volumes_root"], "/var/lib/docker/volumes")

    def test_the_ownership_task_does_not_follow_links(self) -> None:
        args = module_args(task_named("Give the app's user"), "ansible.builtin.file")
        self.assertIs(
            args.get("follow"),
            False,
            "the ownership task must set follow: false, or a link left in the volume by the app "
            "makes root change the owner of a file outside it",
        )
        self.assertIs(args.get("recurse"), True)

    def test_the_ownership_task_is_gated_on_the_read(self) -> None:
        when = " ".join(
            str(item) for item in cast(list[object], task_named("Give the app's user")["when"])
        )
        self.assertIn("website_app1_docker_socket.stat.exists", when)
        self.assertIn("website_app1_counter_volume_inspect.rc", when)


if __name__ == "__main__":
    unittest.main()

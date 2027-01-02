"""The sign-in site image: the broker's list and the worker's request are one image.

The broker refuses a trial with sign-in on unless its own list names the trial's image exactly. Both
references are rendered here by Ansible, each from its own role's variables with the real files of
this repository, and compared. The refusal task is run for real with a whole reference and with
broken ones.

A missing ansible-playbook is a failure, not a skip: the suite of a role is a control.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import cast

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
REFUSAL_NAME = "Refuse a sign-in image that is not a whole digest reference"
DIGEST = "sha256:" + "a" * 64


def refusal_task() -> dict[str, object]:
    """Return the refusal task, which must come before the role's first write.

    Raises:
        AssertionError: the task is missing or comes after the first write.
    """
    tasks = cast(
        "list[dict[str, object]]",
        yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")),
    )
    names = [task.get("name") for task in tasks]
    if REFUSAL_NAME not in names or names.index(REFUSAL_NAME) > names.index(
        "Create the configuration directory"
    ):
        message = f"{REFUSAL_NAME!r} must come before the first write"
        raise AssertionError(message)
    return tasks[names.index(REFUSAL_NAME)]


def play(
    tasks: list[dict[str, object]], variables: dict[str, object], vars_files: list[str]
) -> tuple[int, str]:
    """Run the tasks on this machine, and return the exit code and the output.

    Raises:
        AssertionError: the interpreter's environment has no ansible-playbook.
    """
    program = Path(sys.executable).parent / "ansible-playbook"
    if not program.exists():
        message = f"{program} is missing: run these tests with the pinned tool environment"
        raise AssertionError(message)
    document = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": variables,
            "vars_files": vars_files,
            "tasks": tasks,
        }
    ]
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "play.yml"
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
        result = subprocess.run(
            [str(program), "-i", "localhost,", str(path)],
            cwd=scratch,
            capture_output=True,
            text=True,
            check=False,
        )
    return result.returncode, result.stdout + result.stderr


def rendered(role: str, variable: str) -> str:
    """Return one variable of a role, rendered from the role's own files and ops1's values.

    Raises:
        AssertionError: the play did not run.
    """
    with tempfile.TemporaryDirectory() as scratch:
        out = Path(scratch) / "value.json"
        write: dict[str, object] = {
            "ansible.builtin.copy": {
                "content": "{{ {'value': " + variable + "} | to_json }}",
                "dest": str(out),
                "mode": "0600",
            }
        }
        code, output = play(
            [write],
            {"role_path": str(ANSIBLE / "roles" / role)},
            [
                str(ANSIBLE / "owner_vars" / "ops1.yml"),
                str(ANSIBLE / "roles" / role / "vars" / "main.yml"),
            ],
        )
        if code != 0:
            raise AssertionError(output)
        return str(json.loads(out.read_text(encoding="utf-8"))["value"])


class BreakGlassImage(unittest.TestCase):
    """One image on both sides, and no half-built one."""

    def test_the_broker_lists_the_image_the_worker_asks_for(self) -> None:
        image = rendered("broker_deploy", "broker_deploy_break_glass_image")
        self.assertRegex(image, r"\A[a-z0-9./-]+@sha256:[0-9a-f]{64}\Z")
        self.assertEqual(image, rendered("control_plane", "control_plane_lifecycle_image"))

    def test_the_environment_file_names_it_once(self) -> None:
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        line = "BROKER_BREAK_GLASS_IMAGES={{ broker_deploy_break_glass_image }}"
        self.assertEqual(template.splitlines().count(line), 1)

    def test_a_whole_reference_goes_on(self) -> None:
        code, output = play(
            [refusal_task()], {"broker_deploy_break_glass_image": f"ghcr.io/o/site@{DIGEST}"}, []
        )
        self.assertEqual(code, 0, output)

    def test_a_half_built_reference_refuses(self) -> None:
        for value in (
            "",
            "@",
            f"@{DIGEST}",
            "ghcr.io/o/site@",
            f"ghcr.io/o/site@{DIGEST}0",
            f"ghcr.io/o/site@{DIGEST},x",
        ):
            with self.subTest(value=value):
                code, output = play(
                    [refusal_task()], {"broker_deploy_break_glass_image": value}, []
                )
                self.assertNotEqual(code, 0, output)
                self.assertIn("is not a name and a", output)


if __name__ == "__main__":
    unittest.main()

"""The sign-in site images: the trial broker's list holds the image the trial worker asks for.

The broker refuses a trial with sign-in on unless its own list names the trial's image exactly.
The worker's image is rendered here by Ansible from the control_plane role's variables and ops1's values,
and looked up in the list the environment file template carries.

A missing ansible-playbook is a failure, not a skip: the suite of a role is a control.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
WORKER = ANSIBLE / "roles" / "control_plane"
SETTING = "BROKER_BREAK_GLASS_IMAGES="


def listed() -> list[str]:
    """Return the images the template lists, from its one line for them.

    Raises:
        AssertionError: the template does not have exactly one such line.
    """
    template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
    lines = [line for line in template.splitlines() if line.startswith(SETTING)]
    if len(lines) != 1:
        message = f"the template has {len(lines)} lines for {SETTING!r}, not one"
        raise AssertionError(message)
    return lines[0].removeprefix(SETTING).split(",")


def worker_image() -> str:
    """Return the image the trial worker asks for, rendered from its role and ops1's values.

    Raises:
        AssertionError: ansible-playbook is missing, or the play failed.
    """
    program = Path(sys.executable).parent / "ansible-playbook"
    if not program.exists():
        message = f"{program} is missing: run these tests with the pinned tool environment"
        raise AssertionError(message)
    with tempfile.TemporaryDirectory() as scratch:
        out = Path(scratch) / "image.json"
        play = {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {"role_path": str(WORKER)},
            "vars_files": [
                str(ANSIBLE / "owner_vars" / "ops1.yml"),
                str(WORKER / "vars" / "main.yml"),
            ],
            "tasks": [
                {
                    "ansible.builtin.copy": {
                        "content": "{{ {'image': control_plane_lifecycle_image} | to_json }}",
                        "dest": str(out),
                        "mode": "0600",
                    }
                }
            ],
        }
        path = Path(scratch) / "play.yml"
        path.write_text(yaml.safe_dump([play]), encoding="utf-8")
        result = subprocess.run(
            [str(program), "-i", "localhost,", str(path)],
            cwd=scratch,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(result.stdout + result.stderr)
        return str(json.loads(out.read_text(encoding="utf-8"))["image"])


class BreakGlassImages(unittest.TestCase):
    """The worker's image is on the broker's list, and every entry is a whole reference."""

    def test_the_list_holds_the_image_the_worker_asks_for(self) -> None:
        self.assertIn(
            worker_image(),
            listed(),
            "add ops1's pinned site image to BROKER_BREAK_GLASS_IMAGES in broker.env.j2",
        )

    def test_every_entry_is_our_site_image_by_digest(self) -> None:
        for image in listed():
            with self.subTest(image=image):
                self.assertRegex(image, r"\Aghcr\.io/branchleft/ghost-tenant@sha256:[0-9a-f]{64}\Z")


if __name__ == "__main__":
    unittest.main()

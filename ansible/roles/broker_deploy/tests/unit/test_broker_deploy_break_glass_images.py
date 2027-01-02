"""The sign-in site images: the trial broker's list holds the image the trial worker asks for.

The broker refuses a trial with sign-in on unless its own list names the trial's image exactly. Both
are rendered here by Ansible, each from its own role's variables, with ops1's values for the
worker's.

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
LINE = "BROKER_BREAK_GLASS_IMAGES={{ broker_deploy_break_glass_images }}"


def rendered(role: str, variable: str) -> str:
    """Return one variable of a role, rendered from the role's own files and ops1's values.

    Raises:
        AssertionError: ansible-playbook is missing, or the play failed.
    """
    home = ANSIBLE / "roles" / role
    program = Path(sys.executable).parent / "ansible-playbook"
    if not program.exists():
        message = f"{program} is missing: run these tests with the pinned tool environment"
        raise AssertionError(message)
    with tempfile.TemporaryDirectory() as scratch:
        out = Path(scratch) / "value.json"
        play = {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {"role_path": str(home)},
            "vars_files": [
                str(ANSIBLE / "owner_vars" / "ops1.yml"),
                str(home / "vars" / "main.yml"),
            ],
            "tasks": [
                {
                    "ansible.builtin.copy": {
                        "content": "{{ {'value': " + variable + "} | to_json }}",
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
        return str(json.loads(out.read_text(encoding="utf-8"))["value"])


class BreakGlassImages(unittest.TestCase):
    """The worker's image is on the broker's list, and every entry is a whole reference."""

    def setUp(self) -> None:
        """Render the broker's list."""
        self.listed = rendered("broker_deploy", "broker_deploy_break_glass_images").split(",")

    def test_the_list_holds_the_image_the_worker_asks_for(self) -> None:
        self.assertIn(
            rendered("control_plane", "control_plane_lifecycle_image"),
            self.listed,
            "add ops1's pinned site image to files/break-glass-images.txt",
        )

    def test_every_entry_is_our_site_image_by_digest(self) -> None:
        for image in self.listed:
            with self.subTest(image=image):
                self.assertRegex(image, r"\Aghcr\.io/branchleft/ghost-tenant@sha256:[0-9a-f]{64}\Z")

    def test_the_environment_file_carries_the_list_once(self) -> None:
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        self.assertEqual(template.splitlines().count(LINE), 1)


if __name__ == "__main__":
    unittest.main()

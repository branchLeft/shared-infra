"""The demo edge and demo gate images are on the carried list, and the route that reads it is on.

demo1 never fetches: ops1 sends every listed image to demo1's broker, and demo1 names it. An image
with no digest is not sent, so these checks hold the pins in the list to the pins the roles run.
"""

from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path
from typing import Final

ANSIBLE: Final = Path(__file__).resolve().parents[4]
ROLES: Final = ANSIBLE / "roles"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _value(path: Path, key: str) -> str:
    found = re.search(rf"^{key}: *'?([^'\n]*)'?$", _text(path), re.MULTILINE)
    return found.group(1).strip() if found else ""


def _listed() -> dict[str, str]:
    document = json.loads(_text(ANSIBLE / "images" / "carried_images.json"))
    return {entry["name"]: entry["digest"] for entry in document["images"]}


class DemoImagesListed(unittest.TestCase):
    def test_the_edge_listed_is_the_edge_the_unit_runs(self) -> None:
        pinned = _value(ROLES / "demo1_edge" / "defaults" / "main.yml", "demo1_edge_image")
        self.assertEqual(f"branchleft/demo-edge@{_listed()['demo-edge']}", pinned)

    def test_the_gate_is_listed_and_agrees_with_any_pin(self) -> None:
        listed = _listed()["demo-gate"]
        self.assertRegex(listed, r"^sha256:[0-9a-f]{64}$")
        pinned = _value(ANSIBLE / "owner_vars" / "demo1.yml", "demo1_gate_image_digest")
        self.assertIn(pinned, ("", listed))

    def test_demo1_names_loaded_images(self) -> None:
        defaults = ROLES / "demo1_image_settle" / "defaults" / "main.yml"
        self.assertEqual(_value(defaults, "demo1_image_settle_enabled"), "true")

    def test_ops1_installs_the_push_program_at_its_pin(self) -> None:
        defaults = ROLES / "ops1_image_push" / "defaults" / "main.yml"
        source = _value(defaults, "ops1_image_push_program_src")
        self.assertTrue(source.startswith("{{ role_path }}/"), source)
        program = ROLES / "ops1_image_push" / source.removeprefix("{{ role_path }}/")
        self.assertEqual(
            hashlib.sha256(program.read_bytes()).hexdigest(),
            _value(defaults, "ops1_image_push_program_sha256"),
        )

    def test_ops1_runs_the_push_program_at_the_brokers_tunnel(self) -> None:
        defaults = ROLES / "ops1_image_push" / "defaults" / "main.yml"
        program = _value(defaults, "ops1_image_push_program_dest")
        self.assertEqual(
            _value(defaults, "ops1_image_push_command"), f"[/usr/local/bin/node, {program}]"
        )
        tunnel = ROLES / "broker_tunnel_client" / "vars" / "main.yml"
        port = _value(tunnel, "broker_tunnel_client_local_port")
        self.assertEqual(_value(defaults, "ops1_image_push_base_url"), f"http://127.0.0.1:{port}")


if __name__ == "__main__":
    unittest.main()

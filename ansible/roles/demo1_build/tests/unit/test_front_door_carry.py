"""Tests of the front door's carry into demo1 (the front door).

The role carries two programs from pull-request heads and pins each by sha256; it stages one static
front door from the slot list in demo1_build_edge_slots, and writes the front door's image pin the
slot wrapper and the edge unit read. These tests hold that to the vendored copies and run the
renderer the role runs, so a pin that drifts, a slot outside the list in the candidate, or a pin
file
that the wrapper would not read is red here, not on demo1.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
PROVISION = ROLE / "files" / "ghost-platform" / "demo-host" / "provision"
TASKS = ROLE / "tasks"
PIN_PATH = "/etc/branchleft/demo-edge.image.env"
NOT_A_MAPPING = "a role variables file is not a mapping"
DNS = "dns hetzner {file./etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard}"
# The shape of render-core's EdgeSiteBlock policy fields (render-core/test/golden/demo.edge.json).
POLICY = {
    "displayHostname": "k7m-vale-bright.demo-domain.example.test",
    "admittedHostname": None,
    "gate": {"kind": "passphrase", "argon2idHash": "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"},
    "requestBodyMaxSize": "64MiB",
    "contentSecurityPolicy": "default-src 'self'; script-src 'self'; frame-ancestors 'self'",
    "contentSecurityPolicyMode": "report-only",
}
PINNED = {
    "branchleft_slot.py": "f27e44902c842be96f76ba91c3d88cdd8eca9d830b6e92c97988c9cec1f63f1d",
    "render_demo_site.py": "4c9fea3bc9d11fb4fe79031fe4620969210377b2ceda01e53c85c45847689fe5",
}


def load_role(name: str) -> dict[str, object]:
    """One role variables file, defaults or vars, as a mapping.

    Raises:
        TypeError: the file is not a mapping.
    """
    raw = yaml.safe_load((ROLE / name / "main.yml").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(NOT_A_MAPPING)
    return raw


def render_front_door(slots: str, policy_path: Path) -> subprocess.CompletedProcess[str]:
    """Run the vendored renderer as the role's argv has it, with the slot list given.

    Returns:
        The finished process; its stdout is the candidate.
    """
    argv = [
        sys.executable,
        "-E",
        "-s",
        "-B",
        str(PROVISION / "render_demo_site.py"),
        "--front-door",
        "--base",
        "trypublicpress.co.uk",
        "--slots",
        slots,
        "--policy",
        str(policy_path),
        "--dns-directive",
        DNS,
    ]
    return subprocess.run(argv, cwd=PROVISION, capture_output=True, text=True, check=False)  # noqa: S603


class CarriedPins(unittest.TestCase):
    """The two carried programs are the copies the pins name, and the release names them."""

    def test_vendored_copies_hash_to_their_pins(self) -> None:
        for name, pin in PINNED.items():
            digest = hashlib.sha256((PROVISION / name).read_bytes()).hexdigest()
            self.assertEqual(digest, pin, name)

    def test_release_files_carry_the_same_pins_once(self) -> None:
        release = load_role("defaults")["demo1_build_release_files"]
        if not isinstance(release, list):
            raise TypeError(NOT_A_MAPPING)
        entries = [e for e in release if isinstance(e, dict)]
        for name, pin in PINNED.items():
            hits = [e for e in entries if e.get("path") == f"demo-host/provision/{name}"]
            self.assertEqual(len(hits), 1, name)
            self.assertEqual(hits[0].get("sha256"), pin, name)


class EdgeSlots(unittest.TestCase):
    """The slot list: default empty, the only input that picks the front door's slots."""

    def test_default_is_the_empty_list(self) -> None:
        self.assertEqual(load_role("defaults")["demo1_build_edge_slots"], [])

    def test_the_candidate_is_rendered_from_the_list_and_nothing_else(self) -> None:
        text = (TASKS / "_front_door.yml").read_text(encoding="utf-8")
        self.assertIn("'--slots', demo1_build_front_door_slots | join(',')", text)
        self.assertIn(
            "demo1_build_front_door_slots: '{{ demo1_build_edge_slots | map(\"string\") | list }}'",
            text,
        )
        segment = (
            text.split("'--slots'")[1]
            .split("'--policy'")[0]
            .replace("demo1_build_front_door_slots", "")
        )
        self.assertNotIn("demo1_build_slots", segment)

    def test_renderer_routes_only_the_listed_slots(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            policy = Path(scratch) / "policy.json"
            policy.write_text(json.dumps(POLICY), encoding="utf-8")
            done = render_front_door("0,3", policy)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("@frontSlot0 ", done.stdout)
            self.assertIn("@frontSlot3 ", done.stdout)
            for other in ("1", "2", "4", "5", "6"):
                self.assertNotIn(f"@frontSlot{other} ", done.stdout)
            empty = render_front_door("", policy)
            self.assertEqual(empty.returncode, 0, empty.stderr)
            self.assertNotIn("@frontSlot", empty.stdout)

    def test_renderer_refuses_a_slot_outside_the_table(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            policy = Path(scratch) / "policy.json"
            policy.write_text(json.dumps(POLICY), encoding="utf-8")
            self.assertNotEqual(render_front_door("7", policy).returncode, 0)


class EdgePin(unittest.TestCase):
    """The front door's pin file is the gate's pattern; the wrapper reads the same name and path."""

    def test_the_line_the_role_writes_is_the_wrapper_line(self) -> None:
        context = {**load_role("defaults"), **load_role("vars")}
        env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)  # noqa: S701 - not HTML
        digest = env.from_string(str(context["demo1_build_edge_digest"])).render(context)
        context["demo1_build_edge_digest"] = digest
        line = env.from_string(str(context["demo1_build_edge_image_line"])).render(context)
        self.assertEqual(
            line,
            "DEMO_EDGE_IMAGE=branchleft/demo-edge@sha256:9dd44edaf5ac542bd4ac1c55d0f761a40b5d5531e31c9b78f5f5477ac325324d",
        )
        wrapper = (PROVISION / "branchleft_slot.py").read_text(encoding="utf-8")
        self.assertIn(f'EDGE_IMAGE_ENV_PATH = "{PIN_PATH}"', wrapper)
        self.assertIn('EDGE_IMAGE_NAME = "branchleft/demo-edge"', wrapper)
        self.assertIn('EDGE_IMAGE_VARIABLE = "DEMO_EDGE_IMAGE"', wrapper)
        pattern = re.compile(r"DEMO_EDGE_IMAGE=branchleft/demo-edge@(sha256:[0-9a-f]{64})")
        self.assertIsNotNone(pattern.fullmatch(line))

    def test_the_role_path_is_the_one_the_unit_reads(self) -> None:
        vars_main = load_role("vars")
        self.assertEqual(vars_main["demo1_build_edge_pin_path"], PIN_PATH)
        edge_vars = yaml.safe_load(
            (ROLE.parent / "demo1_edge" / "vars" / "main.yml").read_text(encoding="utf-8")
        )
        self.assertEqual(edge_vars["demo1_edge_pin_file"], PIN_PATH)

    def test_the_pin_is_written_root_owned_on_the_gate_pattern(self) -> None:
        text = (TASKS / "_edge_pin.yml").read_text(encoding="utf-8")
        self.assertIn("owner: root", text)
        self.assertIn("group: root", text)
        self.assertIn("mode: '0644'", text)
        self.assertIn("follow: false", text)
        self.assertIn(
            "when: demo1_build_caddy_image is match(demo1_build_caddy_image_pattern)", text
        )
        self.assertTrue(os.path.isfile(PROVISION / "branchleft_slot.py"))


if __name__ == "__main__":
    unittest.main()

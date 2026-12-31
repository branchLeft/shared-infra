"""Tests of the front door's carry into demo1.

The role carries two programs and pins each by sha256; it stages one static front door from the slot
list in demo1_build_edge_slots, with one fixed policy file the release ships, and writes the front
door's image pin the slot wrapper and the edge unit read. These tests hold that to the vendored
copies and to the broker's own values, and run the renderer the role runs, so a pin that drifts,
a slot outside the list in the candidate, an owner edge input read by the front door, or a pin file
the wrapper would not read is red here, not on demo1.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from types import ModuleType
from typing import ClassVar

import jinja2
import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
PROVISION = ROLE / "files" / "ghost-platform" / "demo-host" / "provision"
TASKS = ROLE / "tasks"
POLICY_FILE = ROLE / "files" / "front_door_policy.json"
PIN_PATH = "/etc/branchleft/demo-edge.image.env"
NOT_A_MAPPING = "a role variables file is not a mapping"
DNS = "dns hetzner {file./etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard}"
PINNED = {
    "branchleft_slot.py": "64b9e867d7026c06721b14f1f1f8a2719371f55fdf5c112e6d8d5131721ffaf0",
    "render_demo_site.py": "2c5fc3518b53066934b217b7760d9a9383555812b74ec9e85614f7abb381a030",
    "demo_go_live.py": "27c94abc13d58da57c3ee140b9ae8a943e6541df6b38fe39636a37f94b141408",
}
# The values the broker's render gives every demo slot today, copied here with the source of each.
# The test below holds the role's file to them, so a change on either side is red.
#  gate.kind "passphrase": services/broker/src/controlPlaneDemoDescriptor.ts:111. The renderer
#    refuses any other kind (render_demo_site.py, render_policy). The per-trial argon2id hash is not
#    a policy field and the front door does not read it, so it is not in the file: no fixed value.
#  requestBodyMaxSize "64MiB": render-core/src/runtime.ts:69, `${uploadCeilingMib / 2}MiB` with the
#    default ceiling of 128 (runtime.ts:28), passed to every render by render-core/src/render.ts:268
#    (the render call).
#    The renderer caps a demo's body at 10MiB (render_demo_site.py, DEMO_BODY_LIMIT): the limit a
#    demo gets today.
#  contentSecurityPolicy: render-core/src/edge.ts:175-182, the default policy with no theme policy
#    and no payments (THEME_CSP_UNAVAILABLE, edge.ts:56; PAYMENTS_CSP_NONE, edge.ts:69).
#  contentSecurityPolicyMode "report-only": edge.ts:183, because no theme policy is computed.
BROKER_POLICY: dict[str, object] = {
    "gate": {"kind": "passphrase"},
    "requestBodyMaxSize": "64MiB",
    "contentSecurityPolicy": (
        "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; frame-ancestors 'self'"
    ),
    "contentSecurityPolicyMode": "report-only",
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


def render_front_door(slots: str) -> subprocess.CompletedProcess[str]:
    """Run the vendored renderer as the role's argv has it, with the slot list and the fixed policy.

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
        str(POLICY_FILE),
        "--trial-form",
        "https://start.publicpress.co.uk/",
        "--dns-directive",
        DNS,
    ]
    # A fixed argv, no shell, built from this test's own paths and the slot list.
    done = subprocess.run(argv, cwd=PROVISION, capture_output=True, text=True, check=False)  # noqa: S603
    return done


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


class BrokerPolicy(unittest.TestCase):
    """The fixed policy is the broker's values, pinned, and is no owner input."""

    def test_the_policy_file_equals_the_broker_values(self) -> None:
        self.assertEqual(json.loads(POLICY_FILE.read_text(encoding="utf-8")), BROKER_POLICY)

    def test_the_policy_file_is_held_to_its_pin(self) -> None:
        digest = hashlib.sha256(POLICY_FILE.read_bytes()).hexdigest()
        self.assertEqual(load_role("vars")["demo1_build_front_door_policy_sha256"], digest)

    def test_the_front_door_is_staged_with_no_owner_edge_input(self) -> None:
        text = (TASKS / "_front_door.yml").read_text(encoding="utf-8")
        for owner_input in ("demo1_build_site_edge_input", "demo1_build_site_occupied", "{slot}"):
            self.assertNotIn(owner_input, text, owner_input)
        self.assertIn("'--policy', demo1_build_front_door_policy,", text)

    def test_the_policy_is_copied_into_the_release_and_read_from_there(self) -> None:
        release = (TASKS / "_release.yml").read_text(encoding="utf-8")
        self.assertIn("src: '{{ demo1_build_front_door_policy_src }}'", release)
        self.assertIn("dest: '{{ demo1_build_front_door_policy }}'", release)
        self.assertEqual(
            load_role("vars")["demo1_build_front_door_policy"],
            "{{ demo1_build_provision_dir }}/front_door_policy.json",
        )

    def test_renderer_stages_the_front_door_with_no_owner_edge_input(self) -> None:
        # No /etc/branchleft/demo-*.edge.json is read: the renderer gets the fixed file alone.
        empty = render_front_door("")
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertNotIn("@frontSlot", empty.stdout)


class EdgeSlots(unittest.TestCase):
    """The slot list: default empty, the only input that picks the front door's slots."""

    def test_default_is_every_slot(self) -> None:
        expected = ["0", "1", "2", "3", "4", "5", "6"]
        self.assertEqual(load_role("defaults")["demo1_build_edge_slots"], expected)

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
        done = render_front_door("0,3")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("@frontSlot0 ", done.stdout)
        self.assertIn("@frontSlot3 ", done.stdout)
        for other in ("1", "2", "4", "5", "6"):
            self.assertNotIn(f"@frontSlot{other} ", done.stdout)

    def test_renderer_refuses_a_slot_outside_the_table(self) -> None:
        self.assertNotEqual(render_front_door("7").returncode, 0)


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

    def test_the_judge_image_name_is_the_pins_name_everywhere(self) -> None:
        # One name, the wrapper's and the pin's: the judged image, its default in the argument spec,
        # and the name the pin line carries must be the same string.
        wrapper = (PROVISION / "branchleft_slot.py").read_text(encoding="utf-8")
        name = re.search(r'EDGE_IMAGE_NAME = "([^"]+)"', wrapper)
        if name is None:
            self.fail("the wrapper names no edge image")
        judged = str(load_role("defaults")["demo1_build_caddy_image"])
        spec = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8"))
        options = spec["argument_specs"]["main"]["options"]
        spec_default = str(options["demo1_build_caddy_image"]["default"])
        for ref in (judged, spec_default):
            self.assertEqual(ref.split("@")[0], name.group(1), ref)
        self.assertEqual(judged, spec_default)
        self.assertEqual(judged.split("@")[0], load_role("vars")["demo1_build_edge_image_name"])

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


class FrontDoorThroughGoLive(unittest.TestCase):
    """The renderer's own front door, through the vendored go-live, for no slot, one slot and two.

    The renderer writes `redir https://start.publicpress.co.uk/ 302` for /start; go-live must read
    that line, or the own-trial switch refuses every candidate. A slot the switch does not name is
    refused.
    """

    go_live: ClassVar[ModuleType]

    @classmethod
    def setUpClass(cls) -> None:
        if str(PROVISION) not in sys.path:
            sys.path.insert(0, str(PROVISION))
        import demo_go_live  # noqa: PLC0415 - the vendored module, imported after the path is set

        cls.go_live = demo_go_live

    def _go_live(self, slots: str, own_trial: tuple[str, ...] | None) -> None:
        import tempfile  # noqa: PLC0415

        rendered = render_front_door(slots)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "Caddyfile"
            source.write_text(rendered.stdout, encoding="utf-8")
            install = Path(tmp) / "live" / "Caddyfile"
            install.parent.mkdir()
            self.go_live.go_live(
                "https://broker.invalid",
                str(source),
                str(install),
                fetch=lambda _url, _slot: {"notReal": [], "interim": []},
                clock=lambda: True,
                own_trial=own_trial,
            )
            self.assertTrue(install.exists())

    def test_no_slot_with_own_trial_none_installs(self) -> None:
        self._go_live("", ())

    def test_one_slot_named_installs(self) -> None:
        self._go_live("1", ("1",))

    def test_two_slots_named_install(self) -> None:
        self._go_live("1,2", ("1", "2"))

    def test_a_routed_slot_the_switch_does_not_name_is_refused(self) -> None:
        with self.assertRaisesRegex(self.go_live.GoLiveRefused, "routes slot 1"):
            self._go_live("1", ())


if __name__ == "__main__":
    unittest.main()

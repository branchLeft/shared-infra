"""The certificate check's override, rendered from the role's own values and run as the real image.

The static tests read the rendered Compose file: the switch is off in code, the image is pinned by
digest, nothing publishes a port, and the descriptors are read only. The docker test starts the pinned
image with exactly the environment the rendered file gives it, on the rendered network and address,
and asks it for one listed name (200) and one unlisted name (403). It makes one container and one
network, both named for this run, and removes them after. It is skipped only when docker is absent.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import jinja2
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
STACK = ROLE.parents[2] / "hetzner" / "edge-t" / "stack"
TEMPLATE = STACK / "compose.override.yml.j2"
IMAGE = "ghcr.io/branchleft/odask@sha256:92ed49da64fe3d3664ea77d47e43440058ac46e30d3091d22d8ff0dfac599840"


def role_vars() -> dict[str, object]:
    """The role's constants, read as the role reads them (vars only; no defaults are needed here)."""
    loaded = YAML(typ="safe").load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    return dict(loaded)


def rendered() -> dict[str, object]:
    """The override as the role renders it, parsed."""
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)  # noqa: S701 - YAML, not HTML
    text = env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(role_vars())
    return dict(YAML(typ="safe").load(text))


class OdaskOverrideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compose = rendered()
        self.service = self.compose["services"]["odask"]  # type: ignore[index]

    def test_the_switch_is_off_in_code(self) -> None:
        self.assertIs(False, role_vars()["edge_stack_odask_enabled"])

    def test_the_image_is_pinned_by_digest(self) -> None:
        self.assertEqual(self.service["image"], IMAGE)

    def test_it_publishes_no_port(self) -> None:
        self.assertNotIn("ports", self.service)

    def test_the_descriptors_are_read_only(self) -> None:
        self.assertIn("/var/lib/branchleft/edge-descriptors:/descriptors:ro", self.service["volumes"])

    def test_the_bind_address_is_the_fixed_address_not_a_wildcard(self) -> None:
        env = self.service["environment"]
        self.assertEqual(env["BIND_HOST"], role_vars()["edge_stack_odask_address"])
        self.assertNotIn(env["BIND_HOST"], {"0.0.0.0", "::"})

    def test_owned_domains_are_the_zone_file_domains(self) -> None:
        zones = role_vars()["edge_stack_entry_zones"]
        env = self.service["environment"]
        self.assertEqual(env["OWNED_DOMAINS"], ",".join(zones["ownedDomains"]))
        self.assertEqual(env["BASE_DOMAIN"], zones["platformZone"])

    def test_only_caddy_and_the_check_share_the_internal_network(self) -> None:
        networks = self.compose["networks"]  # type: ignore[index]
        self.assertTrue(networks["odask"]["internal"])
        self.assertIn("odask", self.compose["services"]["caddy"]["networks"])  # type: ignore[index]
        self.assertEqual(set(self.service["networks"]), {"odask"})


@unittest.skipUnless(shutil.which("docker"), "docker is needed to run the pinned image")
class OdaskImageTests(unittest.TestCase):
    """The real pinned image, with the rendered environment, asked for one listed and one unlisted name."""

    def test_a_listed_name_is_200_and_an_unlisted_name_is_403(self) -> None:
        service = rendered()["services"]["odask"]  # type: ignore[index]
        subnet = rendered()["networks"]["odask"]["ipam"]["config"][0]["subnet"]  # type: ignore[index]
        address = service["networks"]["odask"]["ipv4_address"]
        zone = role_vars()["edge_stack_entry_zones"]["platformZone"]  # type: ignore[index]
        run = uuid.uuid4().hex[:8]
        name, network = f"odask-test-{run}", f"odask-test-net-{run}"
        listed, unlisted = f"alpha.{zone}", f"omega.{zone}"
        with tempfile.TemporaryDirectory() as descriptors:
            Path(descriptors, "alpha.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "kind": "tenant",
                        "slug": "alpha",
                        "hostname": {"kind": "ours", "sub": "alpha", "gated": False},
                    }
                ),
                encoding="utf-8",
            )
            try:
                docker(["network", "create", "--internal", "--subnet", subnet, network])
                env_args = [arg for key, value in service["environment"].items() for arg in ("-e", f"{key}={value}")]
                docker(
                    ["run", "-d", "--name", name, "--network", network, "--ip", address, *env_args,
                     "-v", f"{descriptors}:/descriptors:ro", IMAGE]
                )
                self.assertEqual(self.ask(name, address, listed, wait=True), "200")
                self.assertEqual(self.ask(name, address, unlisted, wait=False), "403")
            finally:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
                subprocess.run(["docker", "network", "rm", network], capture_output=True, check=False)

    @staticmethod
    def ask(container: str, address: str, domain: str, wait: bool) -> str:
        """Ask the check from inside its own container, which is the only place with its address."""
        code = (
            f"fetch('http://{address}:9000/?domain={domain}').then(r=>console.log(r.status))"
            ".catch(()=>console.log('error'))"
        )
        deadline = time.monotonic() + (60 if wait else 5)
        status = "error"
        while True:
            result = subprocess.run(
                ["docker", "exec", container, "node", "-e", code], capture_output=True, text=True, check=False
            )
            status = result.stdout.strip() or "error"
            if status == "200" or not wait or time.monotonic() > deadline:
                return status
            time.sleep(2)


def docker(args: list[str]) -> None:
    subprocess.run(["docker", *args], check=True, capture_output=True, text=True)


if __name__ == "__main__":
    unittest.main()

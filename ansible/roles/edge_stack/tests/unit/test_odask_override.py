"""The certificate check's override, rendered from the role's own values.

It is held to odask's own rules. The pinned image is built and run from its source commit, which
the CI runner cannot pull: GHCR denies an unauthenticated pull and the build needs GitHub
Packages. So the rules odask's config refuses by are written down here, beside the pin, with the
commit they come from (ghost-platform services/odask/src/config.ts at RECORDED_SOURCE_COMMIT).
Changing the digest without recording its source and rules turns these red.
"""

import re
import unittest
from pathlib import Path
from typing import Any

import jinja2
from jinja2.nativetypes import NativeEnvironment
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
STACK = ROLE.parents[2] / "hetzner" / "edge-t" / "stack"
TEMPLATE = STACK / "compose.override.yml.j2"
IMAGE = (
    "ghcr.io/branchleft/odask@sha256:"
    "92ed49da64fe3d3664ea77d47e43440058ac46e30d3091d22d8ff0dfac599840"
)
# The digest above was published by ghost-platform's odask-image workflow (run 47441970002) from
# this source commit, whose services/odask is the same as main's on 20 Dec 2026. Its config.ts
# refuses a wildcard BIND_HOST (0.0.0.0, ::, and their bracketed forms) and needs BIND_HOST,
# DESCRIPTOR_DIR, BASE_DOMAIN and OWNED_DOMAINS, each OWNED_DOMAINS entry and BASE_DOMAIN a
# well-formed hostname. The local build of this commit could not run: pnpm install needs GitHub
# Packages (401), so the rules below are the record, not a run.
RECORDED_SOURCE_COMMIT = "13171c039331bffbeeb2e7d1a58cfa620043d519"
RECORDED_DIGEST = "sha256:92ed49da64fe3d3664ea77d47e43440058ac46e30d3091d22d8ff0dfac599840"
REQUIRED_NAMES = ("BIND_HOST", "DESCRIPTOR_DIR", "BASE_DOMAIN", "OWNED_DOMAINS")
WILDCARD_BIND_HOSTS = {"0.0.0.0", "::", "0:0:0:0:0:0:0:0"}  # noqa: S104
HOSTNAME_LABEL = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def role_vars() -> dict[str, Any]:  # type: ignore[explicit-any]
    """The role's constants, read as the role reads them (vars only; no defaults needed)."""
    loaded = YAML(typ="safe").load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    return dict(loaded)


def rendered() -> Any:  # type: ignore[explicit-any]  # noqa: ANN401
    """The override as the role renders it, parsed."""
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)  # noqa: S701 - YAML, not HTML
    text = env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(role_vars())
    return YAML(typ="safe").load(text)


class OdaskOverrideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compose = rendered()
        self.service = self.compose["services"]["odask"]

    def switch_for(self, profile: str) -> object:
        """The switch as Ansible reads it on a host with this profile, in native types."""
        switch = role_vars()["edge_stack_odask_enabled"]
        env = NativeEnvironment(undefined=jinja2.StrictUndefined)
        return env.from_string(str(switch)).render(edge_stack_profile=profile)

    def test_the_switch_is_on_for_the_tenant_edge(self) -> None:
        self.assertIs(True, self.switch_for("tenant"))

    def test_the_switch_is_off_for_the_estate_edge(self) -> None:
        self.assertIs(False, self.switch_for("estate"))

    def test_the_image_is_pinned_by_digest(self) -> None:
        self.assertEqual(self.service["image"], IMAGE)

    def test_the_pin_is_the_one_recorded_with_its_source_commit(self) -> None:
        """Red when the digest changes: the recorded source commit and rules must change too."""
        self.assertEqual(IMAGE.split("@", 1)[1], RECORDED_DIGEST)

    def test_every_name_odask_requires_is_set(self) -> None:
        env = self.service["environment"]
        for name in REQUIRED_NAMES:
            with self.subTest(name=name):
                self.assertTrue(str(env.get(name, "")).strip())

    def test_the_bind_address_is_not_a_wildcard(self) -> None:
        bind = str(self.service["environment"]["BIND_HOST"]).strip().lower().strip("[]")
        self.assertNotIn(bind, WILDCARD_BIND_HOSTS)

    def test_owned_domains_and_base_domain_are_well_formed_hostnames(self) -> None:
        env = self.service["environment"]
        names = [d.strip() for d in str(env["OWNED_DOMAINS"]).split(",") if d.strip()]
        self.assertTrue(names)
        for name in [*names, str(env["BASE_DOMAIN"])]:
            with self.subTest(name=name):
                labels = name.rstrip(".").split(".")
                self.assertTrue(all(HOSTNAME_LABEL.match(label) for label in labels))

    def test_it_publishes_no_port(self) -> None:
        self.assertNotIn("ports", self.service)

    def test_the_descriptors_are_read_only(self) -> None:
        mount = "/var/lib/branchleft/edge-descriptors:/descriptors:ro"
        self.assertIn(mount, self.service["volumes"])

    def test_the_bind_address_is_the_fixed_address_not_a_wildcard(self) -> None:
        env = self.service["environment"]
        self.assertEqual(env["BIND_HOST"], role_vars()["edge_stack_odask_address"])
        self.assertNotIn(env["BIND_HOST"], {"0.0.0.0", "::"})  # noqa: S104

    def test_owned_domains_are_the_zone_file_domains(self) -> None:
        zones = role_vars()["edge_stack_entry_zones"]
        env = self.service["environment"]
        self.assertEqual(env["OWNED_DOMAINS"], ",".join(zones["ownedDomains"]))
        self.assertEqual(env["BASE_DOMAIN"], zones["platformZone"])

    def test_only_caddy_and_the_check_share_the_internal_network(self) -> None:
        networks = self.compose["networks"]
        self.assertTrue(networks["odask"]["internal"])
        self.assertIn("odask", self.compose["services"]["caddy"]["networks"])
        self.assertEqual(set(self.service["networks"]), {"odask"})


if __name__ == "__main__":
    unittest.main()

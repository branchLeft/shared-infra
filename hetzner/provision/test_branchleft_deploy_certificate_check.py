#!/usr/bin/env python3
"""The tenant edge's certificate check goes through the deploy program's image verification.

The committed stack is rendered with its Compose override, as the edge_stack role delivers it, and
the check's image must reach the verifier with the one workflow that may sign it.
"""

from __future__ import annotations

import os
import re
import unittest
from unittest import mock

import yaml

import branchleft_deploy as bd

# The module, not its classes: a TestCase imported by name would run here a second time.
import test_branchleft_deploy as base


def tenant_edge_override() -> tuple[str, str]:
    """The tenant edge's Compose override with its values filled in, and the image it pins."""
    text = (base.REPO_ROOT / "hetzner/edge-t/stack/compose.override.yml.j2").read_text(
        encoding="utf-8"
    )
    vars_text = (base.REPO_ROOT / "ansible/roles/edge_stack/vars/main.yml").read_text(
        encoding="utf-8"
    )
    for name in ("edge_stack_odask_address", "edge_stack_odask_subnet"):
        value = re.search(rf"^{name}: (\S+)$", vars_text, re.MULTILINE)
        assert value, f"{name} is no longer a one-line value"
        text = text.replace("{{ " + name + " }}", value.group(1))
    text = re.sub(r"\{\{.*?\}\}", "example.org", text)
    return text, yaml.safe_load(text)["services"]["odask"]["image"]


class CertificateCheckTests(unittest.TestCase):
    render = staticmethod(base.yaml_render)
    stack_directory = base.CommittedStackTests.stack_directory

    def tenant_edge_directory(self) -> tuple[str, str]:
        directory = self.stack_directory("hetzner/edge-t/stack/compose.yml")
        override, image = tenant_edge_override()
        with open(os.path.join(directory, base.OVERRIDE), "w", encoding="utf-8") as handle:
            handle.write(override)
        # The third-party images edge-t is delivered by push, as its register rows name them.
        rows = yaml.safe_load(
            (base.REPO_ROOT / "ansible/checks/third_party_images.yml").read_text(encoding="utf-8")
        )["images"]
        pushed = frozenset(row["image"] for row in rows if "edget" in row["hosts"])
        patcher = mock.patch.object(bd, "push_image_rows", lambda: pushed)
        patcher.start()
        self.addCleanup(patcher.stop)
        return directory, image

    def test_the_tenant_edge_with_its_certificate_check_verifies_the_check(self) -> None:
        directory, image = self.tenant_edge_directory()
        run = base.FakeRun([0, 0])
        bd.verify_compose_images("edge", directory, base.EDGE_PIN, run=run, render=self.render)
        self.assertEqual(
            [call[:4] for call in run.calls],
            [[bd.VERIFIER, image, bd.ATTESTED_REPO, base.ODASK_SIGNER]],
        )

    def test_a_certificate_check_the_verifier_refuses_stops_the_tenant_edge_deploy(self) -> None:
        directory, _image = self.tenant_edge_directory()
        with self.assertRaises(bd.DeployError) as raised:
            bd.verify_compose_images(
                "edge", directory, base.EDGE_PIN, run=base.FakeRun([1]), render=self.render
            )
        self.assertIn("odask", str(raised.exception))


@unittest.skipUnless(base.REAL_DOCKER, "needs `docker compose` on PATH")
class RealCertificateCheckTests(CertificateCheckTests):
    render = staticmethod(base.real_render)


if __name__ == "__main__":
    unittest.main()

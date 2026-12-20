"""The certificate check's override: off by default, pinned by digest, and published on no port.

The file is read, never a copy. With the switch off the role places nothing; with it on the file is
the only one it adds to the Compose project, so the check is reachable only by the Compose network.
"""

import unittest
from pathlib import Path

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
OVERRIDE = ROLE.parents[2] / "hetzner" / "edge-t" / "stack" / "compose.override.yml"
DIGEST = "@sha256:"


class OdaskOverrideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.service = YAML(typ="safe").load(OVERRIDE.read_text(encoding="utf-8"))["services"]["odask"]

    def test_the_switch_is_off_in_code(self) -> None:
        text = (ROLE / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("edge_stack_odask_enabled: false\n", text)

    def test_the_image_is_pinned_by_digest(self) -> None:
        image = self.service["image"]
        self.assertTrue(image.startswith("ghcr.io/branchleft/odask" + DIGEST))
        self.assertEqual(len(image.split(DIGEST)[1]), 64)

    def test_it_publishes_no_port(self) -> None:
        self.assertNotIn("ports", self.service)

    def test_it_reads_the_descriptors_read_only(self) -> None:
        self.assertIn("/var/lib/branchleft/edge-descriptors:/descriptors:ro", self.service["volumes"])


if __name__ == "__main__":
    unittest.main()

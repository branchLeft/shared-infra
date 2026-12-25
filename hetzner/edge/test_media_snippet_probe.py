"""Tests for media_snippet_probe.py: the probe site must import the snippet."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

# The probe lives beside the edge-t Caddyfile it writes for. This file sits in hetzner/edge, the
# directory the edge config job collects its tests from, so it puts edge-t on the path first.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge-t"))

from media_snippet_probe import PROBE_SITE, probe_text


class ProbeTextTest(unittest.TestCase):
    def test_appends_a_site_that_imports_the_snippet(self) -> None:
        source = "(tenant_media) {\n\troute {\n\t}\n}\n\nimport sites/*.caddy\n"
        probed = probe_text(source)
        self.assertTrue(probed.startswith(source.rstrip("\n") + "\n"))
        self.assertIn(f"{PROBE_SITE} {{\n\timport tenant_media\n}}\n", probed)

    def test_refuses_a_file_without_the_snippet(self) -> None:
        with self.assertRaises(ValueError):
            probe_text("example.invalid {\n\trespond 200\n}\n")


if __name__ == "__main__":
    unittest.main()
